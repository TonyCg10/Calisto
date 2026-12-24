//! Area `vulnerabilities`: the Arch security tracker (cached, fetched with curl) against `pacman -Q`.

use super::SourceError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::{Group, findings, parse_tracker, rfc3339};
use calisto_proto::{Area, VulnerabilityItem};

use crate::log::warn;
use crate::{ChildSpec, Context, Source, installed_packages, run_child};

const TRACKER_URL: &str = "https://security.archlinux.org/issues/all.json";
const CACHE_FILE: &str = "tracker.json";
const MAX_BODY: usize = 8 * 1024 * 1024;
const FETCH_DEADLINE: Duration = Duration::from_secs(25);
/// After a failed fetch the next try waits this long, so a dead network is not hammered.
const RETRY_AFTER: Duration = Duration::from_secs(600);
const PACMAN_DB: &str = "/var/lib/pacman/local";
const DB_CHECK: Duration = Duration::from_secs(60);
const SLICE: Duration = Duration::from_millis(250);
const NOT_FETCHED: &str = "advisory list not fetched";

/// Where the tracker's body comes from; faked in tests so none touches the network.
pub trait Fetcher {
    /// # Errors
    /// The request failed, was too large or too slow, or the service is stopping.
    fn fetch(&self, shutdown: &AtomicBool) -> Result<Vec<u8>, SourceError>;
}

pub struct CurlFetcher;

impl Fetcher for CurlFetcher {
    fn fetch(&self, shutdown: &AtomicBool) -> Result<Vec<u8>, SourceError> {
        // `-q` first: a `~/.curlrc` must not add a proxy, `insecure` or a second URL.
        let argv = [
            "curl",
            "-q",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--proto",
            "=https",
            "--max-time",
            "20",
            "--max-filesize",
            "8388608",
            TRACKER_URL,
        ];
        let spec = ChildSpec {
            argv: &argv,
            stdout_cap: MAX_BODY,
            deadline: FETCH_DEADLINE,
        };
        run_child(&spec, shutdown).map_err(|e| SourceError(format!("curl: {e}")))
    }
}

fn cache_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CACHE_FILE)
}

/// When the cached list was fetched (its file's modification time), as RFC 3339.
#[must_use]
pub fn cache_time(state_dir: &Path) -> Option<String> {
    modified(&cache_path(state_dir)).map(rfc3339)
}

/// A file's modification time, `None` when it cannot be read.
pub(crate) fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn read_cache(state_dir: &Path) -> Option<Vec<u8>> {
    calisto_core::read_capped(&cache_path(state_dir), MAX_BODY as u64).ok()
}

/// Written beside the cache and renamed, so a reader never sees half a file.
fn write_cache(state_dir: &Path, body: &[u8]) -> std::io::Result<()> {
    calisto_core::write_atomic(&cache_path(state_dir), body)
}

/// The last good groups and when they were fetched.
struct Loaded {
    groups: Vec<Group>,
    as_of: String,
}

fn load_cache(state_dir: &Path) -> Option<Loaded> {
    let bytes = read_cache(state_dir)?;
    let as_of = cache_time(state_dir)?;
    match parse_tracker(&bytes) {
        Ok(groups) => Some(Loaded { groups, as_of }),
        Err(error) => {
            warn(&format!("cached advisory list ignored: {error}"));
            None
        }
    }
}

/// Fetches, checks that the body parses, then caches it; a bad body replaces nothing.
fn refresh(
    fetcher: &dyn Fetcher,
    state_dir: &Path,
    shutdown: &AtomicBool,
) -> Result<Loaded, SourceError> {
    let body = fetcher.fetch(shutdown)?;
    let groups = parse_tracker(&body).map_err(|e| SourceError(e.to_string()))?;
    write_cache(state_dir, &body).map_err(|e| SourceError(format!("cache not written: {e}")))?;
    let as_of = cache_time(state_dir).unwrap_or_else(|| rfc3339(SystemTime::now()));
    Ok(Loaded { groups, as_of })
}

/// Findings from the cache alone, for the command line's direct reading. `state_dir` is the
/// directory holding `tracker.json`; `None` uses the user's own.
///
/// # Errors
/// No usable cache, or `pacman` cannot list the packages.
pub fn collect_vulnerabilities_once(
    state_dir: Option<&Path>,
) -> Result<Vec<VulnerabilityItem>, SourceError> {
    let dir = match state_dir {
        Some(dir) => dir.to_owned(),
        None => crate::state_dir().ok_or_else(|| SourceError("no state directory".to_owned()))?,
    };
    let loaded = load_cache(&dir).ok_or_else(|| SourceError(NOT_FETCHED.to_owned()))?;
    let installed = installed_packages().map_err(|e| SourceError(format!("pacman: {e}")))?;
    Ok(findings(&loaded.groups, &installed, &loaded.as_of))
}

/// What the area shows for what is loaded: items, or the reason there are none.
fn outcome(
    loaded: Option<&Loaded>,
    installed: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<VulnerabilityItem>, &'static str> {
    let loaded = loaded.ok_or(NOT_FETCHED)?;
    Ok(findings(&loaded.groups, installed, &loaded.as_of))
}

pub struct AdvisoriesSource;

impl Source for AdvisoriesSource {
    fn area(&self) -> Area {
        Area::Vulnerabilities
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx, &CurlFetcher))
    }
}

fn run(ctx: &Context, fetcher: &dyn Fetcher) {
    let config = &ctx.config.vulnerabilities;
    if !config.enabled {
        ctx.publisher.disabled(Area::Vulnerabilities);
        return;
    }
    let interval = Duration::from_secs(u64::from(config.interval_hours) * 3600);
    let mut loaded = load_cache(&ctx.state_dir);
    let mut next_fetch = Instant::now();
    if loaded.is_some() {
        let age = modified(&cache_path(&ctx.state_dir))
            .and_then(|time| SystemTime::now().duration_since(time).ok())
            .unwrap_or_default();
        next_fetch += interval.saturating_sub(age);
    }
    let mut db_stamp = modified(Path::new(PACMAN_DB));
    let mut next_db_check = Instant::now() + DB_CHECK;
    let mut dirty = true;
    while !ctx.shutdown.load(Ordering::Acquire) {
        if config.fetch && Instant::now() >= next_fetch {
            match refresh(fetcher, &ctx.state_dir, &ctx.shutdown) {
                Ok(fresh) => {
                    loaded = Some(fresh);
                    next_fetch = Instant::now() + interval;
                    dirty = true;
                }
                Err(error) => {
                    warn(&format!("advisory list not updated: {error}"));
                    next_fetch = Instant::now() + RETRY_AFTER;
                }
            }
        }
        if Instant::now() >= next_db_check {
            next_db_check = Instant::now() + DB_CHECK;
            let stamp = modified(Path::new(PACMAN_DB));
            if stamp != db_stamp {
                db_stamp = stamp;
                dirty = true;
            }
        }
        if dirty {
            dirty = false;
            if !publish(ctx, loaded.as_ref()) {
                // pacman failed: the next database check retries.
                db_stamp = None;
            }
        }
        thread::sleep(SLICE);
    }
}

/// False when the installed packages could not be read.
fn publish(ctx: &Context, loaded: Option<&Loaded>) -> bool {
    let installed = match installed_packages() {
        Ok(installed) => installed,
        Err(error) => {
            warn(&format!("pacman: {error}"));
            if loaded.is_none() {
                ctx.publisher
                    .unavailable(Area::Vulnerabilities, NOT_FETCHED);
            }
            return false;
        }
    };
    match outcome(loaded, &installed) {
        Ok(items) => ctx.publisher.publish(&items),
        Err(reason) => ctx.publisher.unavailable(Area::Vulnerabilities, reason),
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::cell::Cell;
    use std::collections::BTreeMap;

    const SMALL: &[u8] = include_bytes!("../../../calisto-core/tests/data/tracker-small.json");
    const HTML: &[u8] = include_bytes!("../../../calisto-core/tests/data/tracker-html.txt");

    struct Fake(Cell<usize>, Vec<Result<Vec<u8>, &'static str>>);

    impl Fetcher for Fake {
        fn fetch(&self, _: &AtomicBool) -> Result<Vec<u8>, SourceError> {
            let n = self.0.get();
            self.0.set(n + 1);
            self.1[n.min(self.1.len() - 1)]
                .clone()
                .map_err(|e| SourceError(e.to_owned()))
        }
    }

    fn installed() -> BTreeMap<String, String> {
        [("foo", "1.0-1"), ("bar", "2.0-1")]
            .into_iter()
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect()
    }

    #[test]
    fn a_good_fetch_is_cached_and_matched() {
        let tmp = TempDir::new("adv");
        let fake = Fake(Cell::new(0), vec![Ok(SMALL.to_vec())]);
        let loaded = refresh(&fake, tmp.path(), &AtomicBool::new(false)).expect("fetch");
        assert!(tmp.path().join(CACHE_FILE).is_file());
        assert!(!tmp.path().join("tracker.json.tmp").exists());
        assert_eq!(cache_time(tmp.path()), Some(loaded.as_of.clone()));
        assert_eq!(
            outcome(Some(&loaded), &installed()).expect("items").len(),
            3
        );
        assert!(load_cache(tmp.path()).is_some());
    }

    #[test]
    fn a_failed_fetch_keeps_the_last_findings() {
        let tmp = TempDir::new("adv");
        let fake = Fake(
            Cell::new(0),
            vec![
                Ok(SMALL.to_vec()),
                Err("curl: exited with status 22"),
                Ok(HTML.to_vec()),
                Ok(b"[{\"name\":\"AVG-1\"".to_vec()),
            ],
        );
        let stop = AtomicBool::new(false);
        let loaded = refresh(&fake, tmp.path(), &stop).expect("first");
        let before = outcome(Some(&loaded), &installed()).expect("items");
        let cached = std::fs::read(tmp.path().join(CACHE_FILE)).expect("cache");
        for _ in 0..3 {
            assert!(refresh(&fake, tmp.path(), &stop).is_err());
        }
        // The caller keeps `loaded`, and the cache file is untouched by bad bodies.
        assert_eq!(outcome(Some(&loaded), &installed()).expect("items"), before);
        assert_eq!(
            std::fs::read(tmp.path().join(CACHE_FILE)).expect("cache"),
            cached
        );
    }

    #[test]
    fn no_cache_and_no_fetch_is_unavailable() {
        let tmp = TempDir::new("adv");
        assert!(load_cache(tmp.path()).is_none());
        assert_eq!(outcome(None, &installed()), Err(NOT_FETCHED));
        assert!(cache_time(tmp.path()).is_none());
        assert!(collect_vulnerabilities_once(Some(tmp.path())).is_err());
    }

    #[test]
    fn a_garbage_cache_is_ignored() {
        let tmp = TempDir::new("adv");
        std::fs::write(tmp.path().join(CACHE_FILE), HTML).expect("write");
        assert!(load_cache(tmp.path()).is_none());
    }
}
