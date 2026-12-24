//! Area `drift`: what changed in units, ports, autostart, AUR packages, setuid files and grants.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::{
    Baseline, Observed, Stored, acks_path, advance, expire, listener_key, merge_acked, read_acks,
    read_state, rfc3339, write_state,
};
use calisto_proto::{
    Area, AreaState, DriftItem, ListenerItem, PermSource, PermissionItem, Scope, ServiceItem,
    bound_text,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::follow::Follower;
use crate::log::warn;
use crate::{Context, Source, foreign_packages};

const BASELINE_FILE: &str = "baseline.json";
const DRIFT_FILE: &str = "drift.json";
const POLL: Duration = Duration::from_millis(500);
const AT_MOST_EVERY: Duration = Duration::from_secs(1);
const AUTOSTART_EVERY: Duration = Duration::from_secs(30);
const FOREIGN_EVERY: Duration = Duration::from_secs(600);
const SETUID_EVERY: Duration = Duration::from_secs(24 * 3600);
const SETUID_ROOTS: [&str; 3] = ["/usr/bin", "/usr/lib", "/usr/local/bin"];
const SYSTEM_AUTOSTART: &str = "/etc/xdg/autostart";
const MAX_SCAN_ENTRIES: usize = 200_000;
const MAX_SCAN_DEPTH: usize = 32;
const MAX_FOUND: usize = 4096;
const MAX_AUTOSTART: usize = 4096;
const DEFAULT_EPHEMERAL: (u16, u16) = (32768, 60999);
const RANGE_FILE: &str = "/proc/sys/net/ipv4/ip_local_port_range";

pub struct DriftSource;

impl Source for DriftSource {
    fn area(&self) -> Area {
        Area::Drift
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx))
    }
}

/// `low high` as the kernel prints it; anything else is the default range.
fn parse_range(text: &str) -> (u16, u16) {
    let mut numbers = text.split_whitespace().map(str::parse::<u16>);
    match (numbers.next(), numbers.next()) {
        (Some(Ok(low)), Some(Ok(high))) if low <= high => (low, high),
        _ => DEFAULT_EPHEMERAL,
    }
}

/// Setuid or setgid regular files under `roots`. Links are not followed; the walk stops after
/// `limit` directory entries.
fn scan_setuid(roots: &[PathBuf], limit: usize) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut seen = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = roots.iter().map(|root| (root.clone(), 0)).collect();
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            seen += 1;
            if seen > limit {
                warn("setuid scan stopped at its entry limit");
                return found;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.is_dir() {
                if depth < MAX_SCAN_DEPTH {
                    stack.push((entry.path(), depth + 1));
                }
            } else if meta.is_file()
                && meta.permissions().mode() & 0o6000 != 0
                && found.len() < MAX_FOUND
            {
                found.insert(bound_text(&entry.path().to_string_lossy()));
            }
        }
    }
    found
}

/// Names of the `.desktop` files in `dirs`.
fn scan_autostart(dirs: &[PathBuf]) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.take(MAX_AUTOSTART).flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if name.ends_with(".desktop") {
                    names.insert(bound_text(name));
                }
            }
        }
    }
    names
}

fn autostart_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(config) = crate::xdg_dir("XDG_CONFIG_HOME", ".config") {
        dirs.push(config.join("autostart"));
    }
    dirs.push(PathBuf::from(SYSTEM_AUTOSTART));
    dirs
}

fn items_of<T: DeserializeOwned>(
    states: &BTreeMap<Area, (AreaState, Vec<Value>)>,
    area: Area,
) -> Option<Vec<T>> {
    let (state, items) = states.get(&area)?;
    (*state == AreaState::Ready).then(|| {
        items
            .iter()
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect()
    })
}

/// The parts the other areas give; a part whose area is not ready is `None`.
fn from_areas(states: &BTreeMap<Area, (AreaState, Vec<Value>)>, ephemeral: (u16, u16)) -> Observed {
    Observed {
        units: items_of::<ServiceItem>(states, Area::Services).map(|items| {
            items
                .into_iter()
                .map(|item| {
                    let scope = match item.scope {
                        Scope::System => "system",
                        Scope::User => "user",
                    };
                    (format!("{scope}:{}", item.unit), item.enabled)
                })
                .collect()
        }),
        listeners: items_of::<ListenerItem>(states, Area::Listeners).map(|items| {
            items
                .iter()
                .filter_map(|item| listener_key(item, ephemeral))
                .collect()
        }),
        grants: items_of::<PermissionItem>(states, Area::Permissions).map(|items| {
            items
                .into_iter()
                .filter(|item| {
                    item.source == PermSource::Portal && item.value.iter().any(|v| v != "no")
                })
                .map(|item| bound_text(&format!("{}:{}", item.app.id, item.permission)))
                .collect()
        }),
        ..Observed::default()
    }
}

fn load<T: DeserializeOwned + Default>(path: &Path) -> T {
    match read_state(path) {
        Stored::Found(value) => value,
        Stored::Missing => T::default(),
        Stored::SetAside(to) => {
            warn(&format!(
                "{} was unreadable; moved to {}",
                path.display(),
                to.display()
            ));
            T::default()
        }
    }
}

fn run(ctx: &Context) {
    let baseline_path = ctx.state_dir.join(BASELINE_FILE);
    let drift_path = ctx.state_dir.join(DRIFT_FILE);
    let mut baseline: Baseline = load(&baseline_path);
    let mut drift: Vec<DriftItem> = expire(load(&drift_path), SystemTime::now());
    ctx.publisher.publish(&drift);

    let ephemeral =
        std::fs::read_to_string(RANGE_FILE).map_or(DEFAULT_EPHEMERAL, |t| parse_range(&t));
    let dirs = autostart_dirs();
    let roots: Vec<PathBuf> = SETUID_ROOTS.iter().map(PathBuf::from).collect();
    let mut follower = Follower::new(&ctx.publisher);
    let (mut autostart, mut foreign, mut setuid) = (None, None, None);
    let mut next_autostart = Instant::now();
    let mut next_foreign = Instant::now();
    let mut next_setuid = Instant::now();
    let mut last: Option<Instant> = None;
    let mut dirty = true;
    while !ctx.shutdown.load(Ordering::Acquire) {
        dirty |= !follower.poll(POLL).is_empty();
        if Instant::now() >= next_autostart {
            next_autostart = Instant::now() + AUTOSTART_EVERY;
            let seen = scan_autostart(&dirs);
            dirty |= autostart.as_ref() != Some(&seen);
            autostart = Some(seen);
        }
        if Instant::now() >= next_foreign {
            next_foreign = Instant::now() + FOREIGN_EVERY;
            match foreign_packages() {
                Ok(seen) => {
                    dirty |= foreign.as_ref() != Some(&seen);
                    foreign = Some(seen);
                }
                Err(error) => warn(&format!("pacman: {error}")),
            }
        }
        if ctx.config.drift.setuid_scan && Instant::now() >= next_setuid {
            next_setuid = Instant::now() + SETUID_EVERY;
            let seen = scan_setuid(&roots, MAX_SCAN_ENTRIES);
            dirty |= setuid.as_ref() != Some(&seen);
            setuid = Some(seen);
        }
        if !dirty || last.is_some_and(|at| at.elapsed() < AT_MOST_EVERY) {
            continue;
        }
        dirty = false;
        last = Some(Instant::now());
        let mut observed = from_areas(&follower.states, ephemeral);
        observed.autostart.clone_from(&autostart);
        observed.foreign.clone_from(&foreign);
        observed.setuid.clone_from(&setuid);
        let now = SystemTime::now();
        let (next, fresh) = advance(&baseline, &observed, &rfc3339(now));
        if next != baseline {
            match write_state(&baseline_path, &next) {
                Ok(()) => baseline = next,
                Err(error) => warn(&format!("{} not written: {error}", baseline_path.display())),
            }
        }
        // An acknowledgement rewrites the file under this loop: the file is the truth, and an
        // acknowledged key never comes back through `fresh`.
        let on_disk: Vec<DriftItem> = expire(load(&drift_path), now);
        let acks = read_acks(&acks_path(&drift_path));
        let merged = expire(merge_acked(on_disk, fresh, &acks), now);
        let changed = merged != drift;
        drift = merged;
        if changed {
            if let Err(error) = write_state(&drift_path, &drift) {
                warn(&format!("{} not written: {error}", drift_path.display()));
            }
        }
        ctx.publisher.publish(&drift);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn the_ephemeral_range_is_read_or_defaulted() {
        assert_eq!(parse_range("1024\t5000\n"), (1024, 5000));
        for bad in ["", "x y", "5000 1024", "1 70000", "7"] {
            assert_eq!(parse_range(bad), DEFAULT_EPHEMERAL, "{bad}");
        }
    }

    #[test]
    fn the_setuid_scan_finds_modes_and_follows_no_links() {
        let tmp = TempDir::new("setuid");
        let root = tmp.path().join("bin");
        fs::create_dir_all(root.join("sub")).expect("dirs");
        let plain = root.join("plain");
        let suid = root.join("sub/su");
        let setgid = root.join("sgid");
        for (path, mode) in [(&plain, 0o755), (&suid, 0o4755), (&setgid, 0o2755)] {
            fs::write(path, b"x").expect("file");
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
        }
        symlink(&suid, root.join("link")).expect("link");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).expect("outside");
        fs::write(outside.join("hidden"), b"x").expect("file");
        fs::set_permissions(outside.join("hidden"), fs::Permissions::from_mode(0o4755))
            .expect("mode");
        symlink(&outside, root.join("dirlink")).expect("dirlink");
        let found = scan_setuid(std::slice::from_ref(&root), 100);
        let expected: BTreeSet<String> = [&suid, &setgid]
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(found, expected);
        assert!(scan_setuid(&[root], 2).len() <= 2);
    }

    #[test]
    fn autostart_lists_desktop_files_only() {
        let tmp = TempDir::new("autostart");
        fs::write(tmp.path().join("a.desktop"), b"").expect("file");
        fs::write(tmp.path().join("notes.txt"), b"").expect("file");
        let names = scan_autostart(&[tmp.path().to_owned(), tmp.path().join("absent")]);
        assert_eq!(names, BTreeSet::from(["a.desktop".to_owned()]));
    }

    #[test]
    fn parts_follow_their_areas() {
        let mut states = BTreeMap::new();
        states.insert(
            Area::Services,
            (
                AreaState::Ready,
                vec![
                    json!({"key": "k", "unit": "a.service", "scope": "user", "description": "",
                    "package": null, "enabled": "enabled", "active": "active", "at_boot": true,
                    "required_by": [], "listens": [], "protected": false}),
                ],
            ),
        );
        states.insert(Area::Listeners, (AreaState::Unavailable, vec![]));
        let observed = from_areas(&states, DEFAULT_EPHEMERAL);
        assert_eq!(
            observed.units,
            Some(BTreeMap::from([(
                "user:a.service".to_owned(),
                "enabled".to_owned()
            )]))
        );
        assert_eq!(observed.listeners, None);
        assert_eq!(observed.grants, None);
    }
}
