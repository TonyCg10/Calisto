//! Area `appimages`: one item per installed `AppImage` and per first install under way or failed, re-read when the
//! store's files or a job move.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::appimage::sig::Pin;
use calisto_core::appimage::store::{App, ICON_EXTS, MAX_STORE_FILE_BYTES, State, Version};
use calisto_core::fsutil::read_capped;
use calisto_proto::{
    AppimageItem, Area, Previous, Scan, ScanState, Signature, SignatureState, Update, UpdateKind,
};

use super::jobs::{Hub, states};
use super::{Env, cleanup, flag, inspect};
use crate::profiles::{Filter, Wanted, Watcher};
use crate::{Context, Source};

const TICK: Duration = Duration::from_millis(100);
/// `job` moves at most twice a second (8.1).
const AT_MOST_EVERY: Duration = Duration::from_millis(500);
/// What no file tells: instances that start and end.
const SLOW: Duration = Duration::from_secs(5);

fn no_signature() -> Signature {
    Signature {
        state: SignatureState::Unsigned,
        fingerprint: None,
        uid: None,
        pinned_at: None,
        since_version: None,
    }
}

fn blank(name: &str, display: &str, file_bytes: u64) -> AppimageItem {
    AppimageItem {
        key: name.to_owned(),
        name: display.to_owned(),
        profile: name.to_owned(),
        entry: String::new(),
        icon: None,
        version: None,
        installed_at: None,
        file_bytes,
        tree_bytes: 0,
        signature: no_signature(),
        update: Update {
            kind: UpdateKind::None,
            line: None,
            r#where: None,
            checked_at: None,
            available: None,
            error: None,
        },
        previous: None,
        review: None,
        scan: Scan {
            state: ScanState::NotScanned,
            at: None,
            detail: None,
        },
        electron: false,
        proposals: Vec::new(),
        running: 0,
        cleanup_pending: false,
        job: None,
        last_failure: None,
    }
}

fn pinned(app: &App) -> Signature {
    let pin = read_capped(&app.key_json(), MAX_STORE_FILE_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Pin>(&bytes).ok());
    match pin {
        Some(pin) => Signature {
            state: SignatureState::Signed,
            fingerprint: Some(pin.fingerprint),
            uid: Some(pin.uid),
            pinned_at: pin.pinned_at,
            since_version: pin.since_version,
        },
        None => no_signature(),
    }
}

fn item(hub: &Hub, app: &App, state: &State) -> Option<AppimageItem> {
    let links = app.links().ok()?;
    let current = state.version(links.current?);
    let previous = links.previous.map(|k: Version| {
        let listed = state.version(k);
        Previous {
            version: listed.and_then(|v| v.version.clone()),
            file_bytes: listed.map_or_else(
                || app.file(k).metadata().map_or(0, |m| m.len()),
                |v| v.file_bytes,
            ),
        }
    });
    let source = inspect::source(state.update_line.as_deref());
    let check = state.last_check.as_ref();
    let mut item = blank(&state.name, &state.display, 0);
    item.entry.clone_from(&state.entry);
    item.icon = ICON_EXTS
        .iter()
        .map(|ext| app.icon(ext))
        .find(|path| path.is_file())
        .and_then(|path: PathBuf| path.into_os_string().into_string().ok());
    item.version = current.and_then(|v| v.version.clone());
    item.installed_at = current.map(|v| v.installed_at.clone());
    item.file_bytes = current.map_or(0, |v| v.file_bytes);
    item.tree_bytes = current.map_or(0, |v| v.tree_bytes);
    item.signature = pinned(app);
    item.update = Update {
        kind: inspect::update_kind(&source),
        line: state.update_line.clone(),
        r#where: source.host().map(str::to_owned),
        checked_at: check.map(|c| c.at.clone()),
        available: check.and_then(|c| c.available.clone()),
        error: check.and_then(|c| c.error.clone()),
    };
    item.previous = previous;
    item.review.clone_from(&state.review);
    item.scan.clone_from(&state.last_scan);
    item.electron = state.electron;
    item.proposals.clone_from(&state.proposals);
    item.running = hub.instances(&state.name);
    item.cleanup_pending = !state.cleanup_pending.is_empty();
    item.last_failure.clone_from(&state.last_failure);
    Some(item)
}

/// The area as it stands.
pub(crate) fn items(hub: &Hub) -> Vec<AppimageItem> {
    let (job, failed) = hub.view();
    let mut items: BTreeMap<String, AppimageItem> = states(&hub.env)
        .iter()
        .filter_map(|(app, state)| Some((app.name().to_owned(), item(hub, app, state)?)))
        .collect();
    for (name, failed) in failed {
        items.entry(name.clone()).or_insert_with(|| {
            let mut item = blank(&name, &failed.display, failed.file_bytes);
            item.last_failure = Some(failed.failure);
            item
        });
    }
    if let Some(job) = job {
        items
            .entry(job.name.clone())
            .or_insert_with(|| blank(&job.name, &job.display, job.file_bytes))
            .job = Some(job.job);
    }
    items.into_values().collect()
}

/// The area as it stands, for the command line with the service stopped. Reads only.
#[must_use]
pub fn list(env: &Env) -> Vec<AppimageItem> {
    items(&Hub::new(env.clone(), None))
}

fn watcher(hub: &Hub) -> (Vec<PathBuf>, Option<Watcher>) {
    let store = hub.env.store();
    let dirs: Vec<PathBuf> = std::iter::once(store.clone())
        .chain(
            cleanup::store_names(&hub.env)
                .iter()
                .map(|name| store.join(name)),
        )
        .collect();
    let wanted = dirs
        .iter()
        .map(|dir| Wanted {
            dir: dir.clone(),
            filter: Filter::Suffix(""),
        })
        .collect();
    (dirs, Watcher::new(wanted))
}

/// When `allow.json` last moved.
fn allow_stamp(hub: &Hub) -> Option<(SystemTime, u64)> {
    let meta = hub.env.roots.scan.allow.metadata().ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

/// Deletes what waited for the last instance and lifts the flags of exempted files.
fn housekeeping(hub: &Hub, allow: &mut Option<(SystemTime, u64)>) {
    let waiting = states(&hub.env)
        .iter()
        .any(|(_, state)| !state.cleanup_pending.is_empty());
    if waiting {
        cleanup::sweep(&hub.env, &|name| hub.running(name));
    }
    let now = allow_stamp(hub);
    if now != *allow {
        *allow = now;
        flag::recheck(&hub.env, &hub.env.roots);
    }
}

/// Publishes the area now and after each change until `shutdown`; a cut job's leftovers go first.
pub(crate) fn serve(hub: &Hub, shutdown: &AtomicBool, mut publish: impl FnMut(&[AppimageItem])) {
    cleanup::sweep(&hub.env, &|name| hub.running(name));
    let mut allow = allow_stamp(hub);
    flag::recheck(&hub.env, &hub.env.roots);
    let (mut dirs, mut watched) = watcher(hub);
    let mut seen = hub.changes();
    let mut last = items(hub);
    publish(&last);
    let mut published = Instant::now();
    let mut next_slow = published + SLOW;
    let mut dirty = false;
    while !shutdown.load(Ordering::Acquire) {
        thread::sleep(TICK);
        dirty |= watched.as_mut().is_some_and(Watcher::changed);
        let now = hub.changes();
        dirty |= now != seen;
        seen = now;
        if Instant::now() >= next_slow {
            next_slow = Instant::now() + SLOW;
            housekeeping(hub, &mut allow);
            dirty = true;
        }
        if !dirty || published.elapsed() < AT_MOST_EVERY {
            continue;
        }
        dirty = false;
        // An app that came or went changes the folders to watch.
        let (now_dirs, now_watched) = watcher(hub);
        if now_dirs != dirs {
            dirs = now_dirs;
            watched = now_watched;
        }
        let now = items(hub);
        published = Instant::now();
        if now != last {
            publish(&now);
            last = now;
        }
    }
}

pub(crate) struct AppimagesSource {
    hub: Arc<Hub>,
}

impl AppimagesSource {
    pub(crate) fn new(hub: Arc<Hub>) -> AppimagesSource {
        AppimagesSource { hub }
    }
}

impl Source for AppimagesSource {
    fn area(&self) -> Area {
        Area::Appimages
    }

    fn appimages(&self) -> Option<Arc<Hub>> {
        Some(Arc::clone(&self.hub))
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || {
            serve(&self.hub, &ctx.shutdown, |items| {
                ctx.publisher.publish(items);
            });
        })
    }
}
