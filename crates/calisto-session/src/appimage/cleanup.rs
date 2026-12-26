//! Who runs from the store, and the deferred deletion: trees of versions that left while in use, and what a cut job
//! or a crash left behind (N16).

use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use calisto_core::appimage::plan;
use calisto_core::appimage::store::{App, read_state, write_state};
use calisto_core::profile::id_of;
use calisto_proto::is_valid_profile_name;

use super::{Env, JobLock, store_lock};
use crate::log::warn;
use crate::profiles::Scopes;

/// Scratch directories under the cache, named `<pid>-<n>`.
pub(super) const SCRATCH: &str = "calisto/appimage";
const MAX_NAMES: usize = 1024;
/// A process's mappings read; a browser's run to a few hundred KiB.
const MAX_MAPS: u64 = 4 << 20;

/// Counts running instances: the profile's scopes, else any process with a file or its folder under the app's
/// store directory (unprofiled and panic launches leave no scope).
#[derive(Default)]
pub(crate) struct Instances {
    scopes: Scopes,
}

impl Instances {
    pub(crate) fn count(&self, store: &Path, name: &str) -> u32 {
        match self.scopes.count().get(&id_of(name)) {
            Some(&scoped) if scoped > 0 => scoped,
            _ => u32::from(used_by_a_process(&store.join(name))),
        }
    }
}

/// How many instances of `name` run.
#[must_use]
pub fn running_instances(env: &Env, name: &str) -> u32 {
    Instances::default().count(&env.store(), name)
}

/// Does any process of this user map a file under `dir`, run from it or stand in it?
pub(crate) fn used_by_a_process(dir: &Path) -> bool {
    let Ok(dir) = fs::canonicalize(dir) else {
        return false;
    };
    let Some(inside) = dir.to_str().map(|d| format!("{d}/")) else {
        return false;
    };
    let proc = Path::new("/proc");
    let uid = rustix::process::getuid().as_raw();
    crate::proc::own_pids(proc, uid).into_iter().any(|pid| {
        let process = proc.join(pid.to_string());
        let linked = |link: &str| {
            fs::read_link(process.join(link)).is_ok_and(|target| target.starts_with(&dir))
        };
        let mapped = || {
            let mut text = Vec::new();
            File::open(process.join("maps"))
                .and_then(|file| file.take(MAX_MAPS).read_to_end(&mut text))
                .is_ok()
                && String::from_utf8_lossy(&text).contains(&inside)
        };
        linked("cwd") || linked("exe") || mapped()
    })
}

/// The directories of the store, by name.
pub(super) fn store_names(env: &Env) -> Vec<String> {
    let Ok(entries) = fs::read_dir(env.store()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_valid_profile_name(name))
        .take(MAX_NAMES)
        .collect();
    names.sort();
    names
}

/// Deletes what may go now. Does nothing while a job runs, here or in another process.
pub fn sweep(env: &Env, running: &dyn Fn(&str) -> bool) {
    if !env.store().is_dir() {
        return;
    }
    if let Ok(lock) = JobLock::take(env) {
        sweep_locked(env, running, &lock);
    }
}

/// [`sweep`] by the holder of the job lock: nothing is being written into the store.
pub(super) fn sweep_locked(env: &Env, running: &dyn Fn(&str) -> bool, _held: &JobLock) {
    sweep_scratch(&env.cache_home.join(SCRATCH));
    for name in store_names(env) {
        let Some(app) = env.places.layout().app(&name) else {
            continue;
        };
        if running(&name) {
            continue;
        }
        let _held = store_lock();
        sweep_app(env, &app);
    }
}

fn delete_dir(path: &PathBuf) {
    if let Err(e) = fs::remove_dir_all(path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        warn(&format!("{} not deleted: {e}", path.display()));
    }
}

fn sweep_app(env: &Env, app: &App) {
    // A store that cannot be read is left as it is.
    let (Ok(state), Ok(links)) = (read_state(app), app.links()) else {
        return;
    };
    let Some(mut state) = state else {
        // Removed, or a first install that was cut: nothing installed points here. The pin stays while
        // the home it answers for does (H3).
        if links.current.is_none() {
            if env.places.home(app.name()).is_dir() {
                let _ = plan::clear_store_dir(app.dir());
            } else {
                delete_dir(&app.dir().to_owned());
            }
        }
        return;
    };
    for version in app.versions_on_disk().unwrap_or_default() {
        let dir = app.version_dir(version);
        delete_dir(&dir.join("tree.tmp"));
        if links.current == Some(version) {
            continue;
        }
        // Only the current version keeps its tree.
        delete_dir(&app.tree(version));
        if links.previous == Some(version) {
            continue;
        }
        // Waiting to go, or a `v<k>` no switch ever named: the job that filled it was cut.
        if state.cleanup_pending.contains(&version)
            || !plan::recorded(&env.roots, app.dir(), version)
        {
            delete_dir(&dir);
        }
    }
    if state.review.is_none() {
        let _ = fs::remove_file(app.pending());
    }
    if !state.cleanup_pending.is_empty() {
        state.cleanup_pending.clear();
        if let Err(e) = write_state(app, &state) {
            warn(&format!("{}: state not written: {e}", app.name()));
        }
    }
}

/// Scratch directories of processes that are gone.
fn sweep_scratch(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(MAX_NAMES) {
        let name = entry.file_name();
        let pid = name
            .to_str()
            .and_then(|n| n.split_once('-'))
            .map(|(p, _)| p);
        if pid.is_some_and(|pid| !Path::new("/proc").join(pid).exists()) {
            delete_dir(&entry.path());
        }
    }
}
