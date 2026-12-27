//! `AppImage` in the session (F5-B): inspect, update check, the install/update/rollback jobs and the remove and key
//! actions. [`inspect`], [`check`] and [`run`] need no socket, so the command line calls them with the service stopped.

mod area;
mod boxed;
mod cleanup;
mod fetch;
pub(crate) mod flag;
mod gpg;
mod inspect;
mod jobs;
#[cfg(test)]
mod tests;

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use calisto_core::appimage::plan::Places;
use calisto_core::fsutil::create_dir_mode;
use calisto_core::profile::Offered;
use calisto_core::profile::boxspec::{x11_programs, x11_ready};
use calisto_core::{Config, Roots};
use calisto_proto::Reason;

pub(crate) use area::AppimagesSource;
pub use area::list;
pub use cleanup::{running_instances, sweep};
pub use inspect::inspect;
pub use jobs::{Hub, Progress, Run, Trees, check, run};

/// The reader binary, installed beside the service and the command line.
const READER: &str = "calisto-appimage-read";

/// The programs a job runs and where it downloads from; tests point them at fixtures.
#[derive(Debug, Clone)]
pub struct Tools {
    pub reader: PathBuf,
    pub bwrap: PathBuf,
    pub curl: PathBuf,
    pub gpg: PathBuf,
    pub gpgv: PathBuf,
    /// Each box runs in a transient user unit of its own: the service has `RestrictNamespaces=yes`, under which
    /// bubblewrap cannot start. The command line runs them as its children.
    pub units: bool,
    /// A certificate `curl` trusts besides the system's; only tests set it.
    pub cacert: Option<PathBuf>,
    /// `https://api.github.com`, without a trailing slash.
    pub github_api: String,
    /// What a profile's own X server needs.
    pub x11: [PathBuf; 2],
}

/// Everything `AppImage` work needs from the system.
#[derive(Debug, Clone)]
pub struct Env {
    pub places: Places,
    pub cache_home: PathBuf,
    pub offered: Offered,
    /// Flatpak installations, for the ids a profile may not take.
    pub installations: Vec<PathBuf>,
    /// The journal and `[actions] enabled`.
    pub roots: Roots,
    pub kill_switch: PathBuf,
    pub tools: Tools,
    /// `[appimage] updates`.
    pub updates: bool,
}

impl Env {
    /// An application that needs X11 can be isolated: its own server can start.
    pub(crate) fn takes_x11(&self) -> bool {
        x11_ready(&self.tools.x11)
    }

    /// The user's directories from the environment, boxes in their own units. `None` without them.
    #[must_use]
    pub fn discover(config: &Config, state_dir: &Path) -> Option<Env> {
        let installations = crate::sources::flatpak::Layout::discover().installations;
        Some(Env {
            places: Places {
                data_home: crate::xdg_dir("XDG_DATA_HOME", ".local/share")?,
                config_home: crate::xdg_dir("XDG_CONFIG_HOME", ".config")?,
                state_home: state_dir.parent()?.to_owned(),
            },
            cache_home: crate::xdg_dir("XDG_CACHE_HOME", ".cache")?,
            offered: Offered::default(),
            installations,
            roots: crate::user_roots(state_dir, config.actions.enabled)?,
            kill_switch: PathBuf::from(crate::actions::KILL_SWITCH),
            tools: Tools {
                reader: sibling(READER),
                bwrap: PathBuf::from("/usr/bin/bwrap"),
                curl: PathBuf::from("/usr/bin/curl"),
                gpg: PathBuf::from("/usr/bin/gpg"),
                gpgv: PathBuf::from("/usr/bin/gpgv"),
                units: true,
                cacert: None,
                github_api: "https://api.github.com".to_owned(),
                x11: x11_programs(),
            },
            updates: config.appimage.updates,
        })
    }

    /// The roots as they stand now: the kill switch turns every change off.
    pub(crate) fn live_roots(&self) -> Roots {
        let mut roots = self.roots.clone();
        roots.enabled &= !crate::actions::kill_switch_present(&self.kill_switch);
        roots
    }

    pub(crate) fn store(&self) -> PathBuf {
        self.places.layout().store().to_owned()
    }
}

/// The program beside this binary, else the first one of that name in `PATH`.
fn sibling(name: &str) -> PathBuf {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(name)));
    let in_path = || {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
    };
    beside
        .filter(|path| path.is_file())
        .or_else(in_path)
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Why something was not done: the protocol's reason and what a person is told beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub reason: Reason,
    pub detail: Option<String>,
    /// The person stopped the job: nothing is recorded.
    pub cancelled: bool,
}

impl Failure {
    pub(crate) fn new(reason: Reason) -> Failure {
        Failure {
            reason,
            detail: None,
            cancelled: false,
        }
    }

    pub(crate) fn with(reason: Reason, detail: impl Into<String>) -> Failure {
        let mut detail: String = detail.into();
        // `floor_char_boundary` is newer than our minimum Rust version.
        let mut end = detail.len().min(512);
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        detail.truncate(end);
        Failure {
            reason,
            detail: Some(detail),
            cancelled: false,
        }
    }

    pub(crate) fn cancelled() -> Failure {
        Failure {
            reason: Reason::ChangedSince,
            detail: None,
            cancelled: true,
        }
    }
}

impl From<Reason> for Failure {
    fn from(reason: Reason) -> Failure {
        Failure::new(reason)
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        Failure::with(Reason::Io, error.to_string())
    }
}

/// Held around every read-then-write of a store's state, so a detection written by the antivirus cannot be lost
/// between a plan and its commit. Across processes the job lock does this.
static STORE: Mutex<()> = Mutex::new(());

pub(crate) fn store_lock() -> MutexGuard<'static, ()> {
    STORE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One `AppImage` job at a time, in this process or another; released when dropped.
pub(crate) struct JobLock(File);

impl Drop for JobLock {
    fn drop(&mut self) {
        // Closing is not enough while a child forked by another thread has not reached its `exec` yet.
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

impl JobLock {
    /// `busy` when another job holds it.
    pub(crate) fn take(env: &Env) -> Result<JobLock, Failure> {
        use std::os::unix::fs::OpenOptionsExt;
        let store = env.store();
        create_dir_mode(&store, 0o700)?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(store.join(".job.lock"))?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| Failure::new(Reason::Busy))?;
        Ok(JobLock(file))
    }
}

/// A private directory under the cache, removed when dropped.
pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new(env: &Env) -> io::Result<Scratch> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = env.cache_home.join(cleanup::SCRATCH).join(format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        create_dir_mode(&dir, 0o700)?;
        Ok(Scratch(dir))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
