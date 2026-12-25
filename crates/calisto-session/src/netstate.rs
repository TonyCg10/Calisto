//! The known destinations of this session: `apps.json`, shared by the connections source and the v3 actions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use calisto_core::net::{KnownApps, KnownUndo};
use calisto_core::{KnownStore, create_dir_mode, read_capped, write_atomic_mode};
use calisto_proto::Action;

use crate::log::warn;

const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
/// `$XDG_STATE_HOME/calisto/net/apps.json`.
const FILE: &str = "net/apps.json";

struct Net {
    known: KnownApps,
    /// Keys of the `connections` area as last published: the only applications an action may name.
    apps: BTreeSet<String>,
    /// Changed since the last write.
    dirty: bool,
}

/// One per state directory. Without a directory nothing is read or written.
pub(crate) struct NetState {
    path: Option<PathBuf>,
    inner: Mutex<Net>,
    /// Bumped on every change a reader of the known sets may see.
    version: AtomicU64,
}

type Registry = Mutex<BTreeMap<PathBuf, Arc<NetState>>>;

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The state of `state_dir`, loaded on first use. The source and the action worker of one service
/// share it; `learning_days` is the first caller's.
pub(crate) fn shared(state_dir: &Path, learning_days: u32) -> Arc<NetState> {
    let mut all = registry().lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(
        all.entry(state_dir.to_owned())
            .or_insert_with(|| Arc::new(NetState::open(Some(state_dir.join(FILE)), learning_days))),
    )
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl NetState {
    /// Loads `path`. A file that does not parse is moved to `<name>.broken` and the set starts empty.
    pub(crate) fn open(path: Option<PathBuf>, learning_days: u32) -> NetState {
        let known = path
            .as_deref()
            .and_then(|path| load(path, learning_days))
            .unwrap_or_else(|| KnownApps::new(learning_days));
        NetState {
            path,
            inner: Mutex::new(Net {
                known,
                apps: BTreeSet::new(),
                dirty: false,
            }),
            version: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Net> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[allow(clippy::unused_self)] // called through the shared handle, like its siblings
    pub(crate) fn now(&self) -> u64 {
        now_secs()
    }

    pub(crate) fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Runs `f` on the known sets; `f` says whether it changed anything that must be written.
    pub(crate) fn with<T>(&self, f: impl FnOnce(&mut KnownApps) -> (T, bool)) -> T {
        let mut net = self.lock();
        let (value, changed) = f(&mut net.known);
        if changed {
            net.dirty = true;
        }
        value
    }

    pub(crate) fn set_apps(&self, apps: BTreeSet<String>) {
        self.lock().apps = apps;
    }

    pub(crate) fn is_dirty(&self) -> bool {
        self.lock().dirty
    }

    /// Writes `apps.json` when something changed; a failure is logged and tried again later.
    pub(crate) fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut net = self.lock();
        if !net.dirty {
            return;
        }
        let Ok(text) = net.known.to_json() else {
            warn("the known destinations are too large to write");
            return;
        };
        let written = path
            .parent()
            .map_or(Ok(()), |dir| create_dir_mode(dir, DIR_MODE))
            .and_then(|()| write_atomic_mode(path, text.as_bytes(), FILE_MODE));
        match written {
            Ok(()) => net.dirty = false,
            Err(e) => warn(&format!("{} not written: {e}", path.display())),
        }
    }

    fn changed(&self) {
        self.lock().dirty = true;
        self.version.fetch_add(1, Ordering::AcqRel);
        self.save();
    }
}

fn load(path: &Path, learning_days: u32) -> Option<KnownApps> {
    let bytes = match read_capped(path, calisto_core::net::known::MAX_STATE_BYTES as u64) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            warn(&format!(
                "{} unreadable ({e}); starting empty",
                path.display()
            ));
            set_aside(path);
            return None;
        }
    };
    match KnownApps::from_json(&String::from_utf8_lossy(&bytes), learning_days) {
        Ok(known) => Some(known),
        Err(e) => {
            warn(&format!(
                "{}: {e}; moved aside, starting empty",
                path.display()
            ));
            set_aside(path);
            None
        }
    }
}

fn set_aside(path: &Path) {
    let mut name = path.as_os_str().to_owned();
    name.push(".broken");
    let _ = std::fs::rename(path, PathBuf::from(name));
}

/// The destination key as `KnownApps` keeps it: the part after `<app>|`.
pub(crate) fn known_key<'a>(app: &str, key: &'a str) -> Option<&'a str> {
    key.strip_prefix(app)?.strip_prefix('|')
}

impl KnownStore for NetState {
    fn knows(&self, app: &str) -> bool {
        self.lock().apps.contains(app)
    }

    fn peek(&self, action: &Action) -> Option<KnownUndo> {
        let net = self.lock();
        match action {
            Action::ConnectionNotify { app, on } => {
                let prev = net.known.notify_choice(app);
                (prev != *on).then(|| KnownUndo::Notify {
                    app: app.clone(),
                    prev,
                    created: !net.known.has_app(app) && on.is_some(),
                })
            }
            Action::DestinationAck { app, keys } => {
                let wanted: Option<Vec<String>> = keys.as_ref().map(|keys| {
                    keys.iter()
                        .filter_map(|key| known_key(app, key).map(str::to_owned))
                        .collect()
                });
                let was_new = net.known.new_keys(app, wanted.as_deref(), self.now());
                (!was_new.is_empty()).then(|| KnownUndo::Ack {
                    app: app.clone(),
                    was_new,
                })
            }
            _ => None,
        }
    }

    fn ack(&self, app: &str, keys: &[String]) {
        self.with(|known| {
            ((), {
                known.ack(app, Some(keys));
                true
            })
        });
        self.changed();
    }

    fn notify(&self, app: &str, on: Option<bool>) {
        self.with(|known| {
            ((), {
                known.set_notify(app, on);
                true
            })
        });
        self.changed();
    }

    fn revert(&self, undo: &KnownUndo) {
        self.with(|known| {
            ((), {
                known.apply_undo(undo);
                true
            })
        });
        self.changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const T0: u64 = 1_800_000_000;

    #[test]
    fn the_state_is_written_private_and_read_back() {
        let tmp = TempDir::new("netstate");
        let path = tmp.path().join("calisto/net/apps.json");
        let state = NetState::open(Some(path.clone()), 0);
        state.with(|known| {
            known.observe("a", "x:443/tcp", T0);
            ((), true)
        });
        state.save();
        let mode = std::fs::metadata(&path).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );
        let back = NetState::open(Some(path), 0);
        assert_eq!(back.with(|known| (known.key_count("a"), false)), 1);
    }

    #[test]
    fn a_broken_file_is_set_aside_and_the_set_starts_empty() {
        let tmp = TempDir::new("netstate");
        let path = tmp.path().join("apps.json");
        std::fs::write(&path, "{not json").unwrap();
        let state = NetState::open(Some(path.clone()), 7);
        assert_eq!(state.with(|known| (known.app_count(), false)), 0);
        assert!(tmp.path().join("apps.json.broken").exists());
        assert!(!path.exists());
    }

    #[test]
    fn without_a_path_nothing_is_written_and_nothing_fails() {
        let state = NetState::open(None, 7);
        state.with(|known| {
            known.observe("a", "k", T0);
            ((), true)
        });
        state.save();
        assert!(state.is_dirty(), "still dirty: there is nowhere to write");
    }

    #[test]
    fn known_keys_lose_their_application_prefix() {
        assert_eq!(
            known_key("flatpak:a", "flatpak:a|x.com:443/tcp"),
            Some("x.com:443/tcp")
        );
        assert_eq!(known_key("flatpak:a", "flatpak:b|x.com:443/tcp"), None);
        assert_eq!(known_key("flatpak:a", "flatpak:ab|x"), None);
    }
}
