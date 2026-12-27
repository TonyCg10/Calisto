//! Calisto session service: area sources, the ordering broker and the session socket.

mod actions;
pub mod appimage;
mod broker;
use calisto_core::child;
mod copy;
mod desktop;
mod follow;
mod log;
mod netrules;
mod netstate;
mod notify;
mod pacman;
mod proc;
mod profiles;
mod relay;
pub mod scan;
mod socket;
pub mod sources;
mod systemd;
#[cfg(test)]
mod testutil;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use calisto_core::Config;
use calisto_proto::Area;

pub use actions::{ActionsBackend, DbusPortalStore, kill_switch_present, user_roots};
pub use broker::{Publisher, TapMessage};
pub use child::{ChildError, ChildSpec, Output, StreamChild, run_child, run_child_output};
pub use desktop::{DesktopEntry, default_data_dirs, desktop_entry, display_name};
pub use pacman::{
    foreign_packages, foreign_versions, installed_packages, package_owners, parse_owner_lines,
    parse_package_list,
};
pub use proc::{app_of_pid, fd_links, own_pids};
pub use socket::{SOCKET_ENV, SocketError, socket_path};
pub use sources::sources;
pub use systemd::DbusUnitManager;

use actions::Lanes;
use broker::Command;
use socket::{BoundSocket, SocketIdentity};

/// What a source gets when the service starts it.
pub struct Context {
    pub config: Config,
    pub publisher: Publisher,
    /// Set when the service stops; a source's loop ends and its children are killed.
    pub shutdown: Arc<AtomicBool>,
    pub state_dir: PathBuf,
    /// The network rule relay: who holds a change, what was undone.
    pub(crate) relay: Arc<relay::Relay>,
}

/// One area's producer: a thread that publishes through `ctx.publisher`.
pub trait Source {
    fn area(&self) -> Area;
    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()>;
    /// The handle the socket routes `scan` and `scan_stop` to; only the `scans` source has one.
    fn scan_jobs(&self) -> Option<scan::jobs::Jobs> {
        None
    }
    /// The `AppImage` jobs the actions and requests go to; only the `appimages` source has them.
    fn appimages(&self) -> Option<Arc<appimage::Hub>> {
        None
    }
}

fn xdg_dir(variable: &str, home_suffix: &str) -> Option<PathBuf> {
    let absolute =
        |value: std::ffi::OsString| Some(PathBuf::from(value)).filter(|p| p.is_absolute());
    std::env::var_os(variable).and_then(absolute).or_else(|| {
        std::env::var_os("HOME")
            .and_then(absolute)
            .map(|home| home.join(home_suffix))
    })
}

/// `$XDG_CONFIG_HOME/calisto/config.toml`.
#[must_use]
pub fn config_path() -> Option<PathBuf> {
    xdg_dir("XDG_CONFIG_HOME", ".config").map(|dir| dir.join("calisto/config.toml"))
}

/// `$XDG_STATE_HOME/calisto`: the only directory F1 writes besides the socket.
#[must_use]
pub fn state_dir() -> Option<PathBuf> {
    xdg_dir("XDG_STATE_HOME", ".local/state").map(|dir| dir.join("calisto"))
}

/// The running service: socket, accept loop, broker and the sources' threads.
/// Dropping it stops them and removes the socket it made.
pub struct Service {
    path: PathBuf,
    tx: Sender<Command>,
    running: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    identity: SocketIdentity,
    accept: Option<JoinHandle<()>>,
    broker: Option<JoinHandle<()>>,
    relay: Arc<relay::Relay>,
}

impl Service {
    /// Binds `path`, starts the broker and every source. An area without a source is
    /// reported `unavailable`; the others stay `starting` until their source publishes.
    ///
    /// # Errors
    /// The socket path is taken by a file or a live service, or the filesystem fails.
    pub fn start(
        path: &Path,
        sources: Vec<Box<dyn Source>>,
        config: &Config,
        state_dir: &Path,
    ) -> Result<Service, SocketError> {
        Service::start_with(path, sources, config, state_dir, None)
    }

    /// Like `start`, with the backend that serves `act` and `undo`. Without one they answer
    /// `refused`/`disabled` and `hello` does not offer actions.
    ///
    /// # Errors
    /// The socket path is taken by a file or a live service, or the filesystem fails.
    pub fn start_with(
        path: &Path,
        sources: Vec<Box<dyn Source>>,
        config: &Config,
        state_dir: &Path,
        backend: Option<ActionsBackend>,
    ) -> Result<Service, SocketError> {
        let relay = Arc::new(relay::Relay::system(sources::calistod::socket_path()));
        Service::start_with_relay(path, sources, config, state_dir, backend, relay)
    }

    pub(crate) fn start_with_relay(
        path: &Path,
        sources: Vec<Box<dyn Source>>,
        config: &Config,
        state_dir: &Path,
        backend: Option<ActionsBackend>,
        relay: Arc<relay::Relay>,
    ) -> Result<Service, SocketError> {
        let manage = backend.as_ref().and_then(ActionsBackend::offered);
        let BoundSocket { listener, identity } = socket::bind(path)?;
        let (tx, rx) = mpsc::channel();
        let broker = thread::Builder::new()
            .name("calisto-broker".to_owned())
            .spawn(move || broker::run(&rx, manage))
            .map_err(|source| SocketError::Io {
                path: path.to_owned(),
                action: "start the broker for",
                source,
            })?;
        let publisher = Publisher::new(tx.clone());
        let (apply, apply_rx) = mpsc::channel();
        let (dry, dry_rx) = mpsc::channel();
        let appimages = sources.iter().find_map(|source| source.appimages());
        let handed = backend.as_ref().and_then(ActionsBackend::handed);
        let backend = backend.map(|mut backend| {
            backend.appimages.clone_from(&appimages);
            Arc::new(backend)
        });
        actions::spawn(apply_rx, backend.clone(), publisher.clone());
        actions::spawn_dry(dry_rx, backend);
        let lanes = Lanes {
            apply,
            dry,
            appimages,
            handed,
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let mut covered = Vec::new();
        let mut scans = None;
        for source in sources {
            covered.push(source.area());
            scans = scans.or_else(|| source.scan_jobs());
            // Sources end with the process; the shutdown flag is their cue, not a join.
            drop(source.spawn(Context {
                config: config.clone(),
                publisher: publisher.clone(),
                shutdown: Arc::clone(&shutdown),
                state_dir: state_dir.to_owned(),
                relay: Arc::clone(&relay),
            }));
        }
        for area in Area::ALL.into_iter().filter(|area| !covered.contains(area)) {
            publisher.unavailable(area, "no source for this area");
        }
        let running = Arc::new(AtomicBool::new(true));
        let accept = thread::Builder::new()
            .name("calisto-accept".to_owned())
            .spawn({
                let (tx, running, relay) = (tx.clone(), Arc::clone(&running), Arc::clone(&relay));
                move || {
                    socket::accept_loop(&listener, &tx, &lanes, &relay, scans.as_ref(), &running);
                }
            });
        Ok(Service {
            path: path.to_owned(),
            tx,
            running,
            shutdown,
            identity,
            accept: accept.ok(),
            broker: Some(broker),
            relay,
        })
    }

    /// Starts the listener of the `Mantener` action of unconfirmed-block notices on the session
    /// bus. Apart from `start_with`, so tests never touch a bus.
    pub fn watch_notice_actions(&self) {
        notify::spawn_keep_listener(Arc::clone(&self.relay));
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn publisher(&self) -> Publisher {
        Publisher::new(self.tx.clone())
    }

    /// Live subscribers, as the broker counts them.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        let (reply, wait) = mpsc::channel();
        if self.tx.send(Command::Count { reply }).is_err() {
            return 0;
        }
        wait.recv_timeout(Duration::from_secs(5)).unwrap_or(0)
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.running.store(false, Ordering::Release);
        if let Some(handle) = self.accept.take() {
            let _ = handle.join();
        }
        let _ = self.tx.send(Command::Shutdown);
        if let Some(handle) = self.broker.take() {
            let _ = handle.join();
        }
        if SocketIdentity::read(&self.path).ok() == Some(self.identity) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
