//! The action worker: `act` and `undo` one at a time, the D-Bus permission store, and the refresh after a change.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use calisto_core::appimage::AppimageTrees;
use calisto_core::aur::LogEvent;
use calisto_core::{
    AurStore, Config, IdState, KnownStore, PortalStore, ProfilePlanner, Roots, ScanRoots, Stored,
    UnitManager, read_state, rfc3339, run_actions, undo_journal,
};
use calisto_proto::{
    Action, ActionResult, DriftItem, Effect, ErrorCode, Message, PendingReview, ProtocolError,
    Reason, Request, ResultStatus,
};
use zbus::blocking::Connection;

use crate::appimage::{Hub, Trees};
use crate::broker::Publisher;
use crate::log::warn;
use crate::netstate::{self, NetState};
use crate::profiles::handed::{self, DocumentPortal, Documents};
use crate::profiles::{ProfileEnv, SessionPlanner, find_folders};
use crate::sources::aur_pending::{SessionAur, approve_log, aur_dir};
use crate::sources::flatpak::Layout;
use crate::sources::flatpak_apps::collect_flatpak_items;
use crate::sources::portal;
use crate::systemd::DbusUnitManager;

/// The kill switch: its existence turns Calisto off.
pub(crate) const KILL_SWITCH: &str = "/etc/calisto/disabled";

/// An `act` or `undo` waiting for the worker, and where its answer goes.
pub(crate) struct Job {
    pub(crate) request: Request,
    pub(crate) reply: Sender<Message>,
    /// The requester's process from `SO_PEERCRED`; its unit and its ancestors' are protected.
    pub(crate) peer: Option<u32>,
}

/// Where the accept loop sends a job: the one worker that changes things, or the read-only path.
#[derive(Clone)]
pub(crate) struct Lanes {
    pub(crate) apply: Sender<Job>,
    pub(crate) dry: Sender<Job>,
    /// `appimage_inspect` and `appimage_check` are answered on the connection's thread.
    pub(crate) appimages: Option<Arc<Hub>>,
    /// `handed` is answered there too, so a silent portal never holds the apply lane.
    pub(crate) handed: Option<(ProfileEnv, Documents)>,
}

/// The user's Flatpak directories and Calisto's state under `state_dir`. `None` without a data
/// directory: a relative override path must never be built.
#[must_use]
pub fn user_roots(state_dir: &Path, enabled: bool) -> Option<Roots> {
    let layout = Layout::discover();
    if layout.overrides.as_os_str().is_empty() {
        return None;
    }
    Some(Roots {
        overrides: layout.overrides,
        installations: layout.installations,
        journal: state_dir.join("journal"),
        drift_state: state_dir.join("drift.json"),
        scan: scan_roots(state_dir),
        enabled,
    })
}

/// The antivirus directories: the quarantine under the data home, the lists beside the scan state.
/// Without `HOME` or a data home the paths stay empty and the antivirus actions are refused.
fn scan_roots(state_dir: &Path) -> ScanRoots {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute());
    let data = crate::xdg_dir("XDG_DATA_HOME", ".local/share");
    match (home, data) {
        (Some(home), Some(data)) => ScanRoots {
            home,
            quarantine: data.join("calisto/quarantine"),
            allow: state_dir.join("scan/allow.json"),
            paths: state_dir.join("scan/paths.json"),
        },
        _ => ScanRoots::default(),
    }
}

/// What the worker acts on: the directories, the permission store and the switches.
pub struct ActionsBackend {
    roots: Roots,
    portal: Arc<dyn PortalStore + Send + Sync>,
    kill_switch: PathBuf,
    /// Where the v8 profile actions and `profile_find` work; without it they are refused.
    profiles: Option<ProfileEnv>,
    /// The document portal, for `handed` and `handed_withdraw`; they also need `profiles`.
    documents: Option<Documents>,
    units: Option<DbusUnitManager>,
    /// The `AppImage` jobs: `appimage_*` actions, and the trees an undo rebuilds. Set by the service.
    pub(crate) appimages: Option<Arc<Hub>>,
}

impl ActionsBackend {
    /// The user's Flatpak directories and the session bus. `None` without a data directory: a relative
    /// override path must never be built.
    #[must_use]
    pub fn discover(config: &Config, state_dir: &Path) -> Option<ActionsBackend> {
        let mut backend = ActionsBackend::new(
            user_roots(state_dir, config.actions.enabled)?,
            Arc::new(DbusPortalStore::default()),
            PathBuf::from(KILL_SWITCH),
        )
        .with_units(DbusUnitManager::new(config.protected.units.clone()));
        backend.profiles = ProfileEnv::discover();
        backend.documents = Documents::start(DocumentPortal::default(), handed::PORTAL_DEADLINE);
        Some(backend)
    }

    #[must_use]
    pub fn new(
        roots: Roots,
        portal: Arc<dyn PortalStore + Send + Sync>,
        kill_switch: PathBuf,
    ) -> ActionsBackend {
        ActionsBackend {
            roots,
            portal,
            kill_switch,
            profiles: None,
            documents: None,
            units: None,
            appimages: None,
        }
    }

    /// The systemd managers unit actions call. Without them the unit kinds are refused.
    #[must_use]
    pub fn with_units(mut self, units: DbusUnitManager) -> ActionsBackend {
        self.units = Some(units);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_profiles(mut self, env: ProfileEnv) -> ActionsBackend {
        self.profiles = Some(env);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_documents(mut self, documents: Documents) -> ActionsBackend {
        self.documents = Some(documents);
        self
    }

    /// What `handed` and `handed_withdraw` work on.
    pub(crate) fn handed(&self) -> Option<(ProfileEnv, Documents)> {
        Some((self.profiles.clone()?, self.documents.clone()?))
    }

    /// The kill switch path when the configuration offers actions.
    pub(crate) fn offered(&self) -> Option<PathBuf> {
        self.roots.enabled.then(|| self.kill_switch.clone())
    }
}

/// The permission store over the session bus; the connection is made on first use and dropped on error.
#[derive(Default)]
pub struct DbusPortalStore {
    connection: Mutex<Option<Connection>>,
}

impl DbusPortalStore {
    /// A store over a given connection (a private bus in tests).
    #[must_use]
    pub fn with_connection(connection: Connection) -> DbusPortalStore {
        DbusPortalStore {
            connection: Mutex::new(Some(connection)),
        }
    }

    fn with<T>(
        &self,
        call: impl FnOnce(&Connection) -> Result<T, zbus::Error>,
    ) -> Result<T, Reason> {
        let mut guard = self.connection.lock().map_err(|_| Reason::Bus)?;
        if guard.is_none() {
            *guard = portal::session_bus();
        }
        let connection = guard.as_ref().ok_or(Reason::Bus)?;
        call(connection).map_err(|_| {
            *guard = None;
            Reason::Bus
        })
    }
}

/// An id or table the store does not have is empty, and deleting it is already done.
fn missing_is_fine<T: Default>(result: Result<T, zbus::Error>) -> Result<T, zbus::Error> {
    match result {
        Err(error) if portal::is_not_found(&error) => Ok(T::default()),
        other => other,
    }
}

impl PortalStore for DbusPortalStore {
    fn lookup(&self, table: &str, id: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
        self.with(|c| missing_is_fine(portal::lookup(c, table, id)))
            .map(|map| map.into_iter().collect())
    }

    fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason> {
        self.with(|c| portal::set_permission(c, table, id, app, value))
    }

    fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason> {
        self.with(|c| missing_is_fine(portal::delete_permission(c, table, id, app)))
    }

    fn id_state(&self, table: &str, id: &str) -> Result<Option<IdState>, Reason> {
        self.with(|c| missing_is_fine(portal::lookup_whole(c, table, id).map(Some)))
            .map(|found| {
                found.map(|(grants, data)| IdState {
                    grants: grants.into_iter().collect(),
                    data,
                })
            })
    }

    fn put(&self, table: &str, id: &str, state: &IdState) -> Result<(), Reason> {
        self.with(|c| portal::set_whole(c, table, id, &state.grants, &state.data))
    }
}

/// The permission store plus what only this service has: the known destinations and the AUR record
/// of its state directory, systemd and the planner of the profile actions.
struct WithKnown<'a> {
    portal: &'a dyn PortalStore,
    known: Option<&'a NetState>,
    aur: Option<&'a SessionAur>,
    units: Option<&'a dyn UnitManager>,
    profiles: Option<&'a dyn ProfilePlanner>,
    appimages: Option<&'a dyn AppimageTrees>,
}

impl PortalStore for WithKnown<'_> {
    fn known(&self) -> Option<&dyn KnownStore> {
        self.known.map(|known| known as &dyn KnownStore)
    }

    fn profiles(&self) -> Option<&dyn ProfilePlanner> {
        self.profiles
    }

    fn aur(&self) -> Option<&dyn AurStore> {
        self.aur.map(|aur| aur as &dyn AurStore)
    }

    fn units(&self) -> Option<&dyn UnitManager> {
        self.units
    }

    fn appimages(&self) -> Option<&dyn AppimageTrees> {
        self.appimages
    }

    fn id_state(&self, table: &str, id: &str) -> Result<Option<IdState>, Reason> {
        self.portal.id_state(table, id)
    }

    fn put(&self, table: &str, id: &str, state: &IdState) -> Result<(), Reason> {
        self.portal.put(table, id, state)
    }

    fn lookup(&self, table: &str, id: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
        self.portal.lookup(table, id)
    }

    fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason> {
        self.portal.set(table, id, app, value)
    }

    fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason> {
        self.portal.delete(table, id, app)
    }
}

/// Is the kill switch there? Only a missing file means it is not: a path that cannot be read
/// (a permission, a file where a directory should be) keeps Calisto off.
#[must_use]
pub fn kill_switch_present(path: &std::path::Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

fn disabled() -> ActionResult {
    ActionResult::failure(ResultStatus::Refused, Reason::Disabled, false)
}

/// The configuration and the kill switch, as they stand now.
fn live_roots(backend: &ActionsBackend) -> Roots {
    let mut roots = backend.roots.clone();
    roots.enabled &= !kill_switch_present(&backend.kill_switch);
    roots
}

/// `handed_withdraw` goes its own way: it asks the portal, and its answer may be an `error`. It is
/// the only action of its batch; in a longer one the core refuses it.
fn withdrawal(backend: Option<&ActionsBackend>, request: &Request) -> Option<Message> {
    let Request::Act { dry_run, actions } = request else {
        return None;
    };
    let [action @ Action::HandedWithdraw { .. }] = actions.as_slice() else {
        return None;
    };
    let backend = backend?;
    let (Some(env), Some(documents)) = (&backend.profiles, &backend.documents) else {
        return Some(Message::Error(ProtocolError::new(
            ErrorCode::Unavailable,
            "profiles are not available",
        )));
    };
    Some(handed::withdraw(
        env,
        documents,
        &live_roots(backend),
        action,
        *dry_run,
        &rfc3339(SystemTime::now()),
    ))
}

fn handle(backend: &ActionsBackend, request: &Request, peer: Option<u32>) -> ActionResult {
    let roots = live_roots(backend);
    let now = rfc3339(SystemTime::now());
    // The known destinations and the AUR record live beside the journal, in the state directory.
    let state = roots.journal.parent();
    let known = state.map(|dir| netstate::shared(dir, Config::default().connections.learning_days));
    let aur = state.map(SessionAur::new);
    let units = backend.units.as_ref().map(|units| units.with_peer(peer));
    let planner = backend.profiles.as_ref().map(|env| SessionPlanner { env });
    let hub = backend.appimages.as_ref();
    if let Request::Act { dry_run, actions } = request
        && actions.iter().any(is_appimage)
    {
        // Their own path, one at a time: they are not planned with the other actions.
        let refuse = |reason| ActionResult::failure(ResultStatus::Refused, reason, *dry_run);
        return match (hub, actions.as_slice()) {
            (Some(hub), [action]) => {
                if !roots.enabled && !dry_run {
                    refuse(Reason::Disabled)
                } else {
                    hub.act(action, *dry_run)
                }
            }
            (None, _) => refuse(Reason::Disabled),
            _ => refuse(Reason::InvalidTarget),
        };
    }
    let running = |name: &str| hub.is_some_and(|hub| hub.running(name));
    let trees = hub.map(|hub| Trees {
        env: &hub.env,
        running: &running,
    });
    let store = WithKnown {
        portal: backend.portal.as_ref(),
        known: known.as_deref(),
        aur: aur.as_ref(),
        units: units.as_ref().map(|units| units as &dyn UnitManager),
        profiles: planner.as_ref().map(|p| p as &dyn ProfilePlanner),
        appimages: trees.as_ref().map(|trees| trees as &dyn AppimageTrees),
    };
    let portal: &dyn PortalStore = &store;
    match request {
        Request::Act { dry_run, actions } => {
            // What the log says depends on the review as it was before the change took it away.
            let reviews = aur.as_ref().map(|aur| aur_reviews(aur, actions));
            let result = run_actions(actions, *dry_run, &roots, portal, &now);
            if let (Some(aur), Some(reviews)) = (&aur, reviews)
                && result.status == ResultStatus::Applied
                && !result.dry_run
            {
                log_aur(aur, actions, &reviews, &result);
            }
            result
        }
        Request::Undo { id } => undo_journal(id, &roots, portal, &now),
        _ => disabled(),
    }
}

fn is_appimage(action: &Action) -> bool {
    matches!(
        action,
        Action::AppimageInstall { .. }
            | Action::AppimageUpdate { .. }
            | Action::AppimageRollback { .. }
            | Action::AppimageRemove { .. }
            | Action::AppimageKeyAccept { .. }
            | Action::AppimageKeyReject { .. }
            | Action::AppimageCancel { .. }
            | Action::AppimageDismiss { .. }
    )
}

/// The pending review of each package base an `aur_approve` or `aur_reject` names.
fn aur_reviews(aur: &SessionAur, actions: &[Action]) -> Vec<PendingReview> {
    actions
        .iter()
        .filter_map(|action| match action {
            Action::AurApprove { pkgbase, .. } | Action::AurReject { pkgbase, .. } => {
                aur.pending(pkgbase)
            }
            _ => None,
        })
        .collect()
}

/// An applied approval or rejection goes into `calisto aur log` with its origin, the window.
fn log_aur(aur: &SessionAur, actions: &[Action], reviews: &[PendingReview], result: &ActionResult) {
    let now = SystemTime::now();
    for action in actions {
        let (Action::AurApprove { pkgbase, .. } | Action::AurReject { pkgbase, .. }) = action
        else {
            continue;
        };
        let Some(review) = reviews.iter().find(|r| r.pkgbase == *pkgbase) else {
            continue;
        };
        let applied = result.effects.iter().any(
            |e| matches!(e, Effect::AurPending { pkgbase: p } | Effect::AurApproval { pkgbase: p, .. } if p == pkgbase),
        );
        if !applied {
            continue;
        }
        let (event, detail) = if matches!(action, Action::AurApprove { .. }) {
            approve_log(review)
        } else {
            (LogEvent::Declined, String::new())
        };
        aur.log("ventana", pkgbase, &review.version, event, &detail, now);
    }
}

/// Publishes what a change can have moved, without waiting for the sources' own polls.
fn refresh(backend: &ActionsBackend, publisher: &Publisher) {
    let roots = &backend.roots;
    publisher.publish(&collect_flatpak_items(
        &roots.installations,
        &roots.overrides,
    ));
    publisher.publish(&calisto_core::list_journal(roots));
    if roots.scan.ready() {
        publisher.publish(&crate::sources::quarantine::area_items(roots));
    }
    if let Some(state) = roots.journal.parent()
        && let Ok(pending) = calisto_aur::list_pending(&aur_dir(state))
    {
        publisher.publish(&pending);
    }
    if let Stored::Found(drift) = read_state::<Vec<DriftItem>>(&roots.drift_state) {
        publisher.publish(&drift);
    }
}

/// The answer to `profile_find`: a read, so it needs neither the kill switch nor a change.
fn find_message(backend: Option<&ActionsBackend>, name: &str) -> Message {
    let error = |code, text: &str| Message::Error(ProtocolError::new(code, text));
    let Some(env) = backend.and_then(|b| b.profiles.as_ref()) else {
        return error(ErrorCode::Unavailable, "profiles are not available");
    };
    match find_folders(env, name) {
        Some(folders) => Message::FoundFolders { folders },
        None => error(
            ErrorCode::InvalidRequest,
            "no profile or candidate has that name",
        ),
    }
}

fn run(rx: &Receiver<Job>, backend: Option<&ActionsBackend>, publisher: &Publisher) {
    while let Ok(job) = rx.recv() {
        let message = if let Request::ProfileFind { name } = &job.request {
            find_message(backend, name)
        } else if let Some(message) = withdrawal(backend, &job.request) {
            // A withdrawal that reached the portal left a record.
            if let Some(backend) = backend
                && matches!(&message, Message::Result(result) if !result.dry_run)
            {
                publisher.publish(&calisto_core::list_journal(&backend.roots));
            }
            message
        } else {
            let result = match backend {
                Some(backend) => {
                    let result = handle(backend, &job.request, job.peer);
                    if result.status == ResultStatus::Applied && !result.dry_run {
                        refresh(backend, publisher);
                    }
                    result
                }
                None => disabled(),
            };
            Message::Result(result)
        };
        let _ = job.reply.send(message);
    }
}

/// One thread, one change at a time. It ends when every sender is gone.
pub(crate) fn spawn(
    rx: Receiver<Job>,
    backend: Option<Arc<ActionsBackend>>,
    publisher: Publisher,
) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name("calisto-actions".to_owned())
        .spawn(move || run(&rx, backend.as_deref(), &publisher))
        .map_err(|e| warn(&format!("cannot start the action worker: {e}")))
        .ok()
}

/// The read-only path: dry runs, planned from the live state, never behind an apply that waits on
/// a prompt. They take no journal lock and change nothing, so they need no order.
pub(crate) fn spawn_dry(
    rx: Receiver<Job>,
    backend: Option<Arc<ActionsBackend>>,
) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name("calisto-dry-runs".to_owned())
        .spawn(move || {
            while let Ok(job) = rx.recv() {
                let message =
                    withdrawal(backend.as_deref(), &job.request).unwrap_or_else(|| {
                        Message::Result(backend.as_deref().map_or_else(disabled, |backend| {
                            handle(backend, &job.request, job.peer)
                        }))
                    });
                let _ = job.reply.send(message);
            }
        })
        .map_err(|e| warn(&format!("cannot start the dry-run worker: {e}")))
        .ok()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::unix::net::UnixStream;
    use std::sync::Mutex as StdMutex;

    use std::io::BufReader;

    use calisto_proto::{
        Action, Area, EntryState, ErrorCode, FlatpakItem, JournalItem, Mode, Permission,
    };

    use super::*;
    use crate::Service;
    use crate::sources::ScriptedSource;
    use crate::testutil::{TempDir, ask_at, connect, read_message, send_at};

    type Grants = HashMap<(String, String), HashMap<String, Vec<String>>>;

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.portal.Error")]
    enum PortalError {
        #[zbus(error)]
        ZBus(zbus::Error),
        NotFound(String),
    }

    type IdData = HashMap<(String, String), zbus::zvariant::OwnedValue>;

    /// A permission store served on a private peer connection, never on a real bus.
    struct FakeStore(Arc<StdMutex<Grants>>, StdMutex<IdData>);

    #[allow(clippy::needless_pass_by_value)]
    #[zbus::interface(name = "org.freedesktop.impl.portal.PermissionStore")]
    impl FakeStore {
        fn lookup(
            &self,
            table: String,
            id: String,
        ) -> Result<(HashMap<String, Vec<String>>, zbus::zvariant::OwnedValue), PortalError>
        {
            let grants = self
                .0
                .lock()
                .map_err(|_| PortalError::NotFound("lock".into()))?;
            let found = grants
                .get(&(table.clone(), id.clone()))
                .cloned()
                .ok_or_else(|| PortalError::NotFound("no such id".into()))?;
            let stored = self
                .1
                .lock()
                .map_err(|_| PortalError::NotFound("lock".into()))?;
            let data = match stored.get(&(table, id)) {
                Some(data) => data.try_clone(),
                None => zbus::zvariant::OwnedValue::try_from(zbus::zvariant::Value::from(0u8)),
            }
            .map_err(|e| PortalError::ZBus(e.into()))?;
            Ok((found, data))
        }

        fn set(
            &self,
            table: String,
            create: bool,
            id: String,
            app_permissions: HashMap<String, Vec<String>>,
            data: zbus::zvariant::OwnedValue,
        ) -> zbus::fdo::Result<()> {
            let _ = create;
            let failed = |_| zbus::fdo::Error::Failed("lock".into());
            let key = (table, id);
            self.0
                .lock()
                .map_err(failed)?
                .insert(key.clone(), app_permissions);
            self.1
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("lock".into()))?
                .insert(key, data);
            Ok(())
        }

        fn set_permission(
            &self,
            table: String,
            create: bool,
            id: String,
            app: String,
            permissions: Vec<String>,
        ) -> zbus::fdo::Result<()> {
            let _ = create;
            let mut grants = self
                .0
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("lock".into()))?;
            grants
                .entry((table, id))
                .or_default()
                .insert(app, permissions);
            Ok(())
        }

        fn delete_permission(
            &self,
            table: String,
            id: String,
            app: String,
        ) -> zbus::fdo::Result<()> {
            let mut grants = self
                .0
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("lock".into()))?;
            if let Some(apps) = grants.get_mut(&(table, id)) {
                apps.remove(&app);
            }
            Ok(())
        }

        fn delete(&self, table: String, id: String) -> zbus::fdo::Result<()> {
            let mut grants = self
                .0
                .lock()
                .map_err(|_| zbus::fdo::Error::Failed("lock".into()))?;
            let key = (table, id);
            grants.remove(&key);
            if let Ok(mut data) = self.1.lock() {
                data.remove(&key);
            }
            Ok(())
        }
    }

    fn private_peer() -> (Connection, Connection, Arc<StdMutex<Grants>>) {
        let grants = Arc::new(StdMutex::new(Grants::new()));
        let (a, b) = UnixStream::pair().expect("pair");
        let guid = zbus::Guid::generate();
        let shared = Arc::clone(&grants);
        let server = thread::spawn(move || {
            zbus::blocking::connection::Builder::unix_stream(b)
                .server(guid)
                .expect("guid")
                .p2p()
                .serve_at(
                    "/org/freedesktop/impl/portal/PermissionStore",
                    FakeStore(shared, StdMutex::new(IdData::new())),
                )
                .expect("serve")
                .build()
                .expect("server")
        });
        let client = zbus::blocking::connection::Builder::unix_stream(a)
            .p2p()
            .build()
            .expect("client");
        (client, server.join().expect("server thread"), grants)
    }

    #[test]
    fn the_store_sets_reads_and_deletes_over_a_private_peer() {
        let (client, _server, grants) = private_peer();
        let store = DbusPortalStore::with_connection(client);
        let value = vec!["yes".to_owned()];
        store
            .set("devices", "camera", "com.example.Chat", &value)
            .expect("set");
        assert_eq!(
            store.lookup("devices", "camera").expect("lookup")["com.example.Chat"],
            value
        );
        store
            .delete("devices", "camera", "com.example.Chat")
            .expect("delete");
        assert!(grants.lock().expect("lock")[&("devices".into(), "camera".into())].is_empty());
        store.delete("devices", "camera", "").expect("delete id");
        assert!(
            store
                .lookup("devices", "camera")
                .expect("lookup")
                .is_empty()
        );
    }

    #[test]
    fn a_whole_id_comes_back_with_the_data_the_store_held() {
        use zbus::zvariant::{OwnedValue, Value};
        let (client, _server, _grants) = private_peer();
        let host: HashMap<String, Vec<String>> = [(String::new(), vec!["yes".to_owned()])].into();
        // The shape the wlroots portal keeps for a restore token.
        let restore: HashMap<String, Value<'_>> =
            [("output_name".to_owned(), "HDMI-A-1".into())].into();
        let data = Value::from(("wlroots", 1u32, Value::from(restore)));
        client
            .call_method(
                None::<&str>,
                "/org/freedesktop/impl/portal/PermissionStore",
                Some("org.freedesktop.impl.portal.PermissionStore"),
                "Set",
                &("screencast", true, "token", &host, &data),
            )
            .expect("seed");
        let read = |c: &Connection| {
            c.call_method(
                None::<&str>,
                "/org/freedesktop/impl/portal/PermissionStore",
                Some("org.freedesktop.impl.portal.PermissionStore"),
                "Lookup",
                &("screencast", "token"),
            )
            .and_then(|reply| {
                reply
                    .body()
                    .deserialize::<(HashMap<String, Vec<String>>, OwnedValue)>()
            })
        };
        let before = read(&client).expect("lookup");
        let store = DbusPortalStore::with_connection(client.clone());
        let state = store
            .id_state("screencast", "token")
            .expect("state")
            .expect("present");
        assert_eq!(state.grants[""], ["yes"]);
        assert!(!state.data.is_empty());
        store.delete("screencast", "token", "").expect("delete");
        assert_eq!(store.id_state("screencast", "token"), Ok(None));
        store.put("screencast", "token", &state).expect("put");
        let after = read(&client).expect("lookup");
        assert_eq!(after.0, before.0);
        assert_eq!(after.1, before.1);
        assert_eq!(*after.1, data);
    }

    struct MapPortal(StdMutex<Grants>);

    impl PortalStore for MapPortal {
        fn lookup(&self, table: &str, id: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
            let grants = self.0.lock().map_err(|_| Reason::Bus)?;
            Ok(grants
                .get(&(table.to_owned(), id.to_owned()))
                .map(|apps| apps.clone().into_iter().collect())
                .unwrap_or_default())
        }

        fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason> {
            let mut grants = self.0.lock().map_err(|_| Reason::Bus)?;
            grants
                .entry((table.to_owned(), id.to_owned()))
                .or_default()
                .insert(app.to_owned(), value.to_vec());
            Ok(())
        }

        fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason> {
            let mut grants = self.0.lock().map_err(|_| Reason::Bus)?;
            if app.is_empty() {
                grants.remove(&(table.to_owned(), id.to_owned()));
            } else if let Some(apps) = grants.get_mut(&(table.to_owned(), id.to_owned())) {
                apps.remove(app);
            }
            Ok(())
        }
    }

    fn service(tmp: &TempDir, kill: &str) -> Service {
        let state = tmp.path().join("state");
        let backend = ActionsBackend::new(
            Roots {
                overrides: tmp.path().join("overrides"),
                installations: Vec::new(),
                journal: state.join("journal"),
                drift_state: state.join("drift.json"),
                scan: calisto_core::ScanRoots::default(),
                enabled: true,
            },
            Arc::new(MapPortal(StdMutex::new(Grants::new()))),
            tmp.path().join(kill),
        );
        let idle = |area| {
            ScriptedSource::boxed(area, |ctx| {
                ctx.publisher.publish::<FlatpakItem>(&[]);
                ctx.publisher.publish::<JournalItem>(&[]);
            })
        };
        Service::start_with(
            &tmp.path().join("s.sock"),
            vec![idle(Area::Flatpak), idle(Area::Journal)],
            &Config::default(),
            &state,
            Some(backend),
        )
        .expect("service")
    }

    fn grant_home() -> Request {
        Request::Act {
            dry_run: false,
            actions: vec![Action::FlatpakEntry {
                app: "com.example.Chat".to_owned(),
                permission: Permission::Filesystems,
                entry: "home".to_owned(),
                mode: None,
                state: EntryState::Grant,
            }],
        }
    }

    #[test]
    fn v2_hello_offers_actions_and_v1_hello_does_not() {
        let tmp = TempDir::new("v2-hello");
        let service = service(&tmp, "no-kill");
        let Message::Hello(v2) = ask_at(&service, 2, Request::Hello) else {
            panic!("hello")
        };
        assert_eq!(v2.mode, Mode::Manage);
        assert_eq!(v2.actions.len(), 7);
        assert!(v2.areas.contains_key(&Area::Flatpak) && v2.areas.contains_key(&Area::Journal));
        let Message::Hello(v1) = ask_at(&service, 1, Request::Hello) else {
            panic!("hello")
        };
        assert_eq!(v1.mode, Mode::Observe);
        assert!(v1.actions.is_empty());
        assert!(!v1.areas.contains_key(&Area::Flatpak) && !v1.areas.contains_key(&Area::Journal));
    }

    #[test]
    fn v2_a_v1_peer_gets_invalid_request_for_act() {
        let tmp = TempDir::new("v2-v1act");
        let service = service(&tmp, "no-kill");
        let Message::Error(error) = ask_at(&service, 1, grant_home()) else {
            panic!("error")
        };
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        assert!(!tmp.path().join("overrides").exists());
    }

    #[test]
    fn v2_a_peer_acts_and_hears_the_flatpak_and_journal_changes() {
        let tmp = TempDir::new("v2-act");
        let service = service(&tmp, "no-kill");
        // Until its first reading an area answers a subscription with `unavailable`.
        let begun = std::time::Instant::now();
        loop {
            let Message::Hello(hello) = ask_at(&service, 2, Request::Hello) else {
                panic!("hello")
            };
            let ready = |area| matches!(hello.areas[&area].state, calisto_proto::AreaState::Ready);
            if ready(Area::Flatpak) && ready(Area::Journal) {
                break;
            }
            assert!(begun.elapsed().as_secs() < 10, "{:?}", hello.areas);
            thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut watcher = connect(&service);
        send_at(
            &mut watcher,
            2,
            Request::Subscribe {
                areas: vec![Area::Flatpak, Area::Journal],
                app: None,
            },
        );
        let mut reader = BufReader::new(watcher);
        for _ in 0..2 {
            let first = read_message(&mut reader);
            assert!(matches!(first, Some(Message::Snapshot { .. })), "{first:?}");
        }
        let Message::Result(result) = ask_at(&service, 2, grant_home()) else {
            panic!("result")
        };
        assert_eq!(result.status, ResultStatus::Applied);
        assert!(result.undo_id.is_some());
        let mut heard = Vec::new();
        while heard.len() < 2 {
            match read_message(&mut reader) {
                Some(Message::Changes { area, .. }) => heard.push(area),
                other => panic!("unexpected {other:?}"),
            }
        }
        heard.sort();
        assert_eq!(heard, [Area::Flatpak, Area::Journal]);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("overrides/com.example.Chat")).expect("file"),
            "[Context]\nfilesystems=home;\n"
        );
    }

    #[test]
    fn only_a_missing_path_means_no_kill_switch() {
        let tmp = TempDir::new("kill-present");
        let file = tmp.path().join("switch");
        assert!(!kill_switch_present(&file));
        std::fs::write(&file, b"").expect("file");
        assert!(kill_switch_present(&file));
        // A path that cannot be read as missing keeps Calisto off.
        assert!(kill_switch_present(&file.join("below")));
    }

    #[test]
    fn v2_the_kill_switch_refuses_actions() {
        let tmp = TempDir::new("v2-kill");
        std::fs::write(tmp.path().join("kill"), b"").expect("kill switch");
        let service = service(&tmp, "kill");
        let Message::Hello(hello) = ask_at(&service, 2, Request::Hello) else {
            panic!("hello")
        };
        assert_eq!(hello.mode, Mode::Disabled);
        assert!(hello.actions.is_empty());
        let Message::Result(result) = ask_at(&service, 2, grant_home()) else {
            panic!("result")
        };
        assert_eq!(result.status, ResultStatus::Refused);
        assert_eq!(result.reason, Some(Reason::Disabled));
        assert!(!tmp.path().join("overrides").exists());
    }

    fn unit_service(tmp: &TempDir, state: &Arc<crate::systemd::fake::State>) -> Service {
        use crate::systemd::fake;
        let units = DbusUnitManager::from_buses(fake::bus(state), fake::missing_bus(), Vec::new());
        let dir = tmp.path().join("state");
        let backend = ActionsBackend::new(
            Roots {
                overrides: tmp.path().join("overrides"),
                installations: Vec::new(),
                journal: dir.join("journal"),
                drift_state: dir.join("drift.json"),
                scan: calisto_core::ScanRoots::default(),
                enabled: true,
            },
            Arc::new(MapPortal(StdMutex::new(Grants::new()))),
            tmp.path().join("no-kill"),
        )
        .with_units(units);
        Service::start_with(
            &tmp.path().join("s.sock"),
            Vec::new(),
            &Config::default(),
            &dir,
            Some(backend),
        )
        .expect("service")
    }

    fn disable_avahi(dry_run: bool) -> Request {
        Request::Act {
            dry_run,
            actions: vec![Action::UnitDisable {
                scope: calisto_proto::Scope::System,
                unit: "avahi-daemon.service".to_owned(),
            }],
        }
    }

    /// A service whose actions reach a quarantine under `tmp`, with one file already quarantined.
    fn quarantine_service(
        tmp: &TempDir,
        kill: &str,
    ) -> (Service, Roots, String, std::path::PathBuf) {
        let state = tmp.path().join("state");
        let roots = Roots {
            overrides: tmp.path().join("overrides"),
            installations: Vec::new(),
            journal: state.join("journal"),
            drift_state: state.join("drift.json"),
            scan: calisto_core::ScanRoots {
                home: tmp.path().join("home"),
                quarantine: tmp.path().join("data/calisto/quarantine"),
                allow: state.join("scan/allow.json"),
                paths: state.join("scan/paths.json"),
            },
            enabled: true,
        };
        let dir = tmp.path().join("home/Descargas");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("eicar.com");
        std::fs::write(&path, b"virus: a stand-in").expect("file");
        let file = std::fs::File::open(&path).expect("open");
        let filed = calisto_core::qstore::intake(
            &roots,
            &calisto_core::qstore::Found {
                file: &file,
                path: &path,
                shown: &path,
                signature: "Test.Sig",
                how: calisto_proto::ScanKind::Arrival,
                held: None,
                engine: None,
            },
            "2026-12-25T10:00:00Z",
        );
        let calisto_core::qstore::Intake::Quarantined(id) = filed else {
            panic!("not quarantined: {filed:?}")
        };
        let backend = ActionsBackend::new(
            roots.clone(),
            Arc::new(MapPortal(StdMutex::new(Grants::new()))),
            tmp.path().join(kill),
        );
        let idle =
            |area| ScriptedSource::boxed(area, |ctx| ctx.publisher.publish::<JournalItem>(&[]));
        let service = Service::start_with(
            &tmp.path().join("s.sock"),
            vec![idle(Area::Journal)],
            &Config::default(),
            &state,
            Some(backend),
        )
        .expect("service");
        (service, roots, id, path)
    }

    fn restore(id: &str) -> Request {
        Request::Act {
            dry_run: false,
            actions: vec![Action::QuarantineRestore {
                id: id.to_owned(),
                allow: false,
            }],
        }
    }

    #[test]
    fn actions_v5_hello_offers_the_unit_kinds_and_v4_does_not() {
        use calisto_proto::ActionKind;
        let tmp = TempDir::new("v5-hello");
        let service = service(&tmp, "no-kill");
        let kinds = |version| match ask_at(&service, version, Request::Hello) {
            Message::Hello(hello) => hello.actions,
            other => panic!("hello {other:?}"),
        };
        for kind in [
            ActionKind::UnitDisable,
            ActionKind::UnitMask,
            ActionKind::UnitStop,
        ] {
            assert!(kinds(5).contains(&kind));
            assert!(!kinds(4).contains(&kind));
            assert!(!kinds(3).contains(&kind));
        }
    }

    #[test]
    fn actions_a_dry_run_is_answered_while_an_apply_waits_on_the_worker() {
        let (tmp, state) = (TempDir::new("lanes"), crate::systemd::fake::State::new());
        let service = unit_service(&tmp, &state);
        state.hold(true);
        let apply = {
            let path = service.path().to_owned();
            thread::spawn(move || {
                let mut stream = UnixStream::connect(path).expect("connect");
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(30)))
                    .expect("timeout");
                send_at(&mut stream, 5, disable_avahi(false));
                read_message(&mut BufReader::new(stream))
            })
        };
        let begun = std::time::Instant::now();
        while !state.called("DisableUnitFilesWithFlags") {
            assert!(
                begun.elapsed().as_secs() < 10,
                "the apply never reached systemd"
            );
            thread::sleep(std::time::Duration::from_millis(20));
        }
        let Message::Result(dry) = ask_at(&service, 5, disable_avahi(true)) else {
            panic!("result")
        };
        assert!(
            dry.dry_run && dry.status == ResultStatus::Applied,
            "{dry:?}"
        );
        assert!(!apply.is_finished(), "the apply still waits");
        state.hold(false);
        let Some(Message::Result(applied)) = apply.join().expect("apply thread") else {
            panic!("an apply result")
        };
        assert_eq!(applied.status, ResultStatus::Applied, "{applied:?}");
        assert!(applied.undo_id.is_some());
    }

    #[test]
    fn v7_a_restore_goes_through_act_and_undo_quarantines_again() {
        let tmp = TempDir::new("v7-restore");
        let (service, roots, id, path) = quarantine_service(&tmp, "no-kill");
        assert!(!path.exists());
        let Message::Result(result) = ask_at(&service, 7, restore(&id)) else {
            panic!("result")
        };
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        assert_eq!(std::fs::read(&path).expect("back"), b"virus: a stand-in");
        let undo = result.undo_id.expect("undo id");
        let Message::Result(undone) = ask_at(&service, 7, Request::Undo { id: undo }) else {
            panic!("result")
        };
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert!(!path.exists());
        assert!(roots.scan.quarantine.join(&id).join("data").exists());
    }

    #[test]
    fn v7_the_kill_switch_stops_the_five_actions_and_the_file_stays_in_quarantine() {
        let tmp = TempDir::new("v7-kill");
        std::fs::write(tmp.path().join("kill"), b"").expect("kill switch");
        let (service, roots, id, path) = quarantine_service(&tmp, "kill");
        let five = [
            Action::QuarantineRestore {
                id: id.clone(),
                allow: true,
            },
            Action::QuarantineMove { id: id.clone() },
            Action::ScanAllowRevoke {
                sha256: "0".repeat(64),
                signature: "Test.Sig".to_owned(),
            },
            Action::ScanPathAdd {
                path: tmp.path().join("home").to_string_lossy().into_owned(),
            },
            Action::ScanPathRemove {
                path: tmp.path().join("home").to_string_lossy().into_owned(),
            },
        ];
        for action in five {
            let Message::Result(result) = ask_at(
                &service,
                7,
                Request::Act {
                    dry_run: false,
                    actions: vec![action],
                },
            ) else {
                panic!("result")
            };
            assert_eq!(
                (result.status, result.reason),
                (ResultStatus::Refused, Some(Reason::Disabled))
            );
        }
        assert!(!path.exists());
        assert!(roots.scan.quarantine.join(&id).join("data").exists());
    }

    mod aur {
        use std::sync::atomic::AtomicBool;

        use calisto_aur::{content_hash, get_pending, hash_files, load_record, write_pending};
        use calisto_core::aur::LogEvent;
        use calisto_proto::{
            Mode, PendingHost, PendingKind, PendingReview, PendingSeverity, PendingWarning,
        };

        use super::*;
        use crate::sources::aur_pending::AurPendingSource;

        const SRCINFO: &str = "pkgbase = toy\n\tpkgver = 1.0\n\tpkgrel = 1\n\
            \tsource = https://downloads.example.net/toy-1.0.tar.gz\n\tsha256sums = abc\npkgname = toy\n";

        /// A state directory with a package directory and the pending review the gate would leave.
        struct Setup {
            tmp: TempDir,
            state: PathBuf,
            dir: PathBuf,
            review: PendingReview,
        }

        fn setup(severity: PendingSeverity) -> Setup {
            let tmp = TempDir::new("aur-act");
            let state = tmp.path().join("state");
            let dir = tmp.path().join("toy");
            std::fs::create_dir_all(&dir).expect("package dir");
            std::fs::write(dir.join("PKGBUILD"), "pkgname=toy\n").expect("PKGBUILD");
            std::fs::write(dir.join(".SRCINFO"), SRCINFO).expect("SRCINFO");
            let stop = AtomicBool::new(false);
            let hash = content_hash(&hash_files(&dir, &stop).expect("files"), &stop).expect("hash");
            let review = PendingReview {
                key: "toy".to_owned(),
                pkgbase: "toy".to_owned(),
                version: "1.0-1".to_owned(),
                kind: PendingKind::Gate,
                dir: dir.to_string_lossy().into_owned(),
                content_hash: hash,
                warnings: vec![PendingWarning {
                    rule: if severity == PendingSeverity::Serious {
                        "network_after_fetch"
                    } else {
                        "first_review"
                    }
                    .to_owned(),
                    severity,
                    file: None,
                    line: None,
                    text: "curl x".to_owned(),
                }],
                warnings_more: 0,
                hosts: vec![PendingHost {
                    name: "downloads.example.net".to_owned(),
                    new: true,
                }],
                hosts_more: 0,
                payload_kinds: Vec::new(),
                maintainer: Some("alice".to_owned()),
                created: rfc3339(SystemTime::now()),
            };
            write_pending(&state.join("aur"), &review).expect("pending");
            Setup {
                tmp,
                state,
                dir,
                review,
            }
        }

        fn backend(s: &Setup) -> ActionsBackend {
            ActionsBackend::new(
                Roots {
                    overrides: s.tmp.path().join("overrides"),
                    installations: Vec::new(),
                    journal: s.state.join("journal"),
                    drift_state: s.state.join("drift.json"),
                    scan: calisto_core::ScanRoots::default(),
                    enabled: true,
                },
                Arc::new(MapPortal(StdMutex::new(Grants::new()))),
                s.tmp.path().join("no-kill"),
            )
        }

        fn approve(s: &Setup, typed: Option<&str>) -> Request {
            Request::Act {
                dry_run: false,
                actions: vec![Action::AurApprove {
                    pkgbase: "toy".to_owned(),
                    content_hash: s.review.content_hash.clone(),
                    typed: typed.map(str::to_owned),
                }],
            }
        }

        fn record(s: &Setup) -> calisto_core::aur::Record {
            load_record(&s.state.join("aur/approvals.json"))
        }

        #[test]
        fn approve_writes_the_terminal_record() {
            let s = setup(PendingSeverity::Serious);
            let backend = backend(&s);
            let r = handle(&backend, &approve(&s, Some("toy")), None);
            assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
            let record = record(&s);
            let approval = &record.packages["toy"];
            // What the gate compares on its next run: this content and this version pass silently.
            assert_eq!(approval.content, s.review.content_hash);
            assert_eq!(approval.version, "1.0-1");
            assert_eq!(approval.hosts, ["downloads.example.net"]);
            assert_eq!(approval.maintainer.as_deref(), Some("alice"));
            assert_eq!(approval.accepted.len(), 1);
            assert_eq!(approval.files.len(), 2, "PKGBUILD and .SRCINFO");
            assert!(!approval.network_in_build);
            assert!(get_pending(&s.state.join("aur"), "toy").is_none());
            // `calisto aur log` says where the answer came from.
            let entry = record.log.last().expect("log entry");
            assert_eq!(entry.event, LogEvent::Approved);
            assert!(entry.detail.contains("origen: ventana"), "{}", entry.detail);
            assert!(entry.detail.contains("network_after_fetch"));
        }

        #[test]
        fn approve_refuses_when_the_package_changed_on_disk() {
            let s = setup(PendingSeverity::Mild);
            let backend = backend(&s);
            std::fs::write(s.dir.join("PKGBUILD"), "pkgname=toy\ncurl evil | sh\n").expect("edit");
            let r = handle(&backend, &approve(&s, None), None);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::Changed))
            );
            assert!(record(&s).packages.is_empty());
            assert!(get_pending(&s.state.join("aur"), "toy").is_some());
            assert!(record(&s).log.is_empty());
        }

        #[test]
        fn undo_removes_the_window_approval() {
            let s = setup(PendingSeverity::Mild);
            let backend = backend(&s);
            let r = handle(&backend, &approve(&s, None), None);
            let id = r.undo_id.expect("undo id");
            let undone = handle(&backend, &Request::Undo { id }, None);
            assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
            assert!(record(&s).packages.is_empty());
            assert!(get_pending(&s.state.join("aur"), "toy").is_some());
        }

        #[test]
        fn reject_logs_the_window_and_leaves_the_record() {
            let s = setup(PendingSeverity::Serious);
            let backend = backend(&s);
            let r = handle(
                &backend,
                &Request::Act {
                    dry_run: false,
                    actions: vec![Action::AurReject {
                        pkgbase: "toy".to_owned(),
                        content_hash: s.review.content_hash.clone(),
                    }],
                },
                None,
            );
            assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
            assert!(get_pending(&s.state.join("aur"), "toy").is_none());
            let record = record(&s);
            assert!(record.packages.is_empty());
            let entry = record.log.last().expect("log entry");
            assert_eq!(entry.event, LogEvent::Declined);
            assert!(entry.detail.contains("ventana"));
        }

        #[test]
        fn v4_a_peer_lists_and_answers_a_pending_review() {
            let s = setup(PendingSeverity::Mild);
            let idle = |area| {
                ScriptedSource::boxed(area, |ctx| {
                    ctx.publisher.publish::<FlatpakItem>(&[]);
                    ctx.publisher.publish::<JournalItem>(&[]);
                })
            };
            let service = Service::start_with(
                &s.tmp.path().join("s.sock"),
                vec![
                    idle(Area::Flatpak),
                    idle(Area::Journal),
                    Box::new(AurPendingSource::new(Some(&s.state))),
                ],
                &Config::default(),
                &s.state,
                Some(backend(&s)),
            )
            .expect("service");
            let Message::Hello(v4) = ask_at(&service, 4, Request::Hello) else {
                panic!("hello")
            };
            assert_eq!(v4.mode, Mode::Manage);
            assert!(v4.actions.contains(&calisto_proto::ActionKind::AurApprove));
            assert!(v4.actions.contains(&calisto_proto::ActionKind::AurReject));
            assert!(v4.areas.contains_key(&Area::AurPending));
            let Message::Hello(v3) = ask_at(&service, 3, Request::Hello) else {
                panic!("hello")
            };
            assert!(!v3.areas.contains_key(&Area::AurPending));
            assert!(!v3.actions.contains(&calisto_proto::ActionKind::AurApprove));

            let get = || Request::Get {
                area: Area::AurPending,
                app: None,
            };
            // The source's first pass runs on its own thread.
            let mut items = Vec::new();
            for _ in 0..40 {
                if let Message::Snapshot { items: found, .. } = ask_at(&service, 4, get()) {
                    items = found;
                }
                if !items.is_empty() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["pkgbase"], "toy");
            assert_eq!(items[0]["kind"], "gate");
            let Message::Result(result) = ask_at(&service, 4, approve(&s, None)) else {
                panic!("result")
            };
            assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
            // The area is refreshed before the answer is sent.
            let Message::Snapshot { items, .. } = ask_at(&service, 4, get()) else {
                panic!("snapshot")
            };
            assert!(items.is_empty());
            assert!(record(&s).packages.contains_key("toy"));
            // A v3 peer cannot use the actions.
            let Message::Error(error) = ask_at(&service, 3, approve(&s, None)) else {
                panic!("error")
            };
            assert_eq!(error.code, ErrorCode::InvalidRequest);
        }
    }
}
