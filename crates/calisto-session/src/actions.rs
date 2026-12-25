//! The action worker: `act` and `undo` one at a time, the D-Bus permission store, and the refresh after a change.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use calisto_core::{
    Config, IdState, KnownStore, PortalStore, Roots, ScanRoots, Stored, read_state, rfc3339,
    run_actions, undo_journal,
};
use calisto_proto::{ActionResult, DriftItem, Message, Reason, Request, ResultStatus};
use zbus::blocking::Connection;

use crate::broker::Publisher;
use crate::log::warn;
use crate::netstate::{self, NetState};
use crate::sources::flatpak::Layout;
use crate::sources::flatpak_apps::collect_flatpak_items;
use crate::sources::portal;

/// The kill switch: its existence turns Calisto off.
pub(crate) const KILL_SWITCH: &str = "/etc/calisto/disabled";

/// An `act` or `undo` waiting for the worker, and where its answer goes.
pub(crate) struct Job {
    pub(crate) request: Request,
    pub(crate) reply: Sender<Message>,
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
}

impl ActionsBackend {
    /// The user's Flatpak directories and the session bus. `None` without a data directory: a relative
    /// override path must never be built.
    #[must_use]
    pub fn discover(config: &Config, state_dir: &Path) -> Option<ActionsBackend> {
        Some(ActionsBackend::new(
            user_roots(state_dir, config.actions.enabled)?,
            Arc::new(DbusPortalStore::default()),
            PathBuf::from(KILL_SWITCH),
        ))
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
        }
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

/// The permission store plus the known destinations of this service's state directory.
struct WithKnown<'a> {
    portal: &'a dyn PortalStore,
    known: &'a NetState,
}

impl PortalStore for WithKnown<'_> {
    fn known(&self) -> Option<&dyn KnownStore> {
        Some(self.known)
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

fn disabled() -> ActionResult {
    ActionResult::failure(ResultStatus::Refused, Reason::Disabled, false)
}

fn handle(backend: &ActionsBackend, request: &Request) -> ActionResult {
    let mut roots = backend.roots.clone();
    roots.enabled &= std::fs::symlink_metadata(&backend.kill_switch).is_err();
    let now = rfc3339(SystemTime::now());
    // The known destinations live beside the journal, in the state directory.
    let known = roots
        .journal
        .parent()
        .map(|dir| netstate::shared(dir, Config::default().connections.learning_days));
    let store = known.as_deref().map(|known| WithKnown {
        portal: backend.portal.as_ref(),
        known,
    });
    let portal: &dyn PortalStore = store
        .as_ref()
        .map_or(backend.portal.as_ref(), |store| store);
    match request {
        Request::Act { dry_run, actions } => run_actions(actions, *dry_run, &roots, portal, &now),
        Request::Undo { id } => undo_journal(id, &roots, portal, &now),
        _ => disabled(),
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
    if let Stored::Found(drift) = read_state::<Vec<DriftItem>>(&roots.drift_state) {
        publisher.publish(&drift);
    }
}

fn run(rx: &Receiver<Job>, backend: Option<&ActionsBackend>, publisher: &Publisher) {
    while let Ok(job) = rx.recv() {
        let result = match backend {
            Some(backend) => {
                let result = handle(backend, &job.request);
                if result.status == ResultStatus::Applied && !result.dry_run {
                    refresh(backend, publisher);
                }
                result
            }
            None => disabled(),
        };
        let _ = job.reply.send(Message::Result(result));
    }
}

/// One thread, one change at a time. It ends when every sender is gone.
pub(crate) fn spawn(
    rx: Receiver<Job>,
    backend: Option<ActionsBackend>,
    publisher: Publisher,
) -> Option<JoinHandle<()>> {
    thread::Builder::new()
        .name("calisto-actions".to_owned())
        .spawn(move || run(&rx, backend.as_ref(), &publisher))
        .map_err(|e| warn(&format!("cannot start the action worker: {e}")))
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
            assert!(matches!(
                read_message(&mut reader),
                Some(Message::Snapshot { .. })
            ));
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
                held: false,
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
    fn v4_a_restore_goes_through_act_and_undo_quarantines_again() {
        let tmp = TempDir::new("v4-restore");
        let (service, roots, id, path) = quarantine_service(&tmp, "no-kill");
        assert!(!path.exists());
        let Message::Result(result) = ask_at(&service, 4, restore(&id)) else {
            panic!("result")
        };
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        assert_eq!(std::fs::read(&path).expect("back"), b"virus: a stand-in");
        let undo = result.undo_id.expect("undo id");
        let Message::Result(undone) = ask_at(&service, 4, Request::Undo { id: undo }) else {
            panic!("result")
        };
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert!(!path.exists());
        assert!(roots.scan.quarantine.join(&id).join("data").exists());
    }

    #[test]
    fn v4_the_kill_switch_stops_the_five_actions_and_the_file_stays_in_quarantine() {
        let tmp = TempDir::new("v4-kill");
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
                4,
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
}
