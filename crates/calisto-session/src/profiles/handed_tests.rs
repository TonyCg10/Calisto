//! Tests of the handed files against a fake portal and a fake `Documents` service on a private peer
//! connection; neither reaches the real portal or bus.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use calisto_core::ScanRoots;
use calisto_proto::{ActionKind, Request};

use super::*;
use crate::actions::ActionsBackend;
use crate::testutil::{TempDir, ask_at};
use crate::{Config, Service};

const APP: &str = "org.calisto.run.obsidian";
const OTHER: &str = "org.calisto.run.mpv";
const NOW: &str = "2026-12-26T10:00:00Z";
const WAIT: Duration = Duration::from_millis(500);

#[derive(Default)]
struct State {
    docs: BTreeMap<String, (Vec<u8>, Apps)>,
    revoked: Vec<(String, String)>,
    /// Ids whose revoke the portal refuses.
    stubborn: Vec<String>,
    /// Ids whose revoke gets no answer.
    unanswered: Vec<String>,
    /// The portal lists nothing more once it has revoked something.
    silent_after_revoke: bool,
    info_delay: Duration,
    infos: usize,
}

#[derive(Clone, Default)]
struct Fake {
    state: Arc<Mutex<State>>,
    /// While a test holds it, the portal answers nothing.
    mute: Arc<Mutex<()>>,
}

impl Fake {
    fn add(&self, id: &str, path: &[u8], apps: &[(&str, &[&str])]) {
        let mut with_nul = path.to_vec();
        with_nul.push(0);
        let apps = apps
            .iter()
            .map(|(app, held)| {
                let held = held.iter().map(|p| (*p).to_owned()).collect();
                ((*app).to_owned(), held)
            })
            .collect();
        self.state
            .lock()
            .unwrap()
            .docs
            .insert(id.to_owned(), (with_nul, apps));
    }

    fn holds(&self, id: &str, app: &str) -> bool {
        self.state.lock().unwrap().docs[id].1.contains_key(app)
    }

    fn revoked(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().revoked.clone()
    }

    fn documents(&self) -> Documents {
        Documents::start(self.clone(), WAIT).unwrap()
    }
}

impl Portal for Fake {
    fn list(&mut self, app_id: &str) -> Result<Vec<(String, Vec<u8>)>, Unavailable> {
        drop(self.mute.lock());
        let state = self.state.lock().unwrap();
        if state.silent_after_revoke && !state.revoked.is_empty() {
            return Err(Unavailable);
        }
        Ok(state
            .docs
            .iter()
            .filter(|(_, (_, apps))| apps.contains_key(app_id))
            .map(|(id, (path, _))| (id.clone(), path.clone()))
            .collect())
    }

    fn info(&mut self, id: &str) -> Result<Option<Apps>, Unavailable> {
        let delay = {
            let mut state = self.state.lock().unwrap();
            state.infos += 1;
            state.info_delay
        };
        std::thread::sleep(delay);
        Ok(self.state.lock().unwrap().docs.get(id).map(|d| d.1.clone()))
    }

    fn revoke(&mut self, id: &str, app_id: &str) -> Result<(), Unavailable> {
        let mut state = self.state.lock().unwrap();
        if state.unanswered.iter().any(|s| s == id) {
            return Err(Unavailable);
        }
        if state.stubborn.iter().any(|s| s == id) {
            return Ok(());
        }
        state.revoked.push((id.to_owned(), app_id.to_owned()));
        if let Some(doc) = state.docs.get_mut(id) {
            doc.1.remove(app_id);
        }
        Ok(())
    }
}

const RW: &[&str] = &["read", "write"];
const RO: &[&str] = &["read"];

struct Fx {
    tmp: TempDir,
    env: ProfileEnv,
    roots: Roots,
    fake: Fake,
    documents: Documents,
}

impl Fx {
    fn new() -> Fx {
        let tmp = TempDir::new("handed");
        let dir = |name: &str| tmp.path().join(name);
        let env = ProfileEnv {
            home: dir("home"),
            config_home: dir("config"),
            data_home: dir("data"),
            state_home: dir("state"),
            cache_home: dir("cache"),
            runtime_dir: dir("run"),
            system_data_dirs: Vec::new(),
            search_path: String::new(),
            installations: Vec::new(),
            offered: calisto_core::profile::Offered::default(),
            x11_programs: calisto_core::profile::boxspec::x11_programs(),
        };
        std::fs::create_dir_all(env.profiles_dir()).unwrap();
        std::fs::write(env.profile_path("obsidian"), "").unwrap();
        let roots = Roots {
            overrides: dir("overrides"),
            installations: Vec::new(),
            journal: dir("state/calisto/journal"),
            drift_state: dir("state/calisto/drift.json"),
            scan: ScanRoots::default(),
            enabled: true,
        };
        let fake = Fake::default();
        let documents = fake.documents();
        Fx {
            tmp,
            env,
            roots,
            fake,
            documents,
        }
    }

    /// A folder both applications hold and a file only `obsidian` may read.
    fn two(&self) -> (PathBuf, PathBuf) {
        let folder = self.tmp.path().join("Notas");
        let file = self.tmp.path().join("informe.pdf");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(&file, "x").unwrap();
        self.fake.add(
            "folder",
            folder.as_os_str().as_encoded_bytes(),
            &[(APP, RW), (OTHER, RW)],
        );
        self.fake
            .add("file", file.as_os_str().as_encoded_bytes(), &[(APP, RO)]);
        (folder, file)
    }

    fn withdraw(&self, ids: Option<&[&str]>, dry_run: bool) -> ActionResult {
        let action = Action::HandedWithdraw {
            name: "obsidian".to_owned(),
            ids: ids.map(|ids| ids.iter().map(|s| (*s).to_owned()).collect()),
        };
        match withdraw(
            &self.env,
            &self.documents,
            &self.roots,
            &action,
            dry_run,
            NOW,
        ) {
            Message::Result(result) => result,
            other => panic!("{other:?}"),
        }
    }

    fn read(&self) -> (Vec<HandedItem>, u32) {
        self.documents.read(APP).unwrap()
    }

    fn journal(&self) -> Vec<calisto_proto::JournalItem> {
        calisto_core::list_journal(&self.roots)
    }
}

fn paths(result: &ActionResult) -> Vec<&str> {
    result
        .effects
        .iter()
        .map(|e| match e {
            Effect::Handed { path, profile, .. } => {
                assert_eq!(profile, "obsidian");
                path.as_str()
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn the_list_names_kind_mode_and_what_is_missing() {
    let fx = Fx::new();
    let (folder, file) = fx.two();
    fx.fake.add("gone", b"/nowhere/viejo", &[(APP, RW)]);
    fx.fake
        .add("unreadable", b"/nowhere/w", &[(APP, &["write"])]);
    fx.fake.add("theirs", b"/nowhere/t", &[(OTHER, RW)]);
    let (items, more) = fx.read();
    let seen: Vec<_> = items
        .iter()
        .map(|i| (i.id.as_str(), i.kind, i.mode, i.missing))
        .collect();
    assert_eq!(more, 0);
    assert_eq!(
        seen,
        [
            ("gone", HandedKind::File, PathMode::Rw, true),
            ("folder", HandedKind::Folder, PathMode::Rw, false),
            ("file", HandedKind::File, PathMode::Ro, false),
        ]
    );
    assert_eq!(items[1].path, folder.to_string_lossy());
    std::fs::rename(&file, fx.tmp.path().join("movido.pdf")).unwrap();
    assert!(fx.read().0[2].missing);
}

#[test]
fn a_path_that_is_not_utf8_loses_its_final_nul() {
    let fx = Fx::new();
    let raw = OsString::from_vec(b"/nowhere/a\xffb".to_vec());
    fx.fake.add("odd", raw.as_encoded_bytes(), &[(APP, RO)]);
    assert_eq!(fx.read().0[0].path, "/nowhere/a\u{fffd}b");
}

#[test]
fn past_256_documents_the_rest_is_counted_and_all_still_withdraws_them() {
    let fx = Fx::new();
    for n in 0..257 {
        fx.fake.add(
            &format!("d{n:03}"),
            format!("/n/{n:03}").as_bytes(),
            &[(APP, RO)],
        );
    }
    let (items, more) = fx.read();
    assert_eq!((items.len(), more), (256, 1));
    assert_eq!(fx.withdraw(None, false).status, ResultStatus::Applied);
    assert_eq!(fx.fake.revoked().len(), 257);
}

#[test]
fn long_paths_never_pass_the_message_bound() {
    let fx = Fx::new();
    for n in 0..256 {
        let path = format!("/{n:03}/{}", "\u{1}".repeat(4000));
        fx.fake
            .add(&format!("d{n:03}"), path.as_bytes(), &[(APP, RO)]);
    }
    let (items, more) = fx.read();
    assert_eq!(items.len() + more as usize, 256);
    assert!(more > 0);
    let line = calisto_proto::encode_message(10, &Message::Handed { items, more });
    assert!(line.len() <= MAX_MESSAGE_BYTES);
}

#[test]
fn only_the_named_documents_of_the_profile_are_revoked() {
    let fx = Fx::new();
    let (folder, _) = fx.two();
    let result = fx.withdraw(Some(&["folder"]), false);
    assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
    assert_eq!(result.undo_id, None);
    assert_eq!(paths(&result), [folder.to_string_lossy()]);
    assert_eq!(fx.fake.revoked(), [("folder".to_owned(), APP.to_owned())]);
    assert!(fx.fake.holds("folder", OTHER));
    assert!(fx.fake.holds("file", APP));
}

#[test]
fn null_ids_take_all_of_them() {
    let fx = Fx::new();
    fx.two();
    let result = fx.withdraw(None, false);
    assert_eq!(result.status, ResultStatus::Applied);
    assert_eq!(result.effects.len(), 2);
    assert!(fx.read().0.is_empty());
    assert!(fx.fake.holds("folder", OTHER));
}

#[test]
fn a_foreign_id_is_skipped_and_only_foreign_ids_change_nothing() {
    let fx = Fx::new();
    fx.two();
    fx.fake.add("theirs", b"/nowhere/t", &[(OTHER, RW)]);
    let nothing = fx.withdraw(Some(&["theirs", "unknown"]), false);
    assert_eq!(nothing.status, ResultStatus::Already);
    assert!(fx.fake.revoked().is_empty() && fx.journal().is_empty());
    let one = fx.withdraw(Some(&["theirs", "file"]), false);
    assert_eq!((one.status, one.effects.len()), (ResultStatus::Applied, 1));
    assert_eq!(fx.fake.revoked(), [("file".to_owned(), APP.to_owned())]);
}

#[test]
fn a_dry_run_revokes_and_records_nothing() {
    let fx = Fx::new();
    fx.two();
    let result = fx.withdraw(None, true);
    assert_eq!(
        (result.status, result.dry_run, result.effects.len()),
        (ResultStatus::Applied, true, 2)
    );
    assert!(fx.fake.revoked().is_empty() && fx.journal().is_empty());
}

#[test]
fn the_record_is_never_undone() {
    let fx = Fx::new();
    fx.two();
    fx.withdraw(None, false);
    let items = fx.journal();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].summary[0].kind, ActionKind::HandedWithdraw);
    assert_eq!(items[0].summary[0].app.as_deref(), Some("obsidian"));
    assert!(!items[0].undoable);
    assert!(calisto_core::undoable_originals(&fx.roots).is_empty());
    let portal = crate::DbusPortalStore::default();
    let undone = calisto_core::undo_journal(&items[0].key, &fx.roots, &portal, NOW);
    assert_eq!(
        (undone.status, undone.reason),
        (ResultStatus::Refused, Some(Reason::InvalidTarget))
    );
    assert_eq!(fx.journal().len(), 1);
}

#[test]
fn one_that_stays_fails_and_the_effects_name_only_what_left() {
    let fx = Fx::new();
    let (_, file) = fx.two();
    fx.fake.state.lock().unwrap().stubborn = vec!["folder".to_owned()];
    let result = fx.withdraw(None, false);
    assert_eq!(
        (result.status, result.reason),
        (ResultStatus::Failed, Some(Reason::Bus))
    );
    assert_eq!(paths(&result), [file.to_string_lossy()]);
    assert_eq!(fx.journal().len(), 1);
    let none = fx.withdraw(None, false);
    assert_eq!(none.status, ResultStatus::Failed);
    assert!(none.effects.is_empty());
    assert_eq!(fx.journal().len(), 1, "nothing left, so no record");
}

#[test]
fn a_revoke_without_an_answer_keeps_its_record() {
    let fx = Fx::new();
    fx.two();
    fx.fake.state.lock().unwrap().unanswered = vec!["folder".to_owned()];
    let result = fx.withdraw(Some(&["folder"]), false);
    assert_eq!(
        (result.status, result.reason),
        (ResultStatus::Failed, Some(Reason::Bus))
    );
    assert!(result.effects.is_empty());
    assert_eq!(fx.journal().len(), 1);
}

#[test]
fn unread_afterwards_nothing_is_claimed_and_the_record_stays() {
    let fx = Fx::new();
    fx.two();
    fx.fake.state.lock().unwrap().silent_after_revoke = true;
    let result = fx.withdraw(None, false);
    assert_eq!(
        (result.status, result.reason),
        (ResultStatus::Failed, Some(Reason::Bus))
    );
    assert!(result.effects.is_empty());
    assert_eq!(fx.fake.revoked().len(), 2);
    assert_eq!(fx.journal().len(), 1);
}

/// As a folder on a network mount whose server is gone.
#[test]
fn a_path_that_hangs_stops_neither_the_listing_nor_the_withdrawal() {
    let mut fx = Fx::new();
    let (folder, _) = fx.two();
    fx.fake.add("dead", b"/zz/dead", &[(APP, RW)]);
    let (release, hang) = mpsc::channel::<()>();
    fx.documents = Documents::start_looking(fx.fake.clone(), WAIT, move |path| {
        if path.starts_with("/zz") {
            let _ = hang.recv();
        }
        look_at(path)
    })
    .unwrap();
    for first in [true, false] {
        let begun = Instant::now();
        let (items, _) = fx.read();
        assert!(begun.elapsed() < 2 * LOOK_WAIT, "{:?}", begun.elapsed());
        let find = |id: &str| items.iter().find(|i| i.id == id).unwrap();
        assert_eq!((find("dead").kind, find("dead").missing), UNSEEN);
        // Paths looked at before the one that hangs keep their answer.
        let known = find("folder").kind == HandedKind::Folder;
        assert_eq!(known, first);
        assert_eq!(find("folder").path, folder.to_string_lossy());
    }
    let result = fx.withdraw(None, false);
    assert_eq!(
        (result.status, result.effects.len()),
        (ResultStatus::Applied, 3)
    );
    drop(release);
}

#[test]
fn without_a_journal_nothing_is_withdrawn() {
    let fx = Fx::new();
    fx.two();
    std::fs::create_dir_all(fx.roots.journal.parent().unwrap()).unwrap();
    std::fs::write(&fx.roots.journal, "a file").unwrap();
    let result = fx.withdraw(None, false);
    assert_eq!(
        (result.status, result.reason),
        (ResultStatus::Failed, Some(Reason::Io))
    );
    assert!(fx.fake.revoked().is_empty());
}

#[test]
fn the_switch_refuses_withdrawing_and_an_unknown_profile_is_refused() {
    let mut fx = Fx::new();
    fx.two();
    fx.roots.enabled = false;
    for dry_run in [false, true] {
        assert_eq!(fx.withdraw(None, dry_run).reason, Some(Reason::Disabled));
    }
    assert!(fx.fake.revoked().is_empty());
    let Message::Handed { items, .. } = answer(&fx.env, &fx.documents, "obsidian") else {
        panic!("listing works")
    };
    assert_eq!(items.len(), 2);
    for name in ["ghost", "../obsidian"] {
        let Message::Result(refused) = answer(&fx.env, &fx.documents, name) else {
            panic!("a result")
        };
        assert_eq!(refused.reason, Some(Reason::InvalidTarget), "{name}");
    }
}

#[test]
fn a_silent_portal_is_unavailable_every_time_and_answers_again_later() {
    let fx = Fx::new();
    fx.two();
    let held = fx.fake.mute.lock().unwrap();
    let begun = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..2 * QUEUE {
            scope.spawn(|| assert_eq!(fx.documents.read(APP), Err(Unavailable)));
        }
    });
    assert!(begun.elapsed() < 4 * WAIT, "{:?}", begun.elapsed());
    let Message::Error(error) = answer(&fx.env, &fx.documents, "obsidian") else {
        panic!("an error")
    };
    assert_eq!(error.code, ErrorCode::Unavailable);
    drop(held);
    std::thread::sleep(WAIT);
    assert_eq!(fx.read().0.len(), 2);
    assert!(fx.fake.revoked().is_empty());
}

#[test]
fn the_deadline_covers_the_whole_question_not_each_call() {
    let fx = Fx::new();
    for n in 0..40 {
        fx.fake.add(&format!("d{n:02}"), b"/n", &[(APP, RO)]);
    }
    fx.fake.state.lock().unwrap().info_delay = WAIT / 4;
    assert_eq!(fx.documents.read(APP), Err(Unavailable));
    // The question was given up, not only the caller's wait for it.
    std::thread::sleep(WAIT);
    let asked = fx.fake.state.lock().unwrap().infos;
    assert!(asked < 8, "{asked}");
}

fn service(fx: &Fx, documents: Documents, kill: &str) -> Service {
    let mut roots = fx.roots.clone();
    roots.journal = fx.tmp.path().join("service/journal");
    let backend = ActionsBackend::new(
        roots,
        Arc::new(crate::DbusPortalStore::default()),
        fx.tmp.path().join(kill),
    )
    .with_profiles(fx.env.clone())
    .with_documents(documents);
    Service::start_with(
        &fx.tmp.path().join("s.sock"),
        Vec::new(),
        &Config::default(),
        &fx.tmp.path().join("service"),
        Some(backend),
    )
    .unwrap()
}

fn handed() -> Request {
    Request::Handed {
        name: "obsidian".to_owned(),
    }
}

fn act(ids: Option<Vec<String>>, dry_run: bool) -> Request {
    Request::Act {
        dry_run,
        actions: vec![Action::HandedWithdraw {
            name: "obsidian".to_owned(),
            ids,
        }],
    }
}

#[test]
fn the_socket_lists_and_withdraws() {
    let fx = Fx::new();
    fx.two();
    let service = service(&fx, fx.documents.clone(), "no-kill");
    let Message::Hello(hello) = ask_at(&service, 10, Request::Hello) else {
        panic!("hello")
    };
    assert!(hello.actions.contains(&ActionKind::HandedWithdraw));
    let Message::Handed { items, more: 0 } = ask_at(&service, 10, handed()) else {
        panic!("handed")
    };
    assert_eq!(items.len(), 2);
    for dry_run in [true, false] {
        let Message::Result(result) = ask_at(&service, 10, act(None, dry_run)) else {
            panic!("result")
        };
        assert_eq!(
            (result.status, result.dry_run, result.effects.len()),
            (ResultStatus::Applied, dry_run, 2)
        );
    }
    let Message::Handed { items, .. } = ask_at(&service, 10, handed()) else {
        panic!("handed")
    };
    assert!(items.is_empty());
}

#[test]
fn the_kill_switch_stops_the_withdrawal_at_the_socket() {
    let fx = Fx::new();
    fx.two();
    std::fs::write(fx.tmp.path().join("kill"), "").unwrap();
    let service = service(&fx, fx.documents.clone(), "kill");
    assert!(matches!(
        ask_at(&service, 10, handed()),
        Message::Handed { .. }
    ));
    let Message::Result(result) = ask_at(&service, 10, act(None, false)) else {
        panic!("result")
    };
    assert_eq!(result.reason, Some(Reason::Disabled));
    assert!(fx.fake.revoked().is_empty());
}

#[test]
fn a_silent_listing_does_not_hold_the_action_lane() {
    let fx = Fx::new();
    let slow = Documents::start(fx.fake.clone(), Duration::from_secs(5)).unwrap();
    let service = service(&fx, slow, "no-kill");
    let held = fx.fake.mute.lock().unwrap();
    std::thread::scope(|scope| {
        let listing = scope.spawn(|| ask_at(&service, 10, handed()));
        std::thread::sleep(Duration::from_millis(100));
        let begun = Instant::now();
        let profile = Request::Act {
            dry_run: false,
            actions: vec![Action::ProfileRemove {
                name: "ghost".to_owned(),
            }],
        };
        assert!(matches!(ask_at(&service, 10, profile), Message::Result(_)));
        assert!(begun.elapsed() < Duration::from_secs(2));
        assert!(!listing.is_finished());
        drop(held);
        assert!(matches!(listing.join().unwrap(), Message::Handed { .. }));
    });
}

#[test]
fn a_withdrawal_goes_alone_in_its_batch() {
    let fx = Fx::new();
    fx.two();
    let service = service(&fx, fx.documents.clone(), "no-kill");
    let withdraw = Action::HandedWithdraw {
        name: "obsidian".to_owned(),
        ids: None,
    };
    let remove = Action::ProfileRemove {
        name: "obsidian".to_owned(),
    };
    for actions in [
        vec![withdraw.clone(), withdraw.clone()],
        vec![remove, withdraw],
    ] {
        let request = Request::Act {
            dry_run: false,
            actions,
        };
        let Message::Result(result) = ask_at(&service, 10, request) else {
            panic!("result")
        };
        assert_eq!(
            (result.status, result.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
    }
    assert!(fx.fake.revoked().is_empty());
    assert!(fx.env.profile_path("obsidian").is_file());
}

/// `org.freedesktop.portal.Documents` as the real one answers, on a private peer connection.
struct Served(Fake);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.portal.Error")]
enum ServedError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NotFound(String),
    InvalidArgument(String),
    NotAllowed(String),
}

#[zbus::interface(name = "org.freedesktop.portal.Documents")]
impl Served {
    #[allow(clippy::unused_self)]
    fn list(&mut self, app_id: &str) -> HashMap<String, Vec<u8>> {
        self.0.list(app_id).unwrap().into_iter().collect()
    }

    fn info(&mut self, id: &str) -> Result<(Vec<u8>, Apps), ServedError> {
        if id == "old-portal" {
            return Err(ServedError::NotFound(id.to_owned()));
        }
        // Name and text measured on xdg-desktop-portal 1.22.2 for a document that is gone.
        self.0
            .state
            .lock()
            .unwrap()
            .docs
            .get(id)
            .cloned()
            .ok_or_else(|| ServedError::InvalidArgument("Invalid ID passed".to_owned()))
    }

    #[allow(clippy::needless_pass_by_value)] // zbus hands over an owned argument
    fn revoke_permissions(
        &mut self,
        id: &str,
        app_id: &str,
        permissions: Vec<String>,
    ) -> Result<(), ServedError> {
        assert_eq!(permissions, PERMISSIONS);
        match id {
            "refused" => return Err(ServedError::NotAllowed(id.to_owned())),
            "lost" => return Err(ServedError::ZBus(zbus::Error::InvalidReply)),
            _ => self.0.revoke(id, app_id).unwrap(),
        }
        Ok(())
    }
}

#[test]
fn the_real_calls_match_the_portal_interface() {
    let fake = Fake::default();
    fake.add("one", b"/n/one", &[(APP, RW), (OTHER, RO)]);
    let (a, b) = UnixStream::pair().unwrap();
    let served = Served(fake.clone());
    let peer = std::thread::spawn(move || {
        Builder::unix_stream(b)
            .server(zbus::Guid::generate())
            .unwrap()
            .p2p()
            .serve_at(PATH, served)
            .unwrap()
            .build()
            .unwrap()
    });
    let client = Builder::unix_stream(a).p2p().build().unwrap();
    let _peer = peer.join().unwrap();
    let mut portal = DocumentPortal::with_connection(client);
    assert_eq!(
        portal.list(APP).unwrap(),
        [("one".to_owned(), b"/n/one\0".to_vec())]
    );
    assert_eq!(portal.info("one").unwrap().unwrap()[APP], RW);
    // A refusal of the portal is an answer; an error of anybody else is not.
    assert_eq!(portal.revoke("refused", APP), Ok(()));
    assert_eq!(portal.revoke("lost", APP), Err(Unavailable));
    assert_eq!(portal.info("nothing"), Ok(None));
    assert_eq!(portal.info("old-portal"), Ok(None));
    portal.revoke("one", APP).unwrap();
    assert!(portal.list(APP).unwrap().is_empty());
    assert!(fake.holds("one", OTHER));
}
