//! `AppImage` plans committed and undone through the journal, over temporary directories only.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use calisto_proto::{
    Action, ActionResult, AppimageVersions, Effect, Grants, Reason, ResultStatus, ReviewKind, Scan,
    ScanState,
};

use super::*;
use crate::actions::{PortalStore, Roots, ScanRoots};
use crate::appimage::sig::SigFacts;
use crate::appimage::store::{read_state, switch, undo_switch, write_state};
use crate::sha256;

const NOW: &str = "2026-12-26T12:00:00Z";
const ENTRY_FILE: &str = "md.obsidian.Obsidian.desktop";
const NAME: &str = "md-obsidian-obsidian";

struct Trees {
    running: Cell<bool>,
}

impl AppimageTrees for Trees {
    fn build(&self, version_dir: &Path) -> Result<(), Reason> {
        let content = std::fs::read(version_dir.join("file.AppImage")).map_err(|_| Reason::Io)?;
        std::fs::create_dir_all(version_dir.join("tree")).map_err(|_| Reason::Io)?;
        std::fs::write(version_dir.join("tree/AppRun"), &content).map_err(|_| Reason::Io)?;
        std::fs::write(version_dir.join("icon.png"), &content).map_err(|_| Reason::Io)
    }
    fn running(&self, _name: &str) -> bool {
        self.running.get()
    }
}

struct Store(Trees);

impl PortalStore for Store {
    fn appimages(&self) -> Option<&dyn AppimageTrees> {
        Some(&self.0)
    }
    fn lookup(&self, _: &str, _: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
        Ok(BTreeMap::new())
    }
    fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
        Err(Reason::Bus)
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
        Err(Reason::Bus)
    }
}

struct Fixture {
    root: PathBuf,
    places: Places,
    roots: Roots,
    store: Store,
    offered: Offered,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let root = std::env::temp_dir().join(format!("calisto-ai-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let places = Places {
            data_home: root.join("data"),
            config_home: root.join("config"),
            state_home: root.join("state"),
        };
        let roots = Roots {
            overrides: root.join("overrides"),
            installations: Vec::new(),
            journal: root.join("state/calisto/journal"),
            drift_state: root.join("state/calisto/drift.json"),
            scan: ScanRoots::default(),
            enabled: true,
        };
        Fixture {
            root,
            places,
            roots,
            store: Store(Trees {
                running: Cell::new(false),
            }),
            offered: Offered::default(),
        }
    }

    fn app(&self) -> App {
        self.places.layout().app(NAME).expect("name")
    }

    fn ctx(&self) -> Context<'_> {
        Context {
            places: &self.places,
            offered: &self.offered,
            now: UNIX_EPOCH + Duration::from_secs(1_798_286_400),
            running: self.store.0.running.get(),
        }
    }

    /// What the session does before planning: the file and its tree in the next `v<k>`.
    fn image(&self, content: &str, signature: SigFacts) -> Image {
        let slot = self.app().next_version().expect("slot");
        let dir = self.app().version_dir(slot);
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("file.AppImage"), content).expect("file");
        self.store.0.build(&dir).expect("tree");
        Self::facts(slot, content, signature)
    }

    fn facts(slot: Version, content: &str, signature: SigFacts) -> Image {
        let key = matches!(signature, SigFacts::Signed { .. })
            .then(|| format!("key of {content}").into_bytes());
        Image {
            slot,
            entry_file: ENTRY_FILE.into(),
            entry: "[Desktop Entry]\nName=Obsidian\nExec=AppRun --no-sandbox --x %U\n".into(),
            display: "Obsidian".into(),
            version: Some(content.into()),
            sha256: sha256::hex(content.as_bytes()),
            file_bytes: content.len() as u64,
            tree_bytes: 1,
            signature,
            key,
            electron: true,
            x11: false,
            program: "AppRun".into(),
            args: vec!["--no-sandbox".into(), "--x".into()],
            update_line: Some("zsync|https://example.org/x.zsync".into()),
            proposals: Vec::new(),
            icon_ext: Some("png".into()),
            scan: Scan {
                state: ScanState::Clean,
                at: Some(NOW.into()),
                detail: None,
            },
        }
    }

    fn commit(&self, plan: &Plan, action: Action) -> ActionResult {
        let result = commit(&self.roots, &self.store, plan, action, NOW);
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        result
    }

    fn undo(&self, result: &ActionResult) -> ActionResult {
        let id = result.undo_id.as_deref().expect("id");
        crate::journal::undo(id, &self.roots, &self.store, NOW)
    }

    fn install(&self, content: &str, signature: SigFacts) -> ActionResult {
        let image = self.image(content, signature);
        let grants = Grants {
            network: true,
            dri: false,
            pulseaudio: false,
        };
        let plan = install(
            &self.ctx(),
            NAME,
            &image,
            grants,
            false,
            None,
            Leftover::read(&self.places, NAME),
        )
        .expect("plan");
        self.commit(
            &plan,
            Action::AppimageInstall {
                path: "/x.AppImage".into(),
                sha256: image.sha256.clone(),
                replace: false,
                grants,
            },
        )
    }

    fn installed(&self) -> Installed {
        Installed::read(&self.places, NAME)
            .expect("read")
            .expect("installed")
    }

    fn update(&self, content: &str) -> ActionResult {
        self.update_x11(content, false)
    }

    fn update_x11(&self, content: &str, x11: bool) -> ActionResult {
        let mut image = self.image(content, SigFacts::Unsigned);
        image.x11 = x11;
        let plan = update(&self.ctx(), &self.installed(), &image).expect("plan");
        self.commit(&plan, Action::AppimageUpdate { name: NAME.into() })
    }

    /// Every file and link under the root but the journal, with its content.
    fn tree(&self) -> BTreeMap<String, Vec<u8>> {
        fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                let key = path
                    .strip_prefix(root)
                    .expect("under")
                    .display()
                    .to_string();
                let kind = entry.file_type().expect("type");
                if key == "state/calisto/journal" {
                } else if kind.is_dir() {
                    walk(&path, root, out);
                } else if kind.is_symlink() {
                    let target = std::fs::read_link(&path).expect("link");
                    out.insert(key, target.display().to_string().into_bytes());
                } else {
                    out.insert(key, std::fs::read(&path).expect("file"));
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.root, &self.root, &mut out);
        out
    }
}

fn signed(fingerprint: &str) -> SigFacts {
    SigFacts::Signed {
        fingerprint: fingerprint.into(),
        uid: "Signer".into(),
    }
}

fn links(current: u32, previous: u32) -> Links {
    let version = |k: u32| (k > 0).then_some(Version(k));
    Links {
        current: version(current),
        previous: version(previous),
    }
}

#[test]
fn an_update_for_another_app_is_refused() {
    let f = Fixture::new("mismatch");
    f.install("1.0", SigFacts::Unsigned);
    let mut image = f.image("2.0", SigFacts::Unsigned);
    image.entry_file = "org.kde.krita.desktop".into();
    let installed = f.installed();
    let want = Err(Stop::Refused(Reason::Mismatch));
    assert_eq!(update(&f.ctx(), &installed, &image), want);
    let grants = Grants {
        network: false,
        dri: false,
        pulseaudio: false,
    };
    let replace = |replace| {
        install(
            &f.ctx(),
            NAME,
            &image,
            grants,
            replace,
            Some(&installed),
            Leftover::default(),
        )
    };
    assert_eq!(replace(true), want);
    assert_eq!(replace(false), Err(Stop::Refused(Reason::Exists)));
}

#[test]
fn name_clash_takes_appimage_suffix() {
    let f = Fixture::new("names");
    let flatpaks = BTreeSet::new();
    let name =
        |flatpaks: &BTreeSet<String>| name_for(ENTRY_FILE, |n| taken(&f.places, n), flatpaks);
    assert_eq!(name(&flatpaks).expect("free"), NAME);

    let profile = default_profile(ENTRY_FILE, NAME, vec!["/usr/bin/x".into()], &f.offered);
    std::fs::create_dir_all(f.places.config_home.join("calisto/profiles")).expect("dir");
    std::fs::write(f.places.profile(NAME), render(&profile)).expect("profile");
    let suffixed = format!("{NAME}-appimage");
    assert_eq!(name(&flatpaks).expect("clash"), suffixed);
    assert_eq!(
        name(&BTreeSet::from([id_of(&suffixed)])),
        Err(Stop::Refused(Reason::FlatpakId))
    );

    // Its own AppImage keeps the name: that is an update.
    std::fs::remove_file(f.places.profile(NAME)).expect("remove");
    f.install("1.0", SigFacts::Unsigned);
    assert_eq!(taken(&f.places, NAME), Some(Taken::Appimage));
    assert_eq!(name(&flatpaks).expect("own"), NAME);
}

#[test]
fn switch_and_undo_restore_symlinks() {
    let f = Fixture::new("switch");
    let app = f.app();
    for k in 1..=2 {
        std::fs::create_dir_all(app.version_dir(Version(k))).expect("dir");
    }
    let first = switch(&app, Version(1)).expect("first");
    assert_eq!((first.before, first.after), (links(0, 0), links(1, 0)));
    let second = switch(&app, Version(2)).expect("second");
    assert_eq!(second.after, links(2, 1));
    assert_eq!(app.links().expect("links"), links(2, 1));
    assert_eq!(
        std::fs::read_link(app.current()).expect("link"),
        Path::new("v2")
    );
    let back = switch(&app, Version(1)).expect("rollback");
    assert_eq!(back.after, links(1, 2));
    undo_switch(&app, &back).expect("undo");
    assert_eq!(app.links().expect("links"), links(2, 1));
    undo_switch(&app, &second).expect("undo");
    assert_eq!(app.links().expect("links"), links(1, 0));
    undo_switch(&app, &first).expect("undo");
    assert_eq!(app.links().expect("links"), links(0, 0));
}

#[test]
fn install_writes_what_the_spec_lists_and_undo_removes_it() {
    let f = Fixture::new("install");
    let done = f.install("1.0", signed("F"));
    let app = f.app();
    let installed = f.installed();
    assert_eq!(installed.links, links(1, 0));
    assert_eq!(
        installed.pin.as_ref().map(|p| p.since_version.clone()),
        Some(Some("1.0".into()))
    );
    let profile = parse(installed.profile.as_deref().expect("profile")).expect("parse");
    let program = appimage_tree(&f.places.data_home, NAME).join("AppRun");
    assert_eq!(profile.exec, [program.display().to_string(), "--x".into()]);
    assert!(profile.values.network && !profile.values.dri);
    let entry = installed.entry.expect("entry");
    assert!(
        entry.contains(&format!("Icon={}\n", app.icon("png").display())),
        "{entry}"
    );
    assert_eq!(std::fs::read(app.icon("png")).expect("icon"), b"1.0");
    assert!(f.places.home(NAME).is_dir());
    let undone = f.undo(&done);
    assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
    assert!(!app.dir().exists() && !f.places.home(NAME).exists());
    assert!(!f.places.profile(NAME).exists() && !f.places.entry(NAME).exists());
    // The file is gone with the version directory, so the install cannot be redone.
    assert_eq!(f.undo(&undone).reason, Some(Reason::ChangedSince));
}

#[test]
fn undo_of_key_accept_restores_the_old_pin() {
    let f = Fixture::new("key");
    f.install("1.0", signed("F"));
    let app = f.app();
    let old = (
        std::fs::read(app.key_json()).expect("pin"),
        std::fs::read(app.key_gpg()).expect("key"),
    );
    let image = f.image("2.0", signed("G"));
    let Err(Stop::Review(review)) = update(&f.ctx(), &f.installed(), &image) else {
        panic!("a changed key needs review");
    };
    assert_eq!(review.kind, ReviewKind::KeyChanged);
    let mut state = read_state(&app).expect("read").expect("state");
    state.review = Some(*review);
    write_state(&app, &state).expect("write");
    std::fs::write(app.pending(), "2.0").expect("pending");

    let accept =
        |typed, fingerprint| key_accept(&f.ctx(), &f.installed(), &image, fingerprint, typed);
    assert_eq!(
        accept("nope", Some("G")),
        Err(Stop::Refused(Reason::TypedMismatch))
    );
    assert_eq!(
        accept(NAME, Some("H")),
        Err(Stop::Refused(Reason::ChangedSince))
    );
    assert_eq!(accept(NAME, None), Err(Stop::Refused(Reason::ChangedSince)));
    let plan = accept(NAME, Some("G")).expect("plan");
    let done = f.commit(
        &plan,
        Action::AppimageKeyAccept {
            name: NAME.into(),
            fingerprint: Some("G".into()),
            typed: NAME.into(),
        },
    );
    assert_eq!(f.installed().pin.expect("pin").fingerprint, "G");
    assert_eq!(std::fs::read(app.key_gpg()).expect("key"), b"key of 2.0");
    assert!(!app.pending().exists());
    let undone = f.undo(&done);
    assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
    assert_eq!(std::fs::read(app.key_json()).expect("pin"), old.0);
    assert_eq!(std::fs::read(app.key_gpg()).expect("key"), old.1);
    assert_eq!(app.links().expect("links"), links(1, 0));
}

#[test]
fn undo_of_update_says_the_older_previous_is_gone() {
    let f = Fixture::new("update");
    f.install("1.0", SigFacts::Unsigned);
    f.update("2.0");
    let app = f.app();
    std::fs::write(app.detected_json(), "{}").expect("detected");
    let before = f.tree();
    let third = f.update("3.0");
    assert_eq!(app.links().expect("links"), links(3, 2));
    assert!(!app.version_dir(Version(1)).exists() && !app.tree(Version(2)).exists());
    assert!(!app.detected_json().exists());
    // A check rewrites `state.json` afterwards; the undo still applies.
    let mut state = read_state(&app).expect("read").expect("state");
    state.last_check = None;
    state.cleanup_pending = vec![Version(9)];
    write_state(&app, &state).expect("write");

    let id = third.undo_id.as_deref().expect("id");
    assert_eq!(gone_previous(&f.roots, id).as_deref(), Some("1.0"));
    let undone = f.undo(&third);
    assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
    let versions = |current: &str, previous: Option<&str>| {
        Some(AppimageVersions {
            current: Some(current.into()),
            previous: previous.map(Into::into),
        })
    };
    assert!(undone.effects.contains(&Effect::Appimage {
        name: NAME.into(),
        before: versions("3.0", Some("2.0")),
        after: versions("2.0", None),
    }));
    assert_eq!(app.links().expect("links"), links(2, 0));
    assert!(app.tree(Version(2)).is_dir() && !app.tree(Version(3)).exists());
    // Byte for byte but for the older previous: its files and its link.
    let gone = |key: &str| key.contains("/v1/") || key.ends_with("/previous");
    let kept = |tree: BTreeMap<String, Vec<u8>>| {
        tree.into_iter()
            .filter(|(k, _)| !gone(k) && !k.contains("/v3/") && !k.ends_with("profiles.json"))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(kept(f.tree()), kept(before));

    // The undo can be undone: the newer file was kept.
    let redone = f.undo(&undone);
    assert_eq!(redone.status, ResultStatus::Applied, "{redone:?}");
    assert_eq!(app.links().expect("links"), links(3, 2));
}

#[test]
fn rollback_swaps_and_a_running_instance_keeps_its_tree() {
    let f = Fixture::new("rollback");
    f.install("1.0", SigFacts::Unsigned);
    f.store.0.running.set(true);
    f.update("2.0");
    let app = f.app();
    assert!(app.tree(Version(1)).is_dir());
    assert_eq!(f.installed().state.cleanup_pending, [Version(1)]);
    f.store.0.running.set(false);
    let image = Fixture::facts(Version(1), "1.0", SigFacts::Unsigned);
    let plan = rollback(&f.ctx(), &f.installed(), &image).expect("plan");
    let done = f.commit(&plan, Action::AppimageRollback { name: NAME.into() });
    assert_eq!(app.links().expect("links"), links(1, 2));
    assert!(!app.tree(Version(2)).exists());
    assert_eq!(std::fs::read(app.icon("png")).expect("icon"), b"1.0");
    assert_eq!(f.undo(&done).status, ResultStatus::Applied);
    assert_eq!(app.links().expect("links"), links(2, 1));
    assert_eq!(std::fs::read(app.icon("png")).expect("icon"), b"2.0");
}

#[test]
fn an_instance_started_after_the_plan_keeps_its_files() {
    let f = Fixture::new("late-start");
    f.install("1.0", SigFacts::Unsigned);
    f.update("2.0");
    let image = f.image("3.0", SigFacts::Unsigned);
    let plan = update(&f.ctx(), &f.installed(), &image).expect("plan");
    f.store.0.running.set(true);
    f.commit(&plan, Action::AppimageUpdate { name: NAME.into() });
    let app = f.app();
    assert_eq!(app.links().expect("links"), links(3, 2));
    assert!(app.file(Version(1)).is_file() && app.tree(Version(2)).is_dir());
    // v2 is `previous`: listed so the sweep runs, which keeps its file.
    assert_eq!(
        f.installed().state.cleanup_pending,
        [Version(1), Version(2)]
    );
}

fn remove_it(f: &Fixture) -> ActionResult {
    let plan = remove(&f.ctx(), &f.installed(), 3600, &|name| {
        name == format!("{NAME}-v2.AppImage")
    })
    .expect("plan");
    f.commit(&plan, Action::AppimageRemove { name: NAME.into() })
}

#[test]
fn remove_plans_trash_and_keeps_home() {
    let f = Fixture::new("remove");
    f.install("1.0", signed("F"));
    let image = f.image("2.0", signed("F"));
    let plan = update(&f.ctx(), &f.installed(), &image).expect("plan");
    f.commit(&plan, Action::AppimageUpdate { name: NAME.into() });
    std::fs::write(f.places.home(NAME).join("note"), "mine").expect("note");
    let before = f.tree();
    let done = remove_it(&f);

    let app = f.app();
    let trash = f.places.data_home.join("Trash");
    let current = trash.join(format!("files/{NAME}-v2.2.AppImage"));
    let previous = trash.join(format!("files/{NAME}-v1.AppImage"));
    assert!(done.effects.contains(&Effect::Trash {
        path: app.file(Version(2)).display().to_string(),
        trashed_as: current.display().to_string(),
    }));
    assert_eq!(std::fs::read(&current).expect("current"), b"2.0");
    assert_eq!(std::fs::read(&previous).expect("previous"), b"1.0");
    let info = std::fs::read_to_string(trash.join(format!("info/{NAME}-v1.AppImage.trashinfo")))
        .expect("info");
    assert_eq!(
        info,
        format!(
            "[Trash Info]\nPath={}\nDeletionDate=2026-12-26T13:00:00\n",
            app.file(Version(1)).display()
        )
    );
    // Only the pin stays, with the home it answers for.
    let left: Vec<_> = std::fs::read_dir(app.dir())
        .expect("dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(app.key_json().is_file() && app.key_gpg().is_file());
    assert!(!f.places.profile(NAME).exists() && !f.places.entry(NAME).exists());
    assert!(f.places.home(NAME).join("note").is_file());

    let undone = f.undo(&done);
    assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
    // Trees of `previous` are not extracted again, and the trash directories stay.
    let mut want = before;
    want.retain(|k, _| !k.contains("/v1/tree") && !k.ends_with("v1/icon.png"));
    assert_eq!(f.tree(), want);
    // Removing again, by undoing the undo, works.
    assert_eq!(f.undo(&undone).status, ResultStatus::Applied);
    assert!(!app.state_json().exists() && previous.is_file());
}

#[test]
fn encoded_paths_keep_slashes_only() {
    assert_eq!(
        trash_info(Path::new("/a b/ñ%"), UNIX_EPOCH, -3600),
        "[Trash Info]\nPath=/a%20b/%C3%B1%25\nDeletionDate=1970-01-01T00:00:00\n"
    );
}

#[test]
fn undo_of_remove_needs_both_trash_files() {
    for gone in ["files", "info"] {
        let f = Fixture::new(&format!("trash-{gone}"));
        f.install("1.0", SigFacts::Unsigned);
        f.update("2.0");
        let done = remove_it(&f);
        let name = format!("{NAME}-v1.AppImage");
        let path = f.places.data_home.join("Trash").join(gone);
        let path = if gone == "info" {
            path.join(format!("{name}.trashinfo"))
        } else {
            path.join(name)
        };
        std::fs::remove_file(path).expect("remove");
        let before = f.tree();
        let undone = f.undo(&done);
        assert_eq!(
            (undone.status, undone.reason),
            (ResultStatus::Refused, Some(Reason::ChangedSince)),
            "{gone}"
        );
        assert_eq!(f.tree(), before);
    }
}

#[test]
fn sandbox_off_switches_are_dropped_in_any_spelling() {
    for arg in [
        "--no-sandbox",
        "--no-sandbox=1",
        "--disable-gpu-sandbox",
        "--disable-setuid-sandbox",
        "--disable-seccomp-filter-sandbox=true",
    ] {
        assert!(turns_sandbox_off(arg), "{arg}");
    }
    for arg in ["--x", "--no-sandboxing", "--disable-gpu", "--sandbox"] {
        assert!(!turns_sandbox_off(arg), "{arg}");
    }
}

#[test]
fn a_new_profile_owns_no_bus_name() {
    let f = Fixture::new("own");
    f.install("1.0", SigFacts::Unsigned);
    let text = f.installed().profile.expect("profile");
    assert!(
        crate::profile::parse(&text).expect("parse").own.is_empty(),
        "{text}"
    );
}

#[test]
fn a_kept_home_answers_to_the_kept_pin() {
    let f = Fixture::new("kept-pin");
    f.install("1.0", signed("F"));
    remove_it(&f);
    let app = f.app();
    assert!(app.key_json().is_file() && app.key_gpg().is_file());
    assert!(f.places.home(NAME).is_dir());
    let try_install = |content: &str, signature: SigFacts| {
        let image = f.image(content, signature);
        install(
            &f.ctx(),
            NAME,
            &image,
            Grants {
                network: false,
                dri: false,
                pulseaudio: false,
            },
            false,
            None,
            Leftover::read(&f.places, NAME),
        )
    };
    for signature in [signed("G"), SigFacts::Unsigned] {
        assert!(matches!(
            try_install("2.0", signature),
            Err(Stop::Refused(Reason::ReviewNeeded))
        ));
    }
    // The same key keeps its pin as it is.
    let plan = try_install("2.1", signed("F")).expect("same key");
    assert!(
        !plan
            .files
            .iter()
            .any(|op| matches!(op, FileOp::Store { path, .. } if *path == app.key_json()))
    );
    // Without the home, the old pin has nothing to answer for.
    std::fs::remove_dir_all(f.places.home(NAME)).expect("home");
    let plan = try_install("3.0", SigFacts::Unsigned).expect("plan");
    f.commit(
        &plan,
        Action::AppimageInstall {
            path: "/x.AppImage".into(),
            sha256: sha256::hex(b"3.0"),
            replace: false,
            grants: Grants {
                network: false,
                dri: false,
                pulseaudio: false,
            },
        },
    );
    assert!(!app.key_json().exists() && f.installed().pin.is_none());
}

#[test]
fn x11_follows_the_version_and_otherwise_the_person() {
    let f = Fixture::new("x11");
    f.install("1.0", SigFacts::Unsigned);
    let path = f.places.profile(NAME);
    let text = || std::fs::read_to_string(&path).expect("profile");
    let on = || parse(&text()).expect("profile").values.x11;
    let by_hand = |value| {
        let mut profile = parse(&text()).expect("profile");
        profile.values.x11 = value;
        std::fs::write(&path, render(&profile)).expect("write");
    };
    // A Calisto before 0.12 still reads both files.
    assert!(!on() && !f.installed().state_text.contains("x11"));

    let before = text();
    let needs = f.update_x11("2.0", true);
    assert!(on() && f.installed().state.x11);
    assert_eq!(f.undo(&needs).status, ResultStatus::Applied);
    assert_eq!(text(), before);
    assert!(!f.installed().state.x11);

    // Back to one that does not need it, as an update or as a rollback.
    f.update_x11("2.1", true);
    let image = Fixture::facts(
        f.installed().links.previous.expect("previous"),
        "1.0",
        SigFacts::Unsigned,
    );
    let plan = rollback(&f.ctx(), &f.installed(), &image).expect("plan");
    f.commit(&plan, Action::AppimageRollback { name: NAME.into() });
    assert!(!on());
    let previous = f.installed().links.previous.expect("previous");
    let mut image = Fixture::facts(previous, "2.1", SigFacts::Unsigned);
    image.x11 = true;
    let plan = rollback(&f.ctx(), &f.installed(), &image).expect("plan");
    f.commit(&plan, Action::AppimageRollback { name: NAME.into() });
    assert!(on());
    f.update("3.0");
    assert!(!on());

    // Neither version needs it: what the person chose stays.
    by_hand(true);
    f.update("4.0");
    assert!(on());
    // Turned off by hand, and the next one needs it all the same.
    f.update_x11("5.0", true);
    by_hand(false);
    f.update_x11("6.0", true);
    assert!(on());
}
