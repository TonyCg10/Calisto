//! Golden output of `calisto appimage` against a fake service, and one offline install and undo over a fixture
//! image in temporary directories. Nothing of the person's is touched and no image is run.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::process::{Command as Process, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use calisto_appimage::testkit::{FixtureSpec, Node, build_image};
use calisto_proto::{CheckResult, JournalState, JournalSummary};
use serde_json::{Value, json};

use super::*;

struct Tmp(PathBuf);

impl Tmp {
    fn new(label: &str) -> Tmp {
        let dir = std::env::temp_dir().join(format!("calisto-acmd-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Tmp(dir)
    }

    fn env(&self) -> Env {
        let home = self.0.join("home");
        Env {
            config_home: home.join(".config"),
            data_home: home.join(".local/share"),
            state_dir: home.join(".local/state/calisto"),
            data_dirs: Vec::new(),
            // 2026-12-24T12:00:00Z
            now: UNIX_EPOCH + Duration::from_secs(1_798_113_600),
            utc_offset: 3600,
            cwd: PathBuf::new(),
            home,
        }
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const KRITA_KEY: &str = "7A1D33C09E4B1F520C8E6B4AD2F18C0355E7A9B4";
const NEW_KEY: &str = "B8E25D0713C9A4F67E30D91B06C28A5FE3471D9C";

fn app(key: &str, name: &str, version: &str) -> Value {
    json!({"key":key,"name":name,"profile":key,"entry":format!("{key}.desktop"),"icon":null,
           "version":version,"installed_at":"2026-12-24T09:30:00Z","file_bytes":121 << 20,
           "tree_bytes":366 << 20,
           "signature":{"state":"unsigned","fingerprint":null,"uid":null,"pinned_at":null,"since_version":null},
           "update":{"kind":"none","line":null,"where":null,"checked_at":null,"available":null,"error":null},
           "previous":null,"review":null,"scan":{"state":"clean","at":null,"detail":null},
           "electron":false,"proposals":[],"running":0,"cleanup_pending":false,"job":null,
           "last_failure":null})
}

fn signed(mut item: Value, fingerprint: &str, uid: &str) -> Value {
    item["signature"] = json!({"state":"signed","fingerprint":fingerprint,"uid":uid,
        "pinned_at":"2026-12-20T17:12:00Z","since_version":null});
    item
}

fn obsidian() -> Value {
    let mut item = app("obsidian", "Obsidian", "1.9.10");
    item["update"] = json!({"kind":"github",
        "line":"gh-releases-zsync|obsidianmd|obsidian-releases|latest|Obsidian-*.AppImage.zsync",
        "where":"api.github.com","checked_at":"2026-12-24T08:40:00Z","available":null,"error":null});
    item["previous"] = json!({"version":"1.9.4","file_bytes":118 << 20});
    item
}

fn krita(version: &str, available: Option<&str>) -> Value {
    let mut item = signed(
        app("krita", "Krita", version),
        KRITA_KEY,
        "Krita (AppImage signing key)",
    );
    item["update"] = json!({"kind":"zsync","line":"zsync|https://download.kde.org/k.zsync",
        "where":"download.kde.org","checked_at":"2026-12-24T09:30:00Z","available":available,"error":null});
    item
}

fn kdenlive() -> Value {
    let mut item = signed(
        app("kdenlive", "Kdenlive", "25.08.3"),
        "0F3C98A144D7E2B06A19C5E82B7D4F6091AE3C27",
        "Kdenlive release key",
    );
    item["update"] = krita("x", None)["update"].clone();
    item["review"] = json!({"version":"25.12.0","kind":"key_changed","fingerprint":NEW_KEY,
        "uid":"KDE e.V. AppImage key","since":"2026-12-24T08:41:00Z"});
    item
}

fn inspected() -> Inspected {
    serde_json::from_value(json!({"name":"krita","display":"Krita","sha256":"ab","version":"5.2.9",
        "file_bytes":196 << 20,"tree_bytes_estimate":412 << 20,
        "signature":{"state":"signed","fingerprint":KRITA_KEY,"uid":"Krita (AppImage signing key)","pin":"new"},
        "update":{"kind":"zsync","line":"zsync|https://download.kde.org/k.zsync","where":"download.kde.org"},
        "electron":false,"x11":null,
        "proposals":[{"key":"dri","why":"usr/lib/libGL.so.1: libGL.so"},
                     {"key":"pulseaudio","why":"usr/lib/libpulse.so.0: libpulse.so"}],
        "exists":null}))
    .unwrap()
}

fn record(id: &str, kind: ActionKind) -> JournalItem {
    JournalItem {
        key: id.to_owned(),
        at: "2026-12-24T12:00:00Z".to_owned(),
        summary: vec![JournalSummary {
            kind,
            app: None,
            unit: None,
        }],
        state: JournalState::Applied,
        undoable: true,
    }
}

/// A fake service: the area as it reads at each `get` (the last one stays), what it answers, and what it saw.
struct Fake {
    areas: RefCell<VecDeque<Vec<Value>>>,
    inspected: Option<Inspected>,
    x11_ready: Option<bool>,
    checked: Vec<CheckResult>,
    answer: ActionResult,
    /// The journal after the first `act`.
    records: Vec<JournalItem>,
    seen: RefCell<Vec<Request>>,
}

impl Fake {
    fn new(areas: Vec<Vec<Value>>) -> Fake {
        Fake {
            areas: RefCell::new(areas.into()),
            inspected: None,
            x11_ready: None,
            checked: Vec::new(),
            answer: result(ResultStatus::Applied, Some("j-000061")),
            records: Vec::new(),
            seen: RefCell::new(Vec::new()),
        }
    }

    fn ask(&self, request: &Request) -> Result<Message, ClientError> {
        self.seen.borrow_mut().push(request.clone());
        Ok(match request {
            Request::Get {
                area: Area::Overview,
                ..
            } => Message::Snapshot {
                area: Area::Overview,
                revision: 1,
                truncated: false,
                items: vec![crate::profile_cmd::tests::overview(self.x11_ready)],
            },
            Request::Get { area, .. } => {
                let mut areas = self.areas.borrow_mut();
                let items = if areas.len() > 1 {
                    areas.pop_front().unwrap_or_default()
                } else {
                    areas.front().cloned().unwrap_or_default()
                };
                Message::Snapshot {
                    area: *area,
                    revision: 1,
                    truncated: false,
                    items,
                }
            }
            Request::AppimageInspect { .. } => match &self.inspected {
                Some(found) => Message::Inspected(Box::new(found.clone())),
                None => Message::Result(refused_result(Some(Reason::Type1), false)),
            },
            Request::AppimageCheck { .. } => Message::Checked {
                results: self.checked.clone(),
            },
            Request::Act { .. } => Message::Result(self.answer.clone()),
            _ => return Err(ClientError::Closed),
        })
    }

    fn acts(&self) -> Vec<Action> {
        self.seen
            .borrow()
            .iter()
            .filter_map(|r| match r {
                Request::Act { actions, .. } => Some(actions[0].clone()),
                _ => None,
            })
            .collect()
    }
}

fn result(status: ResultStatus, undo: Option<&str>) -> ActionResult {
    ActionResult {
        status,
        dry_run: false,
        undo_id: undo.map(str::to_owned),
        reason: None,
        warnings: Vec::new(),
        effects: Vec::new(),
        protected_by: Vec::new(),
        job: None,
    }
}

fn run_with(
    env: &Env,
    fake: Option<&Fake>,
    here: Option<&local::Env>,
    flags: Flags,
    input: &str,
    command: &AppimageCommand,
) -> (Result<Done, Stop>, String) {
    let mut ask = |req: &Request| match fake {
        Some(f) => f.ask(req),
        None => Err(ClientError::NotRunning),
    };
    let journal = || match fake {
        Some(f) if !f.acts().is_empty() => f.records.clone(),
        _ => Vec::new(),
    };
    let mut input = input.as_bytes();
    let mut out = Vec::new();
    let options = RenderOptions {
        width: 80,
        colour: false,
        now: env.now,
        all: false,
    };
    let result = Cmd {
        ask: &mut ask,
        local: here.ok_or("no local"),
        journal: &journal,
        cancel: &|| Arc::new(AtomicBool::new(false)),
        pause: Duration::ZERO,
        input: &mut input,
        out: &mut out,
        env,
        flags,
        options: &options,
    }
    .run(command);
    (result, String::from_utf8(out).unwrap())
}

fn run(env: &Env, fake: &Fake, input: &str, command: &AppimageCommand) -> (bool, String) {
    let (done, out) = run_with(env, Some(fake), None, Flags::default(), input, command);
    (matches!(done, Ok(Done::Ok)), out)
}

#[test]
fn the_list_matches_the_preview() {
    let tmp = Tmp::new("list");
    let fake = Fake::new(vec![vec![
        obsidian(),
        krita("5.2.9", Some("5.2.10")),
        kdenlive(),
    ]]);
    let (ok, out) = run(&tmp.env(), &fake, "", &AppimageCommand::List);
    assert!(ok);
    assert_eq!(
        out,
        "AppImage    versión   firma                 actualización
Obsidian    1.9.10    sin firma             al día            (GitHub · obsidianmd/obsidian-releases)
Krita       5.2.9     clave … 55E7 A9B4     hay 5.2.10        (download.kde.org)
Kdenlive    25.08.3   clave … 91AE 3C27     25.12.0 espera revisión: otra clave
"
    );
    let (ok, out) = run(
        &tmp.env(),
        &Fake::new(vec![Vec::new()]),
        "",
        &AppimageCommand::List,
    );
    assert!(ok);
    assert_eq!(
        out,
        "No hay AppImage instalados. Para instalar uno: calisto appimage instalar RUTA\n"
    );
}

#[test]
fn install_shows_the_sheet_asks_each_proposal_and_follows_the_job() {
    let tmp = Tmp::new("install");
    let env = tmp.env();
    let mut running = krita("5.2.9", None);
    running["job"] = json!({"kind":"install","phase":"extract","done":0,"total":null});
    let mut fake = Fake::new(vec![Vec::new(), vec![running], vec![krita("5.2.9", None)]]);
    fake.inspected = Some(inspected());
    fake.answer = result(ResultStatus::Accepted, None);
    fake.records = vec![record("j-000061", ActionKind::AppimageInstall)];
    let command = AppimageCommand::Install("/d/krita-5.2.9-x86_64.AppImage".to_owned());
    let (ok, out) = run(&env, &fake, "s\nn\ns\n", &command);
    assert!(ok, "{out}");
    assert_eq!(
        out,
        "Krita 5.2.9 · AppImage tipo 2 · 196 MB
Firmado: «Krita (AppImage signing key)», huella 7A1D 33C0 9E4B 1F52 0C8E  6B4A D2F1 8C03 55E7 A9B4
  Es la primera vez: Calisto fijará esta clave.
Actualizaciones: zsync|https://download.kde.org/k.zsync
Antivirus: se analiza al instalar.

Se crea:
  ~/.local/share/calisto/appimages/krita/current/            412 MB extraídos, sin ejecutar nada
  ~/.config/calisto/profiles/krita.toml                      sin red, sin GPU, sin sonido, sin tus archivos
  ~/.local/share/applications/org.calisto.run.krita.desktop  la entrada del menú, aislada
  ~/.local/share/calisto/homes/org.calisto.run.krita/        su casa propia
Calisto propone (no marcado): GPU (trae libGL), sonido (trae libpulse).

¿Darle la GPU? Trae libGL (s/N) ¿Darle el sonido? Trae libpulse (s/N) 
¿Seguir? Escribe «s» para confirmar: Antivirus: limpio.
Hecho. Para deshacerlo: calisto undo j-000061
"
    );
    assert_eq!(
        fake.acts(),
        [Action::AppimageInstall {
            path: "/d/krita-5.2.9-x86_64.AppImage".to_owned(),
            sha256: "ab".to_owned(),
            replace: false,
            grants: Grants {
                network: false,
                dri: true,
                pulseaudio: false
            },
        }]
    );
}

#[test]
fn yes_grants_nothing_and_refusals_change_nothing() {
    let tmp = Tmp::new("yes");
    let env = tmp.env();
    let command = AppimageCommand::Install("/d/a.AppImage".to_owned());
    let mut fake = Fake::new(vec![Vec::new()]);
    fake.inspected = Some(inspected());
    let yes = Flags {
        yes: true,
        ..Flags::default()
    };
    let (done, out) = run_with(&env, Some(&fake), None, yes, "", &command);
    assert!(matches!(done, Ok(Done::Ok)), "{out}");
    assert!(!out.contains("(s/N)") && !out.contains("¿Seguir?"), "{out}");
    let Action::AppimageInstall { grants, .. } = &fake.acts()[0] else {
        panic!("not an install");
    };
    assert!(!grants.network && !grants.dri && !grants.pulseaudio);

    let mut x11 = inspected();
    x11.x11 = Some(calisto_proto::X11Rule::LoadsX11Only);
    fake = Fake::new(vec![Vec::new()]);
    fake.inspected = Some(x11);
    let (done, out) = run_with(&env, Some(&fake), None, yes, "", &command);
    assert!(matches!(done, Ok(Done::Refused)));
    assert!(out.contains("No: Krita necesita X11 ("), "{out}");
    assert!(
        out.contains("calisto-session no dice si puede darle uno propio"),
        "{out}"
    );
    assert!(fake.acts().is_empty());
    let json = Flags { json: true, ..yes };
    let (done, out) = run_with(&env, Some(&fake), None, json, "", &command);
    assert!(matches!(done, Ok(Done::Refused)));
    assert!(out.contains("\"reason\":\"x11_required\""), "{out}");
    assert!(fake.acts().is_empty());

    fake.x11_ready = Some(true);
    let (done, out) = run_with(&env, Some(&fake), None, yes, "", &command);
    assert!(matches!(done, Ok(Done::Ok)), "{out}");
    assert!(
        out.contains("tendrá un servidor X11 solo para ella"),
        "{out}"
    );
    assert_eq!(fake.acts().len(), 1);

    let fake = Fake::new(vec![Vec::new()]);
    let (done, out) = run_with(&env, Some(&fake), None, Flags::default(), "", &command);
    assert!(matches!(done, Ok(Done::Refused)));
    assert_eq!(
        out,
        "No se hizo: es un AppImage de tipo 1, que Calisto no instala.\n"
    );

    let mut fake = Fake::new(vec![Vec::new()]);
    fake.inspected = Some(inspected());
    let (_, out) = run(&env, &fake, "n\nn\nno\n", &command);
    assert!(out.ends_with("No se ha cambiado nada.\n"), "{out}");
    assert!(fake.acts().is_empty());
}

#[test]
fn check_says_what_is_new_and_what_waits() {
    let tmp = Tmp::new("check");
    let mut fake = Fake::new(vec![vec![krita("5.2.9", Some("5.2.10")), kdenlive()]]);
    fake.checked = vec![
        CheckResult {
            name: "krita".to_owned(),
            available: Some("5.2.10".to_owned()),
            error: None,
        },
        CheckResult {
            name: "kdenlive".to_owned(),
            available: Some("25.12.0".to_owned()),
            error: None,
        },
    ];
    let (ok, out) = run(&tmp.env(), &fake, "", &AppimageCommand::Check(None));
    assert!(ok);
    assert_eq!(
        out,
        "Krita: hay 5.2.10. Kdenlive: 25.12.0 firmada con otra clave, revísala en Barita o con «calisto appimage revisar kdenlive».\n"
    );
}

#[test]
fn update_reports_the_download_and_the_version_kept() {
    let tmp = Tmp::new("update");
    let env = tmp.env();
    let before = krita("5.2.9", Some("5.2.10"));
    let mut downloading = before.clone();
    downloading["job"] = json!({"kind":"update","phase":"download","done":1,"total":201 << 20});
    let mut fake = Fake::new(vec![
        vec![before.clone()],
        vec![before],
        vec![downloading],
        vec![krita("5.2.10", None)],
    ]);
    fake.answer = result(ResultStatus::Accepted, None);
    fake.records = vec![record("j-000062", ActionKind::AppimageUpdate)];
    let command = AppimageCommand::Update("krita".to_owned());
    let (ok, out) = run(&env, &fake, "", &command);
    assert!(ok, "{out}");
    assert_eq!(
        out,
        "Descargando Krita 5.2.10 de download.kde.org … 201 MB
Coincide con lo publicado (SHA-1 del .zsync) y con la clave fijada.
La 5.2.9 se guarda como versión anterior. Hecho. Para deshacerlo: calisto undo j-000062
"
    );
}

#[test]
fn a_failed_job_says_why() {
    let tmp = Tmp::new("failed");
    let before = krita("5.2.9", Some("5.2.10"));
    let mut failed = before.clone();
    failed["last_failure"] = json!({"at":"2026-12-24T12:00:00Z","reason":"mismatch","detail":null});
    let mut fake = Fake::new(vec![vec![before.clone()], vec![before], vec![failed]]);
    fake.answer = result(ResultStatus::Accepted, None);
    let command = AppimageCommand::Update("krita".to_owned());
    let (ok, out) = run(&tmp.env(), &fake, "", &command);
    assert!(!ok);
    assert_eq!(out, "No se hizo: el archivo no coincide con lo esperado.\n");
}

#[test]
fn rollback_and_remove_say_what_moves_before_asking() {
    let tmp = Tmp::new("back");
    let env = tmp.env();
    let mut item = krita("5.2.10", None);
    item["previous"] = json!({"version":"5.2.9","file_bytes":1});
    let fake = Fake::new(vec![vec![item]]);
    let command = AppimageCommand::Rollback("krita".to_owned());
    let (ok, out) = run(&env, &fake, "s\n", &command);
    assert!(ok);
    assert_eq!(
        out,
        "Krita vuelve a la 5.2.9 (se extrae de nuevo, unos segundos). La 5.2.10 queda como anterior.
¿Seguir? Escribe «s» para confirmar: Hecho.
"
    );

    let mut fake = Fake::new(vec![vec![obsidian()]]);
    fake.answer = result(ResultStatus::Applied, Some("j-000063"));
    let command = AppimageCommand::Remove("obsidian".to_owned());
    let (ok, out) = run(&env, &fake, "s\n", &command);
    assert!(ok);
    assert_eq!(
        out,
        "Se borran su contenido extraído (366 MB), su perfil y su entrada del menú.
Sus dos archivos .AppImage (1.9.10 y 1.9.4) van a la papelera: deshacer los saca de ahí.
Su casa propia se queda: ~/.local/share/calisto/homes/org.calisto.run.obsidian/
¿Seguir? Escribe «s» para confirmar: Hecho. Para deshacerlo: calisto undo j-000063
"
    );
}

#[test]
fn review_prints_both_fingerprints_and_needs_the_typed_name() {
    let tmp = Tmp::new("review");
    let env = tmp.env();
    let command = AppimageCommand::Review("kdenlive".to_owned());
    let fake = Fake::new(vec![vec![kdenlive()]]);
    let (ok, out) = run(&env, &fake, "\n", &command);
    assert!(ok);
    assert_eq!(
        out,
        "Kdenlive 25.12.0: otra clave
Las versiones anteriores venían firmadas con la clave que Calisto fijó. Esta viene firmada con otra. Puede ser que hayan cambiado de clave, o un archivo que no es suyo.

fijada   0F3C 98A1 44D7 E2B0 6A19
         C5E8 2B7D 4F60 91AE 3C27
         «Kdenlive release key»
         desde el 20 dic, 18:12
nueva    B8E2 5D07 13C9 A4F6 7E30
         D91B 06C2 8A5F E347 1D9C
         «KDE e.V. AppImage key»

Compruébalo en la web del proyecto antes de aceptar. Si aceptas, la clave nueva queda fijada y la vieja deja de valer. Si no, todo sigue como está y Calisto volverá a preguntarte con la siguiente versión.
Escribir el nombre evita aceptar sin querer. No para a un programa tuyo que ya actúe como tú.
Escribe «kdenlive» para aceptar: No se ha cambiado nada.
"
    );
    assert!(fake.acts().is_empty());
    let (ok, out) = run(&env, &fake, "kdenlive\n", &command);
    assert!(ok);
    assert!(
        out.ends_with("Kdenlive: clave nueva aceptada. Instalada la 25.12.0. Para deshacerlo: calisto undo j-000061\n"),
        "{out}"
    );
    assert_eq!(
        fake.acts(),
        [Action::AppimageKeyAccept {
            name: "kdenlive".to_owned(),
            fingerprint: Some(NEW_KEY.to_owned()),
            typed: "kdenlive".to_owned(),
        }]
    );
}

/// The reader of this build, when this system can box it.
fn reader() -> Option<PathBuf> {
    let boxes = Process::new("/usr/bin/bwrap")
        .args([
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "/usr/bin/true",
        ])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !boxes {
        return None;
    }
    let built = Process::new(env!("CARGO"))
        .args(["build", "-q", "-p", "calisto-appimage"])
        .args(["--bin", "calisto-appimage-read"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .is_ok_and(|s| s.success());
    let test = std::env::current_exe().ok()?;
    let reader = test.parent()?.parent()?.join("calisto-appimage-read");
    (built && reader.is_file()).then_some(reader)
}

fn here(env: &Env, reader: PathBuf, tmp: &Path) -> local::Env {
    let state_home = env.state_dir.parent().unwrap().to_owned();
    local::Env {
        places: calisto_core::appimage::plan::Places {
            data_home: env.data_home.clone(),
            config_home: env.config_home.clone(),
            state_home,
        },
        cache_home: env.home.join(".cache"),
        offered: calisto_core::profile::Offered::default(),
        installations: Vec::new(),
        roots: calisto_core::Roots {
            overrides: env.data_home.join("flatpak/overrides"),
            installations: Vec::new(),
            journal: env.state_dir.join("journal"),
            drift_state: env.state_dir.join("drift.json"),
            scan: calisto_core::ScanRoots {
                home: env.home.clone(),
                quarantine: env.data_home.join("calisto/quarantine"),
                allow: env.state_dir.join("scan/allow.json"),
                paths: env.state_dir.join("scan/paths.json"),
            },
            enabled: true,
        },
        kill_switch: tmp.join("no-kill"),
        tools: local::Tools {
            reader,
            bwrap: "/usr/bin/bwrap".into(),
            curl: "/usr/bin/curl".into(),
            gpg: "/usr/bin/gpg".into(),
            gpgv: "/usr/bin/gpgv".into(),
            units: false,
            cacert: None,
            github_api: "https://127.0.0.1:1".to_owned(),
            x11: [tmp.join("satellite"), tmp.join("xwayland")],
        },
        updates: true,
    }
}

#[test]
fn with_the_service_stopped_it_installs_here_and_undo_takes_it_back() {
    let Some(reader) = reader() else {
        eprintln!("skipped: bwrap with user namespaces is not available here");
        return;
    };
    let tmp = Tmp::new("offline");
    let env = tmp.env();
    let here = here(&env, reader, &tmp.0);
    for dir in [&env.data_home, &env.config_home, &env.state_dir] {
        fs::create_dir_all(dir).unwrap();
    }
    let entry = "[Desktop Entry]\nType=Application\nName=App\nExec=AppRun %U\nIcon=app\n\
                 X-AppImage-Version=1.0\nCategories=Utility;\n";
    let image = tmp.0.join("App-1.0.AppImage");
    let spec = FixtureSpec {
        nodes: vec![
            Node::file("AppRun", b"#!/bin/sh\n", 0o755),
            Node::file("app.desktop", entry.as_bytes(), 0o644),
            Node::file("app.png", b"\x89PNG\r\n\x1a\n\0\0\0\0", 0o644),
        ],
        ..FixtureSpec::default()
    };
    fs::write(&image, build_image(&spec)).unwrap();
    let yes = Flags {
        yes: true,
        ..Flags::default()
    };
    let command = AppimageCommand::Install(image.to_string_lossy().into_owned());
    let store = env.data_home.join("calisto/appimages");

    let dry = Flags {
        dry_run: true,
        ..Flags::default()
    };
    let (done, out) = run_with(&env, None, Some(&here), dry, "", &command);
    assert!(matches!(done, Ok(Done::Ok)), "{out}");
    assert!(
        out.ends_with("Prueba hecha: no se ha cambiado nada.\n"),
        "{out}"
    );

    let (done, out) = run_with(&env, None, Some(&here), yes, "", &command);
    assert!(matches!(done, Ok(Done::Ok)), "{out}");
    assert!(
        out.contains("Antivirus: sin análisis, el servicio está parado."),
        "{out}"
    );
    let id = out
        .trim_end()
        .rsplit_once("calisto undo ")
        .expect("an undo id")
        .1
        .to_owned();
    let installed = local::list(&here);
    assert_eq!(installed.len(), 1);
    let name = installed[0].key.clone();
    assert!(store.join(&name).join("current/tree/AppRun").is_file());
    let (done, out) = run_with(
        &env,
        None,
        Some(&here),
        Flags::default(),
        "",
        &AppimageCommand::List,
    );
    assert!(matches!(done, Ok(Done::Ok)));
    assert!(out.contains("App         1.0       sin firma"), "{out}");

    let mut portal = crate::offline::CliPortal::new(&env.state_dir);
    portal.appimages = Some(crate::offline::OfflineTrees(here.clone()));
    let undone = calisto_core::undo_journal(&id, &here.roots, &portal, "2026-12-26T00:00:00Z");
    assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
    assert!(local::list(&here).is_empty());
    assert!(!store.join(&name).join("current").exists());
}
