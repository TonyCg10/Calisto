//! `AppImage` session tests: the real reader in bwrap over fixture images, `openssl s_server` as the TLS server,
//! throwaway gpg keys and a temporary home. Nothing of the person's is touched and nothing leaves 127.0.0.1.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use calisto_appimage::testkit::{FixtureSpec, Node, build_image};
use calisto_appimage::updinfo::UpdateSource;
use calisto_appimage::zsync::Control;
use calisto_core::appimage::plan::Places;
use calisto_core::appimage::store::{App, State, Version, read_state};
use calisto_core::profile::Offered;
use calisto_core::scan::allow::{Allow, AllowEntry};
use calisto_core::scan::{DirEntry, Meta, Process, TargetFs};
use calisto_core::{AvConfig, Roots, ScanRoots, sha256, undo_journal};
use calisto_proto::{
    Action, ActionResult, Grants, JobPhase, Message, Reason, Request, ResultStatus, ReviewKind,
    ScanState,
};

use super::jobs::Trees;
use super::{Env, Failure, Hub, JobLock, Progress, Run, Tools, area, cleanup, fetch, flag};
use crate::actions::ActionsBackend;
use crate::profiles::ProfileEnv;
use crate::scan::fake;
use crate::scan::jobs::{Jobs, LateNotice, ScanEnv, Settings, Worker};
use crate::scan::move_::{Notifier, Quarantiner};
use crate::scan::places::{Places as ScanPlaces, RealFs};
use crate::scan::quiet::QuietReading;
use crate::scan::quiet::fake::FakeQuiet;
use crate::testutil::{TempDir, ask_at};
use crate::{Service, scan};

const NOW: &str = "2026-12-26T00:00:00Z";

/// The reader of this build, when this system can box it.
fn reader() -> Option<PathBuf> {
    static READER: OnceLock<Option<PathBuf>> = OnceLock::new();
    READER
        .get_or_init(|| {
            let boxes = Command::new("/usr/bin/bwrap")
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
            let built = Command::new(env!("CARGO"))
                .args(["build", "-q", "-p", "calisto-appimage"])
                .args(["--bin", "calisto-appimage-read"])
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .status()
                .is_ok_and(|s| s.success());
            let test = std::env::current_exe().ok()?;
            let reader = test.parent()?.parent()?.join("calisto-appimage-read");
            (built && reader.is_file()).then_some(reader)
        })
        .clone()
}

/// A throwaway signing key in its own `GNUPGHOME`.
struct Key {
    home: TempDir,
    fingerprint: String,
}

impl Key {
    fn gpg(home: &Path) -> Command {
        let mut command = Command::new("/usr/bin/gpg");
        command
            .args(["--batch", "--no-tty", "--pinentry-mode", "loopback"])
            .args(["--passphrase", ""])
            .arg("--homedir")
            .arg(home)
            .stderr(Stdio::null());
        command
    }

    fn new(uid: &str) -> Key {
        let home = TempDir::new("gpg");
        fs::set_permissions(
            home.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .expect("mode");
        let made = Key::gpg(home.path())
            .args(["--quick-generate-key", uid, "ed25519", "sign", "never"])
            .status()
            .expect("gpg");
        assert!(made.success(), "no key");
        let listed = Key::gpg(home.path())
            .args(["--with-colons", "--list-keys"])
            .output()
            .expect("gpg");
        let fingerprint = String::from_utf8_lossy(&listed.stdout)
            .lines()
            .find(|l| l.starts_with("fpr:"))
            .and_then(|l| l.split(':').nth(9))
            .expect("fingerprint")
            .to_owned();
        Key { home, fingerprint }
    }

    /// The armored public key and a detached signature of `data`.
    fn sign(&self, data: &str) -> (Vec<u8>, Vec<u8>) {
        let file = self.home.path().join("data");
        fs::write(&file, data).expect("data");
        let public = Key::gpg(self.home.path())
            .args(["--armor", "--export"])
            .output()
            .expect("export");
        let signature = Key::gpg(self.home.path())
            .args(["--armor", "--detach-sign", "--output", "-"])
            .arg(&file)
            .output()
            .expect("sign");
        assert!(signature.status.success() && public.status.success());
        (public.stdout, signature.stdout)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // The agent gpg started for this home.
        let _ = Command::new("/usr/bin/gpgconf")
            .arg("--homedir")
            .arg(self.home.path())
            .args(["--kill", "all"])
            .status();
    }
}

/// A fixture image of the application `entry` at `version`.
struct Fixture<'a> {
    entry: &'a str,
    version: &'a str,
    update: &'a str,
    key: Option<&'a Key>,
    /// The content of one more file of the tree; the fake antivirus detects one that starts with `virus`.
    data: &'a str,
    /// Its program is a binary that links X11 and no Wayland library.
    x11: bool,
}

impl Default for Fixture<'_> {
    fn default() -> Self {
        Fixture {
            entry: "app.desktop",
            version: "1.0",
            update: "",
            key: None,
            data: "data",
            x11: false,
        }
    }
}

impl Fixture<'_> {
    fn bytes(&self) -> Vec<u8> {
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=App\nExec=AppRun %U\nIcon=app\n\
             X-AppImage-Version={}\nCategories=Utility;\n",
            self.version
        );
        let program: &[u8] = if self.x11 {
            b"\x7fELF\0\0\0\0libX11.so.6\0"
        } else {
            b"#!/bin/sh\n"
        };
        let mut spec = FixtureSpec {
            nodes: vec![
                Node::file("AppRun", program, 0o755),
                Node::file(self.entry, entry.as_bytes(), 0o644),
                Node::file("app.png", b"\x89PNG\r\n\x1a\n\0\0\0\0", 0o644),
                Node::file("data", self.data.as_bytes(), 0o644),
                Node::file("release", self.version.as_bytes(), 0o644),
            ],
            upd_info: self.update.as_bytes().to_vec(),
            ..FixtureSpec::default()
        };
        if let Some(key) = self.key {
            // With the two sections empty the image is its own digest input.
            let (public, signature) = key.sign(&sha256::hex(&build_image(&spec)));
            spec.key = public;
            spec.sig = signature;
        }
        build_image(&spec)
    }
}

struct Server {
    child: Child,
    root: TempDir,
    port: u16,
}

impl Server {
    fn openssl(dir: &Path, args: &[&str]) {
        let done = Command::new("/usr/bin/openssl")
            .args(args)
            .current_dir(dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("openssl");
        assert!(done.success(), "openssl {args:?}");
    }

    fn start() -> Server {
        let root = TempDir::new("tls");
        let dir = root.path().to_owned();
        let www = dir.join("www");
        fs::create_dir_all(&www).expect("www");
        let ec = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
        ];
        let mut ca = vec!["req", "-x509"];
        ca.extend(ec);
        ca.extend([
            "-days",
            "2",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
            "-subj",
            "/CN=Test CA",
        ]);
        ca.extend(["-addext", "keyUsage=critical,keyCertSign"]);
        Server::openssl(&dir, &ca);
        let mut request = vec!["req"];
        request.extend(ec);
        request.extend([
            "-keyout",
            "s.key",
            "-out",
            "s.csr",
            "-subj",
            "/CN=127.0.0.1",
        ]);
        request.extend(["-addext", "subjectAltName=IP:127.0.0.1"]);
        Server::openssl(&dir, &request);
        Server::openssl(
            &dir,
            &[
                "x509",
                "-req",
                "-in",
                "s.csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-days",
                "2",
                "-copy_extensions",
                "copy",
                "-out",
                "s.crt",
            ],
        );
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a port")
            .port();
        let child = Command::new("/usr/bin/openssl")
            .args(["s_server", "-quiet", "-HTTP", "-accept"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(dir.join("s.crt"))
            .arg("-key")
            .arg(dir.join("s.key"))
            .current_dir(&www)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("s_server");
        let server = Server { child, root, port };
        let until = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < until, "s_server does not listen");
            thread::sleep(Duration::from_millis(20));
        }
        server
    }

    fn url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}/{path}", self.port)
    }

    fn put(&self, path: &str, head: &str, body: &[u8]) {
        let file = self.root.path().join("www").join(path);
        fs::create_dir_all(file.parent().expect("parent")).expect("dirs");
        let mut response = format!(
            "HTTP/1.0 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        fs::write(file, response).expect("served file");
    }

    fn redirect(&self, path: &str, to: &str) {
        self.put(
            path,
            &format!("302 Found\r\nLocation: {}", self.url(to)),
            b"",
        );
    }

    /// Serves `image` as `name` and `app.zsync` announcing `length` and `sha1` for it.
    fn publish(&self, name: &str, image: &[u8], length: u64, sha1: &str) {
        self.put(name, "200 OK", image);
        let control = format!(
            "zsync: 0.6.2\nFilename: {name}\nLength: {length}\nURL: {name}\nSHA-1: {sha1}\n\n\x00sums"
        );
        self.put("app.zsync", "200 OK", control.as_bytes());
    }

    /// The release `image` as it is.
    fn release(&self, name: &str, image: &[u8]) {
        self.publish(name, image, image.len() as u64, &sha1_hex(image));
    }

    fn line(&self) -> String {
        format!("zsync|{}", self.url("app.zsync"))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sha1_hex(bytes: &[u8]) -> String {
    let dir = TempDir::new("sha1");
    let file = dir.path().join("f");
    fs::write(&file, bytes).expect("write");
    let digest = fetch::sha1_of(&file).expect("sha1");
    digest.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

struct Rig {
    tmp: TempDir,
    env: Env,
}

/// `None`, with a message, where the reader cannot be boxed.
fn rig() -> Option<Rig> {
    let Some(reader) = reader() else {
        eprintln!("skipped: bwrap with user namespaces is not available here");
        return None;
    };
    let tmp = TempDir::new("appimage");
    let home = tmp.path().join("home");
    let places = Places {
        data_home: home.join(".local/share"),
        config_home: home.join(".config"),
        state_home: home.join(".local/state"),
    };
    let state = places.state_home.join("calisto");
    for dir in [
        &places.data_home,
        &places.config_home,
        &state,
        &home.join("Downloads"),
    ] {
        fs::create_dir_all(dir).expect("dir");
    }
    let env = Env {
        cache_home: home.join(".cache"),
        offered: Offered::default(),
        installations: Vec::new(),
        roots: Roots {
            overrides: places.data_home.join("flatpak/overrides"),
            installations: Vec::new(),
            journal: state.join("journal"),
            drift_state: state.join("drift.json"),
            scan: ScanRoots {
                home: home.clone(),
                quarantine: places.data_home.join("calisto/quarantine"),
                allow: state.join("scan/allow.json"),
                paths: state.join("scan/paths.json"),
            },
            enabled: true,
        },
        kill_switch: tmp.path().join("no-kill"),
        tools: Tools {
            reader,
            bwrap: "/usr/bin/bwrap".into(),
            curl: "/usr/bin/curl".into(),
            gpg: "/usr/bin/gpg".into(),
            gpgv: "/usr/bin/gpgv".into(),
            units: false,
            cacert: None,
            github_api: "https://127.0.0.1:1".to_owned(),
            x11: [tmp.path().join("satellite"), tmp.path().join("xwayland")],
        },
        updates: true,
        places,
    };
    Some(Rig { tmp, env })
}

impl Rig {
    fn trusting(mut self, server: &Server) -> Rig {
        self.env.tools.cacert = Some(server.root.path().join("ca.crt"));
        self.env.tools.github_api = format!("https://127.0.0.1:{}", server.port);
        self
    }

    /// A fixture image in the downloads folder, 0600.
    fn download(&self, name: &str, bytes: &[u8]) -> (String, String) {
        let path = self.tmp.path().join("home/Downloads").join(name);
        let mut file = fs::File::options()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .expect("image");
        io::Write::write_all(&mut file, bytes).expect("image bytes");
        (path.to_str().expect("utf-8").to_owned(), sha256::hex(bytes))
    }

    fn install_action(&self, bytes: &[u8]) -> Action {
        let (path, sha256) = self.download("App-x86_64.AppImage", bytes);
        Action::AppimageInstall {
            path,
            sha256,
            replace: false,
            grants: Grants {
                network: false,
                dri: false,
                pulseaudio: false,
            },
        }
    }

    fn run_with(
        &self,
        action: &Action,
        running: bool,
        scans: Option<Jobs>,
    ) -> Result<ActionResult, Failure> {
        let running = move |_: &str| running;
        let run = Run {
            env: &self.env,
            cancel: Arc::default(),
            scans,
            running: &running,
            progress: &|_| {},
        };
        super::run(&run, action, false)
    }

    fn run(&self, action: &Action) -> Result<ActionResult, Failure> {
        self.run_with(action, false, None)
    }

    fn install(&self, fixture: &Fixture<'_>) {
        let result = self
            .run(&self.install_action(&fixture.bytes()))
            .expect("installs");
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
    }

    fn app(&self) -> App {
        self.env.places.layout().app("app").expect("a name")
    }

    fn state(&self) -> State {
        read_state(&self.app())
            .expect("readable")
            .expect("installed")
    }

    fn current(&self) -> Version {
        self.app().links().expect("links").current.expect("current")
    }

    fn version(&self) -> Option<String> {
        self.state()
            .version(self.current())
            .and_then(|v| v.version.clone())
    }

    fn update(&self) -> Result<ActionResult, Failure> {
        self.run(&Action::AppimageUpdate {
            name: "app".to_owned(),
        })
    }

    fn profile(&self) -> PathBuf {
        self.env.places.profile("app")
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn finish(hub: &Hub) {
    wait_for("the job", || hub.view().0.is_none());
}

fn hub(rig: &Rig, scans: Option<Jobs>) -> Arc<Hub> {
    Hub::with_instances(rig.env.clone(), scans, Box::new(|_| 0))
}

/// The real filesystem without the machine's temporary folders and processes.
struct Contained(RealFs);

impl TargetFs for Contained {
    fn read_dir(&self, dir: &Path) -> io::Result<Vec<DirEntry>> {
        if ["/tmp", "/var/tmp", "/dev/shm"]
            .iter()
            .any(|r| dir == Path::new(r))
        {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.0.read_dir(dir)
    }
    fn lstat(&self, path: &Path) -> io::Result<Meta> {
        self.0.lstat(path)
    }
    fn first_bytes(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.0.first_bytes(path)
    }
    fn read_text(&self, path: &Path, cap: u64) -> io::Result<String> {
        self.0.read_text(path, cap)
    }
    fn processes(&self) -> Vec<Process> {
        Vec::new()
    }
    fn session_exec_starts(&self) -> Vec<String> {
        Vec::new()
    }
}

struct NoLate;

impl LateNotice for NoLate {
    fn late(&mut self, _: u64) {}
}

struct Silent;

impl Notifier for Silent {
    fn send(&mut self, _: &crate::notify::Notice) {}
}

/// The scan worker over the fake engine.
struct Antivirus {
    jobs: Jobs,
    fake: Arc<fake::Fake>,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Antivirus {
    fn start(rig: &Rig) -> Antivirus {
        let env = &rig.env;
        let home = env.roots.scan.home.clone();
        let (engine, fake) = fake::engine(&rig.tmp.path().join("av"));
        let found = Quarantiner::new(
            env.roots.clone(),
            env.kill_switch.clone(),
            false,
            Box::new(Silent),
            Arc::default(),
        )
        .with_appimages(env.store());
        let scan = ScanEnv {
            config: AvConfig {
                enabled: true,
                ..AvConfig::default()
            },
            places: ScanPlaces {
                uid: rustix::process::getuid().as_raw(),
                download: home.join("Downloads"),
                documents: home.join("Documents"),
                appimages: env.store(),
                scan_dir: env.places.state_home.join("calisto/scan"),
                quarantine: env.roots.scan.quarantine.clone(),
                home: home.clone(),
            },
            engine,
            quiet: Box::new(FakeQuiet::new(Ok(QuietReading {
                on_battery: false,
                battery_pct: None,
                idle_since: None,
                locked: false,
            }))),
            found: Box::new(found),
            late: Box::new(NoLate),
            fs: Box::new(Contained(RealFs { home })),
            settings: Settings {
                tick: Duration::from_millis(5),
                settle: Duration::from_millis(30),
                ..Settings::default()
            },
            probe_version: false,
        };
        let jobs = Jobs::new(true);
        let shutdown = Arc::new(AtomicBool::new(false));
        let (worker_jobs, stop) = (jobs.clone(), Arc::clone(&shutdown));
        let worker = thread::spawn(move || Worker::new(scan, worker_jobs).run(&stop, |_| {}));
        Antivirus {
            jobs,
            fake,
            shutdown,
            worker: Some(worker),
        }
    }
}

impl Drop for Antivirus {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn install_journals_and_undoes() {
    let Some(rig) = rig() else { return };
    let action = rig.install_action(&Fixture::default().bytes());
    let hub = hub(&rig, None);
    let dry = hub.act(&action, true);
    assert_eq!(dry.status, ResultStatus::Applied, "{dry:?}");
    assert!(!dry.effects.is_empty() && !rig.app().dir().exists());

    let answer = hub.act(&action, false);
    assert_eq!(answer.status, ResultStatus::Accepted, "{answer:?}");
    assert_eq!(answer.job.as_deref(), Some("app"));
    finish(&hub);
    let state = rig.state();
    assert_eq!(state.last_failure, None);
    assert_eq!(rig.version().as_deref(), Some("1.0"));
    assert_eq!(state.last_scan.state, ScanState::NotScanned);
    let app = rig.app();
    assert!(app.tree(rig.current()).join("AppRun").is_file());
    assert!(rig.profile().is_file());
    let items = area::items(&hub);
    assert_eq!(items.len(), 1);
    assert_eq!(
        (items[0].key.as_str(), items[0].job.is_none()),
        ("app", true)
    );

    let records = calisto_core::list_journal(&rig.env.roots);
    let id = records.first().expect("a record").key.clone();
    let running = |_: &str| false;
    let trees = Trees {
        env: &rig.env,
        running: &running,
    };
    let undone = undo_journal(&id, &rig.env.roots, &trees, NOW);
    assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
    assert!(!rig.profile().exists());
    assert!(!app.state_json().exists() && app.links().expect("links").current.is_none());
}

#[test]
fn an_x11_image_needs_the_bridge_and_gets_its_own_server() {
    let Some(rig) = rig() else { return };
    let image = Fixture {
        x11: true,
        ..Fixture::default()
    };
    let action = rig.install_action(&image.bytes());
    let hub = hub(&rig, None);
    for dry_run in [true, false] {
        let answer = hub.act(&action, dry_run);
        assert_eq!(answer.reason, Some(Reason::X11Required), "{answer:?}");
    }
    assert!(rig.run(&action).is_err() && !rig.profile().exists());

    for program in &rig.env.tools.x11 {
        fs::write(program, "").expect("bridge");
    }
    assert_eq!(hub.act(&action, true).status, ResultStatus::Applied);
    assert_eq!(hub.act(&action, false).status, ResultStatus::Accepted);
    finish(&hub);
    assert!(rig.state().x11);
    let text = fs::read_to_string(rig.profile()).expect("profile");
    assert!(text.contains("\nx11 = true\n"), "{text}");
}

#[test]
fn changed_digest_refuses_install() {
    let Some(rig) = rig() else { return };
    let Action::AppimageInstall {
        path,
        replace,
        grants,
        ..
    } = rig.install_action(&Fixture::default().bytes())
    else {
        unreachable!()
    };
    let action = Action::AppimageInstall {
        path,
        sha256: "0".repeat(64),
        replace,
        grants,
    };
    let failure = rig.run(&action).expect_err("refused");
    assert_eq!(failure.reason, Reason::ChangedSince);
    assert!(!rig.app().dir().exists());
    let answer = hub(&rig, None).act(&action, false);
    assert_eq!(answer.reason, Some(Reason::ChangedSince), "{answer:?}");
}

#[test]
fn update_with_a_running_instance_defers_cleanup() {
    let Some(rig) = rig() else { return };
    let server = Server::start();
    let rig = rig.trusting(&server);
    let line = server.line();
    let one = Fixture {
        update: &line,
        ..Fixture::default()
    };
    rig.install(&one);
    let first = rig.current();
    server.release(
        "App-2.0-x86_64.AppImage",
        &Fixture {
            version: "2.0",
            ..one
        }
        .bytes(),
    );
    let checked = super::check(&rig.env, None).expect("checked");
    assert_eq!(checked[0].available.as_deref(), Some("2.0"), "{checked:?}");

    let update = Action::AppimageUpdate {
        name: "app".to_owned(),
    };
    let result = rig.run_with(&update, true, None).expect("updates");
    assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
    assert_eq!(rig.version().as_deref(), Some("2.0"));
    assert_eq!(rig.state().cleanup_pending, [first]);
    assert!(rig.app().tree(first).is_dir(), "the tree in use stays");
    assert_eq!(rig.state().last_check.and_then(|c| c.available), None);

    super::sweep(&rig.env, &|_| true);
    assert!(rig.app().tree(first).is_dir());
    super::sweep(&rig.env, &|_| false);
    assert!(!rig.app().tree(first).exists());
    assert!(rig.app().file(first).is_file(), "the previous file stays");
    assert!(rig.state().cleanup_pending.is_empty());

    let failure = rig.update().expect_err("nothing newer");
    assert_eq!(failure.reason, Reason::NoUpdate);

    let back = rig
        .run(&Action::AppimageRollback {
            name: "app".to_owned(),
        })
        .expect("rolls back");
    assert_eq!(back.status, ResultStatus::Applied, "{back:?}");
    assert_eq!(rig.version().as_deref(), Some("1.0"));
    assert!(rig.app().tree(rig.current()).join("AppRun").is_file());

    let removed = rig
        .run(&Action::AppimageRemove {
            name: "app".to_owned(),
        })
        .expect("removes");
    assert_eq!(removed.status, ResultStatus::Applied, "{removed:?}");
    assert!(!rig.app().state_json().exists() && !rig.profile().exists());
}

#[test]
fn an_update_for_another_app_is_refused() {
    let Some(rig) = rig() else { return };
    let server = Server::start();
    let rig = rig.trusting(&server);
    let line = server.line();
    rig.install(&Fixture {
        update: &line,
        ..Fixture::default()
    });
    let first = rig.current();
    let other = Fixture {
        entry: "other.desktop",
        version: "2.0",
        update: &line,
        ..Fixture::default()
    };
    server.release("App-2.0-x86_64.AppImage", &other.bytes());
    let failure = rig.update().expect_err("another application");
    assert_eq!(failure.reason, Reason::Mismatch, "{failure:?}");
    assert_eq!(rig.current(), first);
    assert_eq!(rig.app().versions_on_disk().expect("versions"), [first]);
    assert_eq!(
        rig.state().last_failure,
        None,
        "the command line records nothing"
    );
}

#[test]
fn an_interrupted_update_is_rolled_back_at_start() {
    let Some(rig) = rig() else { return };
    rig.install(&Fixture::default());
    let (app, first) = (rig.app(), rig.current());
    let cut = app.next_version().expect("a slot");
    fs::create_dir_all(app.tree(cut)).expect("half a tree");
    fs::write(app.file(cut), b"half a download").expect("half a file");

    let hub = hub(&rig, None);
    let shutdown = AtomicBool::new(true);
    area::serve(&hub, &shutdown, |_| {});
    assert!(!app.version_dir(cut).exists(), "no record names it");
    assert_eq!(rig.current(), first);
    assert!(app.tree(first).join("AppRun").is_file());
}

#[test]
fn key_change_parks_pending_and_accept_installs_it() {
    let Some(rig) = rig() else { return };
    let server = Server::start();
    let rig = rig.trusting(&server);
    let line = server.line();
    let (old, new) = (Key::new("Old <old@test>"), Key::new("New <new@test>"));
    let one = Fixture {
        update: &line,
        key: Some(&old),
        ..Fixture::default()
    };
    rig.install(&one);
    let first = rig.current();
    server.release(
        "App-2.0-x86_64.AppImage",
        &Fixture {
            version: "2.0",
            key: Some(&new),
            ..one
        }
        .bytes(),
    );
    let hub = hub(&rig, None);
    let update = Action::AppimageUpdate {
        name: "app".to_owned(),
    };
    assert_eq!(hub.act(&update, false).status, ResultStatus::Accepted);
    finish(&hub);
    let state = rig.state();
    let review = state.review.expect("a review");
    assert_eq!(review.kind, ReviewKind::KeyChanged);
    assert_eq!(
        review.fingerprint.as_deref(),
        Some(new.fingerprint.as_str())
    );
    assert_eq!(state.last_failure, None, "a review is not a failure");
    assert!(rig.app().pending().is_file());
    assert_eq!(rig.current(), first);
    assert_eq!(rig.app().versions_on_disk().expect("versions"), [first]);

    let accepted = hub.act(
        &Action::AppimageKeyAccept {
            name: "app".to_owned(),
            fingerprint: Some(new.fingerprint.clone()),
            typed: "app".to_owned(),
        },
        false,
    );
    assert_eq!(accepted.status, ResultStatus::Applied, "{accepted:?}");
    assert_eq!(rig.version().as_deref(), Some("2.0"));
    assert!(rig.state().review.is_none() && !rig.app().pending().exists());
    let pin = area::items(&hub).remove(0).signature;
    assert_eq!(pin.fingerprint.as_deref(), Some(new.fingerprint.as_str()));
}

#[test]
fn typed_name_must_match() {
    let Some(rig) = rig() else { return };
    let server = Server::start();
    let rig = rig.trusting(&server);
    let line = server.line();
    let key = Key::new("Signer <s@test>");
    let one = Fixture {
        update: &line,
        key: Some(&key),
        ..Fixture::default()
    };
    rig.install(&one);
    let accept = |typed: &str| Action::AppimageKeyAccept {
        name: "app".to_owned(),
        fingerprint: None,
        typed: typed.to_owned(),
    };
    let failure = rig.run(&accept("app")).expect_err("nothing waits");
    assert_eq!(failure.reason, Reason::NotPending);
    // Unsigned where a signed one is installed.
    server.release(
        "App-2.0-x86_64.AppImage",
        &Fixture {
            version: "2.0",
            key: None,
            ..one
        }
        .bytes(),
    );
    assert_eq!(
        rig.update().expect_err("review").reason,
        Reason::ReviewNeeded
    );
    let failure = rig.run(&accept("App")).expect_err("typed");
    assert_eq!(failure.reason, Reason::TypedMismatch);
    assert!(rig.app().pending().is_file());

    let rejected = rig
        .run(&Action::AppimageKeyReject {
            name: "app".to_owned(),
        })
        .expect("rejects");
    assert_eq!(rejected.status, ResultStatus::Applied, "{rejected:?}");
    assert!(!rig.app().pending().exists() && rig.state().review.is_none());
}

#[test]
fn detection_refuses_and_deletes_version() {
    let Some(rig) = rig() else { return };
    let antivirus = Antivirus::start(&rig);
    let fixture = Fixture {
        data: "virus: a stand-in",
        ..Fixture::default()
    };
    let action = rig.install_action(&fixture.bytes());
    let failure = rig
        .run_with(&action, false, Some(antivirus.jobs.clone()))
        .expect_err("detected");
    assert_eq!(failure.reason, Reason::Detected);
    assert_eq!(failure.detail.as_deref(), Some("Test.Sig"));
    assert!(!rig.app().dir().exists() && !rig.profile().exists());

    let clean = rig.install_action(&Fixture::default().bytes());
    rig.run_with(&clean, false, Some(antivirus.jobs.clone()))
        .expect("a clean one installs");
    assert_eq!(rig.state().last_scan.state, ScanState::Clean);
}

#[test]
fn the_image_file_is_scanned_with_its_tree() {
    let Some(rig) = rig() else { return };
    let antivirus = Antivirus::start(&rig);
    rig.run_with(
        &rig.install_action(&Fixture::default().bytes()),
        false,
        Some(antivirus.jobs.clone()),
    )
    .expect("installs");
    let scanned = antivirus.fake.scanned.lock().expect("lock").clone();
    // The fake engine records the first bytes of each file: the image starts with its ELF runtime.
    assert!(
        scanned.iter().any(|s| s.starts_with("\u{7f}ELF")),
        "{scanned:?}"
    );
}

#[test]
fn engine_absent_marks_not_scanned() {
    let Some(rig) = rig() else { return };
    let action = rig.install_action(&Fixture::default().bytes());
    let started = Instant::now();
    rig.run_with(&action, false, Some(Jobs::new(false)))
        .expect("installs");
    assert!(started.elapsed() < Duration::from_secs(60), "no wait");
    assert_eq!(rig.state().last_scan.state, ScanState::NotScanned);
}

#[test]
fn first_install_failure_stays_until_dismissed() {
    let Some(rig) = rig() else { return };
    let antivirus = Antivirus::start(&rig);
    let fixture = Fixture {
        data: "virus: a stand-in",
        ..Fixture::default()
    };
    let hub = hub(&rig, Some(antivirus.jobs.clone()));
    let answer = hub.act(&rig.install_action(&fixture.bytes()), false);
    assert_eq!(answer.status, ResultStatus::Accepted, "{answer:?}");
    finish(&hub);
    let items = area::items(&hub);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].version, None);
    let failure = items[0].last_failure.as_ref().expect("a failure");
    assert_eq!(failure.reason, Reason::Detected);
    let dismiss = Action::AppimageDismiss {
        name: "app".to_owned(),
    };
    assert_eq!(hub.act(&dismiss, false).status, ResultStatus::Applied);
    assert!(area::items(&hub).is_empty());
}

#[test]
fn cancel_deletes_the_new_version() {
    let Some(rig) = rig() else { return };
    let action = rig.install_action(&Fixture::default().bytes());
    let cancel = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&cancel);
    let progress = move |p: Progress| {
        if p.phase == JobPhase::Extract {
            stop.store(true, Ordering::Release);
        }
    };
    let running = |_: &str| false;
    let run = Run {
        env: &rig.env,
        cancel,
        scans: None,
        running: &running,
        progress: &progress,
    };
    let failure = super::run(&run, &action, false).expect_err("cancelled");
    assert!(failure.cancelled, "{failure:?}");
    assert!(!rig.app().dir().exists() && !rig.profile().exists());

    let hub = hub(&rig, None);
    let cancel = Action::AppimageCancel {
        name: "app".to_owned(),
    };
    assert_eq!(hub.act(&cancel, false).reason, Some(Reason::InvalidTarget));
    let (_lock, flag) = hub
        .reserve("app", "App", 0, calisto_proto::JobKind::Install)
        .expect("a slot");
    assert_eq!(hub.act(&cancel, false).status, ResultStatus::Applied);
    assert!(flag.load(Ordering::Acquire));
    hub.progress(Progress {
        phase: JobPhase::Switch,
        done: 0,
        total: None,
    });
    assert_eq!(
        hub.act(&cancel, false).reason,
        Some(Reason::InvalidTarget),
        "too late"
    );
}

#[test]
fn busy_when_a_job_runs() {
    let Some(rig) = rig() else { return };
    let action = rig.install_action(&Fixture::default().bytes());
    let held = JobLock::take(&rig.env).expect("the lock");
    assert_eq!(rig.run(&action).expect_err("busy").reason, Reason::Busy);
    let hub = hub(&rig, None);
    assert_eq!(hub.act(&action, false).reason, Some(Reason::Busy));
    drop(held);
    let (_lock, _) = hub
        .reserve("app", "App", 0, calisto_proto::JobKind::Install)
        .expect("a slot");
    assert_eq!(hub.act(&action, false).reason, Some(Reason::Busy));
    let remove = Action::AppimageRemove {
        name: "app".to_owned(),
    };
    assert_eq!(hub.act(&remove, false).reason, Some(Reason::Busy));
}

#[test]
fn job_progress_is_throttled() {
    let Some(rig) = rig() else { return };
    let hub = hub(&rig, None);
    let (_lock, _) = hub
        .reserve("app", "App", 1000, calisto_proto::JobKind::Install)
        .expect("a slot");
    let shutdown = Arc::new(AtomicBool::new(false));
    let count = Arc::new(AtomicU64::new(0));
    let last = Arc::new(Mutex::new(Vec::new()));
    let area = {
        let (hub, shutdown) = (Arc::clone(&hub), Arc::clone(&shutdown));
        let (count, last) = (Arc::clone(&count), Arc::clone(&last));
        thread::spawn(move || {
            area::serve(&hub, &shutdown, |items| {
                count.fetch_add(1, Ordering::Relaxed);
                *last.lock().unwrap_or_else(PoisonError::into_inner) = items.to_vec();
            });
        })
    };
    let started = Instant::now();
    let mut done = 0;
    while started.elapsed() < Duration::from_millis(1600) {
        done += 1;
        hub.progress(Progress {
            phase: JobPhase::Verify,
            done,
            total: None,
        });
        thread::sleep(Duration::from_millis(2));
    }
    wait_for("the last step", || {
        last.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first()
            .and_then(|item| item.job.as_ref().map(|j| j.done))
            == Some(done)
    });
    let elapsed = started.elapsed().as_millis();
    shutdown.store(true, Ordering::Release);
    area.join().expect("area thread");
    let published = u128::from(count.load(Ordering::Relaxed));
    assert!(published >= 2, "progress is published");
    assert!(
        published <= elapsed / 500 + 2,
        "{published} in {elapsed} ms"
    );
}

#[test]
fn check_over_local_tls_length_and_sha1() {
    let Some(rig) = rig() else { return };
    let server = Server::start();
    let rig = rig.trusting(&server);
    let cancel = AtomicBool::new(false);
    let body = vec![7_u8; 4096];
    let source = |path: &str| UpdateSource::Zsync {
        url: server.url(path),
    };
    let control = |length: u64, sha1: &str| {
        server.publish("new.AppImage", &body, length, sha1);
        fetch::control(&rig.env, &source("app.zsync"), &cancel).expect("control file")
    };
    let destination = rig.tmp.path().join("downloaded");
    let get = |url: &str, control: &Control| {
        fetch::download(&rig.env, url, control, &destination, &cancel, &|_| {})
    };

    let (url, announced) = control(4096, &sha1_hex(&body));
    assert_eq!(url, server.url("new.AppImage"));
    get(&url, &announced).expect("as announced");
    assert_eq!(fs::read(&destination).expect("file"), body);

    for (length, sha1) in [
        (4095, sha1_hex(&body)),
        (4097, sha1_hex(&body)),
        (4096, "0".repeat(40)),
    ] {
        let (url, announced) = control(length, &sha1);
        let failure = get(&url, &announced).expect_err("not as announced");
        assert_eq!(failure.reason, Reason::Mismatch, "{length} {failure:?}");
    }

    let big = vec![7_u8; (2 << 20) + 16];
    server.put("big", "200 OK", &big);
    let (_, mut announced) = control(16, &sha1_hex(&body));
    announced.length = 16;
    let failure = get(&server.url("big"), &announced).expect_err("over the cap");
    assert_eq!(failure.reason, Reason::Mismatch, "{failure:?}");

    // r1 to r6 are five redirects, r0 to r6 six.
    server.publish("new.AppImage", &body, 4096, &sha1_hex(&body));
    for step in 0..5 {
        server.redirect(&format!("r{step}"), &format!("r{}", step + 1));
    }
    server.redirect("r5", "app.zsync");
    server.redirect("s0", "r0");
    fetch::control(&rig.env, &source("r1"), &cancel).expect("five redirects");
    let failure = fetch::control(&rig.env, &source("r0"), &cancel).expect_err("six");
    assert_eq!(failure.reason, Reason::DownloadFailed);

    let github = UpdateSource::Github {
        owner: "o".to_owned(),
        repo: "r".to_owned(),
        tag: "latest".to_owned(),
        pattern: "App-*.zsync".to_owned(),
    };
    let listing = format!(
        r#"{{"assets":[{{"name":"App-2.zsync","browser_download_url":"{}"}}]}}"#,
        server.url("app.zsync")
    );
    server.put("repos/o/r/releases/latest", "200 OK", listing.as_bytes());
    let (url, _) = fetch::control(&rig.env, &github, &cancel).expect("github");
    assert_eq!(url, server.url("new.AppImage"));

    let mut off = rig.env.clone();
    off.updates = false;
    let failure = super::check(&off, None).expect_err("off");
    assert_eq!(failure.reason, Reason::Disabled);
    let untrusted = {
        let mut env = rig.env.clone();
        env.tools.cacert = None;
        env
    };
    let failure =
        fetch::control(&untrusted, &source("app.zsync"), &cancel).expect_err("unknown CA");
    assert_eq!(failure.reason, Reason::DownloadFailed);
}

#[test]
fn f8_holds_a_detection_in_the_store() {
    let Some(rig) = rig() else { return };
    rig.install(&Fixture::default());
    let tree = rig.app().tree(rig.current());
    // The fixture stands for a file that turns out bad after the install; a cache tag does not hide it.
    let deep = tree.join("a/".repeat(40));
    fs::create_dir_all(&deep).expect("deep");
    fs::write(
        tree.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55",
    )
    .expect("tag");
    fs::write(deep.join("bad"), "virus: a stand-in").expect("bad");
    let walked: Vec<PathBuf> = scan::places::Walk::new(
        &rig.env.store(),
        None,
        10_000,
        &scan::places::KeepOut::default(),
    )
    .collect();
    assert!(walked.contains(&deep.join("bad")), "{walked:?}");

    let antivirus = Antivirus::start(&rig);
    antivirus
        .jobs
        .submit(scan::jobs::Job::Arrival(deep.join("bad")))
        .expect("queued");
    wait_for("the flag", || rig.app().detected_json().is_file());
    assert!(deep.join("bad").is_file(), "reported, not moved");
    wait_for("the state", || {
        rig.state().last_scan.state == ScanState::Detected
    });
    let (items, _) = calisto_core::qstore::items(&rig.env.roots);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].state, calisto_proto::QuarantineState::Held);
}

#[test]
fn detection_in_tree_writes_flag_and_exemption_clears_it() {
    let Some(rig) = rig() else { return };
    rig.install(&Fixture::default());
    let bad = rig.app().tree(rig.current()).join("data");
    fs::remove_file(&bad).expect("replace the read-only file");
    fs::write(&bad, "virus: a stand-in").expect("bad");
    let antivirus = Antivirus::start(&rig);
    antivirus
        .jobs
        .submit(scan::jobs::Job::Arrival(bad.clone()))
        .expect("queued");
    wait_for("the flag", || rig.app().detected_json().is_file());
    let flag: serde_json::Value =
        serde_json::from_slice(&fs::read(rig.app().detected_json()).expect("flag")).expect("json");
    assert_eq!(flag["signature"], "Test.Sig");
    assert_eq!(flag["path"], bad.to_str().expect("utf-8"));
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &fs::metadata(rig.app().detected_json())
            .expect("meta")
            .permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);

    flag::recheck(&rig.env, &rig.env.roots);
    assert!(rig.app().detected_json().is_file(), "nothing exempted yet");
    let mut allow = Allow::default();
    allow.add(AllowEntry {
        sha256: sha256::hex(b"virus: a stand-in"),
        signature: "Test.Sig".to_owned(),
        name: "data".to_owned(),
        from: bad.to_str().expect("utf-8").to_owned(),
        at: NOW.to_owned(),
    });
    fs::create_dir_all(rig.env.roots.scan.allow.parent().expect("parent")).expect("dir");
    allow.save(&rig.env.roots.scan.allow).expect("allow list");
    wait_for("the worker to file it", || {
        rig.state().last_scan.state == ScanState::Detected
    });
    flag::recheck(&rig.env, &rig.env.roots);
    assert!(!rig.app().detected_json().exists());
    assert_eq!(rig.state().last_scan.state, ScanState::Clean);
}

#[test]
fn an_unprofiled_process_in_the_tree_defers_cleanup() {
    let Some(rig) = rig() else { return };
    let server = Server::start();
    let rig = rig.trusting(&server);
    let line = server.line();
    let one = Fixture {
        update: &line,
        ..Fixture::default()
    };
    rig.install(&one);
    let first = rig.current();
    assert_eq!(super::running_instances(&rig.env, "app"), 0);
    // Not a program of the image: any process standing in the tree counts.
    let mut sleeper = Command::new("/usr/bin/sleep")
        .arg("60")
        .current_dir(rig.app().tree(first))
        .spawn()
        .expect("sleep");
    let running = super::running_instances(&rig.env, "app");
    server.release(
        "App-2.0-x86_64.AppImage",
        &Fixture {
            version: "2.0",
            ..one
        }
        .bytes(),
    );
    let hub = Hub::new(rig.env.clone(), None);
    let update = Action::AppimageUpdate {
        name: "app".to_owned(),
    };
    let answer = hub.act(&update, false);
    finish(&hub);
    let kept = rig.app().tree(first).is_dir();
    let pending = rig.state().cleanup_pending;
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    assert_eq!(running, 1);
    assert_eq!(answer.status, ResultStatus::Accepted, "{answer:?}");
    assert!(kept);
    assert_eq!(pending, [first]);
    super::sweep(&rig.env, &|name| {
        cleanup::running_instances(&rig.env, name) > 0
    });
    assert!(!rig.app().tree(first).exists());
}

#[test]
fn profile_remove_refuses_an_appimage_profile() {
    let Some(rig) = rig() else { return };
    rig.install(&Fixture::default());
    let places = &rig.env.places;
    let profiles = ProfileEnv {
        home: rig.env.roots.scan.home.clone(),
        config_home: places.config_home.clone(),
        data_home: places.data_home.clone(),
        state_home: places.state_home.clone(),
        cache_home: rig.env.cache_home.clone(),
        runtime_dir: rig.tmp.path().join("run"),
        system_data_dirs: Vec::new(),
        search_path: String::new(),
        installations: Vec::new(),
        offered: Offered::default(),
        x11_programs: rig.env.tools.x11.clone(),
    };
    let portal = Arc::new(crate::actions::DbusPortalStore::default());
    let backend = ActionsBackend::new(rig.env.roots.clone(), portal, rig.env.kill_switch.clone())
        .with_profiles(profiles);
    let service = Service::start_with(
        &rig.tmp.path().join("s.sock"),
        Vec::new(),
        &calisto_core::Config::default(),
        &places.state_home.join("calisto"),
        Some(backend),
    )
    .expect("service");
    for (version, reason) in [(9, Reason::Appimage), (8, Reason::InvalidTarget)] {
        let request = Request::Act {
            dry_run: false,
            actions: vec![Action::ProfileRemove {
                name: "app".to_owned(),
            }],
        };
        let Message::Result(result) = ask_at(&service, version, request) else {
            panic!("a result")
        };
        assert_eq!(result.status, ResultStatus::Refused, "{result:?}");
        assert_eq!(result.reason, Some(reason), "v{version}");
    }
    assert!(rig.profile().is_file());
}

/// Every `.AppImage` copy under `dir`: none ever gains an execute bit.
fn images_not_executable(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for entry in fs::read_dir(dir).expect("dir").flatten() {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).expect("meta");
        if meta.is_dir() && !path.ends_with("tree") {
            images_not_executable(&path);
        } else if meta.is_file() && path.extension().is_some_and(|e| e == "AppImage") {
            assert_eq!(meta.permissions().mode() & 0o111, 0, "{}", path.display());
        }
    }
}

#[test]
fn install_inspect_update_rollback_never_execute_the_file() {
    let Some(rig) = rig() else { return };
    let marker = rig.tmp.path().join("ran");
    // The tree's AppRun writes the marker if anything ever runs it; the image's runtime stub cannot be
    // run at all (no program headers), so its file mode is what is checked.
    let image = |version: &str| {
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=App\nExec=AppRun %U\nIcon=app\nX-AppImage-Version={version}\n"
        );
        let apprun = format!("#!/bin/sh\necho ran > '{}'\n", marker.display());
        build_image(&FixtureSpec {
            nodes: vec![
                Node::file("AppRun", apprun.as_bytes(), 0o755),
                Node::file("app.desktop", entry.as_bytes(), 0o644),
                Node::file("app.png", b"\x89PNG\r\n\x1a\n\0\0\0\0", 0o644),
                Node::file("release", version.as_bytes(), 0o644),
            ],
            ..FixtureSpec::default()
        })
    };
    let (path, _) = rig.download("App-1.AppImage", &image("1.0"));
    assert!(super::inspect(&rig.env, &path).is_ok());
    rig.run(&rig.install_action(&image("1.0")))
        .expect("install");
    let (path, sha256) = rig.download("App-2.AppImage", &image("2.0"));
    let update = Action::AppimageInstall {
        path,
        sha256,
        replace: true,
        grants: Grants {
            network: false,
            dri: false,
            pulseaudio: false,
        },
    };
    let done = rig.run(&update).expect("update by hand");
    assert_eq!(done.status, ResultStatus::Applied, "{done:?}");
    assert_eq!(rig.version().as_deref(), Some("2.0"));
    let back = rig
        .run(&Action::AppimageRollback {
            name: "app".to_owned(),
        })
        .expect("rollback");
    assert_eq!(back.status, ResultStatus::Applied, "{back:?}");
    assert_eq!(rig.version().as_deref(), Some("1.0"));
    assert!(!marker.exists(), "something ran the image's code");
    images_not_executable(rig.tmp.path());
}

/// C0's real samples, read only (`appimage_inspect`), never run: `CALISTO_SAMPLES=<dir>`.
#[test]
fn samples_are_inspected_and_never_run() {
    let Some(dir) = std::env::var_os("CALISTO_SAMPLES") else {
        eprintln!("skipped: CALISTO_SAMPLES is not set");
        return;
    };
    let Some(rig) = rig() else { return };
    for entry in fs::read_dir(&dir).expect("samples").flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "AppImage") {
            continue;
        }
        let before = fs::metadata(&path).expect("sample").permissions();
        let inspected = super::inspect(&rig.env, path.to_str().expect("utf-8"));
        eprintln!("{}: {inspected:?}", path.display());
        let inspected = inspected.expect("inspects");
        assert!(!inspected.name.is_empty());
        assert_eq!(fs::metadata(&path).expect("sample").permissions(), before);
    }
}

/// The service's path: the reader's box as a transient user unit. Only with `CALISTO_UNITS_TEST=1`, since it
/// asks the running user manager for a unit (which ends with the reader).
#[test]
fn the_reader_runs_as_a_transient_unit() {
    if std::env::var_os("CALISTO_UNITS_TEST").is_none_or(|v| v != "1") {
        eprintln!("skipped: CALISTO_UNITS_TEST is not 1");
        return;
    }
    let Some(mut rig) = rig() else { return };
    rig.env.tools.units = true;
    let (path, sha256) = rig.download("App-x86_64.AppImage", &Fixture::default().bytes());
    let inspected = super::inspect(&rig.env, &path).expect("inspects through systemd-run");
    assert_eq!(
        (inspected.name.as_str(), inspected.sha256.as_str()),
        ("app", sha256.as_str())
    );
    rig.install(&Fixture::default());
    assert!(rig.app().tree(rig.current()).join("AppRun").is_file());
}
