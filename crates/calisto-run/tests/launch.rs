//! Launch order, refusals and cleanup of `calisto-run` against a fake host (no bwrap, no bus, no compositor).

use std::any::Any;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU32, Ordering};

use calisto_core::profile::{Env, Offered, default_profile, render};
use calisto_run::{Choice, Host, Outcome, Reach, Refusal, RunEnv, run};

const SATELLITE: &str = "/usr/bin/xwayland-satellite";

static SEQ: AtomicU32 = AtomicU32::new(0);

/// What the fake box does when bwrap is spawned.
#[derive(Clone, Copy)]
enum BoxRun {
    /// Reports its exit code, exits with it after `ms`.
    Runs(i32, u64),
    /// Writes its info and exits 1 without an `exit-code`, as bwrap does when a mount fails.
    Fails,
}

/// What the fake X server does with its first client.
#[derive(Clone, Copy, PartialEq)]
enum XRun {
    Answers,
    Silent,
    Dies,
}

struct Fake {
    env: RunEnv,
    run: BoxRun,
    choice: Choice,
    /// Whether the fake compositor has the security context.
    context: bool,
    /// Whether the fake kernel can scope abstract sockets.
    landlock: bool,
    spawned: Vec<Vec<OsString>>,
    execed: Option<Vec<OsString>>,
    exec_env: Vec<(OsString, OsString)>,
    scopes: Vec<String>,
    /// Ordinary scopes asked for on the way out of the profile's.
    left: Vec<String>,
    warnings: Vec<String>,
    notices: Vec<(String, String, String)>,
    documents: Vec<PathBuf>,
    /// Runtime directories that existed when the box was spawned.
    seen: Vec<PathBuf>,
    proxies: Vec<u32>,
    x: XRun,
    /// Pid, socket and display of each X server started.
    x_servers: Vec<(u32, PathBuf, String)>,
}

fn temp() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "calisto-run-test-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::canonicalize(dir).unwrap()
}

fn os(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

impl Fake {
    fn new(root: &Path) -> Fake {
        let home = root.join("home");
        let runtime = root.join("run");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&runtime).unwrap();
        let profile = Env::new(&home, &runtime);
        Fake {
            env: RunEnv {
                profile,
                bwrap: PathBuf::from("/usr/bin/true"),
                proxy: PathBuf::from("/usr/bin/true"),
                satellite: PathBuf::from("/usr/bin/true"),
                xwayland: PathBuf::from("/usr/bin/true"),
            },
            run: BoxRun::Runs(0, 0),
            choice: Choice::Dismissed,
            context: true,
            landlock: true,
            spawned: Vec::new(),
            execed: None,
            exec_env: Vec::new(),
            scopes: Vec::new(),
            left: Vec::new(),
            warnings: Vec::new(),
            notices: Vec::new(),
            documents: Vec::new(),
            seen: Vec::new(),
            proxies: Vec::new(),
            x: XRun::Answers,
            x_servers: Vec::new(),
        }
    }

    fn write_profile(&self, name: &str, text: &str) {
        let dir = self.env.profiles_dir();
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{name}.toml")), text).unwrap();
    }

    fn mpv(&self) {
        let exec = vec!["/usr/bin/env".to_owned(), "--".to_owned()];
        let profile = default_profile("mpv.desktop", "mpv", exec, &Offered::default());
        self.write_profile("mpv", &render(&profile));
    }

    fn with_x11(&self) {
        let exec = vec!["/usr/bin/env".to_owned(), "--".to_owned()];
        let mut profile = default_profile("mpv.desktop", "mpv", exec, &Offered::default());
        profile.values.x11 = true;
        self.write_profile("mpv", &render(&profile));
    }

    fn runtime(&self) -> &Path {
        &self.env.profile.runtime_dir
    }

    fn bwrap_argv(&self) -> &[OsString] {
        self.spawned
            .iter()
            .find(|a| {
                !a.iter()
                    .any(|w| w == "/usr/bin/xdg-dbus-proxy" || w == SATELLITE)
            })
            .expect("bwrap spawned")
    }
}

impl Host for Fake {
    fn env(&self) -> &RunEnv {
        &self.env
    }

    fn exec(&mut self, argv: &[OsString], set: &[(OsString, OsString)]) -> io::Error {
        self.execed = Some(argv.to_vec());
        self.exec_env = set.to_vec();
        io::Error::other("fake exec")
    }

    fn start_scope(&mut self, unit: &str) -> Result<(), String> {
        self.scopes.push(unit.to_owned());
        Ok(())
    }

    fn leave_scope(&mut self, unit: &str) -> Result<(), String> {
        self.left.push(unit.to_owned());
        Ok(())
    }

    fn security_context(
        &mut self,
        socket: &Path,
        _: &str,
        _: &str,
    ) -> Result<Box<dyn Any>, Refusal> {
        if !self.context {
            return Err(Refusal::new("no context"));
        }
        let listener = UnixListener::bind(socket).map_err(|e| Refusal::new(e.to_string()))?;
        Ok(Box::new(listener))
    }

    fn documents_ready(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn add_documents(&mut self, _: &str, files: &[PathBuf]) -> Result<Vec<String>, String> {
        self.documents.extend_from_slice(files);
        Ok((0..files.len()).map(|i| format!("doc{i}")).collect())
    }

    fn spawn(
        &mut self,
        argv: &[OsString],
        keep: &[BorrowedFd<'_>],
        reach: Reach,
    ) -> io::Result<Child> {
        if reach == Reach::OwnSockets && !self.landlock {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.spawned.push(argv.to_vec());
        if argv.iter().any(|w| w == "/usr/bin/xdg-dbus-proxy") {
            // The proxy's socket is the word after `unix:path=…`.
            let at = argv
                .iter()
                .position(|w| w.to_string_lossy().starts_with("unix:path="))
                .unwrap();
            let listener = UnixListener::bind(&argv[at + 1])?;
            std::mem::forget(listener);
            let child = Command::new("sleep").arg("30").spawn()?;
            self.proxies.push(child.id());
            return Ok(child);
        }
        if let Some(at) = argv.iter().position(|w| w == SATELLITE) {
            if self.x == XRun::Dies {
                return Command::new("false").spawn();
            }
            let listener = UnixListener::from(keep[0].try_clone_to_owned()?);
            let path = listener.local_addr()?.as_pathname().unwrap().to_owned();
            let answers = self.x == XRun::Answers;
            std::thread::spawn(move || {
                let (mut client, _) = listener.accept().unwrap();
                let mut setup = [0u8; 12];
                client.read_exact(&mut setup).unwrap();
                assert_eq!(setup[..4], [b'l', 0, 11, 0]);
                if answers {
                    client.write_all(&[1]).unwrap();
                }
                let _ = client.read(&mut setup);
            });
            let child = Command::new("sleep").arg("30").process_group(0).spawn()?;
            let display = argv[at + 1].to_string_lossy().into_owned();
            self.x_servers.push((child.id(), path, display));
            return Ok(child);
        }
        for dir in fs::read_dir(self.runtime().join("calisto"))?.flatten() {
            self.seen.push(dir.path());
        }
        // After the identity: the info file, then the status bwrap reports on.
        let mut info = File::from(keep[1].try_clone_to_owned()?);
        info.write_all(b"{\"child-pid\": 1}")?;
        match self.run {
            BoxRun::Runs(code, ms) => {
                let mut status = File::from(keep[2].try_clone_to_owned()?);
                writeln!(status, "{{ \"exit-code\": {code} }}")?;
                Command::new("sh")
                    .args([
                        "-c",
                        &format!("sleep {}.{:03}; exit {code}", ms / 1000, ms % 1000),
                    ])
                    .spawn()
            }
            BoxRun::Fails => Command::new("false").spawn(),
        }
    }

    fn notify(&mut self, summary: &str, body: &str, app_id: &str) -> Choice {
        self.notices
            .push((summary.to_owned(), body.to_owned(), app_id.to_owned()));
        self.choice
    }

    fn warn(&mut self, summary: &str, _: &str, _: &str) {
        self.warnings.push(summary.to_owned());
    }

    fn say(&mut self, _: &str) {}
}

fn alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
        && !fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| s.contains(") Z "))
}

#[test]
fn panic_set_execs_the_entry_command() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.mpv();
    let flag = fake.env.profile.state_home.join("calisto/panic");
    fs::create_dir_all(flag.parent().unwrap()).unwrap();
    fs::write(&flag, "").unwrap();
    let command = os(&["/usr/bin/env", "--", "a.mkv"]);
    let mut argv = os(&["mpv", "--"]);
    argv.extend(command.clone());
    assert_eq!(run(&argv, &mut fake), Outcome::ExecFailed);
    assert_eq!(fake.execed, Some(command));
    assert!(fake.spawned.is_empty() && fake.notices.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn sin_perfil_execs_without_a_profile() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let outcome = run(
        &os(&["--sin-perfil", "none", "--", "/usr/bin/x"]),
        &mut fake,
    );
    assert_eq!(outcome, Outcome::ExecFailed);
    assert_eq!(fake.execed, Some(os(&["/usr/bin/x"])));
    assert!(fake.spawned.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_invalid_profile_is_refused_before_any_box() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.write_profile("gimp", "format = 1\nfilesystem = 2\n");
    let outcome = run(&os(&["gimp", "--", "/usr/bin/gimp"]), &mut fake);
    assert_eq!(outcome, Outcome::Refused);
    assert!(fake.spawned.is_empty() && fake.execed.is_none());
    let (summary, body, id) = &fake.notices[0];
    assert_eq!(summary, "gimp no se abrió aislada");
    assert!(body.starts_with("Su perfil tiene un error"), "{body}");
    assert_eq!(id, "org.calisto.run.gimp");
    let record = fs::read_to_string(fake.env.failure_file("gimp")).unwrap();
    assert!(
        record.contains("\"reason\"") && record.contains("\"at\""),
        "{record}"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_x11_program_on_wayland_alone_is_warned_about_and_still_opens() {
    use std::os::unix::fs::PermissionsExt;
    let root = temp();
    let app = root.join("app/x11app");
    fs::create_dir_all(app.parent().unwrap()).unwrap();
    // A real program that also names the X11 library, as one that loads it by itself does.
    let mut bytes = fs::read("/usr/bin/true").unwrap();
    bytes.extend_from_slice(b"\0libX11.so.6\0");
    fs::write(&app, bytes).unwrap();
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    let word = app.display().to_string();
    let mut fake = Fake::new(&root);
    let profile = default_profile(
        "app.desktop",
        "app",
        vec![word.clone()],
        &Offered::default(),
    );
    fake.write_profile("app", &render(&profile));
    let outcome = run(&os(&["app", "--", &word]), &mut fake);
    assert_eq!(outcome, Outcome::Exited(0));
    assert_eq!(fake.warnings, ["app puede no mostrar ventana"]);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_entry_that_does_not_match_its_profile_is_refused() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.mpv();
    let outcome = run(&os(&["mpv", "--", "/usr/bin/sh", "-c", "mpv"]), &mut fake);
    assert_eq!(outcome, Outcome::Refused);
    assert!(fake.spawned.is_empty());
    assert!(
        fake.notices[0]
            .1
            .starts_with("La entrada y el perfil no coinciden")
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_chromium_that_aborts_at_once_is_a_refusal_that_says_why() {
    use std::os::unix::fs::PermissionsExt;
    let root = temp();
    let app = root.join("app/app");
    fs::create_dir_all(app.parent().unwrap()).unwrap();
    fs::write(&app, "").unwrap();
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    let word = app.display().to_string();
    let profile = default_profile(
        "app.desktop",
        "app",
        vec![word.clone()],
        &Offered::default(),
    );
    let args = os(&["app", "--", &word]);
    let go = |code| {
        let mut fake = Fake::new(&root);
        fake.write_profile("app", &render(&profile));
        fake.run = BoxRun::Runs(code, 0);
        let outcome = run(&args, &mut fake);
        (outcome, fake)
    };
    // Nothing gives it away: the code is the application's.
    assert_eq!(go(133).0, Outcome::Exited(133));
    fs::write(root.join("app/chrome-sandbox"), "").unwrap();
    assert_eq!(go(1).0, Outcome::Exited(1));
    let (outcome, fake) = go(133);
    assert_eq!(outcome, Outcome::Refused);
    let said = &fake.notices[0].1;
    assert!(said.starts_with("Lleva Chromium dentro ("), "{said}");
    assert!(said.ends_with("calisto perfil quitar app."), "{said}");
    assert!(!fake.seen[0].exists());
    assert_eq!(fake.left.len(), 1);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_refusal_opens_unprofiled_once_on_request() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.choice = Choice::Unprofiled;
    let outcome = run(&os(&["nada", "--", "/usr/bin/nada", "x"]), &mut fake);
    assert_eq!(outcome, Outcome::ExecFailed);
    assert_eq!(fake.execed, Some(os(&["/usr/bin/nada", "x"])));
    assert_eq!(fake.notices[0].1, "No tiene perfil de Calisto.");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_failed_box_cleans_up() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.mpv();
    fake.run = BoxRun::Fails;
    let outcome = run(&os(&["mpv", "--", "/usr/bin/env", "--"]), &mut fake);
    assert_eq!(outcome, Outcome::Refused);
    assert!(
        fake.notices[0].1.starts_with("La caja no pudo arrancar"),
        "{}",
        fake.notices[0].1
    );
    assert_eq!(fake.seen.len(), 1);
    assert!(!fake.seen[0].exists(), "instance dir left behind");
    let flatpak = fake.runtime().join(".flatpak");
    assert_eq!(
        fs::read_dir(&flatpak).unwrap().count(),
        0,
        "bwrapinfo left behind"
    );
    assert!(!alive(fake.proxies[0]), "proxy left running");
    assert!(fake.scopes[0].starts_with("app-calisto-org.calisto.run.mpv-"));
    // Then out of it, so an unprofiled launch is not taken for the isolated one.
    assert!(fake.left[0].starts_with("app-mpv-"), "{:?}", fake.left);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_launch_refused_before_its_box_never_enters_the_profile_scope() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.mpv();
    fake.context = false;
    fake.choice = Choice::Unprofiled;
    let outcome = run(&os(&["mpv", "--", "/usr/bin/env", "--"]), &mut fake);
    assert_eq!(outcome, Outcome::ExecFailed);
    assert!(fake.scopes.is_empty(), "{:?}", fake.scopes);
    // Checked once more right before the unprofiled launch.
    assert_eq!(fake.left.len(), 1);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn network_without_landlock_is_refused_and_no_network_is_not() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.landlock = false;
    fake.mpv();
    let argv = os(&["mpv", "--", "/usr/bin/env", "--"]);
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));

    let exec = vec!["/usr/bin/env".to_owned(), "--".to_owned()];
    let mut profile = default_profile("mpv.desktop", "mpv", exec, &Offered::default());
    profile.values.network = true;
    fake.write_profile("mpv", &render(&profile));
    assert_eq!(run(&argv, &mut fake), Outcome::Refused);
    let reason = &fake.notices[0].1;
    assert!(
        reason.contains("Linux 6.12") && reason.contains("Quítale la red"),
        "{reason}"
    );
    fake.landlock = true;
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_link_planted_where_the_profile_writes_is_not_forwarded() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (docs, secret) = (root.join("docs"), root.join("secret.txt"));
    fs::create_dir_all(&docs).unwrap();
    fs::write(&secret, "x").unwrap();
    fs::write(docs.join("real.txt"), "x").unwrap();
    std::os::unix::fs::symlink(&secret, docs.join("notes.txt")).unwrap();
    let exec = vec!["/usr/bin/env".to_owned()];
    let mut profile = default_profile("mpv.desktop", "mpv", exec, &Offered::default());
    profile
        .paths
        .insert(docs.display().to_string(), calisto_proto::PathMode::Rw);
    fake.write_profile("mpv", &render(&profile));
    let mut open = |file: PathBuf| {
        let mut argv = os(&["mpv", "--", "/usr/bin/env"]);
        argv.push(file.into_os_string());
        run(&argv, &mut fake)
    };
    assert_eq!(open(docs.join("notes.txt")), Outcome::Refused);
    // A real file in the granted folder is there already: no document is made for it.
    assert_eq!(open(docs.join("real.txt")), Outcome::Exited(0));
    assert!(fake.documents.is_empty());
    assert_eq!(*fake.bwrap_argv().last().unwrap(), docs.join("real.txt"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_folder_argument_opens_only_when_the_profile_has_it() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let album = root.join("album");
    fs::create_dir_all(album.join("2026")).unwrap();
    let exec = vec!["/usr/bin/env".to_owned()];
    let mut profile = default_profile("mpv.desktop", "mpv", exec, &Offered::default());
    fake.write_profile("mpv", &render(&profile));
    let mut argv = os(&["mpv", "--", "/usr/bin/env"]);
    argv.push(album.join("2026").into_os_string());
    assert_eq!(run(&argv, &mut fake), Outcome::Refused);
    assert!(fake.notices[0].1.contains("añade esa carpeta a su perfil"));

    profile
        .paths
        .insert(album.display().to_string(), calisto_proto::PathMode::Ro);
    fake.write_profile("mpv", &render(&profile));
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_box_exit_code_passes_through_and_runtime_goes() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.mpv();
    fake.run = BoxRun::Runs(3, 0);
    assert_eq!(
        run(&os(&["mpv", "--", "/usr/bin/env", "--"]), &mut fake),
        Outcome::Exited(3)
    );
    assert!(fake.notices.is_empty());
    assert!(!fake.seen[0].exists());
    assert!(!alive(fake.proxies[0]));
    let argv = fake.bwrap_argv();
    assert_eq!(argv[0], "/usr/bin/true");
    assert!(argv.iter().any(|w| w == "--unshare-net"));
    assert_eq!(argv.last().unwrap(), "--");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn two_instances_do_not_share_runtime() {
    let root = temp();
    let mut first = Fake::new(&root);
    first.mpv();
    first.run = BoxRun::Runs(0, 300);
    let mut second = Fake::new(&root);
    second.run = BoxRun::Runs(0, 1500);
    let slow = std::thread::spawn(move || {
        let outcome = run(&os(&["mpv", "--", "/usr/bin/env", "--"]), &mut second);
        (outcome, second)
    });
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        run(&os(&["mpv", "--", "/usr/bin/env", "--"]), &mut first),
        Outcome::Exited(0)
    );
    let still: Vec<PathBuf> = fs::read_dir(root.join("run/calisto"))
        .unwrap()
        .flatten()
        .map(|d| d.path())
        .collect();
    assert_eq!(still.len(), 1, "the other box lost its runtime: {still:?}");
    let (outcome, second) = slow.join().unwrap();
    assert_eq!(outcome, Outcome::Exited(0));
    assert_ne!(first.scopes[0], second.scopes[0]);
    // The source of the bind whose target is `$XDG_RUNTIME_DIR/bus`: each box has its own proxy.
    let bus = |f: &Fake| {
        let argv = f.bwrap_argv();
        let i = argv
            .iter()
            .position(|w| w.to_string_lossy().ends_with("/run/bus"))
            .unwrap();
        argv[i - 1].clone()
    };
    assert_ne!(bus(&first), bus(&second));
    let wayland = |f: &Fake| {
        let argv = f.bwrap_argv();
        let i = argv
            .iter()
            .position(|w| w.to_string_lossy().ends_with("/wayland"))
            .unwrap();
        argv[i].clone()
    };
    assert_ne!(wayland(&first), wayland(&second));
    assert!(!still[0].exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn file_arguments_are_rewritten_under_doc() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.mpv();
    let video = root.join("vídeo 1.mkv");
    fs::write(&video, "x").unwrap();
    let mut argv = os(&["mpv", "--", "/usr/bin/env", "--"]);
    argv.push(video.clone().into_os_string());
    argv.push("https://example.org/v".into());
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));
    assert_eq!(fake.documents, vec![video]);
    let bwrap = fake.bwrap_argv();
    let tail: Vec<&OsString> = bwrap.iter().rev().take(2).collect();
    assert_eq!(tail[0], "https://example.org/v");
    assert_eq!(
        *tail[1],
        fake.runtime().join("doc/doc0/vídeo 1.mkv").into_os_string()
    );
    let doc = fake
        .runtime()
        .join("doc/by-app/org.calisto.run.mpv")
        .into_os_string();
    assert!(
        bwrap
            .windows(2)
            .any(|w| w[0] == "--bind-try" && w[1] == doc),
        "doc dir not mounted"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_program_missing_from_the_box_is_refused() {
    let root = temp();
    let mut fake = Fake::new(&root);
    // Under `$HOME` the box has its own home: the program is looked for there, not in the real home.
    let inside = fake.env.profile.home.join("bin/app");
    fs::create_dir_all(inside.parent().unwrap()).unwrap();
    fs::write(&inside, "").unwrap();
    let profile = default_profile(
        "app.desktop",
        "app",
        vec![inside.display().to_string()],
        &Offered::default(),
    );
    fake.write_profile("app", &render(&profile));
    let outcome = run(
        &[OsString::from("app"), "--".into(), inside.into_os_string()],
        &mut fake,
    );
    assert_eq!(outcome, Outcome::Refused);
    assert!(fake.spawned.is_empty());
    assert!(
        fake.notices[0].1.starts_with("No se encontró el programa"),
        "{}",
        fake.notices[0].1
    );
    fs::remove_dir_all(root).unwrap();
}

/// An `AppImage` profile `obs` whose tree holds `AppRun` (an empty file: the fake host never runs it).
fn appimage(fake: &Fake, electron: bool, with_program: bool) -> (PathBuf, Vec<OsString>) {
    use std::os::unix::fs::PermissionsExt;
    let store = fake.env.profile.data_home.join("calisto/appimages/obs");
    let tree = store.join("current/tree");
    fs::create_dir_all(store.join("v1/tree")).unwrap();
    std::os::unix::fs::symlink("v1", store.join("current")).unwrap();
    let program = tree.join("AppRun");
    if with_program {
        fs::write(&program, "").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let word = program.display().to_string();
    let mut profile = default_profile(
        "obs.desktop",
        "obs",
        vec![word.clone()],
        &Offered::default(),
    );
    profile.appimage = Some(calisto_core::profile::AppimageTable {
        name: "obs".into(),
        electron,
    });
    fake.write_profile("obs", &render(&profile));
    (tree, os(&["obs", "--", &word]))
}

fn words(argv: &[OsString]) -> String {
    argv.iter()
        .map(|w| w.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn require_program_finds_the_host_tree() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (_, args) = appimage(&fake, true, true);
    assert_eq!(run(&args, &mut fake), Outcome::Exited(0));
    let line = words(fake.bwrap_argv());
    assert!(line.contains(" --ro-bind-fd "), "{line}");
    assert!(
        line.ends_with("-- /app/AppRun --no-sandbox --ozone-platform=wayland"),
        "{line}"
    );
    assert!(
        line.contains("--setenv APPDIR /app --setenv ARGV0 obs"),
        "{line}"
    );
    fs::remove_dir_all(&root).unwrap();

    let root = temp();
    let mut fake = Fake::new(&root);
    let (_, args) = appimage(&fake, false, false);
    assert_eq!(run(&args, &mut fake), Outcome::Refused);
    assert!(
        fake.notices[0].1.starts_with("No se encontró el programa"),
        "{:?}",
        fake.notices
    );
    assert!(fake.spawned.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn panic_execs_host_apprun_without_electron_args_with_appdir() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (tree, mut args) = appimage(&fake, true, true);
    let flag = fake.env.profile.state_home.join("calisto/panic");
    fs::create_dir_all(flag.parent().unwrap()).unwrap();
    fs::write(&flag, "").unwrap();
    args.push("nota.md".into());
    assert_eq!(run(&args, &mut fake), Outcome::ExecFailed);
    assert_eq!(fake.execed.as_deref(), Some(&args[2..]));
    assert_eq!(
        fake.exec_env,
        vec![(OsString::from("APPDIR"), tree.into_os_string())]
    );
    assert!(fake.spawned.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unprofiled_once_execs_host_apprun() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (tree, args) = appimage(&fake, false, true);
    let mut once = os(&["--sin-perfil"]);
    once.extend(args.iter().cloned());
    assert_eq!(run(&once, &mut fake), Outcome::ExecFailed);
    assert_eq!(fake.execed.as_deref(), Some(&args[2..]));
    assert_eq!(fake.exec_env[0].1, tree.into_os_string());
    // Any other program gets nothing added.
    let mut fake = Fake::new(&root);
    run(&os(&["--sin-perfil", "x", "--", "/usr/bin/x"]), &mut fake);
    assert!(fake.exec_env.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_detected_appimage_refuses_with_the_notice() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (_, args) = appimage(&fake, false, true);
    let flag = fake
        .env
        .profile
        .data_home
        .join("calisto/appimages/obs/detected.json");
    fs::write(
        &flag,
        r#"{"at":"2026-12-26T10:00:00Z","signature":"Eicar-Test-Signature","path":"x"}"#,
    )
    .unwrap();
    fake.choice = Choice::Unprofiled;
    assert_eq!(run(&args, &mut fake), Outcome::ExecFailed);
    assert!(fake.spawned.is_empty());
    let (summary, body, _) = &fake.notices[0];
    assert_eq!(summary, "obs no se abrió aislada");
    assert_eq!(
        body,
        "El antivirus encontró Eicar-Test-Signature en sus archivos."
    );
    // «Abrir sin perfil esta vez» runs the host tree.
    assert_eq!(fake.execed.as_deref(), Some(&args[2..]));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn panic_ignores_detected() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (_, args) = appimage(&fake, false, true);
    let store = fake.env.profile.data_home.join("calisto/appimages/obs");
    fs::write(store.join("detected.json"), "{}").unwrap();
    let flag = fake.env.profile.state_home.join("calisto/panic");
    fs::create_dir_all(flag.parent().unwrap()).unwrap();
    fs::write(&flag, "").unwrap();
    assert_eq!(run(&args, &mut fake), Outcome::ExecFailed);
    assert!(fake.notices.is_empty());
    assert_eq!(fake.execed.as_deref(), Some(&args[2..]));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_electron_appimage_abort_is_not_the_chromium_notice() {
    let root = temp();
    let mut fake = Fake::new(&root);
    let (tree, args) = appimage(&fake, true, true);
    fs::write(tree.join("chrome-sandbox"), "").unwrap();
    fake.run = BoxRun::Runs(133, 0);
    run(&args, &mut fake);
    assert_eq!(fake.notices.len(), 1, "{:?}", fake.notices);
    assert!(
        !fake.notices[0].1.contains("Chromium"),
        "{:?}",
        fake.notices
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_appimage_that_exits_at_once_says_so() {
    for (code, said) in [(1, true), (139, true), (143, false), (0, false)] {
        let root = temp();
        let mut fake = Fake::new(&root);
        let (_, args) = appimage(&fake, true, true);
        fake.run = BoxRun::Runs(code, 0);
        run(&args, &mut fake);
        assert_eq!(
            fake.notices.len(),
            usize::from(said),
            "{code}: {:?}",
            fake.notices
        );
        if said {
            assert!(
                fake.notices[0].1.contains(&format!("código {code}")),
                "{:?}",
                fake.notices
            );
        }
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn an_x11_profile_starts_its_server_before_the_box() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.with_x11();
    let argv = os(&["mpv", "--", "/usr/bin/env", "--"]);
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));
    assert_eq!(fake.spawned.len(), 3);
    assert!(fake.spawned[1].iter().any(|w| w == SATELLITE));
    let (pid, socket, display) = fake.x_servers[0].clone();
    let line = fake.bwrap_argv().to_vec();
    let has = |words: &[&str]| line.windows(words.len()).any(|w| w == os(words));
    let inside = format!("/tmp/.X11-unix/X{}", &display[1..]);
    assert!(has(&["--ro-bind", socket.to_str().unwrap(), &inside]));
    assert!(has(&["--setenv", "DISPLAY", &display]));
    assert!(!line.iter().any(|w| w == "WAYLAND_DISPLAY"));
    // It ends with the box, and nothing of it stays.
    assert!(!alive(pid) && !socket.exists() && !fake.seen[0].exists());

    // Again: a socket and a server of its own.
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));
    assert_ne!(fake.x_servers[1].1, socket);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn without_the_bridge_nothing_is_created() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.with_x11();
    fake.env.satellite = root.join("missing");
    let argv = os(&["mpv", "--", "/usr/bin/env", "--"]);
    assert_eq!(run(&argv, &mut fake), Outcome::Refused);
    assert!(
        fake.notices[0]
            .1
            .starts_with("No se encontró xwayland-satellite")
    );
    assert!(fake.spawned.is_empty() && !fake.runtime().join("calisto").exists());
    // Nobody else needs it.
    fake.mpv();
    assert_eq!(run(&argv, &mut fake), Outcome::Exited(0));
    assert!(fake.x_servers.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_x_server_that_never_answers_or_dies_is_a_refusal() {
    let root = temp();
    let mut fake = Fake::new(&root);
    fake.with_x11();
    let argv = os(&["mpv", "--", "/usr/bin/env", "--"]);
    for (x, least, most) in [(XRun::Dies, 0, 2), (XRun::Silent, 4, 9)] {
        fake.x = x;
        let begun = std::time::Instant::now();
        assert_eq!(run(&argv, &mut fake), Outcome::Refused);
        let took = begun.elapsed().as_secs();
        assert!((least..=most).contains(&took), "{took}");
        assert_eq!(
            fake.notices.last().unwrap().1,
            "Su servidor X11 no arrancó a tiempo."
        );
    }
    // The box never started, and neither helper stays.
    assert!(fake.seen.is_empty() && fake.scopes.is_empty());
    assert!(!alive(fake.x_servers[0].0) && fake.proxies.iter().all(|p| !alive(*p)));
    fs::remove_dir_all(root).unwrap();
}
