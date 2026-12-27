//! Spec 12 exit tests: the probe in a real bwrap box sees only its paths, has no network and no user
//! namespaces; with `CALISTO_WAYLAND_TEST=1` its Wayland socket hides the seven privileged globals; the
//! panic flag makes `calisto-run` exec the entry's own command. Skipped (and said) without bwrap.

use std::any::Any;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::os::fd::BorrowedFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use calisto_core::profile::{Env, Offered, default_profile, render};
use calisto_proto::PathMode;
use calisto_run::real::RealHost;
use calisto_run::{Choice, Host, Outcome, Reach, Refusal, RunEnv, run};

const HIDDEN: [&str; 7] = [
    "zwlr_screencopy_manager_v1",
    "ext_image_copy_capture_manager_v1",
    "zwlr_data_control_manager_v1",
    "ext_data_control_manager_v1",
    "zwlr_virtual_pointer_manager_v1",
    "zwp_virtual_keyboard_manager_v1",
    "zwlr_layer_shell_v1",
];

/// Lets every X client in and says nothing more.
const X_STAND_IN: &str = "
import socket, sys
s = socket.socket(fileno=int(sys.argv[1]))
while True:
    c, _ = s.accept()
    c.recv(12)
    c.send(b'\\x01')
";

fn wayland_test() -> bool {
    std::env::var_os("CALISTO_WAYLAND_TEST").is_some_and(|v| v == "1")
}

/// `target/<profile>/examples/calisto-probe`, built by `cargo test` with the other examples.
fn probe_binary() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/calisto-probe")
}

fn usable_bwrap() -> bool {
    Command::new("/usr/bin/bwrap")
        .args([
            "--unshare-user",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--",
            "/usr/bin/true",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        && Path::new("/usr/bin/xdg-dbus-proxy").is_file()
}

/// The real host without a scope or a notice; without `CALISTO_WAYLAND_TEST` the Wayland socket is a
/// bare listener no compositor serves.
struct Exit {
    real: RealHost,
    refused: Option<String>,
}

impl Host for Exit {
    fn env(&self) -> &RunEnv {
        self.real.env()
    }
    fn exec(&mut self, argv: &[OsString], set: &[(OsString, OsString)]) -> io::Error {
        self.real.exec(argv, set)
    }
    fn start_scope(&mut self, _: &str) -> Result<(), String> {
        Err("no scope in tests".into())
    }
    fn leave_scope(&mut self, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn security_context(
        &mut self,
        socket: &Path,
        id: &str,
        instance: &str,
    ) -> Result<Box<dyn Any>, Refusal> {
        if wayland_test() {
            return self.real.security_context(socket, id, instance);
        }
        UnixListener::bind(socket)
            .map(|l| Box::new(l) as Box<dyn Any>)
            .map_err(|e| Refusal::new(e.to_string()))
    }
    fn documents_ready(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn add_documents(&mut self, _: &str, _: &[PathBuf]) -> Result<Vec<String>, String> {
        Err("no documents in tests".into())
    }
    fn spawn(
        &mut self,
        argv: &[OsString],
        keep: &[BorrowedFd<'_>],
        reach: Reach,
    ) -> io::Result<Child> {
        // No compositor to serve the real one: a stand-in in the same box, on the same descriptor.
        if let Some(at) = argv.iter().position(|w| w == "/usr/bin/xwayland-satellite") {
            let fd = argv.last().cloned().unwrap_or_default();
            let mut argv = argv[..at].to_vec();
            argv.extend(["/usr/bin/python3", "-c", X_STAND_IN].map(OsString::from));
            argv.push(fd);
            return self.real.spawn(&argv, keep, reach);
        }
        self.real.spawn(argv, keep, reach)
    }
    fn notify(&mut self, _: &str, body: &str, _: &str) -> Choice {
        self.refused = Some(body.to_owned());
        Choice::Dismissed
    }
    fn say(&mut self, _: &str) {}
}

/// One launch at a time, as in a real `calisto-run`: a child inherits what the whole process left
/// inheritable, so parallel boxes in one test process would see each other's descriptors.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Setup {
    _alone: MutexGuard<'static, ()>,
    root: PathBuf,
    host: Exit,
    probe_home: PathBuf,
    granted: PathBuf,
    sibling: PathBuf,
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn setup(tag: &str, network: bool) -> Setup {
    let alone = alone();
    let root = std::env::temp_dir().join(format!("calisto-exit-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let runtime = root.join("run");
    let granted = root.join("data/granted");
    let sibling = root.join("data/sibling");
    for dir in [&home, &runtime, &granted, &sibling] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(granted.join("granted.txt"), "yes").unwrap();
    fs::write(sibling.join("secret.txt"), "no").unwrap();
    let mut env = Env::new(&home, &runtime);
    if let Some(bus) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .ok()
        .and_then(|a| a.strip_prefix("unix:path=").map(PathBuf::from))
    {
        env.session_bus = bus;
    }
    let probe_home = env.profile_home("org.calisto.run.probe");
    fs::create_dir_all(&probe_home).unwrap();
    let probe = probe_home.join("calisto-probe");
    fs::copy(probe_binary(), &probe).expect("the calisto-probe example is built by cargo test");
    let mut profile = default_profile(
        "probe.desktop",
        "probe",
        // The box sees its own home at the real `$HOME`, so the program's path is the inside one.
        vec![home.join("calisto-probe").display().to_string()],
        &Offered::default(),
    );
    profile.values.network = network;
    profile
        .paths
        .insert(granted.display().to_string(), PathMode::Ro);
    let profiles = env.config_home.join("calisto/profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(profiles.join("probe.toml"), render(&profile)).unwrap();
    let run_env = RunEnv {
        profile: env,
        bwrap: PathBuf::from("/usr/bin/bwrap"),
        proxy: PathBuf::from("/usr/bin/xdg-dbus-proxy"),
        satellite: PathBuf::from("/usr/bin/true"),
        xwayland: PathBuf::from("/usr/bin/true"),
    };
    Setup {
        _alone: alone,
        host: Exit {
            real: RealHost::new(run_env),
            refused: None,
        },
        root,
        probe_home,
        granted,
        sibling,
    }
}

/// Runs the probe in its box with `extra`; returns its report.
fn probe(setup: &mut Setup, extra: &[&str]) -> String {
    let report = setup.probe_home.join("report.txt");
    let _ = fs::remove_file(&report);
    let mut argv: Vec<OsString> = vec![
        "probe".into(),
        "--".into(),
        setup
            .host
            .env()
            .profile
            .home
            .join("calisto-probe")
            .into_os_string(),
    ];
    argv.extend(extra.iter().map(OsString::from));
    let outcome = run(&argv, &mut setup.host);
    assert_eq!(
        outcome,
        Outcome::Exited(0),
        "refused: {:?}",
        setup.host.refused
    );
    fs::read_to_string(&report).unwrap_or_default()
}

fn ready() -> bool {
    if usable_bwrap() {
        return true;
    }
    eprintln!("skipped: bwrap with user namespaces or xdg-dbus-proxy is not available here");
    false
}

#[test]
fn the_box_sees_its_paths_only() {
    if !ready() {
        return;
    }
    let mut s = setup("paths", false);
    let real_home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let (granted, sibling, own) = (
        s.granted.display().to_string(),
        s.sibling.display().to_string(),
        s.host.env().profile.home.display().to_string(),
    );
    let at = [&granted, &sibling, &real_home, &own].map(|d| format!("at:{d}"));
    let report = probe(&mut s, &["ls", &at[0], &at[1], &at[2], &at[3]]);
    assert!(report.contains(&format!("ls {granted} ok 1")), "{report}");
    assert!(report.contains(&format!("ls {sibling} denied")), "{report}");
    assert!(
        report.contains(&format!("ls {real_home} denied"))
            || !Path::new(&real_home).starts_with("/home"),
        "{report}"
    );
    assert!(report.contains(&format!("ls {own} ok")), "{report}");
    assert!(
        !s.host
            .env()
            .profile
            .runtime_dir
            .join("calisto")
            .read_dir()
            .unwrap()
            .any(|_| true),
        "runtime left"
    );
}

#[test]
fn without_network_nothing_connects() {
    if !ready() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = listener.local_addr().unwrap().to_string();
    let mut s = setup("net", false);
    let report = probe(&mut s, &["tcp", &local, "192.0.2.1:80"]);
    assert!(report.contains(&format!("tcp {local} failed")), "{report}");
    assert!(report.contains("tcp 192.0.2.1:80 failed"), "{report}");
    assert!(!report.contains("connected"), "{report}");
}

/// X11 listens on an abstract socket; a stand-in one here, so the test touches no real display.
#[test]
fn with_network_the_hosts_abstract_sockets_stay_out_of_reach() {
    if !ready() {
        return;
    }
    let name = format!("calisto-exit-{}", std::process::id());
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    let _host = UnixListener::bind_addr(&address).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = tcp.local_addr().unwrap().to_string();
    let mut s = setup("abstract", true);
    let report = probe(&mut s, &["abstract", &name]);
    assert!(report.contains("abstract host refused"), "{report}");
    assert!(report.contains("abstract own connected"), "{report}");
    let report = probe(&mut s, &["tcp", &local]);
    assert!(
        report.contains(&format!("tcp {local} connected")),
        "{report}"
    );
    // Only the box is confined: an unprofiled launch after it must not be.
    UnixStream::connect_addr(&address).unwrap();
}

/// With network, where the host's abstract sockets are in reach but for Landlock.
#[test]
fn an_x11_box_reaches_its_own_server_only() {
    if !ready() || !Path::new("/usr/bin/python3").is_file() {
        return;
    }
    let mut s = setup("x11", true);
    let file = s.host.env().profiles_dir().join("probe.toml");
    let mut profile = calisto_core::profile::load(&file).unwrap();
    profile.values.x11 = true;
    fs::write(&file, render(&profile)).unwrap();
    let report = probe(&mut s, &["x11"]);
    let display = report.split_whitespace().last().unwrap().to_owned();
    assert_eq!(
        report,
        format!("x11 own answered\nx11 host refused\nwayland none\nx11 sockets {display}")
    );
    let name = format!("/tmp/.X11-unix/{display}");
    let address = SocketAddr::from_abstract_name(&name).unwrap();
    // The number was free on this host.
    UnixStream::connect_addr(&address).unwrap_err();
}

#[test]
fn nested_user_namespaces_fail() {
    if !ready() {
        return;
    }
    let mut s = setup("userns", false);
    let report = probe(&mut s, &["userns"]);
    assert_eq!(report.trim(), "userns refused");
}

#[test]
fn the_box_inherits_no_descriptor_but_its_three() {
    if !ready() {
        return;
    }
    let mut s = setup("fds", false);
    let report = probe(&mut s, &["fds"]);
    let extra: Vec<&str> = report
        .lines()
        .filter(|l| {
            !["fd 0 ", "fd 1 ", "fd 2 "]
                .iter()
                .any(|std| l.starts_with(std))
        })
        .collect();
    assert!(report.contains("fd 0 /dev/null"), "{report}");
    assert!(extra.is_empty(), "{extra:?}");
}

/// The home of a profile is the application's to write: a file where bwrap needs a folder stops the box
/// after `--info-fd` was written, and that must still be a refusal.
#[test]
fn a_mount_that_fails_is_a_refusal_not_an_exit() {
    if !ready() {
        return;
    }
    let mut s = setup("mount", false);
    let home = s.host.env().profile.home.clone();
    fs::create_dir_all(home.join(".config/fontconfig")).unwrap();
    fs::write(s.probe_home.join(".config"), "").unwrap();
    let argv = [
        OsString::from("probe"),
        "--".into(),
        home.join("calisto-probe").into_os_string(),
    ];
    assert_eq!(run(&argv, &mut s.host), Outcome::Refused);
    let reason = s.host.refused.clone().unwrap_or_default();
    assert!(reason.starts_with("La caja no pudo arrancar"), "{reason}");
}

#[test]
fn descriptors_the_launcher_left_open_are_closed() {
    use rustix::io::{FdFlags, fcntl_setfd};
    let _alone = alone();
    let root = std::env::temp_dir().join(format!("calisto-exit-{}-leak", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let leaked = fs::File::create(root.join("leaked")).unwrap();
    fcntl_setfd(&leaked, FdFlags::empty()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_calisto-run"))
        .args([
            "--sin-perfil",
            "x",
            "--",
            "/usr/bin/ls",
            "-l",
            "/proc/self/fd",
        ])
        .env("HOME", &root)
        .env("XDG_RUNTIME_DIR", &root)
        // Not UTF-8: it must not stop the launch either.
        .env(
            "CALISTO_ODD",
            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xe9"),
        )
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(output.status.success(), "{output:?}");
    assert!(
        text.contains(" 0 -> ") && !text.contains("leaked"),
        "{text}"
    );
    drop(leaked);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_wayland_socket_hides_privileged_globals() {
    if !wayland_test() {
        eprintln!(
            "skipped: set CALISTO_WAYLAND_TEST=1 under a compositor with wp_security_context_v1"
        );
        return;
    }
    if !ready() {
        return;
    }
    let mut s = setup("wayland", false);
    let report = probe(&mut s, &["wayland"]);
    assert!(report.contains("global wl_compositor"), "{report}");
    for hidden in HIDDEN {
        assert!(
            !report.contains(&format!("global {hidden}\n"))
                && !report.ends_with(&format!("global {hidden}")),
            "{hidden} visible: {report}"
        );
    }
}

#[test]
fn panic_makes_calisto_run_exec_the_entry_command() {
    let root = std::env::temp_dir().join(format!("calisto-exit-{}-panic", std::process::id()));
    let state = root.join("state");
    fs::create_dir_all(state.join("calisto")).unwrap();
    fs::write(state.join("calisto/panic"), "").unwrap();
    let marker = root.join("ran");
    let status = Command::new(env!("CARGO_BIN_EXE_calisto-run"))
        .args(["mpv", "--", "/usr/bin/touch"])
        .arg(&marker)
        .env("HOME", &root)
        .env("XDG_RUNTIME_DIR", &root)
        .env("XDG_STATE_HOME", &state)
        .env("XDG_CONFIG_HOME", root.join("no-config"))
        .status()
        .unwrap();
    assert!(status.success());
    assert!(marker.exists(), "the entry's own command did not run");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_appimage_tree_runs_in_the_box_read_only_at_app() {
    if !ready() {
        return;
    }
    let mut s = setup("appimage", false);
    // The probe stands in for an extracted tree's `AppRun`: a test program, never an AppImage.
    let data = s.host.env().profile.data_home.clone();
    let store = data.join("calisto/appimages/probe");
    fs::create_dir_all(store.join("v1/tree")).unwrap();
    std::os::unix::fs::symlink("v1", store.join("current")).unwrap();
    let program = store.join("current/tree/AppRun");
    fs::copy(probe_binary(), &program).unwrap();
    let profiles = s.host.env().profiles_dir();
    let mut profile = calisto_core::profile::load(&profiles.join("probe.toml")).unwrap();
    profile.exec = vec![program.display().to_string()];
    profile.paths.clear();
    profile.appimage = Some(calisto_core::profile::AppimageTable {
        name: "probe".into(),
        electron: true,
    });
    fs::write(profiles.join("probe.toml"), render(&profile)).unwrap();

    let report = s.probe_home.join("report.txt");
    let argv: Vec<OsString> = vec![
        "probe".into(),
        "--".into(),
        program.clone().into_os_string(),
        "app".into(),
    ];
    let outcome = run(&argv, &mut s.host);
    assert_eq!(outcome, Outcome::Exited(0), "refused: {:?}", s.host.refused);
    let report = fs::read_to_string(report).unwrap_or_default();
    assert!(report.contains("appdir /app"), "{report}");
    assert!(report.contains("write denied"), "{report}");
    assert!(
        report.contains("argv /app/AppRun --no-sandbox --ozone-platform=wayland app"),
        "{report}"
    );
    assert!(!store.join("v1/tree/written").exists());
}
