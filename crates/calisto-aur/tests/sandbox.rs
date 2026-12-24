//! Sandbox tests against hand-written fixture packages: real `bwrap` and `makepkg`, fake home.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use calisto_aur::{
    Env, SandboxSpec, bwrap_argv, content_hash, hash_files, list_payload, run_wrapper, save_record,
};
use calisto_core::aur::{Approval, PayloadKind, Record};

const BWRAP: &str = "/usr/bin/bwrap";
const MAKEPKG: &str = "/usr/bin/makepkg";
const USER: &str = "calisto-test";
const BLOB: &[u8] = b"calisto remote source fixture\n";

static NEVER: AtomicBool = AtomicBool::new(false);

struct Ctx {
    base: PathBuf,
    pkg: PathBuf,
    home: PathBuf,
    state: PathBuf,
    record: PathBuf,
    pkgbase: String,
    env: Env,
}

impl Drop for Ctx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn userns_works() -> bool {
    Command::new(BWRAP)
        .args(["--unshare-user", "--ro-bind", "/", "/", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn available() -> bool {
    if !Path::new(BWRAP).exists() || !Path::new(MAKEPKG).exists() {
        eprintln!("skip: {BWRAP} or {MAKEPKG} is missing");
        return false;
    }
    if !userns_works() {
        eprintln!("skip: user namespaces are closed (bwrap probe failed)");
        return false;
    }
    true
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn setup(test: &str, fixture: &str) -> Option<Ctx> {
    if !available() {
        return None;
    }
    let base = std::env::temp_dir().join(format!("calisto-aur-sbx-{test}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let pkg = base.join("pkg");
    let home = base.join("home");
    let state = base.join("state");
    let run = base.join("run");
    for dir in [&home, &state, &run] {
        fs::create_dir_all(dir).unwrap();
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    copy_dir(&source.join(fixture), &pkg);
    let record = state.join("calisto/aur/approvals.json");
    let env = Env {
        makepkg: PathBuf::from(MAKEPKG),
        bwrap: PathBuf::from(BWRAP),
        kill_switch: base.join("no-kill-switch"),
        tty: base.join("no-tty"),
        record: Some(record.clone()),
        cwd: Some(pkg.clone()),
        home: Some(home.clone()),
        user: Some(USER.into()),
        vars: vec![
            ("PATH".into(), "/usr/bin".into()),
            ("LANG".into(), "C".into()),
        ],
    };
    Some(Ctx {
        base,
        pkg,
        home,
        state,
        record,
        pkgbase: fixture.to_owned(),
        env,
    })
}

fn approve(ctx: &Ctx, network_in_build: bool, payload: &[PayloadKind]) {
    let files = hash_files(&ctx.pkg, &NEVER).unwrap();
    let content = content_hash(&files, &NEVER).unwrap();
    let approval = Approval {
        pkgbase: ctx.pkgbase.clone(),
        content,
        version: "1.0-1".into(),
        network_in_build,
        payload: payload.to_vec(),
        files,
        ..Approval::default()
    };
    let mut record = Record::default();
    record.packages.insert(ctx.pkgbase.clone(), approval);
    save_record(&ctx.record, &record).unwrap();
}

fn content_now(ctx: &Ctx) -> String {
    content_hash(&hash_files(&ctx.pkg, &NEVER).unwrap(), &NEVER).unwrap()
}

fn wrapper(ctx: &Ctx, args: &[&str]) -> u8 {
    run_wrapper(args.iter().map(OsString::from).collect(), &ctx.env)
}

fn fetch(ctx: &Ctx) {
    assert_eq!(wrapper(ctx, &["-ofA", "-C"]), 0, "fetch stage");
}

const BUILD: [&str; 3] = ["-ef", "--noprepare", "-A"];

fn built_packages(ctx: &Ctx) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(&ctx.pkg)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains(".pkg.tar"))
        .collect();
    found.sort();
    found
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[test]
fn clean_builds_in_both_stages() {
    let Some(ctx) = setup("clean", "clean") else {
        return;
    };
    approve(&ctx, false, &[]);
    fetch(&ctx);
    assert_eq!(wrapper(&ctx, &BUILD), 0, "build stage");
    let packages = built_packages(&ctx);
    assert_eq!(packages.len(), 1, "{packages:?}");
    assert!(list_payload(&packages[0], &NEVER).unwrap().is_empty());
    // Building a package runs `package()` under `fakeroot` inside the sandbox.
}

#[test]
fn makepkg_conf_directories_give_way_to_the_package_dir() {
    let Some(ctx) = setup("conf-dirs", "clean") else {
        return;
    };
    // Unbound inside the sandbox: honoured, they would lose the build or its package.
    fs::write(
        ctx.home.join(".makepkg.conf"),
        "BUILDDIR=/tmp/calisto-elsewhere\nPKGDEST=/var/tmp/calisto-elsewhere\n",
    )
    .unwrap();
    approve(&ctx, false, &[]);
    fetch(&ctx);
    assert_eq!(wrapper(&ctx, &["--packagelist", "--ignorearch"]), 0);
    assert_eq!(wrapper(&ctx, &BUILD), 0);
    assert_eq!(built_packages(&ctx).len(), 1);
}

#[test]
fn reads_home_never_sees_the_real_home() {
    let Some(ctx) = setup("reads-home", "reads-home") else {
        return;
    };
    let secret = "calisto-test-secret-8f3a1c";
    fs::create_dir_all(ctx.home.join(".ssh")).unwrap();
    fs::write(ctx.home.join(".ssh/id_test"), secret).unwrap();
    approve(&ctx, false, &[]);
    fetch(&ctx);
    assert_eq!(wrapper(&ctx, &BUILD), 0);
    let out = read(&ctx.pkg.join("out.txt"));
    assert!(!out.contains(secret), "secret leaked: {out}");
    assert!(out.contains("no key here"), "{out}");
    for package in built_packages(&ctx) {
        let bytes = fs::read(package).unwrap();
        assert!(!bytes.windows(secret.len()).any(|w| w == secret.as_bytes()));
    }
}

#[test]
fn net_in_build_fails_offline() {
    let Some(ctx) = setup("net-offline", "net-in-build") else {
        return;
    };
    approve(&ctx, false, &[]);
    fetch(&ctx);
    assert_ne!(
        wrapper(&ctx, &BUILD),
        0,
        "curl must fail under --unshare-net"
    );
    assert!(built_packages(&ctx).is_empty());
    let net = read(&ctx.pkg.join("net.txt")).to_lowercase();
    assert!(!net.contains("<html"), "the request got an answer: {net}");
}

#[test]
fn net_in_build_approved_drops_unshare_net_from_argv() {
    let dir = Path::new("/srv/pkg");
    let env: Vec<(OsString, OsString)> = Vec::new();
    let spec = |network| SandboxSpec {
        bwrap: Path::new(BWRAP),
        dir,
        network,
        extra_rw: &[],
        extra_ro: &[],
        home_user: USER,
        env: &env,
    };
    let args = [OsString::from("-ef")];
    let has_flag = |network| {
        bwrap_argv(&spec(network), &args)
            .iter()
            .any(|a| a == "--unshare-net")
    };
    assert!(has_flag(false));
    assert!(!has_flag(true));
}

#[test]
fn writes_outside_land_nowhere_on_the_host() {
    let Some(ctx) = setup("writes-outside", "writes-outside") else {
        return;
    };
    let host_usr_local = Path::new("/usr/local/x");
    if host_usr_local.exists() {
        eprintln!("skip: /usr/local/x already exists on the host");
        return;
    }
    approve(&ctx, false, &[]);
    fetch(&ctx);
    assert_eq!(wrapper(&ctx, &BUILD), 0);
    let result = read(&ctx.pkg.join("result.txt"));
    assert!(result.contains("denied /usr/local/x"), "{result}");
    assert!(!host_usr_local.exists());
    assert!(
        !ctx.home.join("x").exists(),
        "the home write reached the host"
    );
}

#[test]
fn toplevel_code_runs_only_in_the_sandbox() {
    let Some(ctx) = setup("toplevel-code", "toplevel-code") else {
        return;
    };
    let tmp_marker = Path::new("/tmp/calisto-f2-toplevel-marker");
    let _ = fs::remove_file(tmp_marker);
    assert_eq!(wrapper(&ctx, &["--printsrcinfo"]), 0);
    assert!(!ctx.home.join("marker").exists());
    assert!(!tmp_marker.exists());
}

#[test]
fn payload_lists_the_three_kinds() {
    let Some(ctx) = setup("payload", "payload") else {
        return;
    };
    approve(&ctx, false, &[]);
    fetch(&ctx);
    // No terminal and unapproved kinds: the wrapper refuses the install.
    assert_eq!(wrapper(&ctx, &BUILD), 2);
    // The refused package is still on disk; paru would install it without a build, so the
    // list that names it is reviewed too and refused.
    assert_eq!(built_packages(&ctx).len(), 1);
    assert_eq!(wrapper(&ctx, &["--packagelist", "--ignorearch"]), 2);
    let all = [
        PayloadKind::Setuid,
        PayloadKind::SystemdUnit,
        PayloadKind::InstallScriptlet,
    ];
    approve(&ctx, false, &all);
    assert_eq!(wrapper(&ctx, &BUILD), 0);
    let packages = built_packages(&ctx);
    assert_eq!(packages.len(), 1, "{packages:?}");
    let mut kinds: Vec<PayloadKind> = list_payload(&packages[0], &NEVER)
        .unwrap()
        .iter()
        .map(|e| e.kind)
        .collect();
    kinds.sort();
    kinds.dedup();
    let mut expected = all.to_vec();
    expected.sort();
    assert_eq!(kinds, expected);
}

#[test]
fn hash_survives_verifysource() {
    let Some(ctx) = setup("verifysource", "remote-source") else {
        return;
    };
    fs::write(ctx.pkg.join("blob-1.tar.gz"), BLOB).unwrap();
    approve(&ctx, false, &[]);
    let before = content_now(&ctx);
    assert_eq!(wrapper(&ctx, &["--verifysource", "-Af", "-Cc"]), 0);
    assert_eq!(
        wrapper(&ctx, &["-ofA", "-C"]),
        0,
        "must not read as changed"
    );
    assert_eq!(before, content_now(&ctx));
}

fn git(ctx: &Ctx, args: &[&str]) {
    let status = Command::new("/usr/bin/git")
        .args(args)
        .current_dir(&ctx.pkg)
        .env_clear()
        .env("HOME", &ctx.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[test]
fn git_dir_is_read_only_in_the_sandbox() {
    let Some(ctx) = setup("git-readonly", "git-readonly") else {
        return;
    };
    git(&ctx, &["init", "-q"]);
    git(&ctx, &["add", "."]);
    git(
        &ctx,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "commit",
            "-q",
            "-m",
            "fixture",
        ],
    );
    approve(&ctx, false, &[]);
    let config = ctx.pkg.join(".git/config");
    let before = fs::read(&config).unwrap();
    fetch(&ctx);
    assert_eq!(wrapper(&ctx, &BUILD), 0);
    assert_eq!(read(&ctx.pkg.join("git-result.txt")).trim(), "denied");
    assert_eq!(fs::read(&config).unwrap(), before);
}

fn pids_with_arg(arg: &str) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(bytes) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if bytes.split(|b| *b == 0).any(|a| a == arg.as_bytes()) {
            found.push(pid);
        }
    }
    found
}

fn signal(pid: u32, sig: rustix::process::Signal) {
    let pid = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = pid {
        let _ = rustix::process::kill_process(pid, sig);
    }
}

#[test]
fn sleeper_dies_with_the_wrapper() {
    let Some(ctx) = setup("sleeper", "sleeper") else {
        return;
    };
    if Path::new("/etc/calisto/disabled").exists() {
        eprintln!("skip: /etc/calisto/disabled exists on this host");
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let arg = format!("61.{}{nanos}", std::process::id());
    let pkgbuild = ctx.pkg.join("PKGBUILD");
    fs::write(&pkgbuild, read(&pkgbuild).replace("SLEEP_ARG", &arg)).unwrap();
    approve(&ctx, false, &[]);
    fetch(&ctx);
    let mut child = Command::new(env!("CARGO_BIN_EXE_calisto-makepkg"))
        .args(BUILD)
        .current_dir(&ctx.pkg)
        .env_clear()
        .env("HOME", &ctx.home)
        .env("USER", USER)
        .env("XDG_STATE_HOME", &ctx.state)
        .env("PATH", "/usr/bin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while pids_with_arg(&arg).is_empty() {
        if started.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the sleep never started");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    signal(child.id(), rustix::process::Signal::TERM);
    let _ = child.wait();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !pids_with_arg(&arg).is_empty() {
        std::thread::sleep(Duration::from_millis(100));
    }
    let left = pids_with_arg(&arg);
    for pid in &left {
        signal(*pid, rustix::process::Signal::KILL);
    }
    assert!(left.is_empty(), "orphans: {left:?}");
}

#[test]
fn the_payload_review_covers_what_paru_was_told() {
    let Some(ctx) = setup("plswitch", "packagelist-switch") else {
        return;
    };
    approve(&ctx, false, &[]);
    fetch(&ctx);
    assert_eq!(wrapper(&ctx, &["--packagelist", "--ignorearch"]), 0);
    let record = calisto_aur::load_record(&ctx.record);
    let saved = &record.packages["packagelist-switch"].packagelist;
    assert_eq!(saved.len(), 1, "{saved:?}");
    assert!(
        saved[0].contains("/packagelist-switch-1.0-1-any.pkg.tar"),
        "{saved:?}"
    );
    // fakeroot re-sources the PKGBUILD once pkg/ exists, so the build makes the decoy and the
    // package paru was told about is missing: that refuses.
    assert_eq!(wrapper(&ctx, &BUILD), 2);
    let saved = PathBuf::from(&saved[0]);
    assert!(!saved.exists());
    // Whoever leaves a file at the saved path, it is reviewed by path.
    let decoy = std::fs::read_dir(&ctx.pkg)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.to_string_lossy()
                .contains("packagelist-decoy-1.0-1-any.pkg.tar")
        })
        .expect("decoy package built");
    std::fs::copy(&decoy, &saved).unwrap();
    assert_eq!(wrapper(&ctx, &BUILD), 2);
    let record = calisto_aur::load_record(&ctx.record);
    let last = record.log.last().unwrap();
    assert_eq!(last.event, calisto_core::aur::LogEvent::Refused);
    assert!(last.detail.contains("setuid"), "{}", last.detail);
}

#[test]
fn a_packagelist_outside_the_package_dir_is_refused() {
    let Some(ctx) = setup("ploutside", "packagelist-outside") else {
        return;
    };
    if Path::new("/etc/calisto/disabled").exists() {
        eprintln!("skip: /etc/calisto/disabled exists on this host");
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_calisto-makepkg"))
        .args(["--packagelist", "--ignorearch"])
        .current_dir(&ctx.pkg)
        .env_clear()
        .env("HOME", &ctx.home)
        .env("USER", USER)
        .env("XDG_STATE_HOME", &ctx.state)
        .env("PATH", "/usr/bin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("lista de paquetes rechazada"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
