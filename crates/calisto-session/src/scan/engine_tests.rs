//! Engine tests: a fake `clamd` thread on the socket path, and one real-engine test behind `CALISTO_CLAMD_TEST=1`.

use std::sync::atomic::Ordering;

use super::*;
use crate::scan::fake::{Fake, FakeLaunch};
use crate::testutil::TempDir;

struct Setup {
    tmp: TempDir,
    fake: Arc<Fake>,
    engine: Engine,
}

fn setup() -> Setup {
    let tmp = TempDir::new("engine");
    let program = tmp.path().join("program");
    std::fs::write(&program, b"").expect("program");
    let database = tmp.path().join("db");
    std::fs::create_dir(&database).expect("db");
    std::fs::write(database.join("daily.cld"), b"").expect("daily");
    let mut spec = EngineSpec::new(&tmp.path().join("run"), 1024);
    spec.database = database;
    for path in [
        &mut spec.bwrap,
        &mut spec.clamd,
        &mut spec.nice,
        &mut spec.ionice,
    ] {
        path.clone_from(&program);
    }
    let fake = Arc::new(Fake::default());
    let engine = Engine::new(spec, Box::new(FakeLaunch(Arc::clone(&fake))))
        .with_timings(Duration::ZERO, Duration::from_millis(300));
    Setup { tmp, fake, engine }
}

fn file(tmp: &TempDir, name: &str, content: &str) -> File {
    let path = tmp.path().join(name);
    std::fs::write(&path, content).expect("write");
    open_target(&path, None).expect("open")
}

fn launches(s: &Setup) -> u32 {
    s.fake.launches.load(Ordering::Acquire)
}

#[test]
fn the_sandbox_argv_has_no_home_and_no_network() {
    let spec = EngineSpec::new(Path::new("/run/user/1000/calisto/clamd"), 1024);
    let argv: Vec<String> = bwrap_argv(&spec)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let expected = [
        "/usr/bin/nice",
        "-n",
        "19",
        "/usr/bin/ionice",
        "-c",
        "3",
        "/usr/bin/bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/bin",
        "/sbin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--ro-bind",
        "/etc/ld.so.cache",
        "/etc/ld.so.cache",
        "--ro-bind-try",
        "/etc/clamav/certs",
        "/etc/clamav/certs",
        "--ro-bind",
        "/var/lib/clamav",
        "/var/lib/clamav",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--bind",
        "/run/user/1000/calisto/clamd",
        "/run/user/1000/calisto/clamd",
        "--clearenv",
        "--setenv",
        "LC_ALL",
        "C",
        "/usr/bin/clamd",
        "--config-file=/run/user/1000/calisto/clamd/clamd.conf",
        "--foreground",
    ];
    assert_eq!(argv, expected);
    assert!(
        !argv
            .iter()
            .any(|a| a.starts_with("/home") || a.contains("bus") || a.contains("wayland"))
    );
}

#[test]
fn the_engine_runs_in_a_unit_bound_to_the_service() {
    let spec = EngineSpec::new(Path::new("/run/user/1000/calisto/clamd"), 1024);
    let text = |owner| -> Vec<String> {
        unit_argv(&spec, "calisto-clamd-7.service", owner)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    };
    let argv = text(Some("calisto-session.service"));
    let split = argv.iter().position(|a| a == "--").expect("separator");
    assert_eq!(argv[0], "/usr/bin/systemd-run");
    assert!(argv[..split].contains(&"StopPropagatedFrom=calisto-session.service".to_owned()));
    assert!(argv[..split].contains(&"NoNewPrivileges=yes".to_owned()));
    let sandbox: Vec<String> = bwrap_argv(&spec)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(argv[split + 1..split + 3], ["/usr/bin/env", "-i"]);
    assert_eq!(argv[split + 3..], sandbox);
    // `BindsTo=` would start the old engine again when the service restarts.
    assert!(!argv.iter().any(|a| a.starts_with("BindsTo=")));
    assert!(
        !text(None)
            .iter()
            .any(|a| a.starts_with("StopPropagatedFrom="))
    );
}

#[test]
fn the_own_unit_comes_from_the_cgroup() {
    let base = "0::/user.slice/user-1000.slice/user@1000.service/app.slice";
    assert_eq!(
        own_unit(&format!("{base}/calisto-session.service\n")),
        Some("calisto-session.service")
    );
    assert_eq!(own_unit(&format!("{base}/app-term.scope\n")), None);
    assert_eq!(own_unit("0::/a b.service\n"), None);
    assert_eq!(own_unit("0::/app-a\\x2db.service\n"), None);
    assert_eq!(own_unit(""), None);
}

#[test]
fn the_engine_starts_on_first_use_and_reads_verdicts() {
    let mut s = setup();
    assert!(!s.engine.is_running());
    s.engine.begin_job();
    let clean = file(&s.tmp, "clean", "clean");
    let virus = file(&s.tmp, "virus", "virus");
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    assert_eq!(
        s.engine.scan(&virus),
        Ok(Verdict::Found("Test.Sig".to_owned()))
    );
    assert_eq!(launches(&s), 1);
    let conf = std::fs::metadata(s.engine.spec().conf_path()).expect("conf");
    assert_eq!(conf.mode() & 0o777, 0o600);
    let dir = std::fs::metadata(&s.engine.spec().runtime_dir).expect("dir");
    assert_eq!(dir.mode() & 0o777, 0o700);
}

#[test]
fn a_dead_engine_restarts_once_per_job() {
    let mut s = setup();
    s.engine.begin_job();
    let crash = file(&s.tmp, "crash", "crash");
    let clean = file(&s.tmp, "clean", "clean");
    assert!(matches!(s.engine.scan(&crash), Ok(Verdict::Error(_))));
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    assert_eq!(launches(&s), 2);
    assert!(matches!(s.engine.scan(&crash), Ok(Verdict::Error(_))));
    assert!(matches!(
        s.engine.scan(&clean),
        Err(EngineError::Unavailable(_))
    ));
    assert_eq!(launches(&s), 2);
    s.engine.begin_job();
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    assert_eq!(launches(&s), 3);
}

#[test]
fn a_hung_or_garbled_engine_fails_that_file_only() {
    let mut s = setup();
    s.engine.begin_job();
    let hang = file(&s.tmp, "hang", "hang");
    let garbage = file(&s.tmp, "garbage", "garbage");
    let clean = file(&s.tmp, "clean", "clean");
    assert!(matches!(s.engine.scan(&hang), Ok(Verdict::Error(_))));
    assert!(!s.engine.is_running());
    s.engine.begin_job();
    assert!(matches!(s.engine.scan(&garbage), Ok(Verdict::Error(_))));
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
}

#[test]
fn deadlines_fail_the_file_and_three_in_a_row_the_engine() {
    let mut s = setup();
    s.engine.begin_job();
    let hang = file(&s.tmp, "hang", "hang");
    let clean = file(&s.tmp, "clean", "clean");
    for _ in 0..2 {
        for _ in 0..2 {
            assert!(matches!(s.engine.scan(&hang), Ok(Verdict::Error(_))));
        }
        assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    }
    for _ in 0..2 {
        assert!(matches!(s.engine.scan(&hang), Ok(Verdict::Error(_))));
    }
    assert!(matches!(
        s.engine.scan(&hang),
        Err(EngineError::Unavailable(_))
    ));
    s.engine.begin_job();
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
}

#[test]
fn a_socket_swapped_for_a_link_is_refused() {
    let mut s = setup();
    s.engine.begin_job();
    let clean = file(&s.tmp, "clean", "clean");
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    let socket = s.engine.spec().socket();
    let moved = s.tmp.path().join("real.sock");
    std::fs::rename(&socket, &moved).expect("move");
    std::os::unix::fs::symlink(&moved, &socket).expect("link");
    assert!(matches!(s.engine.scan(&clean), Ok(Verdict::Error(_))));
}

#[test]
fn the_engine_stops_after_a_minute_idle_and_leaves_no_socket() {
    let mut s = setup();
    s.engine.begin_job();
    let clean = file(&s.tmp, "clean", "clean");
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    let now = Instant::now();
    s.engine.idle_tick(now + Duration::from_secs(55));
    assert!(s.engine.is_running());
    s.engine.idle_tick(now + IDLE_STOP + Duration::from_secs(1));
    assert!(!s.engine.is_running());
    assert!(!s.engine.spec().socket().exists());
}

#[test]
fn three_failed_starts_make_it_unavailable_with_the_last_error() {
    let mut s = setup();
    s.fake.fail_starts.store(3, Ordering::Release);
    s.engine.begin_job();
    let clean = file(&s.tmp, "clean", "clean");
    assert_eq!(
        s.engine.scan(&clean),
        Err(EngineError::Unavailable("ERROR: boom".to_owned()))
    );
    assert_eq!(launches(&s), START_TRIES);
}

#[test]
fn a_missing_clamd_or_database_is_missing() {
    let mut s = setup();
    s.engine.spec.clamd = s.tmp.path().join("absent");
    let clean = file(&s.tmp, "clean", "clean");
    assert!(matches!(
        s.engine.scan(&clean),
        Err(EngineError::Missing(_))
    ));
    let mut s = setup();
    std::fs::remove_file(s.engine.spec.database.join("daily.cld")).expect("rm");
    assert!(matches!(
        s.engine.scan(&clean),
        Err(EngineError::Missing(_))
    ));
    assert_eq!(launches(&s), 0);
}

#[test]
fn newer_signatures_restart_the_engine_at_the_next_job() {
    let mut s = setup();
    s.engine.begin_job();
    let clean = file(&s.tmp, "clean", "clean");
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    let daily = File::options()
        .write(true)
        .open(s.engine.spec.database.join("daily.cld"))
        .expect("daily");
    daily
        .set_modified(SystemTime::now() + Duration::from_secs(60))
        .expect("mtime");
    s.engine.begin_job();
    assert!(!s.engine.is_running());
    assert_eq!(s.engine.scan(&clean), Ok(Verdict::Clean));
    assert_eq!(launches(&s), 2);
}

#[test]
fn open_target_refuses_links_fifos_and_other_owners() {
    let tmp = TempDir::new("open-target");
    let real = tmp.path().join("real");
    std::fs::write(&real, b"x").expect("write");
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("link");
    assert!(open_target(&link, None).is_err());
    assert!(open_target(tmp.path(), None).is_err());
    let fifo = tmp.path().join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("fifo");
    assert!(open_target(&fifo, None).is_err());
    let me = rustix::process::getuid().as_raw();
    assert!(open_target(&real, Some(me)).is_ok());
    assert!(open_target(&real, Some(me.wrapping_add(1))).is_err());
}

/// Needs `ClamAV` and `/var/lib/clamav`; about 70 s. Run with `CALISTO_CLAMD_TEST=1`.
#[test]
fn the_real_engine_finds_eicar_and_leaves_nothing_behind() {
    if std::env::var_os("CALISTO_CLAMD_TEST").is_none() {
        return;
    }
    let tmp = TempDir::new("clamd-real");
    let spec = EngineSpec::new(&tmp.path().join("run"), 1024);
    let conf = spec.conf_path();
    let mut engine = Engine::new(spec, Box::new(SandboxLaunch));
    // Two halves, so no file of the repository matches the signature.
    let eicar = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD",
        r"-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat();
    engine.begin_job();
    let file = file(&tmp, "eicar.com", &eicar);
    assert_eq!(
        engine.scan(&file),
        Ok(Verdict::Found("Eicar-Test-Signature".to_owned()))
    );
    // A unit whose launcher was lost does not block the next start.
    std::mem::forget(engine.running.take());
    assert_eq!(
        engine.scan(&file),
        Ok(Verdict::Found("Eicar-Test-Signature".to_owned()))
    );
    thread::sleep(IDLE_STOP + Duration::from_secs(5));
    engine.idle_tick(Instant::now());
    assert!(!engine.is_running());
    assert!(!engine.spec().socket().exists());
    let conf = conf.to_string_lossy().into_owned();
    let left = std::fs::read_dir("/proc")
        .expect("proc")
        .filter_map(Result::ok)
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .filter(|cmdline| String::from_utf8_lossy(cmdline).contains(&conf))
        .count();
    assert_eq!(left, 0);
}
