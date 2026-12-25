//! Engine tests: a fake `clamd` thread on the socket path, and one real-engine test behind `CALISTO_CLAMD_TEST=1`.

use std::io::IoSliceMut;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::JoinHandle;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

use super::*;
use crate::testutil::TempDir;

#[derive(Default)]
struct Fake {
    launches: AtomicU32,
    /// Launches that exit at once without a socket.
    fail_starts: AtomicU32,
}

struct FakeLaunch(Arc<Fake>);

struct FakeRunning {
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Running for FakeRunning {
    fn has_exited(&mut self) -> bool {
        self.exited.load(Ordering::Acquire)
    }
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
    fn last_error(&self) -> String {
        "ERROR: boom".to_owned()
    }
}

impl Launch for FakeLaunch {
    fn launch(&self, spec: &EngineSpec) -> io::Result<Box<dyn Running>> {
        self.0.launches.fetch_add(1, Ordering::AcqRel);
        let stop = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let failing = self
            .0
            .fail_starts
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        if failing {
            exited.store(true, Ordering::Release);
            return Ok(Box::new(FakeRunning {
                stop,
                exited,
                handle: None,
            }));
        }
        let listener = UnixListener::bind(spec.socket())?;
        listener.set_nonblocking(true)?;
        let handle = thread::spawn({
            let (stop, exited) = (Arc::clone(&stop), Arc::clone(&exited));
            move || {
                serve(&listener, &stop);
                // Like a killed `clamd`, the socket file stays.
                exited.store(true, Ordering::Release);
            }
        });
        Ok(Box::new(FakeRunning {
            stop,
            exited,
            handle: Some(handle),
        }))
    }
}

fn serve(listener: &UnixListener, stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if !answer(stream, stop) {
                    return;
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// One connection. `false`: the fake "crashed".
fn answer(mut stream: UnixStream, stop: &AtomicBool) -> bool {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut bytes = Vec::new();
    let mut fd = None;
    while !(bytes.contains(&0) && (fd.is_some() || bytes.starts_with(b"zPING"))) {
        let mut buf = [0_u8; 64];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let Ok(got) = recvmsg(
            &stream,
            &mut [IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::empty(),
        ) else {
            return true;
        };
        if got.bytes == 0 {
            return true;
        }
        bytes.extend_from_slice(&buf[..got.bytes]);
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(mut fds) = message {
                fd = fds.next().map(File::from);
            }
        }
    }
    if bytes.starts_with(b"zPING\0") {
        let _ = stream.write_all(b"PONG\0");
        return true;
    }
    // At offset 0: the descriptor shares its offset with the caller's, as with the real engine.
    let mut buf = [0_u8; 64];
    let n = fd.map_or(0, |file| {
        std::os::unix::fs::FileExt::read_at(&file, &mut buf, 0).unwrap_or(0)
    });
    let content = String::from_utf8_lossy(&buf[..n]);
    match content.trim() {
        "crash" => return false,
        "hang" => {
            while !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
        }
        "garbage" => {
            let _ = stream.write_all(b"\xff\xfe\x01");
        }
        "virus" => {
            let _ = stream.write_all(b"fd[5]: Test.Sig FOUND\0");
        }
        _ => {
            let _ = stream.write_all(b"fd[5]: OK\0");
        }
    }
    true
}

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
        "--proc",
        "/proc",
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

/// Needs ClamAV and `/var/lib/clamav`; about 70 s. Run with `CALISTO_CLAMD_TEST=1`.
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
