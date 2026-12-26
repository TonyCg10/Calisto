//! Job tests: the worker over a fake engine, fake quiet conditions and temporary folders; never the bus, never the real home.

use std::io;
use std::path::Path;
use std::sync::PoisonError;
use std::thread::{self, JoinHandle};

use calisto_core::scan::{DirEntry, Meta, Process};
use calisto_proto::{EngineState, ScanKind};

use super::*;
use crate::scan::fake::{self, Fake};
use crate::scan::places::{RealFs, save_added};
use crate::scan::quiet::fake::FakeQuiet;
use crate::scan::state::load_pass;
use crate::testutil::TempDir;

/// The real filesystem under a temporary home, with no processes and no `/tmp` roots.
struct TestFs(RealFs);

impl TargetFs for TestFs {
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
        self.0.session_exec_starts()
    }
}

type Seen = Arc<Mutex<Vec<(PathBuf, String, ScanKind, Option<HeldKind>)>>>;

struct Record {
    seen: Seen,
    outcome: FoundOutcome,
}

impl OnFound for Record {
    fn found(&mut self, d: Detection) -> FoundOutcome {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((d.shown, d.signature, d.how, d.held));
        self.outcome.clone()
    }
}

struct LateRecord(Arc<Mutex<Vec<u64>>>);

impl LateNotice for LateRecord {
    fn late(&mut self, days: u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(days);
    }
}

fn fast() -> Settings {
    Settings {
        tick: Duration::from_millis(5),
        quiet_poll_running: Duration::from_millis(20),
        quiet_poll_idle: Duration::from_millis(20),
        engine_down: Duration::from_millis(100),
        publish_every: Duration::from_millis(10),
        housekeeping: Duration::from_millis(20),
        settle: Duration::from_millis(60),
        watch_cap: MAX_WATCHES,
        step_pause: Duration::ZERO,
    }
}

// Result: it is what `FakeQuiet` carries.
#[allow(clippy::unnecessary_wraps)]
fn idle_quiet() -> Result<QuietReading, String> {
    Ok(QuietReading {
        on_battery: false,
        battery_pct: None,
        idle_since: Some(unix_now() - 11 * 60),
        locked: false,
    })
}

#[allow(clippy::unnecessary_wraps)]
fn user_back() -> Result<QuietReading, String> {
    Ok(QuietReading {
        on_battery: false,
        battery_pct: None,
        idle_since: None,
        locked: false,
    })
}

/// A worker thread over temporary folders. `start` can be called again after `stop` (a restart).
struct Rig {
    tmp: TempDir,
    places: Places,
    quiet: FakeQuiet,
    jobs: Jobs,
    seen: Seen,
    lates: Arc<Mutex<Vec<u64>>>,
    snapshot: Arc<Mutex<Option<Snapshot>>>,
    config: AvConfig,
    settings: Settings,
    outcome: FoundOutcome,
    fake: Arc<Fake>,
    /// Milliseconds the fake engine takes per file.
    delay_ms: u32,
    runs: u32,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Rig {
    fn new() -> Rig {
        let tmp = TempDir::new("jobs");
        let home = tmp.path().join("home");
        let places = Places {
            download: home.join("Downloads"),
            documents: home.join("Documents"),
            appimages: home.join(".local/share/calisto/appimages"),
            quarantine: home.join(".local/share/calisto/quarantine"),
            scan_dir: tmp.path().join("state/scan"),
            uid: rustix::process::getuid().as_raw(),
            home,
        };
        for dir in [&places.download, &places.documents] {
            std::fs::create_dir_all(dir).expect("dir");
        }
        let (_, fake) = fake::engine(&tmp.path().join("unused"));
        Rig {
            places,
            quiet: FakeQuiet::new(idle_quiet()),
            jobs: Jobs::new(true),
            seen: Seen::default(),
            lates: Arc::default(),
            snapshot: Arc::default(),
            config: AvConfig::default(),
            settings: fast(),
            outcome: FoundOutcome::Held,
            fake,
            delay_ms: 0,
            runs: 0,
            shutdown: Arc::new(AtomicBool::new(false)),
            handle: None,
            tmp,
        }
    }

    fn env(&mut self) -> ScanEnv {
        self.runs += 1;
        let (engine, fake) = fake::engine(&self.tmp.path().join(format!("engine{}", self.runs)));
        fake.delay_ms.store(self.delay_ms, Ordering::Release);
        self.fake = fake;
        ScanEnv {
            config: self.config.clone(),
            places: self.places.clone(),
            engine,
            quiet: Box::new(self.quiet.clone()),
            found: Box::new(Record {
                seen: Arc::clone(&self.seen),
                outcome: self.outcome.clone(),
            }),
            late: Box::new(LateRecord(Arc::clone(&self.lates))),
            fs: Box::new(TestFs(RealFs {
                home: self.places.home.clone(),
            })),
            settings: self.settings.clone(),
            probe_version: false,
        }
    }

    fn start(&mut self) {
        let env = self.env();
        self.shutdown = Arc::new(AtomicBool::new(false));
        let (jobs, shutdown, out) = (
            self.jobs.clone(),
            Arc::clone(&self.shutdown),
            Arc::clone(&self.snapshot),
        );
        self.handle = Some(thread::spawn(move || {
            Worker::new(env, jobs).run(&shutdown, |s| {
                *out.lock().unwrap_or_else(PoisonError::into_inner) = Some(s);
            });
        }));
    }

    fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("worker thread");
        }
    }

    fn snap(&self) -> Option<Snapshot> {
        self.snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn history(&self) -> Vec<ScanHistoryItem> {
        self.snap().map(|s| s.history).unwrap_or_default()
    }

    fn scanned(&self) -> Vec<String> {
        self.fake
            .scanned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn launches(&self) -> u32 {
        self.fake.launches.load(Ordering::Acquire)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(3));
    }
}

/// `n` files named `<prefix>000`…, each holding its own name, which the fake engine records.
fn write_files(dir: &Path, prefix: &str, n: usize) -> Vec<PathBuf> {
    std::fs::create_dir_all(dir).expect("dir");
    (0..n)
        .map(|i| {
            let name = format!("{prefix}{i:03}");
            let path = dir.join(&name);
            std::fs::write(&path, &name).expect("write");
            path
        })
        .collect()
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i:03}")).collect()
}

fn of(log: &[String], prefix: &str) -> Vec<String> {
    log.iter()
        .filter(|c| c.starts_with(prefix))
        .cloned()
        .collect()
}

#[test]
fn arrivals_preempt_the_daily_pass() {
    let mut r = Rig::new();
    write_files(&r.places.documents, "p", 100);
    let incoming = r.tmp.path().join("incoming");
    let arrivals = write_files(&incoming, "a", 500);
    r.delay_ms = 3;
    r.start();
    wait_for("the pass to be under way", || r.scanned().len() >= 5);
    for path in arrivals {
        r.jobs
            .submit(Job::Arrival(path))
            .expect("arrivals never refuse");
    }
    wait_for("the pass to finish", || {
        r.history().iter().any(|h| h.kind == ScanKind::Daily)
    });

    let log = r.scanned();
    let first = log
        .iter()
        .position(|c| c.starts_with('a'))
        .expect("an arrival");
    assert!((5..100).contains(&first), "the pass was cut at {first}");
    assert_eq!(
        log[first..first + 500],
        names("a", 500),
        "all arrivals first, in order"
    );
    assert_eq!(
        of(&log, "p"),
        names("p", 100),
        "the pass lost and repeated nothing"
    );
    assert_eq!(r.launches(), 1, "one engine ran the whole time");

    let history = r.history();
    let daily = history
        .iter()
        .find(|h| h.kind == ScanKind::Daily)
        .expect("daily");
    assert_eq!((daily.files, daily.stopped), (100, false));
    let arrival = history
        .iter()
        .find(|h| h.kind == ScanKind::Arrival)
        .expect("arrivals");
    assert_eq!(arrival.files, 500);
    let pass = load_pass(&r.places.pass_file());
    assert!(pass.last_complete.is_some() && pass.cursor.is_none());
}

#[test]
fn the_pass_stops_when_the_user_returns_and_resumes_from_its_cursor() {
    let mut r = Rig::new();
    write_files(&r.places.documents, "p", 60);
    r.delay_ms = 5;
    r.start();
    wait_for("the pass to be under way", || r.scanned().len() >= 10);
    r.quiet.set(user_back());
    wait_for("the pass to stop", || {
        r.history()
            .iter()
            .any(|h| h.kind == ScanKind::Daily && h.stopped)
    });
    let at_stop = r.scanned();
    assert!(at_stop.len() < 60);
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        r.scanned(),
        at_stop,
        "nothing is scanned while the person is there"
    );

    let cursor = load_pass(&r.places.pass_file()).cursor.expect("a cursor");
    assert_eq!(Path::new(&cursor.place), r.places.documents);
    assert_eq!(
        Path::new(&cursor.path),
        r.places.documents.join(at_stop.last().expect("scanned")),
        "the cursor is the last file scanned"
    );

    // A new service reads the cursor and goes on from it once the machine is quiet again.
    r.stop();
    r.quiet.set(idle_quiet());
    r.start();
    wait_for("the pass to finish", || {
        r.history()
            .iter()
            .any(|h| h.kind == ScanKind::Daily && !h.stopped)
    });
    let mut all = at_stop;
    all.extend(r.scanned());
    assert_eq!(of(&all, "p"), names("p", 60), "each file once, in order");
    let pass = load_pass(&r.places.pass_file());
    assert!(pass.last_complete.is_some() && pass.cursor.is_none());
}

#[test]
fn a_failing_bus_never_counts_as_idle() {
    let mut r = Rig::new();
    write_files(&r.places.documents, "p", 3);
    r.quiet.set(Err("no bus".to_owned()));
    r.start();
    wait_for("two reads", || r.quiet.reads.load(Ordering::Acquire) >= 2);
    assert!(r.scanned().is_empty());
    r.quiet.set(idle_quiet());
    wait_for("the pass", || r.scanned().len() == 3);
}

#[test]
fn a_pass_waits_for_mains_the_battery_and_twenty_hours() {
    let mut r = Rig::new();
    write_files(&r.places.documents, "p", 2);
    r.quiet.set(Ok(QuietReading {
        on_battery: true,
        battery_pct: Some(90),
        idle_since: Some(unix_now() - 3600),
        locked: false,
    }));
    r.start();
    wait_for("two reads", || r.quiet.reads.load(Ordering::Acquire) >= 2);
    assert!(r.scanned().is_empty(), "on battery");
    r.quiet.set(Ok(QuietReading {
        on_battery: false,
        battery_pct: Some(29),
        idle_since: None,
        locked: true,
    }));
    thread::sleep(Duration::from_millis(100));
    assert!(r.scanned().is_empty(), "locked, but 29 percent");
    r.quiet.set(Ok(QuietReading {
        on_battery: false,
        battery_pct: Some(31),
        idle_since: None,
        locked: true,
    }));
    wait_for("the pass, locked on mains", || r.scanned().len() == 2);
    wait_for("its end", || !r.history().is_empty());
    let reads = r.quiet.reads.load(Ordering::Acquire);
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        r.quiet.reads.load(Ordering::Acquire),
        reads,
        "a pass made today asks nothing more of the bus"
    );
}

#[test]
fn a_late_pass_is_noticed_once_per_lateness() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    let four_days_ago = unix_now() - 4 * DAY_SECONDS;
    save_pass(
        &r.places.pass_file(),
        &PassFile {
            last_complete: Some(four_days_ago),
            ..PassFile::default()
        },
    )
    .expect("pass file");
    r.start();
    wait_for("the notice", || !r.lates.lock().expect("lock").is_empty());
    wait_for("the late flag", || {
        r.snap().is_some_and(|s| s.engine.daily.late)
    });
    assert_eq!(*r.lates.lock().expect("lock"), [4]);
    r.stop();
    r.start();
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        r.lates.lock().expect("lock").len(),
        1,
        "not again after a restart"
    );

    // Notices off: the bar still says so, nothing goes out.
    let mut silent = Rig::new();
    silent.quiet.set(user_back());
    silent.config.notify = false;
    save_pass(
        &silent.places.pass_file(),
        &PassFile {
            last_complete: Some(four_days_ago),
            ..PassFile::default()
        },
    )
    .expect("pass file");
    silent.start();
    wait_for("the flag", || {
        silent.snap().is_some_and(|s| s.engine.daily.late)
    });
    thread::sleep(Duration::from_millis(100));
    assert!(silent.lates.lock().expect("lock").is_empty());
}

#[test]
fn a_new_install_is_not_late() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    r.start();
    thread::sleep(Duration::from_millis(150));
    assert!(r.lates.lock().expect("lock").is_empty());
    assert!(!r.snap().expect("snapshot").engine.daily.late);
    assert!(load_pass(&r.places.pass_file()).first_seen.is_some());
}

#[test]
fn arrivals_wait_while_the_engine_is_unavailable() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    let incoming = r.tmp.path().join("incoming");
    let files = write_files(&incoming, "a", 2);
    r.start();
    r.fake.fail_starts.store(3, Ordering::Release);
    for file in &files {
        r.jobs.submit(Job::Arrival(file.clone())).expect("queue");
    }
    wait_for("the engine to be unavailable", || {
        r.snap()
            .is_some_and(|s| s.engine.state == EngineState::Unavailable)
    });
    let engine = r.snap().expect("snapshot").engine;
    assert_eq!(engine.reason.as_deref(), Some("ERROR: boom"));
    assert!(r.history().is_empty());
    r.fake.fail_starts.store(0, Ordering::Release);
    wait_for("the arrivals after the retry", || {
        r.history().iter().any(|h| h.kind == ScanKind::Arrival)
    });
    assert_eq!(of(&r.scanned(), "a"), names("a", 2));
    assert_eq!(r.jobs.waiting_arrivals(), 0);
    assert_eq!(r.snap().expect("snapshot").engine.state, EngineState::Idle);
}

#[test]
fn the_arrival_queue_is_bounded_and_counts_what_it_drops() {
    let jobs = Jobs::new(true);
    for n in 0..MAX_ARRIVALS + 904 {
        jobs.submit(Job::Arrival(PathBuf::from(format!("/x/{n}"))))
            .expect("queue");
    }
    jobs.submit(Job::Arrival(PathBuf::from("/x/4000")))
        .expect("a duplicate");
    assert_eq!(jobs.waiting_arrivals(), MAX_ARRIVALS);
    assert_eq!(jobs.dropped(), 904);
    assert_eq!(
        jobs.pop_arrival(),
        Some(PathBuf::from("/x/904")),
        "the oldest went"
    );
}

#[test]
fn scan_requests_are_refused_when_busy_disabled_or_invalid() {
    let tmp = TempDir::new("requests");
    let file = tmp.path().join("f");
    std::fs::write(&file, b"x").expect("file");
    let jobs = Jobs::new(true);
    let path = file.to_str().expect("utf-8");
    assert_eq!(
        jobs.request(ScanWhat::Path, Some("/no/such/path")),
        Err(Refusal::InvalidTarget)
    );
    assert_eq!(
        jobs.request(ScanWhat::Path, None),
        Err(Refusal::InvalidTarget)
    );
    assert_eq!(jobs.request(ScanWhat::Quick, None), Ok(()));
    assert_eq!(jobs.request(ScanWhat::Path, Some(path)), Err(Refusal::Busy));
    assert_eq!(jobs.request(ScanWhat::Daily, None), Err(Refusal::Busy));
    jobs.stop();
    assert_eq!(jobs.request(ScanWhat::Path, Some(path)), Ok(()));
    assert_eq!(
        jobs.take_manual(),
        Some(Manual::Path(file.canonicalize().expect("real")))
    );
    assert_eq!(
        jobs.request(ScanWhat::Quick, None),
        Err(Refusal::Busy),
        "running counts"
    );
    jobs.manual_done();
    assert_eq!(jobs.request(ScanWhat::Quick, None), Ok(()));
    assert_eq!(
        Jobs::new(false).request(ScanWhat::Quick, None),
        Err(Refusal::Disabled)
    );
    // Arrivals never count as busy.
    let busy = Jobs::new(true);
    assert_eq!(busy.submit(Job::Arrival(PathBuf::from("/x"))), Ok(()));
    assert_eq!(busy.request(ScanWhat::Quick, None), Ok(()));
    // And `scan_stop` forgets the queued scan, not the arrivals.
    busy.stop();
    assert_eq!(busy.take_manual(), None);
    assert_eq!(busy.waiting_arrivals(), 1);
}

#[test]
fn a_quick_scan_checks_its_places_and_reports_what_it_holds() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    let home = r.places.home.clone();
    write_files(&home.join(".local/bin"), "tool", 1);
    write_files(&home.join(".local/bin"), "virus-bin", 1);
    write_files(&home.join("games"), "virus-img", 1);
    std::fs::rename(
        home.join("games/virus-img000"),
        home.join("games/Game.AppImage"),
    )
    .expect("rename");
    let prog = home.join("start/prog");
    std::fs::create_dir_all(prog.parent().expect("parent")).expect("dir");
    std::fs::write(&prog, "virus-startup").expect("prog");
    std::fs::create_dir_all(home.join(".config/autostart")).expect("dir");
    std::fs::write(
        home.join(".config/autostart/x.desktop"),
        format!("[Desktop Entry]\nExec={}\n", prog.display()),
    )
    .expect("desktop");
    r.start();
    r.jobs.request(ScanWhat::Quick, None).expect("queued");
    wait_for("the quick scan", || {
        r.history().iter().any(|h| h.kind == ScanKind::Quick)
    });
    let quick = r
        .history()
        .into_iter()
        .find(|h| h.kind == ScanKind::Quick)
        .expect("quick");
    assert_eq!(
        (quick.files, quick.found, quick.errors, quick.stopped),
        (4, 3, 0, false)
    );
    assert_eq!(quick.scope, "quick");
    let seen = r.seen.lock().expect("lock").clone();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .all(|d| d.1 == "Test.Sig" && d.2 == ScanKind::Quick)
    );
    assert_eq!(
        seen.iter().filter(|d| d.3.is_some()).count(),
        1,
        "only the program that starts with the session is held"
    );
    assert!(
        seen.iter()
            .any(|d| d.0 == prog && d.3 == Some(HeldKind::Startup))
    );
}

#[test]
fn outcomes_are_counted_by_what_became_of_the_file() {
    for (outcome, found, allowed) in [
        (FoundOutcome::Quarantined, 1, 0),
        (FoundOutcome::Held, 1, 0),
        (FoundOutcome::Allowed, 0, 1),
        (FoundOutcome::Failed("busy".to_owned()), 1, 0),
    ] {
        let mut r = Rig::new();
        r.quiet.set(user_back());
        r.outcome = outcome.clone();
        let files = write_files(&r.tmp.path().join("in"), "virus", 1);
        r.start();
        r.jobs
            .submit(Job::Arrival(files[0].clone()))
            .expect("queue");
        wait_for("the arrival", || !r.history().is_empty());
        let entry = r.history().remove(0);
        assert_eq!(
            (entry.found, entry.allowed, entry.errors),
            (found, allowed, 0),
            "{outcome:?}"
        );
        assert_eq!(
            entry.scope,
            files[0].to_string_lossy(),
            "one file: its path is the scope"
        );
    }
}

#[test]
fn a_file_the_engine_fails_on_is_an_error_and_the_job_goes_on() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    let dir = r.tmp.path().join("many");
    write_files(&dir, "a", 3);
    std::fs::write(dir.join("a001"), "garbage").expect("garbage");
    r.start();
    r.jobs
        .request(ScanWhat::Path, dir.to_str())
        .expect("queued");
    wait_for("the scan", || {
        r.history().iter().any(|h| h.kind == ScanKind::Path)
    });
    let entry = r.history().remove(0);
    assert_eq!((entry.files, entry.errors, entry.found), (3, 1, 0));
}

#[test]
fn a_path_scan_takes_any_owner_and_stop_ends_it() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    let dir = r.tmp.path().join("big");
    write_files(&dir, "f", 200);
    r.delay_ms = 5;
    r.start();
    r.jobs
        .request(ScanWhat::Path, dir.to_str())
        .expect("queued");
    wait_for("the scan to be under way", || {
        r.scanned().len() >= 5 && r.snap().is_some_and(|s| s.engine.job.is_some())
    });
    let job = r.snap().expect("snapshot").engine.job.expect("a job");
    assert_eq!(
        (job.kind, job.paused, job.total),
        (ScanKind::Path, false, Some(200))
    );
    r.jobs.stop();
    wait_for("the scan to end", || {
        r.history().iter().any(|h| h.kind == ScanKind::Path)
    });
    let entry = r.history().remove(0);
    assert!(
        entry.stopped && (5..200).contains(&entry.files),
        "{entry:?}"
    );
    assert!(r.snap().expect("snapshot").engine.job.is_none());
    assert_eq!(
        r.jobs.request(ScanWhat::Path, dir.to_str()),
        Ok(()),
        "not busy any more"
    );
}

#[test]
fn stopping_an_automatic_pass_does_not_restart_it_while_the_machine_stays_quiet() {
    let mut r = Rig::new();
    write_files(&r.places.documents, "p", 80);
    r.delay_ms = 5;
    r.start();
    wait_for("the pass", || r.scanned().len() >= 5);
    r.jobs.stop();
    wait_for("its end", || r.history().iter().any(|h| h.stopped));
    let after = r.scanned().len();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(r.scanned().len(), after, "the person said stop");
    // The user leaves and comes back: the next quiet spell may run it again.
    r.quiet.set(user_back());
    thread::sleep(Duration::from_millis(100));
    r.quiet.set(idle_quiet());
    wait_for("the pass again", || r.scanned().len() > after);
}

#[test]
fn a_disabled_service_publishes_off_and_does_nothing() {
    let mut r = Rig::new();
    r.config.enabled = false;
    r.jobs = Jobs::new(false);
    write_files(&r.places.documents, "p", 3);
    r.start();
    wait_for("the item", || r.snap().is_some());
    let engine = r.snap().expect("snapshot").engine;
    assert_eq!(engine.state, EngineState::Off);
    assert!(engine.watched.is_empty());
    thread::sleep(Duration::from_millis(100));
    assert!(r.scanned().is_empty());
}

#[test]
fn the_engine_item_describes_folders_signatures_and_age() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    write_files(&r.places.download, "d", 2);
    write_files(&r.places.documents, "x", 3);
    save_added(&r.places.paths_file(), &[r.places.home.join("src")]).expect("added");
    std::fs::create_dir_all(r.places.home.join("src")).expect("src");
    r.start();
    let db = r.tmp.path().join("engine1/db/daily.cld");
    std::fs::write(&db, "ClamAV-VDB:01 Jan 2020 00-00 +0000:77:5:x").expect("daily");
    wait_for("the counts", || {
        r.snap().is_some_and(|s| {
            s.engine.watched.len() == 4
                && s.engine
                    .watched
                    .iter()
                    .filter(|w| w.exists)
                    .map(|w| w.files)
                    .sum::<u64>()
                    == 5
                && s.engine.signatures.daily == Some(77)
        })
    });
    let engine = r.snap().expect("snapshot").engine;
    let watched: Vec<(String, bool, u64)> = engine
        .watched
        .iter()
        .map(|w| {
            (
                Path::new(&w.path)
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned(),
                w.exists,
                w.files,
            )
        })
        .collect();
    assert_eq!(
        watched,
        [
            ("Downloads".to_owned(), true, 2),
            ("Documents".to_owned(), true, 3),
            ("appimages".to_owned(), false, 0),
            ("src".to_owned(), true, 0),
        ]
    );
    assert_eq!(engine.watched[3].kind, calisto_proto::WatchKind::Added);
    assert!(engine.old);
    assert_eq!(engine.signatures.count, 5);
    assert_eq!(engine.state, EngineState::Idle);
    assert_eq!(engine.clamav, None);
}

#[test]
fn a_missing_engine_is_missing_before_any_file() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    r.start();
    std::fs::remove_file(r.tmp.path().join("engine1/db/daily.cld")).expect("rm");
    wait_for("missing", || {
        r.snap()
            .is_some_and(|s| s.engine.state == EngineState::Missing)
    });
    std::fs::write(r.tmp.path().join("engine1/db/daily.cld"), b"").expect("daily");
    wait_for("ready again", || {
        r.snap()
            .is_some_and(|s| s.engine.state == EngineState::Idle)
    });
}

#[test]
fn a_watched_arrival_goes_through_the_whole_chain() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    r.start();
    wait_for("the watch", || {
        r.snap()
            .is_some_and(|s| s.engine.watched.first().is_some_and(|w| w.exists))
    });
    let part = r.places.download.join("eicar.com.part");
    std::fs::write(&part, "virus-eicar").expect("part");
    std::fs::rename(&part, r.places.download.join("eicar.com")).expect("rename");
    wait_for("the detection", || !r.seen.lock().expect("lock").is_empty());
    let seen = r.seen.lock().expect("lock").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, r.places.download.join("eicar.com"));
    assert_eq!(seen[0].2, ScanKind::Arrival);
    assert!(seen[0].3.is_none());
}

/// Starts a service over this rig's environment, as `main` does with the system's.
fn serve(r: &mut Rig) -> (TempDir, crate::Service) {
    let env = r.env();
    let source = crate::sources::scans::ScansSource::with_env(r.jobs.clone(), env);
    crate::testutil::start(vec![Box::new(source)])
}

fn scan_result(
    service: &crate::Service,
    request: calisto_proto::Request,
) -> calisto_proto::ActionResult {
    match crate::testutil::ask_at(service, calisto_proto::LATEST_VERSION, request) {
        calisto_proto::Message::Result(result) => result,
        other => panic!("a result, got {other:?}"),
    }
}

#[test]
fn the_socket_routes_scan_requests_to_the_jobs() {
    use calisto_proto::{Reason, Request, ResultStatus};
    let mut r = Rig::new();
    r.quiet.set(user_back());
    let dir = r.tmp.path().join("big");
    write_files(&dir, "f", 200);
    r.delay_ms = 5;
    let (_tmp, service) = serve(&mut r);
    let path = dir.to_string_lossy().into_owned();
    let ask = |what, path: Option<&str>| {
        scan_result(
            &service,
            Request::Scan {
                what,
                path: path.map(str::to_owned),
            },
        )
    };

    let applied = ask(ScanWhat::Path, Some(&path));
    assert_eq!(
        (applied.status, applied.reason),
        (ResultStatus::Applied, None)
    );
    let busy = ask(ScanWhat::Quick, None);
    assert_eq!(
        (busy.status, busy.reason),
        (ResultStatus::Refused, Some(Reason::Busy))
    );
    let stop = scan_result(&service, Request::ScanStop);
    assert_eq!(stop.status, ResultStatus::Applied);
    let missing = ask(ScanWhat::Path, Some("/no/such/path"));
    assert_eq!(missing.reason, Some(Reason::InvalidTarget));
    wait_for("the stop to land", || {
        r.jobs.request(ScanWhat::Quick, None).is_ok()
    });

    // The area carries the engine item and the history the stop left.
    let calisto_proto::Message::Snapshot { items, .. } = crate::testutil::ask_at(
        &service,
        calisto_proto::LATEST_VERSION,
        Request::Get {
            area: calisto_proto::Area::Scans,
            app: None,
        },
    ) else {
        panic!("a snapshot")
    };
    assert!(items.iter().any(|i| i["key"] == "engine"));
    assert!(
        items
            .iter()
            .any(|i| i["kind"] == "path" && i["stopped"] == true),
        "{items:?}"
    );
    assert_eq!(
        scan_result(&service, Request::ScanStop).status,
        ResultStatus::Applied
    );
}

#[test]
fn a_disabled_service_refuses_scans_over_the_socket() {
    use calisto_proto::{Reason, Request, ResultStatus};
    let mut r = Rig::new();
    r.config.enabled = false;
    r.jobs = Jobs::new(false);
    let (_tmp, service) = serve(&mut r);
    let refused = scan_result(
        &service,
        Request::Scan {
            what: ScanWhat::Quick,
            path: None,
        },
    );
    assert_eq!(
        (refused.status, refused.reason),
        (ResultStatus::Refused, Some(Reason::Disabled))
    );
}

#[test]
fn the_8193rd_watch_is_the_one_refused() {
    let limit = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches")
        .ok()
        .and_then(|t| t.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if limit < 40_000 {
        return;
    }
    let r = Rig::new();
    for n in 0..MAX_WATCHES {
        std::fs::create_dir(r.places.download.join(format!("d{n:04}"))).expect("dir");
    }
    let mut watcher =
        Watcher::new(&r.places.home, &r.places.quarantine, MAX_WATCHES, SETTLE).expect("inotify");
    watcher.set_roots(&[(r.places.download.clone(), WatchKind::Default)]);
    assert_eq!(watcher.watch_count(), MAX_WATCHES);
    assert_eq!(
        watcher.refused(),
        1,
        "the root and 8191 folders fit; the last one did not"
    );
}

fn path_scan(r: &mut Rig, path: &Path) -> Vec<(PathBuf, String, ScanKind, Option<HeldKind>)> {
    r.quiet.set(user_back());
    r.start();
    r.jobs
        .request(ScanWhat::Path, path.to_str())
        .expect("queued");
    wait_for("the path scan", || {
        r.history().iter().any(|h| h.kind == ScanKind::Path)
    });
    r.seen.lock().expect("lock").clone()
}

#[test]
fn a_job_moves_at_most_its_cap_and_holds_the_rest() {
    let mut r = Rig::new();
    r.outcome = FoundOutcome::Quarantined;
    let dir = r.places.home.join("src");
    write_files(&dir, "virus", MAX_AUTO_MOVES_PER_JOB + 5);
    let seen = path_scan(&mut r, &dir);
    assert_eq!(seen.len(), MAX_AUTO_MOVES_PER_JOB + 5);
    assert!(seen[..MAX_AUTO_MOVES_PER_JOB].iter().all(|d| d.3.is_none()));
    assert!(
        seen[MAX_AUTO_MOVES_PER_JOB..]
            .iter()
            .all(|d| d.3 == Some(HeldKind::Burst))
    );
}

#[test]
fn a_resumed_pass_goes_on_counting_towards_its_cap() {
    let mut r = Rig::new();
    r.outcome = FoundOutcome::Quarantined;
    write_files(&r.places.documents, "virus", 4);
    save_pass(
        &r.places.pass_file(),
        &PassFile {
            moved: MAX_AUTO_MOVES_PER_JOB - 1,
            ..PassFile::default()
        },
    )
    .expect("save");
    r.start();
    wait_for("the pass", || {
        load_pass(&r.places.pass_file()).last_complete.is_some()
    });
    let seen = r.seen.lock().expect("lock").clone();
    let held = seen.iter().filter(|d| d.3 == Some(HeldKind::Burst)).count();
    assert_eq!((seen.len(), held), (4, 3));
    assert_eq!(load_pass(&r.places.pass_file()).moved, 0);
}

#[test]
fn a_scan_of_the_home_never_enters_the_quarantine() {
    let mut r = Rig::new();
    let data = r.places.quarantine.join("q-000001/data");
    std::fs::create_dir_all(data.parent().expect("parent")).expect("dir");
    std::fs::write(&data, "virus-quarantined").expect("data");
    write_files(&r.places.home.join("src"), "virus", 1);
    let home = r.places.home.clone();
    let seen = path_scan(&mut r, &home);
    assert_eq!(
        seen.iter().map(|d| d.0.clone()).collect::<Vec<_>>(),
        [home.join("src/virus000")]
    );
    assert!(!r.scanned().iter().any(|c| c == "virus-quarantined"));
}

#[test]
fn a_program_that_starts_with_the_session_is_held_however_it_is_found() {
    let mut r = Rig::new();
    r.outcome = FoundOutcome::Quarantined;
    let home = r.places.home.clone();
    let bin = home.join(".local/bin");
    write_files(&bin, "virus", 2);
    let units = home.join(".config/systemd/user");
    std::fs::create_dir_all(units.join("default.target.wants")).expect("units");
    std::fs::write(
        units.join("d.service"),
        "[Service]\nExecStart=%h/.local/bin/virus000 --daemon\n",
    )
    .expect("unit");
    std::os::unix::fs::symlink(
        units.join("d.service"),
        units.join("default.target.wants/d.service"),
    )
    .expect("enable");
    let seen = path_scan(&mut r, &bin);
    let held: Vec<(PathBuf, Option<HeldKind>)> = seen.into_iter().map(|d| (d.0, d.3)).collect();
    assert_eq!(
        held,
        [
            (bin.join("virus000"), Some(HeldKind::Startup)),
            (bin.join("virus001"), None)
        ]
    );
}

#[test]
fn dropped_arrivals_are_published() {
    let mut r = Rig::new();
    r.quiet.set(user_back());
    for n in 0..MAX_ARRIVALS + 3 {
        r.jobs
            .submit(Job::Arrival(r.tmp.path().join(format!("gone/{n}"))))
            .expect("queue");
    }
    r.start();
    wait_for("the dropped count", || {
        r.snap().is_some_and(|s| s.engine.dropped == 3)
    });
}
