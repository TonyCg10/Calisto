//! One scan job at a time through one engine: arrivals first, then the person's scans and the daily pass.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use calisto_core::qstore::{EngineInfo, HeldKind};
use calisto_core::scan::{
    Place, QuietInputs, Target, TargetFs, Verdict, held_targets, quick_targets, quiet_ok,
};
use calisto_core::{AvConfig, rfc3339};
use calisto_proto::{
    EngineState, ScanDaily, ScanEngineItem, ScanHistoryItem, ScanJob, ScanKind, ScanWhat,
    Signatures, WatchKind, WatchedPath,
};

use super::engine::{Engine, EngineError, newest_signatures, open_target};
use super::places::{
    KeepOut, MAX_FILES, Places, Walk, count_files, load_added, open_quick, valid_watch,
};
use super::quiet::{QuietReading, QuietSource};
use super::sigs::{Sigs, clamav_version, read_signatures};
use super::state::{Cursor, Finished, History, PassFile, load_pass, save_pass};
use super::watch::{MAX_WATCHES, SETTLE, Watcher};
use crate::log::warn;

/// Arrivals waiting for the engine; past this the oldest is dropped and counted.
pub const MAX_ARRIVALS: usize = 4096;
/// Files one job may move on its own; past it every detection of the job is held (a wrong signature
/// update must not empty the home into the quarantine).
pub const MAX_AUTO_MOVES_PER_JOB: usize = 20;
/// A complete pass this recently makes the next one wait (spec 5.2).
const PASS_INTERVAL_SECONDS: u64 = 20 * 3600;
const DAY_SECONDS: u64 = 86_400;
/// Files between two writes of the pass cursor.
const CURSOR_EVERY: u64 = 25;
const COUNT_DEADLINE: Duration = Duration::from_secs(5);
const SLOW_REFRESH: Duration = Duration::from_secs(30);

/// What can be asked of the scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    Arrival(PathBuf),
    Daily,
    Quick,
    Path(PathBuf),
}

/// What the antivirus said of one new tree (7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TreeScan {
    Clean,
    /// The signature name.
    Detected(String),
    /// Off, no engine, or the job was cut.
    NotScanned,
}

/// A tree waiting for, or under, the engine.
struct TreeRequest {
    root: PathBuf,
    answer: Sender<TreeScan>,
    /// The asker stopped waiting.
    abandoned: Arc<AtomicBool>,
}

/// A scan the person asked for is already queued or running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

/// Why a `scan` request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Busy,
    Disabled,
    InvalidTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Manual {
    Daily,
    Quick,
    Path(PathBuf),
}

// One mutex guards these flags together; a state enum would not model them.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct Inbox {
    arrivals: VecDeque<PathBuf>,
    queued: HashSet<PathBuf>,
    dropped: u64,
    manual: Option<Manual>,
    /// A scan other than an arrival is running (or paused under arrivals).
    manual_running: bool,
    stop: bool,
    quiet_changed: bool,
    woken: bool,
    trees: VecDeque<TreeRequest>,
    /// No worker will answer: it could not start, or it has stopped.
    closed: bool,
}

struct Shared {
    enabled: bool,
    inbox: Mutex<Inbox>,
    wake: Condvar,
}

/// The handle to the scan jobs: the socket submits through it, the worker thread drains it.
#[derive(Clone)]
pub struct Jobs {
    shared: Arc<Shared>,
}

impl Jobs {
    /// `enabled` is `[antivirus] enabled`; a disabled service refuses every scan.
    #[must_use]
    pub fn new(enabled: bool) -> Jobs {
        Jobs {
            shared: Arc::new(Shared {
                enabled,
                inbox: Mutex::new(Inbox::default()),
                wake: Condvar::new(),
            }),
        }
    }

    fn inbox(&self) -> MutexGuard<'_, Inbox> {
        self.shared
            .inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues a job. An arrival is never refused (one past the cap drops the oldest); the others are
    /// refused while one of them runs or waits.
    ///
    /// # Errors
    /// `Busy`: a daily pass, quick scan or path scan is running or queued.
    pub fn submit(&self, job: Job) -> Result<(), Busy> {
        let mut inbox = self.inbox();
        match job {
            Job::Arrival(path) => {
                if inbox.queued.insert(path.clone()) {
                    inbox.arrivals.push_back(path);
                    if inbox.arrivals.len() > MAX_ARRIVALS
                        && let Some(oldest) = inbox.arrivals.pop_front()
                    {
                        inbox.queued.remove(&oldest);
                        inbox.dropped += 1;
                    }
                }
            }
            other => {
                if inbox.manual.is_some() || inbox.manual_running {
                    return Err(Busy);
                }
                inbox.manual = Some(match other {
                    Job::Daily => Manual::Daily,
                    Job::Quick => Manual::Quick,
                    Job::Path(path) => Manual::Path(path),
                    Job::Arrival(_) => return Ok(()),
                });
            }
        }
        drop(inbox);
        self.wake();
        Ok(())
    }

    /// Queues a new tree with the arrivals' priority. The answer is `NotScanned` at once when nothing can scan.
    /// Raise the flag to give up.
    pub(crate) fn submit_tree(&self, root: PathBuf) -> (Receiver<TreeScan>, Arc<AtomicBool>) {
        let (answer, receiver) = mpsc::channel();
        let abandoned = Arc::new(AtomicBool::new(false));
        let mut inbox = self.inbox();
        if self.shared.enabled && !inbox.closed {
            inbox.trees.push_back(TreeRequest {
                root,
                answer,
                abandoned: Arc::clone(&abandoned),
            });
            drop(inbox);
            self.wake();
        } else {
            drop(inbox);
            let _ = answer.send(TreeScan::NotScanned);
        }
        (receiver, abandoned)
    }

    /// Answers every waiting tree `NotScanned`; with `for_good`, every later one too.
    pub(crate) fn refuse_trees(&self, for_good: bool) {
        let mut inbox = self.inbox();
        inbox.closed |= for_good;
        for request in inbox.trees.drain(..) {
            let _ = request.answer.send(TreeScan::NotScanned);
        }
    }

    fn waiting_trees(&self) -> bool {
        !self.inbox().trees.is_empty()
    }

    fn pop_tree(&self) -> Option<TreeRequest> {
        self.inbox().trees.pop_front()
    }

    /// The `scan` request: checks it, then queues it.
    ///
    /// # Errors
    /// `Disabled`, `InvalidTarget` (a path that is missing or unreadable) or `Busy`.
    pub fn request(&self, what: ScanWhat, path: Option<&str>) -> Result<(), Refusal> {
        if !self.shared.enabled {
            return Err(Refusal::Disabled);
        }
        let job = match (what, path) {
            (ScanWhat::Quick, _) => Job::Quick,
            (ScanWhat::Daily, _) => Job::Daily,
            (ScanWhat::Path, Some(path)) => {
                Job::Path(readable_target(path).ok_or(Refusal::InvalidTarget)?)
            }
            (ScanWhat::Path, None) => return Err(Refusal::InvalidTarget),
        };
        self.submit(job).map_err(|Busy| Refusal::Busy)
    }

    /// Stops the running scan (an arrival drain is not one) and forgets a queued one.
    pub fn stop(&self) {
        let mut inbox = self.inbox();
        inbox.manual = None;
        inbox.stop = inbox.manual_running;
        drop(inbox);
        self.wake();
    }

    /// Something the quiet conditions depend on changed: the worker looks again now.
    pub fn quiet_changed(&self) {
        self.inbox().quiet_changed = true;
        self.wake();
    }

    /// Arrivals dropped for want of room since the service started.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.inbox().dropped
    }

    #[must_use]
    pub fn waiting_arrivals(&self) -> usize {
        self.inbox().arrivals.len()
    }

    fn wake(&self) {
        self.inbox().woken = true;
        self.shared.wake.notify_all();
    }

    pub(crate) fn wait(&self, timeout: Duration) {
        let inbox = self.inbox();
        if inbox.woken {
            drop(inbox);
        } else {
            let _ = self
                .shared
                .wake
                .wait_timeout(inbox, timeout)
                .unwrap_or_else(PoisonError::into_inner);
        }
        self.inbox().woken = false;
    }

    fn pop_arrival(&self) -> Option<PathBuf> {
        let mut inbox = self.inbox();
        let path = inbox.arrivals.pop_front()?;
        inbox.queued.remove(&path);
        Some(path)
    }

    fn requeue_arrival(&self, path: PathBuf) {
        let mut inbox = self.inbox();
        if inbox.queued.insert(path.clone()) {
            inbox.arrivals.push_front(path);
        }
    }

    fn take_manual(&self) -> Option<Manual> {
        let mut inbox = self.inbox();
        let manual = inbox.manual.take()?;
        inbox.manual_running = true;
        inbox.stop = false;
        Some(manual)
    }

    /// A daily pass that started by itself counts as a running scan.
    fn set_running(&self) {
        self.inbox().manual_running = true;
    }

    fn manual_done(&self) {
        let mut inbox = self.inbox();
        inbox.manual_running = false;
        inbox.stop = false;
    }

    fn take_stop(&self) -> bool {
        std::mem::take(&mut self.inbox().stop)
    }

    fn take_quiet_changed(&self) -> bool {
        std::mem::take(&mut self.inbox().quiet_changed)
    }
}

/// The path a `scan path` request names, if it is there and readable. A link is resolved once
/// here, because the person chose it; nothing below it is followed.
fn readable_target(path: &str) -> Option<PathBuf> {
    let real = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::metadata(&real).ok()?;
    if meta.is_dir() {
        std::fs::read_dir(&real).ok()?;
    } else if meta.is_file() {
        File::open(&real).ok()?;
    } else {
        return None;
    }
    Some(real)
}

/// A file the engine flagged. `file` is the descriptor that was scanned and shares its offset with
/// the engine's: read it with `read_at` or seek first. `path` is what to open or move (for a
/// running program `/proc/<pid>/exe`); `shown` is what to show and record.
#[derive(Debug)]
pub struct Detection {
    pub file: File,
    pub path: PathBuf,
    pub shown: PathBuf,
    pub signature: String,
    pub how: ScanKind,
    /// Report, do not move: a running program or one that starts with the session (A13), or a job
    /// past `MAX_AUTO_MOVES_PER_JOB`.
    pub held: Option<HeldKind>,
    /// The `ClamAV` and daily database versions that made the detection.
    pub engine: Option<EngineInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundOutcome {
    Quarantined,
    Held,
    Allowed,
    /// The move failed; the file stays where it is.
    Failed(String),
}

/// What happens to a detection. C4 only counts; the quarantine takes over the seam.
pub trait OnFound: Send {
    fn found(&mut self, detection: Detection) -> FoundOutcome;

    /// Did the person exempt this file for this signature? Asked for a new tree, where nothing is filed: a
    /// detection deletes it.
    fn allowed(&self, _detection: &Detection) -> bool {
        false
    }
}

/// Counts and moves nothing.
pub struct CountOnly;

impl OnFound for CountOnly {
    fn found(&mut self, _detection: Detection) -> FoundOutcome {
        FoundOutcome::Held
    }
}

/// Tells the person the daily pass is late; called once per lateness.
pub trait LateNotice: Send {
    fn late(&mut self, days: u64);
}

/// Intervals and sizes the worker uses; tests shorten them.
#[derive(Debug, Clone)]
pub struct Settings {
    pub tick: Duration,
    /// How often a running pass looks at the quiet conditions.
    pub quiet_poll_running: Duration,
    /// How often an idle service looks, when a pass is due.
    pub quiet_poll_idle: Duration,
    /// How long an engine that would not start is left alone.
    pub engine_down: Duration,
    pub publish_every: Duration,
    /// Roots, installed programs, file counts, lateness.
    pub housekeeping: Duration,
    pub settle: Duration,
    pub watch_cap: usize,
    /// A pause after each file; tests use it to keep a job in flight.
    pub step_pause: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            tick: Duration::from_millis(200),
            quiet_poll_running: Duration::from_secs(5),
            // The shell suspends 4 min after idle starts and the pass may start after 1: look often.
            quiet_poll_idle: Duration::from_secs(10),
            engine_down: Duration::from_secs(600),
            publish_every: Duration::from_millis(500),
            housekeeping: Duration::from_secs(5),
            settle: SETTLE,
            watch_cap: MAX_WATCHES,
            step_pause: Duration::ZERO,
        }
    }
}

/// Everything the worker needs from outside; the service builds it from the system, tests from fakes.
pub struct ScanEnv {
    pub config: AvConfig,
    pub places: Places,
    pub engine: Engine,
    pub quiet: Box<dyn QuietSource>,
    pub found: Box<dyn OnFound>,
    pub late: Box<dyn LateNotice>,
    pub fs: Box<dyn TargetFs + Send>,
    pub settings: Settings,
    /// Ask `clamd --version` for the engine's version (never in tests).
    pub probe_version: bool,
}

/// What the area shows: the engine item and the history, newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub engine: ScanEngineItem,
    pub history: Vec<ScanHistoryItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Status {
    Ready,
    Missing,
    Unavailable(String),
}

enum PassPlace {
    Dir(PathBuf),
    Quick,
}

impl PassPlace {
    fn name(&self) -> String {
        match self {
            PassPlace::Dir(dir) => dir.to_string_lossy().into_owned(),
            PassPlace::Quick => "quick".to_owned(),
        }
    }
}

struct PassFeed {
    keep_out: KeepOut,
    places: Vec<PassPlace>,
    at: usize,
    resume: Option<String>,
    walk: Option<Walk>,
    targets: Vec<Target>,
    next: usize,
    files_left: usize,
}

enum Feed {
    Arrivals,
    Walk(Walk),
    Targets { list: Vec<Target>, next: usize },
    Pass(PassFeed),
}

/// One file to look at.
struct Item {
    path: PathBuf,
    shown: PathBuf,
    target: Option<Target>,
    owner: Option<u32>,
    cursor: Option<Cursor>,
}

struct Active {
    kind: ScanKind,
    scope: String,
    feed: Feed,
    done: u64,
    scanned: u64,
    total: Option<u64>,
    current: Option<String>,
    found: u32,
    allowed: u32,
    errors: u32,
    started: Instant,
    /// A person asked for it: the quiet conditions do not apply.
    forced: bool,
    cursor_saved_at: u64,
    /// Files this job moved into quarantine on its own.
    moved: usize,
    /// What runs now and what starts with the session, read at the job's first detection.
    programs: Option<HashMap<PathBuf, HeldKind>>,
    /// The new tree this job was started for; taken when answered.
    tree: Option<TreeRequest>,
}

impl Active {
    fn new(kind: ScanKind, scope: &str, feed: Feed, forced: bool) -> Active {
        Active {
            kind,
            scope: scope.to_owned(),
            feed,
            done: 0,
            scanned: 0,
            total: None,
            current: None,
            found: 0,
            allowed: 0,
            errors: 0,
            started: Instant::now(),
            forced,
            cursor_saved_at: 0,
            moved: 0,
            programs: None,
            tree: None,
        }
    }
}

/// The scan worker: owns the engine, the watcher and the job in flight.
pub struct Worker {
    env: ScanEnv,
    jobs: Jobs,
    watcher: Option<Watcher>,
    pass: PassFile,
    history: History,
    sigs: Option<Sigs>,
    clamav: Option<String>,
    status: Status,
    engine_retry: Option<Instant>,
    counts: HashMap<PathBuf, u64>,
    count_queue: VecDeque<PathBuf>,
    roots: Vec<(PathBuf, WatchKind)>,
    job: Option<Active>,
    /// The pass that arrivals interrupted; it continues when they are done.
    paused: Option<Active>,
    next_quiet: Instant,
    daily_blocked: bool,
    quiet_failed: bool,
    next_housekeeping: Instant,
    last_publish: Option<Instant>,
    last_snapshot: Option<Snapshot>,
    dirty: bool,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// Opening a file for the engine failed in a way that is not worth an error: it went away, is not a
/// regular file, or belongs to someone else.
fn is_skip(error: &io::Error) -> bool {
    const ELOOP: i32 = 40;
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::InvalidInput | io::ErrorKind::PermissionDenied
    ) || error.raw_os_error() == Some(ELOOP)
}

impl Worker {
    #[must_use]
    pub fn new(mut env: ScanEnv, jobs: Jobs) -> Worker {
        let mut pass = load_pass(&env.places.pass_file());
        if pass.first_seen.is_none() {
            pass.first_seen = Some(unix_now());
            if let Err(e) = save_pass(&env.places.pass_file(), &pass) {
                warn(&format!(
                    "{} not written: {e}",
                    env.places.pass_file().display()
                ));
            }
        }
        let history = History::load(&env.places.history_file());
        let enabled = env.config.enabled;
        let watcher = enabled
            .then(|| {
                Watcher::new(
                    &env.places.home,
                    &env.places.quarantine,
                    env.settings.watch_cap,
                    env.settings.settle,
                )
            })
            .and_then(|made| {
                made.map_err(|e| {
                    warn(&format!(
                        "no inotify, arrivals wait for the daily pass: {e}"
                    ));
                })
                .ok()
            });
        let clamav = (enabled && env.probe_version)
            .then(|| clamav_version(&env.engine.spec().clamd))
            .flatten();
        let wake = jobs.clone();
        env.quiet.watch(Box::new(move || wake.quiet_changed()));
        let now = Instant::now();
        let mut worker = Worker {
            env,
            jobs,
            watcher,
            pass,
            history,
            sigs: None,
            clamav,
            status: Status::Ready,
            engine_retry: None,
            counts: HashMap::new(),
            count_queue: VecDeque::new(),
            roots: Vec::new(),
            job: None,
            paused: None,
            next_quiet: now,
            daily_blocked: false,
            quiet_failed: false,
            next_housekeeping: now,
            last_publish: None,
            last_snapshot: None,
            dirty: true,
        };
        if enabled {
            worker.housekeeping(now);
        }
        worker
    }

    /// Ends with `shutdown`; stops the engine and keeps the pass cursor.
    pub fn run(mut self, shutdown: &AtomicBool, mut publish: impl FnMut(Snapshot)) {
        let first = self.snapshot();
        self.last_snapshot = Some(first.clone());
        publish(first);
        self.last_publish = Some(Instant::now());
        self.dirty = false;
        if !self.env.config.enabled {
            self.jobs.refuse_trees(true);
            return;
        }
        while !shutdown.load(Ordering::Acquire) {
            let worked = self.tick();
            if let Some(snapshot) = self.snapshot_if_due() {
                publish(snapshot);
            }
            if !worked {
                self.jobs.wait(self.env.settings.tick);
            }
        }
        self.stop_all();
        self.jobs.refuse_trees(true);
        self.engine_stop();
    }

    fn engine_stop(&mut self) {
        self.env.engine.stop();
    }

    /// One turn: look at the folders, pick or continue a job, scan at most one file. `true` when a
    /// file was looked at, so the caller need not wait.
    pub fn tick(&mut self) -> bool {
        let now = Instant::now();
        self.housekeeping(now);
        if let Some(watcher) = &mut self.watcher {
            for path in watcher.poll(now) {
                let _ = self.jobs.submit(Job::Arrival(path));
            }
            if watcher.take_lost_events() {
                warn("the kernel dropped file events; the daily pass will find what was missed");
            }
        }
        if self.job.is_none() && self.paused.is_none() {
            self.env.engine.idle_tick(now);
        }
        if self.jobs.take_stop() {
            self.stop_manual();
        }
        self.drive(now)
    }

    /// The area as it is now, when something changed and the last publish is old enough.
    pub fn snapshot_if_due(&mut self) -> Option<Snapshot> {
        let waited = self.last_publish.map_or(Duration::MAX, |t| t.elapsed());
        // What ages without an event (lateness, the signatures' age) is looked at every 30 s.
        if waited < self.env.settings.publish_every || (!self.dirty && waited < SLOW_REFRESH) {
            return None;
        }
        self.dirty = false;
        self.last_publish = Some(Instant::now());
        let snapshot = self.snapshot();
        if self.last_snapshot.as_ref() == Some(&snapshot) {
            return None;
        }
        self.last_snapshot = Some(snapshot.clone());
        Some(snapshot)
    }

    fn engine_usable(&self, now: Instant) -> bool {
        match self.status {
            Status::Ready => true,
            Status::Missing => false,
            Status::Unavailable(_) => self.engine_retry.is_none_or(|t| now >= t),
        }
    }

    fn start_tree(&mut self, request: TreeRequest) {
        self.env.engine.begin_job();
        let keep_out = self.env.places.keep_out();
        let root = request.root.clone();
        let mut job = Active::new(
            ScanKind::Arrival,
            &root.to_string_lossy(),
            Feed::Walk(Walk::new(&root, None, MAX_FILES, &keep_out)),
            false,
        );
        job.tree = Some(request);
        self.job = Some(job);
        self.dirty = true;
    }

    fn drive(&mut self, now: Instant) -> bool {
        if !self.engine_usable(now) {
            self.jobs.refuse_trees(false);
        }
        let trees = self.jobs.waiting_trees();
        let arrivals = self.jobs.waiting_arrivals() > 0 && self.engine_usable(now);
        // A tree goes before arrivals and interrupts a pass as they do.
        if trees
            && self.paused.is_none()
            && self
                .job
                .as_ref()
                .is_none_or(|j| j.kind != ScanKind::Arrival)
        {
            self.paused = self.job.take();
            if let Some(request) = self.jobs.pop_tree() {
                self.start_tree(request);
            }
        }
        if self.job.is_none() {
            if arrivals {
                self.env.engine.begin_job();
                self.job = Some(Active::new(
                    ScanKind::Arrival,
                    "watched",
                    Feed::Arrivals,
                    false,
                ));
            } else if let Some(manual) = self.jobs.take_manual() {
                self.engine_retry = None;
                self.start_manual(manual);
            } else if self.daily_due(now) {
                self.jobs.set_running();
                self.start_daily(false);
            }
            self.dirty |= self.job.is_some();
        } else if arrivals
            && self.paused.is_none()
            && self
                .job
                .as_ref()
                .is_some_and(|j| j.kind != ScanKind::Arrival)
        {
            self.env.engine.begin_job();
            self.paused = self.job.take();
            self.job = Some(Active::new(
                ScanKind::Arrival,
                "watched",
                Feed::Arrivals,
                false,
            ));
            self.dirty = true;
        }
        let Some(mut job) = self.job.take() else {
            return false;
        };
        if self.quiet_ended(&job, now) {
            self.finish(&job, true);
            return false;
        }
        let outcome = self.step(&mut job);
        match outcome {
            Step::File => {
                self.job = Some(job);
                self.dirty = true;
                if !self.env.settings.step_pause.is_zero() {
                    std::thread::sleep(self.env.settings.step_pause);
                }
                true
            }
            Step::Done => {
                self.finish(&job, false);
                false
            }
            Step::Engine(error) => {
                self.engine_failed(&error, now);
                self.finish(&job, true);
                false
            }
        }
    }

    /// A pass the quiet conditions no longer allow ends here.
    fn quiet_ended(&mut self, job: &Active, now: Instant) -> bool {
        if job.kind != ScanKind::Daily || job.forced {
            return false;
        }
        let changed = self.jobs.take_quiet_changed();
        if !changed && now < self.next_quiet {
            return false;
        }
        self.next_quiet = now + self.env.settings.quiet_poll_running;
        !self.quiet_now()
    }

    /// Reads the bus; a failure counts as not quiet.
    fn quiet_now(&mut self) -> bool {
        let reading = self.env.quiet.read();
        let ok = match &reading {
            Ok(r) => {
                self.quiet_failed = false;
                self.quiet_inputs_ok(r)
            }
            Err(why) => {
                if !self.quiet_failed {
                    warn(&format!("the daily pass waits: {why}"));
                }
                self.quiet_failed = true;
                false
            }
        };
        if !ok {
            self.daily_blocked = false;
        }
        ok
    }

    fn quiet_inputs_ok(&self, r: &QuietReading) -> bool {
        quiet_ok(
            &QuietInputs {
                on_battery: r.on_battery,
                battery_pct: r.battery_pct,
                idle_since: r.idle_since,
                locked: r.locked,
                last_complete: self.pass.last_complete,
                now: unix_now(),
            },
            &self.env.config,
        )
    }

    fn daily_due(&mut self, now: Instant) -> bool {
        if !self.engine_usable(now) {
            return false;
        }
        if self
            .pass
            .last_complete
            .is_some_and(|last| unix_now().saturating_sub(last) < PASS_INTERVAL_SECONDS)
        {
            return false;
        }
        let changed = self.jobs.take_quiet_changed();
        if !changed && now < self.next_quiet {
            return false;
        }
        self.next_quiet = now + self.env.settings.quiet_poll_idle;
        let ok = self.quiet_now();
        ok && !self.daily_blocked
    }

    fn start_manual(&mut self, manual: Manual) {
        self.env.engine.begin_job();
        match manual {
            Manual::Daily => self.start_daily(true),
            Manual::Quick => {
                let list = quick_targets(
                    self.env.fs.as_ref(),
                    &self.env.places.home,
                    self.env.places.uid,
                );
                let total = list.len() as u64;
                let mut job = Active::new(
                    ScanKind::Quick,
                    "quick",
                    Feed::Targets { list, next: 0 },
                    true,
                );
                job.total = Some(total);
                self.job = Some(job);
            }
            Manual::Path(path) => {
                let keep_out = self.env.places.keep_out();
                let total = count_files(
                    &path,
                    None,
                    MAX_FILES,
                    Instant::now() + COUNT_DEADLINE,
                    &keep_out,
                );
                let mut job = Active::new(
                    ScanKind::Path,
                    &path.to_string_lossy(),
                    Feed::Walk(Walk::new(&path, None, MAX_FILES, &keep_out)),
                    true,
                );
                job.total = Some(total);
                self.job = Some(job);
            }
        }
    }

    fn start_daily(&mut self, forced: bool) {
        if !forced {
            self.env.engine.begin_job();
        }
        let mut places: Vec<PassPlace> = self
            .roots
            .iter()
            .filter(|(path, _)| {
                valid_watch(path, &self.env.places.home, &self.env.places.quarantine)
            })
            .map(|(path, _)| PassPlace::Dir(path.clone()))
            .collect();
        places.push(PassPlace::Quick);
        // A cursor whose place is no longer in the list starts the pass over.
        let (start, resume) = match self.pass.cursor.clone() {
            Some(c) => match places.iter().position(|p| p.name() == c.place) {
                Some(i) => (i, Some(c.path)),
                None => (0, None),
            },
            None => (0, None),
        };
        let mut feed = PassFeed {
            keep_out: self.env.places.keep_out(),
            at: start,
            resume,
            places,
            walk: None,
            targets: quick_targets(
                self.env.fs.as_ref(),
                &self.env.places.home,
                self.env.places.uid,
            ),
            next: 0,
            files_left: MAX_FILES,
        };
        let total = Self::count_pass(&mut feed);
        let mut job = Active::new(ScanKind::Daily, "watched", Feed::Pass(feed), forced);
        job.total = Some(total);
        job.moved = self.pass.moved;
        self.job = Some(job);
        self.next_quiet = Instant::now() + self.env.settings.quiet_poll_running;
    }

    /// The files a pass has left from its start place, counted without opening any.
    fn count_pass(feed: &mut PassFeed) -> u64 {
        let deadline = Instant::now() + COUNT_DEADLINE;
        let mut total = 0_u64;
        for (index, place) in feed.places.iter().enumerate().skip(feed.at) {
            match place {
                PassPlace::Dir(dir) => {
                    let resume = (index == feed.at)
                        .then(|| feed.resume.as_deref().map(Path::new))
                        .flatten();
                    total += count_files(dir, resume, MAX_FILES, deadline, &feed.keep_out);
                }
                PassPlace::Quick => {
                    let skip = if index == feed.at {
                        quick_resume(&feed.targets, feed.resume.as_deref())
                    } else {
                        0
                    };
                    total += feed.targets.len().saturating_sub(skip) as u64;
                }
            }
        }
        total
    }

    fn step(&mut self, job: &mut Active) -> Step {
        if job
            .tree
            .as_ref()
            .is_some_and(|t| t.abandoned.load(Ordering::Acquire))
        {
            return Step::Done;
        }
        let uid = self.env.places.uid;
        let Some(item) = next_item(&mut job.feed, &self.jobs, uid) else {
            return Step::Done;
        };
        job.done += 1;
        job.current = Some(item.shown.to_string_lossy().into_owned());
        let opened = match &item.target {
            Some(target) => open_quick(target, uid),
            None => open_target(&item.path, item.owner),
        };
        let file = match opened {
            Ok(file) => file,
            Err(e) => {
                if !is_skip(&e) {
                    job.errors += 1;
                }
                self.note_cursor(job, item.cursor);
                return Step::File;
            }
        };
        job.scanned += 1;
        match self.env.engine.scan(&file) {
            Ok(Verdict::Clean) => {}
            Ok(Verdict::Found(signature)) if job.tree.is_some() => {
                let detection = Detection {
                    file,
                    path: item.path,
                    shown: item.shown,
                    signature,
                    how: job.kind,
                    held: None,
                    engine: None,
                };
                if self.env.found.allowed(&detection) {
                    job.allowed += 1;
                } else {
                    job.found += 1;
                    if let Some(tree) = job.tree.take() {
                        let _ = tree.answer.send(TreeScan::Detected(detection.signature));
                    }
                    return Step::Done;
                }
            }
            Ok(Verdict::Found(signature)) => {
                let held = self.hold(job, &item);
                let outcome = self.env.found.found(Detection {
                    file,
                    path: item.path,
                    shown: item.shown,
                    signature,
                    how: job.kind,
                    held,
                    engine: self.engine_info(),
                });
                match outcome {
                    FoundOutcome::Allowed => job.allowed += 1,
                    FoundOutcome::Failed(why) => {
                        warn(&format!("a detection could not be moved: {why}"));
                        job.found += 1;
                    }
                    FoundOutcome::Quarantined => {
                        job.moved += 1;
                        job.found += 1;
                        if job.kind == ScanKind::Daily {
                            self.pass.moved = job.moved;
                            self.save_pass();
                        }
                    }
                    FoundOutcome::Held => job.found += 1,
                }
            }
            Ok(Verdict::NotFullyScanned(_) | Verdict::Error(_)) => job.errors += 1,
            Err(error) => {
                if let Some(tree) = job.tree.take() {
                    let _ = tree.answer.send(TreeScan::NotScanned);
                }
                job.done -= 1;
                job.scanned -= 1;
                if matches!(job.feed, Feed::Arrivals) {
                    self.jobs.requeue_arrival(item.path);
                }
                return Step::Engine(error);
            }
        }
        self.status = Status::Ready;
        self.note_cursor(job, item.cursor);
        Step::File
    }

    /// Why a detection is reported and not moved, if it is. A file that runs or starts with the
    /// session is held however it was found (an arrival, a path scan, the pass).
    fn hold(&self, job: &mut Active, item: &Item) -> Option<HeldKind> {
        if let Some(target) = &item.target {
            match target.place {
                Place::Running => return Some(HeldKind::Running),
                Place::Startup => return Some(HeldKind::Startup),
                Place::LocalBin | Place::AppImage | Place::Temp => {}
            }
        }
        let env = &self.env;
        // The AppImage store is report-only: nothing in it is moved (N14).
        let stored = item.shown.starts_with(&env.places.appimages);
        let programs = job.programs.get_or_insert_with(|| {
            held_targets(env.fs.as_ref(), &env.places.home, env.places.uid)
                .into_iter()
                .map(|t| {
                    let kind = if t.place == Place::Running {
                        HeldKind::Running
                    } else {
                        HeldKind::Startup
                    };
                    (t.shown, kind)
                })
                .collect()
        });
        let real = std::fs::canonicalize(&item.shown).ok();
        if let Some(kind) = programs
            .get(&item.shown)
            .or_else(|| real.and_then(|r| programs.get(&r)))
        {
            return Some(*kind);
        }
        if stored {
            return Some(HeldKind::Unsafe);
        }
        (job.moved >= MAX_AUTO_MOVES_PER_JOB).then_some(HeldKind::Burst)
    }

    fn engine_info(&self) -> Option<EngineInfo> {
        let daily = self.sigs.as_ref().and_then(|s| s.daily);
        (self.clamav.is_some() || daily.is_some()).then(|| EngineInfo {
            clamav: self.clamav.clone(),
            daily,
        })
    }

    /// Remembers where a pass is, and writes it down every few files.
    fn note_cursor(&mut self, job: &mut Active, cursor: Option<Cursor>) {
        let Some(cursor) = cursor else { return };
        self.pass.cursor = Some(cursor);
        if job.done >= job.cursor_saved_at + CURSOR_EVERY {
            job.cursor_saved_at = job.done;
            self.save_pass();
        }
    }

    fn save_pass(&self) {
        let file = self.env.places.pass_file();
        if let Err(e) = save_pass(&file, &self.pass) {
            warn(&format!("{} not written: {e}", file.display()));
        }
    }

    fn engine_failed(&mut self, error: &EngineError, now: Instant) {
        self.status = match error {
            EngineError::Missing(_) => Status::Missing,
            EngineError::Unavailable(why) => Status::Unavailable(why.clone()),
        };
        self.engine_retry = Some(now + self.env.settings.engine_down);
        warn(&format!("the scan engine cannot scan: {error}"));
    }

    /// Ends a job: its line in the history, the pass bookkeeping, and the paused pass resumes.
    fn finish(&mut self, job: &Active, stopped: bool) {
        if let Some(tree) = &job.tree {
            // A file the engine could not read whole leaves the tree unscanned, not clean.
            let _ = tree.answer.send(if stopped || job.errors > 0 {
                TreeScan::NotScanned
            } else {
                TreeScan::Clean
            });
        }
        let kind = job.kind;
        let worth_recording = if kind == ScanKind::Arrival {
            job.scanned > 0
        } else {
            job.done > 0 || !stopped
        };
        if worth_recording {
            let scope = if job.kind == ScanKind::Arrival && job.scanned == 1 {
                job.current.clone().unwrap_or(job.scope.clone())
            } else {
                job.scope.clone()
            };
            self.history.record(Finished {
                at: rfc3339(SystemTime::now()),
                kind,
                scope,
                files: job.scanned,
                found: job.found,
                allowed: job.allowed,
                errors: job.errors,
                seconds: u32::try_from(job.started.elapsed().as_secs()).unwrap_or(u32::MAX),
                stopped,
            });
            let file = self.env.places.history_file();
            if let Err(e) = self.history.save(&file) {
                warn(&format!("{} not written: {e}", file.display()));
            }
        }
        if kind == ScanKind::Daily {
            if stopped {
                self.save_pass();
            } else {
                self.pass.last_complete = Some(unix_now());
                self.pass.cursor = None;
                self.pass.moved = 0;
                self.save_pass();
                self.queue_counts();
            }
        }
        if kind != ScanKind::Arrival {
            self.jobs.manual_done();
        }
        if kind == ScanKind::Arrival {
            self.job = self.paused.take();
            if let Some(resumed) = &self.job
                && !resumed.forced
            {
                self.next_quiet = Instant::now();
            }
        }
        self.dirty = true;
    }

    /// A person's stop: the running scan (and a pass paused under arrivals) ends, an arrival drain goes on.
    fn stop_manual(&mut self) {
        if let Some(paused) = self.paused.take() {
            self.finish(&paused, true);
        }
        if let Some(job) = self.job.take() {
            if job.kind == ScanKind::Arrival {
                self.job = Some(job);
            } else {
                if job.kind == ScanKind::Daily {
                    self.daily_blocked = true;
                }
                self.finish(&job, true);
            }
        }
    }

    fn stop_all(&mut self) {
        if let Some(paused) = self.paused.take() {
            self.finish(&paused, true);
        }
        if let Some(job) = self.job.take() {
            self.finish(&job, true);
        }
    }

    fn queue_counts(&mut self) {
        self.count_queue = self.roots.iter().map(|(p, _)| p.clone()).collect();
    }

    /// Slow checks, spread over the ticks: the folders (added ones included), what is installed, a
    /// folder's file count, lateness.
    fn housekeeping(&mut self, now: Instant) {
        if now < self.next_housekeeping {
            return;
        }
        self.next_housekeeping = now + self.env.settings.housekeeping;
        let mut wanted: Vec<(PathBuf, WatchKind)> = self
            .env
            .places
            .defaults()
            .into_iter()
            .map(|p| (p, WatchKind::Default))
            .collect();
        for path in load_added(&self.env.places.paths_file()) {
            if !wanted.iter().any(|(p, _)| *p == path) {
                wanted.push((path, WatchKind::Added));
            }
        }
        if wanted != self.roots {
            self.roots.clone_from(&wanted);
            if let Some(watcher) = &mut self.watcher {
                watcher.set_roots(&wanted);
            }
            self.queue_counts();
            self.dirty = true;
        } else if let Some(watcher) = &mut self.watcher {
            watcher.refresh();
        }
        let sigs = read_signatures(&self.env.engine.spec().database);
        if sigs != self.sigs {
            self.sigs = sigs;
            self.dirty = true;
        }
        let installed = self.installed();
        if !installed && self.status != Status::Missing {
            self.status = Status::Missing;
            self.dirty = true;
        } else if installed && self.status == Status::Missing {
            self.status = Status::Ready;
            self.dirty = true;
        }
        if let Some(root) = self.count_queue.pop_front() {
            let n = count_files(
                &root,
                None,
                MAX_FILES,
                Instant::now() + COUNT_DEADLINE,
                &self.env.places.keep_out(),
            );
            if self.counts.insert(root, n) != Some(n) {
                self.dirty = true;
            }
        }
        self.late_notice();
    }

    fn installed(&self) -> bool {
        let spec = self.env.engine.spec();
        [&spec.bwrap, &spec.clamd, &spec.nice, &spec.ionice]
            .iter()
            .all(|p| p.is_file())
            && newest_signatures(&spec.database).is_some()
    }

    /// The days the daily pass is overdue, when it is.
    fn days_late(&self) -> Option<u64> {
        let reference = self.pass.last_complete.or(self.pass.first_seen)?;
        let late = unix_now().saturating_sub(reference);
        (late >= u64::from(self.env.config.late_days) * DAY_SECONDS).then_some(late / DAY_SECONDS)
    }

    /// One notice per lateness: the marker is the pass it follows.
    fn late_notice(&mut self) {
        let Some(days) = self.days_late() else { return };
        let marker = self
            .pass
            .last_complete
            .map_or_else(|| "never".to_owned(), |t| t.to_string());
        if self.env.config.notify && self.pass.late_noticed.as_deref() != Some(marker.as_str()) {
            self.env.late.late(days);
            self.pass.late_noticed = Some(marker);
            self.save_pass();
        }
    }

    fn snapshot(&self) -> Snapshot {
        let config = &self.env.config;
        let state = if config.enabled {
            match self.status {
                Status::Missing => EngineState::Missing,
                Status::Unavailable(_) => EngineState::Unavailable,
                Status::Ready if self.job.is_some() => EngineState::Running,
                Status::Ready => EngineState::Idle,
            }
        } else {
            EngineState::Off
        };
        let reason = match &self.status {
            Status::Unavailable(why) if config.enabled => Some(why.clone()),
            _ => None,
        };
        let sigs = self.sigs.clone().unwrap_or_default();
        let age_limit = Duration::from_secs(u64::from(config.old_signatures_days) * DAY_SECONDS);
        let old = sigs.built.or(sigs.fetched).is_some_and(|t| {
            SystemTime::now()
                .duration_since(t)
                .is_ok_and(|age| age >= age_limit)
        });
        let watched = self.watcher.as_ref().map_or_else(Vec::new, |w| {
            w.roots()
                .into_iter()
                .map(|r| WatchedPath {
                    files: if r.exists {
                        self.counts.get(&r.path).copied().unwrap_or(0)
                    } else {
                        0
                    },
                    path: r.path.to_string_lossy().into_owned(),
                    kind: r.kind,
                    exists: r.exists,
                })
                .collect()
        });
        let shown = self.paused.as_ref().or(self.job.as_ref());
        // A pass that arrivals interrupted stays the job shown, with what is being scanned now.
        let job = shown.map(|j| ScanJob {
            kind: j.kind,
            done: j.done,
            total: j.total,
            current: self
                .job
                .as_ref()
                .and_then(|running| running.current.clone()),
            paused: self.paused.is_some(),
        });
        Snapshot {
            engine: ScanEngineItem {
                key: ScanEngineItem::KEY.to_owned(),
                state,
                reason: reason.map(|r| r.chars().take(512).collect()),
                clamav: self.clamav.clone(),
                signatures: Signatures {
                    built: sigs.built.map(rfc3339),
                    fetched: sigs.fetched.map(rfc3339),
                    count: sigs.count,
                    daily: sigs.daily,
                },
                old,
                watched,
                unwatched: self
                    .watcher
                    .as_ref()
                    .map_or(0, |w| u64::try_from(w.refused()).unwrap_or(u64::MAX)),
                dropped: self
                    .jobs
                    .dropped()
                    .saturating_add(self.watcher.as_ref().map_or(0, Watcher::dropped)),
                job,
                daily: ScanDaily {
                    last: self.pass.last_complete.map(|t| rfc3339(at(t))),
                    late: config.enabled && self.days_late().is_some(),
                },
            },
            history: self.history.items(),
        }
    }
}

enum Step {
    File,
    Done,
    Engine(EngineError),
}

/// Where a quick scan resumes: after the target whose `shown` path is the cursor's.
fn quick_resume(targets: &[Target], after: Option<&str>) -> usize {
    after
        .and_then(|path| targets.iter().position(|t| t.shown == Path::new(path)))
        .map_or(0, |i| i + 1)
}

fn next_item(feed: &mut Feed, jobs: &Jobs, uid: u32) -> Option<Item> {
    match feed {
        Feed::Arrivals => {
            let path = jobs.pop_arrival()?;
            Some(Item {
                shown: path.clone(),
                path,
                target: None,
                owner: Some(uid),
                cursor: None,
            })
        }
        Feed::Walk(walk) => {
            let path = walk.next()?;
            Some(Item {
                shown: path.clone(),
                path,
                target: None,
                owner: None,
                cursor: None,
            })
        }
        Feed::Targets { list, next } => {
            let target = list.get(*next)?.clone();
            *next += 1;
            Some(target_item(target))
        }
        Feed::Pass(pass) => next_pass_item(pass, uid),
    }
}

fn target_item(target: Target) -> Item {
    Item {
        path: target.path.clone(),
        shown: target.shown.clone(),
        owner: None,
        cursor: None,
        target: Some(target),
    }
}

fn next_pass_item(pass: &mut PassFeed, uid: u32) -> Option<Item> {
    loop {
        if pass.files_left == 0 {
            return None;
        }
        if let Some(walk) = &mut pass.walk {
            if let Some(path) = walk.next() {
                pass.files_left -= 1;
                let place = pass.places.get(pass.at)?.name();
                return Some(Item {
                    cursor: Some(Cursor {
                        place,
                        path: path.to_string_lossy().into_owned(),
                    }),
                    shown: path.clone(),
                    path,
                    target: None,
                    owner: Some(uid),
                });
            }
            pass.walk = None;
            pass.at += 1;
            continue;
        }
        match pass.places.get(pass.at)? {
            PassPlace::Dir(dir) => {
                let resume = pass.resume.take();
                pass.walk = Some(Walk::new(
                    dir,
                    resume.as_deref().map(Path::new),
                    pass.files_left,
                    &pass.keep_out,
                ));
            }
            PassPlace::Quick => {
                if let Some(resume) = pass.resume.take() {
                    pass.next = quick_resume(&pass.targets, Some(&resume));
                }
                let Some(target) = pass.targets.get(pass.next).cloned() else {
                    pass.at += 1;
                    continue;
                };
                pass.next += 1;
                pass.files_left -= 1;
                let mut item = target_item(target);
                item.owner = Some(uid);
                item.cursor = Some(Cursor {
                    place: "quick".to_owned(),
                    path: item.shown.to_string_lossy().into_owned(),
                });
                return Some(item);
            }
        }
    }
}

#[cfg(test)]
#[path = "jobs_tests.rs"]
mod tests;
