//! What happens to a detection: the quarantine files it (or holds it) and the person gets one notice.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::qstore::{self, Found, HeldKind, Intake};
use calisto_core::scan::allow::Allow;
use calisto_core::{Roots, rfc3339, sha256};

use super::jobs::{Detection, FoundOutcome, OnFound};
use crate::copy;
use crate::notify::{Bus, Notice};

/// Detection notices in one window before the rest wait in Barita.
const NOTICES_PER_WINDOW: u32 = 5;
const WINDOW: Duration = Duration::from_secs(60);
/// A pass past its move cap can hold files for hours; the person hears of it once in this long.
const BURST_WINDOW: Duration = Duration::from_secs(6 * 3600);

/// Where notices go; the session bus in the service, a list in tests.
pub(crate) trait Notifier: Send {
    fn send(&mut self, notice: &Notice);
}

impl Notifier for Bus {
    fn send(&mut self, notice: &Notice) {
        Bus::send(self, notice);
    }
}

enum Verdict {
    Send,
    /// The window is full: one notice says there are more.
    Collapse,
    Silent,
}

/// At most five notices a minute; the sixth says there are more, then none until the minute is up.
struct Limiter {
    since: Option<Instant>,
    sent: u32,
}

impl Limiter {
    fn new() -> Limiter {
        Limiter {
            since: None,
            sent: 0,
        }
    }

    fn check(&mut self, now: Instant) -> Verdict {
        if self.since.is_none_or(|s| now.duration_since(s) >= WINDOW) {
            self.since = Some(now);
            self.sent = 0;
        }
        self.sent += 1;
        match self.sent.cmp(&(NOTICES_PER_WINDOW + 1)) {
            std::cmp::Ordering::Less => Verdict::Send,
            std::cmp::Ordering::Equal => Verdict::Collapse,
            std::cmp::Ordering::Greater => Verdict::Silent,
        }
    }
}

/// Files a detection in the quarantine: the descriptor that was scanned decides what may be moved.
#[must_use]
pub fn quarantine_file(roots: &Roots, detection: &Detection, now: &str) -> Intake {
    qstore::intake(
        roots,
        &Found {
            file: &detection.file,
            path: &detection.path,
            shown: &detection.shown,
            signature: &detection.signature,
            how: detection.how,
            held: detection.held,
            engine: detection.engine.clone(),
        },
        now,
    )
}

/// The seam of the jobs: moves, holds or lets pass each detection and tells the person once.
pub struct Quarantiner {
    roots: Roots,
    kill_switch: std::path::PathBuf,
    notices: bool,
    notifier: Box<dyn Notifier>,
    limiter: Limiter,
    /// When the grouped notice for detections held past a job's move cap was sent.
    burst_told: Option<Instant>,
    /// Bumped after every filed detection; the `quarantine` area re-reads when it moves.
    changed: Arc<AtomicU64>,
    /// The `AppImage` store: a detection held in an app's current version is flagged there (Q1).
    store: Option<std::path::PathBuf>,
}

impl Quarantiner {
    /// `roots.enabled` is `[actions] enabled`; the kill switch is looked at for each detection.
    /// `notices` is `[antivirus] notify`.
    pub(crate) fn new(
        roots: Roots,
        kill_switch: std::path::PathBuf,
        notices: bool,
        notifier: Box<dyn Notifier>,
        changed: Arc<AtomicU64>,
    ) -> Quarantiner {
        Quarantiner {
            roots,
            kill_switch,
            notices,
            notifier,
            limiter: Limiter::new(),
            burst_told: None,
            changed,
            store: None,
        }
    }

    pub(crate) fn with_appimages(mut self, store: std::path::PathBuf) -> Quarantiner {
        self.store = Some(store);
        self
    }

    fn tell(&mut self, notice: &Notice) {
        if !self.notices {
            return;
        }
        match self.limiter.check(Instant::now()) {
            Verdict::Send => self.notifier.send(notice),
            Verdict::Collapse => self.notifier.send(&Notice {
                urgent: true,
                summary: copy::MORE_DETECTIONS_SUMMARY.to_owned(),
                body: copy::MORE_DETECTIONS_BODY.to_owned(),
                app: None,
                area: Some("quarantine"),
                keep: None,
            }),
            Verdict::Silent => {}
        }
    }
}

fn notice(summary: String, body: String) -> Notice {
    Notice {
        urgent: true,
        summary,
        body,
        app: None,
        area: Some("quarantine"),
        keep: None,
    }
}

fn name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(|| path.to_string_lossy(), |n| n.to_string_lossy())
        .into_owned()
}

/// The folder a file came from, as the person names it: its last component.
fn folder_of(path: &Path) -> String {
    path.parent().map_or_else(String::new, name_of)
}

impl OnFound for Quarantiner {
    fn allowed(&self, detection: &Detection) -> bool {
        let Ok(allow) = Allow::load(&self.roots.scan.allow) else {
            return false;
        };
        !allow.entries().is_empty()
            && sha256::hash_file(&detection.file, u64::MAX)
                .is_ok_and(|(sha, _)| allow.matches(&sha, &detection.signature))
    }

    fn found(&mut self, detection: Detection) -> FoundOutcome {
        let mut roots = self.roots.clone();
        // The only automatic change Calisto makes obeys both switches.
        roots.enabled &= !crate::actions::kill_switch_present(&self.kill_switch);
        let now = rfc3339(SystemTime::now());
        let filed = quarantine_file(&roots, &detection, &now);
        self.changed.fetch_add(1, Ordering::Release);
        if let Some(store) = &self.store
            && !matches!(filed, Intake::Allowed)
        {
            crate::appimage::flag::detected(store, &detection.shown, &detection.signature);
        }
        let (name, folder) = (name_of(&detection.shown), folder_of(&detection.shown));
        let signature = detection.signature.as_str();
        match filed {
            Intake::Quarantined(_) => {
                self.tell(&notice(
                    copy::quarantined_summary(&name),
                    copy::quarantined_body(signature, &folder),
                ));
                FoundOutcome::Quarantined
            }
            Intake::Held {
                kind: HeldKind::Burst,
                fresh,
                ..
            } => {
                let now = Instant::now();
                if fresh
                    && self
                        .burst_told
                        .is_none_or(|t| now.duration_since(t) >= BURST_WINDOW)
                {
                    self.burst_told = Some(now);
                    self.tell(&notice(
                        copy::BURST_SUMMARY.to_owned(),
                        copy::BURST_BODY.to_owned(),
                    ));
                }
                FoundOutcome::Held
            }
            Intake::Held { kind, fresh, .. } => {
                if fresh {
                    self.tell(&notice(
                        copy::held_summary(&name),
                        copy::held_body(signature, kind),
                    ));
                }
                FoundOutcome::Held
            }
            Intake::Allowed => FoundOutcome::Allowed,
            Intake::Failed { reason, fresh, .. } => {
                if fresh {
                    self.tell(&notice(
                        copy::failed_summary(&name),
                        copy::failed_body(signature, &folder),
                    ));
                }
                FoundOutcome::Failed(reason)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Mutex, PoisonError};
    use std::thread;

    use calisto_core::qstore::{items, restore};
    use calisto_core::{Roots, ScanRoots, list_journal, run_actions};
    use calisto_proto::{Action, QuarantineState, ResultStatus, ScanKind};

    use super::*;
    use crate::scan::fake;

    const NOW: &str = "2026-12-25T10:00:00Z";

    use crate::scan::jobs::{Job, LateNotice, ScanEnv, Settings, Worker};
    use crate::scan::places::{Places, RealFs};
    use crate::scan::quiet::QuietReading;
    use crate::scan::quiet::fake::FakeQuiet;
    use crate::testutil::TempDir;

    #[derive(Clone, Default)]
    struct Told(Arc<Mutex<Vec<Notice>>>);

    impl Told {
        fn all(&self) -> Vec<Notice> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl Notifier for Told {
        fn send(&mut self, notice: &Notice) {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(notice.clone());
        }
    }

    struct NoLate;

    impl LateNotice for NoLate {
        fn late(&mut self, _days: u64) {}
    }

    fn roots(tmp: &TempDir) -> Roots {
        Roots {
            overrides: PathBuf::new(),
            installations: Vec::new(),
            journal: tmp.path().join("state/journal"),
            drift_state: tmp.path().join("state/drift.json"),
            scan: ScanRoots {
                home: tmp.path().join("home"),
                quarantine: tmp.path().join("data/calisto/quarantine"),
                allow: tmp.path().join("state/scan/allow.json"),
                paths: tmp.path().join("state/scan/paths.json"),
            },
            enabled: true,
        }
    }

    fn quarantiner(
        roots: &Roots,
        kill: &Path,
        notices: bool,
    ) -> (Quarantiner, Told, Arc<AtomicU64>) {
        let told = Told::default();
        let changed = Arc::new(AtomicU64::new(0));
        let q = Quarantiner::new(
            roots.clone(),
            kill.to_owned(),
            notices,
            Box::new(told.clone()),
            Arc::clone(&changed),
        );
        (q, told, changed)
    }

    fn detection(path: &Path, held: bool) -> Detection {
        Detection {
            file: std::fs::File::open(path).expect("open"),
            path: path.to_owned(),
            shown: path.to_owned(),
            signature: "Eicar-Test-Signature".to_owned(),
            how: ScanKind::Arrival,
            held: held.then_some(HeldKind::Startup),
            engine: None,
        }
    }

    fn arrival(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("dir");
        let path = dir.join(name);
        std::fs::write(&path, b"virus: a stand-in, never the real string").expect("write");
        path
    }

    #[test]
    fn a_detection_is_moved_and_the_person_is_told_once_in_the_words_of_the_preview() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let (mut q, told, changed) = quarantiner(&roots, &tmp.path().join("kill"), true);
        let path = arrival(&tmp.path().join("home/Descargas"), "eicar.com");
        assert_eq!(q.found(detection(&path, false)), FoundOutcome::Quarantined);
        assert!(!path.exists());
        assert_eq!(changed.load(Ordering::Acquire), 1);
        let told = told.all();
        assert_eq!(told.len(), 1);
        assert_eq!(told[0].summary, "eicar.com está en cuarentena");
        assert_eq!(
            told[0].body,
            "ClamAV reconoce en él «Eicar-Test-Signature». Calisto lo ha movido de Descargas; no se ha borrado."
        );
        assert_eq!(
            (told[0].area, told[0].app.as_deref()),
            (Some("quarantine"), None)
        );
    }

    #[test]
    fn a_held_detection_stays_and_says_it_keeps_running_and_a_repeat_is_silent() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let (mut q, told, _) = quarantiner(&roots, &tmp.path().join("kill"), true);
        let path = arrival(&tmp.path().join("home/.local/bin"), "daemon");
        let mut proc = detection(&path, true);
        proc.path = PathBuf::from("/proc/4242/exe");
        proc.held = Some(HeldKind::Running);
        assert_eq!(q.found(proc), FoundOutcome::Held);
        assert_eq!(q.found(detection(&path, true)), FoundOutcome::Held);
        assert!(path.exists());
        let told = told.all();
        assert_eq!(
            told.len(),
            1,
            "the same file found again is not announced again"
        );
        assert_eq!(told[0].summary, "daemon no se ha movido");
        assert!(told[0].body.contains("Sigue en marcha"), "{}", told[0].body);
        assert!(told[0].body.contains("«Mover a cuarentena»"));
        assert_eq!(items(&roots).0[0].state, QuarantineState::Held);
    }

    #[test]
    fn the_kill_switch_and_the_actions_switch_stop_the_automatic_move() {
        let tmp = TempDir::new("move");
        let kill = tmp.path().join("kill");
        let mut off = roots(&tmp);
        let path = arrival(&tmp.path().join("home/Descargas"), "a.exe");
        std::fs::write(&kill, b"").expect("kill switch");
        let (mut q, told, _) = quarantiner(&off, &kill, true);
        assert_eq!(q.found(detection(&path, false)), FoundOutcome::Held);
        assert!(path.exists());
        assert!(told.all()[0].body.contains("apagados"));
        assert!(told.all()[0].urgent);
        // A switch that cannot be read counts as set.
        let (mut q, _, _) = quarantiner(&off, &kill.join("disabled"), true);
        assert_eq!(q.found(detection(&path, false)), FoundOutcome::Held);
        assert!(path.exists());
        std::fs::remove_file(&kill).expect("remove");
        off.enabled = false;
        let (mut q, _, _) = quarantiner(&off, &kill, true);
        assert_eq!(q.found(detection(&path, false)), FoundOutcome::Held);
        assert!(path.exists());
    }

    #[test]
    fn a_failed_move_leaves_the_file_and_says_so() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let (mut q, told, _) = quarantiner(&roots, &tmp.path().join("kill"), true);
        let path = arrival(&tmp.path().join("home/Descargas"), "movie.mkv");
        let mut scanned = detection(&path, false);
        std::fs::rename(&path, path.with_extension("old")).expect("rename");
        std::fs::write(&path, b"new bytes").expect("new file");
        scanned.signature = "Test.Sig".to_owned();
        assert!(matches!(q.found(scanned), FoundOutcome::Failed(_)));
        assert_eq!(std::fs::read(&path).expect("read"), b"new bytes");
        let told = told.all();
        assert_eq!(told[0].summary, "No se ha podido mover movie.mkv");
        assert!(told[0].urgent);
        assert!(
            told[0]
                .body
                .ends_with("Sigue en Descargas. Puedes intentarlo desde Barita.")
        );
    }

    #[test]
    fn notices_obey_the_switch_and_are_limited() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let dir = tmp.path().join("home/Descargas");
        let (mut quiet, told, _) = quarantiner(&roots, &tmp.path().join("kill"), false);
        quiet.found(detection(&arrival(&dir, "x.exe"), false));
        assert!(told.all().is_empty(), "[antivirus] notify = false");

        let (mut q, told, _) = quarantiner(&roots, &tmp.path().join("kill"), true);
        for n in 0..9 {
            q.found(detection(&arrival(&dir, &format!("f{n}.exe")), false));
        }
        let told = told.all();
        assert_eq!(
            told.len(),
            6,
            "five notices and one that says there are more"
        );
        assert_eq!(told[5].summary, "Más archivos detectados");
        assert_eq!(items(&roots).0.len(), 10, "everything is in the area");
    }

    #[test]
    fn detections_held_past_the_move_cap_share_one_notice_and_record_the_engine() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let (mut q, told, _) = quarantiner(&roots, &tmp.path().join("kill"), true);
        let dir = tmp.path().join("home/Descargas");
        for n in 0..3 {
            let path = arrival(&dir, &format!("f{n}.exe"));
            let mut burst = detection(&path, false);
            burst.held = Some(HeldKind::Burst);
            burst.engine = Some(calisto_core::qstore::EngineInfo {
                clamav: Some("1.4.3".to_owned()),
                daily: Some(28_221),
            });
            assert_eq!(q.found(burst), FoundOutcome::Held);
            assert!(path.exists());
        }
        let told = told.all();
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(
            (told[0].summary.as_str(), told[0].body.as_str()),
            (copy::BURST_SUMMARY, copy::BURST_BODY)
        );
        let (shown, _) = items(&roots);
        assert_eq!(shown.len(), 3);
        assert_eq!(
            shown[0].reason.as_deref(),
            Some("too many detections in one job")
        );
        let record = std::fs::read_to_string(
            roots
                .scan
                .quarantine
                .join(&shown[0].key)
                .join("record.json"),
        )
        .expect("record");
        let json: serde_json::Value = serde_json::from_str(&record).expect("json");
        assert_eq!(json["engine"]["clamav"], "1.4.3");
        assert_eq!(json["engine"]["daily"], 28_221);
    }

    #[test]
    fn an_allowed_detection_is_not_moved_nor_announced() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let (mut q, told, _) = quarantiner(&roots, &tmp.path().join("kill"), true);
        let path = arrival(&tmp.path().join("home/Descargas"), "tool.exe");
        assert_eq!(q.found(detection(&path, false)), FoundOutcome::Quarantined);
        let id = items(&roots).0[0].key.clone();
        let restored = restore(&roots, &id, true, NOW);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        let before = told.all().len();
        assert_eq!(q.found(detection(&path, false)), FoundOutcome::Allowed);
        assert!(path.exists());
        assert_eq!(told.all().len(), before);
        assert_eq!(
            list_journal(&roots).len(),
            2,
            "the move and the restore only"
        );
    }

    /// Download → the worker scans it (fake engine says FOUND) → it is gone from the folder, `data` has
    /// the same bytes, the record and the journal are there; restore with the exemption, and the same
    /// arrival is then allowed and stays.
    #[test]
    #[allow(clippy::too_many_lines)] // one end-to-end story, steps share the rig
    fn an_arrival_through_the_worker_is_quarantined_restored_then_allowed() {
        let tmp = TempDir::new("move");
        let roots = roots(&tmp);
        let home = tmp.path().join("home");
        let places = Places {
            download: home.join("Descargas"),
            documents: home.join("Documentos"),
            appimages: home.join(".local/share/calisto/appimages"),
            quarantine: roots.scan.quarantine.clone(),
            scan_dir: tmp.path().join("state/scan"),
            uid: rustix::process::getuid().as_raw(),
            home: home.clone(),
        };
        let path = arrival(&places.download, "eicar.com");
        std::fs::create_dir_all(&places.documents).expect("documents");
        let body = std::fs::read(&path).expect("read");
        let (engine, fake_engine) = fake::engine(&tmp.path().join("engine"));
        let (q, told, changed) = quarantiner(&roots, &tmp.path().join("kill"), true);
        let jobs = crate::scan::jobs::Jobs::new(true);
        // The user is there: no daily pass starts on its own.
        let quiet = FakeQuiet::new(Ok(QuietReading {
            on_battery: false,
            battery_pct: None,
            idle_since: None,
            locked: false,
        }));
        let env = ScanEnv {
            config: calisto_core::AvConfig::default(),
            places,
            engine,
            quiet: Box::new(quiet),
            found: Box::new(q),
            late: Box::new(NoLate),
            fs: Box::new(RealFs { home }),
            settings: Settings {
                tick: Duration::from_millis(5),
                settle: Duration::from_millis(30),
                publish_every: Duration::from_millis(10),
                housekeeping: Duration::from_millis(20),
                ..Settings::default()
            },
            probe_version: false,
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker = {
            let (jobs, shutdown) = (jobs.clone(), Arc::clone(&shutdown));
            thread::spawn(move || Worker::new(env, jobs).run(&shutdown, |_| {}))
        };
        let wait = |what: &str, mut cond: Box<dyn FnMut() -> bool>| {
            let until = Instant::now() + Duration::from_secs(20);
            while !cond() {
                assert!(Instant::now() < until, "timed out waiting for {what}");
                thread::sleep(Duration::from_millis(3));
            }
        };

        // The fake engine answers FOUND to content that starts with `virus`.
        jobs.submit(Job::Arrival(path.clone())).expect("queue");
        wait("the move", {
            let path = path.clone();
            Box::new(move || !path.exists())
        });
        let (shown, _) = items(&roots);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].how, ScanKind::Arrival);
        let data = roots.scan.quarantine.join(&shown[0].key).join("data");
        assert_eq!(std::fs::read(&data).expect("data"), body);
        assert_eq!(
            std::fs::metadata(&data).expect("meta").permissions().mode() & 0o7777,
            0o400
        );
        assert_eq!(list_journal(&roots).len(), 1);
        assert!(changed.load(Ordering::Acquire) >= 1);
        assert_eq!(told.all().len(), 1);

        let restored = run_actions(
            &[Action::QuarantineRestore {
                id: shown[0].key.clone(),
                allow: true,
            }],
            false,
            &roots,
            &NoPortal,
            NOW,
        );
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert_eq!(std::fs::read(&path).expect("back"), body);

        // The same bytes arrive again: the history says allowed, nothing moves, nobody is told.
        let scanned_before = fake_engine
            .scanned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        jobs.submit(Job::Arrival(path.clone())).expect("queue");
        wait("the second scan", {
            let fake_engine = Arc::clone(&fake_engine);
            Box::new(move || {
                fake_engine
                    .scanned
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len()
                    > scanned_before
            })
        });
        thread::sleep(Duration::from_millis(150));
        assert!(path.exists(), "an exempt file is not moved");
        assert_eq!(items(&roots).0.len(), 0);
        assert_eq!(told.all().len(), 1);
        shutdown.store(true, Ordering::Release);
        worker.join().expect("worker");
    }

    struct NoPortal;

    impl calisto_core::PortalStore for NoPortal {
        fn lookup(
            &self,
            _: &str,
            _: &str,
        ) -> Result<std::collections::BTreeMap<String, Vec<String>>, calisto_proto::Reason>
        {
            Err(calisto_proto::Reason::Bus)
        }
        fn set(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &[String],
        ) -> Result<(), calisto_proto::Reason> {
            Err(calisto_proto::Reason::Bus)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), calisto_proto::Reason> {
            Err(calisto_proto::Reason::Bus)
        }
    }
}
