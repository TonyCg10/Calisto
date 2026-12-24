//! Area `sensors`: `PipeWire` streams reading a microphone, camera or screen, and `v4l2` holders.

use super::SourceError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::{Graph, SensorUse, parse_stream, rfc3339};
use calisto_proto::{
    AppKind, AppRef, Area, MAX_ITEMS, SensorItem, SensorKind, SensorVia, bound_text,
};
use serde_json::Value;

use crate::{
    ChildError, ChildSpec, Context, Publisher, Source, StreamChild, app_of_pid, default_data_dirs,
    display_name, fd_links, own_pids, run_child_output,
};

const PW_DUMP: &str = "pw-dump";
/// A top-level array past this restarts the child.
const MAX_ARRAY_BYTES: usize = 8 * 1024 * 1024;
const ONCE_DEADLINE: Duration = Duration::from_secs(5);
const V4L2_EVERY: Duration = Duration::from_secs(10);
const MISSING_RETRY: Duration = Duration::from_secs(60);
const RESTART_FIRST: Duration = Duration::from_secs(1);
/// `pw-dump --monitor` prints the whole graph at once; silence this long means it hangs.
const FIRST_ARRAY: Duration = Duration::from_secs(15);
const RESTART_LAST: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(500);
const SLEEP_SLICE: Duration = Duration::from_millis(100);
/// Processes that hold video devices on behalf of others.
const V4L2_SKIP: [&str; 3] = ["pipewire", "wireplumber", "pipewire-pulse"];

/// Delay before restart number `attempt` (from 0): 1 s, doubling, at most 30 s.
#[must_use]
pub fn restart_delay(attempt: u32) -> Duration {
    RESTART_FIRST
        .saturating_mul(1u32 << attempt.min(5))
        .min(RESTART_LAST)
}

/// Own processes holding `/dev/video*` open, as `(pid, device)`, except `PipeWire`'s own.
#[must_use]
pub fn video_holders(proc_root: &Path, uid: u32) -> Vec<(u32, String)> {
    let mut holders = Vec::new();
    for pid in own_pids(proc_root, uid) {
        let exe = std::fs::read_link(proc_root.join(pid.to_string()).join("exe")).ok();
        let binary = exe
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str());
        if binary.is_some_and(|b| V4L2_SKIP.contains(&b)) {
            continue;
        }
        let mut devices: Vec<String> = fd_links(proc_root, pid)
            .into_iter()
            .filter(|link| link.starts_with("/dev/video"))
            .collect();
        devices.sort_unstable();
        devices.dedup();
        holders.extend(devices.into_iter().map(|device| (pid, device)));
    }
    holders
}

fn app_of_use(sensor: &SensorUse, proc_root: &Path) -> (AppRef, Option<u32>) {
    if let Some(id) = &sensor.portal_app_id {
        // A Flatpak client's pid is namespaced: never resolve it.
        let name = display_name(&default_data_dirs(), id).unwrap_or_else(|| id.clone());
        let app = AppRef {
            kind: AppKind::Flatpak,
            id: id.clone(),
            name,
            exe: None,
            unit: None,
            package: None,
        };
        return (app, None);
    }
    let mut app = sensor
        .pid
        .map_or_else(AppRef::unknown, |pid| app_of_pid(proc_root, pid));
    if app.kind == AppKind::Unknown {
        if let Some(name) = sensor.name.as_deref().or(sensor.binary.as_deref()) {
            app.name = bound_text(name);
        }
    }
    (app, sensor.pid)
}

/// Items for the `PipeWire` uses and the `v4l2` holders; `since` is the first time a key was seen.
fn build_items(
    uses: &[SensorUse],
    holders: &[(u32, String)],
    proc_root: &Path,
    seen: &mut HashMap<String, SystemTime>,
    now: SystemTime,
) -> Vec<SensorItem> {
    let mut items = Vec::new();
    let mut since = |key: &str| rfc3339(*seen.entry(key.to_owned()).or_insert(now));
    for sensor in uses {
        let key = format!("pw:{}", sensor.node);
        let (app, pid) = app_of_use(sensor, proc_root);
        items.push(SensorItem {
            since: since(&key),
            key,
            kind: sensor.kind,
            app,
            pid,
            via: if sensor.kind == SensorKind::Screen {
                SensorVia::Portal
            } else {
                SensorVia::Pipewire
            },
        });
    }
    for (pid, device) in holders {
        let key = format!("v4l2:{pid}:{}", bound_text(device));
        items.push(SensorItem {
            since: since(&key),
            key,
            kind: SensorKind::Camera,
            app: app_of_pid(proc_root, *pid),
            pid: Some(*pid),
            via: SensorVia::V4l2,
        });
    }
    items.truncate(MAX_ITEMS);
    seen.retain(|key, _| items.iter().any(|item| &item.key == key));
    items
}

/// One read of the graph with `pw-dump`, for the offline command line.
///
/// # Errors
/// `pw-dump` missing, failing, too slow, or printing something that is not a JSON array.
pub fn collect_sensors_once() -> Result<Vec<SensorItem>, SourceError> {
    let proc_root = Path::new("/proc");
    let spec = ChildSpec {
        argv: &[PW_DUMP],
        stdout_cap: MAX_ARRAY_BYTES,
        deadline: ONCE_DEADLINE,
    };
    let output = run_child_output(&spec, &AtomicBool::new(false)).map_err(|e| match e {
        ChildError::Missing => SourceError("pw-dump is not installed".to_owned()),
        other => SourceError(format!("pw-dump failed: {other}")),
    })?;
    if output.code != Some(0) {
        return Err(SourceError("pw-dump failed: non-zero exit".to_owned()));
    }
    let objects: Vec<Value> = serde_json::from_slice(&output.stdout).map_err(|_| {
        SourceError("pw-dump printed something that is not a JSON array".to_owned())
    })?;
    let mut graph = Graph::default();
    graph.apply(&objects);
    let holders = video_holders(proc_root, rustix::process::getuid().as_raw());
    Ok(build_items(
        &graph.uses(),
        &holders,
        proc_root,
        &mut HashMap::new(),
        SystemTime::now(),
    ))
}

struct Params {
    argv: Vec<String>,
    proc_root: PathBuf,
    uid: u32,
    v4l2_scan: bool,
    v4l2_every: Duration,
    missing_retry: Duration,
    first_array: Duration,
}

pub struct SensorsSource;

impl Source for SensorsSource {
    fn area(&self) -> Area {
        Area::Sensors
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        let params = Params {
            argv: vec![PW_DUMP.to_owned(), "--monitor".to_owned()],
            proc_root: PathBuf::from("/proc"),
            uid: rustix::process::getuid().as_raw(),
            v4l2_scan: ctx.config.sensors.v4l2_scan,
            v4l2_every: V4L2_EVERY,
            missing_retry: MISSING_RETRY,
            first_array: FIRST_ARRAY,
        };
        thread::spawn(move || run(&ctx.publisher, &ctx.shutdown, &params))
    }
}

fn sleep_unless_stopped(total: Duration, shutdown: &AtomicBool) {
    let end = Instant::now() + total;
    while !shutdown.load(Ordering::Acquire) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        thread::sleep(left.min(SLEEP_SLICE));
    }
}

fn run(publisher: &Publisher, shutdown: &AtomicBool, params: &Params) {
    let mut attempt = 0u32;
    let mut seen = HashMap::new();
    while !shutdown.load(Ordering::Acquire) {
        match watch(publisher, shutdown, params, &mut seen, &mut attempt) {
            Ok(()) => {}
            Err(ChildError::Missing) => {
                publisher.unavailable(Area::Sensors, "pw-dump is not installed");
                sleep_unless_stopped(params.missing_retry, shutdown);
            }
            Err(ChildError::TimedOut) => {
                publisher.unavailable(Area::Sensors, "pw-dump gave no data");
                sleep_unless_stopped(restart_delay(attempt), shutdown);
                attempt = attempt.saturating_add(1);
            }
            Err(_) => {
                publisher.unavailable(Area::Sensors, "pw-dump stopped");
                sleep_unless_stopped(restart_delay(attempt), shutdown);
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

fn ends_with_bracket(buffer: &[u8]) -> bool {
    buffer
        .iter()
        .rev()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b']')
}

/// One `pw-dump --monitor` child, until it fails or `shutdown` is set.
fn watch(
    publisher: &Publisher,
    shutdown: &AtomicBool,
    params: &Params,
    seen: &mut HashMap<String, SystemTime>,
    attempt: &mut u32,
) -> Result<(), ChildError> {
    let argv: Vec<&str> = params.argv.iter().map(String::as_str).collect();
    let mut child = StreamChild::spawn(&argv)?;
    let mut graph = Graph::default();
    let mut buffer = Vec::new();
    let mut holders: Vec<(u32, String)> = Vec::new();
    let mut scanned = Instant::now();
    let mut scan_pending = params.v4l2_scan;
    let mut announced = false;
    let started = Instant::now();
    while !shutdown.load(Ordering::Acquire) {
        if !announced && started.elapsed() >= params.first_array {
            child.stop();
            return Err(ChildError::TimedOut);
        }
        let wait = POLL.min(params.v4l2_every);
        let got = child.read(&mut buffer, wait)?;
        let mut changed = false;
        // Only a buffer that ends an array can hold a complete one: skips rescans of a big partial.
        if got > 0 && ends_with_bracket(&buffer) {
            for array in parse_stream(&mut buffer) {
                graph.apply(&array);
                changed = true;
                announced = true;
                *attempt = 0;
            }
        }
        if buffer.len() > MAX_ARRAY_BYTES {
            return Err(ChildError::TooLarge);
        }
        if params.v4l2_scan && (scan_pending || scanned.elapsed() >= params.v4l2_every) {
            scan_pending = false;
            scanned = Instant::now();
            let found = video_holders(&params.proc_root, params.uid);
            if found != holders {
                holders = found;
                changed = true;
            }
        }
        if changed && announced {
            let items = build_items(
                &graph.uses(),
                &holders,
                &params.proc_root,
                seen,
                SystemTime::now(),
            );
            publisher.publish(&items);
        }
    }
    child.stop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::*;
    use crate::broker::Command;
    use crate::testutil::TempDir;

    fn fixture(name: &str) -> String {
        format!(
            "{}/../calisto-core/tests/data/{name}",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    fn params(argv: &[&str], proc_root: &Path) -> Params {
        Params {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            proc_root: proc_root.to_owned(),
            uid: rustix::process::getuid().as_raw(),
            v4l2_scan: false,
            v4l2_every: Duration::from_millis(50),
            missing_retry: Duration::from_millis(20),
            first_array: Duration::from_millis(300),
        }
    }

    fn run_in_thread(params: Params) -> (mpsc::Receiver<Command>, Arc<AtomicBool>, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel();
        let shutdown = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn({
            let shutdown = Arc::clone(&shutdown);
            move || run(&Publisher::new(tx), &shutdown, &params)
        });
        (rx, shutdown, handle)
    }

    #[test]
    fn a_missing_pw_dump_makes_the_area_unavailable() {
        let tmp = TempDir::new("sensors-missing");
        let (rx, shutdown, handle) =
            run_in_thread(params(&["/nonexistent/calisto-pw-dump"], tmp.path()));
        let Ok(Command::Unavailable { area, reason }) = rx.recv_timeout(Duration::from_secs(5))
        else {
            panic!("expected unavailable");
        };
        assert_eq!(area, Area::Sensors);
        assert_eq!(reason, "pw-dump is not installed");
        shutdown.store(true, Ordering::Release);
        handle.join().unwrap();
    }

    #[test]
    fn a_dump_publishes_its_uses_then_the_area_is_unavailable_when_the_child_ends() {
        let tmp = TempDir::new("sensors-dump");
        let path = fixture("pw-dump-microphone.json");
        let (rx, shutdown, handle) = run_in_thread(params(&["cat", &path], tmp.path()));
        let Ok(Command::Publish { area, entries }) = rx.recv_timeout(Duration::from_secs(5)) else {
            panic!("expected a publish");
        };
        assert_eq!(area, Area::Sensors);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, "pw:50");
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Command::Unavailable { .. })
        ));
        shutdown.store(true, Ordering::Release);
        handle.join().unwrap();
    }

    #[test]
    fn a_pw_dump_that_prints_nothing_makes_the_area_unavailable() {
        let tmp = TempDir::new("sensors-silent");
        let (rx, shutdown, handle) = run_in_thread(params(&["sleep", "30"], tmp.path()));
        let Ok(Command::Unavailable { area, reason }) = rx.recv_timeout(Duration::from_secs(5))
        else {
            panic!("expected unavailable");
        };
        assert_eq!(area, Area::Sensors);
        assert_eq!(reason, "pw-dump gave no data");
        shutdown.store(true, Ordering::Release);
        handle.join().unwrap();
    }

    #[test]
    fn the_restart_delay_doubles_to_thirty_seconds() {
        let seconds: Vec<u64> = (0..8).map(|n| restart_delay(n).as_secs()).collect();
        assert_eq!(seconds, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(restart_delay(u32::MAX).as_secs(), 30);
    }

    #[test]
    fn video_holders_reads_a_fake_proc_tree() {
        let tmp = TempDir::new("sensors-v4l2");
        let root = tmp.path();
        let process = |pid: u32, exe: &str, fds: &[&str]| {
            let dir = root.join(pid.to_string());
            std::fs::create_dir_all(dir.join("fd")).unwrap();
            symlink(exe, dir.join("exe")).unwrap();
            for (n, target) in fds.iter().enumerate() {
                symlink(target, dir.join("fd").join(n.to_string())).unwrap();
            }
        };
        process(
            10,
            "/usr/bin/meeting",
            &["/dev/video0", "/dev/video0", "/dev/null"],
        );
        process(11, "/usr/bin/pipewire", &["/dev/video0"]);
        process(12, "/usr/bin/wireplumber", &["/dev/video0"]);
        process(13, "/usr/bin/editor", &["/dev/null"]);
        let uid = rustix::process::getuid().as_raw();
        assert_eq!(video_holders(root, uid), [(10, "/dev/video0".to_owned())]);
        assert!(video_holders(root, uid.wrapping_add(1)).is_empty());
    }

    #[test]
    fn uses_become_items_with_a_stable_since() {
        let tmp = TempDir::new("sensors-items");
        let uses = vec![
            SensorUse {
                kind: SensorKind::Microphone,
                node: 50,
                portal_app_id: Some("com.example.Chat".to_owned()),
                pid: Some(209),
                binary: None,
                name: None,
            },
            SensorUse {
                kind: SensorKind::Screen,
                node: 52,
                portal_app_id: None,
                pid: Some(999_999),
                binary: Some("sharer".to_owned()),
                name: Some("Share".to_owned()),
            },
        ];
        let mut seen = HashMap::new();
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let first = build_items(&uses, &[], tmp.path(), &mut seen, start);
        assert_eq!(first[0].key, "pw:50");
        assert_eq!(first[0].app.kind, AppKind::Flatpak);
        assert_eq!(first[0].app.id, "com.example.Chat");
        assert_eq!(first[0].pid, None);
        assert_eq!(first[0].via, SensorVia::Pipewire);
        assert_eq!(first[1].via, SensorVia::Portal);
        assert_eq!(first[1].app.kind, AppKind::Unknown);
        assert_eq!(first[1].app.name, "Share");
        let later = build_items(
            &uses,
            &[],
            tmp.path(),
            &mut seen,
            start + Duration::from_secs(60),
        );
        assert_eq!(later[0].since, first[0].since);
        build_items(&[], &[], tmp.path(), &mut seen, start);
        assert!(seen.is_empty());
    }
}
