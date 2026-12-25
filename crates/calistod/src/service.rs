//! The service loop's state: stores, caches, memory and subscribers. One thread owns all of it.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use calisto_core::net::{Dest, Limits, Memory, NameCache, RawEvent};
use calisto_core::{AreaStore, Replaced, exposure, identity, to_entries};
use calisto_proto::{
    AppKind, AppRef, Area, AreaState, Attribution, DestinationItem, Hello, ListenerItem, MAX_ITEMS,
    MAX_MESSAGE_BYTES, Message, Mode, NetDetail, Proto, bound_text, encode_message,
};
use serde_json::Value;

use crate::cgroups::CgroupMap;
use crate::exes::ExeCache;
use crate::loader::Kernel;
use crate::socket::{Command, Line, Queue, VERSION};

const NAME_CACHE: usize = 16_384;
const PUBLISH_EVERY: Duration = Duration::from_millis(500);
const LISTENERS_EVERY: Duration = Duration::from_secs(5);
const HOUSEKEEPING_EVERY: Duration = Duration::from_secs(60);
const LOOPBACK_EVERY: Duration = Duration::from_secs(1);
const GET_WAIT: Duration = Duration::from_secs(2);
const TCP_LISTEN: u8 = 10;
const UDP_UNCONNECTED: u8 = 7;
const MAX_CGROUP_APPS: usize = 4096;
/// How long an event waits for its cgroup path or an exact executable before it is settled.
const DEFER_FOR: Duration = Duration::from_secs(3);
const MAX_DEFERRED: usize = 512;
/// Where connections go whose executable could not be named exactly.
const UNRESOLVED_KEY: &str = "exe:unresolved";
const MAX_PROC_CGROUP_BYTES: u64 = 4096;

/// What the service needs from outside, so tests can replace each piece.
pub struct Paths {
    pub cgroup_root: PathBuf,
    pub proc_root: PathBuf,
}

/// The application's data that rides on its destination items.
#[derive(Clone)]
struct AppInfo {
    unit: Option<String>,
    exe: Option<String>,
    exact: bool,
}

struct Subscriber {
    id: u64,
    areas: Vec<Area>,
    app: Option<String>,
    queue: Queue,
}

struct Pending {
    area: Area,
    app: Option<String>,
    deadline: Instant,
    reply: Sender<Message>,
}

pub struct Service {
    kernel: Option<Box<dyn Kernel>>,
    mode: Mode,
    destinations: AreaStore,
    listeners: AreaStore,
    memory: Memory,
    names: NameCache,
    cgroups: CgroupMap,
    exes: ExeCache,
    apps: HashMap<String, AppInfo>,
    cgroup_app: HashMap<u64, String>,
    deferred: Vec<(RawEvent, Instant)>,
    unresolved: u64,
    proc_root: PathBuf,
    subscribers: Vec<Subscriber>,
    pending: Vec<Pending>,
    dirty: bool,
    last_publish: Option<Instant>,
    last_listeners: Option<Instant>,
    last_housekeeping: Option<Instant>,
    last_loopback: Option<Instant>,
}

fn status_message(store: &AreaStore, area: Area) -> Message {
    match store.snapshot() {
        Message::Error(error) => Message::Unavailable {
            area,
            revision: store.revision(),
            reason: error.message,
        },
        snapshot => snapshot,
    }
}

impl Service {
    /// `kernel` is `Err(reason)` when nothing could be loaded; `disabled` is the kill switch.
    #[must_use]
    pub fn new(
        kernel: Result<Box<dyn Kernel>, String>,
        disabled: bool,
        release: &str,
        paths: &Paths,
    ) -> Self {
        let mut destinations = AreaStore::new(Area::Destinations);
        let mut listeners = AreaStore::new(Area::Listeners);
        let mut mode = Mode::Observe;
        let mut kernel = kernel;
        if disabled {
            mode = Mode::Disabled;
            destinations.set_disabled();
            listeners.set_disabled();
            kernel = Err(String::new());
        }
        let kernel = match kernel {
            Ok(kernel) => {
                if !kernel.attached().contains(&"tcp_connect") {
                    destinations.set_unavailable(&format!(
                        "tcp_connect is not attached on kernel {release}; attached: {}",
                        kernel.attached().join(", ")
                    ));
                }
                Some(kernel)
            }
            Err(reason) => {
                if !disabled {
                    destinations.set_unavailable(&reason);
                    listeners.set_unavailable(&reason);
                }
                None
            }
        };
        let mut service = Service {
            kernel,
            mode,
            destinations,
            listeners,
            memory: Memory::new(Limits::default()),
            names: NameCache::new(NAME_CACHE),
            cgroups: CgroupMap::new(&paths.cgroup_root),
            exes: ExeCache::new(),
            apps: HashMap::new(),
            cgroup_app: HashMap::new(),
            deferred: Vec::new(),
            unresolved: 0,
            proc_root: paths.proc_root.clone(),
            subscribers: Vec::new(),
            pending: Vec::new(),
            dirty: true,
            last_publish: None,
            last_listeners: None,
            last_housekeeping: None,
            last_loopback: None,
        };
        service.refresh_detail();
        service
    }

    fn store(&self, area: Area) -> Option<&AreaStore> {
        match area {
            Area::Destinations => Some(&self.destinations),
            Area::Listeners => Some(&self.listeners),
            _ => None,
        }
    }

    fn refresh_detail(&mut self) {
        let Some(kernel) = self.kernel.as_mut() else {
            return;
        };
        let detail = NetDetail {
            dropped: kernel.dropped() + self.unresolved,
            programs: kernel.attached().iter().map(|s| (*s).to_owned()).collect(),
        };
        self.destinations.set_detail(Some(&detail.to_detail()));
    }

    fn hello(&self) -> Hello {
        Hello {
            service: "calistod".to_owned(),
            calisto_version: env!("CARGO_PKG_VERSION").to_owned(),
            supported_versions: vec![VERSION],
            mode: self.mode,
            areas: [Area::Destinations, Area::Listeners]
                .into_iter()
                .filter_map(|area| Some((area, self.store(area)?.status())))
                .collect::<BTreeMap<_, _>>(),
            actions: Vec::new(),
        }
    }

    pub fn add_names(&mut self, pairs: Vec<(std::net::IpAddr, String)>) {
        for (address, name) in pairs {
            self.names.insert(address, &name);
        }
    }

    pub fn handle(&mut self, command: Command, now: Instant) {
        match command {
            Command::Hello { reply } => {
                let _ = reply.send(Message::Hello(self.hello()));
            }
            Command::Get { area, app, reply } => {
                let Some(store) = self.store(area) else {
                    return;
                };
                if store.state() == AreaState::Starting {
                    self.pending.push(Pending {
                        area,
                        app,
                        deadline: now + GET_WAIT,
                        reply,
                    });
                } else {
                    let _ = reply.send(self.snapshot(area, app.as_deref()));
                }
            }
            Command::Subscribe {
                id,
                areas,
                app,
                queue,
            } => {
                for area in &areas {
                    let message = self.status(*area, app.as_deref());
                    let line: Line = Arc::new(encode_message(VERSION, &message));
                    if !queue.try_send(line) {
                        return;
                    }
                }
                self.subscribers.push(Subscriber {
                    id,
                    areas,
                    app,
                    queue,
                });
            }
            Command::Drop(id) => self.subscribers.retain(|s| s.id != id),
        }
    }

    /// Items of `destinations` with the application's unit and executable filled in.
    fn destination_items(&self, app: Option<&str>) -> Vec<DestinationItem> {
        let mut items = self.memory.destinations(app);
        for item in &mut items {
            if let Some(info) = self.apps.get(&item.app) {
                item.unit.clone_from(&info.unit);
                item.exe.clone_from(&info.exe);
                item.exe_exact = info.exact;
            }
        }
        items
    }

    /// A `get` answer; with `app` on `destinations` it is built from memory, never cut at 2048.
    fn snapshot(&self, area: Area, app: Option<&str>) -> Message {
        let Some(store) = self.store(area) else {
            return Message::Error(calisto_proto::ProtocolError::new(
                calisto_proto::ErrorCode::UnknownArea,
                "area not served",
            ));
        };
        match (area, app) {
            (Area::Destinations, Some(app)) if store.state() == AreaState::Ready => {
                self.filtered(store.revision(), app)
            }
            _ => store.snapshot(),
        }
    }

    fn status(&self, area: Area, app: Option<&str>) -> Message {
        match (self.store(area), area, app) {
            (Some(store), Area::Destinations, Some(app)) if store.state() == AreaState::Ready => {
                self.filtered(store.revision(), app)
            }
            (Some(store), _, _) => status_message(store, area),
            (None, _, _) => Message::Unavailable {
                area,
                revision: 0,
                reason: "area not served".to_owned(),
            },
        }
    }

    fn filtered(&self, revision: u64, app: &str) -> Message {
        let mut items: Vec<Value> = self
            .destination_items(Some(app))
            .iter()
            .filter_map(|item| serde_json::to_value(item).ok())
            .collect();
        let mut truncated = false;
        while serde_json::to_vec(&items).map_or(0, |v| v.len()) + 512 > MAX_MESSAGE_BYTES {
            items.pop();
            truncated = true;
        }
        Message::Snapshot {
            area: Area::Destinations,
            revision,
            truncated,
            items,
        }
    }

    fn broadcast(&mut self, area: Area, message: &Message) {
        let general: Line = Arc::new(encode_message(VERSION, message));
        let filtered_needed = area == Area::Destinations
            && self
                .subscribers
                .iter()
                .any(|s| s.app.is_some() && s.areas.contains(&area));
        let revision = self.store(area).map_or(0, AreaStore::revision);
        let ready = self
            .store(area)
            .is_some_and(|s| s.state() == AreaState::Ready);
        let mut per_app: HashMap<String, Line> = HashMap::new();
        if filtered_needed && ready {
            for sub in self.subscribers.iter().filter(|s| s.areas.contains(&area)) {
                if let Some(app) = &sub.app {
                    per_app.entry(app.clone()).or_insert_with(|| {
                        Arc::new(encode_message(VERSION, &self.filtered(revision, app)))
                    });
                }
            }
        }
        self.subscribers.retain(|sub| {
            if !sub.areas.contains(&area) {
                return true;
            }
            let line = match (&sub.app, ready) {
                (Some(app), true) => per_app
                    .get(app)
                    .cloned()
                    .unwrap_or_else(|| Arc::clone(&general)),
                _ => Arc::clone(&general),
            };
            // A full or closed queue drops the subscriber: it reconnects and resynchronises.
            sub.queue.try_send(line)
        });
    }

    fn publish(&mut self, area: Area, entries: Vec<(String, Value)>) {
        let store = match area {
            Area::Destinations => &mut self.destinations,
            _ => &mut self.listeners,
        };
        let message = match store.replace(entries) {
            Replaced::Unchanged => return,
            Replaced::Fresh => store.snapshot(),
            Replaced::Changes(changes) => {
                let changes = Message::Changes {
                    area,
                    revision: store.revision(),
                    changes,
                };
                if encode_message(VERSION, &changes).len() > MAX_MESSAGE_BYTES {
                    store.snapshot()
                } else {
                    changes
                }
            }
        };
        self.broadcast(area, &message);
    }

    fn resolve_pending(&mut self, now: Instant) {
        let waits = std::mem::take(&mut self.pending);
        for wait in waits {
            let state = self.store(wait.area).map(AreaStore::state);
            if state == Some(AreaState::Starting) && wait.deadline > now {
                self.pending.push(wait);
            } else {
                let _ = wait
                    .reply
                    .send(self.snapshot(wait.area, wait.app.as_deref()));
            }
        }
    }

    /// Records one event; `true` asks for a retry because the cgroup path or the exact executable
    /// is not known yet. An `exe:` identity is never built from a walked path: it can be forged.
    fn on_event(&mut self, event: &RawEvent, first_seen: Instant, now: Instant, unix: u64) -> bool {
        let Some(kernel) = self.kernel.as_mut() else {
            return false;
        };
        let cgroup = self.cgroups.path_of(event.cgroup, now).map(str::to_owned);
        let walked = event.walked_path();
        let exe = self
            .exes
            .resolve(kernel.as_mut(), event.tgid, event.exe_ino, walked, now);
        let cgroup_text = cgroup.as_deref().unwrap_or("");
        let who = identity::identify(cgroup_text, exe.as_ref().map(|(p, _)| p.as_str()));
        if who.kind == AppKind::Unknown {
            self.unresolved += 1;
            return false;
        }
        let settled = now.duration_since(first_seen) >= DEFER_FOR;
        let inexact = exe.as_ref().is_some_and(|(_, exact)| !*exact);
        // A walked path can be forged, so it never names an application: once the wait is over the
        // connection goes to one bucket that no real (absolute) path can equal.
        let unresolved = who.kind == AppKind::Exe && inexact;
        if unresolved && !settled {
            return true;
        }
        if cgroup.is_none() && !settled {
            return true;
        }
        let key = if unresolved {
            UNRESOLVED_KEY.to_owned()
        } else {
            who.key(cgroup_text)
        };
        self.apps.insert(
            key.clone(),
            AppInfo {
                unit: who.unit.clone(),
                exe: exe.as_ref().filter(|_| !unresolved).map(|(p, _)| p.clone()),
                exact: !unresolved && exe.as_ref().is_none_or(|(_, exact)| *exact),
            },
        );
        if self.cgroup_app.len() < MAX_CGROUP_APPS {
            self.cgroup_app.insert(event.cgroup, key.clone());
        }
        let dest = Dest {
            name: self.names.get(event.addr).map(str::to_owned),
            port: event.port,
            proto: event.proto,
        };
        self.memory.record(&key, &dest, event.addr, unix);
        self.dirty = true;
        false
    }

    fn collect_loopback(&mut self, now: Instant) {
        let Some(kernel) = self.kernel.as_mut() else {
            return;
        };
        for (cgroup, count) in kernel.loopback() {
            let key = match self.cgroup_app.get(&cgroup) {
                Some(key) => Some(key.clone()),
                None => self.cgroups.path_of(cgroup, now).and_then(|path| {
                    let who = identity::identify(path, None);
                    (who.kind != AppKind::Unknown && who.kind != AppKind::Exe)
                        .then(|| who.key(path))
                }),
            };
            if let Some(key) = key {
                self.memory.counted_loopback(&key, count);
                self.dirty = true;
            }
        }
    }

    fn collect_listeners(&mut self, now: Instant) {
        let Some(kernel) = self.kernel.as_mut() else {
            return;
        };
        self.exes.refresh_if_due(kernel.as_mut(), now);
        let socks = match kernel.socks() {
            Ok(socks) => socks,
            Err(e) => {
                let changed = self
                    .listeners
                    .set_unavailable(&format!("socket iterator failed: {e}"));
                if changed {
                    let message = status_message(&self.listeners, Area::Listeners);
                    self.broadcast(Area::Listeners, &message);
                }
                return;
            }
        };
        let mut items: BTreeMap<String, ListenerItem> = BTreeMap::new();
        for sock in socks {
            let listening = match sock.proto {
                Proto::Tcp => sock.state == TCP_LISTEN,
                Proto::Udp => sock.state == UDP_UNCONNECTED,
            };
            if !listening {
                continue;
            }
            let proto = match sock.proto {
                Proto::Tcp => "tcp",
                Proto::Udp => "udp",
            };
            let key = format!("{proto}:{}:{}", sock.addr, sock.port);
            if items.contains_key(&key) {
                continue;
            }
            let app = self.listener_app(sock.tgid);
            items.insert(
                key.clone(),
                ListenerItem {
                    key,
                    proto: sock.proto,
                    address: bound_text(&sock.addr.to_string()),
                    port: sock.port,
                    exposure: exposure(sock.addr),
                    app: Some(app),
                    pid: Some(sock.tgid),
                    attribution: Attribution::Full,
                },
            );
        }
        let items: Vec<ListenerItem> = items.into_values().take(MAX_ITEMS).collect();
        self.publish(Area::Listeners, to_entries(&items));
    }

    fn listener_app(&self, tgid: u32) -> AppRef {
        let cgroup = read_proc_cgroup(&self.proc_root, tgid).unwrap_or_default();
        let exe = self.exes.path_of(tgid).map(str::to_owned);
        let who = identity::identify(&cgroup, exe.as_deref());
        let name = match who.kind {
            AppKind::Exe => who.id.rsplit('/').next().unwrap_or(&who.id).to_owned(),
            _ => who.id.clone(),
        };
        AppRef {
            kind: who.kind,
            id: who.id,
            name,
            exe,
            unit: who.unit,
            package: None,
        }
    }

    fn housekeeping(&mut self, unix: u64) {
        if self.memory.expire(unix) > 0 {
            self.dirty = true;
        }
        let live: std::collections::HashSet<String> =
            self.memory.apps().into_iter().map(|a| a.key).collect();
        self.apps.retain(|key, _| live.contains(key));
        self.cgroup_app.retain(|_, key| live.contains(key));
    }

    fn due(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
        if last.is_none_or(|at| now.saturating_duration_since(at) >= every) {
            *last = Some(now);
            true
        } else {
            false
        }
    }

    /// One pass of the loop: events, loopback counts, publishes, waiting `get`s.
    pub fn tick(&mut self, now: Instant, unix: u64) {
        let events = self.kernel.as_mut().map(|k| k.events()).unwrap_or_default();
        let mut batch = std::mem::take(&mut self.deferred);
        batch.extend(events.into_iter().map(|event| (event, now)));
        for (event, first_seen) in batch {
            if self.on_event(&event, first_seen, now, unix) {
                if self.deferred.len() < MAX_DEFERRED {
                    self.deferred.push((event, first_seen));
                } else {
                    self.unresolved += 1;
                }
            }
        }
        if Self::due(&mut self.last_loopback, now, LOOPBACK_EVERY) {
            self.collect_loopback(now);
        }
        if Self::due(&mut self.last_housekeeping, now, HOUSEKEEPING_EVERY) {
            self.housekeeping(unix);
        }
        if self.kernel.is_some()
            && self.destinations.state() != AreaState::Unavailable
            && self.dirty
            && Self::due(&mut self.last_publish, now, PUBLISH_EVERY)
        {
            self.dirty = false;
            self.refresh_detail();
            let items = self.destination_items(None);
            let items: Vec<DestinationItem> = items.into_iter().take(MAX_ITEMS).collect();
            self.publish(Area::Destinations, to_entries(&items));
        }
        if self.kernel.is_some()
            && self.listeners.state() != AreaState::Unavailable
            && Self::due(&mut self.last_listeners, now, LISTENERS_EVERY)
        {
            self.collect_listeners(now);
        }
        self.resolve_pending(now);
    }
}

fn read_proc_cgroup(proc_root: &std::path::Path, tgid: u32) -> Option<String> {
    let mut text = String::new();
    File::open(proc_root.join(tgid.to_string()).join("cgroup"))
        .ok()?
        .take(MAX_PROC_CGROUP_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::mpsc;

    use calisto_core::net::SockRecord;
    use calisto_proto::ErrorCode;

    use super::*;
    use crate::loader::FakeKernel;
    use crate::testutil::TempDir;

    fn paths(tmp: &TempDir) -> Paths {
        Paths {
            cgroup_root: tmp.path().join("cgroup"),
            proc_root: tmp.path().join("proc"),
        }
    }

    fn get(service: &mut Service, area: Area, app: Option<&str>, now: Instant) -> Message {
        let (reply, wait) = mpsc::channel();
        service.handle(
            Command::Get {
                area,
                app: app.map(str::to_owned),
                reply,
            },
            now,
        );
        service.tick(now, 1_000);
        wait.try_recv().expect("answered")
    }

    fn hello(service: &mut Service) -> Hello {
        let (reply, wait) = mpsc::channel();
        service.handle(Command::Hello { reply }, Instant::now());
        match wait.try_recv().unwrap() {
            Message::Hello(h) => h,
            other => panic!("{other:?}"),
        }
    }

    fn event(tgid: u32, cgroup: u64, path: &[&str], addr: &str) -> RawEvent {
        RawEvent {
            ts: 1,
            cgroup,
            tgid,
            uid: 1000,
            addr: addr.parse().unwrap(),
            port: 443,
            proto: Proto::Tcp,
            exe_ino: 55,
            path: path.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn listening(tgid: u32) -> SockRecord {
        SockRecord {
            tgid,
            uid: 0,
            addr: "0.0.0.0".parse().unwrap(),
            port: 22,
            proto: Proto::Tcp,
            state: TCP_LISTEN,
        }
    }

    #[test]
    fn a_missing_function_leaves_the_area_unavailable() {
        let tmp = TempDir::new("svc");
        let mut kernel = FakeKernel::default();
        kernel.sock_list = vec![listening(9)];
        let mut service = Service::new(Ok(Box::new(kernel)), false, "7.3.9", &paths(&tmp));
        let now = Instant::now();
        let message = get(&mut service, Area::Destinations, None, now);
        let Message::Error(error) = message else {
            panic!("{message:?}")
        };
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert!(error.message.contains("tcp_connect") && error.message.contains("7.3.9"));
        let message = get(&mut service, Area::Listeners, None, now);
        let Message::Snapshot { items, .. } = message else {
            panic!("listeners keep working: {message:?}")
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["attribution"], "full");
    }

    #[test]
    fn udp_alone_does_not_make_destinations_ready() {
        let tmp = TempDir::new("svc");
        let mut kernel = FakeKernel::default();
        kernel.attached_list = vec!["udp_sendmsg", "udpv6_sendmsg"];
        let mut service = Service::new(Ok(Box::new(kernel)), false, "7.3.9", &paths(&tmp));
        let message = get(&mut service, Area::Destinations, None, Instant::now());
        let Message::Error(error) = message else {
            panic!("{message:?}")
        };
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert!(error.message.contains("tcp_connect"));
    }

    #[test]
    fn without_kernel_programs_both_areas_are_unavailable() {
        let tmp = TempDir::new("svc");
        let mut service = Service::new(
            Err("built without the kernel programs".into()),
            false,
            "7.3.9",
            &paths(&tmp),
        );
        let h = hello(&mut service);
        assert_eq!(h.mode, Mode::Observe);
        for area in [Area::Destinations, Area::Listeners] {
            let status = &h.areas[&area];
            assert_eq!(status.state, AreaState::Unavailable);
            assert_eq!(
                status.reason.as_deref(),
                Some("built without the kernel programs")
            );
        }
    }

    #[test]
    fn the_kill_switch_attaches_nothing_and_answers_disabled() {
        let tmp = TempDir::new("svc");
        let mut kernel = FakeKernel::default();
        kernel.attached_list = vec!["tcp_connect"];
        // A kernel handed to a disabled service is dropped unused.
        let mut service = Service::new(Ok(Box::new(kernel)), true, "7.3.9", &paths(&tmp));
        let h = hello(&mut service);
        assert_eq!(h.mode, Mode::Disabled);
        assert!(h.areas.values().all(|s| s.state == AreaState::Disabled));
    }

    #[test]
    fn an_event_with_an_unknown_cgroup_and_only_a_walked_path_is_not_attributed() {
        let tmp = TempDir::new("svc");
        let mut kernel = FakeKernel::default();
        kernel.attached_list = vec!["tcp_connect"];
        kernel.event_queue = vec![event(
            4,
            987_654,
            &["curl", "bin", "usr", "/"],
            "93.184.216.34",
        )];
        let mut service = Service::new(Ok(Box::new(kernel)), false, "7.3.9", &paths(&tmp));
        service.add_names(vec![(
            "93.184.216.34".parse::<IpAddr>().unwrap(),
            "example.com".into(),
        )]);
        let now = Instant::now();
        service.tick(now, 1_000);
        let Message::Snapshot { items, .. } = get(&mut service, Area::Destinations, None, now)
        else {
            panic!("not a snapshot")
        };
        assert!(items.is_empty(), "the event waits for an exact path");
        service.tick(now + DEFER_FOR, 2_000);
        let Message::Snapshot { items, .. } =
            get(&mut service, Area::Destinations, None, now + DEFER_FOR)
        else {
            panic!("not a snapshot")
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["app"], "exe:unresolved");
        assert_eq!(items[0]["exe_exact"], false);
        assert!(items[0].get("exe").is_none_or(serde_json::Value::is_null));
    }

    #[test]
    fn the_app_filter_keeps_only_that_application() {
        let tmp = TempDir::new("svc");
        let mut kernel = FakeKernel::default();
        kernel.attached_list = vec!["tcp_connect"];
        kernel.event_queue = vec![
            event(4, 1, &["curl", "bin", "usr", "/"], "93.184.216.34"),
            event(5, 1, &["wget", "bin", "usr", "/"], "93.184.216.35"),
        ];
        kernel.task_list = vec![
            calisto_core::net::TaskRecord {
                tgid: 4,
                exe_ino: 55,
                path: "/usr/bin/curl".into(),
            },
            calisto_core::net::TaskRecord {
                tgid: 5,
                exe_ino: 55,
                path: "/usr/bin/wget".into(),
            },
        ];
        let mut service = Service::new(Ok(Box::new(kernel)), false, "7.3.9", &paths(&tmp));
        let now = Instant::now();
        service.tick(now, 1_000);
        let now = now + DEFER_FOR;
        service.tick(now, 1_000);
        let Message::Snapshot { items, .. } = get(&mut service, Area::Destinations, None, now)
        else {
            panic!()
        };
        assert_eq!(items.len(), 2);
        let Message::Snapshot { items, .. } = get(
            &mut service,
            Area::Destinations,
            Some("exe:/usr/bin/wget"),
            now,
        ) else {
            panic!()
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["app"], "exe:/usr/bin/wget");
    }

    #[test]
    fn a_subscriber_hears_changes_and_a_dropped_one_is_forgotten() {
        let tmp = TempDir::new("svc");
        let mut kernel = FakeKernel::default();
        kernel.attached_list = vec!["tcp_connect"];
        let mut service = Service::new(Ok(Box::new(kernel)), false, "7.3.9", &paths(&tmp));
        let (queue, lines) = Queue::channel(8);
        let now = Instant::now();
        service.handle(
            Command::Subscribe {
                id: 1,
                areas: vec![Area::Destinations],
                app: None,
                queue,
            },
            now,
        );
        assert!(lines.try_recv().is_some(), "the status comes first");
        service.tick(now, 1_000);
        assert!(lines.try_recv().is_some(), "the first publish reaches it");
        service.handle(Command::Drop(1), now);
        assert!(service.subscribers.is_empty());
    }
}
