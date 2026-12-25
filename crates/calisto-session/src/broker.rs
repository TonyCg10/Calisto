//! The broker: one thread that owns every area store and orders publish, subscribe and get.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use calisto_core::{AreaStore, Replaced, to_entries};
use calisto_proto::{
    ActionKind, Area, AreaState, Hello, Item, MAX_MESSAGE_BYTES, Message, Mode, PROTOCOL_VERSION,
    SUPPORTED_VERSIONS, encode_message,
};
use serde_json::Value;

/// How long `get` on a `starting` area waits for its first publish.
const GET_WAIT: Duration = Duration::from_secs(2);

/// One encoded message line, shared by every subscriber it goes to.
pub(crate) type Line = Arc<Vec<u8>>;

/// What a tap receives: an area, its state and all its current items (none unless `ready`).
pub type TapMessage = (Area, AreaState, Vec<Value>);

/// Messages a tap may have waiting; past this the broker drops it rather than wait.
const TAP_QUEUE: usize = 64;

pub(crate) enum Command {
    Publish {
        area: Area,
        entries: Vec<(String, Value)>,
    },
    Unavailable {
        area: Area,
        reason: String,
    },
    Detail {
        area: Area,
        detail: Option<String>,
    },
    Disabled {
        area: Area,
    },
    Hello {
        version: u32,
        reply: Sender<Message>,
    },
    Get {
        area: Area,
        reply: Sender<Message>,
    },
    Subscribe {
        id: u64,
        version: u32,
        areas: Vec<Area>,
        queue: SyncSender<Line>,
    },
    Drop(u64),
    Tap {
        queue: SyncSender<TapMessage>,
    },
    Count {
        reply: Sender<usize>,
    },
    Shutdown,
}

/// What a source holds: every call is queued to the broker and returns at once.
#[derive(Clone)]
pub struct Publisher {
    tx: Sender<Command>,
}

impl Publisher {
    pub(crate) fn new(tx: Sender<Command>) -> Self {
        Publisher { tx }
    }

    /// Replaces the whole state of the items' area; the broker computes the changes.
    pub fn publish<T: Item>(&self, items: &[T]) {
        let _ = self.tx.send(Command::Publish {
            area: T::AREA,
            entries: to_entries(items),
        });
    }

    pub fn unavailable(&self, area: Area, reason: &str) {
        let _ = self.tx.send(Command::Unavailable {
            area,
            reason: reason.to_owned(),
        });
    }

    pub fn detail(&self, area: Area, detail: Option<&str>) {
        let _ = self.tx.send(Command::Detail {
            area,
            detail: detail.map(str::to_owned),
        });
    }

    pub fn disabled(&self, area: Area) {
        let _ = self.tx.send(Command::Disabled { area });
    }

    /// A feed of every area's whole current list: the state of each area now, then one message
    /// after each change. A reader that falls 64 messages behind is dropped (one line on
    /// stderr) and its receiver disconnects; call `tap` again to resynchronise.
    #[must_use]
    pub fn tap(&self) -> Receiver<TapMessage> {
        let (queue, receiver) = mpsc::sync_channel(TAP_QUEUE);
        let _ = self.tx.send(Command::Tap { queue });
        receiver
    }
}

/// False when the tap is gone or too far behind; a slow one is reported once.
fn deliver(queue: &SyncSender<TapMessage>, message: TapMessage) -> bool {
    match queue.try_send(message) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            crate::log::warn("a tap fell behind and was dropped");
            false
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}

struct Subscriber {
    id: u64,
    version: u32,
    areas: Vec<Area>,
    queue: SyncSender<Line>,
}

struct PendingGet {
    area: Area,
    deadline: Instant,
    reply: Sender<Message>,
}

struct Broker {
    stores: BTreeMap<Area, AreaStore>,
    subscribers: Vec<Subscriber>,
    pending: Vec<PendingGet>,
    taps: Vec<SyncSender<TapMessage>>,
    /// Set when `hello` may offer actions to a version-2 peer: the kill switch to look at.
    manage: Option<PathBuf>,
}

pub(crate) fn run(rx: &Receiver<Command>, manage: Option<PathBuf>) {
    let mut broker = Broker {
        manage,
        stores: Area::ALL
            .into_iter()
            .map(|area| (area, AreaStore::new(area)))
            .collect(),
        subscribers: Vec::new(),
        pending: Vec::new(),
        taps: Vec::new(),
    };
    loop {
        broker.expire_pending(Instant::now());
        let command = match broker.next_deadline() {
            None => rx.recv().ok(),
            Some(deadline) => {
                match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    Ok(command) => Some(command),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => None,
                }
            }
        };
        match command {
            Some(Command::Shutdown) | None => break,
            Some(command) => broker.handle(command),
        }
    }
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

impl Broker {
    fn handle(&mut self, command: Command) {
        match command {
            Command::Publish { area, entries } => self.publish(area, entries),
            Command::Unavailable { area, reason } => {
                let changed = self.store(area).is_some_and(|s| s.set_unavailable(&reason));
                if changed {
                    self.announce(area);
                }
            }
            Command::Detail { area, detail } => {
                if let Some(store) = self.store(area) {
                    store.set_detail(detail.as_deref());
                }
            }
            Command::Disabled { area } => {
                if self.store(area).is_some_and(AreaStore::set_disabled) {
                    self.announce(area);
                }
            }
            Command::Hello { version, reply } => {
                let _ = reply.send(Message::Hello(self.hello(version)));
            }
            Command::Get { area, reply } => self.get(area, reply),
            Command::Subscribe {
                id,
                version,
                areas,
                queue,
            } => self.subscribe(id, version, areas, queue),
            Command::Tap { queue } => self.tap(queue),
            Command::Drop(id) => self.subscribers.retain(|s| s.id != id),
            Command::Count { reply } => {
                let _ = reply.send(self.subscribers.len());
            }
            Command::Shutdown => {}
        }
    }

    fn store(&mut self, area: Area) -> Option<&mut AreaStore> {
        self.stores.get_mut(&area)
    }

    /// A version-1 peer sees what version 1 always showed: no v2 area, no `actions`, mode `observe`.
    fn hello(&self, version: u32) -> Hello {
        // The kill switch turns Calisto off wherever it is: a peer sees `disabled`, not `manage`.
        let switched_off = self
            .manage
            .as_ref()
            .is_some_and(|path| std::fs::symlink_metadata(path).is_ok());
        let manage = self.manage.is_some() && version >= 2 && !switched_off;
        Hello {
            service: "calisto-session".to_owned(),
            calisto_version: env!("CARGO_PKG_VERSION").to_owned(),
            supported_versions: SUPPORTED_VERSIONS.to_vec(),
            mode: if switched_off && version >= 2 {
                Mode::Disabled
            } else if manage {
                Mode::Manage
            } else {
                Mode::Observe
            },
            areas: self
                .stores
                .iter()
                .filter(|(area, _)| area.min_version() <= version)
                .map(|(area, store)| (*area, store.status()))
                .collect(),
            actions: if manage {
                ActionKind::ALL.to_vec()
            } else {
                Vec::new()
            },
        }
    }

    fn publish(&mut self, area: Area, entries: Vec<(String, Value)>) {
        let Some(store) = self.stores.get_mut(&area) else {
            return;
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
                // Too big for one message: a fresh (cut) snapshot is the safe substitute.
                if encode_message(PROTOCOL_VERSION, &changes).len() > MAX_MESSAGE_BYTES {
                    store.snapshot()
                } else {
                    changes
                }
            }
        };
        self.broadcast(area, &message);
        self.feed_taps(area);
        self.resolve_pending(area);
    }

    /// A state change that is not a publish: subscribers hear `unavailable`, waiters get an answer.
    fn announce(&mut self, area: Area) {
        if let Some(store) = self.stores.get(&area) {
            let message = status_message(store, area);
            self.broadcast(area, &message);
        }
        self.feed_taps(area);
        self.resolve_pending(area);
    }

    fn tap_message(&self, area: Area) -> Option<TapMessage> {
        let store = self.stores.get(&area)?;
        Some((area, store.state(), store.items()))
    }

    fn feed_taps(&mut self, area: Area) {
        if self.taps.is_empty() {
            return;
        }
        let Some(message) = self.tap_message(area) else {
            return;
        };
        self.taps.retain(|queue| deliver(queue, message.clone()));
    }

    fn tap(&mut self, queue: SyncSender<TapMessage>) {
        for area in Area::ALL {
            if let Some(message) = self.tap_message(area) {
                if !deliver(&queue, message) {
                    return;
                }
            }
        }
        self.taps.push(queue);
    }

    fn broadcast(&mut self, area: Area, message: &Message) {
        // One encoding per protocol version that has a listener.
        let mut lines: [Option<Line>; 2] = [None, None];
        // A full queue or a closed one drops the subscriber: it reconnects and resynchronises.
        self.subscribers.retain(|subscriber| {
            !subscriber.areas.contains(&area)
                || match subscriber.queue.try_send(Arc::clone(
                    lines[usize::from(subscriber.version >= 2)].get_or_insert_with(|| {
                        Arc::new(encode_message(subscriber.version.min(2), message))
                    }),
                )) {
                    Ok(()) => true,
                    Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
                }
        });
    }

    fn get(&mut self, area: Area, reply: Sender<Message>) {
        let Some(store) = self.stores.get(&area) else {
            return;
        };
        if store.state() == calisto_proto::AreaState::Starting {
            self.pending.push(PendingGet {
                area,
                deadline: Instant::now() + GET_WAIT,
                reply,
            });
        } else {
            let _ = reply.send(store.snapshot());
        }
    }

    fn subscribe(&mut self, id: u64, version: u32, areas: Vec<Area>, queue: SyncSender<Line>) {
        // Same thread as every publish: the snapshot is the state just before any later change.
        for area in &areas {
            let Some(store) = self.stores.get(area) else {
                continue;
            };
            let line: Line = Arc::new(encode_message(version, &status_message(store, *area)));
            if queue.try_send(line).is_err() {
                return;
            }
        }
        self.subscribers.push(Subscriber {
            id,
            version,
            areas,
            queue,
        });
    }

    fn resolve_pending(&mut self, area: Area) {
        let Some(store) = self.stores.get(&area) else {
            return;
        };
        self.pending.retain(|wait| {
            if wait.area != area {
                return true;
            }
            let _ = wait.reply.send(store.snapshot());
            false
        });
    }

    fn expire_pending(&mut self, now: Instant) {
        let stores = &self.stores;
        self.pending.retain(|wait| {
            if wait.deadline > now {
                return true;
            }
            if let Some(store) = stores.get(&wait.area) {
                let _ = wait.reply.send(store.snapshot());
            }
            false
        });
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.pending.iter().map(|wait| wait.deadline).min()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use calisto_proto::{
        AppKind, AppRef, Area, AreaState, Change, ErrorCode, Message, Request, SensorItem,
        SensorKind, SensorVia,
    };
    use serde_json::Value;

    use crate::sources::ScriptedSource;
    use crate::testutil::{ask, connect, read_message, send, start};
    use crate::{Service, Source};

    fn sensor(key: &str, pid: u32, pad: usize) -> SensorItem {
        SensorItem {
            key: key.to_owned(),
            kind: SensorKind::Microphone,
            app: AppRef {
                kind: AppKind::Exe,
                id: "x".repeat(pad),
                name: "x".to_owned(),
                exe: None,
                unit: None,
                package: None,
            },
            pid: Some(pid),
            since: "2026-12-24T10:00:00Z".to_owned(),
            via: SensorVia::Pipewire,
        }
    }

    fn idle(area: Area) -> Box<dyn Source> {
        ScriptedSource::boxed(area, |_| {})
    }

    #[test]
    fn hello_lists_every_area_with_its_state() {
        let (_tmp, service) = start(vec![
            idle(Area::Drift),
            idle(Area::Sensors),
            idle(Area::Listeners),
            idle(Area::Services),
        ]);
        let publisher = service.publisher();
        publisher.publish(&[sensor("pw:1", 1, 1)]);
        publisher.unavailable(Area::Listeners, "no /proc/net");
        publisher.disabled(Area::Services);
        publisher.detail(Area::Sensors, Some("own_only"));
        // Commands run in order: this reply comes after all of them.
        let Message::Hello(hello) = ask(&service, Request::Hello) else {
            panic!("not a hello")
        };
        assert_eq!(hello.service, "calisto-session");
        assert_eq!(hello.areas.len(), 8);
        let state = |area| hello.areas[&area].state;
        assert_eq!(state(Area::Sensors), AreaState::Ready);
        assert_eq!(
            hello.areas[&Area::Sensors].detail.as_deref(),
            Some("own_only")
        );
        assert_eq!(state(Area::Listeners), AreaState::Unavailable);
        assert_eq!(
            hello.areas[&Area::Listeners].reason.as_deref(),
            Some("no /proc/net")
        );
        assert_eq!(state(Area::Services), AreaState::Disabled);
        assert_eq!(state(Area::Drift), AreaState::Starting);
        // No source: reported unavailable, not left starting.
        assert_eq!(state(Area::Overview), AreaState::Unavailable);
    }

    #[test]
    fn a_source_receives_its_context_and_publishes() {
        let (_tmp, service) = start(vec![ScriptedSource::boxed(Area::Sensors, |ctx| {
            assert!(!ctx.shutdown.load(Ordering::Acquire));
            ctx.publisher.publish(&[sensor("pw:1", 1, 1)]);
        })]);
        let Message::Snapshot { items, .. } = ask(
            &service,
            Request::Get {
                area: Area::Sensors,
                app: None,
            },
        ) else {
            panic!("not a snapshot")
        };
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn get_waits_for_the_first_publish_then_answers() {
        let (_tmp, service) = start(vec![ScriptedSource::boxed(Area::Sensors, |ctx| {
            thread::sleep(Duration::from_millis(300));
            ctx.publisher.publish(&[sensor("pw:1", 1, 1)]);
        })]);
        let started = Instant::now();
        let reply = ask(
            &service,
            Request::Get {
                area: Area::Sensors,
                app: None,
            },
        );
        assert!(started.elapsed() >= Duration::from_millis(250));
        let Message::Snapshot {
            area,
            revision,
            items,
            ..
        } = reply
        else {
            panic!("not a snapshot: {reply:?}")
        };
        assert_eq!((area, revision, items.len()), (Area::Sensors, 1, 1));
    }

    #[test]
    fn get_on_a_starting_area_gives_up_after_two_seconds() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        let started = Instant::now();
        let Message::Error(error) = ask(
            &service,
            Request::Get {
                area: Area::Sensors,
                app: None,
            },
        ) else {
            panic!("not an error")
        };
        assert_eq!(error.code, ErrorCode::Unavailable);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(1900) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
    }

    #[test]
    fn get_on_an_unavailable_area_answers_unavailable() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        service
            .publisher()
            .unavailable(Area::Sensors, "PipeWire is not running");
        let started = Instant::now();
        let Message::Error(error) = ask(
            &service,
            Request::Get {
                area: Area::Sensors,
                app: None,
            },
        ) else {
            panic!("not an error")
        };
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert!(error.message.contains("PipeWire"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_bad_request_gets_a_protocol_error() {
        let (_tmp, service) = start(vec![]);
        let mut stream = connect(&service);
        stream
            .write_all(b"{\"version\":7,\"request\":{\"type\":\"hello\"}}\n")
            .unwrap();
        let Some(Message::Error(error)) = read_message(&mut BufReader::new(stream)) else {
            panic!("no error")
        };
        assert_eq!(error.code, ErrorCode::IncompatibleVersion);
    }

    /// Applies a client's messages the way the protocol says.
    fn apply(state: &mut BTreeMap<String, Value>, message: &Message) {
        match message {
            Message::Snapshot { items, .. } => {
                state.clear();
                for item in items {
                    if let Some(key) = item.get("key").and_then(Value::as_str) {
                        state.insert(key.to_owned(), item.clone());
                    }
                }
            }
            Message::Changes { changes, .. } => {
                for change in changes {
                    match change {
                        Change::Upsert { key, item } => {
                            state.insert(key.clone(), item.clone());
                        }
                        Change::Remove { key } => {
                            state.remove(key);
                        }
                    }
                }
            }
            Message::Unavailable { .. } => state.clear(),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn revision_of(message: &Message) -> u64 {
        match message {
            Message::Snapshot { revision, .. }
            | Message::Changes { revision, .. }
            | Message::Unavailable { revision, .. } => *revision,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_subscriber_during_a_burst_ends_with_the_final_state() {
        const PUBLISHES: u32 = 500;
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        let publisher = service.publisher();
        let items_at = |i: u32| -> Vec<SensorItem> {
            (0..=(i % 5))
                .map(|k| sensor(&format!("pw:{k}"), i, 1))
                .collect()
        };
        let producer = thread::spawn({
            let publisher = publisher.clone();
            move || {
                for i in 1..=PUBLISHES {
                    publisher.publish(&items_at(i));
                    thread::sleep(Duration::from_micros(400));
                }
            }
        });
        let clients: Vec<_> = (0..20u64)
            .map(|n| {
                let mut stream = connect(&service);
                thread::spawn(move || {
                    // Spread the subscriptions over the burst.
                    thread::sleep(Duration::from_millis(n * 9 % 170));
                    send(
                        &mut stream,
                        Request::Subscribe {
                            areas: vec![Area::Sensors],
                            app: None,
                        },
                    );
                    let mut reader = BufReader::new(stream);
                    let mut state = BTreeMap::new();
                    let mut last = None;
                    while last != Some(u64::from(PUBLISHES)) {
                        let message = read_message(&mut reader).expect("a message");
                        let revision = revision_of(&message);
                        if let Some(previous) = last
                            && matches!(message, Message::Changes { .. })
                        {
                            assert_eq!(revision, previous + 1, "a change was missed");
                        }
                        apply(&mut state, &message);
                        last = Some(revision);
                    }
                    state
                })
            })
            .collect();
        producer.join().unwrap();
        let expected: BTreeMap<String, Value> = items_at(PUBLISHES)
            .iter()
            .map(|item| (item.key.clone(), serde_json::to_value(item).unwrap()))
            .collect();
        for client in clients {
            assert_eq!(client.join().unwrap(), expected);
        }
    }

    fn subscribers(service: &Service) -> usize {
        service.subscriber_count()
    }

    #[test]
    fn a_stuck_subscriber_is_dropped_and_others_continue() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        let publisher = service.publisher();
        let mut stuck = connect(&service);
        send(
            &mut stuck,
            Request::Subscribe {
                areas: vec![Area::Sensors],
                app: None,
            },
        );
        let mut healthy = connect(&service);
        send(
            &mut healthy,
            Request::Subscribe {
                areas: vec![Area::Sensors],
                app: None,
            },
        );
        let received = Arc::new(Mutex::new(0u64));
        let reader = thread::spawn({
            let received = Arc::clone(&received);
            move || {
                let mut reader = BufReader::new(healthy);
                while let Some(message) = read_message(&mut reader) {
                    if let Message::Snapshot { revision, .. } | Message::Changes { revision, .. } =
                        message
                    {
                        *received.lock().unwrap() = revision;
                        if revision == 400 {
                            break;
                        }
                    }
                }
                reader
            }
        });
        let started = Instant::now();
        while subscribers(&service) < 2 && started.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(subscribers(&service), 2);
        // 64 KiB per message: the stuck peer's socket buffer fills at once, then its queue.
        for i in 1..=400u32 {
            publisher.publish(&[sensor("pw:1", i, 60_000)]);
            thread::sleep(Duration::from_millis(1));
        }
        // Kept open: a closed connection would leave the broker too.
        let _healthy = reader.join().unwrap();
        assert_eq!(*received.lock().unwrap(), 400);
        assert_eq!(subscribers(&service), 1);
        let mut rest = Vec::new();
        stuck
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // The dropped peer's connection ends once it reads what was already queued.
        let _ = stuck.read_to_end(&mut rest);
        assert!(!rest.is_empty());
    }

    #[test]
    fn the_65th_connection_is_busy() {
        let (_tmp, service) = start(vec![]);
        let idle_connections: Vec<_> = (0..64).map(|_| connect(&service)).collect();
        let Some(Message::Error(error)) = read_message(&mut BufReader::new(connect(&service)))
        else {
            panic!("no busy error")
        };
        assert_eq!(error.code, ErrorCode::Busy);
        drop(idle_connections);
    }

    #[test]
    fn a_request_without_newline_times_out() {
        let (_tmp, service) = start(vec![]);
        let mut stream = connect(&service);
        stream.write_all(b"{\"version\":1").unwrap();
        let started = Instant::now();
        let Some(Message::Error(error)) = read_message(&mut BufReader::new(stream)) else {
            panic!("no error")
        };
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(1800) && waited < Duration::from_secs(5),
            "{waited:?}"
        );
    }

    #[test]
    fn a_closed_subscriber_leaves_the_broker() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        let mut stream = connect(&service);
        send(
            &mut stream,
            Request::Subscribe {
                areas: vec![Area::Sensors],
                app: None,
            },
        );
        let mut reader = BufReader::new(stream);
        assert!(matches!(
            read_message(&mut reader),
            Some(Message::Unavailable { .. })
        ));
        assert_eq!(subscribers(&service), 1);
        drop(reader);
        let started = Instant::now();
        while subscribers(&service) > 0 && started.elapsed() < Duration::from_secs(3) {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(subscribers(&service), 0);
    }

    #[test]
    fn subscribe_starts_with_the_state_of_every_area_asked() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        service.publisher().publish(&[sensor("pw:1", 1, 1)]);
        let mut stream = connect(&service);
        send(
            &mut stream,
            Request::Subscribe {
                areas: vec![Area::Sensors, Area::Drift],
                app: None,
            },
        );
        let mut reader = BufReader::new(stream);
        let mut first_line = String::new();
        reader.read_line(&mut first_line).unwrap();
        assert!(first_line.contains("\"snapshot\"") && first_line.contains("sensors"));
        assert!(matches!(
            read_message(&mut reader),
            Some(Message::Unavailable {
                area: Area::Drift,
                ..
            })
        ));
    }

    #[test]
    fn a_tap_gets_the_current_state_then_each_change() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        let publisher = service.publisher();
        publisher.publish(&[sensor("pw:1", 1, 1)]);
        let tap = publisher.tap();
        let mut states = BTreeMap::new();
        for _ in 0..Area::ALL.len() {
            let (area, state, items) = tap.recv_timeout(Duration::from_secs(5)).expect("initial");
            states.insert(area, (state, items.len()));
        }
        assert_eq!(states[&Area::Sensors], (AreaState::Ready, 1));
        assert_eq!(states[&Area::Drift].0, AreaState::Unavailable);
        publisher.publish(&[sensor("pw:1", 1, 1), sensor("pw:2", 2, 1)]);
        let (area, state, items) = tap.recv_timeout(Duration::from_secs(5)).expect("change");
        assert_eq!(
            (area, state, items.len()),
            (Area::Sensors, AreaState::Ready, 2)
        );
        publisher.unavailable(Area::Sensors, "gone");
        let (_, state, items) = tap.recv_timeout(Duration::from_secs(5)).expect("state");
        assert_eq!((state, items.len()), (AreaState::Unavailable, 0));
    }

    #[test]
    fn a_stuck_tap_is_dropped_and_the_broker_keeps_working() {
        let (_tmp, service) = start(vec![idle(Area::Sensors)]);
        let publisher = service.publisher();
        let tap = publisher.tap();
        for n in 0..200 {
            publisher.publish(&[sensor("pw:1", n, 1)]);
        }
        let Message::Hello(_) = ask(&service, Request::Hello) else {
            panic!("broker stuck")
        };
        let mut received = 0;
        while tap.recv_timeout(Duration::from_millis(200)).is_ok() {
            received += 1;
        }
        assert!(received <= super::TAP_QUEUE, "{received}");
    }
}
