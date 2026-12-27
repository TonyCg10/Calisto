//! The broker: one thread that owns every area store and orders publish, subscribe and get.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use calisto_core::{AreaStore, Replaced, to_entries};
use calisto_proto::{
    ActionKind, Area, AreaState, Change, Hello, Item, MAX_MESSAGE_BYTES, Message, Mode,
    PROTOCOL_VERSION, SUPPORTED_VERSIONS, encode_message,
};
use serde::Deserialize;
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
        version: u32,
        app: Option<String>,
        reply: Sender<Message>,
    },
    Subscribe {
        id: u64,
        version: u32,
        areas: Vec<Area>,
        app: Option<String>,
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
    /// Protocol v3: only the items of this application, in `destinations`.
    app: Option<String>,
    queue: SyncSender<Line>,
}

struct PendingGet {
    area: Area,
    version: u32,
    app: Option<String>,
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

/// The answer to `get`: the snapshot, or the error that says why there is none.
fn get_message(store: &AreaStore, area: Area, version: u32, app: Option<&str>) -> Message {
    match store.snapshot_for(filter_for(area, app)) {
        Message::Snapshot {
            area,
            revision,
            truncated,
            mut items,
        } => {
            strip_overview(version, area, &mut items);
            Message::Snapshot {
                area,
                revision,
                truncated,
                items,
            }
        }
        other => other,
    }
}

/// The `app` filter means something in `destinations` only.
fn filter_for(area: Area, app: Option<&str>) -> Option<&str> {
    app.filter(|_| area == Area::Destinations)
}

/// Takes from an item what a peer at `version` must not see: the overview's `connections` below
/// v3, the protected rule's and trigger fields of a `services` item below v5, the F7 fields
/// (`blocked`, `cut`, `blockable`, `why`) below v6, the overview's `antivirus` below v7, `profiles` below v8 and
/// `appimages` below v9, the X11 fields below v11, and
/// the journal items of a kind from v5 on that the peer does not have.
fn strip_overview(version: u32, area: Area, items: &mut Vec<Value>) {
    if version < 11 {
        strip_x11(area, items);
    }
    let fields: &[&str] = match area {
        Area::Overview if version < 3 => &["connections", "antivirus", "profiles", "appimages"],
        Area::Overview if version < 7 => &["antivirus", "profiles", "appimages"],
        Area::Overview if version < 8 => &["profiles", "appimages"],
        Area::Overview if version < 9 => &["appimages"],
        Area::Services if version < 5 => &[
            "protected_by",
            "protected_by_more",
            "triggered_by",
            "triggered_by_more",
        ],
        Area::Destinations if version < 6 => &["blocked"],
        Area::Connections if version < 6 => &["cut", "blockable", "why"],
        Area::Journal if version < 10 => {
            items.retain(|item| !has_later_kind(item, version));
            if version < 5 {
                for item in items.iter_mut() {
                    for summary in summaries(item) {
                        remove_fields(summary, &["unit"]);
                    }
                }
            }
            return;
        }
        _ => return,
    };
    for item in items {
        remove_fields(item, fields);
    }
}

/// The v11 fields: a profile's `values.x11` and the overview's `profiles.x11_ready`.
fn strip_x11(area: Area, items: &mut [Value]) {
    let (parent, field) = match area {
        Area::Profiles => ("values", "x11"),
        Area::Overview => ("profiles", "x11_ready"),
        _ => return,
    };
    for inner in items.iter_mut().filter_map(|item| item.get_mut(parent)) {
        remove_fields(inner, &[field]);
    }
}

fn summaries(item: &mut Value) -> impl Iterator<Item = &mut Value> {
    item.get_mut("summary")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

/// Kinds up to v4 were sent to every peer before v5 and still are.
fn has_later_kind(item: &Value, version: u32) -> bool {
    item.get("summary")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter().any(|summary| {
                summary
                    .get("kind")
                    .and_then(|kind| ActionKind::deserialize(kind).ok())
                    .is_some_and(|kind| kind.min_version() > version.max(4))
            })
        })
}

fn remove_fields(item: &mut Value, fields: &[&str]) {
    if let Some(object) = item.as_object_mut() {
        for field in fields {
            object.remove(*field);
        }
    }
}

/// For tests of other modules: `adapt` without a store.
#[cfg(test)]
pub(crate) fn adapt_for_tests(message: &Message, version: u32, app: Option<&str>) -> Message {
    adapt(message, version, app, None)
}

/// `message` of `area` as a peer at `version` asking for `app` may see it.
fn adapt(message: &Message, version: u32, app: Option<&str>, store: Option<&AreaStore>) -> Message {
    match message {
        Message::Snapshot { area, .. } if app.is_some() => {
            // The filter is applied before the cut a long list needs, so it comes from the store.
            store.map_or_else(
                || message.clone(),
                |store| store_snapshot(store, *area, version, app),
            )
        }
        Message::Snapshot {
            area,
            revision,
            truncated,
            items,
        } => {
            let mut items = items.clone();
            strip_overview(version, *area, &mut items);
            Message::Snapshot {
                area: *area,
                revision: *revision,
                truncated: *truncated,
                items,
            }
        }
        Message::Changes {
            area,
            revision,
            changes,
        } => {
            let mut changes: Vec<Change> = match app {
                Some(app) => changes
                    .iter()
                    .filter(|change| match change {
                        Change::Upsert { item, .. } => {
                            item.get("app").and_then(Value::as_str) == Some(app)
                        }
                        Change::Remove { key } => key
                            .strip_prefix(app)
                            .is_some_and(|rest| rest.starts_with('|')),
                    })
                    .cloned()
                    .collect(),
                None => changes.clone(),
            };
            changes.retain_mut(|change| {
                let Change::Upsert { item, .. } = change else {
                    return true;
                };
                let mut one = vec![std::mem::take(item)];
                strip_overview(version, *area, &mut one);
                one.pop().is_some_and(|kept| {
                    *item = kept;
                    true
                })
            });
            Message::Changes {
                area: *area,
                revision: *revision,
                changes,
            }
        }
        other => other.clone(),
    }
}

fn store_snapshot(store: &AreaStore, area: Area, version: u32, app: Option<&str>) -> Message {
    match store.snapshot_for(filter_for(area, app)) {
        Message::Snapshot {
            area,
            revision,
            truncated,
            mut items,
        } => {
            strip_overview(version, area, &mut items);
            Message::Snapshot {
                area,
                revision,
                truncated,
                items,
            }
        }
        Message::Error(error) => Message::Unavailable {
            area,
            revision: store.revision(),
            reason: error.message,
        },
        other => other,
    }
}

fn status_message(store: &AreaStore, area: Area, version: u32, app: Option<&str>) -> Message {
    store_snapshot(store, area, version, app)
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
            Command::Get {
                area,
                version,
                app,
                reply,
            } => self.get(area, version, app, reply),
            Command::Subscribe {
                id,
                version,
                areas,
                app,
                queue,
            } => self.subscribe(id, version, areas, app, queue),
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
            .is_some_and(|path| crate::actions::kill_switch_present(path));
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
                ActionKind::ALL
                    .into_iter()
                    .filter(|kind| kind.min_version() <= version)
                    .collect()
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
            let message = status_message(store, area, PROTOCOL_VERSION, None);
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
            if let Some(message) = self.tap_message(area)
                && !deliver(&queue, message)
            {
                return;
            }
        }
        self.taps.push(queue);
    }

    fn broadcast(&mut self, area: Area, message: &Message) {
        let stores = &self.stores;
        // One encoding per protocol version and filter that has a listener.
        let mut lines: Vec<(u32, Option<String>, Line)> = Vec::new();
        // A full queue or a closed one drops the subscriber: it reconnects and resynchronises.
        self.subscribers.retain(|subscriber| {
            if !subscriber.areas.contains(&area) {
                return true;
            }
            let app = filter_for(area, subscriber.app.as_deref());
            let cached = lines
                .iter()
                .find(|(version, filter, _)| {
                    *version == subscriber.version && filter.as_deref() == app
                })
                .map(|(_, _, line)| Arc::clone(line));
            let line = cached.unwrap_or_else(|| {
                let adapted = adapt(message, subscriber.version, app, stores.get(&area));
                let line = Arc::new(encode_message(subscriber.version, &adapted));
                lines.push((
                    subscriber.version,
                    app.map(str::to_owned),
                    Arc::clone(&line),
                ));
                line
            });
            match subscriber.queue.try_send(line) {
                Ok(()) => true,
                Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
            }
        });
    }

    fn get(&mut self, area: Area, version: u32, app: Option<String>, reply: Sender<Message>) {
        let Some(store) = self.stores.get(&area) else {
            return;
        };
        if store.state() == calisto_proto::AreaState::Starting {
            self.pending.push(PendingGet {
                area,
                version,
                app,
                deadline: Instant::now() + GET_WAIT,
                reply,
            });
        } else {
            let _ = reply.send(get_message(store, area, version, app.as_deref()));
        }
    }

    fn subscribe(
        &mut self,
        id: u64,
        version: u32,
        areas: Vec<Area>,
        app: Option<String>,
        queue: SyncSender<Line>,
    ) {
        // Same thread as every publish: the snapshot is the state just before any later change.
        for area in &areas {
            let Some(store) = self.stores.get(area) else {
                continue;
            };
            let message = status_message(store, *area, version, app.as_deref());
            let line: Line = Arc::new(encode_message(version, &message));
            if queue.try_send(line).is_err() {
                return;
            }
        }
        self.subscribers.push(Subscriber {
            id,
            version,
            areas,
            app,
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
            let _ = wait
                .reply
                .send(get_message(store, area, wait.version, wait.app.as_deref()));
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
                let _ = wait.reply.send(get_message(
                    store,
                    wait.area,
                    wait.version,
                    wait.app.as_deref(),
                ));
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
            .write_all(b"{\"version\":99,\"request\":{\"type\":\"hello\"}}\n")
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

    #[test]
    fn a_v4_peer_gets_no_v5_fields_in_units_items() {
        let item = serde_json::json!({
            "key": "system:dbus.socket", "unit": "dbus.socket", "protected": false,
            "protected_by": ["dbus-broker.service"], "protected_by_more": 2,
            "triggered_by": [], "triggered_by_more": 1,
        });
        let snapshot = Message::Snapshot {
            area: Area::Services,
            revision: 1,
            truncated: false,
            items: vec![item.clone()],
        };
        let change = Message::Changes {
            area: Area::Services,
            revision: 2,
            changes: vec![Change::Upsert {
                key: "system:dbus.socket".to_owned(),
                item: item.clone(),
            }],
        };
        for message in [&snapshot, &change] {
            let seen = |version| {
                let adapted = crate::broker::adapt_for_tests(message, version, None);
                match adapted {
                    Message::Snapshot { items, .. } => items,
                    Message::Changes { changes, .. } => changes
                        .into_iter()
                        .filter_map(|c| match c {
                            Change::Upsert { item, .. } => Some(item),
                            Change::Remove { .. } => None,
                        })
                        .collect(),
                    other => panic!("unexpected {other:?}"),
                }
            };
            for field in [
                "protected_by",
                "protected_by_more",
                "triggered_by",
                "triggered_by_more",
            ] {
                assert!(seen(3)[0].get(field).is_none(), "{field} at v3");
                assert!(seen(4)[0].get(field).is_none(), "{field} at v4");
                assert!(seen(5)[0].get(field).is_some(), "{field} at v5");
            }
            assert_eq!(seen(3)[0]["unit"], "dbus.socket");
            assert_eq!(seen(4)[0]["unit"], "dbus.socket");
        }
    }

    #[test]
    fn a_v3_peer_gets_no_unit_kinds_or_unit_field_in_journal_items() {
        let unit_item = serde_json::json!({
            "key": "j-1", "summary": [{"kind": "unit_disable", "unit": "system:a.service"}],
        });
        let flatpak_item = serde_json::json!({
            "key": "j-2", "summary": [{"kind": "flatpak_entry", "app": "x", "unit": "stray"}],
        });
        let snapshot = Message::Snapshot {
            area: Area::Journal,
            revision: 1,
            truncated: false,
            items: vec![unit_item.clone(), flatpak_item.clone()],
        };
        let changes = Message::Changes {
            area: Area::Journal,
            revision: 2,
            changes: vec![
                Change::Upsert {
                    key: "j-1".to_owned(),
                    item: unit_item,
                },
                Change::Upsert {
                    key: "j-2".to_owned(),
                    item: flatpak_item,
                },
            ],
        };
        let Message::Snapshot { items, .. } = crate::broker::adapt_for_tests(&snapshot, 3, None)
        else {
            panic!("snapshot")
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["key"], "j-2");
        assert!(items[0]["summary"][0].get("unit").is_none());
        let Message::Snapshot { items, .. } = crate::broker::adapt_for_tests(&snapshot, 5, None)
        else {
            panic!("snapshot")
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["summary"][0]["unit"], "system:a.service");
        let Message::Changes { changes: kept, .. } =
            crate::broker::adapt_for_tests(&changes, 3, None)
        else {
            panic!("changes")
        };
        assert_eq!(kept.len(), 1, "{kept:?}");
    }

    #[test]
    fn a_v6_peer_gets_no_antivirus_kind_in_the_journal() {
        let snapshot = Message::Snapshot {
            area: Area::Journal,
            revision: 1,
            truncated: false,
            items: vec![
                serde_json::json!({"key": "j-1", "summary": [{"kind": "quarantine_move"}]}),
                serde_json::json!({"key": "j-2", "summary": [{"kind": "unit_stop", "unit": "system:a.service"}]}),
                serde_json::json!({"key": "j-3", "summary": [{"kind": "profile_create"}]}),
            ],
        };
        let seen = |version| match crate::broker::adapt_for_tests(&snapshot, version, None) {
            Message::Snapshot { items, .. } => items.len(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(
            (seen(4), seen(5), seen(6), seen(7), seen(8)),
            (0, 1, 1, 2, 3)
        );
    }

    #[test]
    fn a_v9_peer_gets_no_withdrawal_in_the_journal() {
        let snapshot = Message::Snapshot {
            area: Area::Journal,
            revision: 1,
            truncated: false,
            items: vec![
                serde_json::json!({"key": "j-1", "summary": [{"kind": "handed_withdraw", "app": "obsidian"}]}),
                serde_json::json!({"key": "j-2", "summary": [{"kind": "profile_create"}]}),
            ],
        };
        let seen = |version| match crate::broker::adapt_for_tests(&snapshot, version, None) {
            Message::Snapshot { items, .. } => items.len(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!((seen(8), seen(9), seen(10)), (1, 1, 2));
    }

    #[test]
    fn peers_below_11_see_no_x11() {
        let seen = |area, item: &serde_json::Value, version| {
            let snapshot = Message::Snapshot {
                area,
                revision: 1,
                truncated: false,
                items: vec![item.clone()],
            };
            match super::adapt_for_tests(&snapshot, version, None) {
                Message::Snapshot { items, .. } => items[0].to_string(),
                other => panic!("unexpected {other:?}"),
            }
        };
        let profile = serde_json::json!({"key": "a", "values": {"network": false, "x11": true}});
        let overview = serde_json::json!({"key": "overview", "appimages": null,
            "profiles": {"count": 1, "x11_ready": true}});
        for version in [8, 10] {
            assert!(!seen(Area::Profiles, &profile, version).contains("x11"));
            let text = seen(Area::Overview, &overview, version);
            assert!(!text.contains("x11") && text.contains("count"), "{text}");
        }
        // The older removals still happen.
        assert!(!seen(Area::Overview, &overview, 8).contains("appimages"));
        assert!(seen(Area::Profiles, &profile, 11).contains("\"x11\":true"));
        assert!(seen(Area::Overview, &overview, 11).contains("x11_ready"));
    }

    #[test]
    fn the_overview_loses_what_the_peer_cannot_know() {
        let item = serde_json::json!({"key": "overview", "connections": null, "antivirus": null, "profiles": null, "drift": 1});
        let snapshot = Message::Snapshot {
            area: Area::Overview,
            revision: 1,
            truncated: false,
            items: vec![item],
        };
        let keys = |version: u32| -> Vec<String> {
            let Message::Snapshot { items, .. } = super::adapt_for_tests(&snapshot, version, None)
            else {
                panic!("a snapshot")
            };
            let mut keys: Vec<String> = items[0]
                .as_object()
                .expect("object")
                .keys()
                .cloned()
                .collect();
            keys.sort();
            keys
        };
        assert_eq!(keys(2), ["drift", "key"]);
        assert_eq!(keys(3), ["connections", "drift", "key"]);
        assert_eq!(keys(6), ["connections", "drift", "key"]);
        assert_eq!(keys(7), ["antivirus", "connections", "drift", "key"]);
        assert_eq!(
            keys(8),
            ["antivirus", "connections", "drift", "key", "profiles"]
        );
    }
}
