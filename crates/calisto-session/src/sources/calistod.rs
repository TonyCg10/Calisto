//! Client of calistod's socket: one subscription to `destinations`, `listeners` and `net_rules`, reconnecting with backoff.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use calisto_proto::{
    Area, Change, DestinationItem, ErrorCode, ListenerItem, MAX_MESSAGE_BYTES, Message,
    NetRulesEntry, Request, RequestEnvelope, decode_message, encode_request,
};
use serde_json::Value;

use crate::log::warn;

pub(crate) const SOCKET_ENV: &str = "CALISTOD_SOCKET";
const DEFAULT_SOCKET: &str = "/run/calisto/calistod.sock";
/// Reasons the areas give while calistod does not serve them.
pub(crate) const NOT_RUNNING: &str = "calistod is not running";
/// Before the first connection attempt has ended: not known to be down.
pub(crate) const CONNECTING: &str = "connecting to calistod";
pub(crate) const REFUSED: &str = "calistod refused this session";
const READ_SLICE: Duration = Duration::from_secs(1);
const SLEEP_SLICE: Duration = Duration::from_millis(50);
/// More items than calistod keeps in memory (8192 in all) mean a broken peer.
const MAX_MIRROR: usize = 16_384;

/// `$CALISTOD_SOCKET`, else `/run/calisto/calistod.sock`.
pub(crate) fn socket_path() -> PathBuf {
    std::env::var_os(SOCKET_ENV)
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Backoff {
    pub(crate) first: Duration,
    pub(crate) last: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff {
            first: Duration::from_secs(1),
            last: Duration::from_secs(30),
        }
    }
}

/// What one area of calistod holds now.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Feed<T> {
    /// The reason it is not served.
    Down(String),
    Ready(Vec<T>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct View {
    /// Grows with every change of either feed.
    pub(crate) generation: u64,
    pub(crate) destinations: Feed<DestinationItem>,
    pub(crate) listeners: Feed<ListenerItem>,
    /// Protocol v6; down on its own when calistod lacks `CAP_NET_ADMIN`.
    pub(crate) net_rules: Feed<NetRulesEntry>,
    /// `net_rules`' detail in calistod's `hello` (`paused`, `bad_file`): no item carries it, so the
    /// client asks at connect and whenever the pending item comes or goes, the only moments it changes.
    pub(crate) net_detail: Option<String>,
}

pub(crate) struct Link {
    path: PathBuf,
    backoff: Backoff,
    state: Mutex<View>,
    changed: Condvar,
    started: AtomicBool,
}

impl Link {
    pub(crate) fn new(path: PathBuf, backoff: Backoff) -> Arc<Link> {
        Arc::new(Link {
            path,
            backoff,
            state: Mutex::new(View {
                generation: 0,
                destinations: Feed::Down(CONNECTING.to_owned()),
                listeners: Feed::Down(CONNECTING.to_owned()),
                net_rules: Feed::Down(CONNECTING.to_owned()),
                net_detail: None,
            }),
            changed: Condvar::new(),
            started: AtomicBool::new(false),
        })
    }

    pub(crate) fn view(&self) -> View {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The view once its generation is not `seen`, or after `timeout`.
    pub(crate) fn wait(&self, seen: u64, timeout: Duration) -> View {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, timeout, |view| view.generation == seen)
            .unwrap_or_else(PoisonError::into_inner);
        guard.clone()
    }

    fn update(&self, change: impl FnOnce(&mut View)) {
        let mut view = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let before = (
            view.destinations.clone(),
            view.listeners.clone(),
            view.net_rules.clone(),
            view.net_detail.clone(),
        );
        change(&mut view);
        if (
            &view.destinations,
            &view.listeners,
            &view.net_rules,
            &view.net_detail,
        ) != (&before.0, &before.1, &before.2, &before.3)
        {
            view.generation += 1;
            self.changed.notify_all();
        }
    }

    /// Starts the client thread, once. It ends with `shutdown`.
    pub(crate) fn start(self: &Arc<Self>, shutdown: &Arc<AtomicBool>) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let (link, shutdown) = (Arc::clone(self), Arc::clone(shutdown));
        let spawned = thread::Builder::new()
            .name("calisto-calistod".to_owned())
            .spawn(move || link.run(&shutdown));
        if let Err(e) = spawned {
            warn(&format!("cannot start the calistod client: {e}"));
        }
    }

    fn run(&self, shutdown: &AtomicBool) {
        let mut delay = self.backoff.first;
        while !shutdown.load(Ordering::Acquire) {
            let heard_before = self.view().generation;
            let reason = match self.session(shutdown) {
                Ended::Reason(reason) => reason,
                Ended::Shutdown => break,
            };
            // A session that delivered something earns a fresh backoff.
            if self.view().generation != heard_before {
                delay = self.backoff.first;
            }
            // Whatever ended the session, nothing is served now.
            self.update(|view| {
                view.destinations = Feed::Down(reason.clone());
                view.net_rules = Feed::Down(reason.clone());
                view.net_detail = None;
                view.listeners = Feed::Down(reason);
            });
            let until = Instant::now() + delay;
            while Instant::now() < until && !shutdown.load(Ordering::Acquire) {
                thread::sleep(SLEEP_SLICE.min(delay));
            }
            delay = (delay * 2).min(self.backoff.last);
        }
    }

    /// Connects, subscribes and mirrors until the stream ends.
    fn session(&self, shutdown: &AtomicBool) -> Ended {
        let stream = match UnixStream::connect(&self.path) {
            Ok(stream) => stream,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Ended::Reason(REFUSED.to_owned());
            }
            Err(_) => return Ended::Reason(NOT_RUNNING.to_owned()),
        };
        let request = encode_request(&RequestEnvelope {
            version: 6,
            request: Request::Subscribe {
                areas: vec![Area::Destinations, Area::Listeners, Area::NetRules],
                app: None,
            },
        });
        let mut writer = &stream;
        if writer.write_all(&request).is_err() || stream.set_read_timeout(Some(READ_SLICE)).is_err()
        {
            return Ended::Reason(NOT_RUNNING.to_owned());
        }
        let mut mirror = Mirror::default();
        let mut pending = None;
        let mut detail: Option<String> = None;
        // A hello for the detail that failed is owed, and tried again 5 s later.
        let (mut detail_due, mut detail_tried): (bool, Option<Instant>) = (false, None);
        let mut reader = BufReader::new(&stream);
        let mut line = Vec::new();
        loop {
            if shutdown.load(Ordering::Acquire) {
                return Ended::Shutdown;
            }
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => return Ended::Reason(NOT_RUNNING.to_owned()),
                Ok(_) if line.ends_with(b"\n") => {
                    let outcome = mirror.apply(&line);
                    line.clear();
                    let heard =
                        mirror.net_rules.revision.is_some() && mirror.net_rules.down.is_none();
                    let now_pending = mirror.net_rules.items.contains_key("pending");
                    if heard && pending != Some(now_pending) {
                        pending = Some(now_pending);
                        // Before the items go out: a client that sees `pending` come or go asks the
                        // session's hello at once, and must find the detail of that moment there.
                        let answer = self.net_detail();
                        detail_due = answer.is_err();
                        detail_tried = Some(Instant::now());
                        detail = answer.unwrap_or(detail);
                    }
                    if let Some(reason) = self.publish(&mirror, outcome, detail.as_deref()) {
                        return Ended::Reason(reason);
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Ended::Reason(NOT_RUNNING.to_owned()),
            }
            if detail_due && detail_tried.is_none_or(|at| at.elapsed() >= Duration::from_secs(5)) {
                match self.net_detail() {
                    Ok(answer) => {
                        detail_due = false;
                        detail = answer;
                        self.update(|view| view.net_detail.clone_from(&detail));
                    }
                    Err(_) => detail_tried = Some(Instant::now()),
                }
            }
            if line.len() > MAX_MESSAGE_BYTES + 4096 {
                return Ended::Reason("calistod sent a message past the bound".to_owned());
            }
        }
    }

    /// `net_rules`' detail from a `hello` on a connection of its own (`Ok(None)`: calistod gives none).
    fn net_detail(&self) -> io::Result<Option<String>> {
        let stream = UnixStream::connect(&self.path)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let request = encode_request(&RequestEnvelope {
            version: 6,
            request: Request::Hello,
        });
        (&stream).write_all(&request)?;
        let mut line = Vec::new();
        BufReader::new(io::Read::take(
            &stream,
            u64::try_from(MAX_MESSAGE_BYTES).unwrap_or(0),
        ))
        .read_until(b'\n', &mut line)?;
        match decode_message(&line) {
            Ok((_, Message::Hello(hello))) => Ok(hello
                .areas
                .get(&Area::NetRules)
                .and_then(|status| status.detail.clone())),
            _ => Err(io::Error::other("calistod gave no hello")),
        }
    }

    /// Puts what the mirror holds and `net_rules`' detail into the view in one step. `Some(reason)` ends
    /// the session.
    fn publish(
        &self,
        mirror: &Mirror,
        outcome: Applied,
        net_detail: Option<&str>,
    ) -> Option<String> {
        match outcome {
            Applied::Nothing => None,
            Applied::Changed => {
                self.update(|view| {
                    view.destinations = mirror.destinations.feed(parse_items);
                    view.listeners = mirror.listeners.feed(parse_items);
                    view.net_rules = mirror.net_rules.feed(parse_items);
                    view.net_detail = net_detail.map(str::to_owned);
                });
                None
            }
            Applied::Stop(reason) => Some(reason),
        }
    }
}

enum Ended {
    Reason(String),
    Shutdown,
}

enum Applied {
    Nothing,
    Changed,
    Stop(String),
}

fn parse_items<T: serde::de::DeserializeOwned>(items: &BTreeMap<String, Value>) -> Vec<T> {
    items
        .values()
        .filter_map(|value| serde_json::from_value(value.clone()).ok())
        .collect()
}

/// One area as the subscription left it: items by key and the revision of the last message.
#[derive(Default)]
struct AreaMirror {
    revision: Option<u64>,
    /// `Some(reason)` while the area is unavailable.
    down: Option<String>,
    items: BTreeMap<String, Value>,
}

impl AreaMirror {
    fn feed<T: serde::de::DeserializeOwned>(
        &self,
        parse: fn(&BTreeMap<String, Value>) -> Vec<T>,
    ) -> Feed<T> {
        match (&self.down, self.revision) {
            (Some(reason), _) => Feed::Down(reason.clone()),
            (None, Some(_)) => Feed::Ready(parse(&self.items)),
            // Nothing heard yet on this connection.
            (None, None) => Feed::Down(NOT_RUNNING.to_owned()),
        }
    }

    fn snapshot(&mut self, revision: u64, items: Vec<Value>) -> Result<(), String> {
        if items.len() > MAX_MIRROR {
            return Err("calistod sent more items than it keeps".to_owned());
        }
        self.items = items
            .into_iter()
            .filter_map(|item| {
                let key = item.get("key")?.as_str()?.to_owned();
                Some((key, item))
            })
            .collect();
        self.revision = Some(revision);
        self.down = None;
        Ok(())
    }

    fn changes(&mut self, revision: u64, changes: Vec<Change>) -> Result<(), String> {
        if self.revision.map(|r| r + 1) != Some(revision) {
            return Err("calistod skipped a change".to_owned());
        }
        for change in changes {
            match change {
                Change::Upsert { key, item } => {
                    self.items.insert(key, item);
                }
                Change::Remove { key } => {
                    self.items.remove(&key);
                }
            }
        }
        if self.items.len() > MAX_MIRROR {
            return Err("calistod sent more items than it keeps".to_owned());
        }
        self.revision = Some(revision);
        Ok(())
    }

    fn unavailable(&mut self, revision: u64, reason: &str) {
        self.items.clear();
        self.revision = Some(revision);
        self.down = Some(calisto_proto::bound_text(reason));
    }
}

#[derive(Default)]
struct Mirror {
    destinations: AreaMirror,
    listeners: AreaMirror,
    net_rules: AreaMirror,
}

impl Mirror {
    fn area(&mut self, area: Area) -> Option<&mut AreaMirror> {
        match area {
            Area::Destinations => Some(&mut self.destinations),
            Area::Listeners => Some(&mut self.listeners),
            Area::NetRules => Some(&mut self.net_rules),
            _ => None,
        }
    }

    fn apply(&mut self, line: &[u8]) -> Applied {
        let Ok((_, message)) = decode_message(line) else {
            return Applied::Stop("calistod sent a line that is not a message".to_owned());
        };
        let result = match message {
            Message::Snapshot {
                area,
                revision,
                items,
                ..
            } => self
                .area(area)
                .map_or(Ok(()), |mirror| mirror.snapshot(revision, items)),
            Message::Changes {
                area,
                revision,
                changes,
            } => self
                .area(area)
                .map_or(Ok(()), |mirror| mirror.changes(revision, changes)),
            Message::Unavailable {
                area,
                revision,
                reason,
            } => {
                if let Some(mirror) = self.area(area) {
                    mirror.unavailable(revision, &reason);
                }
                Ok(())
            }
            Message::Error(error) => Err(match error.code {
                ErrorCode::Unauthorized => REFUSED.to_owned(),
                _ => calisto_proto::bound_text(&error.message),
            }),
            Message::Hello(_)
            | Message::Result(_)
            | Message::NetResult { .. }
            | Message::FoundFolders { .. }
            | Message::Inspected(_)
            | Message::Checked { .. }
            | Message::Handed { .. } => {
                return Applied::Nothing;
            }
        };
        match result {
            Ok(()) => Applied::Changed,
            Err(reason) => Applied::Stop(reason),
        }
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! A calistod on a socket in a temporary directory: each connection runs a script.

    use std::os::unix::net::UnixListener;
    use std::path::Path;

    use calisto_proto::{DestinationItem, Message, Proto, Reach, encode_message};
    use serde_json::json;

    use super::*;

    pub(crate) type Script = Box<dyn Fn(&mut UnixStream) + Send + Sync>;

    /// Accepts connections, reads the request line and runs `script` on the stream, each connection in its
    /// own thread as calistod does. A `hello` is hung up on: the scripts are subscriptions.
    pub(crate) fn serve(path: &Path, script: Script) -> thread::JoinHandle<()> {
        let listener = UnixListener::bind(path).expect("bind the fake calistod");
        let script = Arc::new(script);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while std::io::Read::read(&mut stream, &mut byte).is_ok_and(|n| n == 1) {
                    request.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
                if String::from_utf8_lossy(&request).contains("\"hello\"") {
                    continue;
                }
                let script = Arc::clone(&script);
                thread::spawn(move || script(&mut stream));
            }
        })
    }

    pub(crate) fn send(stream: &mut UnixStream, message: &Message) {
        let _ = stream.write_all(&encode_message(3, message));
    }

    pub(crate) fn snapshot(area: Area, revision: u64, items: Vec<Value>) -> Message {
        Message::Snapshot {
            area,
            revision,
            truncated: false,
            items,
        }
    }

    pub(crate) fn unavailable(area: Area, revision: u64, reason: &str) -> Message {
        Message::Unavailable {
            area,
            revision,
            reason: reason.to_owned(),
        }
    }

    /// A raw destination as calistod sends it.
    pub(crate) fn dest(app: &str, name: &str, last_seen: &str, exe: Option<&str>) -> Value {
        let mut item = serde_json::to_value(DestinationItem {
            key: format!("{app}|{name}:443/tcp"),
            app: app.to_owned(),
            name: Some(name.to_owned()),
            addresses: vec!["203.0.113.5".to_owned()],
            addresses_more: 0,
            port: 443,
            proto: Proto::Tcp,
            reach: Reach::Internet,
            count: 3,
            first_seen: "2026-12-25T01:00:00Z".to_owned(),
            last_seen: last_seen.to_owned(),
            new: false,
            unit: None,
            exe: exe.map(str::to_owned),
            exe_exact: true,
            blocked: None,
        })
        .unwrap_or_default();
        if let Some(object) = item.as_object_mut() {
            object.insert("unit".to_owned(), json!("app-x-1.scope"));
        }
        item
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::fake::{dest, send, serve, snapshot, unavailable};
    use super::*;
    use crate::testutil::TempDir;

    const FAST: Backoff = Backoff {
        first: Duration::from_millis(30),
        last: Duration::from_millis(120),
    };

    fn wait_for(link: &Link, what: impl Fn(&View) -> bool) -> View {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut view = link.view();
        while !what(&view) {
            assert!(Instant::now() < deadline, "timed out: {view:?}");
            view = link.wait(view.generation, Duration::from_millis(100));
        }
        view
    }

    #[test]
    fn before_the_first_attempt_the_link_is_connecting_not_down() {
        let tmp = TempDir::new("calistod");
        let link = Link::new(tmp.path().join("none.sock"), FAST);
        assert_eq!(link.view().destinations, Feed::Down(CONNECTING.to_owned()));
    }

    #[test]
    fn an_absent_socket_is_not_running() {
        let tmp = TempDir::new("calistod");
        let link = Link::new(tmp.path().join("none.sock"), FAST);
        let shutdown = Arc::new(AtomicBool::new(false));
        link.start(&shutdown);
        thread::sleep(Duration::from_millis(150));
        let view = link.view();
        assert_eq!(view.destinations, Feed::Down(NOT_RUNNING.to_owned()));
        assert_eq!(view.listeners, Feed::Down(NOT_RUNNING.to_owned()));
        shutdown.store(true, Ordering::Release);
    }

    #[test]
    fn a_snapshot_then_changes_reach_the_view() {
        let tmp = TempDir::new("calistod");
        let path = tmp.path().join("d.sock");
        let _server = serve(
            &path,
            Box::new(|stream| {
                send(stream, &snapshot(Area::Listeners, 1, vec![]));
                send(
                    stream,
                    &snapshot(
                        Area::Destinations,
                        1,
                        vec![dest("flatpak:a", "x.com", "2026-12-25T01:05:00Z", None)],
                    ),
                );
                send(
                    stream,
                    &Message::Changes {
                        area: Area::Destinations,
                        revision: 2,
                        changes: vec![Change::Upsert {
                            key: "flatpak:a|y.com:443/tcp".to_owned(),
                            item: dest("flatpak:a", "y.com", "2026-12-25T01:06:00Z", None),
                        }],
                    },
                );
                thread::sleep(Duration::from_secs(5));
            }),
        );
        let link = Link::new(path, FAST);
        let shutdown = Arc::new(AtomicBool::new(false));
        link.start(&shutdown);
        let view = wait_for(
            &link,
            |v| matches!(&v.destinations, Feed::Ready(items) if items.len() == 2),
        );
        assert!(matches!(view.listeners, Feed::Ready(ref l) if l.is_empty()));
        shutdown.store(true, Ordering::Release);
    }

    /// A resume window that ends unkept: the detail of the moment is in the view together with the items
    /// that lost `pending`, never after them.
    #[test]
    fn the_net_detail_arrives_with_the_items_of_a_pending_flip() {
        use std::io::BufRead;
        use std::os::unix::net::UnixListener;

        let tmp = TempDir::new("calistod");
        let path = tmp.path().join("d.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let paused = Arc::new(AtomicBool::new(false));
        let (drop_window, window) = std::sync::mpsc::channel::<()>();
        let server_paused = Arc::clone(&paused);
        thread::spawn(move || {
            let mut window = Some(window);
            for mut stream in listener.incoming().flatten() {
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                if line.contains("\"hello\"") {
                    // Slow, so an item published before the hello would be seen without its detail.
                    thread::sleep(Duration::from_millis(200));
                    let detail = if server_paused.load(Ordering::Acquire) {
                        r#","detail":"paused""#
                    } else {
                        ""
                    };
                    writeln!(
                        stream,
                        r#"{{"version":6,"message":{{"type":"hello","service":"calistod","calisto_version":"0.7.0","supported_versions":[6],"mode":"observe","areas":{{"net_rules":{{"state":"ready"{detail}}}}}}}}}"#
                    )
                    .unwrap();
                } else if let Some(window) = window.take() {
                    let paused = Arc::clone(&server_paused);
                    thread::spawn(move || {
                        let pending = serde_json::json!({
                            "key": "pending", "change_rule": "resume", "deadline": "2026-12-25T10:16:00Z"
                        });
                        send(&mut stream, &snapshot(Area::NetRules, 1, vec![pending]));
                        window.recv().unwrap();
                        paused.store(true, Ordering::Release);
                        send(
                            &mut stream,
                            &Message::Changes {
                                area: Area::NetRules,
                                revision: 2,
                                changes: vec![Change::Remove {
                                    key: "pending".to_owned(),
                                }],
                            },
                        );
                        thread::sleep(Duration::from_secs(5));
                    });
                }
            }
        });
        let link = Link::new(path, FAST);
        let shutdown = Arc::new(AtomicBool::new(false));
        link.start(&shutdown);
        let open = wait_for(
            &link,
            |v| matches!(&v.net_rules, Feed::Ready(items) if items.len() == 1),
        );
        assert_eq!(open.net_detail, None);
        drop_window.send(()).unwrap();
        let ended = wait_for(
            &link,
            |v| matches!(&v.net_rules, Feed::Ready(items) if items.is_empty()),
        );
        assert_eq!(ended.net_detail.as_deref(), Some("paused"));
        shutdown.store(true, Ordering::Release);
    }

    #[test]
    fn a_reason_from_calistod_is_kept_and_a_refusal_is_named() {
        let tmp = TempDir::new("calistod");
        let path = tmp.path().join("d.sock");
        let calls = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&calls);
        let _server = serve(
            &path,
            Box::new(move |stream| {
                if seen.fetch_add(1, Ordering::AcqRel) == 0 {
                    send(
                        stream,
                        &unavailable(Area::Destinations, 1, "area destinations is disabled"),
                    );
                    send(
                        stream,
                        &unavailable(Area::Listeners, 1, "area listeners is disabled"),
                    );
                    thread::sleep(Duration::from_secs(2));
                } else {
                    send(
                        stream,
                        &Message::Error(calisto_proto::ProtocolError::new(
                            ErrorCode::Unauthorized,
                            "not allowed",
                        )),
                    );
                }
            }),
        );
        let link = Link::new(path, FAST);
        let shutdown = Arc::new(AtomicBool::new(false));
        link.start(&shutdown);
        let view = wait_for(&link, |v| {
            v.destinations == Feed::Down("area destinations is disabled".to_owned())
                && v.listeners == Feed::Down("area listeners is disabled".to_owned())
        });
        assert!(matches!(view.destinations, Feed::Down(_)));
        shutdown.store(true, Ordering::Release);
    }

    #[test]
    fn a_skipped_revision_resubscribes() {
        let tmp = TempDir::new("calistod");
        let path = tmp.path().join("d.sock");
        let calls = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&calls);
        let _server = serve(
            &path,
            Box::new(move |stream| {
                let n = seen.fetch_add(1, Ordering::AcqRel);
                send(stream, &snapshot(Area::Listeners, 1, vec![]));
                send(stream, &snapshot(Area::Destinations, 1, vec![]));
                if n == 0 {
                    send(
                        stream,
                        &Message::Changes {
                            area: Area::Destinations,
                            revision: 5,
                            changes: vec![],
                        },
                    );
                }
                thread::sleep(Duration::from_secs(3));
            }),
        );
        let link = Link::new(path, FAST);
        let shutdown = Arc::new(AtomicBool::new(false));
        link.start(&shutdown);
        let deadline = Instant::now() + Duration::from_secs(10);
        while calls.load(Ordering::Acquire) < 2 {
            assert!(Instant::now() < deadline, "no second subscription");
            thread::sleep(Duration::from_millis(20));
        }
        shutdown.store(true, Ordering::Release);
    }
}
