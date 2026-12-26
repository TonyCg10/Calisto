//! Network rule relay: the five net requests to calistod, who may keep a change, the window's holder.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use calisto_core::netrule::{Dest, IpNet, validate};
use calisto_proto::{
    AppKind, AppRef, ErrorCode, MAX_MESSAGE_BYTES, Message, ProtocolError, Request,
    RequestEnvelope, RuleDest, decode_message, encode_request,
};

/// A change id lives this long in the session: the window is 60 s, polkit may take a while before it.
const CHANGE_TTL: Duration = Duration::from_secs(120);
const MAX_CHANGES: usize = 16;
const MAX_ENDED: usize = 64;
const MAX_NOTICE_IDS: usize = 16;
/// calistod answers a change after polkit: the person types a password.
const REPLY_WAIT: Duration = Duration::from_secs(125);
const PROTOCOL: u32 = 6;
pub(crate) const NOT_RUNNING: &str = "calistod is not running";

/// Who sent a net request: the session connection and the client process behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    pub(crate) conn: u64,
    pub(crate) pid: u32,
}

/// Does a client subscribed to `net_rules` hold the change of a pending rule?
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hold {
    /// An `net_rule_add` is in flight: its change is not recorded yet.
    Wait,
    /// The asking process has `net_rules` open (Barita).
    Held,
    /// Nobody watches; the change, when this session relayed it.
    Free(Option<String>),
}

struct Rec {
    change: String,
    rule: Option<String>,
    conn: u64,
    pid: u32,
    at: Instant,
}

#[derive(Default)]
struct Inner {
    next_conn: u64,
    changes: VecDeque<Rec>,
    /// Subscriber id and client pid of every live `net_rules` subscription.
    subscribers: Vec<(u64, u32)>,
    /// Rules the session saw ended by the person (`net_revert`, `net_rule_remove`).
    ended: VecDeque<String>,
    inflight: u32,
    notices: VecDeque<(u32, String)>,
}

pub(crate) struct Relay {
    socket: PathBuf,
    identity: Box<dyn Fn(u32) -> AppRef + Send + Sync>,
    inner: Mutex<Inner>,
}

/// Keys an identity may have in a rule or in `connections`; a unit may be of either manager.
pub(crate) fn identity_keys(app: &AppRef) -> Vec<String> {
    match app.kind {
        AppKind::Flatpak => vec![format!("flatpak:{}", app.id)],
        AppKind::Desktop => vec![format!("desktop:{}", app.id)],
        AppKind::Profile => vec![format!("profile:{}", app.id)],
        AppKind::Exe => vec![format!("exe:{}", app.id)],
        AppKind::Unit => vec![
            format!("unit:system:{}", app.id),
            format!("unit:user:{}", app.id),
        ],
        AppKind::Unknown => Vec::new(),
    }
}

fn error(code: ErrorCode, message: &str) -> Message {
    Message::Error(ProtocolError::new(code, message))
}

impl Relay {
    pub(crate) fn new(
        socket: PathBuf,
        identity: Box<dyn Fn(u32) -> AppRef + Send + Sync>,
    ) -> Relay {
        Relay {
            socket,
            identity,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// The relay of the service: identities from `/proc`.
    pub(crate) fn system(socket: PathBuf) -> Relay {
        Relay::new(
            socket,
            Box::new(|pid| crate::proc::app_of_pid(Path::new("/proc"), pid)),
        )
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new connection of the session socket.
    pub(crate) fn peer(&self, pid: u32) -> Peer {
        let mut inner = self.lock();
        inner.next_conn += 1;
        Peer {
            conn: inner.next_conn,
            pid,
        }
    }

    pub(crate) fn subscribed(&self, subscriber: u64, pid: u32) {
        self.lock().subscribers.push((subscriber, pid));
    }

    pub(crate) fn unsubscribed(&self, subscriber: u64) {
        self.lock().subscribers.retain(|(id, _)| *id != subscriber);
    }

    fn expire(inner: &mut Inner, now: Instant) {
        inner
            .changes
            .retain(|rec| now.saturating_duration_since(rec.at) < CHANGE_TTL);
    }

    /// Stamped after `forward`: the password dialog may have taken most of `CHANGE_TTL`, and the
    /// window only starts once calistod answers.
    fn remember(&self, peer: &Peer, change: &str, rule: Option<&str>, now: Instant) {
        let mut inner = self.lock();
        Relay::expire(&mut inner, now);
        if inner.changes.len() >= MAX_CHANGES {
            inner.changes.pop_front();
        }
        inner.changes.push_back(Rec {
            change: change.to_owned(),
            rule: rule.map(str::to_owned),
            conn: peer.conn,
            pid: peer.pid,
            at: now,
        });
    }

    /// Hands out nothing: marks the rule of a forwarded revert or removal as ended by the person.
    fn mark_ended(&self, rule: &str) {
        let mut inner = self.lock();
        if inner.ended.len() >= MAX_ENDED {
            inner.ended.pop_front();
        }
        inner.ended.push_back(rule.to_owned());
    }

    /// Whether the person ended the rule through this session; the mark is consumed.
    pub(crate) fn take_ended(&self, rule: &str) -> bool {
        let mut inner = self.lock();
        let before = inner.ended.len();
        inner.ended.retain(|r| r != rule);
        inner.ended.len() != before
    }

    /// The change this session relayed for `rule`, while it lives.
    pub(crate) fn change_of(&self, rule: &str, now: Instant) -> Option<String> {
        let mut inner = self.lock();
        Relay::expire(&mut inner, now);
        inner
            .changes
            .iter()
            .rev()
            .find(|rec| rec.rule.as_deref() == Some(rule))
            .map(|rec| rec.change.clone())
    }

    pub(crate) fn hold(&self, rule: &str, now: Instant) -> Hold {
        let mut inner = self.lock();
        if inner.inflight > 0 {
            return Hold::Wait;
        }
        Relay::expire(&mut inner, now);
        let Some(rec) = inner
            .changes
            .iter()
            .rev()
            .find(|rec| rec.rule.as_deref() == Some(rule))
        else {
            return Hold::Free(None);
        };
        if inner.subscribers.iter().any(|(_, pid)| *pid == rec.pid) {
            Hold::Held
        } else {
            Hold::Free(Some(rec.change.clone()))
        }
    }

    pub(crate) fn remember_notice(&self, id: u32, change: &str) {
        let mut inner = self.lock();
        if inner.notices.len() >= MAX_NOTICE_IDS {
            inner.notices.pop_front();
        }
        inner.notices.push_back((id, change.to_owned()));
    }

    pub(crate) fn notice_change(&self, id: u32) -> Option<String> {
        self.lock()
            .notices
            .iter()
            .find(|(n, _)| *n == id)
            .map(|(_, change)| change.clone())
    }

    /// The `Mantener` action of the notice: the person pressed it, no connection is involved.
    pub(crate) fn keep_from_notice(&self, change: &str, now: Instant) -> Message {
        {
            let mut inner = self.lock();
            Relay::expire(&mut inner, now);
            if !inner.changes.iter().any(|rec| rec.change == change) {
                return error(
                    ErrorCode::Unauthorized,
                    "this session did not make that change",
                );
            }
        }
        let reply = self.forward(&Request::NetKeep {
            change: change.to_owned(),
        });
        if matches!(reply, Message::NetResult { .. }) {
            self.lock().changes.retain(|rec| rec.change != change);
        }
        reply
    }

    /// B15: kinds that cannot be blocked, and the requester's own application.
    fn check_add(
        &self,
        peer: &Peer,
        app: &str,
        dest: Option<&RuleDest>,
    ) -> Result<(), ProtocolError> {
        if app.starts_with("exe:") || app.starts_with("unknown") {
            return Err(ProtocolError::refused(
                "unblockable_kind",
                "an application known only by its executable cannot be blocked",
            ));
        }
        let dest = match dest {
            None => Dest::All,
            Some(RuleDest::Name(n)) => Dest::Name {
                name: n.name.clone(),
                subdomains: n.subdomains,
            },
            Some(RuleDest::Addr(a)) => Dest::Addr(IpNet::parse(&a.addr).ok_or_else(|| {
                ProtocolError::new(ErrorCode::InvalidRequest, "dest addr is not an address")
            })?),
        };
        let mine = identity_keys(&(self.identity)(peer.pid));
        let requesters: Vec<Option<&str>> = if mine.is_empty() {
            vec![None]
        } else {
            mine.iter().map(|key| Some(key.as_str())).collect()
        };
        for requester in requesters {
            validate(&[], app, None, &dest, requester)
                .map_err(|r| ProtocolError::refused(r.code(), "the rule was refused"))?;
        }
        Ok(())
    }

    /// Answers one net request of `peer`; the network wait happens in `forward`.
    pub(crate) fn handle(&self, peer: &Peer, request: &Request, now: Instant) -> Message {
        match request {
            Request::NetRuleAdd { app, dest } => {
                if let Err(e) = self.check_add(peer, app, dest.as_ref()) {
                    return Message::Error(e);
                }
                self.lock().inflight += 1;
                let reply = self.forward(request);
                if let Message::NetResult {
                    change: Some(change),
                    rule,
                } = &reply
                {
                    self.remember(peer, change, rule.as_deref(), now.max(Instant::now()));
                }
                let mut inner = self.lock();
                inner.inflight = inner.inflight.saturating_sub(1);
                reply
            }
            Request::NetRuleRemove { id } => {
                let reply = self.forward(request);
                if matches!(reply, Message::NetResult { .. }) {
                    self.mark_ended(id);
                }
                reply
            }
            Request::NetKeep { change } | Request::NetRevert { change } => {
                let rule = {
                    let mut inner = self.lock();
                    Relay::expire(&mut inner, now);
                    // B14: only the connection that got the change id.
                    let Some(rec) = inner
                        .changes
                        .iter()
                        .find(|rec| rec.change == *change && rec.conn == peer.conn)
                    else {
                        return error(
                            ErrorCode::Unauthorized,
                            "this connection did not make that change",
                        );
                    };
                    rec.rule.clone()
                };
                let reply = self.forward(request);
                if matches!(reply, Message::NetResult { .. }) {
                    if matches!(request, Request::NetRevert { .. })
                        && let Some(rule) = &rule
                        && rule != crate::netrules::RESUME
                    {
                        self.mark_ended(rule);
                    }
                    self.lock().changes.retain(|rec| rec.change != *change);
                }
                reply
            }
            Request::NetResume => {
                self.lock().inflight += 1;
                let reply = self.forward(request);
                if let Message::NetResult {
                    change: Some(change),
                    ..
                } = &reply
                {
                    // Under the name calistod's pending item gives it, so the notice can keep it.
                    self.remember(
                        peer,
                        change,
                        Some(crate::netrules::RESUME),
                        now.max(Instant::now()),
                    );
                }
                let mut inner = self.lock();
                inner.inflight = inner.inflight.saturating_sub(1);
                reply
            }
            _ => error(ErrorCode::InvalidRequest, "not a network request"),
        }
    }

    /// One connection to calistod for this request: its answer, or an error the client can show.
    fn forward(&self, request: &Request) -> Message {
        let stream = match UnixStream::connect(&self.socket) {
            Ok(stream) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return error(ErrorCode::Unauthorized, "calistod refused this session");
            }
            Err(_) => return error(ErrorCode::Unavailable, NOT_RUNNING),
        };
        let line = encode_request(&RequestEnvelope {
            version: PROTOCOL,
            request: request.clone(),
        });
        let mut writer = &stream;
        if stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .is_err()
            || stream.set_read_timeout(Some(REPLY_WAIT)).is_err()
            || writer.write_all(&line).is_err()
        {
            return error(ErrorCode::Unavailable, NOT_RUNNING);
        }
        let mut reply = Vec::new();
        let read = BufReader::new((&stream).take(u64::try_from(MAX_MESSAGE_BYTES).unwrap_or(0)))
            .read_until(b'\n', &mut reply);
        if read.is_err() || reply.is_empty() {
            return error(ErrorCode::Unavailable, NOT_RUNNING);
        }
        match decode_message(&reply) {
            Ok((_, message @ (Message::NetResult { .. } | Message::Error(_)))) => message,
            _ => error(ErrorCode::Unavailable, "calistod sent an unexpected reply"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use calisto_proto::{Message, Request, decode_request, encode_message};

    use super::*;
    use crate::netrules::WindowNotifier;
    use crate::testutil::{TempDir, connect, read_message, send_at};
    use calisto_proto::{NameDest, NetRuleItem, PendingItem};

    const CHANGE: &str = "0123456789abcdef0123456789abcdef";

    fn barita() -> AppRef {
        AppRef {
            kind: AppKind::Desktop,
            id: "barita".to_owned(),
            name: "Barita".to_owned(),
            exe: None,
            unit: None,
            package: None,
        }
    }

    /// A calistod that answers net requests: every `net_rule_add` opens change `CHANGE` for `n3`.
    fn fake_calistod(path: &Path) -> Arc<Mutex<Vec<Request>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = UnixListener::bind(path).expect("bind the fake calistod");
        let log = Arc::clone(&seen);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut line = Vec::new();
                let mut reader = BufReader::new(&stream);
                if reader.read_until(b'\n', &mut line).is_err() {
                    continue;
                }
                let Ok(envelope) = decode_request(&line) else {
                    continue;
                };
                assert_eq!(envelope.version, 6);
                let reply = match &envelope.request {
                    Request::NetRuleAdd { .. } => Message::NetResult {
                        change: Some(CHANGE.to_owned()),
                        rule: Some("n3".to_owned()),
                    },
                    _ => Message::NetResult {
                        change: None,
                        rule: None,
                    },
                };
                log.lock().unwrap().push(envelope.request);
                let _ = (&stream).write_all(&encode_message(6, &reply));
            }
        });
        seen
    }

    fn service_with_fake() -> (TempDir, crate::Service, Arc<Mutex<Vec<Request>>>) {
        let tmp = TempDir::new("relay");
        let socket = tmp.path().join("calistod.sock");
        let seen = fake_calistod(&socket);
        let relay = Arc::new(Relay::new(socket, Box::new(|_| barita())));
        let service = crate::Service::start_with_relay(
            &tmp.path().join("r.sock"),
            Vec::new(),
            &calisto_core::Config::default(),
            &tmp.path().join("state"),
            None,
            relay,
        )
        .expect("service starts");
        (tmp, service, seen)
    }

    fn add() -> Request {
        Request::NetRuleAdd {
            app: "desktop:firefox".to_owned(),
            dest: None,
        }
    }

    fn reply(reader: &mut BufReader<std::os::unix::net::UnixStream>) -> Message {
        read_message(reader).expect("a reply")
    }

    #[test]
    fn keep_from_another_connection_is_refused() {
        let (_tmp, service, seen) = service_with_fake();
        let mut a = connect(&service);
        send_at(&mut a, 6, add());
        let mut a_reader = BufReader::new(a.try_clone().unwrap());
        assert_eq!(
            reply(&mut a_reader),
            Message::NetResult {
                change: Some(CHANGE.to_owned()),
                rule: Some("n3".to_owned())
            }
        );
        // Another connection, even of the same process, cannot keep or revert it.
        for request in [
            Request::NetKeep {
                change: CHANGE.to_owned(),
            },
            Request::NetRevert {
                change: CHANGE.to_owned(),
            },
        ] {
            let mut b = connect(&service);
            send_at(&mut b, 6, request);
            let Message::Error(e) = reply(&mut BufReader::new(b)) else {
                panic!("not an error")
            };
            assert_eq!(e.code, ErrorCode::Unauthorized);
        }
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "only the add reached calistod"
        );
        // A change nobody made is refused the same way.
        let mut c = connect(&service);
        send_at(
            &mut c,
            6,
            Request::NetKeep {
                change: "f".repeat(32),
            },
        );
        let Message::Error(e) = reply(&mut BufReader::new(c)) else {
            panic!("not an error")
        };
        assert_eq!(e.code, ErrorCode::Unauthorized);
        // The connection that got the id keeps it, on the same connection.
        send_at(
            &mut a,
            6,
            Request::NetKeep {
                change: CHANGE.to_owned(),
            },
        );
        assert_eq!(
            reply(&mut a_reader),
            Message::NetResult {
                change: None,
                rule: None
            }
        );
        assert_eq!(seen.lock().unwrap().len(), 2);
        // The id is spent.
        send_at(
            &mut a,
            6,
            Request::NetRevert {
                change: CHANGE.to_owned(),
            },
        );
        assert!(
            matches!(reply(&mut a_reader), Message::Error(e) if e.code == ErrorCode::Unauthorized)
        );
    }

    #[test]
    fn calistod_not_running_is_unavailable() {
        let tmp = TempDir::new("relay");
        let relay = Relay::new(tmp.path().join("none.sock"), Box::new(|_| barita()));
        let peer = relay.peer(1);
        let Message::Error(e) = relay.handle(&peer, &add(), Instant::now()) else {
            panic!("not an error")
        };
        assert_eq!(
            (e.code, e.message.as_str()),
            (ErrorCode::Unavailable, NOT_RUNNING)
        );
    }

    #[test]
    fn change_ids_expire_after_120_seconds_and_stay_16() {
        let tmp = TempDir::new("relay");
        let relay = Relay::new(tmp.path().join("none.sock"), Box::new(|_| barita()));
        let peer = relay.peer(1);
        let t0 = Instant::now();
        relay.remember(&peer, CHANGE, Some("n1"), t0);
        assert!(
            relay
                .change_of("n1", t0 + Duration::from_secs(119))
                .is_some()
        );
        assert!(
            relay
                .change_of("n1", t0 + Duration::from_secs(120))
                .is_none()
        );
        for k in 0..20 {
            relay.remember(&peer, &format!("{k:032x}"), Some(&format!("n{k}")), t0);
        }
        assert_eq!(relay.lock().changes.len(), 16);
        assert!(relay.change_of("n0", t0).is_none());
    }

    #[test]
    fn the_notice_fires_only_without_a_holder() {
        let tmp = TempDir::new("relay");
        let socket = tmp.path().join("calistod.sock");
        let _seen = fake_calistod(&socket);
        let relay = Relay::new(socket, Box::new(|_| barita()));
        let now = Instant::now();
        let rule = NetRuleItem {
            key: "n3".to_owned(),
            id: "n3".to_owned(),
            app: "desktop:firefox".to_owned(),
            dest: Some(calisto_proto::RuleDest::Name(NameDest {
                name: "x.example".to_owned(),
                subdomains: false,
            })),
            state: calisto_proto::RuleState::Pending,
            since: "2026-12-25T10:00:00Z".to_owned(),
            hits: 0,
            addresses: 0,
            cgroups: 1,
            hits_today: None,
            name: Some("Firefox".to_owned()),
        };
        let pending = PendingItem {
            key: "pending".to_owned(),
            change_rule: "n3".to_owned(),
            deadline: "2026-12-25T10:01:00Z".to_owned(),
        };
        let fire = |relay: &Relay| {
            let hold = relay.hold("n3", now);
            WindowNotifier::default().observe(
                Some(&pending),
                &hold,
                std::slice::from_ref(&rule),
                60,
            )
        };
        // 1. The CLI (pid 200) asked and nobody watches net_rules: the notice carries the change.
        let cli = relay.peer(200);
        assert!(matches!(
            relay.handle(&cli, &add(), now),
            Message::NetResult { .. }
        ));
        let notice = fire(&relay).expect("a notice without a holder");
        assert_eq!(notice.keep.as_deref(), Some(CHANGE));
        // 2. Another process (pid 300) watches net_rules: the CLI's change is still unheld.
        relay.subscribed(1, 300);
        assert!(fire(&relay).is_some());
        // 3. The asking process itself has net_rules open (Barita): no notice.
        relay.subscribed(2, 200);
        assert_eq!(relay.hold("n3", now), Hold::Held);
        assert_eq!(fire(&relay), None);
        // 4. Barita closes: the notice fires.
        relay.unsubscribed(2);
        assert!(fire(&relay).is_some());
        // 5. While an add is in flight the answer waits.
        relay.lock().inflight = 1;
        assert_eq!(relay.hold("n3", now), Hold::Wait);
        assert_eq!(fire(&relay), None);
        // 6. A window this session did not relay has no change to keep, but still notifies.
        relay.lock().inflight = 0;
        assert_eq!(relay.hold("n9", now), Hold::Free(None));
    }
}
