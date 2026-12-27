//! The calistod socket: safe bind at mode 0666, connection limits, the 10 s read deadline and per-request
//! polkit (read, and the password for a network change).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use calisto_proto::{
    AppKind, Area, ErrorCode, MAX_REQUEST_BYTES, Message, ProtocolError, Request, RuleDest,
    decode_request, encode_message,
};
use nix::sys::socket::{getsockopt, sockopt};

use crate::log;
use crate::polkit::{ACTION_ID, Authority, MODIFY, Peer};

pub const DEFAULT_SOCKET: &str = "/run/calisto/calistod.sock";
pub const MAX_PER_UID: usize = 8;
pub const MAX_TOTAL: usize = 32;
pub const READ_DEADLINE: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_POLL: Duration = Duration::from_millis(100);
const SUBSCRIBER_QUEUE: usize = 256;
const MAX_SUBSCRIBER_NOISE: usize = 64 * 1024;
/// calistod speaks protocol v6 only (v3 plus the network rules of F7).
pub const VERSION: u32 = 6;

/// One encoded message line, shared by every subscriber it goes to.
pub type Line = Arc<Vec<u8>>;

/// Bytes one subscriber may have waiting; past it the subscriber is dropped.
const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;
/// Total time one line may take to leave, however slowly the reader drains it.
const LINE_DEADLINE: Duration = Duration::from_secs(10);

/// Sending side of a subscriber queue, bounded in lines and in bytes.
pub struct Queue {
    tx: SyncSender<Line>,
    bytes: Arc<AtomicUsize>,
}

/// Receiving side of a subscriber queue.
pub struct Lines {
    rx: mpsc::Receiver<Line>,
    bytes: Arc<AtomicUsize>,
}

impl Queue {
    #[must_use]
    pub fn channel(depth: usize) -> (Queue, Lines) {
        let (tx, rx) = mpsc::sync_channel(depth);
        let bytes = Arc::new(AtomicUsize::new(0));
        (
            Queue {
                tx,
                bytes: Arc::clone(&bytes),
            },
            Lines { rx, bytes },
        )
    }

    /// Queues a line; `false` when the queue is full, over its byte budget or closed.
    #[must_use]
    pub fn try_send(&self, line: Line) -> bool {
        let len = line.len();
        if self.bytes.load(Ordering::Relaxed).saturating_add(len) > MAX_QUEUED_BYTES {
            return false;
        }
        self.bytes.fetch_add(len, Ordering::Relaxed);
        if self.tx.try_send(line).is_err() {
            self.bytes.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }
}

impl Lines {
    fn settle(&self, line: &Line) {
        self.bytes.fetch_sub(line.len(), Ordering::Relaxed);
    }

    fn recv(&self) -> Option<Line> {
        let line = self.rx.recv().ok()?;
        self.settle(&line);
        Some(line)
    }

    #[cfg(test)]
    #[must_use]
    pub fn try_recv(&self) -> Option<Line> {
        let line = self.rx.try_recv().ok()?;
        self.settle(&line);
        Some(line)
    }
}

/// What a connection thread asks of the service loop.
pub enum Command {
    Hello {
        reply: Sender<Message>,
    },
    Get {
        area: Area,
        app: Option<String>,
        reply: Sender<Message>,
    },
    Subscribe {
        id: u64,
        areas: Vec<Area>,
        app: Option<String>,
        queue: Queue,
    },
    Drop(u64),
    /// A network rule request; `requester` is the asking peer's identity key, for the `self` rule.
    Net {
        request: NetRequest,
        requester: Option<String>,
        reply: Sender<Message>,
    },
    /// New cgroups from the `cgroup_mkdir` ring, sent by its own thread as they arrive.
    Cgroups(Vec<calisto_core::net::CgroupEvent>),
}

/// The five requests of protocol v6 that change network rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetRequest {
    Add { app: String, dest: Option<RuleDest> },
    Remove { id: String },
    Keep { change: String },
    Revert { change: String },
    Resume,
}

impl NetRequest {
    /// Adding, removing and resuming ask for the password; keep and revert end a change already asked
    /// for (spec 6.5: no second password).
    #[must_use]
    pub fn needs_password(&self) -> bool {
        matches!(
            self,
            NetRequest::Add { .. } | NetRequest::Remove { .. } | NetRequest::Resume
        )
    }
}

#[derive(Debug)]
pub struct BoundSocket {
    pub listener: UnixListener,
    path: PathBuf,
    ino: (u64, u64),
}

impl BoundSocket {
    /// Removes the socket file, but only the one this service made.
    pub fn remove(&self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && (meta.dev(), meta.ino()) == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn prepare(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    if !parent.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} does not exist", parent.display()),
        ));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        ));
    }
    if UnixStream::connect(path).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another service listens on {}", path.display()),
        ));
    }
    fs::remove_file(path)
}

/// Binds `path` with mode `0666`: made in a private directory, restricted, then moved into place.
///
/// # Errors
/// A regular file or a live socket is at the path, or the filesystem fails.
pub fn bind(path: &Path) -> io::Result<BoundSocket> {
    prepare(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    let staging = parent.join(format!(".calistod-bind-{}", std::process::id()));
    let staged = staging.join("s");
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&staging);
    fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let result = (|| {
        let listener = UnixListener::bind(&staged)?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o666))?;
        fs::rename(&staged, path)?;
        let meta = fs::symlink_metadata(path)?;
        listener.set_nonblocking(true)?;
        Ok(BoundSocket {
            listener,
            path: path.to_owned(),
            ino: (meta.dev(), meta.ino()),
        })
    })();
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&staging);
    result
}

/// Live connections, in total and per uid.
#[derive(Default)]
struct Limits {
    total: usize,
    per_uid: HashMap<u32, usize>,
}

struct Slot {
    limits: Arc<Mutex<Limits>>,
    uid: u32,
}

impl Slot {
    fn take(limits: &Arc<Mutex<Limits>>, uid: u32) -> Option<Slot> {
        let mut held = limits.lock().ok()?;
        let mine = held.per_uid.get(&uid).copied().unwrap_or(0);
        if held.total >= MAX_TOTAL || mine >= MAX_PER_UID {
            return None;
        }
        held.total += 1;
        held.per_uid.insert(uid, mine + 1);
        Some(Slot {
            limits: Arc::clone(limits),
            uid,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut held) = self.limits.lock() {
            held.total = held.total.saturating_sub(1);
            let left = held
                .per_uid
                .get(&self.uid)
                .copied()
                .unwrap_or(1)
                .saturating_sub(1);
            if left == 0 {
                held.per_uid.remove(&self.uid);
            } else {
                held.per_uid.insert(self.uid, left);
            }
        }
    }
}

fn peer_of(stream: &UnixStream) -> Option<Peer> {
    let cred = getsockopt(stream, sockopt::PeerCredentials).ok()?;
    let pidfd = getsockopt(stream, sockopt::PeerPidfd).ok()?;
    Some(Peer {
        uid: cred.uid(),
        pid: cred.pid(),
        pidfd,
    })
}

/// The identity key of the peer's cgroup, unless it names only an executable.
fn requester_of(peer: &Peer) -> Option<String> {
    let tgid = u32::try_from(peer.pid).ok()?;
    let cgroup = crate::service::read_proc_cgroup(std::path::Path::new("/proc"), tgid)?;
    let who = calisto_core::identify(&cgroup, None);
    (!matches!(who.kind, AppKind::Exe | AppKind::Unknown)).then(|| who.key(&cgroup))
}

fn write_message(mut stream: &UnixStream, message: &Message) -> io::Result<()> {
    stream.write_all(&encode_message(VERSION, message))
}

fn refuse(stream: &UnixStream, code: ErrorCode, text: &str) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = write_message(stream, &Message::Error(ProtocolError::new(code, text)));
    let _ = stream.shutdown(Shutdown::Both);
}

/// One request line within `READ_DEADLINE` in total, so a trickle cannot hold a thread.
fn read_request(mut stream: &UnixStream, limit: Duration) -> Result<Vec<u8>, ProtocolError> {
    let invalid = |message: &str| ProtocolError::new(ErrorCode::InvalidRequest, message);
    let deadline = Instant::now() + limit;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(invalid("no complete request within the read deadline"));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| invalid("cannot read request"))?;
        match stream.read(&mut chunk) {
            Ok(0) => return Err(invalid("connection closed before the end of the request")),
            Ok(n) => {
                buffer.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
                    buffer.truncate(end + 1);
                    return Ok(buffer);
                }
                if buffer.len() > MAX_REQUEST_BYTES {
                    return Err(invalid("request is larger than 64 KiB"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(invalid("no complete request within the read deadline"));
            }
            Err(_) => return Err(invalid("cannot read request")),
        }
    }
}

pub fn accept_loop(
    bound: &BoundSocket,
    tx: &Sender<Command>,
    authority: &Arc<dyn Authority>,
    running: &AtomicBool,
    read_deadline: Duration,
) {
    let limits = Arc::new(Mutex::new(Limits::default()));
    while running.load(Ordering::Acquire) {
        match bound.listener.accept() {
            Ok((stream, _)) => {
                let Some(peer) = peer_of(&stream) else {
                    refuse(
                        &stream,
                        ErrorCode::Unauthorized,
                        "peer identity unavailable",
                    );
                    continue;
                };
                let Some(slot) = Slot::take(&limits, peer.uid) else {
                    refuse(&stream, ErrorCode::Busy, "too many connections");
                    continue;
                };
                let (tx, authority) = (tx.clone(), Arc::clone(authority));
                let spawned = thread::Builder::new()
                    .name("calistod-conn".to_owned())
                    .spawn(move || {
                        serve(
                            &stream,
                            &peer,
                            &tx,
                            authority.as_ref(),
                            &slot,
                            read_deadline,
                        );
                    });
                if let Err(e) = spawned {
                    log::warn(&format!("cannot start a connection thread: {e}"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(e) => {
                if matches!(e.raw_os_error(), Some(9 | 22 | 88)) {
                    log::warn(&format!("accept failed for good: {e}"));
                    break;
                }
                thread::sleep(ACCEPT_POLL);
            }
        }
    }
}

fn ask<T>(tx: &Sender<Command>, command: impl FnOnce(Sender<T>) -> Command) -> Option<T> {
    let (reply, wait) = mpsc::channel();
    tx.send(command(reply)).ok()?;
    wait.recv_timeout(REPLY_TIMEOUT).ok()
}

fn serve(
    stream: &UnixStream,
    peer: &Peer,
    tx: &Sender<Command>,
    authority: &dyn Authority,
    _slot: &Slot,
    read_deadline: Duration,
) {
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let line = match read_request(stream, read_deadline) {
        Ok(line) => line,
        Err(error) => {
            let _ = write_message(stream, &Message::Error(error));
            return;
        }
    };
    // Authorised before the request is parsed beyond its size.
    if !authority.allowed(peer, ACTION_ID) {
        refuse(
            stream,
            ErrorCode::Unauthorized,
            "not authorised to read connections",
        );
        return;
    }
    let request = match decode_request(&line) {
        Ok(request) if request.version == VERSION => request,
        Ok(_) => {
            let mut error = ProtocolError::new(
                ErrorCode::IncompatibleVersion,
                "calistod speaks version 6 only",
            );
            error.supported_versions = vec![VERSION];
            let _ = write_message(stream, &Message::Error(error));
            return;
        }
        Err(error) => {
            let _ = write_message(stream, &Message::Error(error));
            return;
        }
    };
    let reply = match request.request {
        Request::Hello => ask(tx, |reply| Command::Hello { reply }),
        Request::Get { area, app } => ask(tx, |reply| Command::Get { area, app, reply }),
        Request::Subscribe { areas, app } => {
            subscribe(stream, tx, areas, app);
            return;
        }
        Request::ProfileFind { .. } => Some(Message::Error(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "calistod serves no profiles",
        ))),
        Request::Handed { .. } => Some(Message::Error(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "calistod serves no profiles",
        ))),
        Request::AppimageInspect { .. } | Request::AppimageCheck { .. } => Some(Message::Error(
            ProtocolError::new(ErrorCode::InvalidRequest, "calistod serves no AppImages"),
        )),
        Request::Act { .. } | Request::Undo { .. } | Request::Scan { .. } | Request::ScanStop => {
            Some(Message::Error(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "calistod serves no actions",
            )))
        }
        Request::NetRuleAdd { app, dest } => {
            net(stream, peer, tx, authority, NetRequest::Add { app, dest })
        }
        Request::NetRuleRemove { id } => {
            net(stream, peer, tx, authority, NetRequest::Remove { id })
        }
        Request::NetKeep { change } => {
            net(stream, peer, tx, authority, NetRequest::Keep { change })
        }
        Request::NetRevert { change } => {
            net(stream, peer, tx, authority, NetRequest::Revert { change })
        }
        Request::NetResume => net(stream, peer, tx, authority, NetRequest::Resume),
    };
    let message = reply.unwrap_or_else(|| {
        Message::Error(ProtocolError::new(
            ErrorCode::Unavailable,
            "the service is stopping",
        ))
    });
    let _ = write_message(stream, &message);
    let _ = stream.shutdown(Shutdown::Both);
}

/// Asks for the password when the request needs it (the connection thread waits, not the service loop),
/// then hands the request to the service.
fn net(
    stream: &UnixStream,
    peer: &Peer,
    tx: &Sender<Command>,
    authority: &dyn Authority,
    request: NetRequest,
) -> Option<Message> {
    // Read before the dialog: after minutes of it the pid may name another process.
    let requester = requester_of(peer);
    if request.needs_password() {
        // The dialog may take minutes; the reply must still be writable after it.
        let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
        if !authority.allowed(peer, MODIFY) {
            return Some(Message::Error(ProtocolError::new(
                ErrorCode::Unauthorized,
                "not authorised to change network rules",
            )));
        }
    }
    ask(tx, |reply| Command::Net {
        request,
        requester,
        reply,
    })
}

static NEXT_SUBSCRIBER: AtomicU64 = AtomicU64::new(1);

fn subscribe(stream: &UnixStream, tx: &Sender<Command>, areas: Vec<Area>, app: Option<String>) {
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let id = NEXT_SUBSCRIBER.fetch_add(1, Ordering::Relaxed);
    let (queue, lines) = Queue::channel(SUBSCRIBER_QUEUE);
    let writer_tx = tx.clone();
    let writer = thread::Builder::new()
        .name("calistod-sub".to_owned())
        .spawn(move || write_lines(id, &writer_stream, &lines, &writer_tx));
    if writer.is_err()
        || tx
            .send(Command::Subscribe {
                id,
                areas,
                app,
                queue,
            })
            .is_err()
    {
        return;
    }
    let _ = stream.set_read_timeout(None);
    let mut reader = stream;
    let mut noise = 0;
    let mut sink = [0u8; 256];
    while let Ok(n) = reader.read(&mut sink) {
        noise += n;
        if n == 0 || noise > MAX_SUBSCRIBER_NOISE {
            break;
        }
    }
    let _ = tx.send(Command::Drop(id));
    let _ = stream.shutdown(Shutdown::Both);
}

fn write_line(mut stream: &UnixStream, line: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + LINE_DEADLINE;
    let mut rest = line;
    while !rest.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match stream.write(rest) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => rest = &rest[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_lines(id: u64, stream: &UnixStream, lines: &Lines, tx: &Sender<Command>) {
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    while let Some(line) = lines.recv() {
        if write_line(stream, &line).is_err() {
            break;
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    let _ = tx.send(Command::Drop(id));
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::sync::atomic::AtomicBool;

    use calisto_proto::Message;

    use super::*;
    use crate::polkit::FakeAuthority;
    use crate::testutil::TempDir;

    struct Harness {
        _tmp: TempDir,
        path: PathBuf,
        running: Arc<AtomicBool>,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.running.store(false, Ordering::Release);
        }
    }

    /// A socket served by the real accept loop; the "service" answers every `get` with `unavailable`.
    fn serve_with(allow: bool, deadline: Duration) -> Harness {
        let tmp = TempDir::new("sock");
        let path = tmp.path().join("calistod.sock");
        let bound = Arc::new(bind(&path).unwrap());
        let running = Arc::new(AtomicBool::new(true));
        let (tx, rx) = mpsc::channel::<Command>();
        thread::spawn(move || {
            while let Ok(command) = rx.recv() {
                if let Command::Get { reply, .. } | Command::Hello { reply } = command {
                    let _ = reply.send(Message::Error(ProtocolError::new(
                        ErrorCode::Unavailable,
                        "served",
                    )));
                }
            }
        });
        let authority: Arc<dyn Authority> = Arc::new(FakeAuthority(Box::new(move |_, _| allow)));
        let flag = Arc::clone(&running);
        thread::spawn(move || accept_loop(&bound, &tx, &authority, &flag, deadline));
        Harness {
            _tmp: tmp,
            path,
            running,
        }
    }

    fn reply_of(stream: &UnixStream) -> Message {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        serde_json::from_value(value["message"].clone()).unwrap()
    }

    fn error_code(message: &Message) -> ErrorCode {
        match message {
            Message::Error(e) => e.code,
            other => panic!("not an error: {other:?}"),
        }
    }

    const HELLO6: &[u8] = b"{\"version\":6,\"request\":{\"type\":\"hello\"}}\n";

    #[test]
    fn a_refused_peer_gets_unauthorized_and_no_item() {
        let h = serve_with(false, Duration::from_secs(2));
        let mut s = UnixStream::connect(&h.path).unwrap();
        s.write_all(HELLO6).unwrap();
        assert_eq!(error_code(&reply_of(&s)), ErrorCode::Unauthorized);
    }

    #[test]
    fn an_allowed_peer_is_served_and_the_socket_is_world_connectable() {
        let h = serve_with(true, Duration::from_secs(2));
        let mode = fs::metadata(&h.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o666);
        let mut s = UnixStream::connect(&h.path).unwrap();
        s.write_all(HELLO6).unwrap();
        let reply = reply_of(&s);
        assert!(
            matches!(&reply, Message::Error(e) if e.message == "served"),
            "{reply:?}"
        );
    }

    #[test]
    fn version_three_is_incompatible() {
        let h = serve_with(true, Duration::from_secs(2));
        let mut s = UnixStream::connect(&h.path).unwrap();
        s.write_all(b"{\"version\":3,\"request\":{\"type\":\"hello\"}}\n")
            .unwrap();
        let reply = reply_of(&s);
        assert_eq!(error_code(&reply), ErrorCode::IncompatibleVersion);
    }

    #[test]
    fn the_ninth_connection_of_a_uid_is_busy_and_others_still_work_after() {
        let h = serve_with(true, Duration::from_secs(3));
        let held: Vec<UnixStream> = (0..MAX_PER_UID)
            .map(|_| UnixStream::connect(&h.path).unwrap())
            .collect();
        thread::sleep(Duration::from_millis(300));
        let ninth = UnixStream::connect(&h.path).unwrap();
        assert_eq!(error_code(&reply_of(&ninth)), ErrorCode::Busy);
        drop(held);
        thread::sleep(Duration::from_millis(300));
        let mut again = UnixStream::connect(&h.path).unwrap();
        again.write_all(HELLO6).unwrap();
        assert!(matches!(reply_of(&again), Message::Error(e) if e.message == "served"));
    }

    #[test]
    fn seventy_kib_without_a_newline_is_invalid() {
        let h = serve_with(true, Duration::from_secs(3));
        let mut s = UnixStream::connect(&h.path).unwrap();
        s.write_all(&vec![b'x'; 70 * 1024]).unwrap();
        assert_eq!(error_code(&reply_of(&s)), ErrorCode::InvalidRequest);
    }

    #[test]
    fn a_peer_that_never_sends_a_newline_times_out_and_others_are_served() {
        let h = serve_with(true, Duration::from_millis(400));
        let mut slow = UnixStream::connect(&h.path).unwrap();
        slow.write_all(b"{\"version\":3").unwrap();
        let mut fast = UnixStream::connect(&h.path).unwrap();
        fast.write_all(HELLO6).unwrap();
        assert!(matches!(reply_of(&fast), Message::Error(e) if e.message == "served"));
        assert_eq!(error_code(&reply_of(&slow)), ErrorCode::InvalidRequest);
    }
}
