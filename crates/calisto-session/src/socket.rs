//! The session socket: path, safe binding, accept loop and per-connection protocol I/O.

use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use calisto_proto::{
    ActionResult, ErrorCode, MAX_REQUEST_BYTES, Message, PROTOCOL_VERSION, ProtocolError, Reason,
    Request, ResultStatus, decode_request, encode_message,
};

use crate::actions::{Job, Lanes};
use crate::appimage;
use crate::broker::{Command, Line};
use crate::log;
use crate::profiles::handed;
use crate::relay::Relay;
use crate::scan::jobs::{Jobs, Refusal};

pub const SOCKET_ENV: &str = "CALISTO_SOCKET";
const DEFAULT_SOCKET_NAME: &str = "calisto.sock";
const ACCEPT_POLL: Duration = Duration::from_millis(100);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
/// A reply from the broker takes at most the 2 s of a waiting `get`.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Actions wait for the worker: polkit's temporary authorization is per action id, so one batch can
/// prompt three times at 300 s each, and a stop or start waits 30 s for its job.
const ACTION_TIMEOUT: Duration = Duration::from_secs(960);
/// A connection that made a net request waits this long for the next one (a change id lives 120 s).
const NET_IDLE: Duration = Duration::from_secs(90);
const MAX_CONNECTIONS: usize = 64;
const SUBSCRIBER_QUEUE: usize = 256;
/// A subscriber may send nothing useful after its request; more than this ends it.
const MAX_SUBSCRIBER_NOISE: usize = 64 * 1024;

#[derive(Debug)]
pub enum SocketError {
    MissingRuntimeDirectory,
    InvalidPath(PathBuf),
    MissingParent(PathBuf),
    /// Something other than a socket is at the path.
    OccupiedPath(PathBuf),
    /// A socket at the path still accepts connections.
    AlreadyRunning(PathBuf),
    Io {
        path: PathBuf,
        action: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocketError::MissingRuntimeDirectory => {
                write!(f, "neither {SOCKET_ENV} nor XDG_RUNTIME_DIR is set")
            }
            SocketError::InvalidPath(path) => {
                write!(f, "{} is not a usable socket path", path.display())
            }
            SocketError::MissingParent(path) => write!(f, "{} does not exist", path.display()),
            SocketError::OccupiedPath(path) => {
                write!(f, "{} exists and is not a socket", path.display())
            }
            SocketError::AlreadyRunning(path) => {
                write!(f, "another service already listens on {}", path.display())
            }
            SocketError::Io {
                path,
                action,
                source,
            } => {
                write!(f, "cannot {action} {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for SocketError {}

/// `$CALISTO_SOCKET`, else `$XDG_RUNTIME_DIR/calisto.sock`. Creates nothing.
///
/// # Errors
/// `MissingRuntimeDirectory` when neither variable names a path.
pub fn socket_path() -> Result<PathBuf, SocketError> {
    if let Some(path) = env::var_os(SOCKET_ENV).filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .ok_or(SocketError::MissingRuntimeDirectory)?;
    Ok(PathBuf::from(runtime).join(DEFAULT_SOCKET_NAME))
}

fn io_error(path: &Path, action: &'static str) -> impl FnOnce(io::Error) -> SocketError {
    let path = path.to_owned();
    move |source| SocketError::Io {
        path,
        action,
        source,
    }
}

/// Device and inode of the socket file, to remove only the one this service made.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct SocketIdentity(u64, u64);

impl SocketIdentity {
    pub(crate) fn read(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        Ok(SocketIdentity(meta.dev(), meta.ino()))
    }
}

pub(crate) struct BoundSocket {
    pub(crate) listener: UnixListener,
    pub(crate) identity: SocketIdentity,
}

/// Refuses a regular file or a live socket; removes a dead socket.
fn prepare(path: &Path) -> Result<(), SocketError> {
    let parent = path
        .parent()
        .ok_or_else(|| SocketError::InvalidPath(path.to_owned()))?;
    if !parent.is_dir() {
        return Err(SocketError::MissingParent(parent.to_owned()));
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error(path, "inspect")(e)),
    };
    if !meta.file_type().is_socket() {
        return Err(SocketError::OccupiedPath(path.to_owned()));
    }
    if UnixStream::connect(path).is_ok() {
        return Err(SocketError::AlreadyRunning(path.to_owned()));
    }
    fs::remove_file(path).map_err(io_error(path, "remove the stale socket"))
}

/// Binds `path` with mode `0600` from the first moment it is visible: the socket is made
/// and restricted inside a private `0700` directory, then moved into place.
///
/// # Errors
/// `OccupiedPath`, `AlreadyRunning`, or the filesystem failing.
pub(crate) fn bind(path: &Path) -> Result<BoundSocket, SocketError> {
    prepare(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| SocketError::InvalidPath(path.to_owned()))?;
    let staging = parent.join(format!(".calisto-bind-{}", std::process::id()));
    let staged = staging.join("s");
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&staging);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(io_error(&staging, "create"))?;
    let result = (|| {
        let listener = UnixListener::bind(&staged).map_err(io_error(&staged, "bind"))?;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o600))
            .map_err(io_error(&staged, "restrict"))?;
        fs::rename(&staged, path).map_err(io_error(path, "move the socket to"))?;
        let identity = SocketIdentity::read(path).map_err(io_error(path, "inspect"))?;
        listener
            .set_nonblocking(true)
            .map_err(io_error(path, "configure"))?;
        Ok(BoundSocket { listener, identity })
    })();
    let _ = fs::remove_file(&staged);
    let _ = fs::remove_dir(&staging);
    result
}

struct LiveGuard(Arc<AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Only a broken descriptor ends the loop; everything else `accept` reports passes.
fn accept_error_is_fatal(error: &io::Error) -> bool {
    const EBADF: i32 = 9;
    const EINVAL: i32 = 22;
    const ENOTSOCK: i32 = 88;
    matches!(error.raw_os_error(), Some(EBADF | EINVAL | ENOTSOCK))
}

pub(crate) fn accept_loop(
    listener: &UnixListener,
    tx: &Sender<Command>,
    lanes: &Lanes,
    relay: &Arc<Relay>,
    scans: Option<&Jobs>,
    running: &std::sync::atomic::AtomicBool,
) {
    let live = Arc::new(AtomicUsize::new(0));
    while running.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if live.load(Ordering::Acquire) >= MAX_CONNECTIONS {
                    refuse_busy(&stream);
                    continue;
                }
                live.fetch_add(1, Ordering::AcqRel);
                let guard = LiveGuard(Arc::clone(&live));
                let (tx, lanes, relay) = (tx.clone(), lanes.clone(), Arc::clone(relay));
                let (peer, scans) = (peer_pid(&stream), scans.cloned());
                let spawned = thread::Builder::new()
                    .name("calisto-conn".to_owned())
                    .spawn(move || {
                        serve(&stream, &tx, &lanes, scans.as_ref(), &relay, peer, &guard);
                    });
                if let Err(e) = spawned {
                    log::warn(&format!("cannot start a connection thread: {e}"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(e) if accept_error_is_fatal(&e) => {
                log::warn(&format!(
                    "accept failed for good ({e}); the socket answers no more"
                ));
                break;
            }
            Err(_) => thread::sleep(ACCEPT_POLL),
        }
    }
}

fn write_message(mut stream: &UnixStream, version: u32, message: &Message) -> io::Result<()> {
    stream.write_all(&encode_message(version, message))
}

fn refuse_busy(stream: &UnixStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let error = ProtocolError::new(ErrorCode::Busy, "too many connections");
    let _ = write_message(stream, PROTOCOL_VERSION, &Message::Error(error));
}

/// One request line within [`IO_TIMEOUT`] in total, so a slow trickle cannot hold a thread.
fn read_request(mut stream: &UnixStream, limit: Duration) -> Result<Vec<u8>, ProtocolError> {
    let invalid = |message: String| ProtocolError::new(ErrorCode::InvalidRequest, message);
    let deadline = Instant::now() + limit;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(invalid("no complete request in time".to_owned()));
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| invalid(format!("cannot read request: {e}")))?;
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(invalid(
                    "connection closed before the end of the request".to_owned(),
                ));
            }
            Ok(n) => {
                buffer.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
                    buffer.truncate(end + 1);
                    return Ok(buffer);
                }
                if buffer.len() > MAX_REQUEST_BYTES {
                    return Err(invalid("request is larger than 64 KiB".to_owned()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(invalid("no complete request in time".to_owned()));
            }
            Err(e) => return Err(invalid(format!("cannot read request: {e}"))),
        }
    }
}

fn ask<T>(tx: &Sender<Command>, command: impl FnOnce(Sender<T>) -> Command) -> Option<T> {
    let (reply, wait) = mpsc::channel();
    tx.send(command(reply)).ok()?;
    wait.recv_timeout(REPLY_TIMEOUT).ok()
}

/// The process on the other end, from `SO_PEERCRED`; `None` when the kernel does not say.
fn peer_pid(stream: &UnixStream) -> Option<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    let credentials = getsockopt(stream, PeerCredentials).ok()?;
    u32::try_from(credentials.pid()).ok().filter(|pid| *pid > 0)
}

fn is_net(request: &Request) -> bool {
    matches!(
        request,
        Request::NetRuleAdd { .. }
            | Request::NetRuleRemove { .. }
            | Request::NetKeep { .. }
            | Request::NetRevert { .. }
            | Request::NetResume
    )
}

/// Net requests share a connection: the one that got a change id is the one that may keep or
/// revert it (B14). The connection ends after `NET_IDLE` of silence, at the client's hang-up, or
/// at a request that is not a net request.
fn serve_net(
    stream: &UnixStream,
    mut version: u32,
    first: Request,
    relay: &Relay,
    pid: Option<u32>,
) {
    let peer = relay.peer(pid.unwrap_or(0));
    let mut request = first;
    loop {
        let reply = relay.handle(&peer, &request, Instant::now());
        if write_message(stream, version, &reply).is_err() {
            break;
        }
        match read_request(stream, NET_IDLE).and_then(|line| decode_request(&line)) {
            Ok(next) if is_net(&next.request) => {
                version = next.version;
                request = next.request;
            }
            Ok(next) => {
                let error = ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "this connection takes network requests only",
                );
                let _ = write_message(stream, next.version, &Message::Error(error));
                break;
            }
            Err(error) => {
                let _ = write_message(stream, version, &Message::Error(error));
                break;
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn serve(
    stream: &UnixStream,
    tx: &Sender<Command>,
    lanes: &Lanes,
    scans: Option<&Jobs>,
    relay: &Relay,
    peer: Option<u32>,
    _guard: &LiveGuard,
) {
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let request = read_request(stream, IO_TIMEOUT).and_then(|line| decode_request(&line));
    let request = match request {
        Ok(envelope) => envelope,
        Err(error) => {
            let _ = write_message(stream, PROTOCOL_VERSION, &Message::Error(error));
            return;
        }
    };
    let version = request.version;
    let reply = match request.request {
        Request::Hello => ask(tx, |reply| Command::Hello { version, reply }),
        Request::Get { area, app } => ask(tx, |reply| Command::Get {
            area,
            version,
            app,
            reply,
        }),
        Request::Subscribe { areas, app } => {
            subscribe(stream, tx, relay, version, areas, app);
            return;
        }
        net @ (Request::NetRuleAdd { .. }
        | Request::NetRuleRemove { .. }
        | Request::NetKeep { .. }
        | Request::NetRevert { .. }
        | Request::NetResume) => {
            serve_net(stream, version, net, relay, peer);
            return;
        }
        request @ (Request::Act { .. } | Request::Undo { .. } | Request::ProfileFind { .. }) => {
            let (reply, wait) = mpsc::channel();
            // A dry run changes nothing and never queues behind an apply that waits on a prompt.
            let lane = match request {
                Request::Act { dry_run: true, .. } => &lanes.dry,
                _ => &lanes.apply,
            };
            lane.send(Job {
                request,
                reply,
                peer,
            })
            .ok()
            .and_then(|()| wait.recv_timeout(ACTION_TIMEOUT).ok())
            .map(|message| for_version(message, version))
        }
        Request::Scan { what, path } => Some(Message::Result(match scans {
            None => refused(Reason::Disabled),
            Some(scans) => match scans.request(what, path.as_deref()) {
                Ok(()) => applied(),
                Err(Refusal::Busy) => refused(Reason::Busy),
                Err(Refusal::Disabled) => refused(Reason::Disabled),
                Err(Refusal::InvalidTarget) => refused(Reason::InvalidTarget),
            },
        })),
        Request::AppimageInspect { path } => Some(match lanes.appimages.as_deref() {
            None => unavailable_appimages(),
            Some(hub) => match hub.inspect(&path) {
                Ok(found) => Message::Inspected(Box::new(found)),
                Err(failure) => Message::Result(refused(failure.reason)),
            },
        }),
        Request::AppimageCheck { name } => Some(match lanes.appimages.as_deref() {
            None => unavailable_appimages(),
            Some(hub) => match appimage::check(&hub.env, name.as_deref()) {
                Ok(results) => {
                    hub.touch();
                    Message::Checked { results }
                }
                Err(failure) => Message::Result(refused(failure.reason)),
            },
        }),
        Request::Handed { name } => Some(match &lanes.handed {
            None => Message::Error(ProtocolError::new(
                ErrorCode::Unavailable,
                "profiles are not available",
            )),
            Some((env, documents)) => handed::answer(env, documents, &name),
        }),
        Request::ScanStop => {
            if let Some(scans) = scans {
                scans.stop();
            }
            Some(Message::Result(applied()))
        }
    };
    let message = reply.unwrap_or_else(|| {
        Message::Error(ProtocolError::new(
            ErrorCode::Unavailable,
            "the service is stopping",
        ))
    });
    let _ = write_message(stream, version, &message);
    let _ = stream.shutdown(Shutdown::Both);
}

fn unavailable_appimages() -> Message {
    Message::Error(ProtocolError::new(
        ErrorCode::Unavailable,
        "AppImage support is not available",
    ))
}

/// A word a peer's version does not have is sent as the closest one it does (N15).
fn for_version(mut message: Message, version: u32) -> Message {
    if version < 9
        && let Message::Result(result) = &mut message
        && result.reason == Some(Reason::Appimage)
    {
        result.reason = Some(Reason::InvalidTarget);
    }
    message
}

fn applied() -> ActionResult {
    ActionResult {
        status: ResultStatus::Applied,
        dry_run: false,
        undo_id: None,
        reason: None,
        warnings: Vec::new(),
        effects: Vec::new(),
        protected_by: Vec::new(),
        job: None,
    }
}

fn refused(reason: Reason) -> ActionResult {
    ActionResult::failure(ResultStatus::Refused, reason, false)
}

static NEXT_SUBSCRIBER: AtomicU64 = AtomicU64::new(1);

fn subscribe(
    stream: &UnixStream,
    tx: &Sender<Command>,
    relay: &Relay,
    version: u32,
    areas: Vec<calisto_proto::Area>,
    app: Option<String>,
) {
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let id = NEXT_SUBSCRIBER.fetch_add(1, Ordering::Relaxed);
    let watches_rules = areas.contains(&calisto_proto::Area::NetRules);
    if watches_rules {
        relay.subscribed(id, peer_pid(stream).unwrap_or(0));
    }
    let (queue, lines) = mpsc::sync_channel::<Line>(SUBSCRIBER_QUEUE);
    let writer_tx = tx.clone();
    let writer = thread::Builder::new()
        .name("calisto-sub".to_owned())
        .spawn(move || write_lines(id, &writer_stream, &lines, &writer_tx));
    if writer.is_err()
        || tx
            .send(Command::Subscribe {
                id,
                version,
                areas,
                app,
                queue,
            })
            .is_err()
    {
        relay.unsubscribed(id);
        return;
    }
    // Wait for the client to hang up; the writer thread owns everything that is sent.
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
    if watches_rules {
        relay.unsubscribed(id);
    }
    let _ = tx.send(Command::Drop(id));
    let _ = stream.shutdown(Shutdown::Both);
}

/// Sends queued lines until the broker drops the queue or a write fails or times out.
fn write_lines(id: u64, mut stream: &UnixStream, lines: &Receiver<Line>, tx: &Sender<Command>) {
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    while let Ok(line) = lines.recv() {
        if stream.write_all(&line).is_err() {
            break;
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
    let _ = tx.send(Command::Drop(id));
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn a_regular_file_at_the_socket_path_is_refused() {
        let tmp = TempDir::new("sock");
        let path = tmp.path().join("calisto.sock");
        fs::write(&path, "precious").unwrap();
        assert!(matches!(bind(&path), Err(SocketError::OccupiedPath(_))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "precious");
    }

    #[test]
    fn a_dead_socket_is_replaced() {
        let tmp = TempDir::new("sock");
        let path = tmp.path().join("calisto.sock");
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let bound = bind(&path).unwrap();
        assert!(UnixStream::connect(&path).is_ok());
        drop(bound);
    }

    #[test]
    fn a_live_socket_is_refused() {
        let tmp = TempDir::new("sock");
        let path = tmp.path().join("calisto.sock");
        let _first = bind(&path).unwrap();
        assert!(matches!(bind(&path), Err(SocketError::AlreadyRunning(_))));
    }

    #[test]
    fn the_socket_mode_is_0600() {
        let tmp = TempDir::new("sock");
        let path = tmp.path().join("calisto.sock");
        let _bound = bind(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let leftovers: Vec<_> = fs::read_dir(tmp.path()).unwrap().collect();
        assert_eq!(leftovers.len(), 1, "the staging directory is removed");
    }

    #[test]
    fn a_missing_parent_is_reported() {
        let tmp = TempDir::new("sock");
        let path = tmp.path().join("no/such/calisto.sock");
        assert!(matches!(bind(&path), Err(SocketError::MissingParent(_))));
    }

    #[test]
    fn socket_the_peer_pid_reaches_the_job_and_dry_runs_take_their_own_lane() {
        use std::io::Write;

        use calisto_proto::{Action, RequestEnvelope, Scope, encode_request};

        let tmp = TempDir::new("sock-peer");
        let path = tmp.path().join("calisto.sock");
        let bound = bind(&path).unwrap();
        let ((apply, apply_rx), (dry, dry_rx)) = (mpsc::channel(), mpsc::channel());
        let (tx, _commands) = mpsc::channel();
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let accept = thread::spawn({
            let (lanes, running) = (
                Lanes {
                    apply,
                    dry,
                    appimages: None,
                    handed: None,
                },
                Arc::clone(&running),
            );
            let relay = Arc::new(Relay::system(tmp.path().join("calistod.sock")));
            move || accept_loop(&bound.listener, &tx, &lanes, &relay, None, &running)
        });
        for (dry_run, lane) in [(false, &apply_rx), (true, &dry_rx)] {
            let mut stream = UnixStream::connect(&path).unwrap();
            let request = Request::Act {
                dry_run,
                actions: vec![Action::UnitStop {
                    scope: Scope::User,
                    unit: "a.service".to_owned(),
                }],
            };
            stream
                .write_all(&encode_request(&RequestEnvelope {
                    version: 5,
                    request,
                }))
                .unwrap();
            let job = lane.recv_timeout(Duration::from_secs(5)).expect("a job");
            assert_eq!(job.peer, Some(std::process::id()));
        }
        assert!(apply_rx.try_recv().is_err() && dry_rx.try_recv().is_err());
        running.store(false, Ordering::Release);
        accept.join().unwrap();
    }
}
