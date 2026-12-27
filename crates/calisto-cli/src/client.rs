//! A blocking client of the session socket: one request, or a subscription.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use calisto_proto::{
    Action, Area, ErrorCode, LATEST_VERSION, MAX_MESSAGE_BYTES, Message, PROTOCOL_VERSION,
    ProtocolError, Request, RequestEnvelope, decode_message, encode_request,
};

/// A `get` may wait 2 s inside the service; this leaves room beyond it.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum ClientError {
    /// Nothing listens on the socket path.
    NotRunning,
    NoSocket,
    Io(io::Error),
    Protocol(ProtocolError),
    BadMessage(String),
    /// The service closed the connection before a message.
    Closed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::copy::client_error(self))
    }
}

impl std::error::Error for ClientError {}

/// How long a service that systemd already calls active may take to open its socket.
const START_WAIT: Duration = Duration::from_secs(5);

/// A service that accepts nobody blocks `connect` for ever once its queue is full.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

fn connect_once(socket: &Path) -> Result<UnixStream, ClientError> {
    let (tx, rx) = mpsc::sync_channel(1);
    let path = socket.to_owned();
    // The thread of a connect that never ends goes with the process.
    thread::spawn(move || {
        let _ = tx.send(UnixStream::connect(path));
    });
    let connected = rx
        .recv_timeout(CONNECT_TIMEOUT)
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    connected.map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ClientError::NotRunning,
        _ => ClientError::Io(e),
    })
}

/// Right after `systemctl --user restart` the unit is active and the socket is not there yet: waits
/// for it, once per process.
fn connect(socket: &Path) -> Result<UnixStream, ClientError> {
    static WAITED: AtomicBool = AtomicBool::new(false);
    connect_waiting(
        socket,
        &|| is_the_units(socket) && !WAITED.swap(true, Ordering::Relaxed) && unit_active(),
        START_WAIT,
    )
}

fn connect_waiting(
    socket: &Path,
    starting: &dyn Fn() -> bool,
    wait: Duration,
) -> Result<UnixStream, ClientError> {
    let mut outcome = connect_once(socket);
    if matches!(outcome, Err(ClientError::NotRunning)) && starting() {
        let until = Instant::now() + wait;
        while matches!(outcome, Err(ClientError::NotRunning)) && Instant::now() < until {
            thread::sleep(Duration::from_millis(50));
            outcome = connect_once(socket);
        }
    }
    outcome
}

/// Whether the systemd unit is the one that opens `socket`: not with a path from the environment.
fn is_the_units(socket: &Path) -> bool {
    std::env::var_os(calisto_session::SOCKET_ENV).is_none()
        && calisto_session::socket_path().is_ok_and(|path| path == socket)
}

fn unit_active() -> bool {
    let spec = calisto_core::ChildSpec {
        argv: &[
            "/usr/bin/systemctl",
            "--user",
            "--quiet",
            "is-active",
            "calisto-session.service",
        ],
        stdout_cap: 256,
        deadline: Duration::from_secs(2),
    };
    calisto_core::run_child(&spec, &AtomicBool::new(false)).is_ok()
}

/// The version that added the handed files.
const HANDED_VERSION: u32 = 10;

/// A withdrawal asks the document portal three times, each with its own 5 s inside the service.
const WITHDRAW_TIMEOUT: Duration = Duration::from_secs(20);

/// The version that added the net requests.
const NET_VERSION: u32 = 6;

/// Version 1 unless an area needs more. `hello` asks at the newest version: a version-1
/// answer always says `observe`, whatever the service does.
fn version_of(request: &Request) -> u32 {
    let areas: &[Area] = match request {
        // Services gained unit fields in version 5, connections and destinations their block marks
        // in version 6: older versions strip them. Profile areas start at the latest so that
        // `perfil` speaks it, and fall back to an older service. The overview says since 11 whether an
        // application that needs X11 can be isolated.
        Request::Hello
        | Request::Get {
            area:
                Area::Overview
                | Area::Services
                | Area::Connections
                | Area::Destinations
                | Area::Profiles
                | Area::ProfileCandidates,
            ..
        } => return LATEST_VERSION,
        Request::Handed { .. } => return HANDED_VERSION,
        Request::Act { actions, .. } if withdraws(actions) => return HANDED_VERSION,
        // Never retried at an older version, so asked at the one that added them.
        Request::NetRuleAdd { .. }
        | Request::NetRuleRemove { .. }
        | Request::NetKeep { .. }
        | Request::NetRevert { .. }
        | Request::NetResume => return NET_VERSION,
        Request::Get { area, .. } => std::slice::from_ref(area),
        Request::Subscribe { areas, .. } => {
            // These items gained fields in versions 4 to 6.
            if areas.iter().any(|a| {
                matches!(
                    a,
                    Area::Journal | Area::Services | Area::Connections | Area::Destinations
                )
            }) {
                return LATEST_VERSION;
            }
            areas
        }
        _ => &[],
    };
    floor_of(areas)
}

fn withdraws(actions: &[Action]) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, Action::HandedWithdraw { .. }))
}

/// One request of `calisto perfil`. Reads fall back to an older service; a change goes at the latest.
///
/// # Errors
/// As [`request`].
pub fn request_profile(socket: &Path, asked: &Request) -> Result<Message, ClientError> {
    match asked {
        Request::Get { .. } | Request::Handed { .. } => request(socket, asked),
        Request::Act { actions, .. } if withdraws(actions) => {
            request_within(socket, asked, WITHDRAW_TIMEOUT)
        }
        _ => request_at(socket, asked, LATEST_VERSION),
    }
}

/// The version the areas need at least; the one asked when the service does not know the newest.
fn floor_of(areas: &[Area]) -> u32 {
    areas
        .iter()
        .map(|area| area.min_version())
        .fold(PROTOCOL_VERSION, u32::max)
}

/// The version to ask again at when `line` refuses `asked` as too new: the newest the service lists, and
/// never below `floor`, what the request needs. `None` when `line` is the answer.
fn older_version(line: &[u8], floor: u32, asked: u32) -> Option<u32> {
    match decode(line) {
        Ok(Message::Error(e)) if e.code == ErrorCode::IncompatibleVersion && asked > floor => Some(
            e.supported_versions
                .into_iter()
                .filter(|v| (floor..asked).contains(v))
                .max()
                .unwrap_or(floor),
        ),
        _ => None,
    }
}

fn send_at(stream: &mut UnixStream, request: &Request, version: u32) -> Result<(), ClientError> {
    let line = encode_request(&RequestEnvelope {
        version,
        request: request.clone(),
    });
    stream.write_all(&line).map_err(ClientError::Io)
}

/// One message line, newline included, or `Closed` at end of stream.
fn read_line(reader: &mut BufReader<UnixStream>) -> Result<Vec<u8>, ClientError> {
    let mut line = Vec::new();
    let limit = u64::try_from(MAX_MESSAGE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let read = reader
        .by_ref()
        .take(limit)
        .read_until(b'\n', &mut line)
        .map_err(ClientError::Io)?;
    if read == 0 {
        return Err(ClientError::Closed);
    }
    if line.last() != Some(&b'\n') {
        return Err(ClientError::BadMessage(
            "message without end or larger than 1 MiB".to_owned(),
        ));
    }
    Ok(line)
}

fn decode(line: &[u8]) -> Result<Message, ClientError> {
    decode_message(line)
        .map(|(_, message)| message)
        .map_err(ClientError::Protocol)
}

/// The reply line of one request, as it arrived.
///
/// # Errors
/// `NotRunning` when nothing listens; otherwise I/O or framing failures.
pub fn request_line(socket: &Path, request: &Request) -> Result<Vec<u8>, ClientError> {
    let ask = |version: u32| {
        let mut stream = connect(socket)?;
        stream
            .set_read_timeout(Some(REPLY_TIMEOUT))
            .map_err(ClientError::Io)?;
        send_at(&mut stream, request, version)?;
        read_line(&mut BufReader::new(stream))
    };
    let version = version_of(request);
    let line = ask(version)?;
    // A service older than this command line: ask again at the newest version it knows.
    let floor = match request {
        Request::Hello => PROTOCOL_VERSION,
        Request::Get { area, .. } => area.min_version(),
        _ => version,
    };
    match older_version(&line, floor, version) {
        Some(older) => ask(older),
        None => Ok(line),
    }
}

/// `request` at an explicit protocol version, for a service known to speak it.
///
/// # Errors
/// As [`request`].
pub fn request_at(socket: &Path, request: &Request, version: u32) -> Result<Message, ClientError> {
    let mut stream = connect(socket)?;
    stream
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(ClientError::Io)?;
    send_at(&mut stream, request, version)?;
    decode(&read_line(&mut BufReader::new(stream))?)
}

/// One request and its decoded reply. An `error` message is returned, not raised.
///
/// # Errors
/// As [`request_line`], plus a reply that is not a message.
pub fn request(socket: &Path, request: &Request) -> Result<Message, ClientError> {
    decode(&request_line(socket, request)?)
}

/// [`request_at`] the newest version for a request the service answers only when its work is done:
/// reading, downloading or extracting an image.
///
/// # Errors
/// As [`request`].
pub fn request_within(
    socket: &Path,
    request: &Request,
    timeout: Duration,
) -> Result<Message, ClientError> {
    let mut stream = connect(socket)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(ClientError::Io)?;
    send_at(&mut stream, request, LATEST_VERSION)?;
    decode(&read_line(&mut BufReader::new(stream))?)
}

/// A password prompt (polkit, up to 120 s inside `calistod`) sits behind a net request.
const NET_REPLY_TIMEOUT: Duration = Duration::from_secs(130);

/// One connection that carries several net requests: the session lets only the connection that
/// got a change id keep or revert it (B14).
pub struct NetConn {
    reader: BufReader<UnixStream>,
}

impl NetConn {
    /// # Errors
    /// `NotRunning` when nothing listens; otherwise I/O.
    pub fn open(socket: &Path) -> Result<NetConn, ClientError> {
        let stream = connect(socket)?;
        stream
            .set_read_timeout(Some(NET_REPLY_TIMEOUT))
            .map_err(ClientError::Io)?;
        Ok(NetConn {
            reader: BufReader::new(stream),
        })
    }

    /// One net request and its decoded reply; an `error` message is returned, not raised.
    ///
    /// # Errors
    /// I/O, framing, or a service that closed the connection.
    pub fn ask(&mut self, request: &Request) -> Result<Message, ClientError> {
        send_at(self.reader.get_mut(), request, version_of(request))?;
        decode(&read_line(&mut self.reader)?)
    }
}

/// Subscribes and hands each message line, as it arrived, to `on` until it returns false.
///
/// # Errors
/// `NotRunning`, or `Closed` when the service ends the stream.
pub fn subscribe_lines(
    socket: &Path,
    areas: &[Area],
    on: &mut dyn FnMut(&[u8]) -> bool,
) -> Result<(), ClientError> {
    let request = Request::Subscribe {
        areas: areas.to_vec(),
        app: None,
    };
    let open = |version: u32| {
        let mut stream = connect(socket)?;
        send_at(&mut stream, &request, version)?;
        let mut reader = BufReader::new(stream);
        let first = read_line(&mut reader)?;
        Ok::<_, ClientError>((reader, first))
    };
    let version = version_of(&request);
    let (mut reader, mut line) = open(version)?;
    // A service that does not know the newest version is asked again at the newest it knows.
    if let Some(older) = older_version(&line, floor_of(areas), version) {
        (reader, line) = open(older)?;
    }
    if !on(&line) {
        return Ok(());
    }
    loop {
        if !on(&read_line(&mut reader)?) {
            return Ok(());
        }
    }
}

/// Subscribes and hands each decoded message to `on` until it returns false.
///
/// # Errors
/// As [`subscribe_lines`], plus a line that is not a message.
pub fn subscribe(
    socket: &Path,
    areas: &[Area],
    on: &mut dyn FnMut(Message) -> bool,
) -> Result<(), ClientError> {
    let mut failure = None;
    subscribe_lines(socket, areas, &mut |line| match decode(line) {
        Ok(message) => on(message),
        Err(e) => {
            failure = Some(e);
            false
        }
    })?;
    failure.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::thread;

    use calisto_core::Config;
    use calisto_proto::{Action, ErrorCode};
    use calisto_session::Service;

    use super::*;

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(label: &str) -> Tmp {
            let path =
                std::env::temp_dir().join(format!("calisto-cli-{label}-{}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Tmp(path)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_service_that_accepts_nobody_does_not_hold_the_command() {
        let path = std::env::temp_dir().join(format!("calisto-full-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // Nobody accepts: connections pile up until the queue is full.
        let mut held = Vec::new();
        let refused = loop {
            assert!(held.len() < 10_000, "the queue never filled");
            let (tx, rx) = mpsc::sync_channel(1);
            let to = path.clone();
            thread::spawn(move || {
                let _ = tx.send(UnixStream::connect(to));
            });
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(stream) => held.push(stream.unwrap()),
                Err(_) => break connect_once(&path),
            }
        };
        let _ = std::fs::remove_file(&path);
        assert!(
            matches!(&refused, Err(ClientError::Io(e)) if e.kind() == io::ErrorKind::TimedOut),
            "{refused:?}"
        );
    }

    #[test]
    fn a_missing_socket_is_not_running() {
        let tmp = Tmp::new("missing");
        let err = request(&tmp.0.join("none.sock"), &Request::Hello).unwrap_err();
        assert!(matches!(err, ClientError::NotRunning), "{err:?}");
        drop(UnixListener::bind(tmp.0.join("dead.sock")).unwrap());
        let err = request(&tmp.0.join("dead.sock"), &Request::Hello).unwrap_err();
        assert!(matches!(err, ClientError::NotRunning), "{err:?}");
    }

    #[test]
    fn hello_falls_back_to_version_one_for_an_older_service() {
        use std::io::{BufRead, BufReader, Write};
        let tmp = Tmp::new("old");
        let socket = tmp.0.join("calisto.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let old_service = thread::spawn(move || {
            let mut versions = Vec::new();
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let asked: serde_json::Value = serde_json::from_str(&line).unwrap();
                versions.push(asked["version"].as_u64().unwrap());
                let reply = if versions.len() == 1 {
                    r#"{"version":1,"message":{"type":"error","code":"incompatible_version","message":"old","supported_versions":[1]}}"#
                } else {
                    r#"{"version":1,"message":{"type":"hello","service":"calisto-session","calisto_version":"0.2.0","supported_versions":[1],"mode":"observe","areas":{}}}"#
                };
                writeln!(stream, "{reply}").unwrap();
            }
            versions
        });
        let Message::Hello(hello) = request(&socket, &Request::Hello).unwrap() else {
            panic!("not a hello")
        };
        assert_eq!(hello.calisto_version, "0.2.0");
        assert_eq!(
            old_service.join().unwrap(),
            [u64::from(calisto_proto::LATEST_VERSION), 1]
        );
    }

    #[test]
    fn hello_get_and_subscribe_against_a_live_service() {
        let tmp = Tmp::new("live");
        let socket = tmp.0.join("calisto.sock");
        let service = Service::start(
            &socket,
            Vec::new(),
            &Config::default(),
            &tmp.0.join("state"),
        )
        .unwrap();
        service.publisher().disabled(Area::Drift);

        let Message::Hello(hello) = request(&socket, &Request::Hello).unwrap() else {
            panic!("not a hello")
        };
        assert_eq!(hello.areas.len(), Area::ALL.len());
        assert_eq!(hello.mode, calisto_proto::Mode::Observe);
        let Message::Error(error) = request(
            &socket,
            &Request::Get {
                area: Area::Drift,
                app: None,
            },
        )
        .unwrap() else {
            panic!("not an error")
        };
        assert_eq!(error.code, ErrorCode::Unavailable);

        let mut seen = Vec::new();
        let socket2 = socket.clone();
        let publisher = service.publisher();
        let poke = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            publisher.unavailable(Area::Sensors, "later");
            drop(socket2);
        });
        subscribe(&socket, &[Area::Drift, Area::Sensors], &mut |message| {
            seen.push(message);
            seen.len() < 3
        })
        .unwrap();
        poke.join().unwrap();
        assert!(matches!(
            seen[0],
            Message::Unavailable {
                area: Area::Drift,
                ..
            }
        ));
        assert!(matches!(
            seen[1],
            Message::Unavailable {
                area: Area::Sensors,
                ..
            }
        ));
        assert!(
            matches!(&seen[2], Message::Unavailable { area: Area::Sensors, reason, .. } if reason == "later")
        );
    }

    #[test]
    fn a_subscription_with_the_journal_or_services_asks_for_the_latest_version() {
        let subscribe = |areas: &[Area]| Request::Subscribe {
            areas: areas.to_vec(),
            app: None,
        };
        assert_eq!(version_of(&subscribe(&[Area::Journal])), LATEST_VERSION);
        assert_eq!(
            version_of(&subscribe(&[Area::Sensors, Area::Services])),
            LATEST_VERSION
        );
        assert_eq!(version_of(&subscribe(&[Area::Sensors])), PROTOCOL_VERSION);
        assert_eq!(version_of(&subscribe(&[Area::Flatpak])), 2);
    }

    #[test]
    fn a_subscription_falls_back_for_a_service_that_does_not_know_the_latest() {
        use std::io::{BufRead, BufReader, Write};
        let tmp = Tmp::new("old-subscribe");
        let socket = tmp.0.join("calisto.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let old_service = thread::spawn(move || {
            let mut versions = Vec::new();
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let asked: serde_json::Value = serde_json::from_str(&line).unwrap();
                versions.push(asked["version"].as_u64().unwrap());
                let reply = if versions.len() == 1 {
                    r#"{"version":2,"message":{"type":"error","code":"incompatible_version","message":"old","supported_versions":[1,2]}}"#
                } else {
                    r#"{"version":2,"message":{"type":"unavailable","area":"journal","reason":"later"}}"#
                };
                writeln!(stream, "{reply}").unwrap();
            }
            versions
        });
        let mut got = Vec::new();
        subscribe_lines(&socket, &[Area::Journal], &mut |line| {
            got.push(line.to_vec());
            false
        })
        .unwrap();
        assert_eq!(got.len(), 1);
        assert!(String::from_utf8_lossy(&got[0]).contains("later"));
        assert_eq!(old_service.join().unwrap(), [u64::from(LATEST_VERSION), 2]);
    }

    #[test]
    fn a_service_that_is_starting_is_waited_for_and_a_stopped_one_is_not() {
        let dir = std::env::temp_dir().join(format!("calisto-cli-wait-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let wait = Duration::from_secs(20);
        let started = Instant::now();
        let stopped = connect_waiting(&path, &|| false, wait);
        assert!(matches!(stopped, Err(ClientError::NotRunning)));
        assert!(started.elapsed() < Duration::from_secs(5));
        let late = path.clone();
        let service = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            std::os::unix::net::UnixListener::bind(late).unwrap()
        });
        assert!(connect_waiting(&path, &|| true, wait).is_ok());
        drop(service.join().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refusal_is_asked_again_at_the_newest_version_the_service_knows() {
        let refusal = |versions: &str| {
            format!(
                r#"{{"version":1,"message":{{"type":"error","code":"incompatible_version","message":"old","supported_versions":[{versions}]}}}}"#
            )
        };
        let older = |versions, floor| older_version(refusal(versions).as_bytes(), floor, 6);
        assert_eq!(older("1,2,3,4,5", 1), Some(5));
        assert_eq!(older("1,2", 1), Some(2));
        // Nothing usable listed: the floor, so the service's own refusal reaches the person.
        assert_eq!(older("1,2", 3), Some(3));
        assert_eq!(older("", 1), Some(1));
        assert_eq!(older("7,8", 1), Some(1));
        assert_eq!(older("1,2,3,4,5", 6), None);
        let other = br#"{"version":1,"message":{"type":"error","code":"busy","message":"x"}}"#;
        assert_eq!(older_version(other, 1, 6), None);
    }

    #[test]
    fn connections_fall_back_to_version_three() {
        use std::io::{BufRead, BufReader, Write};
        let tmp = Tmp::new("old-connections");
        let socket = tmp.0.join("calisto.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let old_service = thread::spawn(move || {
            let mut versions = Vec::new();
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let asked: serde_json::Value = serde_json::from_str(&line).unwrap();
                versions.push(asked["version"].as_u64().unwrap());
                let reply = if versions.len() == 1 {
                    r#"{"version":3,"message":{"type":"error","code":"incompatible_version","message":"old","supported_versions":[1,2,3]}}"#
                } else {
                    r#"{"version":3,"message":{"type":"unavailable","area":"connections","reason":"later"}}"#
                };
                writeln!(stream, "{reply}").unwrap();
            }
            versions
        });
        let get = Request::Get {
            area: Area::Connections,
            app: None,
        };
        let line = request_line(&socket, &get).unwrap();
        assert!(String::from_utf8_lossy(&line).contains("later"));
        assert_eq!(old_service.join().unwrap(), [u64::from(LATEST_VERSION), 3]);
    }

    #[test]
    fn the_handed_requests_are_sent_at_version_10() {
        let list = Request::Handed {
            name: "mpv".to_owned(),
        };
        let act = Request::Act {
            dry_run: false,
            actions: vec![Action::HandedWithdraw {
                name: "mpv".to_owned(),
                ids: None,
            }],
        };
        assert_eq!((version_of(&list), version_of(&act)), (10, 10));
        let profiles = Request::Get {
            area: Area::Profiles,
            app: None,
        };
        assert_eq!(version_of(&profiles), LATEST_VERSION);
    }

    #[test]
    fn an_older_service_still_answers_the_profiles_and_refuses_the_handed_files() {
        use std::io::{BufRead, BufReader, Write};
        let tmp = Tmp::new("old-profiles");
        let socket = tmp.0.join("calisto.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let old_service = thread::spawn(move || {
            let mut versions = Vec::new();
            for stream in listener.incoming().take(3) {
                let mut stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let asked: serde_json::Value = serde_json::from_str(&line).unwrap();
                versions.push(asked["version"].as_u64().unwrap());
                let reply = if versions.last() >= Some(&10) {
                    r#"{"version":1,"message":{"type":"error","code":"incompatible_version","message":"old","supported_versions":[1,2,3,4,5,6,7,8,9]}}"#
                } else {
                    r#"{"version":9,"message":{"type":"unavailable","area":"profiles","revision":1,"reason":"later"}}"#
                };
                writeln!(stream, "{reply}").unwrap();
            }
            versions
        });
        let get = Request::Get {
            area: Area::Profiles,
            app: None,
        };
        let got = request_profile(&socket, &get).unwrap();
        assert!(matches!(got, Message::Unavailable { .. }), "{got:?}");
        let handed = Request::Handed {
            name: "mpv".to_owned(),
        };
        let got = request_profile(&socket, &handed).unwrap();
        assert!(
            matches!(&got, Message::Error(e) if e.code == ErrorCode::IncompatibleVersion),
            "{got:?}"
        );
        assert_eq!(old_service.join().unwrap(), [11, 9, 10]);
    }

    #[test]
    fn items_with_later_fields_are_asked_at_the_latest_version() {
        let get = |area| Request::Get { area, app: None };
        assert_eq!(version_of(&Request::NetResume), NET_VERSION);
        assert_eq!(version_of(&get(Area::Services)), LATEST_VERSION);
        assert_eq!(version_of(&get(Area::Overview)), LATEST_VERSION);
        assert_eq!(version_of(&get(Area::Connections)), LATEST_VERSION);
        assert_eq!(version_of(&get(Area::Destinations)), LATEST_VERSION);
        assert_eq!(version_of(&get(Area::Sensors)), PROTOCOL_VERSION);
    }
}
