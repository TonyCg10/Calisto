//! A blocking client of the session socket: one request, or a subscription.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use calisto_proto::{
    Area, MAX_MESSAGE_BYTES, Message, PROTOCOL_VERSION, ProtocolError, Request, RequestEnvelope,
    decode_message, encode_request,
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

fn connect(socket: &Path) -> Result<UnixStream, ClientError> {
    UnixStream::connect(socket).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => ClientError::NotRunning,
        _ => ClientError::Io(e),
    })
}

fn send(stream: &mut UnixStream, request: &Request) -> Result<(), ClientError> {
    let areas: Vec<Area> = match request {
        Request::Get { area } => vec![*area],
        Request::Subscribe { areas } => areas.clone(),
        _ => Vec::new(),
    };
    // Version 1 unless an area needs version 2.
    let version = areas
        .iter()
        .map(|area| area.min_version())
        .fold(PROTOCOL_VERSION, u32::max);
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
    let mut stream = connect(socket)?;
    stream
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(ClientError::Io)?;
    send(&mut stream, request)?;
    read_line(&mut BufReader::new(stream))
}

/// One request and its decoded reply. An `error` message is returned, not raised.
///
/// # Errors
/// As [`request_line`], plus a reply that is not a message.
pub fn request(socket: &Path, request: &Request) -> Result<Message, ClientError> {
    decode(&request_line(socket, request)?)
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
    let mut stream = connect(socket)?;
    send(
        &mut stream,
        &Request::Subscribe {
            areas: areas.to_vec(),
        },
    )?;
    let mut reader = BufReader::new(stream);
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
    use calisto_proto::ErrorCode;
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
    fn a_missing_socket_is_not_running() {
        let tmp = Tmp::new("missing");
        let err = request(&tmp.0.join("none.sock"), &Request::Hello).unwrap_err();
        assert!(matches!(err, ClientError::NotRunning), "{err:?}");
        drop(UnixListener::bind(tmp.0.join("dead.sock")).unwrap());
        let err = request(&tmp.0.join("dead.sock"), &Request::Hello).unwrap_err();
        assert!(matches!(err, ClientError::NotRunning), "{err:?}");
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
        assert_eq!(hello.areas.len(), 8);
        let Message::Error(error) = request(&socket, &Request::Get { area: Area::Drift }).unwrap()
        else {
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
}
