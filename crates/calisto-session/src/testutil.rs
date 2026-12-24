//! Test helpers: temporary directories and a raw protocol client.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use calisto_core::Config;
use calisto_proto::{Message, Request, RequestEnvelope, decode_message, encode_request};

use crate::{Service, Source};

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(label: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "calisto-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        TempDir(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn start(sources: Vec<Box<dyn Source>>) -> (TempDir, Service) {
    let tmp = TempDir::new("svc");
    let service = Service::start(
        &tmp.path().join("s.sock"),
        sources,
        &Config::default(),
        &tmp.path().join("state"),
    )
    .expect("service starts");
    (tmp, service)
}

pub(crate) fn connect(service: &Service) -> UnixStream {
    let stream = UnixStream::connect(service.path()).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream
}

pub(crate) fn send(stream: &mut UnixStream, request: Request) {
    send_at(stream, 1, request);
}

pub(crate) fn send_at(stream: &mut UnixStream, version: u32, request: Request) {
    let line = encode_request(&RequestEnvelope { version, request });
    stream.write_all(&line).expect("send");
}

pub(crate) fn read_message(reader: &mut BufReader<UnixStream>) -> Option<Message> {
    let mut line = Vec::new();
    match reader.read_until(b'\n', &mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => decode_message(&line).ok().map(|(_, message)| message),
    }
}

/// One request at `version` on its own connection, one reply.
pub(crate) fn ask_at(service: &Service, version: u32, request: Request) -> Message {
    let mut stream = connect(service);
    send_at(&mut stream, version, request);
    read_message(&mut BufReader::new(stream)).expect("a reply")
}

/// One request on its own connection, one reply.
pub(crate) fn ask(service: &Service, request: Request) -> Message {
    let mut stream = connect(service);
    send(&mut stream, request);
    read_message(&mut BufReader::new(stream)).expect("a reply")
}
