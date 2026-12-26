//! A fake `clamd` for tests: a thread on the socket path that answers by the content of the file it is handed.

use std::fs::File;
use std::io::{self, IoSliceMut, Write};
use std::mem::MaybeUninit;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

use std::path::Path;

use super::engine::{Engine, EngineSpec, Launch, Running};

#[derive(Default)]
pub(crate) struct Fake {
    pub(crate) launches: AtomicU32,
    /// Launches that exit at once without a socket.
    pub(crate) fail_starts: AtomicU32,
    /// Milliseconds each scan takes, to keep a job in flight.
    pub(crate) delay_ms: AtomicU32,
    /// The content (first 64 bytes, trimmed) of every file handed to the engine, in order.
    pub(crate) scanned: Mutex<Vec<String>>,
}

pub(crate) struct FakeLaunch(pub(crate) Arc<Fake>);

pub(crate) struct FakeRunning {
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Running for FakeRunning {
    fn has_exited(&mut self) -> bool {
        self.exited.load(Ordering::Acquire)
    }
    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
    fn last_error(&self) -> String {
        "ERROR: boom".to_owned()
    }
}

impl Launch for FakeLaunch {
    fn launch(&self, spec: &EngineSpec) -> io::Result<Box<dyn Running>> {
        self.0.launches.fetch_add(1, Ordering::AcqRel);
        let stop = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let failing = self
            .0
            .fail_starts
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        if failing {
            exited.store(true, Ordering::Release);
            return Ok(Box::new(FakeRunning {
                stop,
                exited,
                handle: None,
            }));
        }
        let listener = UnixListener::bind(spec.socket())?;
        listener.set_nonblocking(true)?;
        let handle = thread::spawn({
            let (stop, exited, fake) =
                (Arc::clone(&stop), Arc::clone(&exited), Arc::clone(&self.0));
            move || {
                serve(&listener, &stop, &fake);
                // Like a killed `clamd`, the socket file stays.
                exited.store(true, Ordering::Release);
            }
        });
        Ok(Box::new(FakeRunning {
            stop,
            exited,
            handle: Some(handle),
        }))
    }
}

fn serve(listener: &UnixListener, stop: &AtomicBool, fake: &Fake) {
    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if !answer(stream, stop, fake) {
                    return;
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// One connection. `false`: the fake "crashed".
fn answer(mut stream: UnixStream, stop: &AtomicBool, fake: &Fake) -> bool {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut bytes = Vec::new();
    let mut fd = None;
    while !(bytes.contains(&0) && (fd.is_some() || bytes.starts_with(b"zPING"))) {
        let mut buf = [0_u8; 64];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let Ok(got) = recvmsg(
            &stream,
            &mut [IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::empty(),
        ) else {
            return true;
        };
        if got.bytes == 0 {
            return true;
        }
        bytes.extend_from_slice(&buf[..got.bytes]);
        for message in control.drain() {
            if let RecvAncillaryMessage::ScmRights(mut fds) = message {
                fd = fds.next().map(File::from);
            }
        }
    }
    if bytes.starts_with(b"zPING\0") {
        let _ = stream.write_all(b"PONG\0");
        return true;
    }
    // At offset 0: the descriptor shares its offset with the caller's, as with the real engine.
    let mut buf = [0_u8; 64];
    let n = fd.map_or(0, |file| {
        std::os::unix::fs::FileExt::read_at(&file, &mut buf, 0).unwrap_or(0)
    });
    let content = String::from_utf8_lossy(&buf[..n]);
    fake.scanned
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(content.trim().to_owned());
    thread::sleep(Duration::from_millis(u64::from(
        fake.delay_ms.load(Ordering::Acquire),
    )));
    match content.trim() {
        "crash" => return false,
        "hang" => {
            while !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
        }
        "garbage" => {
            let _ = stream.write_all(b"\xff\xfe\x01");
        }
        name if name.starts_with("virus") => {
            let _ = stream.write_all(b"fd[5]: Test.Sig FOUND\0");
        }
        _ => {
            let _ = stream.write_all(b"fd[5]: OK\0");
        }
    }
    true
}

/// An engine over the fake `clamd`, with program files and a signature database under `dir`.
pub(crate) fn engine(dir: &Path) -> (Engine, Arc<Fake>) {
    std::fs::create_dir_all(dir).expect("dir");
    let program = dir.join("program");
    std::fs::write(&program, b"").expect("program");
    let database = dir.join("db");
    std::fs::create_dir_all(&database).expect("db");
    std::fs::write(database.join("daily.cld"), b"").expect("daily");
    let mut spec = EngineSpec::new(&dir.join("run"), 1024);
    spec.database = database;
    for path in [
        &mut spec.bwrap,
        &mut spec.clamd,
        &mut spec.nice,
        &mut spec.ionice,
    ] {
        path.clone_from(&program);
    }
    let fake = Arc::new(Fake::default());
    let engine = Engine::new(spec, Box::new(FakeLaunch(Arc::clone(&fake))))
        .with_timings(Duration::ZERO, Duration::from_millis(500));
    (engine, fake)
}
