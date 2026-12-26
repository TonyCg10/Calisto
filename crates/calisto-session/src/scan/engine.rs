//! The on-demand `clamd`: started in bubblewrap, in a transient systemd user unit, on first use; handed open descriptors, stopped when idle.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IoSlice, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use calisto_core::fsutil::{create_dir_mode, write_atomic_mode};
use calisto_core::scan::{Verdict, parse_reply};
use calisto_core::{ChildError, ChildSpec, run_child};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

use super::clamd_conf::clamd_conf;

/// An empty queue this long stops the engine (it holds about 1 GiB).
pub const IDLE_STOP: Duration = Duration::from_secs(60);
/// Between `SIGTERM` and `SIGKILL` of the engine's unit.
pub const TERM_GRACE: Duration = Duration::from_secs(5);
pub const START_TRIES: u32 = 3;
pub const START_RETRY: Duration = Duration::from_secs(10);
/// One file's scan, reply included.
pub const FILE_DEADLINE: Duration = Duration::from_secs(120);
/// Unanswered files in a row before the engine counts as broken, not the files.
const MAX_MISSED: u32 = 3;
pub const REPLY_CAP: usize = 4096;
/// The last stderr line kept for the `unavailable` state.
pub const STDERR_LINE: usize = 512;
/// Loading the signatures took 3.2 to 3.7 s on the reference machine (C0); a loaded machine gets room.
const READY_DEADLINE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const ENV: &str = "/usr/bin/env";
/// `systemctl stop` on a unit that is not loaded.
const NOT_LOADED: i32 = 5;
const DATABASE_ENTRIES: usize = 256;

/// Where the engine lives and what it may see.
#[derive(Clone, Debug)]
pub struct EngineSpec {
    /// `$XDG_RUNTIME_DIR/calisto/clamd`: configuration and socket, 0700.
    pub runtime_dir: PathBuf,
    pub database: PathBuf,
    pub bwrap: PathBuf,
    pub clamd: PathBuf,
    pub nice: PathBuf,
    pub ionice: PathBuf,
    pub max_file_mib: u32,
}

impl EngineSpec {
    #[must_use]
    pub fn new(runtime_dir: &Path, max_file_mib: u32) -> EngineSpec {
        EngineSpec {
            runtime_dir: runtime_dir.to_owned(),
            database: PathBuf::from("/var/lib/clamav"),
            bwrap: PathBuf::from("/usr/bin/bwrap"),
            clamd: PathBuf::from("/usr/bin/clamd"),
            nice: PathBuf::from("/usr/bin/nice"),
            ionice: PathBuf::from("/usr/bin/ionice"),
            max_file_mib,
        }
    }

    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.runtime_dir.join("clamd.sock")
    }

    #[must_use]
    pub fn conf_path(&self) -> PathBuf {
        self.runtime_dir.join("clamd.conf")
    }
}

/// The sandbox: no network, no home, no session bus, no display socket. Sibling of
/// `calisto_aur::sandbox::bwrap_argv` with its own allowlist.
#[must_use]
pub fn bwrap_argv(spec: &EngineSpec) -> Vec<OsString> {
    let mut out = vec![spec.nice.clone().into_os_string()];
    out.extend(["-n", "19"].map(OsString::from));
    out.push(spec.ionice.clone().into_os_string());
    out.extend(["-c", "3"].map(OsString::from));
    out.push(spec.bwrap.clone().into_os_string());
    out.extend(
        [
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/bin",
            "/sbin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--ro-bind",
            "/etc/ld.so.cache",
            "/etc/ld.so.cache",
            // ClamAV 1.5 verifies the `.cvd` signatures against these certificates (C0).
            "--ro-bind-try",
            "/etc/clamav/certs",
            "/etc/clamav/certs",
        ]
        .map(OsString::from),
    );
    let bind = |out: &mut Vec<OsString>, flag: &str, path: &Path| {
        out.push(flag.into());
        out.push(path.into());
        out.push(path.into());
    };
    bind(&mut out, "--ro-bind", &spec.database);
    // No `/proc`: through `/proc/self/fd` a compromised `clamd` could reopen a handed descriptor
    // for writing. `--disable-userns` stops it from mounting a new `/proc` in a nested namespace.
    out.extend(["--dev", "/dev", "--tmpfs", "/tmp"].map(OsString::from));
    // After `--tmpfs /tmp`, which would hide a runtime directory under `/tmp` (tests).
    bind(&mut out, "--bind", &spec.runtime_dir);
    out.extend(["--clearenv", "--setenv", "LC_ALL", "C"].map(OsString::from));
    out.push(spec.clamd.clone().into_os_string());
    let mut config = OsString::from("--config-file=");
    config.push(spec.conf_path());
    out.push(config);
    out.push("--foreground".into());
    out
}

/// The unit this process runs in, from `/proc/self/cgroup`. `None` for a name with a `\\`,
/// which `systemd-run -p` unescapes into another name.
pub(crate) fn own_unit(cgroup: &str) -> Option<&str> {
    let unit = cgroup.trim_end().rsplit('/').next()?;
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.@:".contains(&b);
    (unit.ends_with(".service") && unit.bytes().all(plain)).then_some(unit)
}

/// The sandbox as a transient user unit. As a child of `calisto-session` it could not start: the
/// service has `RestrictNamespaces=yes`, and its `MemoryHigh=64M` would cover the engine's 1 GiB.
/// No `RestrictSUIDSGID=`: it disables `openat2`, which bubblewrap 0.13 needs.
/// The engine stops when `owner` stops, restarts or crashes. Not `BindsTo=`: a restart of the service
/// would start the old engine again, under a pid the new process does not know.
fn unit_argv(spec: &EngineSpec, unit: &str, owner: Option<&str>) -> Vec<OsString> {
    transient_unit(
        "Calisto antivirus engine (clamd)",
        unit,
        owner,
        &[format!("TimeoutStopSec={}", TERM_GRACE.as_secs())],
        bwrap_argv(spec),
    )
}

/// `systemd-run --user --pipe --wait` of `command` as the transient unit `unit`: hardened, stopped with
/// `owner`, `limits` (more properties) set, and the user manager's environment cut off with `env -i`, so
/// no `LD_PRELOAD` reaches the box.
pub(crate) fn transient_unit(
    description: &str,
    unit: &str,
    owner: Option<&str>,
    limits: &[String],
    command: Vec<OsString>,
) -> Vec<OsString> {
    let mut out: Vec<OsString> = [
        SYSTEMD_RUN,
        "--user",
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        "--unit",
        unit,
    ]
    .map(OsString::from)
    .to_vec();
    let mut set = |property: String| out.extend(["-p".into(), OsString::from(property)]);
    set(format!("Description={description}"));
    for property in [
        "NoNewPrivileges=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "SystemCallArchitectures=native",
    ] {
        set(property.to_owned());
    }
    for limit in limits {
        set(limit.clone());
    }
    if let Some(owner) = owner {
        set(format!("StopPropagatedFrom={owner}"));
        set(format!("After={owner}"));
    }
    out.extend(["--", ENV, "-i"].map(OsString::from));
    out.extend(command);
    out
}

/// Why the engine cannot scan at all. A file that fails to scan is `Verdict::Error` instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// `ClamAV`, bubblewrap or the signatures are not installed.
    Missing(String),
    /// The engine did not answer after its tries, or stopped twice in one job; the last stderr line.
    Unavailable(String),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Missing(what) => write!(f, "missing: {what}"),
            EngineError::Unavailable(why) => write!(f, "unavailable: {why}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// Starts the engine process; tests replace it with a fake `clamd`.
pub trait Launch: Send {
    /// # Errors
    /// The process could not be started.
    fn launch(&self, spec: &EngineSpec) -> io::Result<Box<dyn Running>>;
}

/// A started engine process.
pub trait Running: Send {
    fn has_exited(&mut self) -> bool;
    /// `SIGTERM`, then `SIGKILL` after `TERM_GRACE`; returns once it is reaped.
    fn stop(&mut self);
    fn last_error(&self) -> String;
}

/// The real launcher: `nice`, `ionice`, `bwrap`, `clamd`, in a systemd user unit of its own.
pub struct SandboxLaunch;

impl Launch for SandboxLaunch {
    fn launch(&self, spec: &EngineSpec) -> io::Result<Box<dyn Running>> {
        let unit = format!("calisto-clamd-{}.service", std::process::id());
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        // One left by a launcher that died would refuse the name.
        stop_unit(&unit);
        let argv = unit_argv(spec, &unit, own_unit(&cgroup));
        let Some((program, rest)) = argv.split_first() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty argv"));
        };
        let mut child = Command::new(program)
            .args(rest)
            .env_clear()
            // How `systemd-run` finds the user manager; `bwrap --clearenv` keeps it from `clamd`.
            .envs(std::env::var_os("XDG_RUNTIME_DIR").map(|dir| ("XDG_RUNTIME_DIR", dir)))
            .stdin(Stdio::null())
            // `clamd` prints each scanned file's real path there; nothing reads it.
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let last = Arc::new(Mutex::new(String::new()));
        if let Some(stderr) = child.stderr.take() {
            let last = Arc::clone(&last);
            let _ = thread::Builder::new()
                .name("calisto-clamd-stderr".to_owned())
                .spawn(move || keep_last_line(stderr, &last));
        }
        Ok(Box::new(SandboxChild {
            child,
            unit,
            stopped: false,
            last,
        }))
    }
}

/// Keeps the last non-empty line, cut at `STDERR_LINE` bytes; memory stays bounded.
fn keep_last_line(mut stream: impl Read, last: &Mutex<String>) {
    let mut line: Vec<u8> = Vec::with_capacity(STDERR_LINE);
    let mut chunk = [0_u8; 1024];
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        for &byte in &chunk[..n] {
            if byte == b'\n' {
                if !line.is_empty() {
                    *last.lock().unwrap_or_else(PoisonError::into_inner) =
                        String::from_utf8_lossy(&line).into_owned();
                }
                line.clear();
            } else if line.len() < STDERR_LINE {
                line.push(byte);
            }
        }
    }
    if !line.is_empty() {
        *last.lock().unwrap_or_else(PoisonError::into_inner) =
            String::from_utf8_lossy(&line).into_owned();
    }
}

/// Stops the unit and returns once it is gone: systemd sends `SIGKILL` after `TERM_GRACE`. A stop that
/// fails or takes too long is followed by a `SIGKILL` of our own.
fn stop_unit(unit: &str) {
    let ask = |argv: &[&str]| {
        run_child(
            &ChildSpec {
                argv,
                stdout_cap: REPLY_CAP,
                deadline: TERM_GRACE * 2,
            },
            &AtomicBool::new(false),
        )
    };
    match ask(&[SYSTEMCTL, "--user", "--quiet", "stop", unit]) {
        Ok(_)
        | Err(ChildError::Failed {
            code: Some(NOT_LOADED),
        }) => {}
        Err(_) => {
            let _ = ask(&[
                SYSTEMCTL,
                "--user",
                "--quiet",
                "kill",
                "--signal=KILL",
                unit,
            ]);
        }
    }
}

struct SandboxChild {
    /// `systemd-run --wait`: it ends when the unit does.
    child: Child,
    unit: String,
    stopped: bool,
    last: Arc<Mutex<String>>,
}

impl Running for SandboxChild {
    fn has_exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        // Also when `systemd-run` is gone: its unit outlives it.
        stop_unit(&self.unit);
        let until = Instant::now() + POLL * 10;
        while !self.has_exited() && Instant::now() < until {
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn last_error(&self) -> String {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for SandboxChild {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Opens a file to hand to the engine: regular files only, no symlink followed, never a
/// controlling terminal, never blocking on a FIFO. `owner`: the uid the file must belong to.
///
/// # Errors
/// The open fails, or the file is not regular, or belongs to someone else.
pub fn open_target(path: &Path, owner: Option<u32>) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(calisto_core::fsutil::open_flags(
            rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NOCTTY
                | rustix::fs::OFlags::NONBLOCK,
        ))
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if owner.is_some_and(|uid| uid != meta.uid()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owned by another user",
        ));
    }
    Ok(file)
}

/// The newest `.cvd`/`.cld` modification time; `None` when there is no signature file.
#[must_use]
pub fn newest_signatures(database: &Path) -> Option<SystemTime> {
    std::fs::read_dir(database)
        .ok()?
        .take(DATABASE_ENTRIES)
        .filter_map(Result::ok)
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.ends_with(".cvd") || name.ends_with(".cld")
        })
        .filter_map(|entry| entry.metadata().ok()?.modified().ok())
        .max()
}

/// One `clamd`, started on the first scan and stopped after `IDLE_STOP` without one.
pub struct Engine {
    spec: EngineSpec,
    launch: Box<dyn Launch>,
    running: Option<Box<dyn Running>>,
    /// When the running engine loaded its signatures.
    loaded: Option<SystemTime>,
    last_used: Instant,
    /// A job may restart a dead engine once; a second death makes the engine unavailable.
    restart_left: bool,
    started_in_job: bool,
    /// The last stop was Calisto's own, of a live engine that missed its deadline: the restart is free.
    free_restart: bool,
    /// Files in a row a live engine did not answer for.
    missed: u32,
    retry: Duration,
    file_deadline: Duration,
}

impl Engine {
    #[must_use]
    pub fn new(spec: EngineSpec, launch: Box<dyn Launch>) -> Engine {
        Engine {
            spec,
            launch,
            running: None,
            loaded: None,
            last_used: Instant::now(),
            restart_left: true,
            started_in_job: false,
            free_restart: false,
            missed: 0,
            retry: START_RETRY,
            file_deadline: FILE_DEADLINE,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_timings(mut self, retry: Duration, file_deadline: Duration) -> Engine {
        self.retry = retry;
        self.file_deadline = file_deadline;
        self
    }

    #[must_use]
    pub fn spec(&self) -> &EngineSpec {
        &self.spec
    }

    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Call before each job: resets the restart allowance and restarts an engine whose
    /// signatures are older than the database's newest file.
    pub fn begin_job(&mut self) {
        self.restart_left = true;
        self.free_restart = false;
        self.missed = 0;
        if self
            .loaded
            .zip(newest_signatures(&self.spec.database))
            .is_some_and(|(loaded, newest)| newest > loaded)
        {
            self.stop();
        }
        self.started_in_job = self.running.is_some();
    }

    /// Scans one open file. A file the engine fails on is `Ok(Verdict::Error)`; the job goes on.
    ///
    /// # Errors
    /// The engine is missing, does not start, stopped twice in this job, or left `MAX_MISSED` files in a
    /// row without an answer.
    pub fn scan(&mut self, file: &File) -> Result<Verdict, EngineError> {
        if self.running.as_mut().is_some_and(|r| r.has_exited()) {
            self.discard();
        }
        if self.running.is_none() {
            if self.started_in_job && !std::mem::take(&mut self.free_restart) {
                if !self.restart_left {
                    return Err(EngineError::Unavailable(
                        "the engine stopped twice in one job".to_owned(),
                    ));
                }
                self.restart_left = false;
            }
            self.start()?;
            self.started_in_job = true;
        }
        let reply = self.send(file);
        self.last_used = Instant::now();
        match reply {
            Ok(bytes) => {
                self.missed = 0;
                Ok(parse_reply(&bytes))
            }
            Err(e) => {
                // A dead engine uses the job's one restart. A live one that missed its deadline
                // fails this file only (spec 4): it is stopped and the next file restarts it for free.
                let died = self.exits_soon();
                self.stop();
                self.free_restart = !died;
                self.missed = if died { 0 } else { self.missed + 1 };
                if self.missed >= MAX_MISSED {
                    return Err(EngineError::Unavailable(format!(
                        "no answer for {MAX_MISSED} files in a row: {e}"
                    )));
                }
                Ok(Verdict::Error(e.to_string()))
            }
        }
    }

    /// A dropped connection can come a moment before the process is reaped.
    fn exits_soon(&mut self) -> bool {
        let until = Instant::now() + Duration::from_millis(500);
        loop {
            if self.running.as_mut().is_none_or(|r| r.has_exited()) {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stops the engine once it has had no file for `IDLE_STOP`.
    pub fn idle_tick(&mut self, now: Instant) {
        if self.running.as_mut().is_some_and(|r| r.has_exited()) {
            self.discard();
        } else if self.running.is_some()
            && now.saturating_duration_since(self.last_used) >= IDLE_STOP
        {
            self.stop();
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut running) = self.running.take() {
            running.stop();
        }
        self.discard();
    }

    fn discard(&mut self) {
        self.running = None;
        self.loaded = None;
        // A killed `clamd` leaves its socket behind (C0).
        let _ = std::fs::remove_file(self.spec.socket());
    }

    fn check_installed(&self) -> Result<(), EngineError> {
        for program in [
            self.spec.bwrap.as_path(),
            self.spec.clamd.as_path(),
            self.spec.nice.as_path(),
            self.spec.ionice.as_path(),
            Path::new(SYSTEMD_RUN),
        ] {
            if !program.is_file() {
                return Err(EngineError::Missing(program.display().to_string()));
            }
        }
        if newest_signatures(&self.spec.database).is_none() {
            return Err(EngineError::Missing(format!(
                "signatures in {}",
                self.spec.database.display()
            )));
        }
        Ok(())
    }

    fn prepare(&self) -> io::Result<()> {
        create_dir_mode(&self.spec.runtime_dir, 0o700)?;
        let meta = std::fs::symlink_metadata(&self.spec.runtime_dir)?;
        if !meta.is_dir() || meta.uid() != rustix::process::getuid().as_raw() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "runtime directory not ours",
            ));
        }
        write_atomic_mode(
            &self.spec.conf_path(),
            clamd_conf(&self.spec).as_bytes(),
            0o600,
        )?;
        match std::fs::remove_file(self.spec.socket()) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn start(&mut self) -> Result<(), EngineError> {
        self.check_installed()?;
        self.prepare()
            .map_err(|e| EngineError::Unavailable(format!("runtime directory: {e}")))?;
        let mut last = String::new();
        for attempt in 0..START_TRIES {
            if attempt > 0 {
                thread::sleep(self.retry);
            }
            let loaded = SystemTime::now();
            let mut running = match self.launch.launch(&self.spec) {
                Ok(running) => running,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            if wait_ready(&self.spec.socket(), running.as_mut()) {
                self.running = Some(running);
                self.loaded = Some(loaded);
                self.last_used = Instant::now();
                return Ok(());
            }
            running.stop();
            last = running.last_error();
            let _ = std::fs::remove_file(self.spec.socket());
        }
        Err(EngineError::Unavailable(last))
    }

    fn send(&self, file: &File) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + self.file_deadline;
        let mut stream = connect_own(&self.spec.socket())?;
        stream.set_write_timeout(Some(self.file_deadline))?;
        // The command, then the descriptor in a message of its own; on the command bytes
        // `clamd` 1.5.5 answers "ancillary data sent without FILDES" (C0).
        stream.write_all(b"zFILDES\0")?;
        let fds = [file.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
            return Err(io::Error::other("control buffer too small"));
        }
        sendmsg(
            &stream,
            &[IoSlice::new(b"\0")],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        read_reply(&mut stream, deadline)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Reads up to the first NUL, at most `REPLY_CAP` bytes, before `deadline`.
fn read_reply(stream: &mut UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut reply = Vec::new();
    let mut chunk = [0_u8; 512];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"));
        }
        stream.set_read_timeout(Some(left))?;
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time"));
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            return if reply.is_empty() {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the engine closed the connection",
                ))
            } else {
                Ok(reply)
            };
        }
        reply.extend_from_slice(&chunk[..n]);
        if let Some(end) = reply.iter().position(|&b| b == 0) {
            reply.truncate(end);
            return Ok(reply);
        }
        if reply.len() > REPLY_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reply longer than its cap",
            ));
        }
    }
}

/// Polls `zPING` until `PONG`, the process exits, or `READY_DEADLINE`.
fn wait_ready(socket: &Path, running: &mut dyn Running) -> bool {
    let until = Instant::now() + READY_DEADLINE;
    while Instant::now() < until {
        if running.has_exited() {
            return false;
        }
        if ping(socket).is_ok_and(|reply| reply == b"PONG") {
            return true;
        }
        thread::sleep(POLL);
    }
    false
}

/// The engine writes into its runtime directory: refuse a socket it swapped for a link to another
/// socket before handing it a descriptor.
fn connect_own(socket: &Path) -> io::Result<UnixStream> {
    use std::os::unix::fs::FileTypeExt;
    let meta = std::fs::symlink_metadata(socket)?;
    if !meta.file_type().is_socket() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not the engine's socket",
        ));
    }
    UnixStream::connect(socket)
}

fn ping(socket: &Path) -> io::Result<Vec<u8>> {
    let mut stream = connect_own(socket)?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"zPING\0")?;
    read_reply(&mut stream, Instant::now() + Duration::from_secs(2))
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
