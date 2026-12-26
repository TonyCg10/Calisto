//! Bounded child processes: fixed argv, capped output, deadline, own process group.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};

const POLL: Duration = Duration::from_millis(25);
/// Time between `SIGTERM` and `SIGKILL`.
const TERM_GRACE: Duration = Duration::from_secs(2);
const CHUNK: usize = 16 * 1024;
/// Chunks the reader may run ahead of the consumer; the child blocks past it.
const READ_AHEAD: usize = 16;

pub struct ChildSpec<'a> {
    pub argv: &'a [&'a str],
    pub stdout_cap: usize,
    pub deadline: Duration,
}

#[derive(Debug)]
pub enum ChildError {
    /// The program is not installed.
    Missing,
    /// Exit status not zero (`None`: ended by a signal), or a stream that ended.
    Failed {
        code: Option<i32>,
    },
    TooLarge,
    TimedOut,
    /// The caller's shutdown flag was set while the child ran.
    Interrupted,
    Io(io::Error),
}

impl fmt::Display for ChildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChildError::Missing => f.write_str("program not found"),
            ChildError::Failed { code: Some(code) } => write!(f, "exited with status {code}"),
            ChildError::Failed { code: None } => f.write_str("ended by a signal"),
            ChildError::TooLarge => f.write_str("output larger than its cap"),
            ChildError::TimedOut => f.write_str("deadline passed"),
            ChildError::Interrupted => f.write_str("interrupted by shutdown"),
            ChildError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ChildError {}

pub struct Output {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
}

/// Who a child of a root process runs as: the ids, no supplementary group, nothing of root's environment
/// but `env`, and its own session: it cannot open root's terminal.
pub struct RunAs<'a> {
    pub uid: u32,
    pub gid: u32,
    pub env: &'a [(&'a str, &'a str)],
}

/// What the child finds on stdin.
enum Input<'a> {
    Null,
    Bytes(&'a [u8]),
    File(std::fs::File),
}

fn spawn_child(
    argv: &[&str],
    input: Input,
    run_as: Option<&RunAs>,
) -> Result<(Child, Receiver<Vec<u8>>), ChildError> {
    let Some((program, rest)) = argv.split_first() else {
        return Err(ChildError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty argv",
        )));
    };
    let mut command;
    if let Some(who) = run_as {
        // Not a group leader yet, so `setsid` keeps the pid and leads the new session and group.
        command = Command::new("/usr/bin/setsid");
        command.arg(program);
        // With a uid and no group list, the standard library drops root's supplementary groups.
        command
            .env_clear()
            .envs(who.env.iter().copied())
            .current_dir("/")
            .gid(who.gid)
            .uid(who.uid);
    } else {
        command = Command::new(program);
        command.process_group(0);
    }
    let (stdin, input) = match input {
        Input::Null => (Stdio::null(), None),
        Input::Bytes(bytes) => (Stdio::piped(), Some(bytes)),
        Input::File(file) => (Stdio::from(file), None),
    };
    let mut child = command
        .args(rest)
        .env("LC_ALL", "C")
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => ChildError::Missing,
            _ => ChildError::Io(e),
        })?;
    let Some(mut stdout) = child.stdout.take() else {
        terminate(&mut child);
        return Err(ChildError::Io(io::Error::other("child has no stdout")));
    };
    if let Some(input) = input {
        let Some(mut stdin) = child.stdin.take() else {
            terminate(&mut child);
            return Err(ChildError::Io(io::Error::other("child has no stdin")));
        };
        // A writer thread: a child that fills its stdout before reading stdin must not deadlock us.
        // A write error (the child closed stdin early) shows in its exit status, not here.
        let input = input.to_vec();
        thread::spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let (tx, rx) = mpsc::sync_channel(READ_AHEAD);
    thread::spawn(move || {
        let mut buffer = vec![0u8; CHUNK];
        loop {
            match stdout.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buffer[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
    Ok((child, rx))
}

fn signal_group(child: &Child, signal: Signal) {
    let pid = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
    if let Some(pid) = pid {
        // The group id equals the child's pid (`process_group(0)`). ESRCH means it is gone.
        let _ = kill_process_group(pid, signal);
    }
}

/// `SIGTERM` to the group, then `SIGKILL` to whatever is left after the grace period or the
/// leader's exit; always reaps.
fn terminate(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    signal_group(child, Signal::TERM);
    let end = Instant::now() + TERM_GRACE;
    while Instant::now() < end {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Also when the leader left: a grandchild may have ignored SIGTERM and holds the pipe.
    signal_group(child, Signal::KILL);
    let _ = child.wait();
}

/// Runs a child to its end and returns its exit code with the output it wrote.
///
/// # Errors
/// `Missing`, `TooLarge`, `TimedOut`, `Interrupted` or `Io`; the group is gone when it returns.
pub fn run_child_output(spec: &ChildSpec, shutdown: &AtomicBool) -> Result<Output, ChildError> {
    run_output(spec, Input::Null, None, shutdown)
}

/// Like [`run_child_output`], with `file` as the child's stdin: how a read-only file reaches a
/// sandboxed reader, through `systemd-run --pipe` too.
///
/// # Errors
/// Those of [`run_child_output`].
pub fn run_child_reading(
    spec: &ChildSpec,
    file: std::fs::File,
    shutdown: &AtomicBool,
) -> Result<Output, ChildError> {
    run_output(spec, Input::File(file), None, shutdown)
}

/// Like [`run_child_output`], as another user; only root can.
///
/// # Errors
/// Those of [`run_child_output`]; `Io` when the ids could not be taken, and then nothing ran.
pub fn run_child_as(
    spec: &ChildSpec,
    who: &RunAs,
    shutdown: &AtomicBool,
) -> Result<Output, ChildError> {
    run_output(spec, Input::Null, Some(who), shutdown)
}

/// Like [`run_child`], with `input` written to the child's stdin, which then closes.
///
/// # Errors
/// Those of [`run_child`].
pub fn run_child_with_input(
    spec: &ChildSpec,
    input: &[u8],
    shutdown: &AtomicBool,
) -> Result<Vec<u8>, ChildError> {
    let output = run_output(spec, Input::Bytes(input), None, shutdown)?;
    if output.code == Some(0) {
        Ok(output.stdout)
    } else {
        Err(ChildError::Failed { code: output.code })
    }
}

fn run_output(
    spec: &ChildSpec,
    input: Input,
    run_as: Option<&RunAs>,
    shutdown: &AtomicBool,
) -> Result<Output, ChildError> {
    let started = Instant::now();
    let (mut child, rx) = spawn_child(spec.argv, input, run_as)?;
    let mut stdout = Vec::new();
    loop {
        if shutdown.load(Ordering::Acquire) {
            terminate(&mut child);
            return Err(ChildError::Interrupted);
        }
        let remaining = spec.deadline.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            terminate(&mut child);
            return Err(ChildError::TimedOut);
        }
        match rx.recv_timeout(remaining.min(POLL)) {
            Ok(chunk) => {
                if stdout.len() + chunk.len() > spec.stdout_cap {
                    terminate(&mut child);
                    return Err(ChildError::TooLarge);
                }
                stdout.extend_from_slice(&chunk);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Ok(Output {
                    code: status.code(),
                    stdout,
                });
            }
            Ok(None) => {}
            Err(e) => {
                terminate(&mut child);
                return Err(ChildError::Io(e));
            }
        }
        if shutdown.load(Ordering::Acquire) {
            terminate(&mut child);
            return Err(ChildError::Interrupted);
        }
        if started.elapsed() >= spec.deadline {
            terminate(&mut child);
            return Err(ChildError::TimedOut);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Like [`run_child_output`], and a non-zero exit is an error.
///
/// # Errors
/// Those of [`run_child_output`], and `Failed` for a non-zero exit.
pub fn run_child(spec: &ChildSpec, shutdown: &AtomicBool) -> Result<Vec<u8>, ChildError> {
    let output = run_child_output(spec, shutdown)?;
    if output.code == Some(0) {
        Ok(output.stdout)
    } else {
        Err(ChildError::Failed { code: output.code })
    }
}

/// A long-lived child read in pieces (`pw-dump --monitor`). Dropping it stops the group.
pub struct StreamChild {
    child: Child,
    pieces: Receiver<Vec<u8>>,
}

impl StreamChild {
    /// # Errors
    /// `Missing` or `Io`.
    pub fn spawn(argv: &[&str]) -> Result<Self, ChildError> {
        let (child, pieces) = spawn_child(argv, Input::Null, None)?;
        Ok(StreamChild { child, pieces })
    }

    /// Appends at most one piece (16 KiB) to `buffer` and returns its size; `Ok(0)` when
    /// nothing came within `wait`.
    ///
    /// # Errors
    /// `Failed` once the child has closed its output.
    pub fn read(&mut self, buffer: &mut Vec<u8>, wait: Duration) -> Result<usize, ChildError> {
        match self.pieces.recv_timeout(wait) {
            Ok(piece) => {
                buffer.extend_from_slice(&piece);
                Ok(piece.len())
            }
            Err(RecvTimeoutError::Timeout) => Ok(0),
            Err(RecvTimeoutError::Disconnected) => {
                let code = self
                    .child
                    .try_wait()
                    .ok()
                    .flatten()
                    .and_then(|status| status.code());
                Err(ChildError::Failed { code })
            }
        }
    }

    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for StreamChild {
    fn drop(&mut self) {
        terminate(&mut self.child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec<'a>(argv: &'a [&'a str], cap: usize, deadline_ms: u64) -> ChildSpec<'a> {
        ChildSpec {
            argv,
            stdout_cap: cap,
            deadline: Duration::from_millis(deadline_ms),
        }
    }

    /// As root (`unshare --map-auto --map-root-user` is enough) the child has the ids, no other group and only
    /// the environment given; as anyone else nothing runs.
    #[test]
    fn a_child_takes_the_ids_of_another_user_or_does_not_run() {
        let spec = ChildSpec {
            argv: &[
                "/usr/bin/sh",
                "-c",
                "id -u; id -G; pwd; ps -o sid= -p $$ | grep -qw $$ && echo own; env",
            ],
            stdout_cap: 4096,
            deadline: Duration::from_secs(5),
        };
        let who = RunAs {
            uid: 7,
            gid: 9,
            env: &[("HOME", "/h")],
        };
        let result = run_child_as(&spec, &who, &AtomicBool::new(false));
        if !rustix::process::geteuid().is_root() {
            assert!(matches!(result, Err(ChildError::Io(_))));
            return;
        }
        let output = result.unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("7"));
        assert_eq!(lines.next(), Some("9"));
        assert_eq!(lines.next(), Some("/"));
        assert_eq!(lines.next(), Some("own"));
        assert!(
            text.contains("HOME=/h") && !text.contains("USER="),
            "{text}"
        );
    }

    #[test]
    fn run_child_returns_the_output() {
        let never = AtomicBool::new(false);
        let out = run_child(&spec(&["echo", "hello"], 1024, 5000), &never).unwrap();
        assert_eq!(out, b"hello\n");
    }

    #[test]
    fn run_child_reports_a_failing_exit() {
        let never = AtomicBool::new(false);
        let err = run_child(&spec(&["false"], 1024, 5000), &never).unwrap_err();
        assert!(matches!(err, ChildError::Failed { code: Some(1) }), "{err}");
    }

    #[test]
    fn run_child_kills_a_child_past_its_deadline() {
        let never = AtomicBool::new(false);
        let started = Instant::now();
        let err = run_child(&spec(&["sleep", "30"], 1024, 200), &never).unwrap_err();
        assert!(matches!(err, ChildError::TimedOut), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn run_child_refuses_output_past_the_cap() {
        let never = AtomicBool::new(false);
        let err = run_child(&spec(&["yes"], 1024, 10_000), &never).unwrap_err();
        assert!(matches!(err, ChildError::TooLarge), "{err}");
    }

    #[test]
    fn a_missing_program_is_missing() {
        let never = AtomicBool::new(false);
        let err = run_child(&spec(&["calisto-no-such-program"], 1024, 1000), &never).unwrap_err();
        assert!(matches!(err, ChildError::Missing), "{err}");
    }

    #[test]
    fn the_shutdown_flag_interrupts_a_child() {
        let flag = AtomicBool::new(true);
        let err = run_child(&spec(&["sleep", "30"], 1024, 10_000), &flag).unwrap_err();
        assert!(matches!(err, ChildError::Interrupted), "{err}");
    }

    #[test]
    fn a_child_runs_with_lc_all_c_and_no_stdin() {
        let never = AtomicBool::new(false);
        let out = run_child(
            &spec(&["sh", "-c", "echo $LC_ALL; cat"], 1024, 5000),
            &never,
        )
        .unwrap();
        assert_eq!(out, b"C\n");
    }

    #[test]
    fn input_reaches_the_child_stdin() {
        let never = AtomicBool::new(false);
        let out = run_child_with_input(&spec(&["cat"], 1024, 5000), b"abc", &never).unwrap();
        assert_eq!(out, b"abc");
    }

    #[test]
    fn a_stream_child_delivers_pieces_and_stops() {
        let mut child =
            StreamChild::spawn(&["sh", "-c", "echo a; sleep 0.2; echo b; sleep 30"]).unwrap();
        let mut buffer = Vec::new();
        let started = Instant::now();
        while buffer != b"a\nb\n" && started.elapsed() < Duration::from_secs(5) {
            child.read(&mut buffer, Duration::from_millis(100)).unwrap();
        }
        assert_eq!(buffer, b"a\nb\n");
        assert_eq!(
            child.read(&mut buffer, Duration::from_millis(20)).unwrap(),
            0
        );
        let stopping = Instant::now();
        child.stop();
        assert!(stopping.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_stream_child_that_exits_reports_it() {
        let mut child = StreamChild::spawn(&["echo", "x"]).unwrap();
        let mut buffer = Vec::new();
        let mut result = Ok(0);
        for _ in 0..50 {
            result = child.read(&mut buffer, Duration::from_millis(100));
            if result.is_err() {
                break;
            }
        }
        assert_eq!(buffer, b"x\n");
        assert!(matches!(result, Err(ChildError::Failed { .. })));
    }
}
