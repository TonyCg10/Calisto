//! `pkttyagent` for a terminal: the polkit text agent `systemctl` starts, so a password can be
//! asked on the terminal when no graphical agent answers.

use std::io::{IsTerminal, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const PROGRAM: &str = "pkttyagent";
/// The notify descriptor is the child's stderr: a pipe made by `Stdio::piped()`, so no `unsafe`
/// and no descriptor number is inherited by accident.
const NOTIFY_FD: u32 = 2;
/// How long to wait for the agent to register before the first call.
const READY_WAIT: Duration = Duration::from_secs(10);
/// The agent never outlives this, whatever the calls do (polkit asks once per action id: up to three prompts of 300 s,
/// and the service allows 960 s for them).
const DEADLINE: Duration = Duration::from_secs(960);

/// The fixed argv: the agent answers for this process, and a graphical agent keeps the lead.
pub fn argv(own_pid: u32) -> Vec<String> {
    [
        PROGRAM,
        "--process",
        &own_pid.to_string(),
        "--notify-fd",
        &NOTIFY_FD.to_string(),
        "--fallback",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Does a change need the agent? Only on a terminal, and only for system units.
pub fn wanted(touches_system_unit: bool, stdin_is_terminal: bool) -> bool {
    touches_system_unit && stdin_is_terminal
}

pub fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

/// A running agent; [`TtyAgent::stop`] ends it.
pub struct TtyAgent {
    stop: mpsc::Sender<()>,
    watchdog: JoinHandle<()>,
}

impl TtyAgent {
    /// Starts the agent and waits for it to say it is registered. `None` when it is not installed
    /// or does not start: the calls go on and polkit answers `no_agent` unless another agent exists.
    ///
    /// The agent stays in our process group, the terminal's foreground group, as `systemctl`'s
    /// does: it reads `/dev/tty`, and a group of its own would stop it with `SIGTTIN`. Ctrl-C
    /// reaches both. Stdin is inherited; stdout is closed so nothing of it mixes with ours.
    pub fn start(own_pid: u32) -> Option<TtyAgent> {
        let argv = argv(own_pid);
        let (program, rest) = argv.split_first()?;
        let mut child = Command::new(program)
            .args(rest)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .ok()?;
        let Some(mut notify) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        };
        // The agent closes the descriptor once it is registered (or ends): either way, EOF.
        let (ready, registered) = mpsc::channel();
        thread::spawn(move || {
            let mut byte = [0u8; 1];
            let _ = notify.read(&mut byte);
            let _ = ready.send(());
        });
        let _ = registered.recv_timeout(READY_WAIT);
        let (stop, stopped) = mpsc::channel();
        let watchdog = thread::spawn(move || {
            let _ = stopped.recv_timeout(DEADLINE);
            let _ = child.kill();
            let _ = child.wait();
        });
        Some(TtyAgent { stop, watchdog })
    }

    pub fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.watchdog.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_argv_is_fixed() {
        assert_eq!(
            argv(4242),
            [
                "pkttyagent",
                "--process",
                "4242",
                "--notify-fd",
                "2",
                "--fallback"
            ]
        );
    }

    #[test]
    fn only_a_terminal_and_a_system_unit_want_it() {
        assert!(wanted(true, true));
        assert!(!wanted(true, false));
        assert!(!wanted(false, true));
    }
}
