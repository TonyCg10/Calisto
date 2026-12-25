//! `calisto panic`: stop calistod and write the kill switch; without root, print the two commands.

use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_core::{ChildSpec, run_child_output};

use crate::copy;

const DISABLED_PATH: &str = "/etc/calisto/disabled";
const STOP_ARGV: [&str; 3] = ["/usr/bin/systemctl", "stop", "calistod"];
const STOP_DEADLINE: Duration = Duration::from_secs(30);
const STOP_OUTPUT_CAP: usize = 4096;

/// What panic changes on the system; a test replaces it so nothing runs.
pub trait Runner {
    fn mark_disabled(&mut self) -> Result<(), String>;
    fn stop_calistod(&mut self) -> Result<(), String>;
}

pub struct System;

impl Runner for System {
    fn mark_disabled(&mut self) -> Result<(), String> {
        if let Some(parent) = std::path::Path::new(DISABLED_PATH).parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(DISABLED_PATH)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn stop_calistod(&mut self) -> Result<(), String> {
        let spec = ChildSpec {
            argv: &STOP_ARGV,
            stdout_cap: STOP_OUTPUT_CAP,
            deadline: STOP_DEADLINE,
        };
        match run_child_output(&spec, &AtomicBool::new(false)) {
            Ok(output) if output.code == Some(0) => Ok(()),
            Ok(output) => Err(output
                .code
                .map_or_else(|| "señal".to_owned(), |c| format!("estado {c}"))),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The user id of this process; a failed read counts as not root.
pub fn effective_uid() -> u32 {
    std::fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
}

/// Root writes the switch first, so a failed stop still keeps the rules off at the next start.
///
/// # Errors
/// The text for stderr when a step failed; the other step still ran.
pub fn run(uid: u32, runner: &mut dyn Runner, say: &mut dyn FnMut(&str)) -> Result<(), String> {
    if uid != 0 {
        say(copy::PANIC_NEEDS_ROOT);
        say("");
        say(&format!("  {}", copy::PANIC_CMD_STOP));
        say(&format!("  {}", copy::PANIC_CMD_DISABLE));
        say("");
        say(copy::PANIC_ALL);
        return Ok(());
    }
    // F5 hook: the `calisto-run` flag of DESIGN §8 (applications start without profiles) is
    // written here once the launcher exists; F7 builds the network part only.
    let marked = runner.mark_disabled();
    match &marked {
        Ok(()) => say(copy::PANIC_MARKED),
        Err(why) => say(&copy::panic_mark_failed(why)),
    }
    let stopped = runner.stop_calistod();
    match &stopped {
        Ok(()) => say(copy::PANIC_STOPPED),
        Err(why) => say(&copy::panic_stop_failed(why)),
    }
    if marked.is_ok() && stopped.is_ok() {
        say(copy::PANIC_UNDO);
        Ok(())
    } else {
        Err(copy::PANIC_PARTIAL.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        fail_stop: bool,
    }

    impl Runner for Fake {
        fn mark_disabled(&mut self) -> Result<(), String> {
            self.calls.push("mark");
            Ok(())
        }
        fn stop_calistod(&mut self) -> Result<(), String> {
            self.calls.push("stop");
            if self.fail_stop {
                Err("estado 5".to_owned())
            } else {
                Ok(())
            }
        }
    }

    fn lines(uid: u32, fake: &mut Fake) -> (Vec<String>, Result<(), String>) {
        let mut said = Vec::new();
        let result = run(uid, fake, &mut |l| said.push(l.to_owned()));
        (said, result)
    }

    #[test]
    fn panic_without_root_prints_the_two_commands() {
        let mut fake = Fake::default();
        let (said, result) = lines(1000, &mut fake);
        assert!(result.is_ok());
        assert!(fake.calls.is_empty(), "nothing runs without root");
        assert!(said.contains(&"  sudo systemctl stop calistod".to_owned()));
        assert!(said.contains(&"  sudo touch /etc/calisto/disabled".to_owned()));
    }

    #[test]
    fn panic_as_root_writes_the_switch_then_stops() {
        let mut fake = Fake::default();
        let (said, result) = lines(0, &mut fake);
        assert!(result.is_ok());
        assert_eq!(fake.calls, ["mark", "stop"]);
        assert!(said.iter().any(|l| l.contains("no queda ningún bloqueo")));
    }

    #[test]
    fn a_failed_stop_still_reports_the_switch_and_fails() {
        let mut fake = Fake {
            fail_stop: true,
            ..Fake::default()
        };
        let (said, result) = lines(0, &mut fake);
        assert!(result.is_err());
        assert_eq!(fake.calls, ["mark", "stop"]);
        assert!(
            said.iter()
                .any(|l| l.contains("sudo systemctl stop calistod"))
        );
    }
}
