//! Cuts a child off from abstract sockets it did not open (X11 for a box with network), with Landlock.

use std::io;
use std::process::{Child, Command};
use std::sync::mpsc::{self, Sender};

use landlock::{CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetError, RulesetStatus, Scope};

/// Keeps the thread that started the child alive: `--die-with-parent` watches the thread, not the process.
pub struct Held(#[allow(dead_code)] Sender<()>);

/// Starts `command` inside a Landlock domain. A domain cannot be left, so it goes on a thread of its own:
/// this process may still have to open the application unprofiled.
///
/// # Errors
/// `Unsupported` when the kernel lacks the scope (before Linux 6.12, or Landlock off); else the start's own.
pub fn spawn(mut command: Command) -> io::Result<(Child, Held)> {
    let (send, started) = mpsc::channel();
    let (hold, released) = mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("box".to_owned())
        .spawn(move || {
            let child = restrict().and_then(|()| command.spawn());
            if send.send(child).is_ok() {
                // Ends when `Held` is dropped.
                let _ = released.recv();
            }
        })?;
    let child = started
        .recv()
        .map_err(|_| io::Error::other("the box thread ended"))??;
    Ok((child, Held(hold)))
}

/// Everything or nothing: a partly enforced domain would leave X11 open without a word.
fn restrict() -> io::Result<()> {
    let status = enforce().map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e))?;
    if status == RulesetStatus::FullyEnforced {
        Ok(())
    } else {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn enforce() -> Result<RulesetStatus, RulesetError> {
    Ok(Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .scope(Scope::AbstractUnixSocket)?
        .create()?
        .restrict_self()?
        .ruleset)
}
