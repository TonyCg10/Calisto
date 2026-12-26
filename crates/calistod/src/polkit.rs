//! Authorisation of a socket peer through polkit's `CheckAuthorization`, with a pidfd subject: reads without
//! interaction, network changes with the password dialog (`org.calisto.network.modify`, F7).

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use zbus::blocking::Connection;

use crate::log;
use zbus::zvariant::{Fd, Value};

pub const ACTION_ID: &str = "org.calisto.read";
pub const MODIFY: &str = "org.calisto.network.modify";
/// A slow polkit is a refusal, not a wait.
pub const DEADLINE: Duration = Duration::from_secs(2);
/// The person types a password for a network change: polkit may take this long.
pub const INTERACTIVE_DEADLINE: Duration = Duration::from_secs(120);

/// Who connected: uid and pid from `SO_PEERCRED`, a handle on the process from `SO_PEERPIDFD`.
pub struct Peer {
    pub uid: u32,
    pub pid: i32,
    pub pidfd: OwnedFd,
}

pub trait Authority: Send + Sync {
    /// Whether the peer may do `action`; [`MODIFY`] lets polkit ask for the password.
    fn allowed(&self, peer: &Peer, action: &str) -> bool;
}

/// The system bus connection, made on the first check and reused.
pub struct PolkitAuthority {
    connection: Connection,
}

impl PolkitAuthority {
    /// # Errors
    /// The system bus cannot be reached.
    pub fn connect() -> zbus::Result<Self> {
        Ok(PolkitAuthority {
            connection: Connection::system()?,
        })
    }
}

fn check(
    connection: &Connection,
    peer: &Peer,
    action: &str,
    interactive: bool,
) -> zbus::Result<bool> {
    let mut subject: HashMap<&str, Value<'_>> = HashMap::new();
    subject.insert("pidfd", Value::Fd(Fd::from(&peer.pidfd)));
    // polkit reads the uid as an int32.
    subject.insert("uid", Value::I32(i32::try_from(peer.uid).unwrap_or(-1)));
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = connection.call_method(
        Some("org.freedesktop.PolicyKit1"),
        "/org/freedesktop/PolicyKit1/Authority",
        Some("org.freedesktop.PolicyKit1.Authority"),
        "CheckAuthorization",
        // flags 1 is AllowUserInteraction: only a network change asks for the password.
        &(
            ("unix-process", subject),
            action,
            details,
            u32::from(interactive),
            "",
        ),
    )?;
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) =
        reply.body().deserialize()?;
    Ok(authorized)
}

impl Authority for PolkitAuthority {
    fn allowed(&self, peer: &Peer, action: &str) -> bool {
        let Ok(pidfd) = peer.pidfd.try_clone() else {
            return false;
        };
        let owned = Peer {
            uid: peer.uid,
            pid: peer.pid,
            pidfd,
        };
        let interactive = action == MODIFY;
        let action = action.to_owned();
        let connection = self.connection.clone();
        let (tx, rx) = mpsc::channel();
        let spawned = thread::Builder::new()
            .name("calistod-polkit".to_owned())
            .spawn(move || {
                let answer = check(&connection, &owned, &action, interactive).unwrap_or_else(|e| {
                    log::warn(&format!("polkit CheckAuthorization failed: {e}"));
                    false
                });
                let _ = tx.send(answer);
            });
        if spawned.is_err() {
            return false;
        }
        let deadline = if interactive {
            INTERACTIVE_DEADLINE
        } else {
            DEADLINE
        };
        rx.recv_timeout(deadline).unwrap_or_else(|_| {
            log::warn("polkit did not answer within the deadline");
            false
        })
    }
}

#[cfg(test)]
pub type Decide = Box<dyn Fn(u32, &str) -> bool + Send + Sync>;

/// Answers from a fixed rule of uid and action; the tests' stand-in for polkit.
#[cfg(test)]
pub struct FakeAuthority(pub Decide);

#[cfg(test)]
impl Authority for FakeAuthority {
    fn allowed(&self, peer: &Peer, action: &str) -> bool {
        (self.0)(peer.uid, action)
    }
}

#[cfg(test)]
mod probe {
    use std::os::fd::OwnedFd;

    use super::*;

    /// Needs a system bus and polkit: `cargo test -p calistod polkit_accepts_a_pidfd_subject -- --ignored --nocapture`.
    /// Asks about an installed action that an active session may do.
    #[test]
    #[ignore = "talks to the system bus"]
    fn polkit_accepts_a_pidfd_subject() {
        let pidfd: OwnedFd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let peer = Peer {
            uid: rustix::process::getuid().as_raw(),
            pid: rustix::process::getpid().as_raw_nonzero().get(),
            pidfd,
        };
        let connection = Connection::system().unwrap();
        let answer = check(
            &connection,
            &peer,
            "org.freedesktop.NetworkManager.network-control",
            false,
        );
        println!("polkit answered: {answer:?}");
        assert!(answer.is_ok());
    }
}
