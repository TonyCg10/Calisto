//! Authorisation of a socket peer through polkit's `CheckAuthorization`, with a pidfd subject and no interaction.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use zbus::blocking::Connection;

use crate::log;
use zbus::zvariant::{Fd, Value};

pub const ACTION_ID: &str = "org.calisto.read";
/// A slow polkit is a refusal, not a wait.
pub const DEADLINE: Duration = Duration::from_secs(2);

/// Who connected: the uid from `SO_PEERCRED`, a handle on the process from `SO_PEERPIDFD`.
pub struct Peer {
    pub uid: u32,
    pub pidfd: OwnedFd,
}

pub trait Authority: Send + Sync {
    fn allowed(&self, peer: &Peer) -> bool;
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

fn check(connection: &Connection, peer: &Peer, action: &str) -> zbus::Result<bool> {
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
        // flags 0: AllowUserInteraction is not set.
        &(("unix-process", subject), action, details, 0u32, ""),
    )?;
    let (authorized, _challenge, _details): (bool, bool, HashMap<String, String>) =
        reply.body().deserialize()?;
    Ok(authorized)
}

impl Authority for PolkitAuthority {
    fn allowed(&self, peer: &Peer) -> bool {
        let Ok(pidfd) = peer.pidfd.try_clone() else {
            return false;
        };
        let owned = Peer {
            uid: peer.uid,
            pidfd,
        };
        let connection = self.connection.clone();
        let (tx, rx) = mpsc::channel();
        let spawned = thread::Builder::new()
            .name("calistod-polkit".to_owned())
            .spawn(move || {
                let answer = check(&connection, &owned, ACTION_ID).unwrap_or_else(|e| {
                    log::warn(&format!("polkit CheckAuthorization failed: {e}"));
                    false
                });
                let _ = tx.send(answer);
            });
        if spawned.is_err() {
            return false;
        }
        rx.recv_timeout(DEADLINE).unwrap_or_else(|_| {
            log::warn("polkit did not answer within the deadline");
            false
        })
    }
}

/// Answers from a fixed rule; the tests' stand-in for polkit.
#[cfg(test)]
pub struct FakeAuthority(pub Box<dyn Fn(u32) -> bool + Send + Sync>);

#[cfg(test)]
impl Authority for FakeAuthority {
    fn allowed(&self, peer: &Peer) -> bool {
        (self.0)(peer.uid)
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
            pidfd,
        };
        let connection = Connection::system().unwrap();
        let answer = check(
            &connection,
            &peer,
            "org.freedesktop.NetworkManager.network-control",
        );
        println!("polkit answered: {answer:?}");
        assert!(answer.is_ok());
    }
}
