//! Authorisation of a socket peer through polkit's `CheckAuthorization`, with a pidfd subject and no interaction.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use zbus::blocking::Connection;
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

fn check(connection: &Connection, peer: &Peer) -> zbus::Result<bool> {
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
        &(("unix-process", subject), ACTION_ID, details, 0u32, ""),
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
                let _ = tx.send(check(&connection, &owned).unwrap_or(false));
            });
        spawned.is_ok() && rx.recv_timeout(DEADLINE).unwrap_or(false)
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
