//! Starts a profile's own X server (xwayland-satellite and Xwayland) in its own bwrap and waits, bounded, until
//! it answers. The session's X11 is never used instead.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Child;

use calisto_core::profile::BoxSpec;
use calisto_core::profile::boxspec::{FIRST_DISPLAY, X11_SOCKETS};

use crate::proxy::{READY, raw};
use crate::{Host, Reach, Refusal, cleanup, copy};

const DISPLAYS: u32 = 500;
/// The first bytes of an X client: little-endian, protocol 11.0, no authorization.
const SETUP: [u8; 12] = [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// How the server's answer starts when it lets the client in.
const ACCEPTED: u8 = 1;

/// The first display nobody listens on, by file in `dir` or by abstract name in `sockets`, the text of
/// `/proc/net/unix`.
#[must_use]
pub fn free_display(dir: &Path, sockets: &str) -> Option<u32> {
    (FIRST_DISPLAY..FIRST_DISPLAY + DISPLAYS).find(|n| {
        let name = format!("@{X11_SOCKETS}/X{n}");
        fs::symlink_metadata(dir.join(format!("X{n}"))).is_err()
            && !sockets
                .lines()
                .any(|line| line.split_whitespace().last() == Some(&name))
    })
}

/// The running server of a `spec` with `x11`, once it answers; `None` without it.
///
/// # Errors
/// The server did not start, exited, or did not let a client in within [`READY`], or no display number is free.
pub fn start(
    host: &mut dyn Host,
    spec: &mut BoxSpec,
    bwrap: &Path,
) -> Result<Option<Child>, Refusal> {
    let Some(x11) = &mut spec.x11 else {
        return Ok(None);
    };
    let failed = |e: io::Error| Refusal::new(copy::host_failed(&format!("X11: {e}")));
    // A box with network shares this process's network namespace, and its abstract sockets. Without network they
    // are out of reach, and no other program can use up the numbers.
    let sockets = if spec.network {
        fs::read_to_string("/proc/net/unix").unwrap_or_default()
    } else {
        String::new()
    };
    x11.display = free_display(Path::new(X11_SOCKETS), &sockets)
        .ok_or_else(|| Refusal::new(copy::NO_FREE_DISPLAY))?;
    let listener = UnixListener::bind(&x11.socket).map_err(failed)?;
    x11.listen_fd = raw(&listener);
    let socket = x11.socket.clone();
    let Some(mut argv) = spec.x_server_argv() else {
        return Ok(None);
    };
    argv[0] = bwrap.into();
    let child = host
        .spawn(&argv, &[listener.as_fd()], Reach::Namespace)
        .map_err(failed)?;
    // Only the server listens now: if it dies, connecting fails instead of waiting for nobody.
    drop(listener);
    if answers(&socket).is_ok() {
        return Ok(Some(child));
    }
    cleanup::stop(child);
    Err(Refusal::new(copy::X_SERVER_NOT_READY))
}

/// One X client that connects, is let in and leaves.
fn answers(socket: &Path) -> io::Result<()> {
    let mut client = UnixStream::connect(socket)?;
    client.set_read_timeout(Some(READY))?;
    client.write_all(&SETUP)?;
    let mut answer = [0u8; 1];
    client.read_exact(&mut answer)?;
    if answer[0] == ACCEPTED {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_taken_display_is_skipped() {
        let dir = std::env::temp_dir().join(format!("calisto-displays-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(free_display(&dir, ""), Some(99));
        // Another display whose name starts the same is not this one.
        let sockets = "ffff: 00000002 0 00010000 0001 01 1 @/tmp/.X11-unix/X990\n";
        assert_eq!(free_display(&dir, sockets), Some(99));
        fs::write(dir.join("X99"), "").unwrap();
        assert_eq!(free_display(&dir, sockets), Some(100));
        let sockets = "ffff: 00000002 0 00010000 0001 01 1 @/tmp/.X11-unix/X100\n";
        assert_eq!(free_display(&dir, sockets), Some(101));
        fs::remove_dir_all(dir).unwrap();
    }
}
