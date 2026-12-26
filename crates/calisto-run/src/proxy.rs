//! Starts `xdg-dbus-proxy` in its own bwrap and waits, bounded, for its socket.

use std::ffi::OsString;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

use calisto_core::profile::BoxSpec;

use crate::{Host, Reach, Refusal, copy, info};

pub const READY: Duration = Duration::from_secs(5);

/// The running proxy, once its socket exists. `bwrap` is its box; the proxy runs inside it.
///
/// # Errors
/// The proxy did not start, exited, or its socket did not appear within [`READY`].
pub fn start(host: &mut dyn Host, spec: &mut BoxSpec, bwrap: &Path) -> Result<Child, Refusal> {
    let identity = info::memfd(&spec.flatpak_info)
        .map_err(|e| Refusal::new(copy::host_failed(&e.to_string())))?;
    spec.proxy_flatpak_info_fd = raw(&identity);
    let mut argv = spec.proxy_argv();
    argv[0] = OsString::from(bwrap);
    let mut child = host
        .spawn(&argv, &[identity.as_fd()], Reach::Namespace)
        .map_err(|e| Refusal::new(copy::host_failed(&format!("xdg-dbus-proxy: {e}"))))?;
    let deadline = Instant::now() + READY;
    loop {
        // Connecting, not existing: the file appears before the proxy listens.
        if UnixStream::connect(&spec.proxy_socket).is_ok() {
            return Ok(child);
        }
        if let Ok(Some(_)) = child.try_wait() {
            return Err(Refusal::new(copy::PROXY_NOT_READY));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Refusal::new(copy::PROXY_NOT_READY));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The fd's number as bwrap's option wants it.
pub(crate) fn raw(fd: &impl AsRawFd) -> u32 {
    u32::try_from(fd.as_raw_fd()).unwrap_or(u32::MAX)
}
