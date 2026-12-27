//! The live [`Host`]: real processes, the session bus and the compositor.

use std::any::Any;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use calisto_core::profile::Env;
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use zbus::blocking::Connection;
use zbus::zvariant::{Fd, OwnedValue};

use crate::handover::{Documents, Permissions, hand_over};
use crate::{Choice, Host, Reach, Refusal, RunEnv, copy, info, landlocked, notice, scope, secctx};

const MAX_LISTED: usize = 2048;
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Closes every descriptor above stderr. Call it before opening anything: bwrap closes none, so a
/// launcher's open socket or terminal would be usable from inside the box.
///
/// # Errors
/// `/proc/self/fd` cannot be read, so nobody knows what is open.
pub fn close_inherited_fds() -> io::Result<()> {
    let entries = fs::read_dir("/proc/self/fd")?;
    // Collected first: the listing's own descriptor is among them and is gone by then.
    let open: Vec<RawFd> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|fd| *fd > 2)
        .collect();
    for fd in open {
        let _ = nix::unistd::close(fd);
    }
    Ok(())
}

pub struct RealHost {
    env: RunEnv,
    bus: Option<Connection>,
    held: Vec<landlocked::Held>,
}

impl RealHost {
    #[must_use]
    pub fn new(env: RunEnv) -> RealHost {
        RealHost {
            env,
            bus: None,
            held: Vec::new(),
        }
    }

    fn bus(&mut self) -> Result<&Connection, String> {
        if self.bus.is_none() {
            let connected = zbus::blocking::connection::Builder::session()
                .and_then(|b| b.method_timeout(CALL_TIMEOUT).build())
                .map_err(|e| e.to_string())?;
            self.bus = Some(connected);
        }
        self.bus.as_ref().ok_or_else(|| "no session bus".to_owned())
    }
}

/// The host as this process's environment describes it; `None` without `HOME` or `XDG_RUNTIME_DIR`.
#[must_use]
pub fn run_env_from_process() -> Option<RunEnv> {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = var("HOME")?;
    let runtime_dir = var("XDG_RUNTIME_DIR")?;
    let mut env = Env::new(&home, &runtime_dir);
    // Relative XDG values are invalid by the base directory spec and ignored.
    if let Some(dir) = var("XDG_CONFIG_HOME").filter(|p| p.is_absolute()) {
        env.config_home = dir;
    }
    if let Some(dir) = var("XDG_DATA_HOME").filter(|p| p.is_absolute()) {
        env.data_home = dir;
    }
    if let Some(dir) = var("XDG_STATE_HOME").filter(|p| p.is_absolute()) {
        env.state_home = dir;
    }
    if let Some(bus) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .ok()
        .and_then(|a| {
            a.strip_prefix("unix:path=")
                .map(|p| PathBuf::from(p.split(',').next().unwrap_or(p)))
        })
    {
        env.session_bus = bus;
    }
    env.read_user_dirs();
    env.read_flatpak_ids(&[
        env.data_home.join("flatpak/app"),
        PathBuf::from("/var/lib/flatpak/app"),
    ]);
    env.render_nodes = listed(Path::new("/dev/dri"), |n| n.starts_with("renderD"));
    env.pci_roots = listed(Path::new("/sys/devices"), |n| n.starts_with("pci"));
    // `vars()` panics on a value that is not UTF-8; such a variable is left out.
    env.host_env = std::env::vars_os()
        .filter_map(|(n, v)| Some((n.into_string().ok()?, v.into_string().ok()?)))
        .collect();
    Some(RunEnv {
        profile: env,
        bwrap: PathBuf::from(calisto_core::profile::boxspec::BWRAP),
        proxy: PathBuf::from(calisto_core::profile::boxspec::XDG_DBUS_PROXY),
        satellite: PathBuf::from(calisto_core::profile::boxspec::XWAYLAND_SATELLITE),
        xwayland: PathBuf::from(calisto_core::profile::boxspec::XWAYLAND),
    })
}

fn listed(dir: &Path, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .take(MAX_LISTED)
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(&keep))
        .map(|e| e.path())
        .collect();
    out.sort();
    out
}

/// The live document portal.
struct Portal<'a>(&'a Connection);

impl Portal<'_> {
    fn call<B, R>(&self, method: &str, body: &B) -> Result<R, String>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'d> zbus::zvariant::DynamicDeserialize<'d>,
    {
        self.0
            .call_method(
                Some("org.freedesktop.portal.Documents"),
                "/org/freedesktop/portal/documents",
                Some("org.freedesktop.portal.Documents"),
                method,
                body,
            )
            .and_then(|reply| reply.body().deserialize())
            .map_err(|e| format!("{method}: {e}"))
    }
}

impl Documents for Portal<'_> {
    fn list(&mut self) -> Result<HashMap<String, Vec<u8>>, String> {
        self.call("List", &("",))
    }

    fn permissions(&mut self, id: &str) -> Result<Permissions, String> {
        self.call::<_, (Vec<u8>, Permissions)>("Info", &(id,))
            .map(|(_, permissions)| permissions)
    }

    fn add(&mut self, app: &str, files: &[PathBuf]) -> Result<Vec<String>, String> {
        let fds = files
            .iter()
            .map(|f| info::open_document(f).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let handles: Vec<Fd<'_>> = fds.iter().map(|fd| Fd::from(fd.as_fd())).collect();
        // Flags: 1 reuse an existing document for the same file.
        self.call::<_, (Vec<String>, HashMap<String, OwnedValue>)>(
            "AddFull",
            &(handles, 1u32, app, vec!["read", "write"]),
        )
        .map(|(ids, _)| ids)
    }

    fn grant(&mut self, id: &str, app: &str, permissions: &[String]) -> Result<(), String> {
        self.call("GrantPermissions", &(id, app, permissions))
    }
}

/// Lets `fd` survive `exec` in the next child; [`Inherit`] puts close-on-exec back when dropped.
struct Inherit<'a>(BorrowedFd<'a>);

impl<'a> Inherit<'a> {
    fn new(fd: BorrowedFd<'a>) -> io::Result<Inherit<'a>> {
        let flags = fcntl_getfd(fd)?;
        fcntl_setfd(fd, flags - FdFlags::CLOEXEC)?;
        Ok(Inherit(fd))
    }
}

impl Drop for Inherit<'_> {
    fn drop(&mut self) {
        if let Ok(flags) = fcntl_getfd(self.0) {
            let _ = fcntl_setfd(self.0, flags | FdFlags::CLOEXEC);
        }
    }
}

impl Host for RealHost {
    fn env(&self) -> &RunEnv {
        &self.env
    }

    fn exec(&mut self, argv: &[OsString], set: &[(OsString, OsString)]) -> io::Error {
        let Some((program, rest)) = argv.split_first() else {
            return io::Error::from(io::ErrorKind::InvalidInput);
        };
        Command::new(program)
            .args(rest)
            .envs(set.iter().cloned())
            .exec()
    }

    fn start_scope(&mut self, unit: &str) -> Result<(), String> {
        let pid = std::process::id();
        scope::enter(self.bus()?, unit, pid)
    }

    fn leave_scope(&mut self, unit: &str) -> Result<(), String> {
        let pid = std::process::id();
        if !scope::in_profile_scope(pid) {
            return Ok(());
        }
        scope::enter(self.bus()?, unit, pid)
    }

    fn security_context(
        &mut self,
        socket: &Path,
        app_id: &str,
        instance: &str,
    ) -> Result<Box<dyn Any>, Refusal> {
        secctx::listen(socket, app_id, instance).map(|l| Box::new(l) as Box<dyn Any>)
    }

    fn documents_ready(&mut self) -> Result<(), String> {
        self.bus()?
            .call_method(
                Some("org.freedesktop.portal.Documents"),
                "/org/freedesktop/portal/documents",
                Some("org.freedesktop.portal.Documents"),
                "GetMountPoint",
                &(),
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn add_documents(&mut self, app_id: &str, files: &[PathBuf]) -> Result<Vec<String>, String> {
        let (ids, trouble) = hand_over(&mut Portal(self.bus()?), app_id, files)?;
        for what in trouble {
            self.say(&format!(
                "calisto-run: another application may have lost a file: {}\n",
                copy::plain(&what)
            ));
        }
        Ok(ids)
    }

    fn spawn(
        &mut self,
        argv: &[OsString],
        keep: &[BorrowedFd<'_>],
        reach: Reach,
    ) -> io::Result<Child> {
        let Some((program, rest)) = argv.split_first() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let _inherit = keep
            .iter()
            .map(|fd| Inherit::new(*fd))
            .collect::<io::Result<Vec<_>>>()?;
        let mut command = Command::new(program);
        command.args(rest).stdin(Stdio::null()).process_group(0);
        match reach {
            Reach::Namespace => command.spawn(),
            Reach::OwnSockets => {
                let (child, held) = landlocked::spawn(command)?;
                self.held.push(held);
                Ok(child)
            }
        }
    }

    fn notify(&mut self, summary: &str, body: &str, app_id: &str) -> Choice {
        match self.bus() {
            Ok(bus) => notice::refuse(bus, summary, body, app_id),
            Err(_) => Choice::Dismissed,
        }
    }

    fn warn(&mut self, summary: &str, body: &str, app_id: &str) {
        if let Ok(bus) = self.bus() {
            notice::warn(bus, summary, body, app_id);
        }
    }

    fn say(&mut self, text: &str) {
        eprint!("{text}");
    }
}
