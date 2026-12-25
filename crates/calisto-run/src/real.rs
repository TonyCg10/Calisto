//! The live [`Host`]: real processes, the session bus and the compositor.

use std::any::Any;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use calisto_core::profile::{Env, parse_user_dirs};
use rustix::fs::{Mode, OFlags, open};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use zbus::blocking::Connection;
use zbus::zvariant::{Fd, OwnedValue};

use crate::{Choice, Host, Refusal, RunEnv, notice, scope, secctx};

const MAX_LISTED: usize = 2048;
const MAX_USER_DIRS: u64 = 64 * 1024;

pub struct RealHost {
    env: RunEnv,
    bus: Option<Connection>,
}

impl RealHost {
    #[must_use]
    pub fn new(env: RunEnv) -> RealHost {
        RealHost { env, bus: None }
    }

    fn bus(&mut self) -> Result<&Connection, String> {
        if self.bus.is_none() {
            self.bus = Some(Connection::session().map_err(|e| e.to_string())?);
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
    let user_dirs = env.config_home.join("user-dirs.dirs");
    if let Some(text) = read_bounded(&user_dirs, MAX_USER_DIRS) {
        env.user_dirs = parse_user_dirs(&text, &home);
    }
    env.flatpak_ids = flatpak_ids(&[
        env.data_home.join("flatpak/app"),
        PathBuf::from("/var/lib/flatpak/app"),
    ]);
    env.render_nodes = listed(Path::new("/dev/dri"), |n| n.starts_with("renderD"));
    env.pci_roots = listed(Path::new("/sys/devices"), |n| n.starts_with("pci"));
    env.host_env = std::env::vars().collect();
    Some(RunEnv {
        profile: env,
        bwrap: PathBuf::from(calisto_core::profile::boxspec::BWRAP),
        proxy: PathBuf::from(calisto_core::profile::boxspec::XDG_DBUS_PROXY),
    })
}

fn read_bounded(path: &Path, max: u64) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    (meta.is_file() && meta.len() <= max)
        .then(|| fs::read_to_string(path).ok())
        .flatten()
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

fn flatpak_ids(dirs: &[PathBuf]) -> BTreeSet<String> {
    dirs.iter()
        .flat_map(|d| listed(d, |_| true))
        .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .collect()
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

    fn exec(&mut self, argv: &[OsString]) -> io::Error {
        let Some((program, rest)) = argv.split_first() else {
            return io::Error::from(io::ErrorKind::InvalidInput);
        };
        Command::new(program).args(rest).exec()
    }

    fn start_scope(&mut self, unit: &str) -> Result<(), String> {
        let pid = std::process::id();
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

    fn add_documents(&mut self, app_id: &str, files: &[PathBuf]) -> Result<Vec<String>, String> {
        let fds = files
            .iter()
            .map(|f| {
                open(f, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())
                    .map_err(|e| format!("{}: {e}", f.display()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let handles: Vec<Fd<'_>> = fds.iter().map(|fd| Fd::from(fd.as_fd())).collect();
        // Flags: 1 reuse an existing document for the same file.
        let reply = self
            .bus()?
            .call_method(
                Some("org.freedesktop.portal.Documents"),
                "/org/freedesktop/portal/documents",
                Some("org.freedesktop.portal.Documents"),
                "AddFull",
                &(handles, 1u32, app_id, vec!["read", "write"]),
            )
            .map_err(|e| e.to_string())?;
        let (ids, _): (Vec<String>, HashMap<String, OwnedValue>) =
            reply.body().deserialize().map_err(|e| e.to_string())?;
        Ok(ids)
    }

    fn spawn(&mut self, argv: &[OsString], keep: &[BorrowedFd<'_>]) -> io::Result<Child> {
        let Some((program, rest)) = argv.split_first() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let _inherit = keep
            .iter()
            .map(|fd| Inherit::new(*fd))
            .collect::<io::Result<Vec<_>>>()?;
        Command::new(program)
            .args(rest)
            .stdin(Stdio::null())
            .process_group(0)
            .spawn()
    }

    fn notify(&mut self, summary: &str, body: &str, app_id: &str) -> Choice {
        match self.bus() {
            Ok(bus) => notice::refuse(bus, summary, body, app_id),
            Err(_) => Choice::Dismissed,
        }
    }

    fn say(&mut self, text: &str) {
        eprint!("{text}");
    }
}
