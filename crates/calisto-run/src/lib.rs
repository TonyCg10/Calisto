//! `calisto-run`: starts an application inside its profile's box (spec 5). The host (processes, D-Bus,
//! Wayland) sits behind [`Host`] so the launch order and its cleanup are tested with a fake one.

pub mod cleanup;
pub mod copy;
pub mod docs;
pub mod handover;
pub mod info;
pub mod landlocked;
pub mod launch;
pub mod notice;
pub mod proxy;
pub mod real;
pub mod scope;
pub mod secctx;
pub mod xserver;

use std::any::Any;
use std::ffi::OsString;
use std::io;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::process::Child;

pub use launch::{Args, Outcome, run};

/// Why a launch was refused; the text is the notice's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
}

impl Refusal {
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Refusal {
        Refusal {
            reason: reason.into(),
        }
    }
}

/// What the person chose on the refusal notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// «Abrir sin perfil esta vez»: one unprofiled launch.
    Unprofiled,
    /// «Ver en Barita»: the shell opens Barita on `x-calisto-app`; nothing starts.
    Barita,
    /// Closed, or no answer within 60 s, or no notification server.
    Dismissed,
}

/// Which abstract Unix sockets a child may connect to. They belong to the network namespace, so a box with
/// network sees the host's: Xwayland listens on one and asks for no cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Whatever its network namespace has.
    Namespace,
    /// Only those its own processes open.
    OwnSockets,
}

/// The outside world of a launch. [`real::RealHost`] is the live one.
pub trait Host {
    /// The host's directories and variables.
    fn env(&self) -> &RunEnv;
    /// Replaces this process with `argv` (an unprofiled launch), with `set` added to its environment;
    /// returns only on failure.
    fn exec(&mut self, argv: &[OsString], set: &[(OsString, OsString)]) -> io::Error;
    /// Moves this process into the transient scope `unit`; a failure is not fatal.
    ///
    /// # Errors
    /// The systemd user manager refused or is unreachable.
    fn start_scope(&mut self, unit: &str) -> Result<(), String>;
    /// Moves this process from the profile's scope, if it is in one, into the ordinary scope `unit`.
    ///
    /// # Errors
    /// It is still in the profile's scope.
    fn leave_scope(&mut self, unit: &str) -> Result<(), String>;
    /// Creates the restricted Wayland socket at `socket` for `app_id`; the returned guard keeps the
    /// context open and closes it when dropped.
    ///
    /// # Errors
    /// No compositor, or no `wp_security_context_manager_v1`.
    fn security_context(
        &mut self,
        socket: &Path,
        app_id: &str,
        instance: &str,
    ) -> Result<Box<dyn Any>, Refusal>;
    /// Checks that the document portal answers and its directory is mounted.
    ///
    /// # Errors
    /// The portal is unreachable.
    fn documents_ready(&mut self) -> Result<(), String>;
    /// Adds `files` to the document portal for `app_id`, read and write; returns one document id each.
    ///
    /// # Errors
    /// The portal refused one of them, or is unreachable.
    fn add_documents(&mut self, app_id: &str, files: &[PathBuf]) -> Result<Vec<String>, String>;
    /// Starts `argv` with stdin on `/dev/null`, in its own process group, inheriting `keep`.
    ///
    /// # Errors
    /// The program could not be started; `Unsupported` when the kernel cannot give the `reach` asked for.
    fn spawn(
        &mut self,
        argv: &[OsString],
        keep: &[BorrowedFd<'_>],
        reach: Reach,
    ) -> io::Result<Child>;
    /// Shows the refusal notice and waits up to 60 s for an answer.
    fn notify(&mut self, summary: &str, body: &str, app_id: &str) -> Choice;
    /// Shows a notice with no answer; best effort.
    fn warn(&mut self, _summary: &str, _body: &str, _app_id: &str) {}
    /// A line for the person who started `calisto-run` from a terminal (and for the user journal).
    fn say(&mut self, text: &str);
}

/// The host's layout as `calisto-run` reads it from its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEnv {
    pub profile: calisto_core::profile::Env,
    /// The `bwrap` and `xdg-dbus-proxy` programs; their absence refuses the launch.
    pub bwrap: PathBuf,
    pub proxy: PathBuf,
    /// The two programs of a profile's own X server; only a profile with `x11` needs them.
    pub satellite: PathBuf,
    pub xwayland: PathBuf,
}

impl RunEnv {
    #[must_use]
    pub fn profiles_dir(&self) -> PathBuf {
        self.profile.config_home.join("calisto/profiles")
    }

    #[must_use]
    pub fn failure_file(&self, name: &str) -> PathBuf {
        self.profile
            .state_home
            .join("calisto/run")
            .join(format!("{name}.json"))
    }
}
