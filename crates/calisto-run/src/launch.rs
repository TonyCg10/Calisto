//! One launch (spec 5): panic flag, profile, scope, Wayland context, proxy, X server, file arguments, bwrap,
//! wait, cleanup; any refusal becomes the notice and, on «Abrir sin perfil esta vez», one unprofiled exec.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::profile::validate::ResolvedPaths;
use calisto_core::profile::{self, BoxSpec, Offered, Profile, box_spec, validate_with};
use calisto_proto::is_valid_profile_name;

use crate::cleanup::Cleanup;
use crate::proxy::raw;
use crate::{Choice, Host, Reach, Refusal, RunEnv, copy, docs, info, proxy, scope, xserver};

/// How a Chromium that cannot build its sandbox ends: `SIGILL`, `SIGTRAP` or `SIGABRT`, as bwrap reports it.
const ABORTED: [i32; 3] = [132, 133, 134];
/// It does so at once; a later crash is the application's own.
const AT_START: Duration = Duration::from_secs(10);
/// `detected.json` is a few lines the session writes.
const MAX_DETECTED_BYTES: u64 = 4096;

/// `calisto-run [--sin-perfil] <name> -- <command…>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub unprofiled: bool,
    pub name: String,
    pub command: Vec<OsString>,
}

impl Args {
    /// `None` on anything but the one shape above.
    #[must_use]
    pub fn parse(argv: &[OsString]) -> Option<Args> {
        let mut rest = argv;
        let mut unprofiled = false;
        if rest.first().is_some_and(|a| a == "--sin-perfil") {
            unprofiled = true;
            rest = &rest[1..];
        }
        let (name, rest) = rest.split_first()?;
        let name = name
            .to_str()
            .filter(|n| is_valid_profile_name(n))?
            .to_owned();
        let (dashes, command) = rest.split_first()?;
        if dashes != "--" || command.is_empty() {
            return None;
        }
        Some(Args {
            unprofiled,
            name,
            command: command.to_vec(),
        })
    }
}

/// How `main` ends.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The box ran and exited with this code.
    Exited(i32),
    /// Refused and not opened (exit 1), or the arguments were wrong (exit 2).
    Refused,
    Usage,
    /// The unprofiled exec failed (exit 127).
    ExecFailed,
}

impl Outcome {
    #[must_use]
    pub fn code(&self) -> i32 {
        match self {
            Outcome::Exited(code) => *code,
            Outcome::Refused => 1,
            Outcome::Usage => 2,
            Outcome::ExecFailed => 127,
        }
    }
}

/// Runs `calisto-run` with `argv` (without the program name).
pub fn run(argv: &[OsString], host: &mut dyn Host) -> Outcome {
    let Some(cmd) = Args::parse(argv) else {
        host.say(copy::USAGE);
        return Outcome::Usage;
    };
    if cmd.unprofiled || calisto_core::panic::is_set(&host.env().profile.state_home) {
        return exec_unprofiled(host, &cmd.command);
    }
    match launch(&cmd, host) {
        Ok(code) => Outcome::Exited(code),
        Err(refusal) => refused(host, &cmd, &refusal),
    }
}

/// The panic path and «Abrir sin perfil esta vez»: the command as written, on the host. A program in
/// Calisto's `AppImage` store gets `APPDIR` from its path alone (F5-B 7.2); no profile is read.
fn exec_unprofiled(host: &mut dyn Host, command: &[OsString]) -> Outcome {
    let data_home = &host.env().profile.data_home;
    let set: Vec<(OsString, OsString)> =
        profile::appimage_of_program(data_home, Path::new(&command[0]))
            .map(|(_, tree)| (OsString::from("APPDIR"), tree.into_os_string()))
            .into_iter()
            .collect();
    let error = host.exec(command, &set);
    host.say(&format!(
        "calisto-run: {}: {error}\n",
        Path::new(&command[0]).display()
    ));
    Outcome::ExecFailed
}

fn refused(host: &mut dyn Host, args: &Args, refusal: &Refusal) -> Outcome {
    record_failure(host, &args.name, &refusal.reason);
    let shown = shown_command(&args.command);
    host.say(&copy::terminal_refusal(&args.name, &refusal.reason, &shown));
    let app = display_name(host, &args.name);
    let id = profile::id_of(&args.name);
    match host.notify(&copy::notice_summary(&app), &refusal.reason, &id) {
        Choice::Unprofiled => {
            // Again: systemd may have been slow and moved this process in while the notice waited.
            leave_scope(host, &args.name);
            exec_unprofiled(host, &args.command)
        }
        Choice::Barita | Choice::Dismissed => Outcome::Refused,
    }
}

/// An unprofiled launch must not count as the isolated application.
fn leave_scope(host: &mut dyn Host, name: &str) {
    let left = instance_id()
        .map_err(|e| e.to_string())
        .and_then(|instance| host.leave_scope(&scope::plain_unit_name(name, &instance)));
    if let Err(error) = left {
        host.say(&format!(
            "calisto-run: still in the profile's scope ({error})\n"
        ));
    }
}

fn shown_command(command: &[OsString]) -> String {
    command
        .iter()
        .map(|w| w.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The menu entry's `Name=`, for the notice; the profile name when it cannot be read.
fn display_name(host: &dyn Host, name: &str) -> String {
    let entry = host
        .env()
        .profile
        .data_home
        .join("applications")
        .join(format!("{}.desktop", profile::id_of(name)));
    let Some(text) = calisto_core::fsutil::read_text_capped(&entry, profile::MAX_ENTRY_BYTES)
    else {
        return name.to_owned();
    };
    text.lines()
        .find_map(|l| l.strip_prefix("Name="))
        .map(str::trim)
        .filter(|n| !n.is_empty() && n.chars().count() <= 64)
        .map_or_else(|| name.to_owned(), str::to_owned)
}

/// `$XDG_STATE_HOME/calisto/run/<name>.json` for Barita; best effort.
fn record_failure(host: &dyn Host, name: &str, reason: &str) {
    let path = host.env().failure_file(name);
    let record = serde_json::json!({
        "at": calisto_core::time::rfc3339(SystemTime::now()),
        "reason": reason,
    });
    if let Some(dir) = path.parent() {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
    }
    let _ = calisto_core::fsutil::write_atomic_mode(&path, record.to_string().as_bytes(), 0o600);
}

fn load(host: &dyn Host, name: &str) -> Result<Profile, Refusal> {
    let path = host.env().profiles_dir().join(format!("{name}.toml"));
    if !path.exists() {
        return Err(Refusal::new(copy::NO_PROFILE));
    }
    profile::load(&path).map_err(|e| Refusal::new(copy::profile_error(e.line, &e.text)))
}

/// Ten random digits, the shape Flatpak gives `instance-id`.
pub(crate) fn instance_id() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok((u64::from_le_bytes(bytes) % 9_000_000_000 + 1_000_000_000).to_string())
}

fn mkdir_private(dir: &Path) -> Result<(), Refusal> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| Refusal::new(copy::host_failed(&format!("{}: {e}", dir.display()))))
}

/// `dir` new, so the cleanup never removes another box's (Flatpak shares `.flatpak/<instance>`).
fn mkdir_new(dir: &Path) -> Result<(), Refusal> {
    if let Some(parent) = dir.parent() {
        mkdir_private(parent)?;
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|e| Refusal::new(copy::host_failed(&format!("{}: {e}", dir.display()))))
}

fn require(program: &Path, what: &str) -> Result<(), Refusal> {
    if program.is_file() {
        Ok(())
    } else {
        Err(Refusal::new(copy::missing_tool(
            what,
            &program.display().to_string(),
        )))
    }
}

/// The host file the box runs as the profile's program: under the real `$HOME` the box has its own home, so
/// it is the file there; in a granted folder and elsewhere, the one at its own path.
fn program_file(exec: &[String], home: &Path, resolved: &ResolvedPaths) -> Option<PathBuf> {
    let program = Path::new(exec.first()?);
    let granted = resolved.paths.iter().any(|p| program.starts_with(&p.path));
    Some(match program.strip_prefix(home) {
        Ok(inside) if !granted => resolved.home.join(inside),
        _ => program.to_owned(),
    })
}

fn require_program(
    profile: &Profile,
    home: &Path,
    resolved: &ResolvedPaths,
) -> Result<(), Refusal> {
    use std::os::unix::fs::PermissionsExt;
    let exec = &profile.exec;
    // An AppImage's program is in its host tree, bound at `/app`, not in the box's home.
    let host = if profile.appimage.is_some() {
        exec.first().map(PathBuf::from)
    } else {
        program_file(exec, home, resolved)
    };
    let Some(host) = host else {
        return Err(Refusal::new(copy::MISMATCH));
    };
    fs::metadata(&host)
        .ok()
        .filter(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .map(|_| ())
        .ok_or_else(|| Refusal::new(copy::missing_program(&exec[0])))
}

/// Whether the program names `libX11` and nothing that draws on Wayland, in a box with no X server. An
/// `AppImage` is judged when it is installed, and a script says nothing.
fn x11_only_on_wayland(profile: &Profile, home: &Path, resolved: &ResolvedPaths) -> bool {
    if profile.values.x11 || profile.appimage.is_some() {
        return false;
    }
    program_file(&profile.exec, home, resolved)
        .and_then(|path| profile::probe(&path).ok())
        .is_some_and(|probe| {
            let words: Vec<_> = profile
                .exec
                .iter()
                .cloned()
                .map(profile::exec::ExecArg::Lit)
                .collect();
            profile::verdict(&words, &probe).is_some()
        })
}

/// Q1 (F5-B 13b): the antivirus found something in this `AppImage`'s current tree.
fn detected(env: &RunEnv, profile: &Profile) -> Result<(), Refusal> {
    let Some(table) = &profile.appimage else {
        return Ok(());
    };
    let file = profile::appimage_store(&env.profile.data_home)
        .join(&table.name)
        .join("detected.json");
    if fs::symlink_metadata(&file).is_err() {
        return Ok(());
    }
    let signature = calisto_core::fsutil::read_text_capped(&file, MAX_DETECTED_BYTES)
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|v| v.get("signature")?.as_str().map(str::to_owned))
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control));
    Err(Refusal::new(copy::detected(signature.as_deref())))
}

/// Everything up to the box's exit code; the cleanup runs when this returns, on every path.
fn launch(args: &Args, host: &mut dyn Host) -> Result<i32, Refusal> {
    let profile = load(host, &args.name)?;
    let env = host.env().clone();
    detected(&env, &profile)?;
    let resolved = validate_with(&profile, &env.profile, &Offered::default())
        .map_err(|e| Refusal::new(copy::profile_error(e.line, &e.text)))?;
    // M4: the profile's exec wins; the entry's command must start with it, the rest are its arguments.
    if !profile::exec::starts_with(&args.command, &profile.exec) {
        return Err(Refusal::new(copy::MISMATCH));
    }
    let files = &args.command[profile.exec.len()..];
    if !profile::exec::files_within_bounds(files) {
        return Err(Refusal::new(copy::TOO_MANY_FILES));
    }
    require_program(&profile, &env.profile.home, &resolved)?;
    require(&env.bwrap, "bubblewrap")?;
    require(&env.proxy, "xdg-dbus-proxy")?;
    if profile.values.x11 {
        require(&env.satellite, "xwayland-satellite")?;
        require(&env.xwayland, "Xwayland")?;
    }

    let instance = instance_id().map_err(|e| Refusal::new(copy::host_failed(&e.to_string())))?;
    let mut spec = box_spec(&profile, &resolved, &env.profile, &instance);

    let mut cleanup = Cleanup::default();
    let info_dir = spec.info_file.parent().map(Path::to_owned);
    for dir in std::iter::once(spec.instance_dir.clone()).chain(info_dir) {
        mkdir_new(&dir)?;
        cleanup.dirs.push(dir);
    }
    mkdir_private(&spec.proxy_dir)?;
    mkdir_private(&spec.home_host)?;
    if let Some(dir) = spec.x11.as_ref().and_then(|x| x.socket.parent()) {
        mkdir_private(dir)?;
    }

    cleanup.context =
        Some(host.security_context(&spec.wayland_socket, &spec.id, &spec.instance)?);
    cleanup.proxy = Some(proxy::start(host, &mut spec, &env.bwrap)?);
    cleanup.x_server = xserver::start(host, &mut spec, &env.bwrap)?;

    let cwd = std::env::current_dir().unwrap_or_else(|_| env.profile.home.clone());
    let (box_args, forwarded) = docs::forward(host, files, &cwd, &spec)?;
    spec.documents |= forwarded;
    spec.command.extend(box_args);
    if spec.documents {
        host.documents_ready()
            .map_err(|_| Refusal::new(copy::DOCUMENTS_DOWN))?;
    }

    // Last, so a launch refused above never counts as the isolated application.
    if let Err(error) = host.start_scope(&scope::unit_name(&spec.id, &spec.instance)) {
        host.say(&format!(
            "calisto-run: no scope of its own ({error}); identity falls back\n"
        ));
    }
    if x11_only_on_wayland(&profile, &env.profile.home, &resolved) {
        let summary = copy::wayland_only_summary(&copy::plain(&display_name(host, &args.name)));
        host.say(&format!(
            "calisto-run: {summary}: {}\n",
            copy::WAYLAND_ONLY_BODY
        ));
        host.warn(
            &summary,
            copy::WAYLAND_ONLY_BODY,
            &profile::id_of(&args.name),
        );
    }

    let started = Instant::now();
    let mut ended = run_box(host, &mut spec, &env.bwrap);
    let at_start = started.elapsed() < AT_START;
    if profile.appimage.is_some() {
        // An AppImage that dies at once inside its box says so, whatever its exit (Obsidian with an
        // Ozone flag its Electron no longer knew: exit 1, no window, nothing said).
        if let Ok(code) = ended
            && at_start
            && died_by_itself(code)
        {
            ended = Err(Refusal::new(copy::appimage_failed(code)));
        }
    } else if matches!(ended, Ok(code) if ABORTED.contains(&code)) && at_start {
        let path = std::env::var("PATH").unwrap_or_default();
        let sign = program_file(&profile.exec, &env.profile.home, &resolved)
            .and_then(|program| profile::chromium_sign(&program.to_string_lossy(), &path));
        if let Some(sign) = sign {
            ended = Err(Refusal::new(copy::chromium_failed(&sign, &args.name)));
        }
    }
    if ended.is_err() {
        leave_scope(host, &args.name);
    }
    ended
}

/// A failure exit or a crash; not 0, and not a stop someone sent (`SIGTERM`, `SIGKILL`, `SIGINT`, `SIGHUP`).
fn died_by_itself(code: i32) -> bool {
    const STOPPED: [i32; 4] = [128 + 1, 128 + 2, 128 + 9, 128 + 15];
    code != 0 && !STOPPED.contains(&code)
}

fn run_box(host: &mut dyn Host, spec: &mut BoxSpec, program: &Path) -> Result<i32, Refusal> {
    let host_failed = |e: io::Error| Refusal::new(copy::host_failed(&e.to_string()));
    let identity = info::memfd(&spec.flatpak_info).map_err(host_failed)?;
    let info_file = info::info_file(&spec.info_file).map_err(host_failed)?;
    spec.flatpak_info_fd = raw(&identity);
    spec.info_fd = raw(&info_file);
    let mut status_file = info::status_file().map_err(host_failed)?;
    spec.status_fd = raw(&status_file);
    let granted = info::open_granted(&spec.granted).map_err(host_failed)?;
    spec.granted_fds = granted.iter().map(raw).collect();
    let tree = match &spec.app_tree {
        Some(path) => Some(info::open_tree(path).map_err(|e| {
            Refusal::new(copy::missing_program(&format!("{} ({e})", path.display())))
        })?),
        None => None,
    };
    spec.app_tree_fd = tree.as_ref().map(raw);
    let mut argv = spec.bwrap_argv();
    argv[0] = OsString::from(program);
    let mut keep = vec![identity.as_fd(), info_file.as_fd(), status_file.as_fd()];
    keep.extend(granted.iter().map(AsFd::as_fd));
    keep.extend(tree.iter().map(AsFd::as_fd));
    // Without network the box has its own namespace, and the host's abstract sockets are not in it.
    let reach = if spec.network {
        Reach::OwnSockets
    } else {
        Reach::Namespace
    };
    let mut child = host.spawn(&argv, &keep, reach).map_err(|e| {
        Refusal::new(if e.kind() == io::ErrorKind::Unsupported {
            copy::NO_LANDLOCK.to_owned()
        } else {
            copy::box_failed(&e.to_string())
        })
    })?;
    drop(identity);
    drop(info_file);
    drop(granted);
    drop(tree);
    let status = child
        .wait()
        .map_err(|e| Refusal::new(copy::box_failed(&e.to_string())))?;
    match status.code() {
        Some(0) => Ok(0),
        Some(code) if info::box_started(&mut status_file) => Ok(code),
        Some(code) => Err(Refusal::new(copy::box_failed(&format!(
            "bubblewrap salió con el código {code}"
        )))),
        // Somebody stopped the box (its scope, `kill`): it ended, it was not refused.
        None => Ok(128 + status.signal().unwrap_or(0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn arguments_have_one_shape() {
        assert_eq!(
            Args::parse(&os(&["mpv", "--", "/usr/bin/mpv", "a.mkv"])),
            Some(Args {
                unprofiled: false,
                name: "mpv".into(),
                command: os(&["/usr/bin/mpv", "a.mkv"]),
            })
        );
        assert!(
            Args::parse(&os(&["--sin-perfil", "mpv", "--", "mpv"])).is_some_and(|a| a.unprofiled)
        );
        for bad in [
            &["mpv", "/usr/bin/mpv"][..],
            &["mpv", "--"],
            &["../x", "--", "x"],
            &["--", "x"],
            &[],
            &["Mpv", "--", "x"],
        ] {
            assert_eq!(Args::parse(&os(bad)), None, "{bad:?}");
        }
    }
}
