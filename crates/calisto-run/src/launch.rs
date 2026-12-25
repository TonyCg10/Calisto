//! One launch (spec 5): panic flag, profile, scope, Wayland context, proxy, file arguments, bwrap, wait,
//! cleanup; any refusal becomes the notice and, on «Abrir sin perfil esta vez», one unprofiled exec.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::time::SystemTime;

use calisto_core::profile::{self, BoxSpec, Offered, Profile, box_spec, validate_with};
use calisto_proto::is_valid_profile_name;

use crate::cleanup::Cleanup;
use crate::proxy::raw;
use crate::{Choice, Host, Refusal, copy, docs, info, proxy, scope};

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
    let Some(args) = Args::parse(argv) else {
        host.say(copy::USAGE);
        return Outcome::Usage;
    };
    if args.unprofiled || calisto_core::panic::is_set(&host.env().profile.state_home) {
        return exec_unprofiled(host, &args.command);
    }
    match launch(&args, host) {
        Ok(code) => Outcome::Exited(code),
        Err(refusal) => refused(host, &args, &refusal),
    }
}

fn exec_unprofiled(host: &mut dyn Host, command: &[OsString]) -> Outcome {
    let error = host.exec(command);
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
    let id = format!("{}{}", profile::ID_PREFIX, args.name);
    match host.notify(&copy::notice_summary(&app), &refusal.reason, &id) {
        Choice::Unprofiled => exec_unprofiled(host, &args.command),
        Choice::Barita | Choice::Dismissed => Outcome::Refused,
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
        .join(format!("{}{name}.desktop", profile::ID_PREFIX));
    let Ok(file) = File::open(entry) else {
        return name.to_owned();
    };
    let mut text = String::new();
    if file
        .take(profile::MAX_ENTRY_BYTES)
        .read_to_string(&mut text)
        .is_err()
    {
        return name.to_owned();
    }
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
    let _ = calisto_core::fsutil::write_atomic(&path, record.to_string().as_bytes());
}

fn load(host: &dyn Host, name: &str) -> Result<Profile, Refusal> {
    let path = host.env().profiles_dir().join(format!("{name}.toml"));
    if !path.exists() {
        return Err(Refusal::new(copy::NO_PROFILE));
    }
    profile::load(&path).map_err(|e| Refusal::new(copy::profile_error(e.line, &e.text)))
}

/// Ten random digits, the shape Flatpak gives `instance-id`.
fn instance_id() -> io::Result<String> {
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

/// The profile's program as the box will see it: under the real `$HOME` the box has its own home, so the
/// file is looked for there; elsewhere at its host path. bwrap reports its own setup before `execvp`, so a
/// missing program would otherwise look like the app exiting 1 rather than a box that never started.
fn require_program(exec: &[String], home: &Path, own_home: &Path) -> Result<(), Refusal> {
    use std::os::unix::fs::PermissionsExt;
    let Some(program) = exec.first().map(Path::new) else {
        return Err(Refusal::new(copy::MISMATCH));
    };
    let host = match program.strip_prefix(home) {
        Ok(inside) => own_home.join(inside),
        Err(_) => program.to_owned(),
    };
    fs::metadata(&host)
        .ok()
        .filter(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .map(|_| ())
        .ok_or_else(|| Refusal::new(copy::missing_program(&program.display().to_string())))
}

/// Everything up to the box's exit code; the cleanup runs when this returns, on every path.
fn launch(args: &Args, host: &mut dyn Host) -> Result<i32, Refusal> {
    let profile = load(host, &args.name)?;
    let env = host.env().clone();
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
    require_program(&profile.exec, &env.profile.home, &resolved.home)?;
    require(&env.bwrap, "bubblewrap")?;
    require(&env.proxy, "xdg-dbus-proxy")?;

    let instance = instance_id().map_err(|e| Refusal::new(copy::host_failed(&e.to_string())))?;
    let mut spec = box_spec(&profile, &resolved, &env.profile, &instance);
    if let Err(error) = host.start_scope(&scope::unit_name(&spec.id, &spec.instance)) {
        host.say(&format!(
            "calisto-run: no scope of its own ({error}); identity falls back\n"
        ));
    }

    let mut cleanup = Cleanup::default();
    cleanup.dirs.push(spec.instance_dir.clone());
    if let Some(dir) = spec.info_file.parent() {
        cleanup.dirs.push(dir.to_owned());
    }
    mkdir_private(&spec.proxy_dir)?;
    mkdir_private(&spec.home_host)?;

    cleanup.context =
        Some(host.security_context(&spec.wayland_socket, &spec.id, &spec.instance)?);
    cleanup.proxy = Some(proxy::start(host, &mut spec, &env.bwrap)?);

    let cwd = std::env::current_dir().unwrap_or_else(|_| env.profile.home.clone());
    let (box_args, forwarded) = docs::forward(host, &spec.id, files, &cwd, &spec.runtime_dir)?;
    spec.documents |= forwarded;
    spec.command.extend(box_args);

    run_box(host, &mut spec, &env.bwrap)
}

fn run_box(host: &mut dyn Host, spec: &mut BoxSpec, program: &Path) -> Result<i32, Refusal> {
    let host_failed = |e: io::Error| Refusal::new(copy::host_failed(&e.to_string()));
    let identity = info::memfd(&spec.flatpak_info).map_err(host_failed)?;
    let info_file = info::info_file(&spec.info_file).map_err(host_failed)?;
    spec.flatpak_info_fd = raw(&identity);
    spec.info_fd = raw(&info_file);
    let mut argv = spec.bwrap_argv();
    argv[0] = OsString::from(program);
    let mut child = host
        .spawn(&argv, &[identity.as_fd(), info_file.as_fd()])
        .map_err(|e| Refusal::new(copy::box_failed(&e.to_string())))?;
    drop(identity);
    drop(info_file);
    let status = child
        .wait()
        .map_err(|e| Refusal::new(copy::box_failed(&e.to_string())))?;
    if !status.success() && !info::box_started(&spec.info_file) {
        return Err(Refusal::new(copy::box_failed(&exit_text(status))));
    }
    Ok(status.code().unwrap_or(1))
}

fn exit_text(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("bubblewrap salió con el código {code}"),
        (None, Some(signal)) => format!("bubblewrap terminó por la señal {signal}"),
        _ => "bubblewrap terminó".to_owned(),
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
