//! The bubblewrap sandbox every `makepkg` call runs in: argv, environment allowlist, binds.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_core::aur::{SrcInfo, parse_srcinfo};
use calisto_core::{ChildError, ChildSpec, run_child};

use crate::calls::Refusal;

/// `makepkg` inside the sandbox: `/usr` is the host's, read-only.
pub const SANDBOX_MAKEPKG: &str = "/usr/bin/makepkg";
const SANDBOX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/bin";
const CAPTURE_CAP: usize = 1024 * 1024;
const CAPTURE_DEADLINE: Duration = Duration::from_secs(60);

/// Caller variables copied into the sandbox, besides every `LC_*`. `PATH` and `HOME` are set,
/// never copied; everything else (session bus, display, agents, `GNUPGHOME`) is dropped.
const COPIED: [&str; 14] = [
    "LANG",
    "TERM",
    "COLORTERM",
    "MAKEFLAGS",
    "PKGDEST",
    "SRCDEST",
    "BUILDDIR",
    "SRCPKGDEST",
    "LOGDEST",
    "PACKAGER",
    "SOURCE_DATE_EPOCH",
    "CARCH",
    "PKGEXT",
    "SRCEXT",
];

/// The `makepkg` variables whose directory is bound writable at its own path.
pub const WRITABLE_VARS: [&str; 5] = ["PKGDEST", "SRCDEST", "BUILDDIR", "SRCPKGDEST", "LOGDEST"];

pub struct SandboxSpec<'a> {
    /// The `bwrap` binary, `/usr/bin/bwrap` outside tests.
    pub bwrap: &'a Path,
    /// The canonical package directory, bound writable at its own path and the working directory.
    pub dir: &'a Path,
    pub network: bool,
    /// Canonical directories bound writable at their own path.
    pub extra_rw: &'a [PathBuf],
    /// `(source, destination)` files bound read-only, laid after every writable bind.
    pub extra_ro: &'a [(PathBuf, PathBuf)],
    pub home_user: &'a str,
    /// Caller variables; only the allowlist reaches the sandbox.
    pub env: &'a [(OsString, OsString)],
}

#[must_use]
pub fn is_copied(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|n| n.starts_with("LC_") || COPIED.contains(&n))
}

/// The caller variables the sandbox keeps.
#[must_use]
pub fn sandbox_env(vars: &[(OsString, OsString)]) -> Vec<(OsString, OsString)> {
    vars.iter()
        .filter(|(name, _)| is_copied(name))
        .cloned()
        .collect()
}

fn push(argv: &mut Vec<OsString>, items: &[&str]) {
    argv.extend(items.iter().map(OsString::from));
}

fn push_bind(argv: &mut Vec<OsString>, flag: &str, source: &Path, destination: &Path) {
    argv.push(flag.into());
    argv.push(source.into());
    argv.push(destination.into());
}

/// The full `bwrap` command line, program first.
#[must_use]
pub fn bwrap_argv(spec: &SandboxSpec, makepkg_args: &[OsString]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![spec.bwrap.into()];
    push(
        &mut argv,
        &[
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
        ],
    );
    if !spec.network {
        push(&mut argv, &["--unshare-net"]);
    }
    push(
        &mut argv,
        &[
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/bin",
            "/sbin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--ro-bind",
            "/etc",
            "/etc",
            "--ro-bind",
            "/var/lib/pacman",
            "/var/lib/pacman",
            // Toolchains some packages build with (CUDA, SDKs) live here; skipped when absent.
            "--ro-bind-try",
            "/opt",
            "/opt",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/var/tmp",
            "--tmpfs",
            "/home",
            "--dir",
        ],
    );
    let home = sandbox_home(spec.home_user);
    argv.push(home.clone().into());
    push_bind(&mut argv, "--bind", spec.dir, spec.dir);
    for path in spec.extra_rw {
        push_bind(&mut argv, "--bind", path, path);
    }
    // A hook or `core.fsmonitor` planted in `.git` would run at the next unsandboxed `git`.
    let git = spec.dir.join(".git");
    if std::fs::symlink_metadata(&git).is_ok_and(|m| m.is_dir()) {
        push_bind(&mut argv, "--ro-bind", &git, &git);
    }
    for (source, destination) in spec.extra_ro {
        push_bind(&mut argv, "--ro-bind", source, destination);
    }
    argv.push("--chdir".into());
    argv.push(spec.dir.into());
    argv.push("--clearenv".into());
    for (name, value) in spec.env.iter().filter(|(name, _)| is_copied(name)) {
        argv.push("--setenv".into());
        argv.push(name.clone());
        argv.push(value.clone());
    }
    push(
        &mut argv,
        &["--setenv", "PATH", SANDBOX_PATH, "--setenv", "HOME"],
    );
    argv.push(home.into());
    push(&mut argv, &["--", SANDBOX_MAKEPKG]);
    argv.extend(makepkg_args.iter().cloned());
    argv
}

/// `/home/<user>`, the empty home inside the sandbox.
#[must_use]
pub fn sandbox_home(user: &str) -> String {
    format!("/home/{user}")
}

/// Runs `makepkg` in the sandbox with the caller's stdout and stderr, stdin on `/dev/null` (so a
/// build cannot read what the author types) and no deadline: a build takes as long as it takes.
/// The wrapper keeps no signal handler and its own process group, so Ctrl-C ends it and
/// `--die-with-parent` the sandbox.
///
/// # Errors
/// `bwrap` cannot be started.
pub fn run_sandboxed(spec: &SandboxSpec, makepkg_args: &[OsString]) -> io::Result<ExitStatus> {
    let argv = bwrap_argv(spec, makepkg_args);
    let (program, rest) = argv
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty argv"))?;
    Command::new(program)
        .args(rest)
        .stdin(Stdio::null())
        .status()
}

/// Runs `makepkg` in the sandbox and returns its stdout: 1 MiB, 60 s, stdin on `/dev/null`.
///
/// # Errors
/// Those of [`run_child`]; a path that is not UTF-8 is `Io`.
pub fn capture_sandboxed(
    spec: &SandboxSpec,
    makepkg_args: &[OsString],
    shutdown: &AtomicBool,
) -> Result<Vec<u8>, ChildError> {
    let argv = bwrap_argv(spec, makepkg_args);
    let argv: Vec<&str> = argv
        .iter()
        .map(|a| a.to_str())
        .collect::<Option<_>>()
        .ok_or_else(|| {
            ChildError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sandbox argument is not UTF-8",
            ))
        })?;
    run_child(
        &ChildSpec {
            argv: &argv,
            stdout_cap: CAPTURE_CAP,
            deadline: CAPTURE_DEADLINE,
        },
        shutdown,
    )
}

/// `makepkg --printsrcinfo` in the sandbox, always without network.
#[must_use]
pub fn sandboxed_srcinfo(spec: &SandboxSpec, shutdown: &AtomicBool) -> Option<SrcInfo> {
    let offline = SandboxSpec {
        network: false,
        ..*spec
    };
    let out = capture_sandboxed(&offline, &["--printsrcinfo".into()], shutdown).ok()?;
    parse_srcinfo(&String::from_utf8_lossy(&out)).ok()
}

/// The one hidden top-level directory of the home a writable bind may sit in. Every other
/// one (`.ssh`, `.gnupg`, `.config`, `.local` with its keyrings, user units and `bin`) holds
/// keys, tokens or something the session runs.
const HOME_CACHE: &str = ".cache";
/// Writable at or above these would hand the build the host's copy, with other programs'
/// sockets in it; a subdirectory is fine.
const SHARED_TEMP: [&str; 2] = ["/tmp", "/var/tmp"];
/// Writable at, above or inside these: sockets, devices, kernel state, the system's own files.
const SYSTEM: [&str; 9] = [
    "/run",
    "/proc",
    "/sys",
    "/dev",
    "/usr",
    "/etc",
    "/boot",
    "/var/lib/pacman",
    "/var/run",
];

/// Refuses a canonical directory that would expose secrets or the session when writable.
///
/// # Errors
/// [`Refusal::UnsafePath`].
pub fn check_writable(path: &Path, home: &Path, runtime: Option<&Path>) -> Result<(), Refusal> {
    let refuse = || Err(Refusal::UnsafePath(path.to_path_buf()));
    if !path.is_absolute() || path == Path::new("/") {
        return refuse();
    }
    let canonical_home = std::fs::canonicalize(home).ok();
    for home in std::iter::once(home).chain(canonical_home.as_deref()) {
        let hidden = path
            .strip_prefix(home)
            .ok()
            .and_then(|inside| inside.components().next())
            .is_some_and(|first| {
                let name = first.as_os_str().to_string_lossy();
                name.starts_with('.') && name != HOME_CACHE
            });
        // `~/.cache` itself would hand a build every cache of the author's applications.
        if home.starts_with(path) || hidden || path == home.join(HOME_CACHE) {
            return refuse();
        }
    }
    let covers = |p: &Path| p.starts_with(path);
    if SHARED_TEMP.iter().any(|p| covers(Path::new(p)))
        || SYSTEM
            .iter()
            .any(|p| covers(Path::new(p)) || path.starts_with(p))
        || runtime.is_some_and(|r| covers(r) || path.starts_with(r))
    {
        return refuse();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(text: &str) -> OsString {
        OsString::from(text)
    }

    fn render(argv: &[OsString]) -> Vec<String> {
        argv.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn spec<'a>(dir: &'a Path, network: bool, env: &'a [(OsString, OsString)]) -> SandboxSpec<'a> {
        SandboxSpec {
            bwrap: Path::new("/usr/bin/bwrap"),
            dir,
            network,
            extra_rw: &[],
            extra_ro: &[],
            home_user: "alice",
            env,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("calisto-aur-sandbox-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn argv_has_no_network_flag_only_when_allowed() {
        let dir = Path::new("/srv/pkg");
        let offline = render(&bwrap_argv(&spec(dir, false, &[]), &[os("-ofA")]));
        let online = render(&bwrap_argv(&spec(dir, true, &[]), &[os("-ofA")]));
        assert!(offline.contains(&"--unshare-net".to_string()));
        assert!(!online.contains(&"--unshare-net".to_string()));
        assert_eq!(offline[0], "/usr/bin/bwrap");
        assert_eq!(offline[6], "--unshare-net");
        for flag in ["--die-with-parent", "--new-session", "--clearenv"] {
            assert!(online.contains(&flag.to_string()), "{flag}");
        }
        let tail = &online[online.len() - 3..];
        assert_eq!(tail, ["--", "/usr/bin/makepkg", "-ofA"]);
    }

    #[test]
    fn argv_binds_the_package_dir_at_its_own_path() {
        let dir = temp_dir("bind");
        std::fs::create_dir(dir.join(".git")).unwrap();
        let rw = [PathBuf::from("/srv/out dir")];
        let ro = [(
            PathBuf::from("/home/alice/.makepkg.conf"),
            PathBuf::from("/home/alice/.makepkg.conf"),
        )];
        let spec = SandboxSpec {
            extra_rw: &rw,
            extra_ro: &ro,
            ..spec(&dir, false, &[])
        };
        let argv = render(&bwrap_argv(&spec, &[os("--printsrcinfo")]));
        let d = dir.display().to_string();
        let git = dir.join(".git").display().to_string();
        let at = |items: &[&str]| {
            argv.windows(items.len())
                .position(|w| w.iter().zip(items).all(|(a, b)| a == b))
                .unwrap_or_else(|| panic!("{items:?} not in {argv:?}"))
        };
        let home = at(&["--tmpfs", "/home", "--dir", "/home/alice"]);
        let package = at(&["--bind", &d, &d]);
        let out = at(&["--bind", "/srv/out dir", "/srv/out dir"]);
        let git_ro = at(&["--ro-bind", &git, &git]);
        let conf = at(&[
            "--ro-bind",
            "/home/alice/.makepkg.conf",
            "/home/alice/.makepkg.conf",
        ]);
        assert!(home < package && package < out && out < git_ro && git_ro < conf);
        assert!(at(&["--chdir", &d]) > conf);
        at(&["--setenv", "HOME", "/home/alice"]);
        at(&["--ro-bind-try", "/opt", "/opt"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn argv_never_carries_session_variables() {
        let caller: Vec<(OsString, OsString)> = [
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("WAYLAND_DISPLAY", "wayland-1"),
            ("DISPLAY", ":0"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("SSH_AUTH_SOCK", "/run/user/1000/ssh"),
            ("GPG_AGENT_INFO", "x"),
            ("GNUPGHOME", "/home/alice/.gnupg"),
            ("PATH", "/home/alice/bin:/usr/bin"),
            ("HOME", "/home/alice"),
            ("LD_PRELOAD", "/tmp/x.so"),
            ("LANG", "es_ES.UTF-8"),
            ("LC_TIME", "es_ES.UTF-8"),
            ("MAKEFLAGS", "-j8"),
        ]
        .iter()
        .map(|(a, b)| (os(a), os(b)))
        .collect();
        let argv = render(&bwrap_argv(&spec(Path::new("/srv/p"), false, &caller), &[]));
        let joined = argv.join("\n");
        for leaked in [
            "DBUS",
            "WAYLAND",
            "DISPLAY",
            "XDG_RUNTIME_DIR",
            "SSH_AUTH",
            "GPG_AGENT",
            "GNUPGHOME",
            "LD_PRELOAD",
            "/run/user",
            "/home/alice/bin",
        ] {
            assert!(!joined.contains(leaked), "{leaked} in {argv:?}");
        }
        assert!(joined.contains("--setenv\nLANG\nes_ES.UTF-8"));
        assert!(joined.contains("--setenv\nLC_TIME\nes_ES.UTF-8"));
        assert!(joined.contains("--setenv\nPATH\n/usr/local/sbin:/usr/local/bin:/usr/bin"));
        assert_eq!(argv.iter().filter(|a| *a == "PATH").count(), 1);
        assert_eq!(argv.iter().filter(|a| *a == "HOME").count(), 1);
        assert_eq!(sandbox_env(&caller).len(), 3);
    }

    #[test]
    fn home_and_its_ancestors_are_unsafe_paths() {
        let home = Path::new("/home/alice");
        let runtime = Some(Path::new("/run/user/1000"));
        for bad in [
            "/",
            "/home",
            "/home/alice",
            "/home/alice/.ssh",
            "/home/alice/.gnupg/private-keys-v1.d",
            "/home/alice/.config",
            "/home/alice/.config/paru",
            "/home/alice/.local/share/keyrings",
            "/home/alice/.local/share",
            "/home/alice/.local/share/other",
            "/home/alice/.local/bin",
            "/home/alice/.mozilla",
            "/home/alice/.cache",
            "/tmp",
            "/var/tmp",
            "/var",
            "/run/user/1000",
            "/run/user/1000/x",
            "/run/user",
            "/dev/shm",
            "/usr",
            "/etc/pacman.d",
            "relative/dir",
        ] {
            assert_eq!(
                check_writable(Path::new(bad), home, runtime),
                Err(Refusal::UnsafePath(PathBuf::from(bad))),
                "{bad}"
            );
        }
        for good in [
            "/home/alice/.cache/paru/clone/example-bin",
            "/home/alice/aur pkgs",
            "/tmp/makepkg",
            "/var/tmp/build",
            "/srv/packages",
        ] {
            assert_eq!(
                check_writable(Path::new(good), home, runtime),
                Ok(()),
                "{good}"
            );
        }
    }
}
