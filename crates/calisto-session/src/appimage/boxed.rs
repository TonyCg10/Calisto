//! A program in bubblewrap with no network and no home, run directly or as a transient systemd user unit.

use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use calisto_core::child::{run_child_output, run_child_reading};
use calisto_core::{ChildError, ChildSpec, Output};

use super::Tools;
use crate::scan::engine::own_unit;

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// What the box sees besides `/usr`, and what it runs.
#[derive(Debug, Default)]
pub(crate) struct Sandbox {
    /// `(writable, host path, path in the box)`.
    pub(crate) binds: Vec<(bool, PathBuf, &'static str)>,
    /// The reader reopens its image through `/proc`.
    pub(crate) proc: bool,
    pub(crate) program: Vec<OsString>,
}

impl Sandbox {
    pub(crate) fn argv(&self, bwrap: &Path) -> Vec<OsString> {
        let mut out = vec![bwrap.as_os_str().to_owned()];
        out.extend(
            [
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib",
                "/lib64",
                "--ro-bind-try",
                "/etc/ld.so.cache",
                "/etc/ld.so.cache",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--setenv",
                "LC_ALL",
                "C",
            ]
            .map(OsString::from),
        );
        if self.proc {
            out.extend(["--proc", "/proc"].map(OsString::from));
        }
        for (writable, host, inside) in &self.binds {
            out.push(if *writable { "--bind" } else { "--ro-bind" }.into());
            out.push(host.into());
            out.push(inside.into());
        }
        out.push("--".into());
        out.extend(self.program.iter().cloned());
        out
    }
}

/// The box as a user unit of its own, tied to the service that asked for it.
fn unit_argv(
    unit: &str,
    owner: Option<&str>,
    deadline: Duration,
    boxed: Vec<OsString>,
) -> Vec<OsString> {
    let mut out: Vec<OsString> = [
        SYSTEMD_RUN,
        "--user",
        "--pipe",
        "--wait",
        "--collect",
        "--quiet",
        "--unit",
        unit,
    ]
    .map(OsString::from)
    .to_vec();
    let mut set = |property: String| out.extend(["-p".into(), OsString::from(property)]);
    for property in [
        "Description=Calisto AppImage reader",
        "NoNewPrivileges=yes",
        "LockPersonality=yes",
        "RestrictRealtime=yes",
        "SystemCallArchitectures=native",
    ] {
        set(property.to_owned());
    }
    set(format!("RuntimeMaxSec={}", deadline.as_secs().max(1)));
    if let Some(owner) = owner {
        set(format!("StopPropagatedFrom={owner}"));
        set(format!("After={owner}"));
    }
    // The user manager's environment ends here.
    out.extend(["--", "/usr/bin/env", "-i"].map(OsString::from));
    out.extend(boxed);
    out
}

/// Runs the box to its end with `stdin` as its standard input.
pub(crate) fn run(
    tools: &Tools,
    sandbox: &Sandbox,
    stdin: Option<File>,
    stdout_cap: usize,
    deadline: Duration,
    cancel: &AtomicBool,
) -> Result<Output, ChildError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let boxed = sandbox.argv(&tools.bwrap);
    let unit = tools.units.then(|| {
        format!(
            "calisto-appimage-{}-{}.service",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    });
    let argv = match &unit {
        Some(unit) => {
            let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
            unit_argv(unit, own_unit(&cgroup), deadline, boxed)
        }
        None => boxed,
    };
    let argv: Vec<&str> = argv
        .iter()
        .map(|word| word.to_str())
        .collect::<Option<_>>()
        .ok_or_else(|| ChildError::Io(std::io::Error::other("a path is not UTF-8")))?;
    let spec = ChildSpec {
        argv: &argv,
        stdout_cap,
        deadline,
    };
    let result = match stdin {
        Some(file) => run_child_reading(&spec, file, cancel),
        None => run_child_output(&spec, cancel),
    };
    if let (Some(unit), Err(_)) = (&unit, &result) {
        // Killing `systemd-run` leaves its unit running.
        let _ = run_child_output(
            &ChildSpec {
                argv: &[SYSTEMCTL, "--user", "--quiet", "stop", unit],
                stdout_cap: 4096,
                deadline: Duration::from_secs(10),
            },
            &AtomicBool::new(false),
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appimage_box_has_no_network_no_home_and_a_unit_when_asked() {
        let sandbox = Sandbox {
            binds: vec![(true, "/o".into(), "/out")],
            proc: true,
            program: vec!["/r".into()],
        };
        let argv = sandbox.argv(Path::new("/usr/bin/bwrap"));
        let words: Vec<&str> = argv.iter().filter_map(|w| w.to_str()).collect();
        let joined = words.join(" ");
        for wanted in [
            "--unshare-all --unshare-user --disable-userns",
            "--clearenv",
            "--proc /proc",
            "--bind /o /out",
            "-- /r",
        ] {
            assert!(joined.contains(wanted), "{wanted}: {joined}");
        }
        assert!(!joined.contains("--share-net") && !joined.contains("/home"));
        let unit = unit_argv(
            "u.service",
            Some("o.service"),
            Duration::from_secs(10),
            argv,
        );
        let joined: Vec<&str> = unit.iter().filter_map(|w| w.to_str()).collect();
        let joined = joined.join(" ");
        assert!(joined.starts_with("/usr/bin/systemd-run --user --pipe --wait"));
        assert!(joined.contains("-p RuntimeMaxSec=10"));
        assert!(joined.contains("-p StopPropagatedFrom=o.service"));
        assert!(joined.contains("-- /usr/bin/env -i /usr/bin/bwrap"));
    }
}
