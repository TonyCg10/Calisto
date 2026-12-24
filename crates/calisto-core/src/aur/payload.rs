//! Privileged payload classes found in a built package's `bsdtar -tvf` listing.

use serde::{Deserialize, Serialize};

const MAX_ENTRIES: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadKind {
    Setuid,
    SystemdUnit,
    PacmanHook,
    UdevRule,
    Polkit,
    Sudoers,
    Pam,
    DbusSystemService,
    KernelModule,
    Dkms,
    EtcFile,
    InstallScriptlet,
}

impl PayloadKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Setuid => "setuid",
            Self::SystemdUnit => "systemd_unit",
            Self::PacmanHook => "pacman_hook",
            Self::UdevRule => "udev_rule",
            Self::Polkit => "polkit",
            Self::Sudoers => "sudoers",
            Self::Pam => "pam",
            Self::DbusSystemService => "dbus_system_service",
            Self::KernelModule => "kernel_module",
            Self::Dkms => "dkms",
            Self::EtcFile => "etc_file",
            Self::InstallScriptlet => "install_scriptlet",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadEntry {
    pub kind: PayloadKind,
    pub path: String,
}

/// More than 200 000 lines in a package listing: entries past the cap would go unreviewed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyEntries;

/// Classifies `bsdtar -tvf --numeric-owner` lines (owner and group are numbers, so the path is
/// the ninth field). A file can yield two entries (setuid plus its path class). Directories are
/// skipped.
///
/// # Errors
/// [`TooManyEntries`] past 200 000 lines.
pub fn classify_payload(listing: &str) -> Result<Vec<PayloadEntry>, TooManyEntries> {
    if listing.lines().nth(MAX_ENTRIES).is_some() {
        return Err(TooManyEntries);
    }
    let mut out = Vec::new();
    for line in listing.lines() {
        let Some((mode, path)) = split_line(line) else {
            continue;
        };
        if mode.starts_with('d') {
            continue;
        }
        let path = clean_path(path);
        if path.is_empty() {
            continue;
        }
        if has_setid(mode) {
            out.push(PayloadEntry {
                kind: PayloadKind::Setuid,
                path: path.clone(),
            });
        }
        if let Some(kind) = path_kind(&path) {
            out.push(PayloadEntry { kind, path });
        }
    }
    Ok(out)
}

/// Mode string and path of `mode links user group size month day time path`.
fn split_line(line: &str) -> Option<(&str, &str)> {
    let mut rest = line.trim_start();
    let mode = rest.split_whitespace().next()?;
    if mode.len() < 10 {
        return None;
    }
    for _ in 0..8 {
        let end = rest.find(char::is_whitespace)?;
        rest = rest[end..].trim_start();
    }
    Some((mode, rest))
}

fn clean_path(raw: &str) -> String {
    let raw = raw
        .split_once(" -> ")
        .or_else(|| raw.split_once(" link to "))
        .map_or(raw, |(path, _)| path);
    let raw = raw.trim_start_matches("./").trim_start_matches('/');
    raw.chars().filter(|c| !c.is_control()).collect()
}

fn has_setid(mode: &str) -> bool {
    let bytes = mode.as_bytes();
    [3, 6]
        .iter()
        .any(|i| matches!(bytes.get(*i), Some(b's' | b'S')))
}

fn ends_with_any(text: &str, suffixes: &[&str]) -> bool {
    suffixes.iter().any(|s| text.ends_with(s))
}

fn path_kind(path: &str) -> Option<PayloadKind> {
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| path.starts_with(p));
    if path == ".INSTALL" {
        Some(PayloadKind::InstallScriptlet)
    } else if starts(&[
        "usr/lib/systemd/system/",
        "usr/lib/systemd/user/",
        "etc/systemd/",
        "usr/lib/systemd/system-generators/",
        "usr/lib/systemd/user-generators/",
        "usr/lib/systemd/system-sleep/",
        "usr/lib/systemd/system-shutdown/",
        "usr/lib/systemd/system-preset/",
        "usr/lib/tmpfiles.d/",
        "usr/lib/sysusers.d/",
        "usr/lib/modules-load.d/",
        "usr/lib/modprobe.d/",
        "usr/lib/sysctl.d/",
        "usr/lib/binfmt.d/",
    ]) {
        Some(PayloadKind::SystemdUnit)
    } else if starts(&["usr/share/libalpm/hooks/", "etc/pacman.d/hooks/"]) {
        Some(PayloadKind::PacmanHook)
    } else if starts(&["usr/lib/udev/rules.d/", "etc/udev/rules.d/"]) {
        Some(PayloadKind::UdevRule)
    } else if starts(&["usr/share/polkit-1/", "etc/polkit-1/"]) {
        Some(PayloadKind::Polkit)
    } else if path.starts_with("etc/sudoers") {
        Some(PayloadKind::Sudoers)
    } else if starts(&["etc/pam.d/", "usr/lib/security/"]) {
        Some(PayloadKind::Pam)
    } else if starts(&[
        "usr/share/dbus-1/system-services/",
        "usr/share/dbus-1/system.d/",
    ]) {
        Some(PayloadKind::DbusSystemService)
    } else if ends_with_any(path, &[".ko", ".ko.zst", ".ko.xz", ".ko.gz"])
        // A depmod override decides which module the kernel loads in place of its own.
        || path.starts_with("usr/lib/depmod.d/")
    {
        Some(PayloadKind::KernelModule)
    } else if is_dkms_conf(path) {
        Some(PayloadKind::Dkms)
    } else if path.starts_with("etc/") {
        Some(PayloadKind::EtcFile)
    } else {
        None
    }
}

fn is_dkms_conf(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() == 4 && parts[0] == "usr" && parts[1] == "src" && parts[3] == "dkms.conf"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(listing: &str) -> Vec<(PayloadKind, String)> {
        classify_payload(listing)
            .unwrap()
            .into_iter()
            .map(|e| (e.kind, e.path))
            .collect()
    }

    #[test]
    fn payload_classifies_each_kind() {
        let row =
            |mode: &str, path: &str| format!("{mode}  0 root   root     120 Dec 24 12:00 {path}\n");
        let cases = [
            ("-rwsr-xr-x", "usr/bin/helper", PayloadKind::Setuid),
            ("-rwxr-sr-x", "usr/bin/grp", PayloadKind::Setuid),
            (
                "-rw-r--r--",
                "usr/lib/systemd/system/a.service",
                PayloadKind::SystemdUnit,
            ),
            (
                "-rw-r--r--",
                "usr/lib/systemd/user/a.service",
                PayloadKind::SystemdUnit,
            ),
            (
                "-rw-r--r--",
                "usr/share/libalpm/hooks/a.hook",
                PayloadKind::PacmanHook,
            ),
            (
                "-rw-r--r--",
                "usr/lib/udev/rules.d/60-a.rules",
                PayloadKind::UdevRule,
            ),
            (
                "-rw-r--r--",
                "usr/share/polkit-1/rules.d/a.rules",
                PayloadKind::Polkit,
            ),
            ("-r--r-----", "etc/sudoers.d/a", PayloadKind::Sudoers),
            ("-rw-r--r--", "etc/pam.d/a", PayloadKind::Pam),
            (
                "-rw-r--r--",
                "usr/share/dbus-1/system-services/a.service",
                PayloadKind::DbusSystemService,
            ),
            (
                "-rw-r--r--",
                "usr/lib/modules/6.1/extra/a.ko.zst",
                PayloadKind::KernelModule,
            ),
            ("-rw-r--r--", "usr/src/a-1.0/dkms.conf", PayloadKind::Dkms),
            (
                "-rw-r--r--",
                "usr/lib/depmod.d/a.conf",
                PayloadKind::KernelModule,
            ),
            ("-rw-r--r--", "etc/a.conf", PayloadKind::EtcFile),
            ("-rw-r--r--", ".INSTALL", PayloadKind::InstallScriptlet),
        ];
        for (mode, path, kind) in cases {
            let found = kinds(&row(mode, path));
            assert!(
                found.contains(&(kind, path.to_string())),
                "{path}: {found:?}"
            );
        }
        let plain = format!(
            "{}{}{}{}",
            row("drwxr-xr-x", "etc/"),
            row("-rw-r--r--", "usr/bin/plain"),
            row("-rw-r--r--", ".PKGINFO"),
            row("lrwxrwxrwx", "etc/link -> /usr/x"),
        );
        assert_eq!(
            kinds(&plain),
            [(PayloadKind::EtcFile, "etc/link".to_string())]
        );
        assert_eq!(
            PayloadKind::DbusSystemService.as_str(),
            "dbus_system_service"
        );
    }

    #[test]
    fn a_listing_past_the_cap_is_refused() {
        let line = "-rw-r--r--  0 0      0        1 Dec 24 12:00 usr/share/a\n";
        assert_eq!(
            classify_payload(&line.repeat(MAX_ENTRIES + 1)),
            Err(TooManyEntries)
        );
        assert!(classify_payload(&line.repeat(MAX_ENTRIES)).is_ok());
    }

    #[test]
    fn generators_and_gz_modules_are_privileged() {
        let row = |path: &str| format!("-rwxr-xr-x  0 0      0        1 Dec 24 12:00 {path}\n");
        let listing =
            row("usr/lib/systemd/system-generators/g") + &row("usr/lib/modules/6.1/x.ko.gz");
        assert_eq!(
            kinds(&listing),
            vec![
                (
                    PayloadKind::SystemdUnit,
                    "usr/lib/systemd/system-generators/g".to_owned()
                ),
                (
                    PayloadKind::KernelModule,
                    "usr/lib/modules/6.1/x.ko.gz".to_owned()
                ),
            ]
        );
    }
}
