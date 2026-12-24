//! After the build: list each built package with `bsdtar`, show its privileged payload, ask on the terminal.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_core::aur::{PayloadEntry, PayloadKind, classify_payload};
use calisto_core::{ChildError, ChildSpec, run_child};

use crate::copy;

const LISTING_CAP: usize = 64 * 1024 * 1024;
const LISTING_DEADLINE: Duration = Duration::from_secs(60);
/// Package files read from one `--packagelist`: a split package has a handful.
const MAX_PACKAGES: usize = 64;
const ANSWER_CAP: u64 = 256;
/// Characters of a refused line that are shown and logged.
const MAX_SHOWN: usize = 200;

#[derive(Debug)]
pub enum PayloadError {
    /// The package path is not UTF-8.
    BadPath(PathBuf),
    Child(ChildError),
    /// More entries than the classifier reads.
    TooMany,
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayloadError::BadPath(path) => {
                write!(f, "package path is not UTF-8: {}", path.display())
            }
            PayloadError::Child(e) => write!(f, "bsdtar: {e}"),
            PayloadError::TooMany => f.write_str("more than 200000 entries"),
        }
    }
}

impl std::error::Error for PayloadError {}

/// The privileged entries of a built package, from `bsdtar -tvf --numeric-owner` (64 MiB, 60 s).
///
/// # Errors
/// A path that is not UTF-8, a failing `bsdtar`, or more than 200 000 entries.
pub fn list_payload(
    package: &Path,
    shutdown: &AtomicBool,
) -> Result<Vec<PayloadEntry>, PayloadError> {
    let path = package
        .to_str()
        .ok_or_else(|| PayloadError::BadPath(package.to_path_buf()))?;
    let out = run_child(
        &ChildSpec {
            argv: &["bsdtar", "--numeric-owner", "-tvf", path],
            stdout_cap: LISTING_CAP,
            deadline: LISTING_DEADLINE,
        },
        shutdown,
    )
    .map_err(PayloadError::Child)?;
    classify_payload(&String::from_utf8_lossy(&out)).map_err(|_| PayloadError::TooMany)
}

/// The package paths of a sandboxed `--packagelist`. The PKGBUILD controls that output and
/// paru installs what it says, so every line must name a `*.pkg.tar*` file directly inside one
/// of `roots` (the canonical package directory and `PKGDEST`), written in canonical form, and
/// not already something other than a regular file. Returns the paths with canonical parents.
///
/// # Errors
/// A line that breaks any of those, an empty list, or more than 64 lines; the text names it.
pub fn checked_packagelist(listing: &[u8], roots: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let text = String::from_utf8_lossy(listing);
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if out.len() >= MAX_PACKAGES {
            return Err(format!("more than {MAX_PACKAGES} package paths"));
        }
        let shown: String = line.chars().take(MAX_SHOWN).collect();
        let bad = || format!("package path refused: {}", copy::clean(&shown));
        let path = Path::new(line);
        let plain = path.is_absolute()
            && path
                .components()
                .skip(1)
                .all(|c| matches!(c, std::path::Component::Normal(_)));
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| n.contains(".pkg.tar") && !n.chars().any(char::is_control));
        let (Some(name), Some(parent), true) = (name, path.parent(), plain) else {
            return Err(bad());
        };
        // The parent as written must already be canonical: paru installs the path as printed,
        // and a symlink in it could point elsewhere by the time paru reads it.
        let canonical = std::fs::canonicalize(parent).map_err(|_| bad())?;
        if canonical != parent || !roots.contains(&canonical) {
            return Err(bad());
        }
        let parent = canonical;
        let checked = parent.join(name);
        match std::fs::symlink_metadata(&checked) {
            Ok(meta) if !meta.is_file() => return Err(bad()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(bad()),
        }
        if !out.contains(&checked) {
            out.push(checked);
        }
    }
    if out.is_empty() {
        return Err("no package paths".to_owned());
    }
    Ok(out)
}

/// `name ver-rel` from `name-ver-rel-arch.pkg.tar.*`, else the file name.
#[must_use]
pub fn package_label(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    match split_package_name(&name) {
        Some((pkg, version)) => format!("{pkg} {version}"),
        None => name.clone(),
    }
}

/// `[epoch:]pkgver-pkgrel` from a package file name, `name-ver-rel-arch.pkg.tar*`. For a VCS
/// package this is the version `pkgver()` gave, which `.SRCINFO` does not carry.
#[must_use]
pub fn package_version(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    split_package_name(name).map(|(_, version)| version)
}

fn split_package_name(name: &str) -> Option<(&str, String)> {
    let stem = name.split(".pkg.tar").next()?;
    match stem.rsplitn(4, '-').collect::<Vec<_>>().as_slice() {
        [_arch, rel, ver, pkg] => Some((pkg, format!("{ver}-{rel}"))),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every kind was approved before, or there is no privileged payload.
    Known,
    /// The author typed `s` for these new kinds.
    Accepted(Vec<PayloadKind>),
    Declined(Vec<PayloadKind>),
    NoTerminal(Vec<PayloadKind>),
}

/// Prints each package's payload to `out` and, when a kind is new, asks on `tty`, never stdin.
pub fn confirm_payload(
    packages: &[(String, Vec<PayloadEntry>)],
    accepted: &[PayloadKind],
    tty: &Path,
    out: &mut dyn Write,
) -> Verdict {
    let mut new = BTreeSet::new();
    for (label, entries) in packages {
        let text = if entries.is_empty() {
            format!("{}\n", copy::no_payload(label))
        } else {
            copy::payload_block(label, entries)
        };
        let _ = out.write_all(text.as_bytes());
        new.extend(
            entries
                .iter()
                .map(|e| e.kind)
                .filter(|k| !accepted.contains(k)),
        );
    }
    let new: Vec<PayloadKind> = new.into_iter().collect();
    if new.is_empty() {
        return Verdict::Known;
    }
    let Ok(terminal) = std::fs::File::open(tty) else {
        let _ = writeln!(out, "{}", copy::NO_TERMINAL);
        return Verdict::NoTerminal(new);
    };
    let _ = out.write_all(copy::payload_question(&new).as_bytes());
    let _ = out.flush();
    let mut answer = String::new();
    if BufReader::new(terminal.take(ANSWER_CAP))
        .read_line(&mut answer)
        .is_err()
    {
        let _ = writeln!(out, "{}", copy::NO_TERMINAL);
        return Verdict::NoTerminal(new);
    }
    if matches!(answer.trim().to_lowercase().as_str(), "s" | "si" | "sí") {
        Verdict::Accepted(new)
    } else {
        let _ = writeln!(out, "{}", copy::PAYLOAD_DECLINED);
        Verdict::Declined(new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("calisto-aur-payload-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setuid() -> Vec<(String, Vec<PayloadEntry>)> {
        vec![(
            "example-bin 2.4.1-1".into(),
            vec![PayloadEntry {
                kind: PayloadKind::Setuid,
                path: "usr/bin/example-helper".into(),
            }],
        )]
    }

    #[test]
    fn new_payload_kind_without_terminal_fails() {
        let dir = temp_dir("tty");
        let mut out = Vec::new();
        let verdict = confirm_payload(&setuid(), &[], &dir.join("no-tty"), &mut out);
        assert_eq!(verdict, Verdict::NoTerminal(vec![PayloadKind::Setuid]));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("setuid              usr/bin/example-helper"));
        assert!(text.contains(copy::NO_TERMINAL));

        let tty = dir.join("tty");
        std::fs::write(&tty, "s\n").unwrap();
        let verdict = confirm_payload(&setuid(), &[], &tty, &mut Vec::new());
        assert_eq!(verdict, Verdict::Accepted(vec![PayloadKind::Setuid]));
        std::fs::write(&tty, "\n").unwrap();
        let verdict = confirm_payload(&setuid(), &[], &tty, &mut Vec::new());
        assert_eq!(verdict, Verdict::Declined(vec![PayloadKind::Setuid]));

        // An approved kind and a package without payload need no terminal.
        let verdict = confirm_payload(
            &setuid(),
            &[PayloadKind::Setuid],
            &dir.join("no-tty"),
            &mut Vec::new(),
        );
        assert_eq!(verdict, Verdict::Known);
        let mut out = Vec::new();
        let plain = vec![("toy 1-1".to_string(), Vec::new())];
        assert_eq!(
            confirm_payload(&plain, &[], &dir.join("no-tty"), &mut out),
            Verdict::Known
        );
        assert_eq!(
            out,
            "Calisto · toy 1-1: sin carga privilegiada.\n".as_bytes()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn packagelist_paths_stay_in_their_roots() {
        let dir = temp_dir("list");
        let out = temp_dir("list-out");
        let real = dir.join("toy-1:2.0-3-x86_64.pkg.tar.zst");
        std::fs::write(&real, b"").unwrap();
        let roots = [
            std::fs::canonicalize(&dir).unwrap(),
            std::fs::canonicalize(&out).unwrap(),
        ];
        let later = out.join("toy-docs-1-1-any.pkg.tar.zst");
        let listing = format!("{}\n{}\n", real.display(), later.display());
        let got = checked_packagelist(listing.as_bytes(), &roots).unwrap();
        assert_eq!(
            got,
            [
                roots[0].join(real.file_name().unwrap()),
                roots[1].join(later.file_name().unwrap())
            ]
        );

        std::fs::create_dir(dir.join("sub")).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("link")).unwrap();
        std::os::unix::fs::symlink(".", dir.join("self")).unwrap();
        std::fs::create_dir(dir.join("d.pkg.tar.zst")).unwrap();
        for bad in [
            "relative-1-1-any.pkg.tar.zst".to_owned(),
            "/usr/lib/x-1-1-any.pkg.tar.zst".to_owned(),
            format!("{}/sub/x-1-1-any.pkg.tar.zst", dir.display()),
            format!("{}/link/x-1-1-any.pkg.tar.zst", dir.display()),
            format!("{}/self/x-1-1-any.pkg.tar.zst", dir.display()),
            format!("{}/../x-1-1-any.pkg.tar.zst", dir.display()),
            format!("{}/notes.txt", dir.display()),
            format!("{}/d.pkg.tar.zst", dir.display()),
        ] {
            assert!(
                checked_packagelist(bad.as_bytes(), &roots).is_err(),
                "{bad}"
            );
        }
        assert!(checked_packagelist(b"", &roots).is_err());
        assert_eq!(package_label(&real), "toy 1:2.0-3");
        assert_eq!(package_label(Path::new("/x/odd.pkg.tar")), "odd.pkg.tar");
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(out);
    }
}
