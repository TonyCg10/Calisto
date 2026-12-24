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

#[derive(Debug)]
pub enum PayloadError {
    /// The package path is not UTF-8.
    BadPath(PathBuf),
    Child(ChildError),
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayloadError::BadPath(path) => {
                write!(f, "package path is not UTF-8: {}", path.display())
            }
            PayloadError::Child(e) => write!(f, "bsdtar: {e}"),
        }
    }
}

impl std::error::Error for PayloadError {}

/// The privileged entries of a built package, from `bsdtar -tvf` (64 MiB, 60 s).
///
/// # Errors
/// A path that is not UTF-8, or a failing `bsdtar`.
pub fn list_payload(
    package: &Path,
    shutdown: &AtomicBool,
) -> Result<Vec<PayloadEntry>, PayloadError> {
    let path = package
        .to_str()
        .ok_or_else(|| PayloadError::BadPath(package.to_path_buf()))?;
    let out = run_child(
        &ChildSpec {
            argv: &["bsdtar", "-tvf", path],
            stdout_cap: LISTING_CAP,
            deadline: LISTING_DEADLINE,
        },
        shutdown,
    )
    .map_err(PayloadError::Child)?;
    Ok(classify_payload(&String::from_utf8_lossy(&out)))
}

/// The package files a sandboxed `--packagelist` printed that exist: absolute, regular, named
/// like a package. The PKGBUILD controls that output, so nothing else is taken from it.
#[must_use]
pub fn built_packages(listing: &[u8]) -> Vec<PathBuf> {
    String::from_utf8_lossy(listing)
        .lines()
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".pkg.tar"))
        })
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .take(MAX_PACKAGES)
        .map(Path::to_path_buf)
        .collect()
}

/// `name ver-rel` from `name-ver-rel-arch.pkg.tar.*`, else the file name.
#[must_use]
pub fn package_label(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name.split(".pkg.tar").next().unwrap_or(&name);
    let parts: Vec<&str> = stem.rsplitn(4, '-').collect();
    match parts.as_slice() {
        [_arch, rel, ver, pkg] => format!("{pkg} {ver}-{rel}"),
        _ => name.clone(),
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
    fn packagelist_output_keeps_existing_package_files_only() {
        let dir = temp_dir("list");
        let real = dir.join("toy-1:2.0-3-x86_64.pkg.tar.zst");
        std::fs::write(&real, b"").unwrap();
        std::fs::write(dir.join("notes.txt"), b"").unwrap();
        let listing = format!(
            "{}\n{}\nrelative.pkg.tar.zst\n{}\n",
            real.display(),
            dir.join("missing-1-1-any.pkg.tar.zst").display(),
            dir.join("notes.txt").display()
        );
        assert_eq!(built_packages(listing.as_bytes()), [real.clone()]);
        assert_eq!(package_label(&real), "toy 1:2.0-3");
        assert_eq!(package_label(Path::new("/x/odd.pkg.tar")), "odd.pkg.tar");
        let _ = std::fs::remove_dir_all(dir);
    }
}
