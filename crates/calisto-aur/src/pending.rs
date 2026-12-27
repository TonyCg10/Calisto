//! Pending reviews: what the gate or the payload check could not ask on a terminal, one file per package base.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use calisto_core::aur::valid_pkgbase;
use calisto_core::{create_dir_mode, parse_rfc3339, read_capped, write_atomic_mode};
use calisto_proto::PendingReview;
use rustix::fs::{FlockOperation, flock};

/// Records kept; a new package base past this is refused.
pub const MAX_PENDING: usize = 64;
/// Bytes of one record.
pub const MAX_PENDING_BYTES: u64 = 256 * 1024;
/// A pending review older than this is dropped.
pub const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
/// Directory entries looked at, so a planted tree never makes a listing long.
const MAX_ENTRIES: usize = 4 * MAX_PENDING;

/// `<state_dir>/pending`, where `state_dir` is the directory of `approvals.json`.
#[must_use]
pub fn pending_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("pending")
}

fn file_of(state_dir: &Path, pkgbase: &str) -> PathBuf {
    pending_dir(state_dir).join(format!("{pkgbase}.json"))
}

fn invalid(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_owned())
}

fn lock(state_dir: &Path) -> io::Result<File> {
    let dir = pending_dir(state_dir);
    create_dir_mode(&dir, DIR_MODE)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(FILE_MODE)
        .open(dir.join(".lock"))?;
    flock(&file, FlockOperation::LockExclusive)?;
    Ok(file)
}

fn read_one(path: &Path, pkgbase: &str) -> Option<PendingReview> {
    parse(&read_capped(path, MAX_PENDING_BYTES).ok()?, pkgbase)
}

fn parse(bytes: &[u8], pkgbase: &str) -> Option<PendingReview> {
    let review: PendingReview = serde_json::from_slice(bytes).ok()?;
    // The file name, the key and the base agree, or the file is not ours.
    (review.pkgbase == pkgbase && review.key == pkgbase).then_some(review)
}

fn names(state_dir: &Path) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(pending_dir(state_dir)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut found: Vec<String> = entries
        .flatten()
        .take(MAX_ENTRIES)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let base = name.strip_suffix(".json")?;
            (!name.starts_with('.') && valid_pkgbase(base)).then(|| base.to_owned())
        })
        .collect();
    found.sort_unstable();
    Ok(found)
}

/// Writes the review as `<pkgbase>.json`, mode 0600, replacing an earlier one of the same base.
///
/// # Errors
/// An invalid package base, a record over its bounds, 64 other records, or a failing write.
pub fn write(state_dir: &Path, review: &PendingReview) -> io::Result<()> {
    if !valid_pkgbase(&review.pkgbase) || review.key != review.pkgbase {
        return Err(invalid("invalid package base"));
    }
    let bytes = serde_json::to_vec(review).map_err(io::Error::other)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PENDING_BYTES {
        return Err(invalid("pending review over 256 KiB"));
    }
    let _held = lock(state_dir)?;
    let path = file_of(state_dir, &review.pkgbase);
    if !path.exists() && names(state_dir)?.len() >= MAX_PENDING {
        return Err(invalid("64 reviews already pending"));
    }
    write_atomic_mode(&path, &bytes, FILE_MODE)
}

/// Every readable review, ordered by package base. A file that is not a review is skipped.
///
/// # Errors
/// The directory exists but cannot be read.
pub fn list(state_dir: &Path) -> io::Result<Vec<PendingReview>> {
    list_capped(state_dir, u64::MAX)
}

/// Like [`list`], but opens no further file once more than `budget` bytes have been read, so the
/// read ends at most one record past it.
///
/// # Errors
/// The directory exists but cannot be read.
pub fn list_capped(state_dir: &Path, budget: u64) -> io::Result<Vec<PendingReview>> {
    let mut read: u64 = 0;
    let mut found = Vec::new();
    for base in names(state_dir)? {
        if read > budget {
            break;
        }
        match read_capped(&file_of(state_dir, &base), MAX_PENDING_BYTES) {
            Ok(bytes) => {
                read = read.saturating_add(bytes.len() as u64);
                found.extend(parse(&bytes, &base));
            }
            // An oversized file was read up to the cap before being refused.
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                read = read.saturating_add(MAX_PENDING_BYTES);
            }
            Err(_) => {}
        }
    }
    Ok(found)
}

/// The review of one package base, left in place.
#[must_use]
pub fn get(state_dir: &Path, pkgbase: &str) -> Option<PendingReview> {
    valid_pkgbase(pkgbase)
        .then(|| read_one(&file_of(state_dir, pkgbase), pkgbase))
        .flatten()
}

/// Removes and returns the review of one package base.
///
/// # Errors
/// The lock or the removal fails.
pub fn take(state_dir: &Path, pkgbase: &str) -> io::Result<Option<PendingReview>> {
    // No directory, nothing to take, and no directory made by asking.
    if !valid_pkgbase(pkgbase) || !pending_dir(state_dir).is_dir() {
        return Ok(None);
    }
    let _held = lock(state_dir)?;
    let path = file_of(state_dir, pkgbase);
    let review = read_one(&path, pkgbase);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(review),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Drops every review older than seven days, and any file that is not a review. Returns how many went.
///
/// # Errors
/// The directory cannot be read or locked.
pub fn expire(state_dir: &Path, now: SystemTime) -> io::Result<usize> {
    let all = names(state_dir)?;
    if all.is_empty() {
        return Ok(0);
    }
    let _held = lock(state_dir)?;
    let mut dropped = 0;
    for base in all {
        let path = file_of(state_dir, &base);
        let fresh = read_one(&path, &base)
            .and_then(|r| parse_rfc3339(&r.created))
            .is_some_and(|created| {
                now.duration_since(created)
                    .map_or(true, |age| age <= MAX_AGE)
            });
        if !fresh && std::fs::remove_file(&path).is_ok() {
            dropped += 1;
        }
    }
    Ok(dropped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_proto::{PendingHost, PendingKind, PendingSeverity, PendingWarning};
    use std::os::unix::fs::PermissionsExt;
    use std::time::UNIX_EPOCH;

    fn state(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("calisto-aur-pending-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn review(pkgbase: &str, version: &str, created: &str) -> PendingReview {
        PendingReview {
            key: pkgbase.to_owned(),
            pkgbase: pkgbase.to_owned(),
            version: version.to_owned(),
            kind: PendingKind::Gate,
            dir: format!("/tmp/{pkgbase}"),
            content_hash: "0".repeat(64),
            warnings: vec![PendingWarning {
                rule: "network_after_fetch".to_owned(),
                severity: PendingSeverity::Serious,
                file: Some("PKGBUILD".to_owned()),
                line: Some(3),
                text: "curl x".to_owned(),
            }],
            warnings_more: 0,
            hosts: vec![PendingHost {
                name: "example.org".to_owned(),
                new: true,
            }],
            hosts_more: 0,
            payload_kinds: Vec::new(),
            maintainer: None,
            created: created.to_owned(),
        }
    }

    #[test]
    fn write_replaces_same_pkgbase() {
        let dir = state("replace");
        write(&dir, &review("a", "1-1", "2026-12-25T10:00:00Z")).unwrap();
        write(&dir, &review("a", "2-1", "2026-12-25T11:00:00Z")).unwrap();
        write(&dir, &review("b", "1-1", "2026-12-25T11:00:00Z")).unwrap();
        let all = list(&dir).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].version, "2-1");
        assert_eq!(get(&dir, "b").unwrap().version, "1-1");
        let taken = take(&dir, "a").unwrap().unwrap();
        assert_eq!(taken.version, "2-1");
        assert!(get(&dir, "a").is_none());
        assert!(take(&dir, "a").unwrap().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn expire_drops_after_seven_days() {
        let dir = state("expire");
        let now = parse_rfc3339("2026-12-25T12:00:00Z").unwrap();
        write(&dir, &review("old", "1-1", "2026-12-18T11:59:59Z")).unwrap();
        write(&dir, &review("edge", "1-1", "2026-12-18T12:00:00Z")).unwrap();
        write(&dir, &review("new", "1-1", "2026-12-25T11:00:00Z")).unwrap();
        write(&dir, &review("junk", "1-1", "not a time")).unwrap();
        assert_eq!(expire(&dir, now).unwrap(), 2);
        let left: Vec<String> = list(&dir).unwrap().into_iter().map(|r| r.key).collect();
        assert_eq!(left, ["edge", "new"]);
        assert_eq!(expire(&dir, UNIX_EPOCH).unwrap(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mode_is_0600() {
        let dir = state("mode");
        write(&dir, &review("a", "1-1", "2026-12-25T10:00:00Z")).unwrap();
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(file_of(&dir, "a")), 0o600);
        assert_eq!(mode(pending_dir(&dir)), 0o700);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn bounds_and_foreign_files() {
        let dir = state("bounds");
        let mut huge = review("a", "1-1", "2026-12-25T10:00:00Z");
        huge.warnings[0].text = "x".repeat(300 * 1024);
        assert!(write(&dir, &huge).is_err());
        let mut bad = review("../a", "1-1", "2026-12-25T10:00:00Z");
        assert!(write(&dir, &bad).is_err());
        bad.pkgbase = "a".to_owned();
        assert!(write(&dir, &bad).is_err(), "key differs from the base");
        for i in 0..MAX_PENDING {
            write(
                &dir,
                &review(&format!("p{i}"), "1-1", "2026-12-25T10:00:00Z"),
            )
            .unwrap();
        }
        assert!(write(&dir, &review("one-more", "1-1", "2026-12-25T10:00:00Z")).is_err());
        write(&dir, &review("p3", "2-1", "2026-12-25T10:00:00Z")).unwrap();
        // A file whose content names another base is skipped.
        std::fs::copy(file_of(&dir, "p3"), file_of(&dir, "liar")).unwrap();
        assert!(get(&dir, "liar").is_none());
        assert_eq!(list(&dir).unwrap().len(), MAX_PENDING);
        let _ = std::fs::remove_dir_all(dir);
    }
}
