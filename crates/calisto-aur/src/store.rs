//! The approval record: `$XDG_STATE_HOME/calisto/aur/approvals.json`, private, bounded, atomic.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use calisto_core::aur::{MAX_PACKAGES, Record};
use calisto_core::read_capped;
use rustix::fs::{FlockOperation, flock};

pub const MAX_RECORD: u64 = 1024 * 1024;
const RECORD_VERSION: u32 = 1;

/// `$XDG_STATE_HOME/calisto/aur/approvals.json`, or under `$HOME/.local/state`.
#[must_use]
pub fn record_path() -> Option<PathBuf> {
    let absolute =
        |value: std::ffi::OsString| Some(PathBuf::from(value)).filter(|p| p.is_absolute());
    std::env::var_os("XDG_STATE_HOME")
        .and_then(absolute)
        .or_else(|| {
            std::env::var_os("HOME")
                .and_then(absolute)
                .map(|home| home.join(".local/state"))
        })
        .map(|dir| dir.join("calisto/aur/approvals.json"))
}

fn valid(record: &Record) -> bool {
    record.version == RECORD_VERSION && record.packages.len() <= MAX_PACKAGES
}

/// The record at `path`; missing is empty. Unreadable, oversized or invalid content is moved
/// to `approvals.json.corrupt` and read as empty, so every package needs a first review.
#[must_use]
pub fn load_record(path: &Path) -> Record {
    let bytes = match read_capped(path, MAX_RECORD) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Record::default(),
        Err(_) => {
            set_aside(path);
            return Record::default();
        }
    };
    match serde_json::from_slice::<Record>(&bytes) {
        Ok(record) if valid(&record) => record,
        _ => {
            set_aside(path);
            Record::default()
        }
    }
}

fn set_aside(path: &Path) {
    let mut name = path.as_os_str().to_owned();
    name.push(".corrupt");
    let _ = std::fs::rename(path, PathBuf::from(name));
}

fn private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Writes the record through a temporary file of mode 0600 and a rename. The temporary name
/// is unique per writer: two processes saving at once never share one half-written file.
///
/// # Errors
/// The record is over its bounds, or the directory or file cannot be written.
pub fn save_record(path: &Path, record: &Record) -> io::Result<()> {
    static SEQUENCE: AtomicU32 = AtomicU32::new(0);
    if !valid(record) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record over its bounds",
        ));
    }
    let bytes = serde_json::to_vec_pretty(record).map_err(io::Error::other)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECORD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "record over 1 MiB",
        ));
    }
    let dir = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "record path has no directory")
    })?;
    private_dir(dir)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temporary = dir.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

fn lock(path: &Path) -> io::Result<File> {
    let dir = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "record path has no directory")
    })?;
    private_dir(dir)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("approvals.lock"))?;
    flock(&file, FlockOperation::LockExclusive)?;
    Ok(file)
}

/// Load, edit, save under an exclusive lock, so a concurrent gate's edit is never lost.
///
/// # Errors
/// The lock or the save fails.
pub fn update_record(path: &Path, f: impl FnOnce(&mut Record)) -> io::Result<()> {
    let _lock = lock(path)?;
    let mut record = load_record(path);
    f(&mut record);
    save_record(path, &record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_core::aur::{Approval, LogEntry, LogEvent, MAX_LOG};
    use std::collections::BTreeMap;

    fn temp_path(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("calisto-aur-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("aur/approvals.json")
    }

    fn approval(pkgbase: &str) -> Approval {
        Approval {
            pkgbase: pkgbase.to_owned(),
            content: "0".repeat(64),
            commit: None,
            version: "1-1".to_owned(),
            approved_at: "2026-12-24T00:00:00Z".to_owned(),
            maintainer: Some("alice".to_owned()),
            hosts: vec!["example.org".to_owned()],
            accepted: Vec::new(),
            network_in_build: false,
            payload: Vec::new(),
            files: BTreeMap::new(),
            packagelist: Vec::new(),
        }
    }

    #[test]
    fn a_saved_record_loads_back_private() {
        let path = temp_path("roundtrip");
        let mut record = Record::default();
        record.packages.insert("a".to_owned(), approval("a"));
        save_record(&path, &record).unwrap();
        let loaded = load_record(&path);
        assert_eq!(loaded.packages.len(), 1);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn corrupt_record_is_set_aside() {
        let path = temp_path("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{not json").unwrap();
        let record = load_record(&path);
        assert!(record.packages.is_empty());
        assert!(!path.exists());
        assert!(path.with_file_name("approvals.json.corrupt").exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn two_writers_leave_a_valid_record() {
        let path = temp_path("writers");
        let threads: Vec<_> = (0..2)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        update_record(&path, |r| {
                            let key = format!("p{t}-{i}");
                            r.packages.insert(key.clone(), approval(&key));
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let record = load_record(&path);
        assert_eq!(record.packages.len(), 50);
        let leftovers = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn log_is_capped() {
        let path = temp_path("log");
        update_record(&path, |r| {
            for i in 0..(MAX_LOG + 10) {
                r.push_log(LogEntry {
                    at: "2026-12-24T00:00:00Z".to_owned(),
                    pkgbase: "a".to_owned(),
                    version: format!("{i}"),
                    event: LogEvent::Built,
                    detail: String::new(),
                });
            }
        })
        .unwrap();
        let record = load_record(&path);
        assert_eq!(record.log.len(), MAX_LOG);
        assert_eq!(record.log[0].version, "10");
        let _ = std::fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }
}
