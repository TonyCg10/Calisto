//! The quarantine store: `q-NNNNNN/{data,record.json}`, the move into it and the way back, restore planning and area items.

use std::fs::File;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use calisto_proto::{
    Action, ActionResult, AllowItem, QuarantineItem, QuarantineState, Reason, ScanKind,
};
use rustix::fs::{CWD, OFlags, RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};

use crate::actions::{Fail, JEffect, PortalStore, Roots, failed, refused};
use crate::fsutil::{create_dir_mode, read_capped, write_atomic_mode};
use crate::journal::{self, Record};
use crate::quarantine::{FileId, MovePlan, plan_move, restore_name};
use crate::scan::allow::{Allow, AllowEntry};
use crate::scan::paths::KeepOut;
use crate::sha256::{Sha256, hash_file};
use crate::time::parse_rfc3339;

/// Quarantine directories read for the area.
pub const MAX_ENTRIES: usize = 4096;
/// The largest file hashed or copied (the engine never scans past 4096 MiB).
pub const MAX_FILE_BYTES: u64 = 4 << 30;
/// A record whose `data` was removed by hand is dropped after this long.
pub const GONE_KEEP: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_RECORD_BYTES: u64 = 64 * 1024;
const MAX_PATH_BYTES: usize = 4096;
/// The bytes of a path that is not plain UTF-8 or is too long for `from`; as a JSON array this stays
/// well inside the record cap.
const MAX_RAW_PATH_BYTES: usize = 8192;
const MAX_SIGNATURE_BYTES: usize = 512;
const MAX_REASON_BYTES: usize = 512;
const MAX_DIR_ENTRIES: usize = 100_000;
const COPY_CHUNK: usize = 64 * 1024;
const DATA: &str = "data";
/// Where a file that was not scanned goes when the move caught it and it cannot be put back.
const STRAY: &str = "stray";
const MAX_STRAYS: u32 = 1000;
/// The note of a move whose file has other names.
const LINKED: &str = "the file has other hard links; they still name it and keep its mode";
/// The reason of a detection past the cap of automatic moves.
const BURST_REASON: &str = "too many detections in one job";
const RECORD: &str = "record.json";
const SEQ: &str = ".seq";
const DATA_MODE: u32 = 0o400;
const RECORD_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
/// Directories made to restore a file into a folder that is gone.
const RESTORE_DIR_MODE: u32 = 0o700;

/// What the record says about where the file is; the files on disk decide when they disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecState {
    Quarantined,
    /// Detected and not moved.
    Held,
    /// Given back; the record stays so `undo` can quarantine it again under the same id.
    Restored,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfo {
    pub clamav: Option<String>,
    pub daily: Option<u32>,
}

/// `record.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QRecord {
    /// The path the file came from (for a held program, the path shown by the scan). Lossy when the
    /// path is not plain UTF-8 or is too long; `from_raw` then has the real bytes.
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_raw: Option<Vec<u8>>,
    pub size: u64,
    /// `st_mode & 0o7777` at detection.
    pub mode: u32,
    /// Modification time at detection: whole seconds and nanoseconds.
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub sha256: String,
    pub signature: String,
    pub how: ScanKind,
    /// RFC 3339 time of the detection.
    pub at: String,
    pub engine: Option<EngineInfo>,
    pub state: RecState,
    /// Why a detection was not moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Held because its job had moved enough files on its own. Only `quarantine_move` moves it; a later
    /// detection of the same file does not.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub burst: bool,
    /// When the area first saw `data` missing; the record is dropped 30 days later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gone_at: Option<String>,
}

pub(crate) use calisto_proto::is_sha256_hex as is_hex64;

pub(crate) fn plain_path(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_PATH_BYTES
        && !text.contains('\0')
        && Path::new(text).is_absolute()
        && !Path::new(text)
            .components()
            .any(|c| c == std::path::Component::ParentDir)
}

impl QRecord {
    fn valid(&self) -> bool {
        plain_path(&self.from)
            && self
                .from_raw
                .as_ref()
                .is_none_or(|raw| !raw.is_empty() && raw.len() <= MAX_RAW_PATH_BYTES)
            && is_hex64(&self.sha256)
            && (1..=MAX_SIGNATURE_BYTES).contains(&self.signature.len())
            && self.at.len() <= 64
            && self
                .reason
                .as_ref()
                .is_none_or(|r| r.len() <= MAX_REASON_BYTES)
            && self.mtime_nsec < 1_000_000_000
    }

    /// The real path of the file, from `from_raw` when there is one.
    fn source(&self) -> PathBuf {
        self.from_raw.as_ref().map_or_else(
            || PathBuf::from(&self.from),
            |raw| PathBuf::from(std::ffi::OsStr::from_bytes(raw)),
        )
    }

    fn name(&self) -> String {
        Path::new(&self.from)
            .file_name()
            .map_or_else(|| self.from.clone(), |n| n.to_string_lossy().into_owned())
    }
}

/// `q-` and six digits, canonical: the id builds a path, so nothing else may pass.
pub use calisto_proto::is_quarantine_id as is_id;

fn id_of(n: u64) -> String {
    format!("q-{n:06}")
}

fn number(id: &str) -> Option<u64> {
    is_id(id).then(|| id[2..].parse().ok())?
}

fn dir_of(root: &Path, id: &str) -> PathBuf {
    root.join(id)
}

fn data_of(root: &Path, id: &str) -> PathBuf {
    root.join(id).join(DATA)
}

fn file_id(meta: &std::fs::Metadata) -> FileId {
    FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

fn is_regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// A record read back from disk. A broken or out-of-bounds record is none.
#[must_use]
pub fn read_record(root: &Path, id: &str) -> Option<QRecord> {
    if !is_id(id) {
        return None;
    }
    let bytes = read_capped(&dir_of(root, id).join(RECORD), MAX_RECORD_BYTES).ok()?;
    let record: QRecord = serde_json::from_slice(&bytes).ok()?;
    record.valid().then_some(record)
}

fn write_record(root: &Path, id: &str, record: &QRecord) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(record).map_err(io::Error::other)?;
    write_atomic_mode(&dir_of(root, id).join(RECORD), &bytes, RECORD_MODE)
}

fn set_state(root: &Path, id: &str, state: RecState, reason: Option<String>) {
    if let Some(mut record) = read_record(root, id) {
        record.state = state;
        record.reason = reason;
        record.gone_at = None;
        let _ = write_record(root, id, &record);
    }
}

/// Ids in the directory, oldest first.
fn ids(root: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found: Vec<u64> = entries
        .flatten()
        .take(MAX_DIR_ENTRIES)
        .filter_map(|e| number(e.file_name().to_str()?))
        .collect();
    found.sort_unstable();
    found.into_iter().map(id_of).collect()
}

/// The next id, never one used before: the larger of the highest directory and the counter file.
/// The caller holds the journal lock.
fn next_id(root: &Path) -> io::Result<String> {
    create_dir_mode(root, DIR_MODE)?;
    let counted = read_capped(&root.join(SEQ), 32)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|t| t.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let highest = ids(root).last().and_then(|id| number(id)).unwrap_or(0);
    let n = counted.max(highest) + 1;
    if n > 999_999 {
        return Err(io::Error::other("no quarantine ids left"));
    }
    write_atomic_mode(&root.join(SEQ), n.to_string().as_bytes(), RECORD_MODE)?;
    Ok(id_of(n))
}

/// What one quarantine directory holds.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub record: QRecord,
    pub data: bool,
}

fn entry(root: &Path, id: String) -> Option<Entry> {
    let record = read_record(root, &id)?;
    let data = is_regular(&data_of(root, &id));
    Some(Entry { id, record, data })
}

/// The newest `MAX_ENTRIES` records that are not restored, oldest first.
#[must_use]
pub fn entries(root: &Path) -> Vec<Entry> {
    let mut newest: Vec<Entry> = ids(root)
        .into_iter()
        .rev()
        .filter_map(|id| entry(root, id))
        .filter(|e| e.record.state != RecState::Restored)
        .take(MAX_ENTRIES)
        .collect();
    newest.reverse();
    newest
}

/// The items of area `quarantine`: quarantined, held and gone files, then the exemptions. A restored
/// record is not listed.
#[must_use]
pub fn items(roots: &Roots) -> (Vec<QuarantineItem>, Vec<AllowItem>) {
    let quarantined = entries(&roots.scan.quarantine)
        .into_iter()
        .filter_map(|e| {
            let state = if e.data {
                QuarantineState::Quarantined
            } else {
                match e.record.state {
                    RecState::Held if e.record.gone_at.is_none() => QuarantineState::Held,
                    RecState::Held | RecState::Quarantined => QuarantineState::Gone,
                    RecState::Restored => return None,
                }
            };
            Some(QuarantineItem {
                key: e.id,
                name: e.record.name(),
                from: e.record.from,
                size: e.record.size,
                sha256: e.record.sha256,
                signature: e.record.signature,
                how: e.record.how,
                at: e.record.at,
                state,
                // With `data` there, only the note about the move is still true.
                reason: e.record.reason.filter(|r| !e.data || r == LINKED),
            })
        })
        .collect();
    let allowed = Allow::load(&roots.scan.allow)
        .map(|allow| {
            allow
                .entries()
                .iter()
                .map(|e| AllowItem {
                    key: format!("allow:{}:{}", e.sha256, e.signature),
                    name: e.name.clone(),
                    from: e.from.clone(),
                    at: e.at.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    (quarantined, allowed)
}

/// Marks records whose file is gone and drops those that have been gone for 30 days: a quarantined
/// record without `data`, a held one whose file is no longer where it was detected, and a restored
/// one (its undo lasts 30 days). Only the record of a file that is no longer there is removed;
/// nothing else in the quarantine is ever deleted.
pub fn sweep(roots: &Roots, now: &str) {
    let root = &roots.scan.quarantine;
    let Some(now_time) = parse_rfc3339(now) else {
        return;
    };
    // A restore flips a record after moving `data`; the sweep must not read in between.
    let Ok(_lock) = journal::lock(roots) else {
        return;
    };
    for entry in ids(root).into_iter().filter_map(|id| entry(root, id)) {
        let present = entry.data
            || (entry.record.state == RecState::Held
                && std::fs::symlink_metadata(entry.record.source()).is_ok());
        let mut record = entry.record;
        match (present, record.gone_at.clone()) {
            (true, Some(_)) => {
                record.gone_at = None;
                let _ = write_record(root, &entry.id, &record);
            }
            (false, None) => {
                record.gone_at = Some(now.to_owned());
                let _ = write_record(root, &entry.id, &record);
            }
            (false, Some(since)) => {
                let expired = parse_rfc3339(&since)
                    .and_then(|t| now_time.duration_since(t).ok())
                    .is_some_and(|age| age >= GONE_KEEP);
                let dir = dir_of(root, &entry.id);
                // A stray file keeps its record: without it nothing would name the folder.
                if expired && !read_names(&dir).iter().any(|n| n.starts_with(STRAY)) {
                    let _ = std::fs::remove_file(dir.join(RECORD));
                    let _ = std::fs::remove_dir(&dir);
                }
            }
            (true, None) => {}
        }
    }
}

/// Why a move did not happen. In every case the file is where it was.
#[derive(Debug)]
pub enum MoveError {
    /// The path no longer names the file that was scanned.
    Replaced,
    /// The bytes are not the ones that were recorded.
    Changed,
    /// Another file took the path during the move and could not be put back: it is kept as `stray`
    /// in the quarantine directory, never in `data`.
    Stray,
    Io(io::Error),
}

impl MoveError {
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            MoveError::Replaced | MoveError::Changed => Reason::ChangedSince,
            MoveError::Stray | MoveError::Io(_) => Reason::Io,
        }
    }
}

impl std::fmt::Display for MoveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MoveError::Replaced => f.write_str("the path no longer names the scanned file"),
            MoveError::Changed => f.write_str("the file's bytes are not the recorded ones"),
            MoveError::Stray => f.write_str(
                "another file took the path during the move; it is kept as `stray` in this quarantine folder",
            ),
            MoveError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for MoveError {
    fn from(error: io::Error) -> Self {
        MoveError::Io(error)
    }
}

fn nofollow_open(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(crate::fsutil::open_flags(
            OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::NONBLOCK,
        ))
        .open(path)?;
    if file.metadata()?.file_type().is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ))
    }
}

fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(io::Error::from)
}

fn is_cross_device(error: &io::Error) -> bool {
    error.raw_os_error() == Some(rustix::io::Errno::XDEV.raw_os_error())
}

/// Copies `src` into a new file at `target` (never over an existing one) and checks the SHA-256 of
/// what was written. The partial target is removed on any failure.
fn copy_new(src: &File, target: &Path, mode: u32, sha256: &str) -> Result<File, MoveError> {
    let mut out = File::options()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(crate::fsutil::open_flags(OFlags::NOFOLLOW))
        .open(target)?;
    let copied = (|| -> Result<(), MoveError> {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; COPY_CHUNK];
        let mut offset = 0_u64;
        loop {
            let read = match src.read_at(&mut buffer, offset) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            offset += read as u64;
            if offset > MAX_FILE_BYTES {
                return Err(MoveError::Io(io::Error::other("file over its size cap")));
            }
            hasher.update(&buffer[..read]);
            out.write_all(&buffer[..read])?;
        }
        out.sync_all()?;
        if hasher.finish_hex() == sha256 {
            Ok(())
        } else {
            Err(MoveError::Changed)
        }
    })();
    match copied {
        Ok(()) => Ok(out),
        Err(e) => {
            drop(out);
            let _ = std::fs::remove_file(target);
            Err(e)
        }
    }
}

/// Puts a file caught by a move back at `path`, or beside it as `name (devuelto).ext` when the name was
/// taken in the meantime. Never over an existing file.
fn put_back(from: &Path, path: &Path) -> io::Result<()> {
    match rename_noreplace(from, path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let target =
                restore_target(path).ok_or_else(|| io::Error::other("no name to restore"))?;
            rename_noreplace(from, &target)
        }
        other => other,
    }
}

/// Keeps someone else's file out of `data`, under the first free `stray` name.
fn set_aside(data: &Path, qdir: &Path) {
    for n in 1..=MAX_STRAYS {
        let name = if n == 1 {
            STRAY.to_owned()
        } else {
            format!("{STRAY}-{n}")
        };
        match rename_noreplace(data, &qdir.join(name)) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            _ => return,
        }
    }
}

/// Removes the scanned file from `path` after its copy is verified. The name is first renamed to a
/// private one beside it, so the inode checked is the one removed; a file that is not the scanned one
/// goes back. The private name is `.calisto-<tag>-<random>`: a guessable one could be taken beforehand
/// in a shared folder.
fn take_source(path: &Path, scanned: FileId, tag: &str) -> io::Result<()> {
    let random = RandomState::new().build_hasher().finish();
    let private = path.with_file_name(format!(".calisto-{tag}-{random:016x}"));
    match rename_noreplace(path, &private) {
        Ok(()) => {}
        // Gone already: the scanned bytes are only in the quarantine now.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    let same = std::fs::symlink_metadata(&private).is_ok_and(|meta| file_id(&meta) == scanned);
    if !same {
        // Someone else's file; it goes back, and the verified copy stays.
        let _ = put_back(&private, path);
        return Ok(());
    }
    std::fs::remove_file(&private).inspect_err(|_| {
        let _ = put_back(&private, path);
    })
}

/// How a move ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entered {
    /// The file has other names: they still point at it, and its mode was not changed.
    linked: bool,
}

impl Entered {
    fn note(self) -> Option<String> {
        self.linked.then(|| LINKED.to_owned())
    }
}

/// Moves the file at `path`, whose scanned descriptor is `src`, to `<qdir>/data`: the path must still
/// name the scanned inode. The quarantine directory exists already. Idempotent: `data` there means done.
fn enter(qdir: &Path, path: &Path, src: &File, sha256: &str) -> Result<Entered, MoveError> {
    let data = qdir.join(DATA);
    let scanned = src.metadata()?;
    let entered = Entered {
        linked: scanned.nlink() > 1,
    };
    if std::fs::symlink_metadata(&data).is_ok() {
        return Ok(entered);
    }
    let qmeta = std::fs::symlink_metadata(qdir)?;
    if !qmeta.file_type().is_dir() {
        return Err(MoveError::Io(io::Error::other(
            "not a quarantine directory",
        )));
    }
    let current = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => meta,
        Ok(_) => return Err(MoveError::Replaced),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(MoveError::Replaced),
        Err(e) => return Err(e.into()),
    };
    let same_fs = scanned.dev() == qmeta.dev();
    let plan = plan_move(file_id(&scanned), file_id(&current), same_fs);
    if plan == MovePlan::Refuse {
        return Err(MoveError::Replaced);
    }
    if plan == MovePlan::Rename {
        match rename_noreplace(path, &data) {
            Ok(()) => {
                // Another process may have swapped the path between the check and the rename.
                let same = std::fs::symlink_metadata(&data)
                    .is_ok_and(|moved| file_id(&moved) == file_id(&scanned));
                if !same {
                    if put_back(&data, path).is_ok() {
                        return Err(MoveError::Replaced);
                    }
                    set_aside(&data, qdir);
                    return Err(MoveError::Stray);
                }
                // The file is in place; a mode that cannot be set does not undo the move. Another
                // name of the same inode would change mode too, so a linked file keeps its own.
                if !entered.linked {
                    let _ = src.set_permissions(std::fs::Permissions::from_mode(DATA_MODE));
                }
                return Ok(entered);
            }
            // A subvolume or a bind mount: the device ids matched and the kernel still says no.
            Err(e) if !is_cross_device(&e) => return Err(e.into()),
            Err(_) => {}
        }
    }
    let copy = copy_new(src, &data, DATA_MODE, sha256)?;
    if let Ok(mtime) = scanned.modified() {
        let _ = copy.set_modified(mtime);
    }
    drop(copy);
    let tag = qdir
        .file_name()
        .map_or_else(|| "q".into(), |n| n.to_string_lossy().into_owned());
    if let Err(e) = take_source(path, file_id(&scanned), &tag) {
        let _ = std::fs::remove_file(&data);
        return Err(e.into());
    }
    Ok(entered)
}

/// What the way back needs from the record.
struct Origin {
    mode: u32,
    mtime: Option<SystemTime>,
}

fn origin(record: Option<&QRecord>) -> Origin {
    record.map_or(
        Origin {
            mode: 0o600,
            mtime: None,
        },
        |r| Origin {
            // Without setuid, setgid and sticky: the service's `RestrictSUIDSGID=yes` refuses the whole
            // mode, and the file came out of quarantine.
            mode: r.mode & 0o777,
            mtime: u64::try_from(r.mtime)
                .ok()
                .map(|s| SystemTime::UNIX_EPOCH + Duration::new(s, r.mtime_nsec)),
        },
    )
}

/// Moves `<qdir>/data` to `path`, which must be free: never over an existing file. The bytes must be the
/// recorded ones. The directory is created when it is gone. Idempotent: no `data` and a file at `path`
/// means done.
fn leave(qdir: &Path, path: &Path, sha256: &str, back: &Origin) -> Result<(), MoveError> {
    let data = qdir.join(DATA);
    if std::fs::symlink_metadata(&data).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return if is_regular(path) {
            Ok(())
        } else {
            Err(MoveError::Io(io::ErrorKind::NotFound.into()))
        };
    }
    let src = nofollow_open(&data)?;
    let (digest, _) = hash_file(&src, MAX_FILE_BYTES)?;
    if digest != sha256 {
        return Err(MoveError::Changed);
    }
    if let Some(dir) = path.parent() {
        create_dir_mode(dir, RESTORE_DIR_MODE)?;
    }
    match rename_noreplace(&data, path) {
        Ok(()) => {
            // A linked file kept its mode on the way in; its other names were never in quarantine.
            if src.metadata().is_ok_and(|m| m.nlink() == 1) {
                let _ = src.set_permissions(std::fs::Permissions::from_mode(back.mode));
            }
            Ok(())
        }
        Err(e) if is_cross_device(&e) => {
            let copy = copy_new(&src, path, back.mode, sha256)?;
            let _ = copy.set_permissions(std::fs::Permissions::from_mode(back.mode));
            if let Some(mtime) = back.mtime {
                let _ = copy.set_modified(mtime);
            }
            drop(copy);
            drop(src);
            // The copy is verified; the quarantine's own bytes can go.
            let _ = std::fs::remove_file(&data);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Runs one quarantine effect towards `into` (the file ends in quarantine) or out of it. `out_state`
/// is what the record becomes when the file leaves.
pub(crate) fn apply(
    roots: &Roots,
    id: &str,
    path: &Path,
    sha256: &str,
    into: bool,
    out_state: RecState,
) -> Result<(), Reason> {
    let root = &roots.scan.quarantine;
    if !is_id(id) || !roots.scan.ready() {
        return Err(Reason::InvalidTarget);
    }
    let qdir = dir_of(root, id);
    let record = read_record(root, id);
    if into {
        if is_regular(&data_of(root, id)) {
            set_state(root, id, RecState::Quarantined, None);
        } else {
            let src = nofollow_open(path).map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    Reason::ChangedSince
                } else {
                    Reason::Io
                }
            })?;
            let (digest, _) = hash_file(&src, MAX_FILE_BYTES).map_err(|_| Reason::Io)?;
            if digest != sha256 {
                return Err(Reason::ChangedSince);
            }
            let entered = enter(&qdir, path, &src, sha256).map_err(|e| e.reason())?;
            set_state(root, id, RecState::Quarantined, entered.note());
        }
    } else {
        leave(&qdir, path, sha256, &origin(record.as_ref())).map_err(|e| e.reason())?;
        set_state(root, id, out_state, None);
    }
    Ok(())
}

/// Does the target hold the state of one side of a quarantine effect?
pub(crate) fn holds(
    roots: &Roots,
    id: &str,
    path: &Path,
    sha256: &str,
    in_quarantine: bool,
) -> Result<bool, Reason> {
    if !is_id(id) || !roots.scan.ready() {
        return Err(Reason::InvalidTarget);
    }
    let data = data_of(&roots.scan.quarantine, id);
    let hashes = |p: &Path| -> Result<bool, Reason> {
        match nofollow_open(p) {
            Ok(file) => hash_file(&file, MAX_FILE_BYTES)
                .map(|(digest, _)| digest == sha256)
                .map_err(|_| Reason::Io),
            Err(_) => Ok(false),
        }
    };
    if in_quarantine {
        hashes(&data)
    } else {
        Ok(!is_regular(&data) && hashes(path)?)
    }
}

fn read_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .take(MAX_DIR_ENTRIES)
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Where a file that came from `original` goes back: its own path, or `name (devuelto).ext` and so on
/// when something is there already.
pub(crate) fn restore_target(original: &Path) -> Option<PathBuf> {
    let dir = original.parent()?;
    let name = original.file_name()?.to_str()?;
    Some(dir.join(restore_name(read_names(dir), name)))
}

/// The effects of `quarantine_restore`: the move out, and the exemption when asked.
pub(crate) fn plan_restore(
    roots: &Roots,
    id: &str,
    allow: bool,
    now: &str,
) -> Result<(JEffect, Option<AllowEntry>), Fail> {
    let root = &roots.scan.quarantine;
    let record = read_record(root, id).ok_or(refused(Reason::InvalidTarget))?;
    let data = data_of(root, id);
    // The files decide, not the record's state: whatever `data` holds with the recorded hash goes back.
    if !is_regular(&data) {
        return Err(refused(Reason::InvalidTarget));
    }
    let Ok((digest, _)) = nofollow_open(&data).and_then(|f| hash_file(&f, MAX_FILE_BYTES)) else {
        return Err(failed(Reason::Io));
    };
    if digest != record.sha256 {
        return Err(refused(Reason::ChangedSince));
    }
    let target = restore_target(Path::new(&record.from)).ok_or(refused(Reason::InvalidTarget))?;
    let effect = JEffect::Quarantine {
        id: id.to_owned(),
        path: target.to_string_lossy().into_owned(),
        data: data.to_string_lossy().into_owned(),
        sha256: record.sha256.clone(),
        into: false,
        held: false,
    };
    let entry = allow.then(|| AllowEntry {
        sha256: record.sha256.clone(),
        signature: record.signature.clone(),
        name: record.name(),
        from: record.from.clone(),
        at: now.to_owned(),
    });
    Ok((effect, entry))
}

/// The effect of `quarantine_move`: a held file goes into quarantine, if it is still the one detected.
pub(crate) fn plan_move_held(roots: &Roots, id: &str) -> Result<JEffect, Fail> {
    let root = &roots.scan.quarantine;
    let record = read_record(root, id).ok_or(refused(Reason::InvalidTarget))?;
    // A path kept as raw bytes cannot travel in the journal's text; that file is moved by hand.
    if record.state != RecState::Held || record.from_raw.is_some() || is_regular(&data_of(root, id))
    {
        return Err(refused(Reason::InvalidTarget));
    }
    let file = match nofollow_open(Path::new(&record.from)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(refused(Reason::ChangedSince));
        }
        Err(_) => return Err(refused(Reason::InvalidTarget)),
    };
    let (digest, _) = hash_file(&file, MAX_FILE_BYTES).map_err(|_| failed(Reason::Io))?;
    if digest != record.sha256 {
        return Err(refused(Reason::ChangedSince));
    }
    Ok(JEffect::Quarantine {
        id: id.to_owned(),
        path: record.from,
        data: data_of(root, id).to_string_lossy().into_owned(),
        sha256: record.sha256,
        into: true,
        held: true,
    })
}

/// Why a detection was reported and not moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldKind {
    /// A running program (A13).
    Running,
    /// A program that starts with the session (A13).
    Startup,
    /// `[actions] enabled = false` or the kill switch: Calisto changes nothing.
    ActionsOff,
    /// A file Calisto will not move on its own: another owner, a link, a name that is not UTF-8.
    Unsafe,
    /// One job already moved as many files as it may on its own.
    Burst,
}

/// A file the engine flagged, as the session hands it over.
pub struct Found<'a> {
    /// The descriptor that was scanned.
    pub file: &'a File,
    /// What to move; for a running program `/proc/<pid>/exe`.
    pub path: &'a Path,
    /// What to record and show.
    pub shown: &'a Path,
    pub signature: &'a str,
    pub how: ScanKind,
    /// The caller's reason to report and not move (A13, or too many moves in one job).
    pub held: Option<HeldKind>,
    pub engine: Option<EngineInfo>,
}

/// What became of a detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intake {
    Quarantined(String),
    /// Reported and left where it was. `fresh` is false when an earlier detection of the same file
    /// already holds the record: the item is not repeated, and neither is its notice.
    Held {
        id: String,
        kind: HeldKind,
        fresh: bool,
    },
    /// Its hash and signature are in the exemption list; nothing was written.
    Allowed,
    /// The file stays where it is. `id` names the record that keeps the detection, when one was made.
    Failed {
        id: Option<String>,
        reason: String,
        fresh: bool,
    },
}

fn fail(reason: impl Into<String>) -> Intake {
    Intake::Failed {
        id: None,
        reason: reason.into(),
        fresh: true,
    }
}

/// A record that already keeps this detection of a file that was not moved.
fn existing_held(root: &Path, record: &QRecord) -> Option<String> {
    entries(root).into_iter().find_map(|e| {
        let same = e.record.state == RecState::Held
            && !e.data
            && e.record.from == record.from
            && e.record.from_raw == record.from_raw
            && e.record.sha256 == record.sha256
            && e.record.signature == record.signature;
        same.then_some(e.id)
    })
}

/// Writes the record of a detection that stays where it is. A repeat writes nothing, except that a file
/// held before for another reason takes the mark of the move cap, or the next job would move it. One whose
/// name no record can hold keeps its own reason: nothing ever moves it.
fn keep_held(root: &Path, id: String, record: QRecord, kind: HeldKind, fresh: bool) -> Intake {
    let write = if fresh {
        Some(record)
    } else {
        read_record(root, &id)
            .filter(|old| record.burst && !old.burst && old.from_raw.is_none())
            .map(|old| QRecord {
                burst: true,
                reason: record.reason,
                ..old
            })
    };
    let fresh = write.is_some();
    if let Some(record) = write {
        if let Err(e) = write_record(root, &id, &record) {
            return fail(format!("cannot write the record: {e}"));
        }
    }
    Intake::Held { id, kind, fresh }
}

/// Files a detection: an exemption match is only reported; a held one gets a record and stays; any
/// other is moved into quarantine, with the journal record written before the move. The move needs the
/// path to still name the scanned inode.
#[must_use]
pub fn intake(roots: &Roots, found: &Found<'_>, now: &str) -> Intake {
    if !roots.scan.ready() {
        return fail("no quarantine directory");
    }
    // Calisto's own quarantine is never filed again: a new record would orphan the old one.
    let keep_out = KeepOut::new(&roots.scan.quarantine);
    if keep_out.covers(found.shown) || keep_out.covers(found.path) {
        return Intake::Failed {
            id: None,
            reason: "inside the quarantine".to_owned(),
            fresh: false,
        };
    }
    let meta = match found.file.metadata() {
        Ok(meta) => meta,
        Err(e) => return fail(format!("cannot read the scanned file: {e}")),
    };
    let (sha256, size) = match hash_file(found.file, MAX_FILE_BYTES) {
        Ok(hashed) => hashed,
        Err(e) => return fail(format!("cannot hash the scanned file: {e}")),
    };
    if Allow::load(&roots.scan.allow)
        .unwrap_or_default()
        .matches(&sha256, found.signature)
    {
        return Intake::Allowed;
    }
    let Some((shown, raw)) = shown_text(found.shown) else {
        return fail("the path is not absolute or is too long to record");
    };
    let mut record = held_record(found, &shown, &meta, sha256.clone(), size, now);
    record.from_raw = raw.map(<[u8]>::to_vec);
    if !record.valid() {
        return fail("the detection does not fit the record");
    }
    let held = hold_reason(roots, found, &meta, record.from_raw.is_some());
    let _lock = match journal::lock(roots) {
        Ok(file) => file,
        Err((_, reason)) => return fail(format!("journal lock: {reason:?}")),
    };
    let root = &roots.scan.quarantine;
    let (id, fresh) = match claim_dir(root, &record) {
        Ok(claimed) => claimed,
        Err(e) => return fail(format!("cannot make a quarantine directory: {e}")),
    };
    let store = |record: &QRecord| write_record(root, &id, record);
    let failed_with = |reason: String| Intake::Failed {
        id: Some(id.clone()),
        reason,
        fresh,
    };
    let capped = !fresh && read_record(root, &id).is_some_and(|r| r.burst);
    let held = held.or(capped.then_some((HeldKind::Burst, BURST_REASON)));
    if let Some((kind, why)) = held {
        record.reason = Some(why.to_owned());
        record.burst = kind == HeldKind::Burst;
        return keep_held(root, id, record, kind, fresh);
    }
    record.reason = Some("move not finished".to_owned());
    if let Err(e) = store(&record) {
        return fail(format!("cannot write the record: {e}"));
    }
    let effect = JEffect::Quarantine {
        id: id.clone(),
        path: shown.clone(),
        data: data_of(root, &id).to_string_lossy().into_owned(),
        sha256: sha256.clone(),
        into: true,
        held: false,
    };
    let mut entry = Record::new(
        now,
        None,
        vec![Action::QuarantineMove { id: id.clone() }],
        vec![effect],
    );
    if let Err((_, reason)) = journal::begin(roots, &mut entry) {
        let why = format!("journal not written: {reason:?}");
        record.reason = Some(why.clone());
        let _ = store(&record);
        return failed_with(why);
    }
    match enter(&dir_of(root, &id), found.path, found.file, &sha256) {
        Ok(entered) => {
            record.state = RecState::Quarantined;
            record.reason = entered.note();
            let _ = store(&record);
            journal::prune(roots);
            Intake::Quarantined(id.clone())
        }
        Err(error) => {
            journal::discard(roots, &entry.id);
            let why = error.to_string();
            record.reason = Some(why.chars().take(MAX_REASON_BYTES).collect());
            let _ = store(&record);
            failed_with(why)
        }
    }
}

/// `from` for the record, and the raw bytes when `from` cannot hold the path as it is: not UTF-8, or
/// longer than `from` may be. `None` for a path that is not absolute or past every cap.
fn shown_text(shown: &Path) -> Option<(String, Option<&[u8]>)> {
    if let Some(text) = shown.to_str().filter(|s| plain_path(s)) {
        return Some((text.to_owned(), None));
    }
    let raw = shown.as_os_str().as_bytes();
    if raw.len() > MAX_RAW_PATH_BYTES || !shown.is_absolute() {
        return None;
    }
    let lossy = shown.to_string_lossy();
    let mut end = lossy.len().min(MAX_PATH_BYTES);
    while !lossy.is_char_boundary(end) {
        end -= 1;
    }
    let text = lossy[..end].to_owned();
    plain_path(&text).then_some((text, Some(raw)))
}

/// The journal record for a detection, before its state is known.
fn held_record(
    found: &Found<'_>,
    shown: &str,
    meta: &std::fs::Metadata,
    sha256: String,
    size: u64,
    now: &str,
) -> QRecord {
    QRecord {
        from: shown.to_owned(),
        from_raw: None,
        size,
        mode: meta.mode() & 0o7777,
        mtime: meta.mtime(),
        mtime_nsec: u32::try_from(meta.mtime_nsec()).unwrap_or(0),
        sha256,
        signature: found.signature.to_owned(),
        how: found.how,
        at: now.to_owned(),
        engine: found.engine.clone(),
        state: RecState::Held,
        reason: None,
        burst: false,
        gone_at: None,
    }
}

/// Why a detection is kept in place instead of moved, if it is.
fn hold_reason(
    roots: &Roots,
    found: &Found<'_>,
    meta: &std::fs::Metadata,
    raw_name: bool,
) -> Option<(HeldKind, &'static str)> {
    if !roots.enabled {
        Some((HeldKind::ActionsOff, "actions are off"))
    } else if let Some(kind) = found.held {
        Some((
            kind,
            match kind {
                HeldKind::Running => "a running program",
                HeldKind::Startup => "a program that starts with the session",
                HeldKind::Burst => BURST_REASON,
                HeldKind::ActionsOff => "actions are off",
                HeldKind::Unsafe => "not a file Calisto moves on its own",
            },
        ))
    } else if raw_name {
        Some((
            HeldKind::Unsafe,
            "the path is not plain UTF-8 or is too long",
        ))
    } else if found.path != found.shown {
        Some((HeldKind::Unsafe, "scanned through a different path"))
    } else if meta.uid() != rustix::process::getuid().as_raw() {
        Some((HeldKind::Unsafe, "owned by another user"))
    } else {
        None
    }
}

/// The quarantine directory for `record`: an existing held one, or a new one (`true`).
fn claim_dir(root: &Path, record: &QRecord) -> io::Result<(String, bool)> {
    if let Some(id) = existing_held(root, record) {
        return Ok((id, false));
    }
    let id = next_id(root)?;
    create_dir_mode(&dir_of(root, &id), DIR_MODE)?;
    Ok((id, true))
}

/// Gives a quarantined file back with the service stopped: the same plan and the same journal record as
/// the `quarantine_restore` action, run in this process. The permission store is never touched.
#[must_use]
pub fn restore(roots: &Roots, id: &str, allow: bool, now: &str) -> ActionResult {
    struct NoStore;
    impl PortalStore for NoStore {
        fn lookup(
            &self,
            _: &str,
            _: &str,
        ) -> Result<std::collections::BTreeMap<String, Vec<String>>, Reason> {
            Err(Reason::Bus)
        }
        fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
    }
    crate::actions::run(
        &[Action::QuarantineRestore {
            id: id.to_owned(),
            allow,
        }],
        false,
        roots,
        &NoStore,
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::support::{Fixture, NOW};
    use crate::journal;
    use crate::scan::paths::peek_added as load_added;
    use calisto_proto::{Effect, ResultStatus};
    use std::os::unix::fs::PermissionsExt;

    const SIG: &str = "Test.Sig";
    const BODY: &[u8] = b"virus: not the real thing, only bytes for a test";

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn download(f: &Fixture, name: &str, body: &[u8]) -> PathBuf {
        let dir = f.roots.scan.home.join("Descargas");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        path
    }

    fn found<'a>(file: &'a File, path: &'a Path, held: bool) -> Found<'a> {
        Found {
            file,
            path,
            shown: path,
            signature: SIG,
            how: ScanKind::Arrival,
            held: held.then_some(HeldKind::Startup),
            engine: None,
        }
    }

    fn arrive(f: &Fixture, path: &Path) -> Intake {
        let file = File::open(path).unwrap();
        intake(&f.roots, &found(&file, path, false), NOW)
    }

    fn act(f: &Fixture, action: Action, dry_run: bool) -> ActionResult {
        f.run(&[action], dry_run)
    }

    fn restore_action(id: &str, allow: bool) -> Action {
        Action::QuarantineRestore {
            id: id.to_owned(),
            allow,
        }
    }

    fn quarantined(intake: &Intake) -> String {
        match intake {
            Intake::Quarantined(id) => id.clone(),
            other => panic!("not quarantined: {other:?}"),
        }
    }

    fn hand_edit(path: &Path, body: &[u8]) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(path, body).unwrap();
    }

    #[test]
    fn an_arrival_is_moved_recorded_and_journalled_then_restored_byte_for_byte() {
        let f = Fixture::new("qstore");
        let path = download(&f, "eicar.com", BODY);
        let id = quarantined(&arrive(&f, &path));
        assert_eq!(id, "q-000001");
        let root = &f.roots.scan.quarantine;
        let data = data_of(root, &id);
        assert!(!path.exists());
        assert_eq!(std::fs::read(&data).unwrap(), BODY);
        assert_eq!(
            (
                mode(&data),
                mode(&dir_of(root, &id)),
                mode(&dir_of(root, &id).join(RECORD))
            ),
            (0o400, 0o700, 0o600)
        );
        let record = read_record(root, &id).unwrap();
        assert_eq!(
            (
                record.state,
                record.how,
                record.size,
                record.mode,
                record.reason.as_deref()
            ),
            (
                RecState::Quarantined,
                ScanKind::Arrival,
                BODY.len() as u64,
                0o644,
                None
            )
        );
        assert_eq!(
            record.sha256,
            hash_file(&File::open(&data).unwrap(), 1 << 20).unwrap().0
        );
        assert_eq!(record.engine, None);
        let journal = journal::list(&f.roots);
        assert_eq!(journal.len(), 1);
        assert_eq!(
            journal[0].summary[0].kind,
            calisto_proto::ActionKind::QuarantineMove
        );
        let (shown, _) = items(&f.roots);
        assert_eq!(
            (
                shown[0].key.as_str(),
                shown[0].name.as_str(),
                shown[0].state
            ),
            ("q-000001", "eicar.com", QuarantineState::Quarantined)
        );

        let restored = act(&f, restore_action(&id, false), false);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert_eq!(mode(&path), 0o644);
        assert!(!data.exists());
        assert_eq!(
            items(&f.roots).0.len(),
            0,
            "a restored record is not listed"
        );
        assert_eq!(
            restored.effects,
            [Effect::Quarantine {
                id: id.clone(),
                from: data.to_string_lossy().into_owned(),
                to: path.to_string_lossy().into_owned()
            }]
        );

        // Undo of a restore quarantines the same file again, under the same id.
        let again = f.undo(restored.undo_id.as_deref().unwrap());
        assert_eq!(again.status, ResultStatus::Applied, "{again:?}");
        assert!(!path.exists());
        assert_eq!(std::fs::read(&data).unwrap(), BODY);
        assert_eq!(read_record(root, &id).unwrap().state, RecState::Quarantined);
        assert_eq!(items(&f.roots).0.len(), 1);
    }

    #[test]
    fn undoing_an_automatic_move_restores_and_never_covers_a_new_file() {
        let f = Fixture::new("qstore");
        let path = download(&f, "eicar.com", BODY);
        let id = quarantined(&arrive(&f, &path));
        std::fs::write(&path, b"someone else's file").unwrap();
        let undone = f.undo("j-000001");
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        let name = path.with_file_name("eicar (devuelto).com");
        assert_eq!(std::fs::read(&path).unwrap(), b"someone else's file");
        assert_eq!(std::fs::read(&name).unwrap(), BODY);
        assert_eq!(
            undone.effects,
            [Effect::Quarantine {
                id,
                from: data_of(&f.roots.scan.quarantine, "q-000001")
                    .to_string_lossy()
                    .into_owned(),
                to: name.to_string_lossy().into_owned()
            }]
        );
    }

    #[test]
    fn restore_with_allow_exempts_the_next_arrival_and_undo_takes_it_back() {
        let f = Fixture::new("qstore");
        let path = download(&f, "tool.exe", BODY);
        let id = quarantined(&arrive(&f, &path));
        let restored = act(&f, restore_action(&id, true), false);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert!(matches!(restored.effects[1], Effect::ScanAllow { .. }));
        let list = Allow::load(&f.roots.scan.allow).unwrap();
        assert_eq!(list.entries().len(), 1);
        assert_eq!(list.entries()[0].name, "tool.exe");
        let (_, allowed) = items(&f.roots);
        assert_eq!(allowed.len(), 1);
        assert!(allowed[0].key.starts_with("allow:"));

        // The same bytes arrive again: allowed, nothing moved, no new directory.
        assert_eq!(arrive(&f, &path), Intake::Allowed);
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert_eq!(ids(&f.roots.scan.quarantine), ["q-000001"]);
        // Another signature on the same bytes is not exempt.
        let file = File::open(&path).unwrap();
        let other = Found {
            signature: "Other.Sig",
            ..found(&file, &path, false)
        };
        assert!(matches!(
            intake(&f.roots, &other, NOW),
            Intake::Quarantined(_)
        ));
        std::fs::write(&path, BODY).unwrap();

        // Revoking the exemption, and undoing the revocation.
        let revoked = act(
            &f,
            Action::ScanAllowRevoke {
                sha256: record_hash(&f, &id),
                signature: SIG.to_owned(),
            },
            false,
        );
        assert_eq!(revoked.status, ResultStatus::Applied, "{revoked:?}");
        assert!(
            Allow::load(&f.roots.scan.allow)
                .unwrap()
                .entries()
                .is_empty()
        );
        assert_eq!(
            act(
                &f,
                Action::ScanAllowRevoke {
                    sha256: record_hash(&f, &id),
                    signature: SIG.to_owned()
                },
                false
            )
            .status,
            ResultStatus::Already
        );
        let back = f.undo(revoked.undo_id.as_deref().unwrap());
        assert_eq!(back.status, ResultStatus::Applied);
        assert_eq!(Allow::load(&f.roots.scan.allow).unwrap().entries().len(), 1);
    }

    #[test]
    fn undoing_a_restore_with_allow_quarantines_again_and_drops_the_exemption() {
        let f = Fixture::new("qstore");
        let path = download(&f, "tool.exe", BODY);
        let id = quarantined(&arrive(&f, &path));
        let restored = act(&f, restore_action(&id, true), false);
        let undone = f.undo(restored.undo_id.as_deref().unwrap());
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert!(!path.exists());
        assert!(
            Allow::load(&f.roots.scan.allow)
                .unwrap()
                .entries()
                .is_empty()
        );
        assert_eq!(items(&f.roots).0[0].state, QuarantineState::Quarantined);
        // No longer exempt: the same bytes are quarantined again, as a new record.
        std::fs::write(&path, BODY).unwrap();
        assert_eq!(
            arrive(&f, &path),
            Intake::Quarantined("q-000002".to_owned())
        );
    }

    fn record_hash(f: &Fixture, id: &str) -> String {
        read_record(&f.roots.scan.quarantine, id).unwrap().sha256
    }

    #[test]
    fn a_replaced_file_is_not_moved() {
        let f = Fixture::new("qstore");
        let path = download(&f, "movie.mkv", BODY);
        let scanned = File::open(&path).unwrap();
        // A download manager renames the scanned file away and writes a new one under the name.
        std::fs::rename(&path, path.with_file_name("movie.old")).unwrap();
        std::fs::write(&path, b"the new file, never scanned").unwrap();
        let result = intake(&f.roots, &found(&scanned, &path, false), NOW);
        let Intake::Failed {
            id: Some(id),
            reason,
            fresh: true,
        } = result
        else {
            panic!("{result:?}")
        };
        assert!(reason.contains("no longer names"), "{reason}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"the new file, never scanned"
        );
        assert_eq!(
            std::fs::read(path.with_file_name("movie.old")).unwrap(),
            BODY
        );
        assert!(!data_of(&f.roots.scan.quarantine, &id).exists());
        assert!(
            journal::list(&f.roots).is_empty(),
            "no change, no journal record"
        );
        let (shown, _) = items(&f.roots);
        assert_eq!(shown[0].state, QuarantineState::Held);
        assert!(
            shown[0]
                .reason
                .as_deref()
                .unwrap()
                .contains("no longer names")
        );

        // A link planted under the name is not followed either.
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(path.with_file_name("movie.old"), &path).unwrap();
        let result = intake(&f.roots, &found(&scanned, &path, false), NOW);
        assert!(
            matches!(result, Intake::Failed { fresh: false, .. }),
            "{result:?}"
        );
        assert_eq!(
            std::fs::read(path.with_file_name("movie.old")).unwrap(),
            BODY
        );
    }

    #[test]
    fn enter_refuses_a_path_that_names_another_inode() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.bin", BODY);
        let scanned = File::open(&path).unwrap();
        let root = &f.roots.scan.quarantine;
        create_dir_mode(&dir_of(root, "q-000001"), DIR_MODE).unwrap();
        // `enter` was told the file at `path` is the scanned one; swap it for another inode first.
        let other = download(&f, "b.bin", b"other");
        let current_id = file_id(&std::fs::symlink_metadata(&path).unwrap());
        assert_eq!(file_id(&scanned.metadata().unwrap()), current_id);
        std::fs::rename(&other, &path).unwrap();
        let error = enter(&dir_of(root, "q-000001"), &path, &scanned, "0").unwrap_err();
        assert!(matches!(error, MoveError::Replaced), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"other");
    }

    #[test]
    fn a_restored_file_comes_back_without_its_setuid_bit() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.bin", BODY);
        let id = quarantined(&arrive(&f, &path));
        let root = &f.roots.scan.quarantine;
        let mut record = read_record(root, &id).unwrap();
        record.mode = 0o4755;
        write_record(root, &id, &record).unwrap();
        let result = act(&f, restore_action(&id, false), false);
        assert_eq!(result.status, ResultStatus::Applied);
        assert_eq!(mode(&path), 0o755);
    }

    #[test]
    fn restore_recreates_the_folder_and_does_not_cover_a_file_that_took_the_place() {
        let f = Fixture::new("qstore");
        let path = download(&f, "eicar.com", BODY);
        let id = quarantined(&arrive(&f, &path));
        let dir = path.parent().unwrap().to_owned();
        std::fs::remove_dir(&dir).unwrap();
        let restored = act(&f, restore_action(&id, false), false);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(std::fs::read(&path).unwrap(), BODY);

        // Another file now holds the name: the restored one gets `(devuelto)`.
        let id = quarantined(&arrive(&f, &path));
        std::fs::write(&path, b"mine").unwrap();
        let restored = act(&f, restore_action(&id, false), false);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");
        assert_eq!(
            std::fs::read(dir.join("eicar (devuelto).com")).unwrap(),
            BODY
        );
        assert_eq!(
            restored.effects[0],
            Effect::Quarantine {
                id,
                from: data_of(&f.roots.scan.quarantine, "q-000002")
                    .to_string_lossy()
                    .into_owned(),
                to: dir
                    .join("eicar (devuelto).com")
                    .to_string_lossy()
                    .into_owned(),
            }
        );
    }

    #[test]
    fn data_edited_by_hand_is_changed_since_and_data_removed_is_gone() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.exe", BODY);
        let id = quarantined(&arrive(&f, &path));
        let data = data_of(&f.roots.scan.quarantine, &id);
        hand_edit(&data, b"edited");
        let refused = act(&f, restore_action(&id, false), false);
        assert_eq!(
            (refused.status, refused.reason),
            (ResultStatus::Refused, Some(Reason::ChangedSince))
        );
        assert!(!path.exists(), "nothing was written");
        assert_eq!(std::fs::read(&data).unwrap(), b"edited");
        assert_eq!(items(&f.roots).0[0].state, QuarantineState::Quarantined);

        std::fs::remove_file(&data).unwrap();
        let (shown, _) = items(&f.roots);
        assert_eq!(shown[0].state, QuarantineState::Gone);
        let refused = act(&f, restore_action(&id, false), false);
        assert_eq!(
            (refused.status, refused.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );

        // The record goes 30 days after the area first saw `data` missing, and nothing else is removed.
        let root = &f.roots.scan.quarantine;
        sweep(&f.roots, "2026-12-25T10:00:00Z");
        assert!(read_record(root, &id).unwrap().gone_at.is_some());
        sweep(&f.roots, "2027-01-20T10:00:00Z");
        assert!(read_record(root, &id).is_some(), "26 days: kept");
        sweep(&f.roots, "2027-01-25T10:00:01Z");
        assert!(!dir_of(root, &id).exists(), "30 days: dropped");
        assert_eq!(next_id(root).unwrap(), "q-000002", "ids are not reused");
    }

    #[test]
    fn a_held_detection_is_not_moved_until_quarantine_move() {
        let f = Fixture::new("qstore");
        let path = download(&f, "daemon", BODY);
        let file = File::open(&path).unwrap();
        let first = intake(&f.roots, &found(&file, &path, true), NOW);
        let Intake::Held {
            id,
            kind: HeldKind::Startup,
            fresh: true,
        } = first
        else {
            panic!("{first:?}")
        };
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert!(journal::list(&f.roots).is_empty());
        let (shown, _) = items(&f.roots);
        assert_eq!(
            (shown[0].state, shown[0].key.as_str()),
            (QuarantineState::Held, id.as_str())
        );
        // Found again by the next pass: the same record, no second item.
        let again = intake(&f.roots, &found(&file, &path, true), NOW);
        assert!(matches!(&again, Intake::Held { fresh: false, id: other, .. } if *other == id));
        assert_eq!(items(&f.roots).0.len(), 1);
        // A restore is for quarantined files only.
        assert_eq!(
            act(&f, restore_action(&id, false), false).reason,
            Some(Reason::InvalidTarget)
        );

        let moved = act(&f, Action::QuarantineMove { id: id.clone() }, false);
        assert_eq!(moved.status, ResultStatus::Applied, "{moved:?}");
        assert!(!path.exists());
        assert_eq!(items(&f.roots).0[0].state, QuarantineState::Quarantined);
        // Undo puts the file back, and the item is held again.
        let undone = f.undo(moved.undo_id.as_deref().unwrap());
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert_eq!(items(&f.roots).0[0].state, QuarantineState::Held);

        // A program that changed since the detection is not moved.
        std::fs::write(&path, b"another build").unwrap();
        let refused = act(&f, Action::QuarantineMove { id }, false);
        assert_eq!(refused.reason, Some(Reason::ChangedSince));
        assert_eq!(std::fs::read(&path).unwrap(), b"another build");
    }

    #[test]
    fn running_programs_are_told_from_session_programs_by_their_path() {
        let f = Fixture::new("qstore");
        let path = download(&f, "daemon", BODY);
        let file = File::open(&path).unwrap();
        let proc = Found {
            path: Path::new("/proc/4242/exe"),
            held: Some(HeldKind::Running),
            ..found(&file, &path, true)
        };
        assert!(matches!(
            intake(&f.roots, &proc, NOW),
            Intake::Held {
                kind: HeldKind::Running,
                ..
            }
        ));
    }

    #[test]
    fn dry_run_writes_nothing_and_the_switches_refuse() {
        let mut f = Fixture::new("qstore");
        let path = download(&f, "a.exe", BODY);
        let id = quarantined(&arrive(&f, &path));
        let tree = f.tree();
        let dry = act(&f, restore_action(&id, true), true);
        assert_eq!((dry.status, dry.dry_run), (ResultStatus::Applied, true));
        assert_eq!(dry.effects.len(), 2);
        assert_eq!(f.tree(), tree);
        assert!(!f.roots.scan.allow.exists());

        f.roots.enabled = false;
        let tree = f.tree();
        for action in [
            restore_action(&id, false),
            Action::QuarantineMove { id: id.clone() },
            Action::ScanAllowRevoke {
                sha256: "0".repeat(64),
                signature: SIG.to_owned(),
            },
            Action::ScanPathAdd {
                path: "/x".to_owned(),
            },
            Action::ScanPathRemove {
                path: "/x".to_owned(),
            },
        ] {
            let refused = act(&f, action, false);
            assert_eq!(
                (refused.status, refused.reason),
                (ResultStatus::Refused, Some(Reason::Disabled))
            );
        }
        assert_eq!(f.tree(), tree);
        // Off also stops the automatic move: the detection is reported and the file stays.
        let again = download(&f, "b.exe", b"another virus body");
        let result = arrive(&f, &again);
        assert!(
            matches!(
                result,
                Intake::Held {
                    kind: HeldKind::ActionsOff,
                    ..
                }
            ),
            "{result:?}"
        );
        assert_eq!(std::fs::read(&again).unwrap(), b"another virus body");
    }

    #[test]
    fn ids_and_hashes_that_are_not_canonical_are_refused() {
        let f = Fixture::new("qstore");
        for id in ["q-1", "../q-000001", "q-0000001", "q-00000a", ""] {
            for action in [
                restore_action(id, false),
                Action::QuarantineMove { id: id.to_owned() },
            ] {
                let refused = act(&f, action, false);
                assert_eq!(refused.reason, Some(Reason::InvalidTarget), "{id}");
            }
        }
        for sha in ["", "ABC", &"g".repeat(64)] {
            let refused = act(
                &f,
                Action::ScanAllowRevoke {
                    sha256: sha.to_owned(),
                    signature: SIG.to_owned(),
                },
                false,
            );
            assert_eq!(refused.reason, Some(Reason::InvalidTarget), "{sha}");
        }
        assert_eq!(
            act(&f, restore_action("q-000001", false), false).reason,
            Some(Reason::InvalidTarget),
            "no such record"
        );
    }

    #[test]
    fn watched_folders_are_added_and_removed_with_undo() {
        let f = Fixture::new("qstore");
        let src = f.roots.scan.home.join("src");
        std::fs::create_dir_all(&src).unwrap();
        let add = Action::ScanPathAdd {
            path: src.to_string_lossy().into_owned(),
        };
        let added = act(&f, add.clone(), false);
        assert_eq!(added.status, ResultStatus::Applied, "{added:?}");
        assert_eq!(load_added(&f.roots.scan.paths), std::slice::from_ref(&src));
        assert_eq!(act(&f, add, false).status, ResultStatus::Already);
        let undone = f.undo(added.undo_id.as_deref().unwrap());
        assert_eq!(undone.status, ResultStatus::Applied);
        assert!(load_added(&f.roots.scan.paths).is_empty());
        let remove = Action::ScanPathRemove {
            path: src.to_string_lossy().into_owned(),
        };
        assert_eq!(
            act(&f, remove.clone(), false).reason,
            Some(Reason::InvalidTarget)
        );
        f.undo(undone.undo_id.as_deref().unwrap());
        let removed = act(&f, remove, false);
        assert_eq!(removed.status, ResultStatus::Applied, "{removed:?}");
        assert!(load_added(&f.roots.scan.paths).is_empty());

        // Outside the home, the home itself, a file and a link are not watched.
        let link = f.roots.scan.home.join("link");
        std::os::unix::fs::symlink(&src, &link).unwrap();
        let file = f.roots.scan.home.join("file");
        std::fs::write(&file, b"x").unwrap();
        for bad in [
            std::env::temp_dir(),
            f.roots.scan.home.clone(),
            file,
            link,
            f.roots.scan.home.join("missing"),
        ] {
            let refused = act(
                &f,
                Action::ScanPathAdd {
                    path: bad.to_string_lossy().into_owned(),
                },
                false,
            );
            assert_eq!(refused.reason, Some(Reason::InvalidTarget), "{bad:?}");
        }
    }

    #[test]
    fn a_file_on_another_filesystem_is_copied_verified_and_the_source_removed() {
        let shm = Path::new("/dev/shm");
        let f = Fixture::new("qstore");
        let dir = shm.join(format!("calisto-qstore-{}", std::process::id()));
        let usable = std::fs::create_dir_all(&dir).is_ok()
            && std::fs::metadata(&dir).map(|m| m.dev()).ok()
                != std::fs::metadata(&f.dir.0).map(|m| m.dev()).ok();
        if !usable {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let path = dir.join("far.bin");
        std::fs::write(&path, BODY).unwrap();
        let id = quarantined(&arrive(&f, &path));
        assert!(!path.exists());
        let data = data_of(&f.roots.scan.quarantine, &id);
        assert_eq!(std::fs::read(&data).unwrap(), BODY);
        assert_eq!(mode(&data), 0o400);
        let restored = act(&f, restore_action(&id, false), false);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert!(!data.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn record_json_has_the_documented_fields() {
        let f = Fixture::new("qstore");
        let path = download(&f, "eicar.com", BODY);
        let id = quarantined(&arrive(&f, &path));
        let text =
            std::fs::read_to_string(dir_of(&f.roots.scan.quarantine, &id).join(RECORD)).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "at",
                "engine",
                "from",
                "how",
                "mode",
                "mtime",
                "mtime_nsec",
                "sha256",
                "signature",
                "size",
                "state"
            ]
        );
        assert_eq!(json["state"], "quarantined");
        assert_eq!(json["how"], "arrival");
        assert_eq!(json["engine"], serde_json::Value::Null);
        assert_eq!(json["mode"], 0o644);
        assert_eq!(json["from"], path.to_string_lossy().as_ref());
        assert_eq!(json["size"], BODY.len());
    }

    #[test]
    fn undo_all_never_gives_a_quarantined_file_back() {
        let f = Fixture::new("qstore");
        f.write("com.example.Chat", "[Context]\nsockets=x11;\n");
        let path = download(&f, "a.exe", BODY);
        quarantined(&arrive(&f, &path));
        let env = f.run(
            &[crate::actions::support::env(
                "com.example.Chat",
                "A",
                Some("1"),
            )],
            false,
        );
        assert_eq!(env.status, ResultStatus::Applied);
        assert_eq!(journal::undoable_originals(&f.roots), ["j-000002"]);
    }

    #[test]
    fn restore_offline_is_the_same_plan_and_journal() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.exe", BODY);
        let id = quarantined(&arrive(&f, &path));
        let result = restore(&f.roots, &id, false, NOW);
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert_eq!(journal::list(&f.roots).len(), 2);
    }

    #[test]
    fn a_file_inside_the_quarantine_is_never_filed_again() {
        let f = Fixture::new("qstore");
        let path = download(&f, "eicar.com", BODY);
        let id = quarantined(&arrive(&f, &path));
        let data = data_of(&f.roots.scan.quarantine, &id);
        let again = arrive(&f, &data);
        assert_eq!(
            again,
            Intake::Failed {
                id: None,
                reason: "inside the quarantine".to_owned(),
                fresh: false
            }
        );
        assert_eq!(std::fs::read(&data).unwrap(), BODY);
        assert_eq!(ids(&f.roots.scan.quarantine), [id.as_str()]);
        assert_eq!(
            read_record(&f.roots.scan.quarantine, &id).unwrap().state,
            RecState::Quarantined
        );
    }

    #[test]
    fn watching_the_quarantine_or_a_folder_holding_it_is_refused() {
        let mut f = Fixture::new("qstore");
        let share = f.roots.scan.home.join(".local/share");
        f.roots.scan.quarantine = share.join("calisto/quarantine");
        std::fs::create_dir_all(&f.roots.scan.quarantine).unwrap();
        let elsewhere = f.roots.scan.home.join("src");
        std::fs::create_dir_all(&elsewhere).unwrap();
        for bad in [
            share.clone(),
            share.join("calisto"),
            f.roots.scan.quarantine.clone(),
        ] {
            let refused = act(
                &f,
                Action::ScanPathAdd {
                    path: bad.to_string_lossy().into_owned(),
                },
                false,
            );
            assert_eq!(refused.reason, Some(Reason::InvalidTarget), "{bad:?}");
        }
        let added = act(
            &f,
            Action::ScanPathAdd {
                path: elsewhere.to_string_lossy().into_owned(),
            },
            false,
        );
        assert_eq!(added.status, ResultStatus::Applied, "{added:?}");
    }

    #[test]
    fn a_name_that_is_not_utf8_is_held_with_its_bytes_and_told_once() {
        use std::os::unix::ffi::OsStrExt;
        let f = Fixture::new("qstore");
        let dir = f.roots.scan.home.join("Descargas");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(std::ffi::OsStr::from_bytes(b"caf\xe9.exe"));
        std::fs::write(&path, BODY).unwrap();
        let first = arrive(&f, &path);
        let Intake::Held {
            id,
            kind: HeldKind::Unsafe,
            fresh: true,
        } = first
        else {
            panic!("{first:?}")
        };
        assert_eq!(std::fs::read(&path).unwrap(), BODY, "not moved");
        let record = read_record(&f.roots.scan.quarantine, &id).unwrap();
        assert_eq!(
            record.from_raw.as_deref(),
            Some(path.as_os_str().as_bytes())
        );
        assert_eq!(record.from, path.to_string_lossy());
        assert_eq!(record.source(), path);
        let (shown, _) = items(&f.roots);
        assert_eq!(shown[0].state, QuarantineState::Held);
        let again = arrive(&f, &path);
        assert!(
            matches!(&again, Intake::Held { fresh: false, id: same, .. } if *same == id),
            "{again:?}"
        );
        assert_eq!(items(&f.roots).0.len(), 1);
        assert_eq!(
            act(&f, Action::QuarantineMove { id }, false).reason,
            Some(Reason::InvalidTarget)
        );
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
    }

    #[test]
    fn a_held_record_whose_data_is_there_can_be_restored() {
        let f = Fixture::new("qstore");
        let path = download(&f, "daemon", BODY);
        let file = File::open(&path).unwrap();
        let Intake::Held { id, .. } = intake(&f.roots, &found(&file, &path, true), NOW) else {
            panic!("not held")
        };
        // Moved into `data` by hand: the files decide.
        let data = data_of(&f.roots.scan.quarantine, &id);
        std::fs::rename(&path, &data).unwrap();
        assert_eq!(items(&f.roots).0[0].state, QuarantineState::Quarantined);
        let restored = act(&f, restore_action(&id, false), false);
        assert_eq!(restored.status, ResultStatus::Applied, "{restored:?}");
        assert_eq!(std::fs::read(&path).unwrap(), BODY);
        assert!(!data.exists());
    }

    #[test]
    fn a_caught_file_goes_back_beside_a_name_that_was_taken() {
        let f = Fixture::new("qstore");
        let path = download(&f, "eicar.com", b"the file that took the name");
        let caught = f.roots.scan.home.join("caught");
        std::fs::write(&caught, b"someone else's").unwrap();
        put_back(&caught, &path).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"the file that took the name"
        );
        assert_eq!(
            std::fs::read(path.with_file_name("eicar (devuelto).com")).unwrap(),
            b"someone else's"
        );
        assert!(!caught.exists());
        assert_eq!(MoveError::Stray.reason(), Reason::Io);
    }

    #[test]
    fn the_copied_source_is_removed_only_when_it_is_the_scanned_inode() {
        let f = Fixture::new("qstore");
        let scanned = download(&f, "a.bin", BODY);
        let scanned_id = file_id(&std::fs::symlink_metadata(&scanned).unwrap());
        let other = download(&f, "b.bin", b"other");
        take_source(&other, scanned_id, "q-000001").unwrap();
        assert_eq!(
            std::fs::read(&other).unwrap(),
            b"other",
            "someone else's file stays"
        );
        let hidden = || {
            read_names(scanned.parent().unwrap())
                .iter()
                .any(|n| n.starts_with(".calisto-"))
        };
        assert!(!hidden());
        take_source(&scanned, scanned_id, "q-000001").unwrap();
        assert!(!scanned.exists());
        assert!(!hidden());
        take_source(&scanned, scanned_id, "q-000001").unwrap();
    }

    #[test]
    fn a_detection_held_by_the_move_cap_waits_for_the_person() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.bin", BODY);
        let file = File::open(&path).unwrap();
        let mut capped = found(&file, &path, false);
        capped.held = Some(HeldKind::Burst);
        let Intake::Held {
            id, fresh: true, ..
        } = intake(&f.roots, &capped, NOW)
        else {
            panic!("not held");
        };
        // The next job starts its count again and still leaves the file.
        assert_eq!(
            arrive(&f, &path),
            Intake::Held {
                id: id.clone(),
                kind: HeldKind::Burst,
                fresh: false
            }
        );
        assert!(path.exists());
        let moved = act(&f, Action::QuarantineMove { id: id.clone() }, false);
        assert_eq!(moved.status, ResultStatus::Applied);
        assert!(!path.exists());
    }

    #[test]
    fn a_file_held_for_another_reason_takes_the_mark_of_the_move_cap() {
        let mut f = Fixture::new("qstore");
        let path = download(&f, "a.bin", BODY);
        f.roots.enabled = false;
        assert!(matches!(
            arrive(&f, &path),
            Intake::Held {
                kind: HeldKind::ActionsOff,
                fresh: true,
                ..
            }
        ));
        f.roots.enabled = true;
        let file = File::open(&path).unwrap();
        let mut capped = found(&file, &path, false);
        capped.held = Some(HeldKind::Burst);
        for first in [true, false] {
            assert!(matches!(
                intake(&f.roots, &capped, NOW),
                Intake::Held { kind: HeldKind::Burst, fresh, .. } if fresh == first
            ));
        }
        assert!(matches!(arrive(&f, &path), Intake::Held { .. }));
        assert!(path.exists());
        assert_eq!(items(&f.roots).0.len(), 1);
    }

    #[test]
    fn a_held_file_with_an_unrecordable_name_keeps_its_reason_past_the_cap() {
        use std::os::unix::ffi::OsStringExt;
        let f = Fixture::new("qstore");
        let plain = download(&f, "a.bin", BODY);
        let path = plain.with_file_name(std::ffi::OsString::from_vec(b"a\xff.bin".to_vec()));
        std::fs::rename(&plain, &path).unwrap();
        assert!(matches!(
            arrive(&f, &path),
            Intake::Held {
                kind: HeldKind::Unsafe,
                ..
            }
        ));
        let before = items(&f.roots).0[0].reason.clone();
        let file = File::open(&path).unwrap();
        let mut capped = found(&file, &path, false);
        capped.held = Some(HeldKind::Burst);
        assert!(matches!(
            intake(&f.roots, &capped, NOW),
            Intake::Held { fresh: false, .. }
        ));
        assert_eq!(items(&f.roots).0[0].reason, before);
    }

    #[test]
    fn strays_never_share_a_name_and_keep_their_record() {
        let f = Fixture::new("qstore");
        let root = &f.roots.scan.quarantine;
        let id = id_of(1);
        let qdir = dir_of(root, &id);
        create_dir_mode(&qdir, DIR_MODE).unwrap();
        for body in [b"one", b"two"] {
            std::fs::write(qdir.join(DATA), body).unwrap();
            set_aside(&qdir.join(DATA), &qdir);
        }
        assert!(!qdir.join(DATA).exists());
        assert_eq!(std::fs::read(qdir.join("stray")).unwrap(), b"one");
        assert_eq!(std::fs::read(qdir.join("stray-2")).unwrap(), b"two");
        let mut record = plain_record(RecState::Held);
        record.gone_at = Some("2026-01-01T00:00:00Z".to_owned());
        write_record(root, &id, &record).unwrap();
        sweep(&f.roots, NOW);
        assert!(read_record(root, &id).is_some());
    }

    #[test]
    fn an_old_reason_is_not_shown_once_the_file_is_in_quarantine() {
        let f = Fixture::new("qstore");
        let id = quarantined(&arrive(&f, &download(&f, "a.bin", BODY)));
        set_state(
            &f.roots.scan.quarantine,
            &id,
            RecState::Held,
            Some("move not finished".to_owned()),
        );
        let (shown, _) = items(&f.roots);
        assert_eq!(shown[0].state, QuarantineState::Quarantined);
        assert_eq!(shown[0].reason, None);
    }

    fn plain_record(state: RecState) -> QRecord {
        QRecord {
            from: "/home/u/x".to_owned(),
            from_raw: None,
            size: 1,
            mode: 0o644,
            mtime: 0,
            mtime_nsec: 0,
            sha256: "0".repeat(64),
            signature: SIG.to_owned(),
            how: ScanKind::Arrival,
            at: NOW.to_owned(),
            engine: None,
            state,
            reason: None,
            burst: false,
            gone_at: None,
        }
    }

    #[test]
    fn the_area_keeps_the_newest_records_and_skips_restored_ones() {
        let f = Fixture::new("qstore");
        let root = &f.roots.scan.quarantine;
        let total = MAX_ENTRIES + 4;
        for n in 1..=total {
            let id = id_of(u64::try_from(n).unwrap());
            create_dir_mode(&dir_of(root, &id), DIR_MODE).unwrap();
            let state = if n == total {
                RecState::Restored
            } else {
                RecState::Held
            };
            write_record(root, &id, &plain_record(state)).unwrap();
        }
        let kept = entries(root);
        assert_eq!(kept.len(), MAX_ENTRIES);
        assert_eq!(kept[0].id, "q-000004", "the oldest go first");
        assert_eq!(
            kept.last().unwrap().id,
            id_of(u64::try_from(total - 1).unwrap()),
            "restored is not listed"
        );
    }

    #[test]
    fn a_restored_record_is_dropped_30_days_on() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.exe", BODY);
        let id = quarantined(&arrive(&f, &path));
        assert_eq!(
            act(&f, restore_action(&id, false), false).status,
            ResultStatus::Applied
        );
        let root = &f.roots.scan.quarantine;
        sweep(&f.roots, "2026-12-25T10:00:00Z");
        assert!(read_record(root, &id).unwrap().gone_at.is_some());
        sweep(&f.roots, "2027-01-25T10:00:01Z");
        assert!(!dir_of(root, &id).exists());
    }

    #[test]
    fn a_held_record_whose_file_is_gone_goes_after_30_days() {
        let f = Fixture::new("qstore");
        let path = download(&f, "daemon", BODY);
        let file = File::open(&path).unwrap();
        let Intake::Held { id, .. } = intake(&f.roots, &found(&file, &path, true), NOW) else {
            panic!("not held")
        };
        let root = &f.roots.scan.quarantine;
        sweep(&f.roots, "2026-12-25T10:00:00Z");
        assert!(
            read_record(root, &id).unwrap().gone_at.is_none(),
            "still there"
        );
        std::fs::remove_file(&path).unwrap();
        sweep(&f.roots, "2026-12-25T10:00:00Z");
        assert_eq!(items(&f.roots).0[0].state, QuarantineState::Gone);
        sweep(&f.roots, "2027-01-20T10:00:00Z");
        assert!(read_record(root, &id).is_some());
        sweep(&f.roots, "2027-01-25T10:00:01Z");
        assert!(!dir_of(root, &id).exists());
    }

    #[test]
    fn a_hard_linked_file_keeps_its_mode_and_the_item_says_why() {
        let f = Fixture::new("qstore");
        let path = download(&f, "a.exe", BODY);
        let twin = path.with_file_name("twin.exe");
        std::fs::hard_link(&path, &twin).unwrap();
        let id = quarantined(&arrive(&f, &path));
        assert!(!path.exists());
        assert_eq!(mode(&twin), 0o644, "the other name is not made read-only");
        let (shown, _) = items(&f.roots);
        assert_eq!(
            (
                shown[0].key.as_str(),
                shown[0].state,
                shown[0].reason.as_deref()
            ),
            (id.as_str(), QuarantineState::Quarantined, Some(LINKED))
        );
        std::fs::set_permissions(&twin, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            act(&f, restore_action(&id, false), false).status,
            ResultStatus::Applied
        );
        assert_eq!(mode(&twin), 0o600, "nor changed by the restore");
    }
}
