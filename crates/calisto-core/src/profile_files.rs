//! File side of the profile and panic actions: the planner trait the session implements, the batch overlay
//! and the apply, match and sanity rules of the file effects the journal keeps.

use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};

use calisto_proto::{Action, Effect, Reason, ResultStatus, is_valid_profile_name};
use serde::{Deserialize, Serialize};

use crate::actions::{JEffect, read_override};
use crate::fsutil::{create_dir_mode, read_capped, write_atomic_mode};
use crate::panic as panic_flag;
use crate::sha256;

const MAX_TEXT_BYTES: usize = 64 * 1024;
const MAX_RECORD_BYTES: u64 = 256 * 1024;
const PRIVATE_FILE: u32 = 0o600;
const PRIVATE_DIR: u32 = 0o700;
const ENTRY_FILE: u32 = 0o644;
const ENTRY_DIR: u32 = 0o755;
const MAX_NAME_BYTES: usize = 255;

/// What a file is, which decides its mode, its directory and what else its write keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "what", rename_all = "snake_case")]
pub enum FileKind {
    /// `<config>/calisto/profiles/<name>.toml`; `record` is the `profiles.json` that keeps the hash of the last write.
    Profile { name: String, record: PathBuf },
    /// A launcher file in `<data>/applications`.
    Entry,
    /// The person's own entry kept in `<state>/calisto/prior/<id>.desktop` while a profile hides it.
    Prior,
}

/// A refusal or failure of the planner. `naming` is what the result carries so a client can tell which file
/// stopped the change (the effect holds the path, what it holds now as `before` and what Calisto wrote as `after`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanFail {
    pub status: ResultStatus,
    pub reason: Reason,
    pub naming: Vec<Effect>,
}

impl PlanFail {
    #[must_use]
    pub fn refused(reason: Reason) -> PlanFail {
        PlanFail {
            status: ResultStatus::Refused,
            reason,
            naming: Vec::new(),
        }
    }

    #[must_use]
    pub fn failed(reason: Reason) -> PlanFail {
        PlanFail {
            status: ResultStatus::Failed,
            reason,
            naming: Vec::new(),
        }
    }
}

impl From<(ResultStatus, Reason)> for PlanFail {
    fn from((status, reason): (ResultStatus, Reason)) -> PlanFail {
        PlanFail {
            status,
            reason,
            naming: Vec::new(),
        }
    }
}

/// Plans the v8 profile and panic actions. Only the session service has one; a service without it refuses them.
pub trait ProfilePlanner {
    /// Reads and writes through `files`, so the actions of one batch see each other's changes.
    ///
    /// # Errors
    /// A refusal or failure, with the files it names.
    fn plan(&self, action: &Action, files: &mut Overlay) -> Result<(), PlanFail>;
}

enum Slot {
    File {
        kind: FileKind,
        path: PathBuf,
        original: Option<String>,
        mode: Option<u32>,
        current: Option<String>,
    },
    Home {
        path: PathBuf,
        before: bool,
        after: bool,
    },
    Panic {
        path: PathBuf,
        before: bool,
        after: bool,
    },
}

/// The files a batch of profile actions touches, as the batch has left them so far.
#[derive(Default)]
pub struct Overlay {
    slots: Vec<Slot>,
}

type Fail = (ResultStatus, Reason);

impl Overlay {
    fn file_slot(&mut self, path: &Path) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| matches!(s, Slot::File { path: p, .. } if p == path))
    }

    /// The file's text now: this batch's version, or the disk's. `None` is absent.
    ///
    /// # Errors
    /// The file is not a regular UTF-8 file under 64 KiB.
    pub fn read(&self, path: &Path) -> Result<Option<String>, Fail> {
        for slot in &self.slots {
            if let Slot::File {
                path: p, current, ..
            } = slot
                && p == path
            {
                return Ok(current.clone());
            }
        }
        read_override(path)
    }

    /// Sets the file's text (`None` removes it).
    ///
    /// # Errors
    /// The file on disk cannot be read, or the text is over 64 KiB.
    pub fn write(&mut self, kind: FileKind, path: &Path, text: Option<String>) -> Result<(), Fail> {
        if text.as_ref().is_some_and(|t| t.len() > MAX_TEXT_BYTES) {
            return Err((ResultStatus::Refused, Reason::TooLarge));
        }
        if let Some(index) = self.file_slot(path) {
            if let Slot::File { current, .. } = &mut self.slots[index] {
                *current = text;
            }
            return Ok(());
        }
        let original = read_override(path)?;
        let mode = std::fs::symlink_metadata(path).ok().map(|meta| {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        });
        self.slots.push(Slot::File {
            kind,
            path: path.to_owned(),
            original,
            mode,
            current: text,
        });
        Ok(())
    }

    /// The home directory is or is not there after the batch.
    pub fn home(&mut self, path: &Path, present: bool) {
        for slot in &mut self.slots {
            if let Slot::Home { path: p, after, .. } = slot
                && p == path
            {
                *after = present;
                return;
            }
        }
        self.slots.push(Slot::Home {
            path: path.to_owned(),
            before: path.is_dir(),
            after: present,
        });
    }

    /// The panic flag is set or lifted after the batch.
    pub fn panic(&mut self, path: &Path, on: bool) {
        for slot in &mut self.slots {
            if let Slot::Panic { path: p, after, .. } = slot
                && p == path
            {
                *after = on;
                return;
            }
        }
        self.slots.push(Slot::Panic {
            path: path.to_owned(),
            before: panic_flag::present(path),
            after: on,
        });
    }

    /// The flag as the batch has left it.
    #[must_use]
    pub fn panic_is_on(&self, path: &Path) -> bool {
        for slot in &self.slots {
            if let Slot::Panic { path: p, after, .. } = slot
                && p == path
            {
                return *after;
            }
        }
        panic_flag::present(path)
    }

    /// The effects of what changed, in the order the batch first touched each target.
    pub(crate) fn into_effects(self) -> Vec<JEffect> {
        self.slots
            .into_iter()
            .filter_map(|slot| match slot {
                Slot::File {
                    kind,
                    path,
                    original,
                    mode,
                    current,
                } => (original != current).then_some(JEffect::File {
                    kind,
                    path,
                    before: original,
                    after: current,
                    before_mode: mode,
                    after_mode: None,
                }),
                Slot::Home {
                    path,
                    before,
                    after,
                } => (before != after).then_some(JEffect::Home {
                    path,
                    before,
                    after,
                }),
                Slot::Panic {
                    path,
                    before,
                    after,
                } => (before != after).then_some(JEffect::Panic {
                    path,
                    before,
                    after,
                }),
            })
            .collect()
    }
}

/// The effects a client sees; the prior copy is bookkeeping and shows none.
pub(crate) fn wire_file(
    kind: &FileKind,
    path: &Path,
    before: Option<&String>,
    after: Option<&String>,
) -> Vec<Effect> {
    let path_text = path.to_string_lossy().into_owned();
    match kind {
        FileKind::Profile { name, .. } => vec![Effect::Profile {
            name: name.clone(),
            path: path_text,
            before: before.cloned(),
            after: after.cloned(),
        }],
        FileKind::Entry => vec![Effect::DesktopEntry {
            path: path_text,
            before: before.cloned(),
            after: after.cloned(),
        }],
        FileKind::Prior => Vec::new(),
    }
}

/// `profiles.json`: profile name to the SHA-256 of the text Calisto last wrote. Missing or broken reads as empty.
#[must_use]
pub fn recorded_hashes(record: &Path) -> BTreeMap<String, String> {
    read_capped(record, MAX_RECORD_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// `profiles-created.json`, beside `profiles.json`: when Calisto first wrote each profile, Unix seconds. An
/// edit changes the file's time, not this; a profile written before 0.10.2 has none.
#[must_use]
pub fn created_record(record: &Path) -> PathBuf {
    record.with_file_name("profiles-created.json")
}

/// When Calisto created `name`, if it knows.
#[must_use]
pub fn created_at(record: &Path, name: &str) -> Option<u64> {
    created_times(&created_record(record)).get(name).copied()
}

fn created_times(path: &Path) -> BTreeMap<String, u64> {
    read_capped(path, MAX_RECORD_BYTES)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Best effort: a lost creation time only drops «creado» from `perfil ver`.
fn update_created(record: &Path, name: &str, present: bool) {
    let path = created_record(record);
    let mut map = created_times(&path);
    let changed = if present {
        if map.contains_key(name) {
            false
        } else {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            map.insert(name.to_owned(), now);
            true
        }
    } else {
        map.remove(name).is_some()
    };
    if changed && let Ok(bytes) = serde_json::to_vec(&map) {
        let _ = write_atomic_mode(&path, &bytes, PRIVATE_FILE);
    }
}

fn update_record(record: &Path, name: &str, text: Option<&str>) -> Result<(), Reason> {
    let mut map = recorded_hashes(record);
    match text {
        Some(text) => {
            map.insert(name.to_owned(), sha256::hex(text.as_bytes()));
        }
        None => {
            map.remove(name);
        }
    }
    let bytes = serde_json::to_vec(&map).map_err(|_| Reason::Io)?;
    if let Some(dir) = record.parent() {
        create_dir_mode(dir, PRIVATE_DIR).map_err(|_| Reason::Io)?;
    }
    write_atomic_mode(record, &bytes, PRIVATE_FILE).map_err(|_| Reason::Io)?;
    update_created(record, name, text.is_some());
    Ok(())
}

/// Writes or removes one file as `side` of an effect says. `mode` is the mode the side holds, if the record kept one.
pub(crate) fn apply_file(
    kind: &FileKind,
    path: &Path,
    text: Option<&str>,
    mode: Option<u32>,
) -> Result<(), Reason> {
    let (dir_mode, file_mode) = match kind {
        FileKind::Entry => (ENTRY_DIR, mode.unwrap_or(ENTRY_FILE)),
        FileKind::Profile { .. } | FileKind::Prior => (PRIVATE_DIR, PRIVATE_FILE),
    };
    match text {
        Some(text) => {
            if let Some(dir) = path.parent() {
                create_dir_mode(dir, dir_mode).map_err(|_| Reason::Io)?;
            }
            write_atomic_mode(path, text.as_bytes(), file_mode).map_err(|_| Reason::Io)?;
        }
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(Reason::Io),
            _ => {}
        },
    }
    if let FileKind::Profile { name, record } = kind {
        update_record(record, name, text)?;
    }
    Ok(())
}

/// Does the file hold exactly `want`? A link, a directory or an unreadable file holds nothing that matches.
pub(crate) fn file_matches(path: &Path, want: Option<&String>) -> Result<bool, Reason> {
    match read_override(path) {
        Ok(current) => Ok(current.as_ref() == want),
        Err((ResultStatus::Refused, _)) => Ok(false),
        Err((_, reason)) => Err(reason),
    }
}

pub(crate) fn apply_home(path: &Path, present: bool) -> Result<(), Reason> {
    if present {
        return create_dir_mode(path, PRIVATE_DIR).map_err(|_| Reason::Io);
    }
    // A home that holds files stays: removing it would delete what the application made.
    match std::fs::remove_dir(path) {
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Err(Reason::Io)
        }
        _ => Ok(()),
    }
}

pub(crate) fn apply_panic(path: &Path, on: bool) -> Result<(), Reason> {
    panic_flag::write_flag(path, on).map_err(|_| Reason::Io)
}

fn plain_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
}

fn name_of(path: &Path) -> Option<&str> {
    path.file_name().and_then(|n| n.to_str())
}

/// `.../<grand>/<parent>/<file>`
fn under(path: &Path, parent: &str, grand: &str) -> bool {
    let dir = path.parent();
    dir.and_then(name_of) == Some(parent)
        && dir.and_then(Path::parent).and_then(name_of) == Some(grand)
}

fn desktop_name(path: &Path) -> bool {
    name_of(path).is_some_and(|n| {
        n.len() <= MAX_NAME_BYTES
            && n.ends_with(".desktop")
            && !n.starts_with('.')
            && !n.chars().any(char::is_control)
    })
}

/// A record read back from disk names only places the service would write.
pub(crate) fn file_is_sane(
    kind: &FileKind,
    path: &Path,
    before: Option<&String>,
    after: Option<&String>,
) -> bool {
    let sized = [before, after]
        .iter()
        .all(|t| t.is_none_or(|t| t.len() <= MAX_TEXT_BYTES));
    let placed = plain_absolute(path)
        && match kind {
            FileKind::Profile { name, record } => {
                is_valid_profile_name(name)
                    && name_of(path) == Some(format!("{name}.toml").as_str())
                    && under(path, "profiles", "calisto")
                    && plain_absolute(record)
                    && name_of(record) == Some("profiles.json")
                    && record.parent().and_then(name_of) == Some("calisto")
            }
            FileKind::Entry => {
                desktop_name(path) && path.parent().and_then(name_of) == Some("applications")
            }
            FileKind::Prior => desktop_name(path) && under(path, "prior", "calisto"),
        };
    sized && placed
}

pub(crate) fn home_is_sane(path: &Path) -> bool {
    plain_absolute(path)
        && under(path, "homes", "calisto")
        && name_of(path)
            .and_then(|n| n.strip_prefix(crate::profile::ID_PREFIX))
            .is_some_and(is_valid_profile_name)
}

pub(crate) fn panic_is_sane(path: &Path) -> bool {
    plain_absolute(path)
        && name_of(path) == Some("panic")
        && path.parent().and_then(name_of) == Some("calisto")
}

#[cfg(test)]
mod created_tests {
    use super::*;

    #[test]
    fn the_creation_time_survives_edits_and_goes_with_the_profile() {
        let dir = std::env::temp_dir().join(format!("calisto-created-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let record = dir.join("state/profiles.json");
        let kind = FileKind::Profile {
            name: "mpv".into(),
            record: record.clone(),
        };
        let path = dir.join("mpv.toml");
        apply_file(&kind, &path, Some("a"), None).expect("create");
        let first = created_at(&record, "mpv").expect("recorded");
        std::fs::write(
            created_record(&record),
            format!("{{\"mpv\":{}}}", first - 600),
        )
        .expect("older");
        apply_file(&kind, &path, Some("b"), None).expect("edit");
        assert_eq!(created_at(&record, "mpv"), Some(first - 600));
        apply_file(&kind, &path, None, None).expect("remove");
        assert_eq!(created_at(&record, "mpv"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
