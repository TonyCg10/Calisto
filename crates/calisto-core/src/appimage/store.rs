//! The `AppImage` store (F5-B 6.4): paths, `state.json`, the `current`/`previous` symlink switch and the
//! journal-side moves of store files and of images to and from the trash.

use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};

use calisto_proto::{JobFailure, Proposal, Reason, Review, Scan, is_valid_profile_name};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use serde::{Deserialize, Serialize};

use super::AppimageTrees;
use crate::fsutil::{create_dir_mode, open_regular, read_capped, write_atomic_mode};
use crate::sha256;

pub const MAX_IMAGE_BYTES: u64 = 2 << 30;
pub const MAX_STATE_BYTES: u64 = 64 * 1024;
/// `state.json`, `key.json`, `key.gpg` and `detected.json`.
pub const MAX_STORE_FILE_BYTES: u64 = 64 * 1024;
pub const ICON_EXTS: [&str; 2] = ["png", "svg"];
const STORE_FILES: [&str; 4] = ["state.json", "key.json", "key.gpg", "detected.json"];
const MAX_INFO_BYTES: usize = 16 * 1024;
const MAX_VERSIONS: usize = 8;
const MAX_PENDING: usize = 64;
const MAX_PROPOSALS: usize = 32;
const MAX_DIR_ENTRIES: usize = 1024;
const PRIVATE_DIR: u32 = 0o700;
const PRIVATE_FILE: u32 = 0o600;

/// One version directory, `v<k>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Version(pub u32);

impl Version {
    #[must_use]
    pub fn dir_name(self) -> String {
        format!("v{}", self.0)
    }

    /// `v<k>` in its one spelling, `k` from 1.
    #[must_use]
    pub fn parse(name: &str) -> Option<Version> {
        let version = Version(name.strip_prefix('v')?.parse().ok()?);
        (version.0 > 0 && version.dir_name() == name).then_some(version)
    }
}

/// The store under one `$XDG_DATA_HOME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    store: PathBuf,
}

impl Layout {
    #[must_use]
    pub fn new(data_home: &Path) -> Layout {
        Layout {
            store: crate::profile::appimage_store(data_home),
        }
    }

    #[must_use]
    pub fn store(&self) -> &Path {
        &self.store
    }

    /// The paths of one `AppImage`; `None` when `name` is not a profile name.
    #[must_use]
    pub fn app(&self, name: &str) -> Option<App> {
        is_valid_profile_name(name).then(|| App {
            name: name.to_owned(),
            dir: self.store.join(name),
        })
    }
}

/// `<data>/calisto/appimages/<name>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    name: String,
    dir: PathBuf,
}

impl App {
    /// The app a journal record names by its directory; anything else than a store directory is `None`.
    #[must_use]
    pub fn from_dir(dir: &Path) -> Option<App> {
        let plain = dir.is_absolute()
            && dir
                .components()
                .all(|c| !matches!(c, Component::ParentDir | Component::CurDir));
        let store = dir.parent()?;
        let name = dir.file_name()?.to_str()?;
        (plain && store.ends_with("calisto/appimages") && is_valid_profile_name(name)).then(|| {
            App {
                name: name.to_owned(),
                dir: dir.to_owned(),
            }
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    #[must_use]
    pub fn version_dir(&self, version: Version) -> PathBuf {
        self.dir.join(version.dir_name())
    }
    #[must_use]
    pub fn file(&self, version: Version) -> PathBuf {
        self.version_dir(version).join("file.AppImage")
    }
    #[must_use]
    pub fn tree(&self, version: Version) -> PathBuf {
        self.version_dir(version).join("tree")
    }
    #[must_use]
    pub fn current(&self) -> PathBuf {
        self.dir.join("current")
    }
    #[must_use]
    pub fn previous(&self) -> PathBuf {
        self.dir.join("previous")
    }
    #[must_use]
    pub fn pending(&self) -> PathBuf {
        self.dir.join("pending.AppImage")
    }
    #[must_use]
    pub fn key_json(&self) -> PathBuf {
        self.dir.join("key.json")
    }
    #[must_use]
    pub fn key_gpg(&self) -> PathBuf {
        self.dir.join("key.gpg")
    }
    /// The link the menu entry names; it points into the current version.
    #[must_use]
    pub fn icon(&self, ext: &str) -> PathBuf {
        self.dir.join(format!("icon.{ext}"))
    }
    #[must_use]
    pub fn state_json(&self) -> PathBuf {
        self.dir.join("state.json")
    }
    #[must_use]
    pub fn detected_json(&self) -> PathBuf {
        self.dir.join("detected.json")
    }

    /// The `v<k>` directories present, ascending. A missing store directory has none.
    ///
    /// # Errors
    /// The directory cannot be read.
    pub fn versions_on_disk(&self) -> io::Result<Vec<Version>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut found: Vec<Version> = entries
            .flatten()
            .take(MAX_DIR_ENTRIES)
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|e| Version::parse(e.file_name().to_str()?))
            .collect();
        found.sort_unstable();
        Ok(found)
    }

    /// The directory a new image is extracted into: one past the highest on disk.
    ///
    /// # Errors
    /// The directory cannot be read, or the numbers are used up.
    pub fn next_version(&self) -> io::Result<Version> {
        let last = self.versions_on_disk()?.last().map_or(0, |v| v.0);
        last.checked_add(1)
            .map(Version)
            .ok_or_else(|| io::Error::other("no version number left"))
    }

    /// Where `current` and `previous` point now.
    ///
    /// # Errors
    /// Either is something else than a link to a `v<k>` of this directory.
    pub fn links(&self) -> io::Result<Links> {
        Ok(Links {
            current: read_version_link(&self.current())?,
            previous: read_version_link(&self.previous())?,
        })
    }
}

/// What `current` and `previous` point to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Links {
    pub current: Option<Version>,
    pub previous: Option<Version>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch {
    pub before: Links,
    pub after: Links,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

fn read_version_link(path: &Path) -> io::Result<Option<Version>> {
    match std::fs::read_link(path) {
        Ok(target) => target
            .to_str()
            .and_then(Version::parse)
            .map(Some)
            .ok_or_else(|| invalid("a store link points elsewhere")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Removes `path` when it is a link; a missing path is fine, anything else is left and is an error.
fn remove_link(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::remove_file(path),
        Ok(_) => Err(invalid("not a link")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// A new link beside `path`, renamed over it, so a launch never finds it missing.
fn point(path: &Path, target: &str) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| invalid("no file name"))?;
    let temporary = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    std::os::unix::fs::symlink(target, &temporary)?;
    std::fs::rename(&temporary, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}

/// Makes the links exactly `links`, and `icon.<ext>` follow the current version.
pub(crate) fn set_links(app: &App, links: Links) -> io::Result<()> {
    create_dir_mode(&app.dir, PRIVATE_DIR)?;
    for (path, version) in [
        (app.previous(), links.previous),
        (app.current(), links.current),
    ] {
        match version {
            Some(version) => point(&path, &version.dir_name())?,
            None => remove_link(&path)?,
        }
    }
    for ext in ICON_EXTS {
        let name = format!("icon.{ext}");
        let held = links
            .current
            .is_some_and(|v| app.version_dir(v).join(&name).is_file());
        if held {
            point(&app.icon(ext), &format!("current/{name}"))?;
        } else {
            remove_link(&app.icon(ext))?;
        }
    }
    Ok(())
}

/// `current` becomes `to`, and what was current becomes `previous`.
///
/// # Errors
/// A link cannot be read or written.
pub fn switch(app: &App, to: Version) -> io::Result<Switch> {
    let before = app.links()?;
    let after = Links {
        current: Some(to),
        previous: if before.current == Some(to) {
            before.previous
        } else {
            before.current
        },
    };
    set_links(app, after)?;
    Ok(Switch { before, after })
}

/// Puts the links back as `switch` found them.
///
/// # Errors
/// A link cannot be written.
pub fn undo_switch(app: &App, done: &Switch) -> io::Result<()> {
    set_links(app, done.before)
}

/// The links a record's side leads to. `dropped` is the version the change deleted (N7): once its file
/// is gone, no link to it comes back.
pub(crate) fn reachable(app: &App, links: Links, dropped: Option<Version>) -> Links {
    Links {
        current: links.current,
        previous: links
            .previous
            .filter(|v| dropped != Some(*v) || is_file(&app.file(*v))),
    }
}

pub(crate) fn switch_matches(
    dir: &Path,
    links: Links,
    dropped: Option<Version>,
) -> Result<bool, Reason> {
    let app = App::from_dir(dir).ok_or(Reason::InvalidTarget)?;
    match app.links() {
        Ok(now) => Ok(now == reachable(&app, links, dropped)),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Ok(false),
        // `read_link` on something that is not a link.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(false),
        Err(_) => Err(Reason::Io),
    }
}

/// Points the links, extracting the current version's tree first when it is not there.
pub(crate) fn apply_switch(
    dir: &Path,
    links: Links,
    dropped: Option<Version>,
    trees: Option<&dyn AppimageTrees>,
) -> Result<(), Reason> {
    let app = App::from_dir(dir).ok_or(Reason::InvalidTarget)?;
    let links = reachable(&app, links, dropped);
    if let Some(version) = links.current {
        if !is_file(&app.file(version)) {
            return Err(Reason::ChangedSince);
        }
        if !app.tree(version).is_dir() {
            trees
                .ok_or(Reason::InvalidTarget)?
                .build(&app.version_dir(version))?;
            if !app.tree(version).is_dir() {
                return Err(Reason::Io);
            }
        }
    }
    set_links(&app, links).map_err(|_| Reason::Io)
}

/// One version as `state.json` lists it. The links, not this list, say what is installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredVersion {
    pub k: Version,
    pub version: Option<String>,
    pub file_bytes: u64,
    pub tree_bytes: u64,
    pub sha256: String,
    pub installed_at: String,
}

/// The last update check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub at: String,
    pub available: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// 1.
    pub format: u32,
    pub name: String,
    /// The entry's `Name`.
    pub display: String,
    /// The image's desktop entry file name; an update must carry the same one.
    pub entry: String,
    pub versions: Vec<StoredVersion>,
    /// `.upd_info`, as the current image carries it.
    pub update_line: Option<String>,
    pub electron: bool,
    /// The current image needs X11. Absent when it does not: a Calisto before 0.12 refuses the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub x11: bool,
    pub proposals: Vec<Proposal>,
    pub last_check: Option<Check>,
    pub last_scan: Scan,
    /// Set while `pending.AppImage` waits for the person.
    pub review: Option<Review>,
    /// Versions whose tree (or directory) waits for the last instance to exit.
    pub cleanup_pending: Vec<Version>,
    pub last_failure: Option<JobFailure>,
}

impl State {
    fn fits(&self) -> bool {
        self.format == 1
            && is_valid_profile_name(&self.name)
            && self.versions.len() <= MAX_VERSIONS
            && self.cleanup_pending.len() <= MAX_PENDING
            && self.proposals.len() <= MAX_PROPOSALS
    }

    /// `None` for anything but a format 1 state within its bounds.
    #[must_use]
    pub fn parse(text: &str) -> Option<State> {
        if text.len() as u64 > MAX_STATE_BYTES {
            return None;
        }
        serde_json::from_str::<State>(text).ok().filter(State::fits)
    }

    /// `None` when it would not parse back (over a bound).
    #[must_use]
    pub fn render(&self) -> Option<String> {
        let text = serde_json::to_string(self).ok()?;
        (self.fits() && text.len() as u64 <= MAX_STATE_BYTES).then_some(text)
    }

    #[must_use]
    pub fn version(&self, k: Version) -> Option<&StoredVersion> {
        self.versions.iter().find(|v| v.k == k)
    }

    /// The same application holding the same images. Checks, scans and pending work may differ.
    fn same_install(&self, other: &State) -> bool {
        let images = |s: &State| {
            let mut list: Vec<(Version, String)> =
                s.versions.iter().map(|v| (v.k, v.sha256.clone())).collect();
            list.sort();
            list
        };
        self.name == other.name && self.entry == other.entry && images(self) == images(other)
    }
}

/// `None` without a `state.json`.
///
/// # Errors
/// It cannot be read, or it is not a valid state.
pub fn read_state(app: &App) -> io::Result<Option<State>> {
    let bytes = match read_capped(&app.state_json(), MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(State::parse)
        .map(Some)
        .ok_or_else(|| invalid("state.json is not a valid state"))
}

/// Writes `state.json` (0600) outside the journal: checks, scan results, a pending review.
///
/// # Errors
/// The state is over a bound, or cannot be written.
pub fn write_state(app: &App, state: &State) -> io::Result<()> {
    let text = state
        .render()
        .ok_or_else(|| invalid("state over a bound"))?;
    create_dir_mode(&app.dir, PRIVATE_DIR)?;
    write_atomic_mode(&app.state_json(), text.as_bytes(), PRIVATE_FILE)
}

fn bytes_of(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect()
}

/// A store file's content as the journal keeps it: text, or hex for a binary one. `None` is absent.
pub(crate) fn read_store_file(path: &Path, hex: bool) -> io::Result<Option<String>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => return Err(invalid("not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    let bytes = read_capped(path, MAX_STORE_FILE_BYTES)?;
    if hex {
        Ok(Some(crate::sha256::encode_hex(&bytes)))
    } else {
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| invalid("not text"))
    }
}

pub(crate) fn encode_key(bytes: &[u8]) -> String {
    crate::sha256::encode_hex(bytes)
}

/// Does the file still stand where the record left it? Keys are compared byte for byte. `state.json` is
/// compared by the images it lists, because checks and scans rewrite the rest. `detected.json` belongs to
/// the version the links name, so the links are its guard.
pub(crate) fn store_file_matches(
    path: &Path,
    hex: bool,
    want: Option<&String>,
) -> Result<bool, Reason> {
    let name = path.file_name().and_then(|n| n.to_str());
    if name == Some("detected.json") {
        return Ok(true);
    }
    let current = match read_store_file(path, hex) {
        Ok(current) => current,
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(false),
        Err(_) => return Err(Reason::Io),
    };
    if name != Some("state.json") {
        return Ok(current.as_ref() == want);
    }
    Ok(match (current.as_deref(), want) {
        (None, None) => true,
        (Some(current), Some(want)) => State::parse(current)
            .zip(State::parse(want))
            .is_some_and(|(a, b)| a.same_install(&b)),
        _ => false,
    })
}

pub(crate) fn apply_store_file(path: &Path, hex: bool, text: Option<&str>) -> Result<(), Reason> {
    let Some(text) = text else {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Reason::Io),
            _ => Ok(()),
        };
    };
    let bytes = if hex {
        bytes_of(text).ok_or(Reason::InvalidTarget)?
    } else {
        text.as_bytes().to_vec()
    };
    if let Some(dir) = path.parent() {
        create_dir_mode(dir, PRIVATE_DIR).map_err(|_| Reason::Io)?;
    }
    write_atomic_mode(path, &bytes, PRIVATE_FILE).map_err(|_| Reason::Io)
}

pub(crate) fn store_file_is_sane(path: &Path, texts: [Option<&String>; 2]) -> bool {
    let placed = path.parent().and_then(App::from_dir).is_some()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| STORE_FILES.contains(&n));
    // Twice the cap: a binary file travels as hex.
    placed
        && texts
            .iter()
            .all(|t| t.is_none_or(|t| t.len() as u64 <= 2 * MAX_STORE_FILE_BYTES))
}

/// `$XDG_DATA_HOME/Trash`.
#[must_use]
pub fn trash_dir(data_home: &Path) -> PathBuf {
    data_home.join("Trash")
}

/// `<trash>/info/<name>.trashinfo` of `<trash>/files/<name>`.
fn info_of(trashed_as: &Path) -> Option<PathBuf> {
    let name = trashed_as.file_name()?.to_str()?;
    Some(
        trashed_as
            .parent()?
            .parent()?
            .join("info")
            .join(format!("{name}.trashinfo")),
    )
}

fn is_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Is the image where `in_trash` says? In the trash it needs both its file, unchanged, and its `.trashinfo`.
pub(crate) fn trash_matches(path: &Path, trashed_as: &Path, sha256: &str, in_trash: bool) -> bool {
    if !in_trash {
        return is_file(path) && !exists(trashed_as);
    }
    let hashed = || {
        open_regular(trashed_as)
            .and_then(|file| sha256::hash_file(&file, MAX_IMAGE_BYTES))
            .is_ok_and(|(digest, _)| digest == sha256)
    };
    !exists(path)
        && is_file(trashed_as)
        && info_of(trashed_as).is_some_and(|i| is_file(&i))
        && hashed()
}

fn rename_new(from: &Path, to: &Path) -> Result<(), Reason> {
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(|e| {
        if e == rustix::io::Errno::EXIST || e == rustix::io::Errno::NOENT {
            Reason::ChangedSince
        } else {
            Reason::Io
        }
    })
}

/// Moves the image to the trash (freedesktop trash spec: the info file first, never over another one) or
/// back. Already there is done.
pub(crate) fn apply_trash(
    path: &Path,
    trashed_as: &Path,
    info: &str,
    to_trash: bool,
) -> Result<(), Reason> {
    let info_file = info_of(trashed_as).ok_or(Reason::InvalidTarget)?;
    if !to_trash {
        if exists(path) {
            return Ok(());
        }
        if let Some(dir) = path.parent() {
            create_dir_mode(dir, PRIVATE_DIR).map_err(|_| Reason::Io)?;
        }
        rename_new(trashed_as, path)?;
        let _ = std::fs::remove_file(info_file);
        return Ok(());
    }
    if !exists(path) && is_file(trashed_as) {
        return Ok(());
    }
    if !is_file(path) {
        return Err(Reason::ChangedSince);
    }
    for dir in [trashed_as.parent(), info_file.parent()]
        .into_iter()
        .flatten()
    {
        create_dir_mode(dir, PRIVATE_DIR).map_err(|_| Reason::Io)?;
    }
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE)
            .open(&info_file)
            .map_err(|_| Reason::Io)?
    };
    file.write_all(info.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| Reason::Io)
        .and_then(|()| rename_new(path, trashed_as))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&info_file);
        })
}

/// A record names only a store image and a place in the trash of the same data directory.
pub(crate) fn trash_is_sane(path: &Path, trashed_as: &Path, info: &str, sha256: &str) -> bool {
    let version_dir = path.parent();
    let app = version_dir.and_then(Path::parent).and_then(App::from_dir);
    let placed = path.file_name().is_some_and(|n| n == "file.AppImage")
        && version_dir
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .and_then(Version::parse)
            .is_some();
    let data_home = app
        .as_ref()
        .and_then(|a| a.dir().parent()?.parent()?.parent());
    let trashed = data_home.is_some_and(|data| {
        trashed_as
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                !n.starts_with('.') && trashed_as == trash_dir(data).join("files").join(n)
            })
    });
    placed
        && trashed
        && info.len() <= MAX_INFO_BYTES
        && sha256.len() == 64
        && sha256.bytes().all(|b| b.is_ascii_hexdigit())
}
