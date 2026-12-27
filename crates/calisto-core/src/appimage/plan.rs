//! `AppImage` install, update, rollback, remove and key plans: facts in, journalled file operations out, and
//! their commit and the journal's undo checks.

use std::collections::BTreeSet;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use calisto_proto::{
    Action, ActionResult, Effect, Grants, Proposal, Reason, ResultStatus, Review, Scan,
    is_valid_profile_name,
};

use super::AppimageTrees;
use super::sig::{Decision, Pin, SigFacts, decide};
use super::store::{
    App, ICON_EXTS, Layout, Links, MAX_STORE_FILE_BYTES, State, StoredVersion, Version, encode_key,
    read_state, read_store_file, trash_dir, write_state,
};
use crate::actions::{JEffect, PortalStore, Roots, Side, matches};
use crate::fsutil::read_text_capped;
use crate::journal::{self, Record};
use crate::profile::{
    AppimageTable, EntryError, ExecError, MAX_ENTRY_BYTES, MAX_PROFILE_BYTES, Offered, Profile,
    appimage_entry, appimage_tree, default_profile, id_of, name_of_entry, parse, render,
};
use crate::profile_files::FileKind;
use crate::time::rfc3339;

const MAX_ARGS: usize = 63;
const MAX_ARG_BYTES: usize = 4096;
const MAX_VERSION_BYTES: usize = 128;
const MAX_DISPLAY_BYTES: usize = 512;
const MAX_UPDATE_LINE_BYTES: usize = 1024;
const MAX_PROPOSALS: usize = 32;
const SUFFIX: &str = "-appimage";
/// A switch that turns a Chromium sandbox off, with or without a value: `--no-sandbox`, `--no-sandbox=1`,
/// `--disable-gpu-sandbox`, `--disable-setuid-sandbox`. The sandbox works on the host; inside the box the
/// launcher adds its own switches back (N12).
#[must_use]
pub fn turns_sandbox_off(arg: &str) -> bool {
    let switch = arg.split_once('=').map_or(arg, |(name, _)| name);
    switch == "--no-sandbox" || (switch.starts_with("--disable-") && switch.ends_with("-sandbox"))
}

/// The base directories every path of a plan derives from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    pub data_home: PathBuf,
    pub config_home: PathBuf,
    pub state_home: PathBuf,
}

impl Places {
    #[must_use]
    pub fn layout(&self) -> Layout {
        Layout::new(&self.data_home)
    }
    #[must_use]
    pub fn profile(&self, name: &str) -> PathBuf {
        self.config_home
            .join("calisto/profiles")
            .join(format!("{name}.toml"))
    }
    /// `profiles.json`, the hashes of the profiles Calisto wrote.
    #[must_use]
    pub fn record(&self) -> PathBuf {
        self.state_home.join("calisto/profiles.json")
    }
    #[must_use]
    pub fn entry(&self, name: &str) -> PathBuf {
        self.data_home
            .join("applications")
            .join(format!("{}.desktop", id_of(name)))
    }
    #[must_use]
    pub fn home(&self, name: &str) -> PathBuf {
        self.data_home.join("calisto/homes").join(id_of(name))
    }
}

/// Why nothing is planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    Refused(Reason),
    /// The signature needs the person: keep the file as `pending.AppImage` and this in `state.json`.
    Review(Box<Review>),
}

impl Stop {
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Stop::Refused(reason) => *reason,
            Stop::Review(_) => Reason::ReviewNeeded,
        }
    }
}

impl From<Reason> for Stop {
    fn from(reason: Reason) -> Stop {
        Stop::Refused(reason)
    }
}

/// Who holds a profile name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// A profile that is not an `AppImage`'s.
    Other,
    Appimage,
}

/// Reads who holds `name`: the profile file's kind, else an installed store directory.
#[must_use]
pub fn taken(places: &Places, name: &str) -> Option<Taken> {
    let path = places.profile(name);
    if path.symlink_metadata().is_ok() {
        let appimage = read_text_capped(&path, MAX_PROFILE_BYTES)
            .and_then(|text| parse(&text).ok())
            .is_some_and(|p| p.appimage.is_some());
        return Some(if appimage {
            Taken::Appimage
        } else {
            Taken::Other
        });
    }
    let installed = places
        .layout()
        .app(name)
        .is_some_and(|app| app.state_json().is_file());
    installed.then_some(Taken::Appimage)
}

/// The name of a new `AppImage` (5.4, N8): from its entry file, with `-appimage` when another kind of
/// profile has it.
///
/// # Errors
/// `payload_unsupported` for an entry name that gives none, `exists` when the suffixed one is taken too,
/// `flatpak_id` when the profile id is an installed Flatpak's.
pub fn name_for(
    entry_file: &str,
    taken: impl Fn(&str) -> Option<Taken>,
    flatpak_ids: &BTreeSet<String>,
) -> Result<String, Stop> {
    let mut name = name_of_entry(entry_file).ok_or(Reason::PayloadUnsupported)?;
    if taken(&name) == Some(Taken::Other) {
        name.truncate(63 - SUFFIX.len());
        name = format!("{}{SUFFIX}", name.trim_end_matches('-'));
        if taken(&name) == Some(Taken::Other) {
            return Err(Reason::Exists.into());
        }
    }
    if flatpak_ids.contains(&id_of(&name)) {
        return Err(Reason::FlatpakId.into());
    }
    Ok(name)
}

/// What the reader, `gpgv` and the scanner found in one image, already extracted into `v<slot>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub slot: Version,
    /// The image's desktop entry file name.
    pub entry_file: String,
    /// That entry's text.
    pub entry: String,
    /// Its `Name`.
    pub display: String,
    pub version: Option<String>,
    pub sha256: String,
    pub file_bytes: u64,
    pub tree_bytes: u64,
    pub signature: SigFacts,
    /// The exported public key of a signed image, as `gpgv --keyring` takes it.
    pub key: Option<Vec<u8>>,
    pub electron: bool,
    /// It needs X11.
    pub x11: bool,
    /// The entry's program as a path inside the tree, `AppRun` or deeper.
    pub program: String,
    /// The entry's arguments, without field codes.
    pub args: Vec<String>,
    pub update_line: Option<String>,
    pub proposals: Vec<Proposal>,
    /// `png` or `svg`, when `v<slot>/icon.<ext>` was written.
    pub icon_ext: Option<String>,
    pub scan: Scan,
}

impl Image {
    fn check(&self) -> Result<(), Stop> {
        let plain =
            |text: &str, cap: usize| text.len() <= cap && !text.chars().any(char::is_control);
        let program = Path::new(&self.program);
        let ok = self.slot.0 > 0
            && self.sha256.len() == 64
            && self.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            && self.entry.len() as u64 <= MAX_ENTRY_BYTES
            && plain(&self.entry_file, 255)
            && plain(&self.display, MAX_DISPLAY_BYTES)
            && self
                .version
                .as_deref()
                .is_none_or(|v| plain(v, MAX_VERSION_BYTES))
            && self
                .update_line
                .as_deref()
                .is_none_or(|v| plain(v, MAX_UPDATE_LINE_BYTES))
            && !self.program.is_empty()
            && plain(&self.program, MAX_ARG_BYTES)
            && program
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
            && self.args.len() <= MAX_ARGS
            && self.args.iter().all(|a| plain(a, MAX_ARG_BYTES))
            && self.proposals.len() <= MAX_PROPOSALS
            && self
                .icon_ext
                .as_deref()
                .is_none_or(|e| ICON_EXTS.contains(&e))
            && self
                .key
                .as_ref()
                .is_none_or(|k| k.len() as u64 <= MAX_STORE_FILE_BYTES);
        if ok {
            Ok(())
        } else {
            Err(Reason::PayloadUnsupported.into())
        }
    }
}

/// An installed `AppImage` as its files stand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub state: State,
    /// `state.json` as written.
    pub state_text: String,
    pub links: Links,
    pub pin: Option<Pin>,
    pub pin_text: Option<String>,
    /// `key.gpg`, hex.
    pub key_hex: Option<String>,
    pub detected: Option<String>,
    pub profile: Option<String>,
    pub entry: Option<String>,
    /// Version directories present.
    pub on_disk: Vec<Version>,
}

impl Installed {
    /// `None` when `name` has no `state.json`.
    ///
    /// # Errors
    /// A file of the store, the profile or the menu entry cannot be read or is not valid.
    pub fn read(places: &Places, name: &str) -> io::Result<Option<Installed>> {
        let Some(app) = places.layout().app(name) else {
            return Ok(None);
        };
        if read_state(&app)?.is_none() {
            return Ok(None);
        }
        let bad = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
        let state_text = read_store_file(&app.state_json(), false)?
            .ok_or_else(|| bad("state.json went away"))?;
        let state = State::parse(&state_text).ok_or_else(|| bad("state.json changed"))?;
        let pin_text = read_store_file(&app.key_json(), false)?;
        let pin = pin_text
            .as_deref()
            .map(|t| serde_json::from_str(t).map_err(|_| bad("key.json is not a pin")))
            .transpose()?;
        let optional = |path: PathBuf, cap: u64| match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => read_text_capped(&path, cap)
                .map(Some)
                .ok_or_else(|| bad("profile or menu entry cannot be read")),
        };
        Ok(Some(Installed {
            state,
            state_text,
            links: app.links()?,
            pin,
            pin_text,
            key_hex: read_store_file(&app.key_gpg(), true)?,
            detected: read_store_file(&app.detected_json(), false)?,
            profile: optional(places.profile(name), MAX_PROFILE_BYTES)?,
            entry: optional(places.entry(name), MAX_ENTRY_BYTES)?,
            on_disk: app.versions_on_disk()?,
        }))
    }
}

/// What a first install would find at the places it writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Leftover {
    pub profile: bool,
    pub entry: bool,
    /// A home kept by an earlier remove is used again.
    pub home: bool,
}

impl Leftover {
    #[must_use]
    pub fn read(places: &Places, name: &str) -> Leftover {
        Leftover {
            profile: places.profile(name).symlink_metadata().is_ok(),
            entry: places.entry(name).symlink_metadata().is_ok(),
            home: places.home(name).is_dir(),
        }
    }
}

/// What every plan needs besides the image and the installed state.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub places: &'a Places,
    pub offered: &'a Offered,
    pub now: SystemTime,
    /// An instance runs: trees in use stay and are listed in `cleanup_pending`.
    pub running: bool,
}

/// One journalled change, whole before and after (`None` = absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOp {
    /// The `current` and `previous` links.
    Switch {
        app: PathBuf,
        before: Links,
        after: Links,
        /// The version directory an install filled.
        created: Option<Version>,
        /// The older `previous` this change deletes; undo does not bring it back.
        dropped: Option<Version>,
        /// Version strings for the effect.
        labels: Vec<(Version, String)>,
    },
    /// `state.json`, `key.json`, `detected.json`, or `key.gpg` as hex.
    Store {
        path: PathBuf,
        hex: bool,
        before: Option<String>,
        after: Option<String>,
    },
    /// An image moved to the trash.
    Trash {
        path: PathBuf,
        trashed_as: PathBuf,
        info: String,
        sha256: String,
    },
    Profile {
        name: String,
        path: PathBuf,
        record: PathBuf,
        before: Option<String>,
        after: Option<String>,
    },
    Entry {
        path: PathBuf,
        before: Option<String>,
        after: Option<String>,
    },
    Home {
        path: PathBuf,
        before: bool,
        after: bool,
    },
}

impl FileOp {
    fn journal(&self) -> JEffect {
        match self.clone() {
            FileOp::Switch {
                app,
                before,
                after,
                created,
                dropped,
                labels,
            } => JEffect::AppimageSwitch {
                app,
                before,
                after,
                created,
                dropped,
                labels,
            },
            FileOp::Store {
                path,
                hex,
                before,
                after,
            } => JEffect::AppimageFile {
                path,
                hex,
                before,
                after,
            },
            FileOp::Trash {
                path,
                trashed_as,
                info,
                sha256,
            } => JEffect::AppimageTrash {
                path,
                trashed_as,
                info,
                sha256,
                into: true,
            },
            FileOp::Profile {
                name,
                path,
                record,
                before,
                after,
            } => JEffect::File {
                kind: FileKind::Profile { name, record },
                path,
                before,
                after,
                before_mode: None,
                after_mode: None,
            },
            FileOp::Entry {
                path,
                before,
                after,
            } => JEffect::File {
                kind: FileKind::Entry,
                path,
                before,
                after,
                before_mode: None,
                after_mode: None,
            },
            FileOp::Home {
                path,
                before,
                after,
            } => JEffect::Home {
                path,
                before,
                after,
            },
        }
    }
}

/// What is deleted once the change is committed; none of it is journalled. Paths are version
/// directories unless said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cleanup {
    /// `v<k>`: its `tree` only.
    Tree(PathBuf),
    /// `v<k>/file.AppImage` only: its tree is in use.
    File(PathBuf),
    /// The whole version directory.
    Version(PathBuf),
    /// `pending.AppImage` (the file).
    Pending(PathBuf),
    /// The `appimages/<name>` directory, all but a kept pin ([`clear_store_dir`]).
    Store(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// What `dry_run` and the result show.
    pub effects: Vec<Effect>,
    pub files: Vec<FileOp>,
    pub cleanup: Vec<Cleanup>,
    /// The version that was `previous` and is deleted: undo cannot bring it back (N13).
    pub loses_previous: Option<String>,
}

impl Plan {
    fn new(files: Vec<FileOp>, cleanup: Vec<Cleanup>) -> Plan {
        let effects = files.iter().flat_map(|f| f.journal().wire()).collect();
        Plan {
            effects,
            files,
            cleanup,
            loses_previous: None,
        }
    }
}

fn label(labels: &[(Version, String)], version: Version) -> String {
    labels
        .iter()
        .find(|(v, _)| *v == version)
        .map_or_else(|| version.dir_name(), |(_, label)| label.clone())
}

/// The versions of one side of a switch as the wire shows them; `None` is not installed.
pub(crate) fn wire_versions(
    links: Links,
    labels: &[(Version, String)],
) -> Option<calisto_proto::AppimageVersions> {
    (links != Links::default()).then(|| calisto_proto::AppimageVersions {
        current: links.current.map(|v| label(labels, v)),
        previous: links.previous.map(|v| label(labels, v)),
    })
}

fn labels_of(state: &State, image: Option<&Image>) -> Vec<(Version, String)> {
    let stored = state
        .versions
        .iter()
        .map(|v| (v.k, v.version.clone()))
        .filter(|(k, _)| image.is_none_or(|i| i.slot != *k));
    stored
        .chain(image.map(|i| (i.slot, i.version.clone())))
        .filter_map(|(k, version)| Some((k, version?)))
        .collect()
}

fn app_of(places: &Places, name: &str) -> Result<App, Stop> {
    places
        .layout()
        .app(name)
        .ok_or(Stop::Refused(Reason::InvalidTarget))
}

fn exec_of(places: &Places, name: &str, image: &Image) -> Result<Vec<String>, Stop> {
    let program = appimage_tree(&places.data_home, name).join(&image.program);
    let program = program.to_str().ok_or(Reason::InvalidTarget)?.to_owned();
    let args = image.args.iter().filter(|a| !turns_sandbox_off(a)).cloned();
    Ok(std::iter::once(program).chain(args).collect())
}

fn new_profile(ctx: &Context<'_>, name: &str, image: &Image, exec: Vec<String>) -> Profile {
    let mut profile = default_profile(&image.entry_file, name, exec, ctx.offered);
    // The entry's name comes from the image: owning it could take a session service's name. The person
    // adds it with `profile_bus` when the application needs it.
    profile.own.clear();
    profile.appimage = Some(AppimageTable {
        name: name.to_owned(),
        electron: image.electron,
    });
    profile.values.x11 = image.x11;
    profile
}

fn entry_text(places: &Places, image: &Image, profile: &Profile) -> Result<String, Stop> {
    let icon = image
        .icon_ext
        .as_deref()
        .map(|ext| app_of(places, &profile.name).map(|app| app.icon(ext)))
        .transpose()?;
    appimage_entry(&image.entry, profile, icon.as_deref()).map_err(|error| {
        Stop::Refused(match error {
            EntryError::Exec(ExecError::ShellExec) => Reason::ShellExec,
            EntryError::TooLarge => Reason::TooLarge,
            _ => Reason::PayloadUnsupported,
        })
    })
}

fn stored(image: &Image, now: SystemTime) -> StoredVersion {
    StoredVersion {
        k: image.slot,
        version: image.version.clone(),
        file_bytes: image.file_bytes,
        tree_bytes: image.tree_bytes,
        sha256: image.sha256.clone(),
        installed_at: rfc3339(now),
    }
}

/// Takes from the image what describes the version that becomes current.
fn describe(state: &mut State, image: &Image) {
    state.display.clone_from(&image.display);
    state.electron = image.electron;
    state.x11 = image.x11;
    state.proposals.clone_from(&image.proposals);
    state.last_scan = image.scan.clone();
    state.last_failure = None;
}

fn stamp(mut pin: Pin, image: &Image, now: SystemTime) -> Pin {
    pin.pinned_at = Some(rfc3339(now));
    pin.since_version.clone_from(&image.version);
    pin
}

/// The pin files a pin change writes; `None` clears them.
/// `key.json` and `key.gpg` as they are now: the installed app's, or what a remove kept beside its home.
type PinBefore = (Option<String>, Option<String>);

fn pin_before(installed: &Installed) -> PinBefore {
    (installed.pin_text.clone(), installed.key_hex.clone())
}

/// The pin a remove left with the home it kept (H3): a new install that uses that home again answers to it.
fn kept_pin(app: &App) -> Result<(Option<Pin>, PinBefore), Stop> {
    let io = |_| Stop::from(Reason::Io);
    let text = read_store_file(&app.key_json(), false).map_err(io)?;
    let hex = read_store_file(&app.key_gpg(), true).map_err(io)?;
    let pin = text
        .as_deref()
        .map(|t| serde_json::from_str(t).map_err(|_| Stop::from(Reason::InvalidTarget)))
        .transpose()?;
    Ok((pin, (text, hex)))
}

fn pin_files(
    app: &App,
    before: PinBefore,
    pin: Option<&Pin>,
    key: Option<&[u8]>,
) -> Result<Vec<FileOp>, Stop> {
    let (text, key) = match pin {
        Some(pin) => (
            Some(serde_json::to_string(pin).map_err(|_| Reason::Io)?),
            Some(encode_key(key.ok_or(Reason::PayloadUnsupported)?)),
        ),
        None => (None, None),
    };
    let changes = [
        (app.key_json(), false, before.0, text),
        (app.key_gpg(), true, before.1, key),
    ];
    Ok(changes
        .into_iter()
        .filter(|(_, _, before, after)| before != after)
        .map(|(path, hex, before, after)| FileOp::Store {
            path,
            hex,
            before,
            after,
        })
        .collect())
}

fn state_op(app: &App, before: Option<&str>, after: &State) -> Result<FileOp, Stop> {
    Ok(FileOp::Store {
        path: app.state_json(),
        hex: false,
        before: before.map(str::to_owned),
        after: Some(after.render().ok_or(Reason::TooLarge)?),
    })
}

/// A detection is of the version that leaves; undoing the change brings it back.
fn clear_detected(app: &App, installed: &Installed) -> Option<FileOp> {
    installed.detected.as_ref().map(|text| FileOp::Store {
        path: app.detected_json(),
        hex: false,
        before: Some(text.clone()),
        after: None,
    })
}

/// The first install of `name`, or with `replace` an update of the installed one, whose grants stay.
///
/// # Errors
/// `exists` for an installed name without `replace` or a leftover profile or menu entry, and what `update`
/// refuses.
pub fn install(
    ctx: &Context<'_>,
    name: &str,
    image: &Image,
    grants: Grants,
    replace: bool,
    existing: Option<&Installed>,
    leftover: Leftover,
) -> Result<Plan, Stop> {
    if let Some(installed) = existing {
        if !replace {
            return Err(Reason::Exists.into());
        }
        return update(ctx, installed, image);
    }
    if leftover.profile || leftover.entry {
        return Err(Reason::Exists.into());
    }
    image.check()?;
    let places = ctx.places;
    let app = app_of(places, name)?;
    let (kept, kept_files) = kept_pin(&app)?;
    // A home an earlier install left answers to that install's key; without the home the old pin goes.
    let pin = kept.as_ref().filter(|_| leftover.home);
    let new_pin = match decide(pin, &image.signature) {
        Decision::Proceed { new_pin } => new_pin.map(|pin| stamp(pin, image, ctx.now)),
        Decision::Review(_) if pin.is_some() => return Err(Reason::ReviewNeeded.into()),
        // Without a pin the table has nothing to review.
        Decision::Review(_) => return Err(Reason::InvalidTarget.into()),
    };
    let mut profile = new_profile(ctx, name, image, exec_of(places, name, image)?);
    profile.values.network = grants.network;
    profile.values.dri = grants.dri;
    profile.values.pulseaudio = grants.pulseaudio;
    let entry = entry_text(places, image, &profile)?;
    let mut state = State {
        format: 1,
        name: name.to_owned(),
        display: String::new(),
        entry: image.entry_file.clone(),
        versions: vec![stored(image, ctx.now)],
        update_line: image.update_line.clone(),
        electron: false,
        x11: false,
        proposals: Vec::new(),
        last_check: None,
        last_scan: image.scan.clone(),
        review: None,
        cleanup_pending: Vec::new(),
        last_failure: None,
    };
    describe(&mut state, image);
    let mut files = vec![FileOp::Switch {
        app: app.dir().to_owned(),
        before: Links::default(),
        after: Links {
            current: Some(image.slot),
            previous: None,
        },
        created: Some(image.slot),
        dropped: None,
        labels: labels_of(&state, Some(image)),
    }];
    if !leftover.home {
        files.push(FileOp::Home {
            path: places.home(name),
            before: false,
            after: true,
        });
    }
    files.push(state_op(&app, None, &state)?);
    // The same key as the kept pin: it stays as it is.
    if pin.is_none() {
        files.extend(pin_files(
            &app,
            kept_files,
            new_pin.as_ref(),
            image.key.as_deref(),
        )?);
    }
    files.push(FileOp::Profile {
        name: name.to_owned(),
        path: places.profile(name),
        record: places.record(),
        before: None,
        after: Some(render(&profile)),
    });
    files.push(FileOp::Entry {
        path: places.entry(name),
        before: None,
        after: Some(entry),
    });
    Ok(Plan::new(files, Vec::new()))
}

/// The same application: an update or a rollback never changes the entry file name.
fn same_app(installed: &Installed, image: &Image) -> Result<(), Stop> {
    if image.entry_file == installed.state.entry {
        Ok(())
    } else {
        Err(Reason::Mismatch.into())
    }
}

/// The profile and menu entry for `image`: the person's switches, paths and bus names stay, but for `x11` when
/// either version needs it. A profile
/// broken by hand is left as it is.
fn launcher_files(
    ctx: &Context<'_>,
    installed: &Installed,
    image: &Image,
) -> Result<Vec<FileOp>, Stop> {
    let places = ctx.places;
    let name = installed.state.name.as_str();
    let exec = exec_of(places, name, image)?;
    let kept = installed.profile.as_deref().and_then(|text| {
        let profile = parse(text).ok()?;
        profile
            .appimage
            .as_ref()
            .is_some_and(|a| a.name == name)
            .then_some(profile)
    });
    let (profile, write) = match kept {
        Some(old) => {
            let mut new = old.clone();
            new.exec = exec;
            if let Some(table) = &mut new.appimage {
                table.electron = image.electron;
            }
            // Only a version that differs in this changes it: otherwise it is the person's choice.
            if image.x11 || installed.state.x11 {
                new.values.x11 = image.x11;
            }
            let write = new != old;
            (new, write)
        }
        None => (
            new_profile(ctx, name, image, exec),
            installed.profile.is_none(),
        ),
    };
    let mut files = Vec::new();
    if write {
        files.push(FileOp::Profile {
            name: name.to_owned(),
            path: places.profile(name),
            record: places.record(),
            before: installed.profile.clone(),
            after: Some(render(&profile)),
        });
    }
    let entry = entry_text(places, image, &profile)?;
    if installed.entry.as_ref() != Some(&entry) {
        files.push(FileOp::Entry {
            path: places.entry(name),
            before: installed.entry.clone(),
            after: Some(entry),
        });
    }
    Ok(files)
}

/// What the signature pin becomes.
enum PinChange {
    Keep,
    Set(Pin),
    Clear,
}

/// A new version takes `current`: what was current becomes `previous` and the older `previous` goes (N7).
fn advance(
    ctx: &Context<'_>,
    installed: &Installed,
    image: &Image,
    pin: PinChange,
) -> Result<Plan, Stop> {
    let app = app_of(ctx.places, &installed.state.name)?;
    let old_current = installed.links.current.ok_or(Reason::InvalidTarget)?;
    let old_previous = installed.links.previous;
    let slot = image.slot;
    if slot == old_current || old_previous == Some(slot) {
        return Err(Reason::InvalidTarget.into());
    }
    let mut state = installed.state.clone();
    let labels = labels_of(&state, Some(image));
    state.versions = state
        .version(old_current)
        .cloned()
        .into_iter()
        .chain([stored(image, ctx.now)])
        .collect();
    describe(&mut state, image);
    state.update_line.clone_from(&image.update_line);
    if let Some(check) = &mut state.last_check
        && check.available == image.version
    {
        check.available = None;
    }
    let reviewed = state.review.take().is_some();

    let mut cleanup = Vec::new();
    // The older previous and what an undone change left behind.
    let dropped = installed
        .on_disk
        .iter()
        .copied()
        .filter(|v| *v != slot && *v != old_current);
    if ctx.running {
        state.cleanup_pending.retain(|v| *v != slot);
        for version in dropped {
            cleanup.push(Cleanup::File(app.version_dir(version)));
            state.cleanup_pending.push(version);
        }
        state.cleanup_pending.push(old_current);
        state.cleanup_pending.sort_unstable();
        state.cleanup_pending.dedup();
    } else {
        cleanup.extend(dropped.map(|v| Cleanup::Version(app.version_dir(v))));
        cleanup.push(Cleanup::Tree(app.version_dir(old_current)));
        state.cleanup_pending.clear();
    }
    if reviewed {
        cleanup.push(Cleanup::Pending(app.pending()));
    }

    let mut files = vec![FileOp::Switch {
        app: app.dir().to_owned(),
        before: installed.links,
        after: Links {
            current: Some(slot),
            previous: Some(old_current),
        },
        created: Some(slot),
        dropped: old_previous,
        labels: labels.clone(),
    }];
    files.push(state_op(&app, Some(&installed.state_text), &state)?);
    match pin {
        PinChange::Keep => {}
        PinChange::Set(pin) => files.extend(pin_files(
            &app,
            pin_before(installed),
            Some(&pin),
            image.key.as_deref(),
        )?),
        PinChange::Clear => files.extend(pin_files(&app, pin_before(installed), None, None)?),
    }
    files.extend(clear_detected(&app, installed));
    files.extend(launcher_files(ctx, installed, image)?);
    let mut plan = Plan::new(files, cleanup);
    plan.loses_previous = old_previous.map(|v| label(&labels, v));
    Ok(plan)
}

/// A newer image (downloaded, or installed by hand) takes the installed one's place.
///
/// # Errors
/// `mismatch` for another application, `no_update` for the image already current, `Stop::Review` when the
/// signature does not match the pin.
pub fn update(ctx: &Context<'_>, installed: &Installed, image: &Image) -> Result<Plan, Stop> {
    image.check()?;
    same_app(installed, image)?;
    let current = installed
        .links
        .current
        .and_then(|v| installed.state.version(v));
    if current.is_some_and(|v| v.sha256 == image.sha256) {
        return Err(Reason::NoUpdate.into());
    }
    let pin = match decide(installed.pin.as_ref(), &image.signature) {
        Decision::Proceed { new_pin: None } => PinChange::Keep,
        Decision::Proceed { new_pin: Some(pin) } => PinChange::Set(stamp(pin, image, ctx.now)),
        Decision::Review(kind) => {
            let (fingerprint, uid) = match &image.signature {
                SigFacts::Signed { fingerprint, uid } => {
                    (Some(fingerprint.clone()), Some(uid.clone()))
                }
                SigFacts::Unsigned => (None, None),
            };
            return Err(Stop::Review(Box::new(Review {
                version: image.version.clone(),
                kind,
                fingerprint,
                uid,
                since: rfc3339(ctx.now),
            })));
        }
    };
    advance(ctx, installed, image, pin)
}

/// Swaps `current` and `previous`; `image` is what the reader found in `previous`, extracted again.
///
/// # Errors
/// `no_update` without a `previous`, `mismatch` when its file is not the one installed.
pub fn rollback(ctx: &Context<'_>, installed: &Installed, image: &Image) -> Result<Plan, Stop> {
    image.check()?;
    let app = app_of(ctx.places, &installed.state.name)?;
    let old_current = installed.links.current.ok_or(Reason::InvalidTarget)?;
    let back = installed.links.previous.ok_or(Reason::NoUpdate)?;
    if image.slot != back {
        return Err(Reason::InvalidTarget.into());
    }
    same_app(installed, image)?;
    let listed = installed.state.version(back);
    if listed.is_none_or(|v| v.sha256 != image.sha256) {
        return Err(Reason::Mismatch.into());
    }
    let mut state = installed.state.clone();
    describe(&mut state, image);
    let mut cleanup = Vec::new();
    if ctx.running {
        state.cleanup_pending.retain(|v| *v != back);
        state.cleanup_pending.push(old_current);
        state.cleanup_pending.sort_unstable();
        state.cleanup_pending.dedup();
    } else {
        cleanup.push(Cleanup::Tree(app.version_dir(old_current)));
        state.cleanup_pending.clear();
    }
    let mut files = vec![FileOp::Switch {
        app: app.dir().to_owned(),
        before: installed.links,
        after: Links {
            current: Some(back),
            previous: Some(old_current),
        },
        created: None,
        dropped: None,
        labels: labels_of(&state, None),
    }];
    files.push(state_op(&app, Some(&installed.state_text), &state)?);
    files.extend(clear_detected(&app, installed));
    files.extend(launcher_files(ctx, installed, image)?);
    Ok(Plan::new(files, cleanup))
}

/// Pins the key of the waiting file (`None`: it is unsigned, clear the pin) and installs it.
///
/// # Errors
/// `typed_mismatch` unless `typed` is the name, `not_pending` without a review, `changed_since` when the
/// waiting file is not signed as `fingerprint` says.
pub fn key_accept(
    ctx: &Context<'_>,
    installed: &Installed,
    image: &Image,
    fingerprint: Option<&str>,
    typed: &str,
) -> Result<Plan, Stop> {
    if typed != installed.state.name {
        return Err(Reason::TypedMismatch.into());
    }
    if installed.state.review.is_none() {
        return Err(Reason::NotPending.into());
    }
    image.check()?;
    same_app(installed, image)?;
    let pin = match (fingerprint, &image.signature) {
        (
            Some(accepted),
            SigFacts::Signed {
                fingerprint: found,
                uid,
            },
        ) if accepted.eq_ignore_ascii_case(found) => PinChange::Set(stamp(
            Pin {
                fingerprint: found.clone(),
                uid: uid.clone(),
                pinned_at: None,
                since_version: None,
            },
            image,
            ctx.now,
        )),
        (None, SigFacts::Unsigned) => PinChange::Clear,
        _ => return Err(Reason::ChangedSince.into()),
    };
    advance(ctx, installed, image, pin)
}

/// Drops the waiting file.
///
/// # Errors
/// `not_pending` without a review.
pub fn key_reject(ctx: &Context<'_>, installed: &Installed) -> Result<Plan, Stop> {
    if installed.state.review.is_none() {
        return Err(Reason::NotPending.into());
    }
    let app = app_of(ctx.places, &installed.state.name)?;
    let mut state = installed.state.clone();
    state.review = None;
    Ok(Plan::new(
        vec![state_op(&app, Some(&installed.state_text), &state)?],
        vec![Cleanup::Pending(app.pending())],
    ))
}

/// Percent-encoding of a `Path=` value (RFC 2396, as the trash spec asks): `/` stays.
fn encode_path(path: &Path) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut out, &b| {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
            out
        })
}

fn trash_info(path: &Path, now: SystemTime, utc_offset: i64) -> String {
    let shift = Duration::from_secs(utc_offset.unsigned_abs());
    let local = if utc_offset < 0 {
        now.checked_sub(shift)
    } else {
        now.checked_add(shift)
    };
    let date = rfc3339(local.unwrap_or(now));
    format!(
        "[Trash Info]\nPath={}\nDeletionDate={}\n",
        encode_path(path),
        date.trim_end_matches('Z')
    )
}

/// Moves the images to the trash and deletes trees, profile and menu entry. The home stays (F5-A P2).
/// `utc_offset` is the local clock's, in seconds; `trash_taken` says whether a name is used in the trash's
/// `files` or `info`.
///
/// # Errors
/// `invalid_target` when nothing is installed, `io` when no free trash name is found.
pub fn remove(
    ctx: &Context<'_>,
    installed: &Installed,
    utc_offset: i64,
    trash_taken: &dyn Fn(&str) -> bool,
) -> Result<Plan, Stop> {
    let places = ctx.places;
    let name = installed.state.name.as_str();
    let app = app_of(places, name)?;
    let links = installed.links;
    if links == Links::default() {
        return Err(Reason::InvalidTarget.into());
    }
    let labels = labels_of(&installed.state, None);
    let mut files = vec![FileOp::Switch {
        app: app.dir().to_owned(),
        before: links,
        after: Links::default(),
        created: None,
        dropped: None,
        labels,
    }];
    for version in [links.current, links.previous].into_iter().flatten() {
        let listed = installed
            .state
            .version(version)
            .ok_or(Reason::InvalidTarget)?;
        let stem = format!("{name}-{}", version.dir_name());
        let trashed = std::iter::once(format!("{stem}.AppImage"))
            .chain((2..1000).map(|n| format!("{stem}.{n}.AppImage")))
            .find(|candidate| !trash_taken(candidate))
            .ok_or(Reason::Io)?;
        let path = app.file(version);
        files.push(FileOp::Trash {
            info: trash_info(&path, ctx.now, utc_offset),
            trashed_as: trash_dir(&places.data_home).join("files").join(trashed),
            sha256: listed.sha256.clone(),
            path,
        });
    }
    files.push(FileOp::Store {
        path: app.state_json(),
        hex: false,
        before: Some(installed.state_text.clone()),
        after: None,
    });
    // The pin stays with the home remove keeps (H3).
    files.extend(clear_detected(&app, installed));
    if installed.profile.is_some() {
        files.push(FileOp::Profile {
            name: name.to_owned(),
            path: places.profile(name),
            record: places.record(),
            before: installed.profile.clone(),
            after: None,
        });
    }
    if installed.entry.is_some() {
        files.push(FileOp::Entry {
            path: places.entry(name),
            before: installed.entry.clone(),
            after: None,
        });
    }
    // Trees in use stay; a directory without `state.json` is deleted once nothing runs from it.
    let cleanup = if ctx.running {
        Vec::new()
    } else {
        vec![Cleanup::Store(app.dir().to_owned())]
    };
    Ok(Plan::new(files, cleanup))
}

/// Deletes an application's store directory, but a pin kept for its home stays (H3).
///
/// # Errors
/// A file cannot be deleted.
pub fn clear_store_dir(dir: &Path) -> io::Result<()> {
    let kept = ["key.json", "key.gpg"];
    if !kept.iter().any(|name| dir.join(name).is_file()) {
        return std::fs::remove_dir_all(dir);
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if kept.iter().any(|name| entry.file_name() == *name) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Deletes what a committed plan superseded. A failure leaves files behind for the next cleanup.
pub fn run_cleanup(cleanup: &[Cleanup]) {
    for item in cleanup {
        let _ = match item {
            Cleanup::Tree(dir) => std::fs::remove_dir_all(dir.join("tree")),
            Cleanup::File(dir) => std::fs::remove_file(dir.join("file.AppImage")),
            Cleanup::Version(dir) => std::fs::remove_dir_all(dir),
            Cleanup::Store(dir) => clear_store_dir(dir),
            Cleanup::Pending(file) => std::fs::remove_file(file),
        };
    }
}

/// The plan's cleanup without the trees of an application that started since the plan was made: those
/// versions join `cleanup_pending`, and the deferred sweep deletes them once no instance runs. A store
/// directory stays for the sweep too.
fn defer_in_use(cleanup: &[Cleanup], trees: &dyn AppimageTrees) -> Vec<Cleanup> {
    let running = |dir: &Path| App::from_dir(dir).filter(|app| trees.running(app.name()));
    let mut kept = Vec::new();
    for item in cleanup {
        match item {
            // Listed so the sweep runs; it keeps the file of `previous`.
            Cleanup::Tree(dir) | Cleanup::Version(dir) => match (
                dir.parent().and_then(running),
                dir.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(Version::parse),
            ) {
                (Some(app), Some(version)) => defer(&app, [version]),
                _ => kept.push(item.clone()),
            },
            Cleanup::Store(dir) if running(dir).is_some() => {}
            _ => kept.push(item.clone()),
        }
    }
    kept
}

/// Adds `versions` to the app's `cleanup_pending`. Best effort: if the state cannot be written, the files
/// stay until the next change of the app deletes them.
fn defer(app: &App, versions: impl IntoIterator<Item = Version>) {
    let Ok(Some(mut state)) = read_state(app) else {
        return;
    };
    state.cleanup_pending.extend(versions);
    state.cleanup_pending.sort_unstable();
    state.cleanup_pending.dedup();
    let _ = write_state(app, &state);
}

/// Writes the journal record, then runs the plan and its cleanup. The new version is already in
/// `v<slot>`. `action` is what the journal lists.
#[must_use]
pub fn commit(
    roots: &Roots,
    portal: &dyn PortalStore,
    plan: &Plan,
    action: Action,
    now: &str,
) -> ActionResult {
    let fail = |status, reason| ActionResult::failure(status, reason, false);
    if !roots.enabled {
        return fail(ResultStatus::Refused, Reason::Disabled);
    }
    let _held = match journal::lock(roots) {
        Ok(file) => file,
        Err((status, reason)) => return fail(status, reason),
    };
    let effects: Vec<JEffect> = plan.files.iter().map(FileOp::journal).collect();
    if !effects.iter().all(JEffect::is_sane) {
        return fail(ResultStatus::Refused, Reason::InvalidTarget);
    }
    for effect in &effects {
        match matches(effect, Side::Before, roots, portal) {
            Ok(true) => {}
            Ok(false) => return fail(ResultStatus::Refused, Reason::ChangedSince),
            Err(reason) => return fail(ResultStatus::Failed, reason),
        }
    }
    let mut record = Record::new(now, None, vec![action], effects);
    if let Err((status, reason)) = journal::commit(roots, portal, &mut record) {
        return fail(status, reason);
    }
    journal::prune(roots);
    let cleanup = match portal.appimages() {
        Some(trees) => defer_in_use(&plan.cleanup, trees),
        None => plan.cleanup.clone(),
    };
    run_cleanup(&cleanup);
    ActionResult {
        status: ResultStatus::Applied,
        dry_run: false,
        undo_id: Some(record.id),
        reason: None,
        warnings: Vec::new(),
        effects: plan.effects.clone(),
        protected_by: Vec::new(),
        job: None,
    }
}

/// Before an undo writes anything: every image it points a link at is there, or the same record brings it
/// back from the trash.
pub(crate) fn restorable(effects: &[JEffect]) -> bool {
    let trashed: Vec<&Path> = effects
        .iter()
        .filter_map(|e| match e {
            JEffect::AppimageTrash {
                path, into: true, ..
            } => Some(path.as_path()),
            _ => None,
        })
        .collect();
    effects.iter().all(|effect| {
        let JEffect::AppimageSwitch {
            app,
            before,
            dropped,
            ..
        } = effect
        else {
            return true;
        };
        let Some(app) = App::from_dir(app) else {
            return false;
        };
        let target = super::store::reachable(&app, *before, *dropped);
        [target.current, target.previous]
            .into_iter()
            .flatten()
            .all(|v| {
                let file = app.file(v);
                file.is_file() || trashed.contains(&file.as_path())
            })
    })
}

/// After an undo: trees of versions that are not current go, and an undone install takes its version
/// directory with it. A running application keeps its files.
pub(crate) fn tidy(effects: &[JEffect], trees: &dyn AppimageTrees) {
    for effect in effects {
        let JEffect::AppimageSwitch {
            app,
            after,
            created,
            ..
        } = effect
        else {
            continue;
        };
        let Some(app) = App::from_dir(app) else {
            continue;
        };
        if trees.running(app.name()) {
            let stale = app.versions_on_disk().unwrap_or_default();
            defer(
                &app,
                stale.into_iter().filter(|v| after.current != Some(*v)),
            );
            continue;
        }
        let gone = *after == Links::default();
        for version in app.versions_on_disk().unwrap_or_default() {
            if gone && (*created == Some(version) || !app.file(version).is_file()) {
                let _ = std::fs::remove_dir_all(app.version_dir(version));
            } else if after.current != Some(version) {
                let _ = std::fs::remove_dir_all(app.tree(version));
            }
        }
        if gone {
            // Only when empty: a pending download or a detection stays.
            let _ = std::fs::remove_dir(app.dir());
        }
    }
}

/// The version an undo of `id` would not bring back: the older `previous` that change deleted. A client
/// says so next to the undo's result.
#[must_use]
pub fn gone_previous(roots: &Roots, id: &str) -> Option<String> {
    journal::find(roots, id)?.effects.iter().find_map(|effect| {
        let JEffect::AppimageSwitch {
            app,
            before,
            dropped,
            labels,
            ..
        } = effect
        else {
            return None;
        };
        let app = App::from_dir(app)?;
        let version = before.previous.filter(|v| *dropped == Some(*v))?;
        (!app.file(version).is_file()).then(|| label(labels, version))
    })
}

/// Does a journal record's switch name `version` of the store directory `app`? Start-up recovery
/// deletes a version directory no link points at only when no record does either.
#[must_use]
pub fn recorded(roots: &Roots, app: &Path, version: Version) -> bool {
    journal::records(roots).any(|record| {
        record.effects.iter().any(|effect| {
            let JEffect::AppimageSwitch {
                app: dir,
                before,
                after,
                created,
                ..
            } = effect
            else {
                return false;
            };
            dir == app
                && [
                    before.current,
                    before.previous,
                    after.current,
                    after.previous,
                    *created,
                ]
                .contains(&Some(version))
        })
    })
}

/// A record's `app` names a store directory with sane versions.
pub(crate) fn switch_is_sane(
    app: &Path,
    before: Links,
    after: Links,
    labels: &[(Version, String)],
) -> bool {
    let versions = [
        before.current,
        before.previous,
        after.current,
        after.previous,
    ];
    App::from_dir(app).is_some_and(|a| is_valid_profile_name(a.name()))
        && versions.into_iter().flatten().all(|v| v.0 > 0)
        && labels.len() <= 16
        && labels
            .iter()
            .all(|(_, l)| l.len() <= MAX_VERSION_BYTES && !l.chars().any(char::is_control))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
