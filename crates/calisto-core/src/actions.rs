//! Actions of protocol v2: validate, plan and apply changes to Flatpak overrides, the portal store and drift acks.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};

use calisto_proto::{
    Action, ActionResult, Bus, BusPolicy, DriftItem, Effect, EntryState, PendingKind,
    PendingReview, PendingSeverity, Permission, Reason, ResultStatus, Scope, UnitOp, UnitStateWire,
    Warning, is_valid_profile_name, valid_unit_name,
};
use serde::{Deserialize, Serialize};

use crate::appimage::store::{Links, Version};
use crate::appimage::{self, AppimageTrees};
use crate::aur::{Approval, PayloadKind, RuleId, valid_pkgbase};
use crate::drift::{acks_path, peek_state, read_acks, write_acks, write_state};
use crate::flatpak::{KeyFile, effective, is_broad, is_valid_app_id, parse_keyfile, without_mode};
use crate::flatpak_edit::{OverrideDoc, mode_str, validate_field};
use crate::fsutil::{create_dir_mode, read_capped, write_atomic_mode};
use crate::journal::{self, Record};
use crate::net::KnownUndo;
use crate::portal::PORTAL_TABLES;
use crate::profile_files::{
    FileKind, Overlay, PlanFail, ProfilePlanner, apply_file, apply_home, apply_panic, file_is_sane,
    file_matches, home_is_sane, panic_is_sane, wire_file,
};
use crate::qstore::{self, RecState, is_hex64, plain_path};
use crate::scan::allow::{Allow, AllowEntry};
use crate::scan::paths::{MAX_ADDED, peek_added, save_added, valid_watch};
use crate::unit_actions::{self, LinkChange, UnitManager};

const MAX_ACTIONS: usize = 256;
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_METADATA_BYTES: u64 = 256 * 1024;
const MAX_PORTAL_VALUES: usize = 16;
/// Each store call may take 5 s and a failed batch calls again to roll back.
const MAX_PORTAL_EFFECTS: usize = 8;
/// Bounds of a whole id kept in the journal: its data as the store's text, and its grants.
const MAX_PORTAL_DATA_BYTES: usize = 16 * 1024;
const MAX_PORTAL_APPS: usize = 256;
const MAX_PORTAL_TEXT_BYTES: usize = 1024;
/// An ack of every new destination of one application holds at most as many keys as it keeps.
const MAX_KNOWN_KEYS: usize = 4096;
/// Files one approval keeps a hash of (`calisto-aur` stops at 512).
const MAX_AUR_FILES: usize = 512;
const MAX_TYPED_BYTES: usize = 128;
/// A granted path or a desktop entry's file name.
const MAX_PROFILE_TEXT: usize = 4096;
const MAX_BUS_NAME: usize = 255;
const NEW_FILE_MODE: u32 = 0o644;
const NEW_DIR_MODE: u32 = 0o755;

/// Where the antivirus keeps what the actions of protocol v7 change. Empty paths mean "not available":
/// those actions are refused.
#[derive(Debug, Clone, Default)]
pub struct ScanRoots {
    /// The person's home; a watched folder lies under it.
    pub home: PathBuf,
    /// `$XDG_DATA_HOME/calisto/quarantine`.
    pub quarantine: PathBuf,
    /// `$XDG_STATE_HOME/calisto/scan/allow.json`.
    pub allow: PathBuf,
    /// `$XDG_STATE_HOME/calisto/scan/paths.json`.
    pub paths: PathBuf,
}

impl ScanRoots {
    #[must_use]
    pub fn ready(&self) -> bool {
        [&self.home, &self.quarantine, &self.allow, &self.paths]
            .iter()
            .all(|p| p.is_absolute())
    }
}

/// Where everything lives. `enabled` is the caller's decision: the configuration switch and the kill switch.
#[derive(Debug, Clone)]
pub struct Roots {
    pub overrides: PathBuf,
    pub installations: Vec<PathBuf>,
    pub journal: PathBuf,
    pub drift_state: PathBuf,
    pub scan: ScanRoots,
    pub enabled: bool,
}

/// A whole id of the permission store: every grant, and its data value as text only the store
/// reads (empty when the store keeps none).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdState {
    pub grants: BTreeMap<String, Vec<String>>,
    pub data: String,
}

impl IdState {
    /// Small enough for the journal. The texts go to the store as typed values, never into a file,
    /// so only their size is checked.
    fn fits(&self) -> bool {
        let short = |text: &String| text.len() <= MAX_PORTAL_TEXT_BYTES;
        self.data.len() <= MAX_PORTAL_DATA_BYTES
            && self.grants.len() <= MAX_PORTAL_APPS
            && self.grants.iter().all(|(app, value)| {
                short(app) && value.len() <= MAX_PORTAL_VALUES * 4 && value.iter().all(short)
            })
    }
}

/// The known destinations the protocol v3 actions change. Only `calisto-session` holds them;
/// a service without a store refuses both actions.
pub trait KnownStore {
    /// Is `app` a key of the `connections` area now?
    fn knows(&self, app: &str) -> bool;
    /// Read-only: the undo of what `action` would change, `None` when it would change nothing.
    fn peek(&self, action: &Action) -> Option<KnownUndo>;
    /// Marks `keys` (destination keys without their `<app>|` prefix) as known.
    fn ack(&self, app: &str, keys: &[String]);
    fn notify(&self, app: &str, on: Option<bool>);
    fn revert(&self, undo: &KnownUndo);
}

/// What hashing a package directory gives, as `calisto aur gate` computes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirState {
    /// Path to SHA-256 of each file.
    pub files: BTreeMap<String, String>,
    /// The content hash over `files`.
    pub content: String,
    pub commit: Option<String>,
}

/// The AUR approval record and the pending reviews the protocol v4 actions change. Only
/// `calisto-session` holds them; a service without a store refuses both actions.
pub trait AurStore {
    fn pending(&self, pkgbase: &str) -> Option<PendingReview>;
    fn approval(&self, pkgbase: &str) -> Option<Approval>;
    /// Hashes the package directory. `Reason::Changed` when it is gone or unreadable as a package.
    ///
    /// # Errors
    /// The directory cannot be hashed.
    fn read_dir(&self, dir: &str) -> Result<DirState, Reason>;
    /// Puts the approval of a package base (`None` removes it).
    ///
    /// # Errors
    /// The record cannot be written.
    fn set_approval(&self, pkgbase: &str, approval: Option<&Approval>) -> Result<(), Reason>;
    /// # Errors
    /// The pending review cannot be removed.
    fn drop_pending(&self, pkgbase: &str) -> Result<(), Reason>;
    /// Writes the review back unless a newer one of the same package base is there.
    ///
    /// # Errors
    /// The review cannot be written.
    fn restore_pending(&self, review: &PendingReview) -> Result<(), Reason>;
}

/// The portal permission store. An absent id is an empty map.
pub trait PortalStore {
    /// The AUR approval record and pending reviews, when this service keeps them.
    fn aur(&self) -> Option<&dyn AurStore> {
        None
    }
    /// The known-destination state, when this service keeps one.
    fn known(&self) -> Option<&dyn KnownStore> {
        None
    }
    /// The systemd managers, when this service can call them; without them unit actions are refused.
    fn units(&self) -> Option<&dyn UnitManager> {
        None
    }

    /// The `AppImage` extractor and process check; without it an undo that moves an `AppImage` is refused.
    fn appimages(&self) -> Option<&dyn AppimageTrees> {
        None
    }

    /// The planner of the v8 profile and panic actions, when this service serves them.
    fn profiles(&self) -> Option<&dyn ProfilePlanner> {
        None
    }
    /// The whole id, `None` when the store has none. The default knows no data.
    ///
    /// # Errors
    /// The store cannot be read.
    fn id_state(&self, table: &str, id: &str) -> Result<Option<IdState>, Reason> {
        let grants = self.lookup(table, id)?;
        Ok((!grants.is_empty()).then(|| IdState {
            grants,
            data: String::new(),
        }))
    }
    /// Creates or replaces the whole id with these grants and this data.
    ///
    /// # Errors
    /// The store cannot be written.
    fn put(&self, table: &str, id: &str, state: &IdState) -> Result<(), Reason> {
        state
            .grants
            .iter()
            .try_for_each(|(app, value)| self.set(table, id, app, value))
    }
    /// # Errors
    /// The store cannot be read.
    fn lookup(&self, table: &str, id: &str) -> Result<BTreeMap<String, Vec<String>>, Reason>;
    /// Sets the grant of `app`; creates the id if missing.
    ///
    /// # Errors
    /// The store cannot be written.
    fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason>;
    /// Removes the grant of `app`; an empty `app` removes the whole id.
    ///
    /// # Errors
    /// The store cannot be written.
    fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason>;
}

/// A refusal or failure: the status and the reason the result carries.
pub type Fail = (ResultStatus, Reason);

#[must_use]
pub fn refused(reason: Reason) -> Fail {
    (ResultStatus::Refused, reason)
}

#[must_use]
pub fn failed(reason: Reason) -> Fail {
    (ResultStatus::Failed, reason)
}

/// One change as the journal keeps it: whole values on both sides, so it runs either way.
/// A `Drift` effect stores the acknowledged state it leads to; its `item` and `index` rebuild the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub(crate) enum JEffect {
    Override {
        app: String,
        path: String,
        before: Option<String>,
        after: Option<String>,
        /// File modes, to recreate a removed file as it was.
        #[serde(default)]
        before_mode: Option<u32>,
        #[serde(default)]
        after_mode: Option<u32>,
    },
    Portal {
        table: String,
        id: String,
        app: String,
        before: Option<Vec<String>>,
        after: Option<Vec<String>>,
    },
    /// A whole id removed (`after` is `None`) or put back: its data goes and returns with it.
    PortalId {
        table: String,
        id: String,
        before: Option<IdState>,
        after: Option<IdState>,
    },
    Drift {
        key: String,
        item: DriftItem,
        index: usize,
        after_acked: bool,
    },
    /// A change of the known destinations. `undo` puts it back; `on` is the new notice switch of a
    /// `connection_notify`. `reversed` is set on the record of an undo.
    Known {
        undo: KnownUndo,
        on: Option<bool>,
        reversed: bool,
    },
    /// A file in quarantine (`into` on the `after` side) or out of it. `path` is where it lies outside;
    /// `held` is what the record becomes when the file leaves (held again, or restored); `data` is
    /// shown to clients only.
    Quarantine {
        id: String,
        path: String,
        data: String,
        sha256: String,
        into: bool,
        held: bool,
    },
    /// An exemption added (`before` none) or revoked (`after` none).
    ScanAllow {
        sha256: String,
        signature: String,
        before: Option<AllowEntry>,
        after: Option<AllowEntry>,
    },
    ScanPath {
        path: String,
        before: bool,
        after: bool,
    },
    /// The approval of a package base, whole before and after (`None` = no approval).
    AurApproval {
        pkgbase: String,
        before: Option<Box<Approval>>,
        after: Option<Box<Approval>>,
    },
    /// A pending review taken away by the change; `reversed` is set on the record of an undo,
    /// which puts it back.
    AurPending {
        pkgbase: String,
        review: PendingReview,
        reversed: bool,
    },
    /// One unit as a batch changed it. `ops` are the changes that took place, in execution order;
    /// `reversed` marks an undo, whose ops run as enable, unmask and start. `links` are what the file
    /// call reported (the symlinks a disable removed, the one a mask made).
    Unit {
        scope: Scope,
        unit: String,
        ops: Vec<UnitOp>,
        before: UnitStateWire,
        after: UnitStateWire,
        #[serde(default)]
        links: Vec<LinkChange>,
        #[serde(default)]
        reversed: bool,
        /// Position among the stops of the batch: triggers stop first and start last.
        #[serde(default)]
        stop_rank: u32,
    },
    /// A profile file, a launcher file or the kept copy of the person's own entry (whole text, `None` = absent).
    File {
        kind: FileKind,
        path: PathBuf,
        before: Option<String>,
        after: Option<String>,
        /// Modes to put a removed file back as it was.
        #[serde(default)]
        before_mode: Option<u32>,
        #[serde(default)]
        after_mode: Option<u32>,
    },
    /// A profile's own home directory; going away only when it is empty.
    Home {
        path: PathBuf,
        before: bool,
        after: bool,
    },
    /// The panic flag.
    Panic {
        path: PathBuf,
        before: bool,
        after: bool,
    },
    /// The `current` and `previous` links of one `AppImage` (`app` is its store directory).
    AppimageSwitch {
        app: PathBuf,
        before: Links,
        after: Links,
        /// The version directory an install or update filled.
        created: Option<Version>,
        /// The older `previous` the change deleted; no link to it comes back once its file is gone.
        dropped: Option<Version>,
        labels: Vec<(Version, String)>,
    },
    /// A store file (whole text, or hex for `key.gpg`; `None` = absent).
    AppimageFile {
        path: PathBuf,
        hex: bool,
        before: Option<String>,
        after: Option<String>,
    },
    /// An image moved to the trash (`into` on the `after` side) or back.
    AppimageTrash {
        path: PathBuf,
        trashed_as: PathBuf,
        info: String,
        sha256: String,
        into: bool,
    },
}

impl JEffect {
    /// The effects a client sees: a whole id shows one portal effect per application it held.
    pub(crate) fn wire(&self) -> Vec<Effect> {
        match self {
            // The wire's effects describe files and the portal; this change is told by `status`.
            JEffect::Known { .. } | JEffect::Home { .. } | JEffect::AppimageFile { .. } => {
                return Vec::new();
            }
            JEffect::File {
                kind,
                path,
                before,
                after,
                ..
            } => return wire_file(kind, path, before.as_ref(), after.as_ref()),
            _ => {}
        }
        let JEffect::PortalId {
            table,
            id,
            before,
            after,
        } = self
        else {
            return vec![self.to_wire()];
        };
        let (before, after) = (
            before.as_ref().map(|s| &s.grants),
            after.as_ref().map(|s| &s.grants),
        );
        let mut apps: BTreeSet<&String> = BTreeSet::new();
        apps.extend(
            [before, after]
                .into_iter()
                .flatten()
                .flat_map(BTreeMap::keys),
        );
        let host = String::new();
        if apps.is_empty() {
            apps.insert(&host);
        }
        apps.into_iter()
            .map(|app| Effect::Portal {
                table: table.clone(),
                id: id.clone(),
                app: app.clone(),
                before: before.and_then(|g| g.get(app)).cloned(),
                after: after.and_then(|g| g.get(app)).cloned(),
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)] // one arm per effect kind
    fn to_wire(&self) -> Effect {
        match self.clone() {
            JEffect::Override {
                app,
                path,
                before,
                after,
                ..
            } => Effect::FlatpakOverride {
                app,
                path,
                before,
                after,
            },
            JEffect::Portal {
                table,
                id,
                app,
                before,
                after,
            } => Effect::Portal {
                table,
                id,
                app,
                before,
                after,
            },
            JEffect::PortalId { table, id, .. } => Effect::Portal {
                table,
                id,
                app: String::new(),
                before: None,
                after: None,
            },
            JEffect::Drift { key, .. } => Effect::Drift { key },
            JEffect::Panic { before, after, .. } => Effect::Panic { before, after },
            // Never asked for: `wire` answers first.
            JEffect::Known { undo, .. } => Effect::Drift {
                key: match undo {
                    KnownUndo::Ack { app, .. } | KnownUndo::Notify { app, .. } => app,
                },
            },
            JEffect::Unit {
                scope,
                unit,
                ops,
                before,
                after,
                ..
            } => unit_actions::bare_wire(scope, unit, ops, before, after),
            JEffect::Quarantine {
                id,
                path,
                data,
                into,
                ..
            } => {
                let (from, to) = if into { (path, data) } else { (data, path) };
                Effect::Quarantine { id, from, to }
            }
            JEffect::ScanAllow {
                sha256,
                signature,
                before,
                after,
            } => {
                let wire = |entry: AllowEntry| calisto_proto::AllowEntry {
                    name: entry.name,
                    from: entry.from,
                    at: entry.at,
                };
                Effect::ScanAllow {
                    sha256,
                    signature,
                    before: before.map(wire),
                    after: after.map(wire),
                }
            }
            JEffect::ScanPath {
                path,
                before,
                after,
            } => Effect::ScanPath {
                path,
                before,
                after,
            },
            JEffect::AurApproval {
                pkgbase,
                before,
                after,
            } => {
                let shown = after.or(before).map(|a| *a).unwrap_or_default();
                Effect::AurApproval {
                    pkgbase,
                    version: shown.version,
                    accepted: shown
                        .accepted
                        .iter()
                        .map(|r| r.as_str().to_owned())
                        .collect(),
                    payload: shown
                        .payload
                        .iter()
                        .map(|k| k.as_str().to_owned())
                        .collect(),
                }
            }
            JEffect::AurPending { pkgbase, .. } => Effect::AurPending { pkgbase },
            JEffect::AppimageSwitch {
                app,
                before,
                after,
                labels,
                ..
            } => Effect::Appimage {
                name: app
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                before: appimage::plan::wire_versions(before, &labels),
                after: appimage::plan::wire_versions(after, &labels),
            },
            JEffect::AppimageTrash {
                path, trashed_as, ..
            } => Effect::Trash {
                path: path.to_string_lossy().into_owned(),
                trashed_as: trashed_as.to_string_lossy().into_owned(),
            },
            JEffect::File { .. } | JEffect::Home { .. } | JEffect::AppimageFile { .. } => {
                Effect::Drift { key: String::new() }
            }
        }
    }

    /// The same change run the other way.
    #[allow(clippy::too_many_lines)] // one arm per effect kind
    pub(crate) fn swapped(&self) -> JEffect {
        match self.clone() {
            JEffect::Override {
                app,
                path,
                before,
                after,
                before_mode,
                after_mode,
            } => JEffect::Override {
                app,
                path,
                before: after,
                after: before,
                before_mode: after_mode,
                after_mode: before_mode,
            },
            JEffect::Portal {
                table,
                id,
                app,
                before,
                after,
            } => JEffect::Portal {
                table,
                id,
                app,
                before: after,
                after: before,
            },
            JEffect::PortalId {
                table,
                id,
                before,
                after,
            } => JEffect::PortalId {
                table,
                id,
                before: after,
                after: before,
            },
            JEffect::Drift {
                key,
                item,
                index,
                after_acked,
            } => JEffect::Drift {
                key,
                item,
                index,
                after_acked: !after_acked,
            },
            JEffect::Known { undo, on, reversed } => JEffect::Known {
                undo,
                on,
                reversed: !reversed,
            },
            JEffect::Quarantine {
                id,
                path,
                data,
                sha256,
                into,
                held,
            } => JEffect::Quarantine {
                id,
                path,
                data,
                sha256,
                into: !into,
                held,
            },
            JEffect::ScanAllow {
                sha256,
                signature,
                before,
                after,
            } => JEffect::ScanAllow {
                sha256,
                signature,
                before: after,
                after: before,
            },
            JEffect::ScanPath {
                path,
                before,
                after,
            } => JEffect::ScanPath {
                path,
                before: after,
                after: before,
            },
            JEffect::File {
                kind,
                path,
                before,
                after,
                before_mode,
                after_mode,
            } => JEffect::File {
                kind,
                path,
                before: after,
                after: before,
                before_mode: after_mode,
                after_mode: before_mode,
            },
            JEffect::Home {
                path,
                before,
                after,
            } => JEffect::Home {
                path,
                before: after,
                after: before,
            },
            JEffect::Panic {
                path,
                before,
                after,
            } => JEffect::Panic {
                path,
                before: after,
                after: before,
            },
            JEffect::AurApproval {
                pkgbase,
                before,
                after,
            } => JEffect::AurApproval {
                pkgbase,
                before: after,
                after: before,
            },
            JEffect::AurPending {
                pkgbase,
                review,
                reversed,
            } => JEffect::AurPending {
                pkgbase,
                review,
                reversed: !reversed,
            },
            JEffect::AppimageSwitch {
                app,
                before,
                after,
                created,
                dropped,
                labels,
            } => JEffect::AppimageSwitch {
                app,
                before: after,
                after: before,
                created,
                dropped,
                labels,
            },
            JEffect::AppimageFile {
                path,
                hex,
                before,
                after,
            } => JEffect::AppimageFile {
                path,
                hex,
                before: after,
                after: before,
            },
            JEffect::AppimageTrash {
                path,
                trashed_as,
                info,
                sha256,
                into,
            } => JEffect::AppimageTrash {
                path,
                trashed_as,
                info,
                sha256,
                into: !into,
            },
            // The links belong to the call that made them; the other direction reports its own.
            JEffect::Unit {
                scope,
                unit,
                ops,
                before,
                after,
                reversed,
                stop_rank,
                ..
            } => JEffect::Unit {
                scope,
                unit,
                ops,
                before: after,
                after: before,
                links: Vec::new(),
                reversed: !reversed,
                stop_rank,
            },
        }
    }

    /// An undo that gives a file back looks for its place again: the folder may have been taken
    /// meanwhile, and nothing is ever written over a file.
    pub(crate) fn settled(self) -> JEffect {
        match self {
            JEffect::Quarantine {
                id,
                path,
                data,
                sha256,
                into: false,
                held,
            } => JEffect::Quarantine {
                path: qstore::restore_target(Path::new(&path))
                    .map_or(path, |p| p.to_string_lossy().into_owned()),
                id,
                data,
                sha256,
                into: false,
                held,
            },
            // The effect then says that the deleted `previous` does not come back.
            JEffect::AppimageSwitch {
                app,
                before,
                after,
                created,
                dropped,
                labels,
            } => JEffect::AppimageSwitch {
                after: appimage::store::App::from_dir(&app)
                    .map_or(after, |a| appimage::store::reachable(&a, after, dropped)),
                app,
                before,
                created,
                dropped,
                labels,
            },
            other => other,
        }
    }

    /// Drops the bytes a record no longer keeps.
    pub(crate) fn strip(&mut self) {
        match self {
            JEffect::Override { before, after, .. }
            | JEffect::File { before, after, .. }
            | JEffect::AppimageFile { before, after, .. } => {
                *before = None;
                *after = None;
            }
            JEffect::Portal { before, after, .. } => {
                *before = None;
                *after = None;
            }
            JEffect::PortalId { before, after, .. } => {
                *before = None;
                *after = None;
            }
            JEffect::Unit { links, .. } => links.clear(),
            JEffect::AurApproval { before, after, .. } => {
                *before = None;
                *after = None;
            }
            JEffect::AurPending { review, .. } => {
                review.warnings.clear();
                review.hosts.clear();
            }
            JEffect::Drift { .. }
            | JEffect::Known { .. }
            | JEffect::Home { .. }
            | JEffect::Panic { .. }
            | JEffect::Quarantine { .. }
            | JEffect::ScanAllow { .. }
            | JEffect::ScanPath { .. }
            | JEffect::AppimageSwitch { .. }
            | JEffect::AppimageTrash { .. } => {}
        }
    }

    /// A record read back from disk is not trusted: its names must still be ones the service would write.
    #[allow(clippy::too_many_lines)] // one arm per effect kind
    pub(crate) fn is_sane(&self) -> bool {
        match self {
            JEffect::Override {
                app, before, after, ..
            } => {
                valid_app(app, true)
                    && [before, after].iter().all(|text| {
                        text.as_ref()
                            .is_none_or(|t| t.len() as u64 <= MAX_FILE_BYTES)
                    })
            }
            JEffect::Portal {
                table,
                id,
                app,
                before,
                after,
            } => {
                PORTAL_TABLES.contains(&table.as_str())
                    && validate_field(id).is_ok()
                    && valid_app(app, false)
                    && [before, after]
                        .iter()
                        .all(|value| value.as_ref().is_none_or(|v| portal_value_ok(v)))
            }
            JEffect::PortalId {
                table,
                id,
                before,
                after,
            } => {
                PORTAL_TABLES.contains(&table.as_str())
                    && validate_field(id).is_ok()
                    && [before, after]
                        .iter()
                        .all(|state| state.as_ref().is_none_or(IdState::fits))
            }
            JEffect::Drift { key, .. } => validate_field(key).is_ok(),
            JEffect::Known { undo, .. } => match undo {
                KnownUndo::Ack { app, was_new } => {
                    validate_field(app).is_ok()
                        && was_new.len() <= MAX_KNOWN_KEYS
                        && was_new.iter().all(|(key, _)| validate_field(key).is_ok())
                }
                KnownUndo::Notify { app, .. } => validate_field(app).is_ok(),
            },
            JEffect::Unit { .. } => unit_actions::is_sane(self),
            JEffect::Quarantine {
                id, path, sha256, ..
            } => qstore::is_id(id) && is_hex64(sha256) && plain_path(path),
            JEffect::ScanAllow {
                sha256,
                signature,
                before,
                after,
            } => {
                is_hex64(sha256)
                    && valid_signature(signature)
                    && [before, after]
                        .iter()
                        .all(|entry| entry.as_ref().is_none_or(allow_entry_ok))
            }
            JEffect::ScanPath { path, .. } => plain_path(path),
            JEffect::AurApproval {
                pkgbase,
                before,
                after,
            } => {
                valid_pkgbase(pkgbase)
                    && [before, after].iter().all(|a| {
                        a.as_ref()
                            .is_none_or(|a| a.pkgbase == *pkgbase && a.files.len() <= MAX_AUR_FILES)
                    })
            }
            JEffect::AurPending {
                pkgbase, review, ..
            } => valid_pkgbase(pkgbase) && review.pkgbase == *pkgbase && review.key == *pkgbase,
            JEffect::File {
                kind,
                path,
                before,
                after,
                ..
            } => file_is_sane(kind, path, before.as_ref(), after.as_ref()),
            JEffect::Home { path, .. } => home_is_sane(path),
            JEffect::AppimageSwitch {
                app,
                before,
                after,
                labels,
                ..
            } => appimage::plan::switch_is_sane(app, *before, *after, labels),
            JEffect::AppimageFile {
                path,
                before,
                after,
                ..
            } => appimage::store::store_file_is_sane(path, [before.as_ref(), after.as_ref()]),
            JEffect::AppimageTrash {
                path,
                trashed_as,
                info,
                sha256,
                ..
            } => appimage::store::trash_is_sane(path, trashed_as, info, sha256),
            JEffect::Panic { path, .. } => panic_is_sane(path),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Before,
    After,
}

impl Side {
    fn opposite(self) -> Side {
        match self {
            Side::Before => Side::After,
            Side::After => Side::Before,
        }
    }

    pub(crate) fn pick<'a, T>(self, before: &'a T, after: &'a T) -> &'a T {
        match self {
            Side::Before => before,
            Side::After => after,
        }
    }
}

/// `app` is an application id; `global` too when `allow_global`; an empty id counts only when not `allow_global`
/// (a portal grant of the host itself).
fn valid_app(app: &str, allow_global: bool) -> bool {
    if allow_global {
        app == "global" || is_valid_app_id(app)
    } else {
        app.is_empty() || is_valid_app_id(app)
    }
}

fn portal_value_ok(value: &[String]) -> bool {
    value.len() <= MAX_PORTAL_VALUES && value.iter().all(|v| validate_field(v).is_ok())
}

/// Text the editor would write back as the same thing: no edge spaces, no `[` or `#` start.
fn plain_name(name: &str) -> bool {
    validate_field(name).is_ok()
        && name == name.trim()
        && !name.contains('=')
        && !name.starts_with(['[', '#'])
}

/// An `[Environment]` value is one string, not a list: `;` is plain text there. A backslash would
/// be read back as an escape.
fn plain_value(value: &str) -> bool {
    value.len() <= MAX_PORTAL_TEXT_BYTES
        && value == value.trim()
        && !value.chars().any(|c| c == '\\' || c.is_control())
}

fn plain_entry(entry: &str) -> bool {
    validate_field(entry).is_ok()
        && entry == entry.trim()
        && !entry.starts_with('!')
        && without_mode(entry) == entry
}

/// A desktop entry's file name: one path component, `.desktop`, no control character.
fn plain_entry_file(entry: &str) -> bool {
    entry.len() <= MAX_PROFILE_TEXT
        && entry.ends_with(".desktop")
        && !entry.starts_with('.')
        && !entry.contains('/')
        && !entry.chars().any(char::is_control)
}

fn bounded_text(text: &str, cap: usize) -> bool {
    !text.is_empty() && text.len() <= cap && !text.chars().any(char::is_control)
}

fn valid_signature(signature: &str) -> bool {
    (1..=512).contains(&signature.len()) && !signature.chars().any(char::is_control)
}

fn allow_entry_ok(entry: &AllowEntry) -> bool {
    is_hex64(&entry.sha256)
        && valid_signature(&entry.signature)
        && [&entry.name, &entry.from, &entry.at]
            .iter()
            .all(|s| s.len() <= 4096)
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate(action: &Action) -> Result<(), Reason> {
    let ok = match action {
        Action::FlatpakEntry {
            app,
            permission,
            entry,
            mode,
            state,
        } => {
            valid_app(app, true)
                && plain_entry(entry)
                && (mode.is_none() || *permission == Permission::Filesystems)
                // Flatpak only adds `persistent` paths: `!path` would be one more path, not a denial.
                && !(*permission == Permission::Persistent && *state == EntryState::Deny)
        }
        Action::FlatpakBus { app, name, .. } => valid_app(app, true) && plain_name(name),
        Action::FlatpakEnv { app, name, value } => {
            valid_app(app, true) && plain_name(name) && value.as_deref().is_none_or(plain_value)
        }
        Action::FlatpakReset { app } => valid_app(app, true),
        Action::PortalSet {
            table,
            id,
            app,
            value,
        } => {
            PORTAL_TABLES.contains(&table.as_str())
                && validate_field(id).is_ok()
                && !app.is_empty()
                && valid_app(app, false)
                && portal_value_ok(value)
        }
        Action::PortalDelete { table, id, app } => {
            PORTAL_TABLES.contains(&table.as_str())
                && validate_field(id).is_ok()
                && valid_app(app, false)
        }
        Action::ConnectionNotify { app, .. } => validate_field(app).is_ok(),
        Action::DestinationAck { app, keys } => {
            validate_field(app).is_ok()
                && keys.as_ref().is_none_or(|keys| {
                    (1..=calisto_proto::MAX_ACK_KEYS).contains(&keys.len())
                        && keys.iter().all(|key| validate_field(key).is_ok())
                })
        }
        Action::DriftAck { key } => validate_field(key).is_ok(),
        Action::UnitDisable { unit, .. }
        | Action::UnitMask { unit, .. }
        | Action::UnitStop { unit, .. } => valid_unit_name(unit),
        Action::QuarantineRestore { id, .. } | Action::QuarantineMove { id } => qstore::is_id(id),
        Action::ScanAllowRevoke { sha256, signature } => {
            is_hex64(sha256) && valid_signature(signature)
        }
        Action::ScanPathAdd { path } | Action::ScanPathRemove { path } => plain_path(path),
        Action::AurApprove {
            pkgbase,
            content_hash,
            typed,
        } => {
            valid_pkgbase(pkgbase)
                && valid_hash(content_hash)
                && typed.as_ref().is_none_or(|t| t.len() <= MAX_TYPED_BYTES)
        }
        Action::AurReject {
            pkgbase,
            content_hash,
        } => valid_pkgbase(pkgbase) && valid_hash(content_hash),
        Action::ProfileCreate { entry } => plain_entry_file(entry),
        Action::ProfileSet { name, .. }
        | Action::ProfilePortal { name, .. }
        | Action::ProfileRemove { name } => is_valid_profile_name(name),
        Action::ProfilePath { name, path, .. } => {
            is_valid_profile_name(name) && bounded_text(path, MAX_PROFILE_TEXT)
        }
        Action::ProfileBus { name, bus_name, .. } => {
            is_valid_profile_name(name) && bounded_text(bus_name, MAX_BUS_NAME)
        }
        Action::Panic { .. } => true,
        // Served by the AppImage code, never by this engine.
        Action::AppimageInstall { .. }
        | Action::AppimageUpdate { .. }
        | Action::AppimageRollback { .. }
        | Action::AppimageRemove { .. }
        | Action::AppimageKeyAccept { .. }
        | Action::AppimageKeyReject { .. }
        | Action::AppimageCancel { .. }
        | Action::AppimageDismiss { .. } => false,
        // Served by the session service, which alone talks to the document portal.
        Action::HandedWithdraw { .. } => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Reason::InvalidTarget)
    }
}

/// The override file of `app`, built from a checked id only.
pub(crate) fn override_path(roots: &Roots, app: &str) -> Option<PathBuf> {
    valid_app(app, true).then(|| roots.overrides.join(app))
}

/// The override as it is now. A link, a directory or any other file kind is refused, and nothing
/// is read through it.
pub(crate) fn read_override(path: &Path) -> Result<Option<String>, Fail> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(failed(Reason::Io)),
    };
    if !meta.file_type().is_file() {
        return Err(refused(Reason::InvalidTarget));
    }
    let bytes = match read_capped(path, MAX_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(e) => {
            return match e.kind() {
                io::ErrorKind::NotFound => Ok(None),
                io::ErrorKind::InvalidData => Err(refused(Reason::TooLarge)),
                io::ErrorKind::InvalidInput => Err(refused(Reason::InvalidTarget)),
                _ => Err(failed(Reason::Io)),
            };
        }
    };
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| refused(Reason::InvalidTarget))
}

fn write_override(path: &Path, text: Option<&str>, hint: Option<u32>) -> Result<(), Reason> {
    let Some(text) = text else {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Reason::Io),
            _ => Ok(()),
        };
    };
    if let Some(dir) = path.parent() {
        create_dir_mode(dir, NEW_DIR_MODE).map_err(|_| Reason::Io)?;
    }
    let mode = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        }
        _ => hint.unwrap_or(NEW_FILE_MODE),
    };
    write_atomic_mode(path, text.as_bytes(), mode).map_err(|_| Reason::Io)
}

fn drift_state_of(roots: &Roots) -> (Vec<DriftItem>, Vec<String>) {
    (
        peek_state(&roots.drift_state).unwrap_or_default(),
        read_acks(&acks_path(&roots.drift_state)),
    )
}

/// Puts the key in the acknowledged state (out of the list, into the acks) or back (into the list at
/// `index`, out of the acks).
fn set_acked(
    roots: &Roots,
    key: &str,
    item: &DriftItem,
    index: usize,
    acked: bool,
) -> Result<(), Reason> {
    let acks_file = acks_path(&roots.drift_state);
    let (mut list, mut acks) = drift_state_of(roots);
    let (list_was, acks_was) = (list.clone(), acks.clone());
    if acked {
        if !acks.iter().any(|k| k == key) {
            acks.push(key.to_owned());
        }
        list.retain(|i| i.key != key);
    } else {
        acks.retain(|k| k != key);
        if !list.iter().any(|i| i.key == key) {
            list.insert(index.min(list.len()), item.clone());
        }
    }
    let write_list = || {
        if list == list_was {
            return Ok(());
        }
        write_state(&roots.drift_state, &list).map_err(|_| Reason::Io)
    };
    let write_acks_file = || {
        if acks == acks_was {
            return Ok(());
        }
        write_acks(&acks_file, &acks).map_err(|_| Reason::Io)
    };
    // The key is never in neither place: acknowledge first, restore the list first.
    if acked {
        write_acks_file()?;
        write_list()
    } else {
        write_list()?;
        write_acks_file()
    }
}

/// Does the target hold the value this effect has on `side`?
#[allow(clippy::too_many_lines)] // one arm per effect kind
pub(crate) fn matches(
    effect: &JEffect,
    side: Side,
    roots: &Roots,
    portal: &dyn PortalStore,
) -> Result<bool, Reason> {
    match effect {
        JEffect::Override {
            app, before, after, ..
        } => {
            let path = override_path(roots, app).ok_or(Reason::InvalidTarget)?;
            match read_override(&path) {
                Ok(current) => Ok(current == *side.pick(before, after)),
                Err((ResultStatus::Refused, _)) => Ok(false),
                Err((_, reason)) => Err(reason),
            }
        }
        JEffect::Portal {
            table,
            id,
            app,
            before,
            after,
        } => Ok(portal.lookup(table, id)?.get(app) == side.pick(before, after).as_ref()),
        JEffect::PortalId {
            table,
            id,
            before,
            after,
        } => Ok(portal.id_state(table, id)? == *side.pick(before, after)),
        JEffect::File {
            path,
            before,
            after,
            ..
        } => file_matches(path, side.pick(before, after).as_ref()),
        JEffect::Panic {
            path,
            before,
            after,
        } => Ok(crate::panic::present(path) == *side.pick(before, after)),
        JEffect::Quarantine {
            id,
            path,
            sha256,
            into,
            ..
        } => qstore::holds(
            roots,
            id,
            Path::new(path),
            sha256,
            (side == Side::After) == *into,
        ),
        JEffect::ScanAllow {
            sha256,
            signature,
            before,
            after,
        } => {
            let list = load_allow(roots).map_err(|(_, reason)| reason)?;
            Ok(list.matches(sha256, signature) == side.pick(before, after).is_some())
        }
        JEffect::ScanPath {
            path,
            before,
            after,
        } => {
            let added = peek_added(&roots.scan.paths).contains(&PathBuf::from(path));
            Ok(added == *side.pick(before, after))
        }
        JEffect::AppimageSwitch {
            app,
            before,
            after,
            dropped,
            ..
        } => appimage::store::switch_matches(app, *side.pick(before, after), *dropped),
        JEffect::AppimageFile {
            path,
            hex,
            before,
            after,
        } => appimage::store::store_file_matches(path, *hex, side.pick(before, after).as_ref()),
        JEffect::AppimageTrash {
            path,
            trashed_as,
            sha256,
            into,
            ..
        } => Ok(appimage::store::trash_matches(
            path,
            trashed_as,
            sha256,
            (side == Side::After) == *into,
        )),
        // The store reverts what is still there and leaves what left the set, and a review is put
        // back only when nothing newer took its place: both always hold. So does a home, which holds the
        // application's own files.
        JEffect::Known { .. } | JEffect::AurPending { .. } | JEffect::Home { .. } => Ok(true),
        JEffect::AurApproval {
            pkgbase,
            before,
            after,
        } => {
            let store = portal.aur().ok_or(Reason::InvalidTarget)?;
            Ok(store.approval(pkgbase).as_ref() == side.pick(before, after).as_deref())
        }
        JEffect::Unit { .. } => {
            let units = portal.units().ok_or(Reason::InvalidTarget)?;
            unit_actions::at_side(units, effect, side)
        }
        JEffect::Drift {
            key, after_acked, ..
        } => {
            let acked = match side {
                Side::After => *after_acked,
                Side::Before => !*after_acked,
            };
            let (list, acks) = drift_state_of(roots);
            let in_acks = acks.iter().any(|k| k == key);
            let in_list = list.iter().any(|i| i.key == *key);
            Ok(if acked {
                in_acks && !in_list
            } else {
                !in_acks && in_list
            })
        }
    }
}

/// The exemption list as it is now; an absent file is an empty list.
fn load_allow(roots: &Roots) -> Result<Allow, Fail> {
    if !roots.scan.ready() {
        return Err(refused(Reason::Disabled));
    }
    Allow::load(&roots.scan.allow).map_err(|_| failed(Reason::Io))
}

fn apply_scan_allow(
    roots: &Roots,
    sha256: &str,
    signature: &str,
    entry: Option<&AllowEntry>,
) -> Result<(), Reason> {
    let mut list = load_allow(roots).map_err(|(_, reason)| reason)?;
    match entry {
        Some(entry) => {
            if !list.add(entry.clone()) {
                return Err(Reason::TooLarge);
            }
        }
        None => {
            list.remove(sha256, signature);
        }
    }
    list.save(&roots.scan.allow).map_err(|_| Reason::Io)
}

fn apply_scan_path(roots: &Roots, path: &str, present: bool) -> Result<(), Reason> {
    let path = PathBuf::from(path);
    let mut added = peek_added(&roots.scan.paths);
    added.retain(|p| *p != path);
    if present {
        added.push(path);
    }
    save_added(&roots.scan.paths, &added).map_err(|_| Reason::Io)
}

#[allow(clippy::too_many_lines)] // one arm per effect kind
fn apply(
    effect: &JEffect,
    side: Side,
    roots: &Roots,
    portal: &dyn PortalStore,
) -> Result<(), Reason> {
    match effect {
        JEffect::Override {
            app,
            before,
            after,
            before_mode,
            after_mode,
            ..
        } => {
            let path = override_path(roots, app).ok_or(Reason::InvalidTarget)?;
            write_override(
                &path,
                side.pick(before, after).as_deref(),
                *side.pick(before_mode, after_mode),
            )
        }
        JEffect::Portal {
            table,
            id,
            app,
            before,
            after,
        } => match side.pick(before, after) {
            Some(value) => portal.set(table, id, app, value),
            None => portal.delete(table, id, app),
        },
        JEffect::PortalId {
            table,
            id,
            before,
            after,
        } => match side.pick(before, after) {
            Some(state) => portal.put(table, id, state),
            None => portal.delete(table, id, ""),
        },
        JEffect::Drift {
            key,
            item,
            index,
            after_acked,
        } => {
            let acked = match side {
                Side::After => *after_acked,
                Side::Before => !*after_acked,
            };
            set_acked(roots, key, item, *index, acked)
        }
        // Unit effects run through `unit_actions`, which orders their calls across effects.
        JEffect::Unit { .. } => Err(Reason::InvalidTarget),
        JEffect::Quarantine {
            id,
            path,
            sha256,
            into,
            held,
            ..
        } => qstore::apply(
            roots,
            id,
            Path::new(path),
            sha256,
            (side == Side::After) == *into,
            if *held {
                RecState::Held
            } else {
                RecState::Restored
            },
        ),
        JEffect::ScanAllow {
            sha256,
            signature,
            before,
            after,
        } => apply_scan_allow(roots, sha256, signature, side.pick(before, after).as_ref()),
        JEffect::ScanPath {
            path,
            before,
            after,
        } => apply_scan_path(roots, path, *side.pick(before, after)),
        JEffect::AurApproval {
            pkgbase,
            before,
            after,
        } => {
            let store = portal.aur().ok_or(Reason::InvalidTarget)?;
            store.set_approval(pkgbase, side.pick(before, after).as_deref())
        }
        JEffect::AurPending {
            pkgbase,
            review,
            reversed,
        } => {
            let store = portal.aur().ok_or(Reason::InvalidTarget)?;
            // Forward is the action itself, which takes the review away; backward puts it back.
            if *reversed == (side == Side::After) {
                store.restore_pending(review)
            } else if store
                .pending(pkgbase)
                .is_none_or(|now| now.content_hash == review.content_hash)
            {
                // A newer review of other content, written meanwhile, is not the one answered.
                store.drop_pending(pkgbase)
            } else {
                Ok(())
            }
        }
        JEffect::File {
            kind,
            path,
            before,
            after,
            before_mode,
            after_mode,
        } => apply_file(
            kind,
            path,
            side.pick(before, after).as_deref(),
            *side.pick(before_mode, after_mode),
        ),
        JEffect::Home {
            path,
            before,
            after,
        } => apply_home(path, *side.pick(before, after)),
        JEffect::Panic {
            path,
            before,
            after,
        } => apply_panic(path, *side.pick(before, after)),
        JEffect::AppimageSwitch {
            app,
            before,
            after,
            dropped,
            ..
        } => appimage::store::apply_switch(
            app,
            *side.pick(before, after),
            *dropped,
            portal.appimages(),
        ),
        JEffect::AppimageFile {
            path,
            hex,
            before,
            after,
        } => appimage::store::apply_store_file(path, *hex, side.pick(before, after).as_deref()),
        JEffect::AppimageTrash {
            path,
            trashed_as,
            info,
            into,
            ..
        } => appimage::store::apply_trash(path, trashed_as, info, (side == Side::After) == *into),
        JEffect::Known { undo, on, reversed } => {
            let store = portal.known().ok_or(Reason::InvalidTarget)?;
            // Forward is the action itself; backward is its undo.
            if *reversed == (side == Side::After) {
                store.revert(undo);
            } else {
                match undo {
                    KnownUndo::Ack { app, was_new } => {
                        let keys: Vec<String> =
                            was_new.iter().map(|(key, _)| key.clone()).collect();
                        store.ack(app, &keys);
                    }
                    KnownUndo::Notify { app, .. } => store.notify(app, *on),
                }
            }
            Ok(())
        }
    }
}

/// Runs the effects in order on `side`. On a failure everything done so far, the failed one
/// included, goes back to the other side, and the reason comes back.
pub(crate) fn execute(
    effects: &[JEffect],
    side: Side,
    roots: &Roots,
    portal: &dyn PortalStore,
) -> Result<(), Rollback> {
    for (index, effect) in effects.iter().enumerate() {
        if let Err(reason) = apply(effect, side, roots, portal) {
            let mut complete = true;
            for done in effects[..=index].iter().rev() {
                complete &= apply(done, side.opposite(), roots, portal).is_ok();
            }
            return Err(Rollback { reason, complete });
        }
    }
    Ok(())
}

/// Why `execute` stopped, and whether everything it had done went back. When it did not, the
/// journal keeps the record so `undo` can finish the job.
pub(crate) struct Rollback {
    pub(crate) reason: Reason,
    pub(crate) complete: bool,
}

struct FileDoc {
    mode: Option<u32>,
    app: String,
    path: PathBuf,
    original: Option<String>,
    doc: OverrideDoc,
    touched: bool,
}

impl FileDoc {
    /// The text this file would have now.
    fn text(&self) -> Option<String> {
        if self.touched {
            self.doc.to_text()
        } else {
            self.original.clone()
        }
    }
}

/// Portal grants of one `(table, id)`: app to (value before, value now).
type Grants = BTreeMap<String, (Option<Vec<String>>, Option<Vec<String>>)>;

struct DriftSim {
    list: Vec<DriftItem>,
    acks: Vec<String>,
}

/// The exemption list as it was and as the batch has left it so far.
struct AllowSim {
    before: Allow,
    now: Allow,
}

/// The added watched folders, likewise.
struct PathSim {
    before: Vec<PathBuf>,
    now: Vec<PathBuf>,
}

struct Plan {
    effects: Vec<JEffect>,
    warnings: Vec<Warning>,
}

/// Applies the actions to in-memory copies of what they touch, in order, and keeps what changed.
struct Planner<'a> {
    roots: &'a Roots,
    portal: &'a dyn PortalStore,
    now: &'a str,
    quarantine_effects: Vec<JEffect>,
    /// Quarantine ids a batch touched: one change each.
    quarantine_ids: BTreeSet<String>,
    allow: Option<AllowSim>,
    scan_paths: Option<PathSim>,
    files: Vec<FileDoc>,
    grants: BTreeMap<(String, String), Grants>,
    drift: Option<DriftSim>,
    drift_effects: Vec<JEffect>,
    known_effects: Vec<JEffect>,
    aur_effects: Vec<JEffect>,
    broad: bool,
    /// Ids a batch touched, and ids it wiped whole: the two never mix in one batch.
    portal_touched: BTreeSet<(String, String)>,
    portal_wiped: BTreeSet<(String, String)>,
    wipe_effects: Vec<JEffect>,
    /// Profile, launcher and panic-flag files as this batch has left them.
    profile_files: Overlay,
    /// The files a refused profile action names; the result carries them.
    naming: Vec<Effect>,
}

/// Why a plan stopped, and the files that stopped it.
struct Refusal {
    fail: Fail,
    naming: Vec<Effect>,
}

impl From<Fail> for Refusal {
    fn from(fail: Fail) -> Self {
        Refusal {
            fail,
            naming: Vec::new(),
        }
    }
}

impl Refusal {
    fn result(self, dry_run: bool) -> ActionResult {
        let (status, reason) = self.fail;
        let mut result = ActionResult::failure(status, reason, dry_run);
        result.effects = self.naming;
        result
    }
}

impl<'a> Planner<'a> {
    fn new(roots: &'a Roots, portal: &'a dyn PortalStore, now: &'a str) -> Self {
        Planner {
            roots,
            portal,
            now,
            aur_effects: Vec::new(),
            quarantine_effects: Vec::new(),
            quarantine_ids: BTreeSet::new(),
            allow: None,
            scan_paths: None,
            files: Vec::new(),
            grants: BTreeMap::new(),
            drift: None,
            drift_effects: Vec::new(),
            known_effects: Vec::new(),
            broad: false,
            portal_touched: BTreeSet::new(),
            portal_wiped: BTreeSet::new(),
            wipe_effects: Vec::new(),
            profile_files: Overlay::default(),
            naming: Vec::new(),
        }
    }

    fn file(&mut self, app: &str) -> Result<usize, Fail> {
        if let Some(index) = self.files.iter().position(|f| f.app == app) {
            return Ok(index);
        }
        let path = override_path(self.roots, app).ok_or(refused(Reason::InvalidTarget))?;
        let original = read_override(&path)?;
        let doc = original
            .as_deref()
            .map(OverrideDoc::parse)
            .unwrap_or_default();
        let mode = std::fs::symlink_metadata(&path).ok().map(|meta| {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o7777
        });
        self.files.push(FileDoc {
            mode,
            app: app.to_owned(),
            path,
            original,
            doc,
            touched: false,
        });
        Ok(self.files.len() - 1)
    }

    fn metadata(&self, app: &str) -> Option<KeyFile> {
        self.roots.installations.iter().find_map(|installation| {
            let path = installation
                .join("app")
                .join(app)
                .join("current/active/metadata");
            let bytes = read_capped(&path, MAX_METADATA_BYTES).ok()?;
            String::from_utf8(bytes).ok().map(|t| parse_keyfile(&t))
        })
    }

    /// The global override as this batch has left it so far.
    fn global_text(&self) -> Option<String> {
        if let Some(file) = self.files.iter().find(|f| f.app == "global") {
            return file.text();
        }
        let path = override_path(self.roots, "global")?;
        read_override(&path).ok().flatten()
    }

    /// Do the layers below the application's own override hold the entry?
    fn lower_has(&self, app: &str, permission: Permission, entry: &str) -> bool {
        if app == "global" {
            return false;
        }
        let metadata = self.metadata(app).unwrap_or_default();
        let global = self.global_text().map(|text| parse_keyfile(&text));
        effective(&metadata, global.as_ref(), None).iter().any(|p| {
            p.permission == permission.key()
                && p.value.iter().any(|value| without_mode(value) == entry)
        })
    }

    fn grants_of(&mut self, table: &str, id: &str) -> Result<&mut Grants, Fail> {
        let key = (table.to_owned(), id.to_owned());
        if !self.grants.contains_key(&key) {
            let found = self.portal.lookup(table, id).map_err(failed)?;
            let grants = found
                .into_iter()
                .map(|(app, value)| (app, (Some(value.clone()), Some(value))))
                .collect();
            self.grants.insert(key.clone(), grants);
        }
        Ok(self.grants.entry(key).or_default())
    }

    /// The pending review of `pkgbase` that the person looked at (`content_hash`), once per batch.
    fn aur_pending(&self, pkgbase: &str, content_hash: &str) -> Result<PendingReview, Fail> {
        let store = self.portal.aur().ok_or(refused(Reason::InvalidTarget))?;
        let already = self
            .aur_effects
            .iter()
            .any(|e| matches!(e, JEffect::AurPending { pkgbase: other, .. } if other == pkgbase));
        if already {
            return Err(refused(Reason::InvalidTarget));
        }
        let pending = store.pending(pkgbase).ok_or(refused(Reason::NotPending))?;
        if pending.content_hash != content_hash {
            return Err(refused(Reason::Changed));
        }
        Ok(pending)
    }

    /// The approval the terminal would write for the pending review, after the checks the terminal
    /// makes: the package is the one reviewed, and a serious report has its name typed.
    fn aur_approve(
        &mut self,
        pkgbase: &str,
        content_hash: &str,
        typed: Option<&str>,
    ) -> Result<(), Fail> {
        let pending = self.aur_pending(pkgbase, content_hash)?;
        let store = self.portal.aur().ok_or(refused(Reason::InvalidTarget))?;
        let dir = store.read_dir(&pending.dir).map_err(|reason| {
            if reason == Reason::Changed {
                refused(reason)
            } else {
                failed(reason)
            }
        })?;
        if dir.content != pending.content_hash {
            return Err(refused(Reason::Changed));
        }
        // A host list cut at 32 would write a smaller approval than the terminal does.
        if pending.hosts_more > 0 {
            return Err(refused(Reason::InvalidTarget));
        }
        // A report cut at 32 warnings may have hidden a serious one.
        let serious = pending.warnings_more > 0
            || pending
                .warnings
                .iter()
                .any(|w| w.severity == PendingSeverity::Serious);
        if serious && typed != Some(pkgbase) {
            return Err(refused(Reason::TypedMismatch));
        }
        let previous = store.approval(pkgbase);
        let after = approval_of(&pending, dir, previous.as_ref(), self.now)?;
        self.aur_effects.push(JEffect::AurApproval {
            pkgbase: pkgbase.to_owned(),
            before: previous.map(Box::new),
            after: Some(Box::new(after)),
        });
        self.aur_effects.push(JEffect::AurPending {
            pkgbase: pkgbase.to_owned(),
            review: pending,
            reversed: false,
        });
        Ok(())
    }

    /// What a v3 action would change in the known destinations; an unknown application is refused.
    fn known_peek(&self, action: &Action, app: &str) -> Result<Option<KnownUndo>, Fail> {
        let store = self.portal.known().ok_or(refused(Reason::InvalidTarget))?;
        if !store.knows(app) {
            return Err(refused(Reason::InvalidTarget));
        }
        Ok(store.peek(action))
    }

    /// The antivirus actions need their directories; `id` may be touched once per batch.
    fn scan_ready(&mut self, id: Option<&str>) -> Result<(), Fail> {
        if !self.roots.scan.ready() {
            return Err(refused(Reason::Disabled));
        }
        match id {
            Some(id) if !self.quarantine_ids.insert(id.to_owned()) => {
                Err(refused(Reason::InvalidTarget))
            }
            _ => Ok(()),
        }
    }

    fn allow_sim(&mut self) -> Result<&mut AllowSim, Fail> {
        if self.allow.is_none() {
            let list = load_allow(self.roots)?;
            self.allow = Some(AllowSim {
                before: list.clone(),
                now: list,
            });
        }
        self.allow.as_mut().ok_or(failed(Reason::Io))
    }

    fn path_sim(&mut self) -> &mut PathSim {
        let file = &self.roots.scan.paths;
        self.scan_paths.get_or_insert_with(|| {
            let list = peek_added(file);
            PathSim {
                before: list.clone(),
                now: list,
            }
        })
    }

    fn drift(&mut self) -> &mut DriftSim {
        let roots = self.roots;
        self.drift.get_or_insert_with(|| {
            let (list, acks) = drift_state_of(roots);
            DriftSim { list, acks }
        })
    }

    #[allow(clippy::too_many_lines)]
    fn step(&mut self, action: &Action) -> Result<(), Fail> {
        match action {
            Action::FlatpakEntry {
                app,
                permission,
                entry,
                mode,
                state,
            } => {
                // In `global` the layer below is every application's own metadata: a deny is
                // always written.
                let lower = app == "global" || self.lower_has(app, *permission, entry);
                let index = self.file(app)?;
                let file = &mut self.files[index];
                let changed = file.doc.set_entry(*permission, entry, *mode, *state, lower);
                file.touched |= changed;
                if changed
                    && *state == EntryState::Grant
                    && is_broad(
                        permission.key(),
                        &[mode
                            .map_or_else(|| entry.clone(), |m| format!("{entry}:{}", mode_str(m)))],
                    )
                {
                    self.broad = true;
                }
            }
            Action::FlatpakBus {
                app,
                bus,
                name,
                policy,
            } => {
                let index = self.file(app)?;
                let file = &mut self.files[index];
                let changed = file.doc.set_bus(*bus, name, *policy);
                file.touched |= changed;
                let word = match policy {
                    BusPolicy::Talk => "talk",
                    BusPolicy::Own => "own",
                    _ => "",
                };
                if changed
                    && *bus == Bus::Session
                    && !word.is_empty()
                    && is_broad("session_bus", &[format!("{name}={word}")])
                {
                    self.broad = true;
                }
            }
            Action::FlatpakEnv { app, name, value } => {
                let index = self.file(app)?;
                let file = &mut self.files[index];
                let changed = file.doc.set_env(name, value.as_deref());
                file.touched |= changed;
            }
            Action::FlatpakReset { app } => {
                let index = self.file(app)?;
                let file = &mut self.files[index];
                file.doc = OverrideDoc::default();
                file.touched = true;
            }
            Action::PortalSet {
                table,
                id,
                app,
                value,
            } => {
                let key = (table.clone(), id.clone());
                if self.portal_wiped.contains(&key) {
                    return Err(refused(Reason::InvalidTarget));
                }
                self.portal_touched.insert(key);
                let grants = self.grants_of(table, id)?;
                grants.entry(app.clone()).or_default().1 = Some(value.clone());
            }
            Action::PortalDelete { table, id, app } => {
                let key = (table.clone(), id.clone());
                if self.portal_wiped.contains(&key)
                    || (app.is_empty() && self.portal_touched.contains(&key))
                {
                    return Err(refused(Reason::InvalidTarget));
                }
                if app.is_empty() {
                    // The whole id goes in one store call, and its data is kept to put it back.
                    self.portal_wiped.insert(key);
                    if let Some(state) = self.portal.id_state(table, id).map_err(failed)? {
                        if !state.fits() {
                            return Err(refused(Reason::TooLarge));
                        }
                        self.wipe_effects.push(JEffect::PortalId {
                            table: table.clone(),
                            id: id.clone(),
                            before: Some(state),
                            after: None,
                        });
                    }
                    return Ok(());
                }
                self.portal_touched.insert(key);
                let grants = self.grants_of(table, id)?;
                if let Some(grant) = grants.get_mut(app) {
                    grant.1 = None;
                }
            }
            Action::QuarantineRestore { id, allow } => {
                self.scan_ready(Some(id))?;
                let (effect, entry) = qstore::plan_restore(self.roots, id, *allow, self.now)?;
                self.quarantine_effects.push(effect);
                if let Some(entry) = entry
                    && !self.allow_sim()?.now.add(entry)
                {
                    return Err(refused(Reason::TooLarge));
                }
            }
            Action::QuarantineMove { id } => {
                self.scan_ready(Some(id))?;
                let effect = qstore::plan_move_held(self.roots, id)?;
                self.quarantine_effects.push(effect);
            }
            Action::ScanAllowRevoke { sha256, signature } => {
                self.scan_ready(None)?;
                self.allow_sim()?.now.remove(sha256, signature);
            }
            Action::ScanPathAdd { path } => {
                self.scan_ready(None)?;
                let path = PathBuf::from(path);
                if !valid_watch(&path, &self.roots.scan.home, &self.roots.scan.quarantine) {
                    return Err(refused(Reason::InvalidTarget));
                }
                let sim = self.path_sim();
                if !sim.now.contains(&path) {
                    if sim.now.len() >= MAX_ADDED {
                        return Err(refused(Reason::TooLarge));
                    }
                    sim.now.push(path);
                }
            }
            Action::ScanPathRemove { path } => {
                self.scan_ready(None)?;
                let path = PathBuf::from(path);
                let sim = self.path_sim();
                let Some(index) = sim.now.iter().position(|p| *p == path) else {
                    return Err(refused(Reason::InvalidTarget));
                };
                sim.now.remove(index);
            }
            Action::DriftAck { key } => {
                let sim = self.drift();
                if sim.acks.iter().any(|k| k == key) {
                    return Ok(());
                }
                let Some(index) = sim.list.iter().position(|i| i.key == *key) else {
                    return Err(refused(Reason::InvalidTarget));
                };
                let item = sim.list.remove(index);
                sim.acks.push(key.clone());
                self.drift_effects.push(JEffect::Drift {
                    key: key.clone(),
                    item,
                    index,
                    after_acked: true,
                });
            }
            Action::AurApprove {
                pkgbase,
                content_hash,
                typed,
            } => self.aur_approve(pkgbase, content_hash, typed.as_deref())?,
            Action::AurReject {
                pkgbase,
                content_hash,
            } => {
                let pending = self.aur_pending(pkgbase, content_hash)?;
                self.aur_effects.push(JEffect::AurPending {
                    pkgbase: pkgbase.clone(),
                    review: pending,
                    reversed: false,
                });
            }
            Action::ConnectionNotify { app, on } => {
                let undo = self.known_peek(action, app)?;
                if let Some(undo) = undo {
                    self.known_effects.push(JEffect::Known {
                        undo,
                        on: *on,
                        reversed: false,
                    });
                }
            }
            Action::ProfileCreate { .. }
            | Action::ProfileSet { .. }
            | Action::ProfilePath { .. }
            | Action::ProfilePortal { .. }
            | Action::ProfileBus { .. }
            | Action::ProfileRemove { .. }
            | Action::Panic { .. } => {
                let planner = self
                    .portal
                    .profiles()
                    .ok_or(refused(Reason::InvalidTarget))?;
                if let Err(PlanFail {
                    status,
                    reason,
                    naming,
                }) = planner.plan(action, &mut self.profile_files)
                {
                    self.naming = naming;
                    return Err((status, reason));
                }
            }
            Action::DestinationAck { app, .. } => {
                let undo = self.known_peek(action, app)?;
                if let Some(undo) = undo {
                    self.known_effects.push(JEffect::Known {
                        undo,
                        on: None,
                        reversed: false,
                    });
                }
            }
            // `run` sends unit batches to `unit_actions`; a mixed batch never gets here.
            // The AppImage actions are served by the AppImage code; `validate` refused them already.
            Action::UnitDisable { .. }
            | Action::UnitMask { .. }
            | Action::UnitStop { .. }
            | Action::AppimageInstall { .. }
            | Action::AppimageUpdate { .. }
            | Action::AppimageRollback { .. }
            | Action::AppimageRemove { .. }
            | Action::AppimageKeyAccept { .. }
            | Action::AppimageKeyReject { .. }
            | Action::AppimageCancel { .. }
            | Action::AppimageDismiss { .. }
            | Action::HandedWithdraw { .. } => {
                return Err(refused(Reason::InvalidTarget));
            }
        }
        Ok(())
    }

    /// Does this override turn on a broad grant that was off? Looks at the layers, so a reset or a
    /// `default` that lifts a denial counts.
    fn broadens(&self, app: &str, before: Option<&str>, after: Option<&str>) -> bool {
        let metadata = self.metadata(app).unwrap_or_default();
        let global = if app == "global" {
            None
        } else {
            self.global_text().map(|text| parse_keyfile(&text))
        };
        let broad_set = |own: Option<&str>| -> BTreeSet<(String, String)> {
            let own = own.map(parse_keyfile);
            effective(&metadata, global.as_ref(), own.as_ref())
                .into_iter()
                .flat_map(|p| {
                    let permission = p.permission;
                    p.value
                        .into_iter()
                        .filter(|v| is_broad(&permission, std::slice::from_ref(v)))
                        .map(|v| (permission.clone(), v))
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let was = broad_set(before);
        broad_set(after).difference(&was).next().is_some()
    }

    fn finish(self) -> Result<Plan, Fail> {
        let mut effects = Vec::new();
        let mut broad = self.broad;
        for file in &self.files {
            let after = file.text();
            if after
                .as_ref()
                .is_some_and(|t| t.len() as u64 > MAX_FILE_BYTES)
            {
                return Err(refused(Reason::TooLarge));
            }
            if after != file.original {
                if self.broadens(&file.app, file.original.as_deref(), after.as_deref()) {
                    broad = true;
                }
                effects.push(JEffect::Override {
                    app: file.app.clone(),
                    path: std::path::absolute(&file.path)
                        .unwrap_or_else(|_| file.path.clone())
                        .to_string_lossy()
                        .into_owned(),
                    before: file.original.clone(),
                    after,
                    before_mode: file.mode,
                    after_mode: None,
                });
            }
        }
        effects.extend(self.wipe_effects);
        for ((table, id), grants) in self.grants {
            for (app, (before, after)) in grants {
                if before != after {
                    effects.push(JEffect::Portal {
                        table: table.clone(),
                        id: id.clone(),
                        app,
                        before,
                        after,
                    });
                }
            }
        }
        effects.extend(self.drift_effects);
        effects.extend(self.known_effects);
        effects.extend(self.quarantine_effects);
        if let Some(sim) = &self.allow {
            effects.extend(allow_effects(sim));
        }
        if let Some(sim) = &self.scan_paths {
            effects.extend(path_effects(sim));
        }
        effects.extend(self.aur_effects);
        effects.extend(self.profile_files.into_effects());
        let portal_effects = effects
            .iter()
            .filter(|e| matches!(e, JEffect::Portal { .. } | JEffect::PortalId { .. }))
            .count();
        if portal_effects > MAX_PORTAL_EFFECTS {
            return Err(refused(Reason::TooLarge));
        }
        Ok(Plan {
            effects,
            warnings: if broad {
                vec![Warning::Broad]
            } else {
                Vec::new()
            },
        })
    }
}

fn is_unit_action(action: &Action) -> bool {
    matches!(
        action,
        Action::UnitDisable { .. } | Action::UnitMask { .. } | Action::UnitStop { .. }
    )
}

fn allow_effects(sim: &AllowSim) -> Vec<JEffect> {
    let removed = sim
        .before
        .entries()
        .iter()
        .filter(|entry| !sim.now.matches(&entry.sha256, &entry.signature))
        .map(|entry| JEffect::ScanAllow {
            sha256: entry.sha256.clone(),
            signature: entry.signature.clone(),
            before: Some(entry.clone()),
            after: None,
        });
    let added = sim
        .now
        .entries()
        .iter()
        .filter(|entry| !sim.before.matches(&entry.sha256, &entry.signature))
        .map(|entry| JEffect::ScanAllow {
            sha256: entry.sha256.clone(),
            signature: entry.signature.clone(),
            before: None,
            after: Some(entry.clone()),
        });
    removed.chain(added).collect()
}

fn path_effects(sim: &PathSim) -> Vec<JEffect> {
    let removed = sim
        .before
        .iter()
        .filter(|p| !sim.now.contains(p))
        .map(|p| (p, true, false));
    let added = sim
        .now
        .iter()
        .filter(|p| !sim.before.contains(p))
        .map(|p| (p, false, true));
    removed
        .chain(added)
        .map(|(path, before, after)| JEffect::ScanPath {
            path: path.to_string_lossy().into_owned(),
            before,
            after,
        })
        .collect()
}

fn parse_word<T: serde::de::DeserializeOwned>(word: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(word.to_owned())).ok()
}

/// The approval record `pending` leads to. A `gate` review writes what a terminal review writes
/// (rules accepted, hosts, maintainer, version; `network_in_build` and the payload kinds stay as
/// the earlier approval had them). A `payload` review adds its kinds to the approval of the same
/// content; without one it has nothing to add to.
fn approval_of(
    pending: &PendingReview,
    dir: DirState,
    previous: Option<&Approval>,
    now: &str,
) -> Result<Approval, Fail> {
    match pending.kind {
        PendingKind::Gate => {
            let accepted: Option<BTreeSet<RuleId>> = pending
                .warnings
                .iter()
                .map(|w| parse_word::<RuleId>(&w.rule))
                .collect();
            Ok(Approval {
                pkgbase: pending.pkgbase.clone(),
                content: dir.content,
                commit: dir.commit,
                version: pending.version.clone(),
                approved_at: now.to_owned(),
                maintainer: pending.maintainer.clone(),
                hosts: pending
                    .hosts
                    .iter()
                    .map(|h| h.name.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                accepted: accepted
                    .ok_or(refused(Reason::InvalidTarget))?
                    .into_iter()
                    .collect(),
                network_in_build: previous.is_some_and(|p| p.network_in_build),
                payload: previous.map(|p| p.payload.clone()).unwrap_or_default(),
                files: dir.files,
                packagelist: Vec::new(),
            })
        }
        PendingKind::Payload => {
            let mut approval = previous
                .filter(|p| p.content == pending.content_hash)
                .cloned()
                .ok_or(refused(Reason::Changed))?;
            let kinds: Option<Vec<PayloadKind>> = pending
                .payload_kinds
                .iter()
                .map(|k| parse_word(k))
                .collect();
            approval
                .payload
                .extend(kinds.ok_or(refused(Reason::InvalidTarget))?);
            approval.payload.sort();
            approval.payload.dedup();
            Ok(approval)
        }
    }
}

fn plan(
    actions: &[Action],
    roots: &Roots,
    portal: &dyn PortalStore,
    now: &str,
) -> Result<Plan, Refusal> {
    let mut planner = Planner::new(roots, portal, now);
    for action in actions {
        if let Err(fail) = planner.step(action) {
            return Err(Refusal {
                fail,
                naming: std::mem::take(&mut planner.naming),
            });
        }
    }
    planner.finish().map_err(Refusal::from)
}

/// Validates the whole batch, plans it against the files as they are now, and either reports the
/// effects (`dry_run`) or applies them all behind a journal record, or none.
#[must_use]
pub fn run(
    actions: &[Action],
    dry_run: bool,
    roots: &Roots,
    portal: &dyn PortalStore,
    now: &str,
) -> ActionResult {
    if !roots.enabled {
        return ActionResult::failure(ResultStatus::Refused, Reason::Disabled, dry_run);
    }
    if actions.len() > MAX_ACTIONS || actions.iter().any(|a| validate(a).is_err()) {
        return ActionResult::failure(ResultStatus::Refused, Reason::InvalidTarget, dry_run);
    }
    // Unit actions call systemd and need their own order and undo; they never mix with the rest.
    let unit_actions = actions.iter().filter(|a| is_unit_action(a)).count();
    if unit_actions > 0 {
        if unit_actions != actions.len() {
            return ActionResult::failure(ResultStatus::Refused, Reason::InvalidTarget, dry_run);
        }
        return unit_actions::run(actions, dry_run, roots, portal, now);
    }
    let mut planned = plan(actions, roots, portal, now);
    if let Ok(first) = &planned {
        let probe = Record::new(now, None, actions.to_vec(), first.effects.clone());
        if let Err((status, reason)) = journal::check_size(&probe) {
            return ActionResult::failure(status, reason, dry_run);
        }
    }
    // A change that will be written takes the journal first and plans again, so the files it read
    // and the record number it takes belong to the same moment. A no-op, a refusal or a dry run
    // touches nothing.
    let _held = if dry_run || planned.as_ref().map_or(true, |p| p.effects.is_empty()) {
        None
    } else {
        match journal::lock(roots) {
            Ok(file) => {
                planned = plan(actions, roots, portal, now);
                Some(file)
            }
            Err((status, reason)) => return ActionResult::failure(status, reason, false),
        }
    };
    let Plan { effects, warnings } = match planned {
        Ok(plan) => plan,
        Err(refusal) => return refusal.result(dry_run),
    };
    if effects.is_empty() {
        return ActionResult {
            status: ResultStatus::Already,
            dry_run,
            undo_id: None,
            reason: None,
            warnings: Vec::new(),
            effects: Vec::new(),
            protected_by: Vec::new(),
            job: None,
        };
    }
    let wire: Vec<Effect> = effects.iter().flat_map(JEffect::wire).collect();
    let mut record = Record::new(now, None, actions.to_vec(), effects);
    if let Err((status, reason)) = journal::check_size(&record) {
        return ActionResult::failure(status, reason, dry_run);
    }
    if dry_run {
        return ActionResult {
            status: ResultStatus::Applied,
            dry_run,
            undo_id: None,
            reason: None,
            warnings,
            effects: wire,
            protected_by: Vec::new(),
            job: None,
        };
    }
    if let Err((status, reason)) = journal::commit(roots, portal, &mut record) {
        return ActionResult::failure(status, reason, false);
    }
    journal::prune(roots);
    ActionResult {
        status: ResultStatus::Applied,
        dry_run: false,
        undo_id: Some(record.id),
        reason: None,
        warnings,
        effects: wire,
        protected_by: Vec::new(),
        job: None,
    }
}

#[cfg(test)]
pub(crate) mod support {
    //! Temporary directories, a fake portal store and tree snapshots for the tests of this module and `journal`.

    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU32, Ordering};

    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "calisto-{tag}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub const NOW: &str = "2026-12-24T10:00:00Z";

    type GrantMap = BTreeMap<(String, String), BTreeMap<String, Vec<String>>>;

    #[derive(Default)]
    pub struct FakePortal {
        pub grants: RefCell<GrantMap>,
        /// The data value of an id, as the store's text.
        pub data: RefCell<BTreeMap<(String, String), String>>,
        /// Fails the n-th call of `set` or `delete` (1-based) with `Reason::Bus`.
        pub fail_on_write: Cell<Option<u32>>,
        /// Fails every `set` or `delete` from the n-th on (1-based).
        pub fail_from_write: Cell<Option<u32>>,
        pub writes: Cell<u32>,
    }

    impl FakePortal {
        pub fn put(&self, table: &str, id: &str, app: &str, value: &[&str]) {
            self.grants
                .borrow_mut()
                .entry((table.to_owned(), id.to_owned()))
                .or_default()
                .insert(
                    app.to_owned(),
                    value.iter().map(|v| (*v).to_owned()).collect(),
                );
        }

        pub fn snapshot(&self) -> BTreeMap<(String, String), BTreeMap<String, Vec<String>>> {
            self.grants
                .borrow()
                .iter()
                .filter(|(_, apps)| !apps.is_empty())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }

        fn tick(&self) -> Result<(), Reason> {
            self.writes.set(self.writes.get() + 1);
            if self.fail_on_write.get() == Some(self.writes.get())
                || self
                    .fail_from_write
                    .get()
                    .is_some_and(|n| self.writes.get() >= n)
            {
                return Err(Reason::Bus);
            }
            Ok(())
        }
    }

    impl PortalStore for FakePortal {
        fn lookup(&self, table: &str, id: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
            Ok(self
                .grants
                .borrow()
                .get(&(table.to_owned(), id.to_owned()))
                .cloned()
                .unwrap_or_default())
        }

        fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason> {
            self.tick()?;
            self.grants
                .borrow_mut()
                .entry((table.to_owned(), id.to_owned()))
                .or_default()
                .insert(app.to_owned(), value.to_vec());
            Ok(())
        }

        fn id_state(&self, table: &str, id: &str) -> Result<Option<IdState>, Reason> {
            let key = (table.to_owned(), id.to_owned());
            let data = self.data.borrow().get(&key).cloned();
            let grants = self.grants.borrow().get(&key).cloned();
            Ok((data.is_some() || grants.is_some()).then(|| IdState {
                grants: grants.unwrap_or_default(),
                data: data.unwrap_or_default(),
            }))
        }

        fn put(&self, table: &str, id: &str, state: &IdState) -> Result<(), Reason> {
            self.tick()?;
            let key = (table.to_owned(), id.to_owned());
            self.grants
                .borrow_mut()
                .insert(key.clone(), state.grants.clone());
            if state.data.is_empty() {
                self.data.borrow_mut().remove(&key);
            } else {
                self.data.borrow_mut().insert(key, state.data.clone());
            }
            Ok(())
        }

        fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason> {
            self.tick()?;
            let mut all = self.grants.borrow_mut();
            let key = (table.to_owned(), id.to_owned());
            if app.is_empty() {
                all.remove(&key);
                self.data.borrow_mut().remove(&key);
            } else if let Some(apps) = all.get_mut(&key) {
                apps.remove(app);
            }
            Ok(())
        }
    }

    pub struct Fixture {
        pub dir: TempDir,
        pub roots: Roots,
        pub portal: FakePortal,
    }

    impl Fixture {
        pub fn new(tag: &str) -> Fixture {
            let dir = TempDir::new(tag);
            let roots = Roots {
                overrides: dir.0.join("overrides"),
                installations: vec![dir.0.join("system"), dir.0.join("user")],
                journal: dir.0.join("state/journal"),
                drift_state: dir.0.join("state/drift.json"),
                scan: ScanRoots {
                    home: dir.0.join("home"),
                    quarantine: dir.0.join("data/quarantine"),
                    allow: dir.0.join("state/scan/allow.json"),
                    paths: dir.0.join("state/scan/paths.json"),
                },
                enabled: true,
            };
            std::fs::create_dir_all(&roots.overrides).unwrap();
            Fixture {
                dir,
                roots,
                portal: FakePortal::default(),
            }
        }

        pub fn path(&self, app: &str) -> PathBuf {
            self.roots.overrides.join(app)
        }

        pub fn write(&self, app: &str, text: &str) {
            std::fs::write(self.path(app), text).unwrap();
        }

        pub fn read(&self, app: &str) -> Option<String> {
            std::fs::read_to_string(self.path(app)).ok()
        }

        pub fn metadata(&self, app: &str, text: &str) {
            let dir = self.dir.0.join("user/app").join(app).join("current/active");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("metadata"), text).unwrap();
        }

        pub fn run(&self, actions: &[Action], dry_run: bool) -> ActionResult {
            run(actions, dry_run, &self.roots, &self.portal, NOW)
        }

        pub fn undo(&self, id: &str) -> ActionResult {
            journal::undo(id, &self.roots, &self.portal, NOW)
        }

        /// Every file under the fixture except the journal: path, mode and bytes; plus the portal.
        pub fn tree(&self) -> (BTreeMap<PathBuf, (u32, Vec<u8>)>, String) {
            let mut out = BTreeMap::new();
            walk(&self.dir.0, &self.dir.0, &self.roots.journal, &mut out);
            (out, format!("{:?}", self.portal.snapshot()))
        }
    }

    fn walk(root: &Path, dir: &Path, skip: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
        use std::os::unix::fs::PermissionsExt;
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path == skip {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let rel = path.strip_prefix(root).unwrap().to_owned();
            if meta.is_dir() {
                walk(root, &path, skip, out);
            } else {
                let bytes = if meta.is_file() {
                    std::fs::read(&path).unwrap()
                } else {
                    Vec::new()
                };
                out.insert(rel, (meta.permissions().mode(), bytes));
            }
        }
    }

    pub fn entry(app: &str, permission: Permission, entry: &str, state: EntryState) -> Action {
        Action::FlatpakEntry {
            app: app.to_owned(),
            permission,
            entry: entry.to_owned(),
            mode: None,
            state,
        }
    }

    pub fn env(app: &str, name: &str, value: Option<&str>) -> Action {
        Action::FlatpakEnv {
            app: app.to_owned(),
            name: name.to_owned(),
            value: value.map(str::to_owned),
        }
    }

    pub fn portal_set(table: &str, id: &str, app: &str, value: &[&str]) -> Action {
        Action::PortalSet {
            table: table.to_owned(),
            id: id.to_owned(),
            app: app.to_owned(),
            value: value.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    pub fn portal_delete(table: &str, id: &str, app: &str) -> Action {
        Action::PortalDelete {
            table: table.to_owned(),
            id: id.to_owned(),
            app: app.to_owned(),
        }
    }

    pub fn drift_item(key: &str) -> DriftItem {
        DriftItem {
            key: key.to_owned(),
            kind: calisto_proto::DriftKind::UnitAdded,
            subject: "s".to_owned(),
            detail: String::new(),
            first_seen: NOW.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::support::*;
    use super::*;
    use calisto_proto::EntryMode;
    use std::os::unix::fs::PermissionsExt;

    const CHAT: &str = "com.example.Chat";
    const CHAT_FILE: &str = "# mine\n[Context]\nsockets=x11;\n\n[Environment]\nFOO=1\n";

    fn chat() -> Fixture {
        let f = Fixture::new("actions");
        f.write(CHAT, CHAT_FILE);
        f.write("global", "[Context]\ndevices=dri;\n");
        f.metadata(
            CHAT,
            "[Application]\nname=com.example.Chat\n\n[Context]\nsockets=wayland;pulseaudio;\n",
        );
        f.portal.put("devices", "camera", CHAT, &["yes"]);
        f.portal
            .put("devices", "camera", "com.example.Cam", &["no"]);
        crate::drift::write_state(
            &f.roots.drift_state,
            &vec![drift_item("a"), drift_item("b"), drift_item("c")],
        )
        .unwrap();
        f
    }

    fn applied(result: &ActionResult) -> String {
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        assert!(result.undo_id.is_some(), "{result:?}");
        result.undo_id.clone().unwrap()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_kind_of_action_applied_then_undone_leaves_the_tree_as_it_was() {
        let f = chat();
        let before = f.tree();
        let bus = Action::FlatpakBus {
            app: CHAT.to_owned(),
            bus: Bus::Session,
            name: "org.a.B".to_owned(),
            policy: BusPolicy::Talk,
        };
        let scenarios: Vec<(&str, Vec<Action>)> = vec![
            (
                "grant",
                vec![entry(
                    CHAT,
                    Permission::Sockets,
                    "fallback-x11",
                    EntryState::Grant,
                )],
            ),
            (
                "grant on a new file",
                vec![entry(
                    "com.example.New",
                    Permission::Devices,
                    "dri",
                    EntryState::Grant,
                )],
            ),
            (
                "deny a lower entry",
                vec![entry(
                    CHAT,
                    Permission::Sockets,
                    "wayland",
                    EntryState::Deny,
                )],
            ),
            (
                "default removes the entry and the file stays",
                vec![entry(CHAT, Permission::Sockets, "x11", EntryState::Default)],
            ),
            ("bus", vec![bus]),
            ("env set", vec![env(CHAT, "BAR", Some("2"))]),
            ("env remove", vec![env(CHAT, "FOO", None)]),
            (
                "reset",
                vec![Action::FlatpakReset {
                    app: CHAT.to_owned(),
                }],
            ),
            (
                "global",
                vec![entry(
                    "global",
                    Permission::Shared,
                    "network",
                    EntryState::Grant,
                )],
            ),
            (
                "portal set new",
                vec![portal_set("devices", "camera", "com.example.New", &["yes"])],
            ),
            (
                "portal set existing",
                vec![portal_set("devices", "camera", CHAT, &["no"])],
            ),
            (
                "portal set new id",
                vec![portal_set("location", "location", CHAT, &["EXACT", "0"])],
            ),
            (
                "portal delete one",
                vec![portal_delete("devices", "camera", CHAT)],
            ),
            (
                "portal delete all",
                vec![portal_delete("devices", "camera", "")],
            ),
            (
                "drift ack",
                vec![Action::DriftAck {
                    key: "b".to_owned(),
                }],
            ),
            (
                "everything at once",
                vec![
                    env(CHAT, "BAR", Some("2")),
                    entry(
                        "com.example.New",
                        Permission::Devices,
                        "dri",
                        EntryState::Grant,
                    ),
                    portal_delete("devices", "camera", ""),
                    Action::DriftAck {
                        key: "a".to_owned(),
                    },
                    Action::DriftAck {
                        key: "c".to_owned(),
                    },
                ],
            ),
        ];
        for (name, actions) in scenarios {
            let done = f.run(&actions, false);
            let id = applied(&done);
            assert_ne!(f.tree(), before, "{name}: nothing changed");
            let undone = f.undo(&id);
            assert_eq!(undone.status, ResultStatus::Applied, "{name}: {undone:?}");
            assert_eq!(f.tree(), before, "{name}: tree differs after undo");
        }
    }

    #[test]
    fn a_deny_writes_a_negation_when_the_metadata_holds_the_entry() {
        let f = chat();
        let r = f.run(
            &[entry(
                CHAT,
                Permission::Sockets,
                "wayland",
                EntryState::Deny,
            )],
            false,
        );
        applied(&r);
        assert!(
            f.read(CHAT).unwrap().contains("sockets=x11;!wayland;"),
            "{:?}",
            f.read(CHAT)
        );
        let r = f.run(
            &[entry(CHAT, Permission::Devices, "dri", EntryState::Deny)],
            false,
        );
        applied(&r);
        assert!(
            f.read(CHAT).unwrap().contains("devices=!dri;"),
            "{:?}",
            f.read(CHAT)
        );
        let r = f.run(
            &[entry(CHAT, Permission::Devices, "kvm", EntryState::Deny)],
            false,
        );
        assert_eq!(r.status, ResultStatus::Already, "{r:?}");
    }

    #[test]
    fn act_uses_the_file_as_it_is_now() {
        let f = chat();
        let actions = [env(CHAT, "NEW", Some("1"))];
        let preview = f.run(&actions, true);
        assert!(
            matches!(&preview.effects[0], Effect::FlatpakOverride { before: Some(b), .. } if b == CHAT_FILE)
        );
        let changed = "[Context]\nsockets=wayland;\n";
        f.write(CHAT, changed);
        let done = f.run(&actions, false);
        applied(&done);
        let Effect::FlatpakOverride { before, after, .. } = &done.effects[0] else {
            panic!("{done:?}")
        };
        assert_eq!(before.as_deref(), Some(changed));
        assert_eq!(f.read(CHAT).as_deref(), after.as_deref());
        assert_eq!(
            f.read(CHAT).unwrap(),
            "[Context]\nsockets=wayland;\n\n[Environment]\nNEW=1\n"
        );
    }

    #[test]
    fn a_link_a_directory_and_a_fifo_as_the_override_are_refused_and_nothing_is_written() {
        let f = chat();
        let outside = f.dir.0.join("outside");
        std::fs::write(&outside, "[Context]\nsockets=x11;\n").unwrap();
        std::os::unix::fs::symlink(&outside, f.path("com.example.Link")).unwrap();
        std::fs::create_dir(f.path("com.example.Dir")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(f.path("com.example.Fifo"))
            .status()
            .unwrap();
        assert!(made.success());
        let before = f.tree();
        for app in ["com.example.Link", "com.example.Dir", "com.example.Fifo"] {
            for dry in [true, false] {
                let r = f.run(&[env(app, "A", Some("1"))], dry);
                assert_eq!(r.status, ResultStatus::Refused, "{app}: {r:?}");
                assert_eq!(r.reason, Some(Reason::InvalidTarget), "{app}");
                assert!(r.effects.is_empty());
            }
        }
        assert_eq!(f.tree(), before);
        assert_eq!(
            std::fs::read_to_string(&outside).unwrap(),
            "[Context]\nsockets=x11;\n"
        );
        assert!(
            std::fs::symlink_metadata(f.path("com.example.Link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!f.roots.journal.exists());
    }

    #[test]
    fn a_batch_with_an_invalid_third_action_writes_nothing() {
        let f = chat();
        let before = f.tree();
        let r = f.run(
            &[
                env(CHAT, "A", Some("1")),
                portal_set("devices", "camera", CHAT, &["no"]),
                env(CHAT, "B;C", Some("1")),
            ],
            false,
        );
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
        assert_eq!(f.tree(), before);
        assert!(!f.roots.journal.exists());
    }

    #[test]
    fn hostile_names_are_refused() {
        let f = chat();
        let bad = [
            env("../x", "A", Some("1")),
            env("a/b.c", "A", Some("1")),
            env("", "A", Some("1")),
            env(CHAT, "A=B", Some("1")),
            env(CHAT, "A", Some("x\\y")),
            entry(CHAT, Permission::Persistent, ".mozilla", EntryState::Deny),
            env(CHAT, "A", Some(" x")),
            env(CHAT, " A", Some("x")),
            entry(CHAT, Permission::Sockets, "!x11", EntryState::Grant),
            entry(CHAT, Permission::Sockets, "x11:rw", EntryState::Grant),
            entry(CHAT, Permission::Sockets, "", EntryState::Grant),
            entry(CHAT, Permission::Sockets, "a\nb", EntryState::Grant),
            Action::FlatpakEntry {
                app: CHAT.to_owned(),
                permission: Permission::Sockets,
                entry: "x11".to_owned(),
                mode: Some(EntryMode::Rw),
                state: EntryState::Grant,
            },
            Action::FlatpakReset {
                app: "../global".to_owned(),
            },
            portal_set("documents", "x", CHAT, &["a"]),
            portal_set("devices", "camera", "", &["a"]),
            portal_set("devices", "camera", "../x", &["a"]),
            portal_set("devices", "camera", CHAT, &["a;b"]),
            portal_delete("devices", "", CHAT),
            portal_delete("devices", "camera", "global"),
            Action::DriftAck { key: String::new() },
        ];
        let before = f.tree();
        for action in bad {
            let r = f.run(std::slice::from_ref(&action), false);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::InvalidTarget)),
                "{action:?}"
            );
        }
        let values: Vec<&str> = vec!["v"; 17];
        assert_eq!(
            f.run(&[portal_set("devices", "camera", CHAT, &values)], true)
                .status,
            ResultStatus::Refused
        );
        assert_eq!(f.tree(), before);
    }

    #[test]
    fn a_filesystem_entry_with_a_mode_is_written_with_it() {
        let f = chat();
        let a = Action::FlatpakEntry {
            app: CHAT.to_owned(),
            permission: Permission::Filesystems,
            entry: "xdg-download".to_owned(),
            mode: Some(EntryMode::Ro),
            state: EntryState::Grant,
        };
        applied(&f.run(&[a], false));
        assert!(
            f.read(CHAT)
                .unwrap()
                .contains("filesystems=xdg-download:ro;")
        );
    }

    #[test]
    fn dry_run_writes_nothing_and_warns_on_a_broad_grant_only() {
        let f = chat();
        let before = f.tree();
        let home = Action::FlatpakEntry {
            app: CHAT.to_owned(),
            permission: Permission::Filesystems,
            entry: "home".to_owned(),
            mode: None,
            state: EntryState::Grant,
        };
        let r = f.run(&[home], true);
        assert_eq!(
            (r.status, r.dry_run, r.undo_id.clone()),
            (ResultStatus::Applied, true, None)
        );
        assert_eq!(r.warnings, vec![Warning::Broad]);
        assert_eq!(r.effects.len(), 1);
        let wayland = f.run(
            &[entry(
                CHAT,
                Permission::Sockets,
                "wayland",
                EntryState::Grant,
            )],
            true,
        );
        assert!(wayland.warnings.is_empty());
        let devices = f.run(
            &[entry(CHAT, Permission::Devices, "all", EntryState::Grant)],
            true,
        );
        assert_eq!(devices.warnings, vec![Warning::Broad]);
        let bus = Action::FlatpakBus {
            app: CHAT.to_owned(),
            bus: Bus::Session,
            name: "org.freedesktop.Flatpak".to_owned(),
            policy: BusPolicy::Talk,
        };
        assert_eq!(f.run(&[bus], true).warnings, vec![Warning::Broad]);
        let quiet = Action::FlatpakBus {
            app: CHAT.to_owned(),
            bus: Bus::Session,
            name: "org.a.B".to_owned(),
            policy: BusPolicy::Talk,
        };
        assert!(f.run(&[quiet], true).warnings.is_empty());
        let both = f.run(
            &[
                entry(CHAT, Permission::Devices, "all", EntryState::Grant),
                entry(CHAT, Permission::Filesystems, "host", EntryState::Grant),
            ],
            true,
        );
        assert_eq!(both.warnings, vec![Warning::Broad]);
        assert_eq!(f.tree(), before);
        assert!(!f.roots.journal.exists());
    }

    #[test]
    fn a_broad_grant_that_changes_nothing_does_not_warn() {
        let f = chat();
        f.write(CHAT, "[Context]\ndevices=all;\n");
        let r = f.run(
            &[entry(CHAT, Permission::Devices, "all", EntryState::Grant)],
            true,
        );
        assert_eq!(r.status, ResultStatus::Already);
        assert!(r.warnings.is_empty());
    }

    #[test]
    fn already_creates_no_record_and_writes_nothing() {
        let f = chat();
        let before = f.tree();
        let r = f.run(
            &[
                entry(CHAT, Permission::Sockets, "x11", EntryState::Grant),
                env(CHAT, "FOO", Some("1")),
                portal_set("devices", "camera", CHAT, &["yes"]),
                portal_delete("devices", "camera", "com.example.Nobody"),
                entry(
                    "com.example.Missing",
                    Permission::Sockets,
                    "x11",
                    EntryState::Default,
                ),
            ],
            false,
        );
        assert_eq!(r.status, ResultStatus::Already, "{r:?}");
        assert_eq!(r.undo_id, None);
        assert_eq!(f.tree(), before);
        assert!(!f.roots.journal.exists());
        let ack = f.run(
            &[Action::DriftAck {
                key: "a".to_owned(),
            }],
            false,
        );
        applied(&ack);
        let again = f.run(
            &[Action::DriftAck {
                key: "a".to_owned(),
            }],
            false,
        );
        assert_eq!(again.status, ResultStatus::Already);
        let unknown = f.run(
            &[Action::DriftAck {
                key: "zz".to_owned(),
            }],
            false,
        );
        assert_eq!(
            (unknown.status, unknown.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
        assert_eq!(crate::journal::list(&f.roots).len(), 1);
    }

    #[test]
    fn a_drift_ack_leaves_the_key_out_of_the_list_and_in_the_acks() {
        let f = chat();
        applied(&f.run(
            &[Action::DriftAck {
                key: "b".to_owned(),
            }],
            false,
        ));
        let list: Vec<DriftItem> = peek_state(&f.roots.drift_state).unwrap();
        let keys: Vec<&str> = list.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["a", "c"]);
        assert_eq!(read_acks(&acks_path(&f.roots.drift_state)), ["b"]);
    }

    #[test]
    fn a_file_over_64_kib_is_too_large_to_read_and_to_write() {
        let f = chat();
        f.write("com.example.Big", &format!("#{}\n", "x".repeat(64 * 1024)));
        let r = f.run(&[env("com.example.Big", "A", Some("1"))], false);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::TooLarge))
        );
        let near = format!("[Context]\n#{}\n", "x".repeat(64 * 1024 - 20));
        f.write("com.example.Near", &near);
        let r = f.run(&[env("com.example.Near", "A", Some("1234567890"))], false);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::TooLarge)),
            "{r:?}"
        );
        assert_eq!(f.read("com.example.Near").unwrap(), near);
    }

    #[test]
    fn the_written_file_keeps_its_mode_and_a_new_one_is_0644() {
        let f = chat();
        std::fs::set_permissions(f.path(CHAT), std::fs::Permissions::from_mode(0o600)).unwrap();
        applied(&f.run(&[env(CHAT, "NEW", Some("1"))], false));
        let mode = std::fs::metadata(f.path(CHAT))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
        applied(&f.run(&[env("com.example.New", "NEW", Some("1"))], false));
        let mode = std::fs::metadata(f.path("com.example.New"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o644);
        assert!(!f.path("com.example.New.tmp").exists());
    }

    #[test]
    fn disabled_refuses_run_and_undo() {
        let mut f = chat();
        let id = applied(&f.run(&[env(CHAT, "NEW", Some("1"))], false));
        f.roots.enabled = false;
        let before = f.tree();
        for dry in [true, false] {
            let r = f.run(&[env(CHAT, "OTHER", Some("1"))], dry);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::Disabled))
            );
        }
        let r = f.undo(&id);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::Disabled))
        );
        assert_eq!(f.tree(), before);
    }

    #[test]
    fn a_portal_failure_in_the_middle_restores_the_file_and_leaves_no_record() {
        let f = chat();
        let before = f.tree();
        f.portal.fail_on_write.set(Some(2));
        let r = f.run(
            &[
                env(CHAT, "NEW", Some("1")),
                entry(
                    "com.example.New",
                    Permission::Devices,
                    "dri",
                    EntryState::Grant,
                ),
                portal_set("devices", "camera", CHAT, &["no"]),
                portal_set("devices", "camera", "com.example.Other", &["no"]),
                Action::DriftAck {
                    key: "a".to_owned(),
                },
            ],
            false,
        );
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Failed, Some(Reason::Bus)),
            "{r:?}"
        );
        assert_eq!(r.undo_id, None);
        assert_eq!(f.tree(), before);
        assert!(crate::journal::list(&f.roots).is_empty());
        let leftovers = std::fs::read_dir(&f.roots.journal).map_or(0, |dir| {
            dir.flatten().filter(|e| e.file_name() != ".lock").count()
        });
        assert_eq!(leftovers, 0);
    }

    #[test]
    fn a_whole_id_goes_in_one_call_and_comes_back_with_its_data() {
        let f = Fixture::new("portal-id");
        let key = ("screencast".to_owned(), "token".to_owned());
        f.portal.put("screencast", "token", "", &["yes"]);
        f.portal
            .data
            .borrow_mut()
            .insert(key.clone(), "0a0b".to_owned());
        let r = f.run(&[portal_delete("screencast", "token", "")], false);
        let id = applied(&r);
        assert_eq!(r.effects.len(), 1, "{r:?}");
        assert_eq!(f.portal.writes.get(), 1);
        assert!(f.portal.id_state("screencast", "token").unwrap().is_none());
        let undo = applied(&f.undo(&id));
        assert_eq!(f.portal.data.borrow()[&key], "0a0b");
        assert_eq!(f.portal.snapshot()[&key][""], ["yes"]);
        applied(&f.undo(&undo));
        assert!(f.portal.id_state("screencast", "token").unwrap().is_none());
    }

    #[test]
    fn a_whole_id_without_a_host_grant_is_deleted_too() {
        let f = Fixture::new("portal-id-apps");
        f.portal.put("devices", "camera", CHAT, &["yes"]);
        let r = f.run(&[portal_delete("devices", "camera", "")], false);
        applied(&r);
        assert!(f.portal.grants.borrow().is_empty());
        let again = f.run(&[portal_delete("devices", "camera", "")], false);
        assert_eq!(again.status, ResultStatus::Already);
    }

    #[test]
    fn an_environment_value_may_hold_a_semicolon() {
        let f = Fixture::new("env-list");
        let r = f.run(&[env(CHAT, "QT_QPA_PLATFORM", Some("wayland;xcb"))], false);
        let id = applied(&r);
        assert_eq!(
            f.read(CHAT).as_deref(),
            Some("[Environment]\nQT_QPA_PLATFORM=wayland;xcb\n")
        );
        applied(&f.undo(&id));
        assert_eq!(f.read(CHAT), None);
    }

    #[test]
    fn a_deny_in_global_is_always_written() {
        let f = Fixture::new("global-deny");
        let deny = entry("global", Permission::Shared, "network", EntryState::Deny);
        applied(&f.run(std::slice::from_ref(&deny), false));
        assert_eq!(
            f.read("global").as_deref(),
            Some("[Context]\nshared=!network;\n")
        );
        assert_eq!(f.run(&[deny], false).status, ResultStatus::Already);
        let back = entry("global", Permission::Shared, "network", EntryState::Default);
        applied(&f.run(&[back], false));
        assert_eq!(f.read("global"), None);
    }

    #[test]
    fn portal_delete_with_an_empty_app_undoes_every_app() {
        let f = chat();
        f.portal.put("devices", "camera", "", &["yes"]);
        let before = f.tree();
        let r = f.run(&[portal_delete("devices", "camera", "")], false);
        let id = applied(&r);
        assert_eq!(r.effects.len(), 3, "{r:?}");
        assert!(f.portal.snapshot().is_empty());
        applied(&f.undo(&id));
        assert_eq!(f.tree(), before);
        assert_eq!(
            f.portal.snapshot()[&("devices".to_owned(), "camera".to_owned())].len(),
            3
        );
    }

    #[test]
    fn lower_layers_include_the_global_override_this_batch_writes() {
        let f = chat();
        let r = f.run(
            &[
                entry("global", Permission::Devices, "kvm", EntryState::Grant),
                entry(CHAT, Permission::Devices, "kvm", EntryState::Deny),
            ],
            false,
        );
        applied(&r);
        assert!(
            f.read(CHAT).unwrap().contains("devices=!kvm;"),
            "{:?}",
            f.read(CHAT)
        );
    }

    #[test]
    fn a_batch_of_more_than_256_actions_is_refused() {
        let f = chat();
        let actions = vec![env(CHAT, "A", Some("1")); 257];
        assert_eq!(f.run(&actions, true).status, ResultStatus::Refused);
    }

    struct NoPortal;

    impl PortalStore for NoPortal {
        fn lookup(&self, _: &str, _: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
            Ok(BTreeMap::new())
        }
        fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
            Ok(())
        }
    }

    #[test]
    fn two_writers_never_share_a_record_number() {
        let f = chat();
        let roots = f.roots.clone();
        let work = |tag: &'static str| {
            let roots = roots.clone();
            std::thread::spawn(move || {
                for n in 0..25 {
                    let app = format!("com.example.{tag}{n}");
                    let r = run(
                        &[entry(
                            &app,
                            Permission::Sockets,
                            "wayland",
                            EntryState::Grant,
                        )],
                        false,
                        &roots,
                        &NoPortal,
                        NOW,
                    );
                    assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
                }
            })
        };
        let (a, b) = (work("A"), work("B"));
        a.join().unwrap();
        b.join().unwrap();
        assert_eq!(crate::journal::list(&f.roots).len(), 50);
    }

    #[test]
    fn a_backslash_is_refused_because_a_key_file_reads_it_as_an_escape() {
        let f = chat();
        let r = f.run(
            &[entry(CHAT, Permission::Sockets, "foo\\", EntryState::Grant)],
            false,
        );
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
    }

    #[test]
    fn the_temporary_file_is_never_another_override() {
        let f = chat();
        f.write("com.example.Chat.tmp", "[Context]\nsockets=x11;\n");
        let r = f.run(
            &[entry(
                CHAT,
                Permission::Sockets,
                "wayland",
                EntryState::Grant,
            )],
            false,
        );
        assert_eq!(r.status, ResultStatus::Applied);
        assert_eq!(
            f.read("com.example.Chat.tmp").as_deref(),
            Some("[Context]\nsockets=x11;\n")
        );
    }

    #[test]
    fn a_batch_cannot_wipe_an_id_and_set_it_too() {
        let f = chat();
        f.portal.put("devices", "camera", "com.a.B", &["yes"]);
        for actions in [
            vec![
                portal_set("devices", "camera", CHAT, &["no"]),
                portal_delete("devices", "camera", ""),
            ],
            vec![
                portal_delete("devices", "camera", ""),
                portal_set("devices", "camera", CHAT, &["no"]),
            ],
        ] {
            let r = f.run(&actions, false);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::InvalidTarget))
            );
        }
        assert_eq!(f.portal.snapshot().len(), 1);
    }

    #[test]
    fn undo_of_a_reset_recreates_the_file_with_its_old_mode() {
        use std::os::unix::fs::PermissionsExt;
        let f = chat();
        std::fs::set_permissions(f.path(CHAT), std::fs::Permissions::from_mode(0o600)).unwrap();
        let id = applied(&f.run(
            &[Action::FlatpakReset {
                app: CHAT.to_owned(),
            }],
            false,
        ));
        assert!(!f.path(CHAT).exists());
        assert_eq!(f.undo(&id).status, ResultStatus::Applied);
        let mode = std::fs::metadata(f.path(CHAT))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn lifting_a_denial_of_a_broad_grant_warns() {
        let f = chat();
        f.metadata(CHAT, "[Context]\nfilesystems=home;\n");
        f.write(CHAT, "[Context]\nfilesystems=!home;\n");
        let by_reset = f.run(
            &[Action::FlatpakReset {
                app: CHAT.to_owned(),
            }],
            true,
        );
        assert_eq!(by_reset.warnings, vec![Warning::Broad], "{by_reset:?}");
        let by_default = f.run(
            &[entry(
                CHAT,
                Permission::Filesystems,
                "home",
                EntryState::Default,
            )],
            true,
        );
        assert_eq!(by_default.warnings, vec![Warning::Broad], "{by_default:?}");
    }

    #[test]
    fn a_rollback_that_fails_keeps_the_record_and_undo_finishes_the_job() {
        let f = chat();
        f.portal.put("devices", "camera", CHAT, &["yes"]);
        // Write 1 (set A) works; write 2 fails; its rollback (writes 3 and 4) fails too.
        f.portal.fail_from_write.set(Some(2));
        let r = f.run(
            &[
                portal_set("devices", "camera", "com.example.A", &["no"]),
                portal_set("devices", "camera", "com.example.B", &["no"]),
            ],
            false,
        );
        assert_eq!(r.status, ResultStatus::Failed, "{r:?}");
        let listed = crate::journal::list(&f.roots);
        assert_eq!(listed.len(), 1, "the record stays");
        f.portal.fail_from_write.set(None);
        let undone = f.undo(&listed[0].key);
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert!(
            !f.portal.snapshot()[&("devices".into(), "camera".into())]
                .contains_key("com.example.A")
        );
    }

    mod known {
        use std::cell::RefCell;

        use super::*;
        use crate::net::KnownApps;

        const NOW_SECS: u64 = 1_800_000_000;
        const APP: &str = "flatpak:one.example.App";

        /// Known destinations in memory, with `a` and `b` marked new for `APP`.
        struct Known(RefCell<KnownApps>);

        impl KnownStore for Known {
            fn knows(&self, app: &str) -> bool {
                app == APP
            }
            fn peek(&self, action: &Action) -> Option<KnownUndo> {
                let mut copy = self.0.borrow().clone();
                let undo = match action {
                    Action::ConnectionNotify { app, on } => copy.set_notify(app, *on),
                    Action::DestinationAck { app, keys } => copy.ack(app, keys.as_deref()),
                    _ => return None,
                };
                let changed = match &undo {
                    KnownUndo::Ack { was_new, .. } => !was_new.is_empty(),
                    KnownUndo::Notify { app, prev, .. } => {
                        let on = match action {
                            Action::ConnectionNotify { on, .. } => *on,
                            _ => None,
                        };
                        let _ = app;
                        *prev != on
                    }
                };
                changed.then_some(undo)
            }
            fn ack(&self, app: &str, keys: &[String]) {
                self.0.borrow_mut().ack(app, Some(keys));
            }
            fn notify(&self, app: &str, on: Option<bool>) {
                self.0.borrow_mut().set_notify(app, on);
            }
            fn revert(&self, undo: &KnownUndo) {
                self.0.borrow_mut().apply_undo(undo);
            }
        }

        struct WithKnown<'a>(&'a FakePortal, Option<&'a Known>);

        impl PortalStore for WithKnown<'_> {
            fn known(&self) -> Option<&dyn KnownStore> {
                self.1.map(|k| k as &dyn KnownStore)
            }
            fn lookup(&self, t: &str, i: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
                self.0.lookup(t, i)
            }
            fn set(&self, t: &str, i: &str, a: &str, v: &[String]) -> Result<(), Reason> {
                self.0.set(t, i, a, v)
            }
            fn delete(&self, t: &str, i: &str, a: &str) -> Result<(), Reason> {
                self.0.delete(t, i, a)
            }
        }

        fn known() -> Known {
            let mut apps = KnownApps::new(0);
            apps.observe(APP, "a", NOW_SECS);
            apps.observe(APP, "b", NOW_SECS);
            Known(RefCell::new(apps))
        }

        fn ack(keys: Option<&[&str]>) -> Action {
            Action::DestinationAck {
                app: APP.to_owned(),
                keys: keys.map(|k| k.iter().map(|k| (*k).to_owned()).collect()),
            }
        }

        fn notify(on: Option<bool>) -> Action {
            Action::ConnectionNotify {
                app: APP.to_owned(),
                on,
            }
        }

        #[test]
        fn an_ack_and_a_notify_are_journaled_dry_runnable_and_undone() {
            let f = Fixture::new("known");
            let known = known();
            let portal = WithKnown(&f.portal, Some(&known));
            let new_count = || known.0.borrow().new_count(APP, NOW_SECS);
            assert_eq!(new_count(), 2);

            let dry = run(&[ack(Some(&["a"]))], true, &f.roots, &portal, NOW);
            assert_eq!(
                (dry.status, dry.dry_run),
                (ResultStatus::Applied, true),
                "{dry:?}"
            );
            assert_eq!(new_count(), 2, "a dry run touches nothing");
            assert!(crate::journal::list(&f.roots).is_empty());

            let done = run(
                &[ack(Some(&["a"])), notify(Some(false))],
                false,
                &f.roots,
                &portal,
                NOW,
            );
            assert_eq!(done.status, ResultStatus::Applied, "{done:?}");
            assert_eq!(new_count(), 1);
            assert_eq!(known.0.borrow().notify_choice(APP), Some(false));
            let id = done.undo_id.unwrap();

            let undone = journal::undo(&id, &f.roots, &portal, NOW);
            assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
            assert_eq!(new_count(), 2);
            assert_eq!(known.0.borrow().notify_choice(APP), None);
            // The undo is a record too, and undoing it applies the change again.
            let redone = journal::undo(&undone.undo_id.unwrap(), &f.roots, &portal, NOW);
            assert_eq!(redone.status, ResultStatus::Applied, "{redone:?}");
            assert_eq!(new_count(), 1);
            assert_eq!(known.0.borrow().notify_choice(APP), Some(false));
        }

        #[test]
        fn a_change_that_changes_nothing_is_already_and_leaves_no_record() {
            let f = Fixture::new("known");
            let known = known();
            let portal = WithKnown(&f.portal, Some(&known));
            let r = run(
                &[notify(None), ack(Some(&["zzz"]))],
                false,
                &f.roots,
                &portal,
                NOW,
            );
            assert_eq!(r.status, ResultStatus::Already, "{r:?}");
            assert!(crate::journal::list(&f.roots).is_empty());
        }

        #[test]
        fn an_unknown_application_or_no_store_is_refused() {
            let f = Fixture::new("known");
            let known = known();
            let other = Action::ConnectionNotify {
                app: "flatpak:nope".to_owned(),
                on: Some(true),
            };
            let with = WithKnown(&f.portal, Some(&known));
            let r = run(&[other], false, &f.roots, &with, NOW);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::InvalidTarget))
            );
            let without = WithKnown(&f.portal, None);
            let r = run(&[notify(Some(true))], false, &f.roots, &without, NOW);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::InvalidTarget))
            );
            let empty = run(&[ack(Some(&[]))], false, &f.roots, &with, NOW);
            assert_eq!(empty.reason, Some(Reason::InvalidTarget));
        }
    }

    mod aur {
        use std::cell::RefCell;

        use calisto_proto::{PendingHost, PendingWarning};

        use super::*;

        const HASH: &str = "3f786850e387550fdab836ed7e6dc881de23001b3f786850e387550fdab836ed";
        const DIR: &str = "/home/u/.cache/paru/clone/toy";

        /// The approval record, the pending reviews and the package directories, in memory.
        #[derive(Default)]
        struct Store {
            approvals: RefCell<BTreeMap<String, Approval>>,
            pending: RefCell<BTreeMap<String, PendingReview>>,
            /// What hashing `DIR` gives now.
            dir: RefCell<Option<DirState>>,
        }

        impl AurStore for Store {
            fn pending(&self, pkgbase: &str) -> Option<PendingReview> {
                self.pending.borrow().get(pkgbase).cloned()
            }
            fn approval(&self, pkgbase: &str) -> Option<Approval> {
                self.approvals.borrow().get(pkgbase).cloned()
            }
            fn read_dir(&self, dir: &str) -> Result<DirState, Reason> {
                assert_eq!(dir, DIR);
                self.dir.borrow().clone().ok_or(Reason::Changed)
            }
            fn set_approval(
                &self,
                pkgbase: &str,
                approval: Option<&Approval>,
            ) -> Result<(), Reason> {
                let mut all = self.approvals.borrow_mut();
                match approval {
                    Some(a) => all.insert(pkgbase.to_owned(), a.clone()),
                    None => all.remove(pkgbase),
                };
                Ok(())
            }
            fn drop_pending(&self, pkgbase: &str) -> Result<(), Reason> {
                self.pending.borrow_mut().remove(pkgbase);
                Ok(())
            }
            fn restore_pending(&self, review: &PendingReview) -> Result<(), Reason> {
                self.pending
                    .borrow_mut()
                    .entry(review.pkgbase.clone())
                    .or_insert_with(|| review.clone());
                Ok(())
            }
        }

        struct WithAur<'a>(&'a FakePortal, Option<&'a Store>);

        impl PortalStore for WithAur<'_> {
            fn aur(&self) -> Option<&dyn AurStore> {
                self.1.map(|s| s as &dyn AurStore)
            }
            fn lookup(&self, t: &str, i: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
                self.0.lookup(t, i)
            }
            fn set(&self, t: &str, i: &str, a: &str, v: &[String]) -> Result<(), Reason> {
                self.0.set(t, i, a, v)
            }
            fn delete(&self, t: &str, i: &str, a: &str) -> Result<(), Reason> {
                self.0.delete(t, i, a)
            }
        }

        fn review(severity: PendingSeverity) -> PendingReview {
            PendingReview {
                key: "toy".to_owned(),
                pkgbase: "toy".to_owned(),
                version: "1.0-1".to_owned(),
                kind: PendingKind::Gate,
                dir: DIR.to_owned(),
                content_hash: HASH.to_owned(),
                warnings: vec![PendingWarning {
                    rule: if severity == PendingSeverity::Serious {
                        "network_after_fetch"
                    } else {
                        "first_review"
                    }
                    .to_owned(),
                    severity,
                    file: None,
                    line: None,
                    text: "curl x".to_owned(),
                }],
                warnings_more: 0,
                hosts: vec![PendingHost {
                    name: "example.org".to_owned(),
                    new: true,
                }],
                hosts_more: 0,
                payload_kinds: Vec::new(),
                maintainer: Some("alice".to_owned()),
                created: NOW.to_owned(),
            }
        }

        fn store_with(review: PendingReview) -> Store {
            let store = Store::default();
            *store.dir.borrow_mut() = Some(DirState {
                files: [("PKGBUILD".to_owned(), "ab".repeat(32))].into(),
                content: review.content_hash.clone(),
                commit: Some("c0ffee".to_owned()),
            });
            store.pending.borrow_mut().insert("toy".to_owned(), review);
            store
        }

        fn approve(typed: Option<&str>) -> Action {
            Action::AurApprove {
                pkgbase: "toy".to_owned(),
                content_hash: HASH.to_owned(),
                typed: typed.map(str::to_owned),
            }
        }

        fn reject() -> Action {
            Action::AurReject {
                pkgbase: "toy".to_owned(),
                content_hash: HASH.to_owned(),
            }
        }

        fn refusal(r: &ActionResult) -> Option<Reason> {
            assert_eq!(r.status, ResultStatus::Refused, "{r:?}");
            r.reason
        }

        #[test]
        fn mild_needs_no_typed_name() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Mild));
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
            let approval = store.approval("toy").unwrap();
            assert_eq!(approval.version, "1.0-1");
            assert_eq!(approval.content, HASH);
            assert_eq!(approval.commit.as_deref(), Some("c0ffee"));
            assert_eq!(approval.hosts, ["example.org"]);
            assert_eq!(approval.accepted, [RuleId::FirstReview]);
            assert_eq!(approval.maintainer.as_deref(), Some("alice"));
            assert_eq!(approval.approved_at, NOW);
            assert!(!approval.network_in_build);
            assert!(store.pending("toy").is_none());
            assert_eq!(r.effects.len(), 2);
        }

        #[test]
        fn serious_needs_typed_name() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Serious));
            let portal = WithAur(&f.portal, Some(&store));
            for typed in [None, Some(""), Some("other"), Some("Toy")] {
                let r = run(&[approve(typed)], false, &f.roots, &portal, NOW);
                assert_eq!(refusal(&r), Some(Reason::TypedMismatch), "{typed:?}");
            }
            assert!(store.approval("toy").is_none());
            assert!(store.pending("toy").is_some());
            let r = run(&[approve(Some("toy"))], false, &f.roots, &portal, NOW);
            assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
            let approval = store.approval("toy").unwrap();
            assert_eq!(approval.accepted, [RuleId::NetworkAfterFetch]);
            // The terminal sets `network_in_build` for this rule; a window never does.
            assert!(!approval.network_in_build);
            // A report cut at 32 warnings may have hidden a serious one.
            let mut cut = review(PendingSeverity::Mild);
            cut.warnings_more = 3;
            let store = store_with(cut);
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::TypedMismatch));
        }

        #[test]
        fn approve_refuses_on_hash_mismatch() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Mild));
            let portal = WithAur(&f.portal, Some(&store));
            // The package changed on disk after the review was written.
            store.dir.borrow_mut().as_mut().unwrap().content = "0".repeat(64);
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::Changed));
            // The person looked at another version than the one pending.
            store.dir.borrow_mut().as_mut().unwrap().content = HASH.to_owned();
            let other = Action::AurApprove {
                pkgbase: "toy".to_owned(),
                content_hash: "1".repeat(64),
                typed: None,
            };
            let r = run(&[other], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::Changed));
            // The directory is gone.
            *store.dir.borrow_mut() = None;
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::Changed));
            assert!(store.approval("toy").is_none());
            assert!(store.pending("toy").is_some());
            assert!(crate::journal::list(&f.roots).is_empty());
        }

        #[test]
        fn nothing_pending_or_no_store_is_refused() {
            let f = Fixture::new("aur");
            let store = Store::default();
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::NotPending));
            let r = run(&[reject()], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::NotPending));
            let none = WithAur(&f.portal, None);
            let r = run(&[approve(None)], false, &f.roots, &none, NOW);
            assert_eq!(refusal(&r), Some(Reason::InvalidTarget));
            // The same package twice in one batch.
            let store = store_with(review(PendingSeverity::Mild));
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[approve(None), reject()], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::InvalidTarget));
            // A hash that is not 64 hex digits never reaches the store.
            let bad = Action::AurReject {
                pkgbase: "toy".to_owned(),
                content_hash: "xyz".to_owned(),
            };
            let r = run(&[bad], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::InvalidTarget));
        }

        #[test]
        fn undo_removes_the_approval() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Mild));
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            let id = r.undo_id.unwrap();
            assert!(store.approval("toy").is_some());
            let undone = crate::journal::undo(&id, &f.roots, &portal, NOW);
            assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
            assert!(store.approval("toy").is_none());
            // The review is back for another look.
            assert_eq!(store.pending("toy").unwrap().content_hash, HASH);
            // An approval written over the first one in the meantime is left alone.
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            let id = r.undo_id.unwrap();
            store.approvals.borrow_mut().get_mut("toy").unwrap().version = "9-9".to_owned();
            let refused = crate::journal::undo(&id, &f.roots, &portal, NOW);
            assert_eq!(refusal(&refused), Some(Reason::ChangedSince));
            assert_eq!(store.approval("toy").unwrap().version, "9-9");
            // Without the store an undo writes nothing.
            let none = WithAur(&f.portal, None);
            let refused = crate::journal::undo(&id, &f.roots, &none, NOW);
            assert_eq!(refusal(&refused), Some(Reason::InvalidTarget));
        }

        #[test]
        fn undo_restores_the_earlier_approval() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Mild));
            let earlier = Approval {
                pkgbase: "toy".to_owned(),
                version: "0.9-1".to_owned(),
                content: "9".repeat(64),
                network_in_build: true,
                payload: vec![PayloadKind::Setuid],
                ..Approval::default()
            };
            store
                .approvals
                .borrow_mut()
                .insert("toy".to_owned(), earlier.clone());
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            let approval = store.approval("toy").unwrap();
            // What a terminal review keeps from the earlier approval.
            assert!(approval.network_in_build);
            assert_eq!(approval.payload, [PayloadKind::Setuid]);
            assert_eq!(approval.version, "1.0-1");
            let undone = crate::journal::undo(&r.undo_id.unwrap(), &f.roots, &portal, NOW);
            assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
            assert_eq!(store.approval("toy").unwrap(), earlier);
        }

        #[test]
        fn payload_review_adds_kinds_to_the_approval_of_the_same_content() {
            let f = Fixture::new("aur");
            let mut pending = review(PendingSeverity::Mild);
            pending.kind = PendingKind::Payload;
            pending.warnings.clear();
            pending.payload_kinds = vec!["systemd_unit".to_owned(), "setuid".to_owned()];
            let store = store_with(pending);
            let portal = WithAur(&f.portal, Some(&store));
            // No approval yet: nothing to add the kinds to.
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(refusal(&r), Some(Reason::Changed));
            store.approvals.borrow_mut().insert(
                "toy".to_owned(),
                Approval {
                    pkgbase: "toy".to_owned(),
                    version: "1.0-1".to_owned(),
                    content: HASH.to_owned(),
                    payload: vec![PayloadKind::Polkit],
                    ..Approval::default()
                },
            );
            let r = run(&[approve(None)], false, &f.roots, &portal, NOW);
            assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
            let approval = store.approval("toy").unwrap();
            assert_eq!(
                approval.payload,
                [
                    PayloadKind::Setuid,
                    PayloadKind::SystemdUnit,
                    PayloadKind::Polkit
                ]
            );
            assert_eq!(approval.content, HASH);
            assert!(store.pending("toy").is_none());
        }

        #[test]
        fn reject_removes_pending_only() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Serious));
            let earlier = Approval {
                pkgbase: "toy".to_owned(),
                version: "0.9-1".to_owned(),
                ..Approval::default()
            };
            store
                .approvals
                .borrow_mut()
                .insert("toy".to_owned(), earlier.clone());
            let portal = WithAur(&f.portal, Some(&store));
            let r = run(&[reject()], false, &f.roots, &portal, NOW);
            assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
            assert!(store.pending("toy").is_none());
            assert_eq!(store.approval("toy").unwrap(), earlier);
            assert_eq!(
                r.effects,
                [Effect::AurPending {
                    pkgbase: "toy".to_owned()
                }]
            );
            assert_eq!(crate::journal::list(&f.roots).len(), 1);
        }

        #[test]
        fn dry_run_writes_nothing() {
            let f = Fixture::new("aur");
            let store = store_with(review(PendingSeverity::Mild));
            let portal = WithAur(&f.portal, Some(&store));
            let before = f.tree();
            for action in [approve(None), reject()] {
                let r = run(&[action], true, &f.roots, &portal, NOW);
                assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
                assert!(r.dry_run && r.undo_id.is_none());
                assert!(!r.effects.is_empty());
            }
            assert!(store.approval("toy").is_none());
            assert!(store.pending("toy").is_some());
            assert_eq!(f.tree(), before);
            assert!(!f.roots.journal.exists());
            let dry = run(&[approve(None)], true, &f.roots, &portal, NOW);
            assert_eq!(
                dry.effects[0],
                Effect::AurApproval {
                    pkgbase: "toy".to_owned(),
                    version: "1.0-1".to_owned(),
                    accepted: vec!["first_review".to_owned()],
                    payload: Vec::new(),
                }
            );
        }
    }
}
