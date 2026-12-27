//! Actions of protocols v2 to v10 (`act`), their results and effects.

use serde::{Deserialize, Serialize};

use crate::{
    AllowEntry, Bus, BusPolicy, EntryMode, PathMode, Permission, PortalKey, ProfileBusPolicy,
    ProfileKey, Scope,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    Grant,
    Deny,
    Default,
}

/// The kinds of action a service accepts, as listed in `hello.actions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    FlatpakEntry,
    FlatpakBus,
    FlatpakEnv,
    FlatpakReset,
    PortalSet,
    PortalDelete,
    DriftAck,
    /// Protocol v3.
    ConnectionNotify,
    /// Protocol v3.
    DestinationAck,
    /// Protocol v4.
    AurApprove,
    /// Protocol v4.
    AurReject,
    /// Protocol v5.
    UnitDisable,
    /// Protocol v5.
    UnitMask,
    /// Protocol v5.
    UnitStop,
    /// Protocol v7.
    QuarantineRestore,
    /// Protocol v7.
    QuarantineMove,
    /// Protocol v7.
    ScanAllowRevoke,
    /// Protocol v7.
    ScanPathAdd,
    /// Protocol v7.
    ScanPathRemove,
    /// Protocol v8.
    ProfileCreate,
    /// Protocol v8.
    ProfileSet,
    /// Protocol v8.
    ProfilePath,
    /// Protocol v8.
    ProfilePortal,
    /// Protocol v8.
    ProfileBus,
    /// Protocol v8.
    ProfileRemove,
    /// Protocol v8.
    Panic,
    /// Protocol v9.
    AppimageInstall,
    /// Protocol v9.
    AppimageUpdate,
    /// Protocol v9.
    AppimageRollback,
    /// Protocol v9.
    AppimageRemove,
    /// Protocol v9.
    AppimageKeyAccept,
    /// Protocol v9.
    AppimageKeyReject,
    /// Protocol v9.
    AppimageCancel,
    /// Protocol v9.
    AppimageDismiss,
    /// Protocol v10.
    HandedWithdraw,
}

impl ActionKind {
    pub const ALL: [ActionKind; 35] = [
        ActionKind::FlatpakEntry,
        ActionKind::FlatpakBus,
        ActionKind::FlatpakEnv,
        ActionKind::FlatpakReset,
        ActionKind::PortalSet,
        ActionKind::PortalDelete,
        ActionKind::DriftAck,
        ActionKind::ConnectionNotify,
        ActionKind::DestinationAck,
        ActionKind::AurApprove,
        ActionKind::AurReject,
        ActionKind::UnitDisable,
        ActionKind::UnitMask,
        ActionKind::UnitStop,
        ActionKind::QuarantineRestore,
        ActionKind::QuarantineMove,
        ActionKind::ScanAllowRevoke,
        ActionKind::ScanPathAdd,
        ActionKind::ScanPathRemove,
        ActionKind::ProfileCreate,
        ActionKind::ProfileSet,
        ActionKind::ProfilePath,
        ActionKind::ProfilePortal,
        ActionKind::ProfileBus,
        ActionKind::ProfileRemove,
        ActionKind::Panic,
        ActionKind::AppimageInstall,
        ActionKind::AppimageUpdate,
        ActionKind::AppimageRollback,
        ActionKind::AppimageRemove,
        ActionKind::AppimageKeyAccept,
        ActionKind::AppimageKeyReject,
        ActionKind::AppimageCancel,
        ActionKind::AppimageDismiss,
        ActionKind::HandedWithdraw,
    ];

    /// The first protocol version that accepts the kind.
    #[must_use]
    pub fn min_version(self) -> u32 {
        match self {
            ActionKind::HandedWithdraw => 10,
            ActionKind::UnitDisable | ActionKind::UnitMask | ActionKind::UnitStop => 5,
            ActionKind::AurApprove | ActionKind::AurReject => 4,
            ActionKind::QuarantineRestore
            | ActionKind::QuarantineMove
            | ActionKind::ScanAllowRevoke
            | ActionKind::ScanPathAdd
            | ActionKind::ScanPathRemove => 7,
            ActionKind::ProfileCreate
            | ActionKind::ProfileSet
            | ActionKind::ProfilePath
            | ActionKind::ProfilePortal
            | ActionKind::ProfileBus
            | ActionKind::ProfileRemove
            | ActionKind::Panic => 8,
            ActionKind::AppimageInstall
            | ActionKind::AppimageUpdate
            | ActionKind::AppimageRollback
            | ActionKind::AppimageRemove
            | ActionKind::AppimageKeyAccept
            | ActionKind::AppimageKeyReject
            | ActionKind::AppimageCancel
            | ActionKind::AppimageDismiss => 9,
            ActionKind::ConnectionNotify | ActionKind::DestinationAck => 3,
            _ => 2,
        }
    }
}

/// One change. `app` is an application id or `global`; the service checks it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    FlatpakEntry {
        app: String,
        permission: Permission,
        entry: String,
        mode: Option<EntryMode>,
        state: EntryState,
    },
    FlatpakBus {
        app: String,
        bus: Bus,
        name: String,
        policy: BusPolicy,
    },
    FlatpakEnv {
        app: String,
        name: String,
        value: Option<String>,
    },
    FlatpakReset {
        app: String,
    },
    PortalSet {
        table: String,
        id: String,
        app: String,
        value: Vec<String>,
    },
    PortalDelete {
        table: String,
        id: String,
        app: String,
    },
    DriftAck {
        key: String,
    },
    /// Protocol v3: `on` null clears the person's choice.
    ConnectionNotify {
        app: String,
        on: Option<bool>,
    },
    /// Protocol v3: `keys` 1 to 64 destination keys, or null for all of the application.
    DestinationAck {
        app: String,
        keys: Option<Vec<String>>,
    },
    /// Protocol v4: records the approval a terminal review would write for the pending package
    /// base; `typed` must equal `pkgbase` when the report has a serious warning.
    AurApprove {
        pkgbase: String,
        content_hash: String,
        typed: Option<String>,
    },
    /// Protocol v4: drops the pending review; the package stays unapproved.
    AurReject {
        pkgbase: String,
        content_hash: String,
    },
    /// Protocol v5: `unit` passes [`valid_unit_name`].
    UnitDisable {
        scope: Scope,
        unit: String,
    },
    /// Protocol v5.
    UnitMask {
        scope: Scope,
        unit: String,
    },
    /// Protocol v5.
    UnitStop {
        scope: Scope,
        unit: String,
    },
    /// Protocol v7: `id` is `q-NNNNNN`; `allow` also exempts the file's hash and signature.
    QuarantineRestore {
        id: String,
        allow: bool,
    },
    /// Protocol v7: moves a `held` item into quarantine.
    QuarantineMove {
        id: String,
    },
    /// Protocol v7: `sha256` is 64 lowercase hex digits.
    ScanAllowRevoke {
        sha256: String,
        signature: String,
    },
    /// Protocol v7: a directory under the home.
    ScanPathAdd {
        path: String,
    },
    /// Protocol v7.
    ScanPathRemove {
        path: String,
    },
    /// Protocol v8: a profile for a visible system entry (`entry` is its file name).
    ProfileCreate {
        entry: String,
    },
    /// Protocol v8.
    ProfileSet {
        name: String,
        key: ProfileKey,
        value: bool,
    },
    /// Protocol v8: `mode` null removes the path.
    ProfilePath {
        name: String,
        path: String,
        mode: Option<PathMode>,
    },
    /// Protocol v8.
    ProfilePortal {
        name: String,
        portal: PortalKey,
        on: bool,
    },
    /// Protocol v8: `policy` null removes the name.
    ProfileBus {
        name: String,
        bus_name: String,
        policy: Option<ProfileBusPolicy>,
    },
    /// Protocol v8: keeps the profile's home.
    ProfileRemove {
        name: String,
    },
    /// Protocol v8: `on` sets or lifts the panic flag.
    Panic {
        on: bool,
    },
    /// Protocol v9: `path` is absolute and `sha256` is the digest `appimage_inspect` gave.
    AppimageInstall {
        path: String,
        sha256: String,
        replace: bool,
        grants: Grants,
    },
    /// Protocol v9.
    AppimageUpdate {
        name: String,
    },
    /// Protocol v9.
    AppimageRollback {
        name: String,
    },
    /// Protocol v9.
    AppimageRemove {
        name: String,
    },
    /// Protocol v9: pins `fingerprint` (null clears the pin) and installs the pending file;
    /// `typed` must equal `name`.
    AppimageKeyAccept {
        name: String,
        fingerprint: Option<String>,
        typed: String,
    },
    /// Protocol v9: drops the pending file.
    AppimageKeyReject {
        name: String,
    },
    /// Protocol v9: stops the job before its switch.
    AppimageCancel {
        name: String,
    },
    /// Protocol v9: forgets `last_failure`.
    AppimageDismiss {
        name: String,
    },
    /// Protocol v10: withdraws what was handed to the profile's application; `ids` null = all of
    /// it. The field is required, so that leaving it out never means all.
    HandedWithdraw {
        name: String,
        #[serde(deserialize_with = "Option::deserialize")]
        ids: Option<Vec<String>>,
    },
}

/// The grants an install writes into the new profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grants {
    pub network: bool,
    pub dri: bool,
    pub pulseaudio: bool,
}

/// The unit-name check of protocol v5: at most 256 bytes of `[A-Za-z0-9:_.\@-]`, ending in
/// `.service`, `.socket` or `.timer`, not a template.
#[must_use]
pub fn valid_unit_name(name: &str) -> bool {
    name.len() <= 256
        && [".service", ".socket", ".timer"]
            .iter()
            .any(|suffix| name.len() > suffix.len() && name.ends_with(suffix))
        && !name.contains("@.")
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'\\' | b'@' | b'-')
        })
}

impl Action {
    #[must_use]
    pub fn kind(&self) -> ActionKind {
        match self {
            Action::FlatpakEntry { .. } => ActionKind::FlatpakEntry,
            Action::FlatpakBus { .. } => ActionKind::FlatpakBus,
            Action::FlatpakEnv { .. } => ActionKind::FlatpakEnv,
            Action::FlatpakReset { .. } => ActionKind::FlatpakReset,
            Action::PortalSet { .. } => ActionKind::PortalSet,
            Action::PortalDelete { .. } => ActionKind::PortalDelete,
            Action::DriftAck { .. } => ActionKind::DriftAck,
            Action::ConnectionNotify { .. } => ActionKind::ConnectionNotify,
            Action::DestinationAck { .. } => ActionKind::DestinationAck,
            Action::AurApprove { .. } => ActionKind::AurApprove,
            Action::AurReject { .. } => ActionKind::AurReject,
            Action::UnitDisable { .. } => ActionKind::UnitDisable,
            Action::UnitMask { .. } => ActionKind::UnitMask,
            Action::UnitStop { .. } => ActionKind::UnitStop,
            Action::QuarantineRestore { .. } => ActionKind::QuarantineRestore,
            Action::QuarantineMove { .. } => ActionKind::QuarantineMove,
            Action::ScanAllowRevoke { .. } => ActionKind::ScanAllowRevoke,
            Action::ScanPathAdd { .. } => ActionKind::ScanPathAdd,
            Action::ScanPathRemove { .. } => ActionKind::ScanPathRemove,
            Action::ProfileCreate { .. } => ActionKind::ProfileCreate,
            Action::ProfileSet { .. } => ActionKind::ProfileSet,
            Action::ProfilePath { .. } => ActionKind::ProfilePath,
            Action::ProfilePortal { .. } => ActionKind::ProfilePortal,
            Action::ProfileBus { .. } => ActionKind::ProfileBus,
            Action::ProfileRemove { .. } => ActionKind::ProfileRemove,
            Action::Panic { .. } => ActionKind::Panic,
            Action::AppimageInstall { .. } => ActionKind::AppimageInstall,
            Action::AppimageUpdate { .. } => ActionKind::AppimageUpdate,
            Action::AppimageRollback { .. } => ActionKind::AppimageRollback,
            Action::AppimageRemove { .. } => ActionKind::AppimageRemove,
            Action::AppimageKeyAccept { .. } => ActionKind::AppimageKeyAccept,
            Action::AppimageKeyReject { .. } => ActionKind::AppimageKeyReject,
            Action::AppimageCancel { .. } => ActionKind::AppimageCancel,
            Action::AppimageDismiss { .. } => ActionKind::AppimageDismiss,
            Action::HandedWithdraw { .. } => ActionKind::HandedWithdraw,
        }
    }

    /// The `AppImage` an action addresses, when it addresses one by name.
    #[must_use]
    pub fn appimage_name(&self) -> Option<&str> {
        match self {
            Action::AppimageUpdate { name }
            | Action::AppimageRollback { name }
            | Action::AppimageRemove { name }
            | Action::AppimageKeyAccept { name, .. }
            | Action::AppimageKeyReject { name }
            | Action::AppimageCancel { name }
            | Action::AppimageDismiss { name } => Some(name),
            _ => None,
        }
    }

    /// The profile name an action addresses, when it addresses one.
    #[must_use]
    pub fn profile_name(&self) -> Option<&str> {
        match self {
            Action::ProfileSet { name, .. }
            | Action::ProfilePath { name, .. }
            | Action::ProfilePortal { name, .. }
            | Action::ProfileBus { name, .. }
            | Action::ProfileRemove { name }
            | Action::HandedWithdraw { name, .. } => Some(name),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Applied,
    Already,
    Refused,
    Denied,
    NoAgent,
    Failed,
    /// Protocol v9: a long job was started; see `ActionResult::job`.
    Accepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Disabled,
    InvalidTarget,
    TooLarge,
    ChangedSince,
    Io,
    Bus,
    /// Protocol v4: the package directory no longer hashes to the pending review's hash.
    Changed,
    /// Protocol v4: a serious report needs the package base typed.
    TypedMismatch,
    /// Protocol v4: no pending review for that package base.
    NotPending,
    /// Protocol v5: the protected rule reaches the unit; see `ActionResult::protected_by`.
    Protected,
    /// Protocol v7: a scan is already queued or running.
    Busy,
    /// Protocol v8: the entry needs X11 and cannot have a server of its own (until v11, no entry could).
    X11Required,
    /// Protocol v8: the entry's `Exec` is a shell line.
    ShellExec,
    /// Protocol v8: the id would equal an installed Flatpak id.
    FlatpakId,
    /// Protocol v8: the path is on the forbidden list.
    ForbiddenPath,
    /// Protocol v8: the portal, bus name or value is not offered.
    NotOffered,
    /// Protocol v8: the profile or its launcher file already exists.
    Exists,
    /// Protocol v9: the file is not an `AppImage`.
    NotAppimage,
    /// Protocol v9: a type 1 image.
    Type1,
    /// Protocol v9: built for another machine.
    WrongArch,
    /// Protocol v9: the payload cannot be read safely.
    PayloadUnsupported,
    /// Protocol v9: the signature does not verify.
    BadSignature,
    /// Protocol v9: the signing key changed or vanished.
    ReviewNeeded,
    /// Protocol v9: the antivirus found something.
    Detected,
    /// Protocol v9: there is nothing to update to.
    NoUpdate,
    /// Protocol v9: the download failed.
    DownloadFailed,
    /// Protocol v9: the download or the new image is not what was announced.
    Mismatch,
    /// Protocol v9: an `AppImage` profile is removed as an `AppImage`.
    Appimage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Warning {
    Broad,
    /// Protocol v5.
    Stopping,
    /// Protocol v5.
    InstallDiffers,
}

/// What a unit action does to one unit (protocol v5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitOp {
    Disable,
    Mask,
    Stop,
}

/// A unit's `enabled` and `active` words as systemd reports them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitStateWire {
    pub enabled: String,
    pub active: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// What an action changes, with whole before and after values (`null` = absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum Effect {
    FlatpakOverride {
        app: String,
        path: String,
        before: Option<String>,
        after: Option<String>,
    },
    Portal {
        table: String,
        id: String,
        app: String,
        before: Option<Vec<String>>,
        after: Option<Vec<String>>,
    },
    Drift {
        key: String,
    },
    /// Protocol v4: the approval record gains (approve) an entry for the package base.
    AurApproval {
        pkgbase: String,
        version: String,
        accepted: Vec<String>,
        payload: Vec<String>,
    },
    /// Protocol v4: the pending review is dropped.
    AurPending {
        pkgbase: String,
    },
    /// Protocol v5, one per unit that changes. Each list holds units outside the batch, at most 32;
    /// `*_more` counts the rest and is absent when 0.
    Unit {
        scope: Scope,
        unit: String,
        ops: Vec<UnitOp>,
        before: UnitStateWire,
        after: UnitStateWire,
        stops_with: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        stops_with_more: u32,
        cannot_start: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        cannot_start_more: u32,
        wanted_by: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        wanted_by_more: u32,
        triggered_by: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        triggered_by_more: u32,
    },
    /// Protocol v7: a file moved into quarantine or back (`from` and `to` are paths).
    Quarantine {
        id: String,
        from: String,
        to: String,
    },
    /// Protocol v7: an exemption added (`before` null) or revoked (`after` null).
    ScanAllow {
        sha256: String,
        signature: String,
        before: Option<AllowEntry>,
        after: Option<AllowEntry>,
    },
    /// Protocol v7: a watched folder added or removed.
    ScanPath {
        path: String,
        before: bool,
        after: bool,
    },
    /// Protocol v8: the profile file's whole text.
    Profile {
        name: String,
        path: String,
        before: Option<String>,
        after: Option<String>,
    },
    /// Protocol v8: a launcher file in `~/.local/share/applications`.
    DesktopEntry {
        path: String,
        before: Option<String>,
        after: Option<String>,
    },
    /// Protocol v8: the panic flag.
    Panic {
        before: bool,
        after: bool,
    },
    /// Protocol v9: the versions an `AppImage` holds (`null` = not installed).
    Appimage {
        name: String,
        before: Option<AppimageVersions>,
        after: Option<AppimageVersions>,
    },
    /// Protocol v9: a file moved to the trash.
    Trash {
        path: String,
        trashed_as: String,
    },
    /// Protocol v10: one document withdrawn from a profile's application.
    Handed {
        profile: String,
        path: String,
        mode: PathMode,
    },
}

/// The current and previous version of an installed `AppImage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppimageVersions {
    pub current: Option<String>,
    pub previous: Option<String>,
}

/// The answer to `act` and `undo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionResult {
    pub status: ResultStatus,
    pub dry_run: bool,
    pub undo_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    pub warnings: Vec<Warning>,
    pub effects: Vec<Effect>,
    /// Protocol v5, with reason `protected`: the protected entries the rule reaches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_by: Vec<String>,
    /// Protocol v9, with status `accepted`: the name of the `AppImage` job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
}

impl ActionResult {
    /// A refusal or failure with no effects.
    #[must_use]
    pub fn failure(status: ResultStatus, reason: Reason, dry_run: bool) -> Self {
        ActionResult {
            status,
            dry_run,
            undo_id: None,
            reason: Some(reason),
            warnings: Vec::new(),
            effects: Vec::new(),
            protected_by: Vec::new(),
            job: None,
        }
    }
}
