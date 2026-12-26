//! Actions of protocols v2 to v7 (`act`), their results and effects.

use serde::{Deserialize, Serialize};

use crate::{AllowEntry, Bus, BusPolicy, EntryMode, Permission, Scope};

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
}

impl ActionKind {
    pub const ALL: [ActionKind; 19] = [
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
    ];

    /// The first protocol version that accepts the kind.
    #[must_use]
    pub fn min_version(self) -> u32 {
        match self {
            ActionKind::UnitDisable | ActionKind::UnitMask | ActionKind::UnitStop => 5,
            ActionKind::AurApprove | ActionKind::AurReject => 4,
            ActionKind::QuarantineRestore
            | ActionKind::QuarantineMove
            | ActionKind::ScanAllowRevoke
            | ActionKind::ScanPathAdd
            | ActionKind::ScanPathRemove => 7,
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
        }
    }
}
