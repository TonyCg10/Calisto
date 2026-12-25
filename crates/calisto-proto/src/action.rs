//! Actions of protocols v2 to v4 (`act`), their results and effects.

use serde::{Deserialize, Serialize};

use crate::{AllowEntry, Bus, BusPolicy, EntryMode, Permission};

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
    QuarantineRestore,
    /// Protocol v4.
    QuarantineMove,
    /// Protocol v4.
    ScanAllowRevoke,
    /// Protocol v4.
    ScanPathAdd,
    /// Protocol v4.
    ScanPathRemove,
}

impl ActionKind {
    pub const ALL: [ActionKind; 14] = [
        ActionKind::FlatpakEntry,
        ActionKind::FlatpakBus,
        ActionKind::FlatpakEnv,
        ActionKind::FlatpakReset,
        ActionKind::PortalSet,
        ActionKind::PortalDelete,
        ActionKind::DriftAck,
        ActionKind::ConnectionNotify,
        ActionKind::DestinationAck,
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
            ActionKind::QuarantineRestore
            | ActionKind::QuarantineMove
            | ActionKind::ScanAllowRevoke
            | ActionKind::ScanPathAdd
            | ActionKind::ScanPathRemove => 4,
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
    /// Protocol v4: `id` is `q-NNNNNN`; `allow` also exempts the file's hash and signature.
    QuarantineRestore {
        id: String,
        allow: bool,
    },
    /// Protocol v4: moves a `held` item into quarantine.
    QuarantineMove {
        id: String,
    },
    /// Protocol v4: `sha256` is 64 lowercase hex digits.
    ScanAllowRevoke {
        sha256: String,
        signature: String,
    },
    /// Protocol v4: a directory under the home.
    ScanPathAdd {
        path: String,
    },
    /// Protocol v4.
    ScanPathRemove {
        path: String,
    },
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
    /// Protocol v4: a scan is already queued or running.
    Busy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Warning {
    Broad,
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
    /// Protocol v4: a file moved into quarantine or back (`from` and `to` are paths).
    Quarantine {
        id: String,
        from: String,
        to: String,
    },
    /// Protocol v4: an exemption added (`before` null) or revoked (`after` null).
    ScanAllow {
        sha256: String,
        signature: String,
        before: Option<AllowEntry>,
        after: Option<AllowEntry>,
    },
    /// Protocol v4: a watched folder added or removed.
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
        }
    }
}
