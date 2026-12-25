//! Actions of protocols v2 to v4 (`act`), their results and effects.

use serde::{Deserialize, Serialize};

use crate::{Bus, BusPolicy, EntryMode, Permission};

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
}

impl ActionKind {
    pub const ALL: [ActionKind; 11] = [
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
    ];

    /// The first protocol version that accepts the kind.
    #[must_use]
    pub fn min_version(self) -> u32 {
        match self {
            ActionKind::AurApprove | ActionKind::AurReject => 4,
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
