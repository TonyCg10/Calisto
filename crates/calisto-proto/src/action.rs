//! Actions of protocols v2 to v4 (`act`), their results and effects.

use serde::{Deserialize, Serialize};

use crate::{Bus, BusPolicy, EntryMode, Permission, Scope};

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
    UnitDisable,
    /// Protocol v4.
    UnitMask,
    /// Protocol v4.
    UnitStop,
}

impl ActionKind {
    pub const ALL: [ActionKind; 12] = [
        ActionKind::FlatpakEntry,
        ActionKind::FlatpakBus,
        ActionKind::FlatpakEnv,
        ActionKind::FlatpakReset,
        ActionKind::PortalSet,
        ActionKind::PortalDelete,
        ActionKind::DriftAck,
        ActionKind::ConnectionNotify,
        ActionKind::DestinationAck,
        ActionKind::UnitDisable,
        ActionKind::UnitMask,
        ActionKind::UnitStop,
    ];

    /// The first protocol version that accepts the kind.
    #[must_use]
    pub fn min_version(self) -> u32 {
        match self {
            ActionKind::UnitDisable | ActionKind::UnitMask | ActionKind::UnitStop => 4,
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
    /// Protocol v4: `unit` passes [`valid_unit_name`].
    UnitDisable {
        scope: Scope,
        unit: String,
    },
    /// Protocol v4.
    UnitMask {
        scope: Scope,
        unit: String,
    },
    /// Protocol v4.
    UnitStop {
        scope: Scope,
        unit: String,
    },
}

/// The unit-name check of protocol v4: at most 256 bytes of `[A-Za-z0-9:_.\@-]`, ending in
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
            Action::UnitDisable { .. } => ActionKind::UnitDisable,
            Action::UnitMask { .. } => ActionKind::UnitMask,
            Action::UnitStop { .. } => ActionKind::UnitStop,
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
    /// Protocol v4: the protected rule reaches the unit; see `ActionResult::protected_by`.
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Warning {
    Broad,
    /// Protocol v4.
    Stopping,
    /// Protocol v4.
    InstallDiffers,
}

/// What a unit action does to one unit (protocol v4).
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
    /// Protocol v4, one per unit that changes. Each list holds units outside the batch, at most 32;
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
    /// Protocol v4, with reason `protected`: the protected entries the rule reaches.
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
