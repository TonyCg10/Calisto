//! Actions of protocols v2 to v8 (`act`), their results and effects.

use serde::{Deserialize, Serialize};

use crate::{
    Bus, BusPolicy, EntryMode, PathMode, Permission, PortalKey, ProfileBusPolicy, ProfileKey,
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
}

impl ActionKind {
    pub const ALL: [ActionKind; 16] = [
        ActionKind::FlatpakEntry,
        ActionKind::FlatpakBus,
        ActionKind::FlatpakEnv,
        ActionKind::FlatpakReset,
        ActionKind::PortalSet,
        ActionKind::PortalDelete,
        ActionKind::DriftAck,
        ActionKind::ConnectionNotify,
        ActionKind::DestinationAck,
        ActionKind::ProfileCreate,
        ActionKind::ProfileSet,
        ActionKind::ProfilePath,
        ActionKind::ProfilePortal,
        ActionKind::ProfileBus,
        ActionKind::ProfileRemove,
        ActionKind::Panic,
    ];

    /// The first protocol version that accepts the kind.
    #[must_use]
    pub fn min_version(self) -> u32 {
        match self {
            ActionKind::ProfileCreate
            | ActionKind::ProfileSet
            | ActionKind::ProfilePath
            | ActionKind::ProfilePortal
            | ActionKind::ProfileBus
            | ActionKind::ProfileRemove
            | ActionKind::Panic => 8,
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
            Action::ProfileCreate { .. } => ActionKind::ProfileCreate,
            Action::ProfileSet { .. } => ActionKind::ProfileSet,
            Action::ProfilePath { .. } => ActionKind::ProfilePath,
            Action::ProfilePortal { .. } => ActionKind::ProfilePortal,
            Action::ProfileBus { .. } => ActionKind::ProfileBus,
            Action::ProfileRemove { .. } => ActionKind::ProfileRemove,
            Action::Panic { .. } => ActionKind::Panic,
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
            | Action::ProfileRemove { name } => Some(name),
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
    /// Protocol v8: the entry needs X11, so it gets no profile.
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
