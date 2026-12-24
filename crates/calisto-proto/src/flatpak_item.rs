//! The `flatpak` area (protocol v2): one item per application, leftover override or `global`.

use serde::{Deserialize, Serialize};

use crate::{AppRef, Area, Item};

/// Sections of `[Context]` that hold lists of entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Shared,
    Sockets,
    Devices,
    Features,
    Filesystems,
    Persistent,
}

impl Permission {
    /// The key name in the override file.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            Permission::Shared => "shared",
            Permission::Sockets => "sockets",
            Permission::Devices => "devices",
            Permission::Features => "features",
            Permission::Filesystems => "filesystems",
            Permission::Persistent => "persistent",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryMode {
    Ro,
    Rw,
    Create,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bus {
    Session,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusPolicy {
    Talk,
    Own,
    See,
    None,
    /// Only in actions: remove the name from the override.
    Default,
}

/// The last layer that set a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    App,
    Global,
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEntry {
    pub permission: Permission,
    pub entry: String,
    pub mode: Option<EntryMode>,
    pub on: bool,
    pub declared: bool,
    pub origin: Origin,
    pub broad: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusEntry {
    pub bus: Bus,
    pub name: String,
    pub policy: BusPolicy,
    pub origin: Origin,
    pub broad: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvEntry {
    pub name: String,
    pub value: String,
    pub origin: Origin,
}

/// Key = application id, or `global`. For a leftover (`installed: false`) the lists hold the override's own entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakItem {
    pub key: String,
    pub app: AppRef,
    pub installed: bool,
    pub version: Option<String>,
    pub runtime: Option<String>,
    pub has_override: bool,
    pub context: Vec<ContextEntry>,
    pub bus: Vec<BusEntry>,
    pub env: Vec<EnvEntry>,
    pub raw: Option<String>,
    pub raw_truncated: bool,
}

impl Item for FlatpakItem {
    const AREA: Area = Area::Flatpak;
    fn key(&self) -> &str {
        &self.key
    }
}
