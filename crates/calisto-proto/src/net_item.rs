//! The `connections` and `destinations` areas (protocol v3; v6 adds `cut`, `blockable`, `blocked`): applications and what they talked to.

use serde::{Deserialize, Serialize};

use crate::{AppRef, Area, BlockWhy, Item, Proto, Reach};

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// An executable seen in the application's cgroup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramRef {
    pub exe: String,
    pub package: Option<String>,
    pub exact: bool,
}

/// Key = `<kind>:<id>` (`user:` or `system:` before a unit name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionItem {
    pub key: String,
    pub app: AppRef,
    pub destinations: u32,
    pub new: u32,
    pub loopback: u32,
    pub last_seen: String,
    /// Effective switch.
    pub notify: bool,
    /// What the switch would be without the person's choice.
    pub notify_default: bool,
    /// `null` once the learning period ended.
    pub learning_until: Option<String>,
    /// At most 32.
    pub programs: Vec<ProgramRef>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub programs_more: u32,
    /// Protocol v6: id of the kept or pending rule that cuts the whole network of the application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut: Option<String>,
    /// Protocol v6: absent (true) unless no network rule can name the application.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub blockable: bool,
    /// Protocol v6: why `blockable` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<BlockWhy>,
}

/// Key = `<app key>|<name or address>:<port>/<proto>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationItem {
    pub key: String,
    pub app: String,
    pub name: Option<String>,
    /// At most `MAX_DEST_ADDRESSES`.
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub addresses_more: u32,
    pub port: u16,
    pub proto: Proto,
    pub reach: Reach,
    pub count: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub new: bool,
    /// `calistod` only: the application's unit (`app-...scope`), when the cgroup named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// `calistod` only: the executable of the application's newest connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    /// `false` when `exe` was walked from dentry names, not read from the task cache.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub exe_exact: bool,
    /// Protocol v6, `calisto-session` only: id of the rule of this application that matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

fn yes() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_true(b: &bool) -> bool {
    *b
}

impl Item for ConnectionItem {
    const AREA: Area = Area::Connections;
    fn key(&self) -> &str {
        &self.key
    }
}

impl Item for DestinationItem {
    const AREA: Area = Area::Destinations;
    fn key(&self) -> &str {
        &self.key
    }
}
