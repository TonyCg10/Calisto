//! The `net_rules` area and the network requests' shared types (protocol v4): rules, the open window, undone changes.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{Area, Item};

/// What a rule matches besides the application: a name or an address (`null` is the whole network).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RuleDest {
    Name(NameDest),
    Addr(AddrDest),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameDest {
    pub name: String,
    pub subdomains: bool,
}

/// An address or a CIDR (`10.0.0.0/8`); the service parses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddrDest {
    pub addr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    Kept,
    Pending,
}

/// Why an application cannot be blocked (`blockable: false` in `connections`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockWhy {
    Protected,
    Exe,
}

/// How a window ended without a keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevertWhy {
    Timeout,
    Reverted,
}

/// One rule. Key = rule id. `calistod` sends everything but `hits_today` and `name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetRuleItem {
    pub key: String,
    pub id: String,
    /// Identity key, as in `connections` (`desktop:firefox`, `unit:system:foo.service`).
    pub app: String,
    pub dest: Option<RuleDest>,
    pub state: RuleState,
    /// RFC 3339 UTC.
    pub since: String,
    /// The rule's counter in the kernel.
    pub hits: u64,
    /// Addresses in its sets now.
    pub addresses: u32,
    pub cgroups: u32,
    /// `calisto-session` only: `hits` minus its value at the first sighting after local midnight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hits_today: Option<u64>,
    /// `calisto-session` only: the application's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Key `pending`: present while a change window runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingItem {
    pub key: String,
    pub change_rule: String,
    /// RFC 3339 UTC, absolute.
    pub deadline: String,
}

/// `calisto-session` only, key `reverted:<change hex>`: a change that ended without a keep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertedItem {
    pub key: String,
    pub rule: String,
    pub app: String,
    pub dest: Option<RuleDest>,
    pub why: RevertWhy,
    /// RFC 3339 UTC: when the session noticed.
    pub at: String,
    /// The application's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// An item of the `net_rules` area, told apart by its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum NetRulesEntry {
    Rule(NetRuleItem),
    Pending(PendingItem),
    Reverted(RevertedItem),
}

impl<'de> Deserialize<'de> for NetRulesEntry {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(d)?;
        let key = value.get("key").and_then(Value::as_str).unwrap_or_default();
        let entry = if key == "pending" {
            serde_json::from_value(value).map(NetRulesEntry::Pending)
        } else if key.starts_with("reverted:") {
            serde_json::from_value(value).map(NetRulesEntry::Reverted)
        } else {
            serde_json::from_value(value).map(NetRulesEntry::Rule)
        };
        entry.map_err(D::Error::custom)
    }
}

impl Item for NetRulesEntry {
    const AREA: Area = Area::NetRules;
    fn key(&self) -> &str {
        match self {
            NetRulesEntry::Rule(i) => &i.key,
            NetRulesEntry::Pending(i) => &i.key,
            NetRulesEntry::Reverted(i) => &i.key,
        }
    }
}

impl Item for NetRuleItem {
    const AREA: Area = Area::NetRules;
    fn key(&self) -> &str {
        &self.key
    }
}
