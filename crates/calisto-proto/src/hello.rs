//! The `hello` message: service description and per-area state.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{ActionKind, Area};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Observe,
    /// Protocol v2: actions are served.
    Manage,
    /// Protocol v6, `calistod`: the table `inet calisto` is up and enforces rules.
    Enforce,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AreaState {
    Ready,
    Starting,
    Unavailable,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AreaStatus {
    pub state: AreaState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// A word (`own_only`) or, as JSON text, an object (`destinations`, see [`NetDetail`]).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "detail_wire")]
    pub detail: Option<String>,
}

/// Detail of `destinations` in `calistod`'s hello (protocol v3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetDetail {
    pub dropped: u64,
    pub programs: Vec<String>,
}

impl NetDetail {
    /// The detail as the string `AreaStatus` carries.
    #[must_use]
    pub fn to_detail(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

impl AreaStatus {
    /// The detail read as an object, when it is one.
    #[must_use]
    pub fn net_detail(&self) -> Option<NetDetail> {
        serde_json::from_str(self.detail.as_deref()?).ok()
    }
}

/// A detail that is JSON object text goes on the wire as that object; any other text as a string.
mod detail_wire {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;

    #[allow(clippy::ref_option)] // serde's `with` passes `&Option<String>`
    pub fn serialize<S: Serializer>(detail: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
        match detail {
            Some(text) if text.starts_with('{') => match serde_json::from_str::<Value>(text) {
                Ok(value @ Value::Object(_)) => value.serialize(s),
                _ => text.serialize(s),
            },
            Some(text) => text.serialize(s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        match Option::<Value>::deserialize(d)? {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(value @ Value::Object(_)) => Ok(Some(value.to_string())),
            Some(_) => Err(serde::de::Error::custom("detail is a string or an object")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub service: String,
    pub calisto_version: String,
    pub supported_versions: Vec<u32>,
    pub mode: Mode,
    pub areas: BTreeMap<Area, AreaStatus>,
    /// Action kinds accepted; empty (and absent on the wire) at v1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<ActionKind>,
}
