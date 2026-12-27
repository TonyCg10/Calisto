//! Service messages, changes and protocol errors; one JSON line each.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    ActionResult, Area, CheckResult, FoundFolder, HandedItem, Hello, Inspected, SUPPORTED_VERSIONS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    IncompatibleVersion,
    InvalidRequest,
    UnknownArea,
    Unavailable,
    Unauthorized,
    Busy,
    /// Protocol v6: a network rule was refused; `reason` says why.
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_versions: Vec<u32>,
    /// Protocol v6, with `refused`: one of [`REFUSAL_REASONS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The `reason` strings of a `refused` error (`calisto_core::netrule::Refusal::code`).
pub const REFUSAL_REASONS: [&str; 7] = [
    "protected",
    "self",
    "unblockable_kind",
    "never_destination",
    "bad_name",
    "limit",
    "duplicate",
];

impl ProtocolError {
    /// A `refused` error carrying `reason`.
    #[must_use]
    pub fn refused(reason: &str, message: impl Into<String>) -> Self {
        ProtocolError {
            reason: Some(reason.to_owned()),
            ..ProtocolError::new(ErrorCode::Refused, message)
        }
    }

    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        ProtocolError {
            code,
            message: message.into(),
            supported_versions: Vec::new(),
            reason: None,
        }
    }

    #[must_use]
    pub fn incompatible(version: u64) -> Self {
        ProtocolError {
            code: ErrorCode::IncompatibleVersion,
            message: format!(
                "unsupported Calisto protocol version {version}; supported version is {}",
                SUPPORTED_VERSIONS
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            supported_versions: SUPPORTED_VERSIONS.to_vec(),
            reason: None,
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    Upsert { key: String, item: Value },
    Remove { key: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Hello(Hello),
    Snapshot {
        area: Area,
        revision: u64,
        truncated: bool,
        items: Vec<Value>,
    },
    Changes {
        area: Area,
        revision: u64,
        changes: Vec<Change>,
    },
    Unavailable {
        area: Area,
        revision: u64,
        reason: String,
    },
    /// Protocol v2: the answer to `act` and `undo`.
    Result(ActionResult),
    /// Protocol v6: the answer to `net_rule_add` (`change` and `rule`), `net_resume` (`change`) and
    /// the other net requests (neither field).
    NetResult {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule: Option<String>,
    },
    /// Protocol v8: the answer to `profile_find`.
    FoundFolders {
        folders: Vec<FoundFolder>,
    },
    /// Protocol v9: the answer to `appimage_inspect` (a refusal is a `result`).
    Inspected(Box<Inspected>),
    /// Protocol v9: the answer to `appimage_check` (a refusal is a `result`).
    Checked {
        results: Vec<CheckResult>,
    },
    /// Protocol v10: the answer to `handed`; `more` counts the items past the listed ones.
    Handed {
        items: Vec<HandedItem>,
        more: u32,
    },
    Error(ProtocolError),
}

#[derive(Serialize)]
struct OutEnvelope<'a> {
    version: u32,
    message: &'a Message,
}

#[derive(Deserialize)]
struct InEnvelope {
    version: u32,
    message: Message,
}

/// One line, ending in `\n`.
#[must_use]
pub fn encode_message(version: u32, message: &Message) -> Vec<u8> {
    // Serialising plain data into a Vec cannot fail; an empty line would be
    // rejected by every reader, never mistaken for a message.
    let mut line = serde_json::to_vec(&OutEnvelope { version, message }).unwrap_or_default();
    line.push(b'\n');
    line
}

/// Reads one line (with or without its newline). Unknown fields are ignored.
///
/// # Errors
/// `invalid_request` when the line is not a message of this protocol.
pub fn decode_message(line: &[u8]) -> Result<(u32, Message), ProtocolError> {
    let envelope: InEnvelope = serde_json::from_slice(line)
        .map_err(|e| ProtocolError::new(ErrorCode::InvalidRequest, format!("bad message: {e}")))?;
    Ok((envelope.version, envelope.message))
}
