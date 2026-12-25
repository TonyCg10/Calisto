//! The `journal` area (protocol v2): one item per recorded change.

use serde::{Deserialize, Serialize};

use crate::{ActionKind, Area, Item};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalState {
    Applied,
    Undone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalSummary {
    pub kind: ActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Protocol v4 unit kinds: `<scope>:<unit>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// Key = record id (`j-000042`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalItem {
    pub key: String,
    pub at: String,
    pub summary: Vec<JournalSummary>,
    pub state: JournalState,
    pub undoable: bool,
}

impl Item for JournalItem {
    const AREA: Area = Area::Journal;
    fn key(&self) -> &str {
        &self.key
    }
}
