//! What the document portal lets one isolated application read: the `handed` answer (protocol v10).

use serde::{Deserialize, Serialize};

use crate::PathMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandedKind {
    File,
    Folder,
}

/// One document the application holds: `id` is the portal's, `path` the host's (lossy UTF-8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandedItem {
    pub id: String,
    pub path: String,
    pub kind: HandedKind,
    pub mode: PathMode,
    /// Nothing is at `path` any more.
    pub missing: bool,
}
