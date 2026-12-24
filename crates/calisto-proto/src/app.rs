//! Application identity shared by every area (PROTOCOL.md section 6).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    Flatpak,
    Profile,
    Desktop,
    Unit,
    Exe,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRef {
    pub kind: AppKind,
    pub id: String,
    pub name: String,
    pub exe: Option<String>,
    pub unit: Option<String>,
    pub package: Option<String>,
}

impl AppRef {
    #[must_use]
    pub fn unknown() -> Self {
        AppRef {
            kind: AppKind::Unknown,
            id: String::new(),
            name: String::new(),
            exe: None,
            unit: None,
            package: None,
        }
    }
}
