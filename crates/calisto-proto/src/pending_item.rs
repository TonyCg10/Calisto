//! The `aur_pending` area (protocol v4): AUR reviews waiting for the person, key = package base.

use serde::{Deserialize, Serialize};

use crate::{Area, Item};

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// What stopped the build: the gate before it, or a new privileged payload after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingKind {
    Gate,
    Payload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingSeverity {
    Serious,
    Mild,
}

/// One finding of the gate's rules, as `calisto aur review --json` names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWarning {
    pub rule: String,
    pub severity: PendingSeverity,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// The matched text, without control characters.
    pub text: String,
}

/// A source host of the package; `new` when no earlier approval named it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHost {
    pub name: String,
    pub new: bool,
}

/// A review the gate could not ask for on a terminal. `key` is the package base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReview {
    pub key: String,
    pub pkgbase: String,
    pub version: String,
    pub kind: PendingKind,
    /// The package directory the content hash covers.
    pub dir: String,
    pub content_hash: String,
    /// At most 32; `warnings_more` counts the rest (absent when 0).
    pub warnings: Vec<PendingWarning>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub warnings_more: u32,
    /// At most 32; `hosts_more` counts the rest (absent when 0).
    pub hosts: Vec<PendingHost>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hosts_more: u32,
    /// Payload kinds waiting for approval; empty for `gate`.
    pub payload_kinds: Vec<String>,
    pub maintainer: Option<String>,
    /// RFC 3339.
    pub created: String,
}

impl Item for PendingReview {
    const AREA: Area = Area::AurPending;
    fn key(&self) -> &str {
        &self.key
    }
}
