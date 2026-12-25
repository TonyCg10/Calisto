//! The `scans` and `quarantine` areas (protocol v5): the antivirus engine, scan history, quarantined files.

use serde::{Deserialize, Serialize};

use crate::{Area, Item};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Idle,
    Running,
    Unavailable,
    /// `clamd` or the signatures are not installed.
    Missing,
    Off,
}

/// What a job or a history entry was: the three scans a person can ask for, and arrivals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    Arrival,
    Daily,
    Quick,
    Path,
}

/// What a `scan` request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanWhat {
    Quick,
    Daily,
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signatures {
    /// Build time of the newest daily database.
    pub built: Option<String>,
    /// When the files last changed on disk.
    pub fetched: Option<String>,
    pub count: u64,
    /// Version of the daily database.
    pub daily: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchKind {
    Default,
    Added,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedPath {
    pub path: String,
    pub kind: WatchKind,
    pub exists: bool,
    pub files: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanJob {
    pub kind: ScanKind,
    pub done: u64,
    /// `null` while the files are still being counted.
    pub total: Option<u64>,
    pub current: Option<String>,
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanDaily {
    pub last: Option<String>,
    /// No complete pass for the configured days.
    pub late: bool,
}

/// Key `engine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanEngineItem {
    pub key: String,
    pub state: EngineState,
    /// Last stderr line of `clamd` (at most 512 bytes), with `unavailable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub clamav: Option<String>,
    pub signatures: Signatures,
    /// Signatures older than the configured days.
    pub old: bool,
    pub watched: Vec<WatchedPath>,
    /// Folders left unwatched past the 8192-watch cap; the daily pass still covers them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unwatched: u64,
    /// Arrivals dropped because too many were waiting, since the service started; the daily pass
    /// still covers them.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped: u64,
    pub job: Option<ScanJob>,
    pub daily: ScanDaily,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl ScanEngineItem {
    pub const KEY: &'static str = "engine";
}

/// Key = `s-NNNNNN`; the newest 64 are kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanHistoryItem {
    pub key: String,
    pub at: String,
    pub kind: ScanKind,
    /// A path, or a word for the watched folders and the quick scan's places.
    pub scope: String,
    pub files: u64,
    pub found: u32,
    pub allowed: u32,
    pub errors: u32,
    pub seconds: u32,
    pub stopped: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineState {
    Quarantined,
    /// Detected in a running program's file and not moved (`quarantine_move` moves it).
    Held,
    /// `data` was removed by hand.
    Gone,
}

/// Key = `q-NNNNNN`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub key: String,
    pub name: String,
    pub from: String,
    pub size: u64,
    pub sha256: String,
    pub signature: String,
    pub how: ScanKind,
    pub at: String,
    pub state: QuarantineState,
    /// Why a detection was not moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// An exemption as an effect carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowEntry {
    pub name: String,
    pub from: String,
    pub at: String,
}

/// Key = `allow:<sha256>:<signature>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowItem {
    pub key: String,
    pub name: String,
    pub from: String,
    pub at: String,
}

impl Item for ScanEngineItem {
    const AREA: Area = Area::Scans;
    fn key(&self) -> &str {
        &self.key
    }
}

impl Item for ScanHistoryItem {
    const AREA: Area = Area::Scans;
    fn key(&self) -> &str {
        &self.key
    }
}

impl Item for QuarantineItem {
    const AREA: Area = Area::Quarantine;
    fn key(&self) -> &str {
        &self.key
    }
}

impl Item for AllowItem {
    const AREA: Area = Area::Quarantine;
    fn key(&self) -> &str {
        &self.key
    }
}
