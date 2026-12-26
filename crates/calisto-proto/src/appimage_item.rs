//! The `appimages` area (protocol v9): installed `AppImages`, `appimage_inspect` and `appimage_check` answers.

use serde::{Deserialize, Serialize};

use crate::{Area, Item, ProfileKey, Reason, X11Rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureState {
    Signed,
    Unsigned,
}

/// The pinned signature; every field but `state` is `null` when unsigned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub state: SignatureState,
    pub fingerprint: Option<String>,
    pub uid: Option<String>,
    pub pinned_at: Option<String>,
    pub since_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateKind {
    Zsync,
    Github,
    None,
}

/// Update information and the last check; `where` is the host it downloads from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Update {
    pub kind: UpdateKind,
    pub line: Option<String>,
    pub r#where: Option<String>,
    pub checked_at: Option<String>,
    pub available: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Previous {
    pub version: Option<String>,
    pub file_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewKind {
    KeyChanged,
    UnsignedAfterSigned,
}

/// A download waiting for the person because its signature does not match the pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Review {
    pub version: Option<String>,
    pub kind: ReviewKind,
    pub fingerprint: Option<String>,
    pub uid: Option<String>,
    pub since: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Clean,
    NotScanned,
    Detected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scan {
    pub state: ScanState,
    pub at: Option<String>,
    pub detail: Option<String>,
}

/// A grant the image's files suggest, never applied by itself; `why` names the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub key: ProfileKey,
    pub why: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    Install,
    Update,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobPhase {
    Download,
    Verify,
    Extract,
    Scan,
    Switch,
}

/// The running job; `total` is `null` when unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub kind: JobKind,
    pub phase: JobPhase,
    pub done: u64,
    pub total: Option<u64>,
}

/// Why the last job on an item failed, kept until `appimage_dismiss` or the next try.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobFailure {
    pub at: String,
    pub reason: Reason,
    pub detail: Option<String>,
}

/// One installed `AppImage`, key = name. During a first install `version` and `installed_at` are
/// `null` and `job` is set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppimageItem {
    pub key: String,
    pub name: String,
    pub profile: String,
    pub entry: String,
    pub icon: Option<String>,
    pub version: Option<String>,
    pub installed_at: Option<String>,
    pub file_bytes: u64,
    pub tree_bytes: u64,
    pub signature: Signature,
    pub update: Update,
    pub previous: Option<Previous>,
    pub review: Option<Review>,
    pub scan: Scan,
    pub electron: bool,
    pub proposals: Vec<Proposal>,
    pub running: u32,
    pub cleanup_pending: bool,
    pub job: Option<Job>,
    pub last_failure: Option<JobFailure>,
}

impl Item for AppimageItem {
    const AREA: Area = Area::Appimages;
    fn key(&self) -> &str {
        &self.key
    }
}

/// How an inspected file's signature stands against the pin of the installed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinRelation {
    New,
    Same,
    Changed,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectSignature {
    pub state: SignatureState,
    pub fingerprint: Option<String>,
    pub uid: Option<String>,
    pub pin: PinRelation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectUpdate {
    pub kind: UpdateKind,
    pub line: Option<String>,
    pub r#where: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionRelation {
    Newer,
    Older,
    Same,
}

/// The installed `AppImage` of the same name; `relation` is that of the inspected file to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installed {
    pub version: Option<String>,
    pub relation: VersionRelation,
}

/// The answer to `appimage_inspect`: what an install would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inspected {
    pub name: String,
    pub display: String,
    pub sha256: String,
    pub version: Option<String>,
    pub file_bytes: u64,
    pub tree_bytes_estimate: u64,
    pub signature: InspectSignature,
    pub update: InspectUpdate,
    pub electron: bool,
    pub x11: Option<X11Rule>,
    pub proposals: Vec<Proposal>,
    pub exists: Option<Installed>,
}

/// One entry of `checked`: the version on offer, or why the check failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub available: Option<String>,
    pub error: Option<String>,
}
