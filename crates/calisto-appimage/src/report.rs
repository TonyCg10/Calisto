//! The one JSON line `calisto-appimage-read` prints: a report, or a refusal.

use serde::{Deserialize, Serialize};

use crate::elf::Probe;
use crate::extract::Counts;
use crate::{MAX_REPORT, ReadError, too_large};

/// What the image is, after its tree was extracted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub arch: String,
    pub payload_offset: u64,
    pub upd_info: Option<String>,
    /// The image carries something to verify: `.sha256_sig` or `.sig_key` is not all zero. Not a verdict.
    pub signed: bool,
    pub counts: Counts,
    /// Filled by the tree inspection (desktop entry, icon, Electron, X11, proposals): chunk C3.
    pub tree: Option<serde_json::Value>,
}

/// The line of a refused image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub reason: String,
    pub detail: Option<String>,
}

impl From<&ReadError> for Refusal {
    fn from(error: &ReadError) -> Self {
        Self {
            reason: error.reason().to_owned(),
            detail: error.detail().map(str::to_owned),
        }
    }
}

impl Report {
    #[must_use]
    pub fn new(probe: Probe, counts: Counts) -> Self {
        Self {
            arch: probe.arch.to_owned(),
            payload_offset: probe.payload_offset,
            signed: probe.sig.is_some() || probe.key.is_some(),
            upd_info: probe.upd_info,
            counts,
            tree: None,
        }
    }

    /// The report as one line, without the newline.
    ///
    /// # Errors
    /// The line would pass 1 MiB.
    pub fn to_line(&self) -> Result<String, ReadError> {
        let line =
            serde_json::to_string(self).map_err(|e| ReadError::Io(format!("report: {e}")))?;
        if line.len() > MAX_REPORT {
            return Err(too_large("report over 1 MiB"));
        }
        Ok(line)
    }
}
