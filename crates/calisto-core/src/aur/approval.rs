//! Approval record types: what was approved per package base, the log, and file-set helpers.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::MAX_LOG;
use super::payload::PayloadKind;
use super::rules::RuleId;

/// What the author approved for one package base. Unknown fields are tolerated and missing ones default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Approval {
    pub pkgbase: String,
    /// SHA-256 over `combine(files)`.
    pub content: String,
    pub commit: Option<String>,
    pub version: String,
    /// RFC 3339.
    pub approved_at: String,
    pub maintainer: Option<String>,
    pub hosts: Vec<String>,
    pub accepted: Vec<RuleId>,
    pub network_in_build: bool,
    pub payload: Vec<PayloadKind>,
    /// Path to SHA-256 of each file.
    pub files: BTreeMap<String, String>,
    /// The package paths the last `--packagelist` gave paru for this content: what paru
    /// installs, so the payload review covers them whoever wrote them.
    pub packagelist: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogEvent {
    Approved,
    Declined,
    Built,
    Refused,
    PayloadAccepted,
    /// `calisto aur allow-network`: the build stage keeps the network.
    NetworkAllowed,
    NetworkRevoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// RFC 3339.
    pub at: String,
    pub pkgbase: String,
    pub version: String,
    pub event: LogEvent,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub version: u32,
    pub packages: BTreeMap<String, Approval>,
    pub log: Vec<LogEntry>,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            version: 1,
            packages: BTreeMap::new(),
            log: Vec::new(),
        }
    }
}

/// Bytes kept of each text field of a log entry: 500 entries stay well under the record cap.
const MAX_LOG_TEXT: usize = 512;

impl Record {
    /// Appends an entry, its text fields cut to 512 bytes (they can come from a package and
    /// the record has a size cap), and drops the oldest beyond `MAX_LOG`.
    pub fn push_log(&mut self, mut entry: LogEntry) {
        for field in [&mut entry.pkgbase, &mut entry.version, &mut entry.detail] {
            // Control characters become spaces: JSON would spend six bytes on each.
            let mut text: String = field
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let mut cut = text.len().min(MAX_LOG_TEXT);
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
            *field = text;
        }
        self.log.push(entry);
        if self.log.len() > MAX_LOG {
            let extra = self.log.len() - MAX_LOG;
            self.log.drain(..extra);
        }
    }
}

/// The text whose SHA-256 is the content hash: `"<hex>  <path>\n"` per file, sorted by path.
#[must_use]
pub fn combine(files: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (path, hash) in files {
        out.push_str(hash);
        out.push_str("  ");
        out.push_str(path);
        out.push('\n');
    }
    out
}

/// Paths added, removed or whose hash differs, sorted.
#[must_use]
pub fn changed_files(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut paths: BTreeSet<&String> = BTreeSet::new();
    for (path, hash) in new {
        if old.get(path) != Some(hash) {
            paths.insert(path);
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            paths.insert(path);
        }
    }
    paths.into_iter().cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items
            .iter()
            .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
            .collect()
    }

    #[test]
    fn combine_is_order_independent() {
        let a = map(&[("PKGBUILD", "aa"), ("x.install", "bb")]);
        let b = map(&[("x.install", "bb"), ("PKGBUILD", "aa")]);
        assert_eq!(combine(&a), combine(&b));
        assert_eq!(combine(&a), "aa  PKGBUILD\nbb  x.install\n");
        assert_ne!(combine(&a), combine(&map(&[("PKGBUILD", "aa")])));
    }

    #[test]
    fn changed_files_reports_added_removed_modified() {
        let old = map(&[("a", "1"), ("b", "2"), ("c", "3")]);
        let new = map(&[("a", "1"), ("b", "9"), ("d", "4")]);
        assert_eq!(changed_files(&old, &new), ["b", "c", "d"]);
        assert!(changed_files(&old, &old).is_empty());
    }

    #[test]
    fn log_is_bounded_and_record_tolerates_future_fields() {
        let mut record = Record::default();
        for i in 0..MAX_LOG + 3 {
            record.push_log(LogEntry {
                at: String::new(),
                pkgbase: format!("p{i}"),
                version: String::new(),
                event: LogEvent::Built,
                detail: String::new(),
            });
        }
        assert_eq!(record.log.len(), MAX_LOG);
        assert_eq!(record.log[0].pkgbase, "p3");
        record.push_log(LogEntry {
            at: String::new(),
            pkgbase: String::new(),
            version: "é".repeat(2000),
            event: LogEvent::Refused,
            detail: "x".repeat(1 << 20),
        });
        let last = record.log.last().unwrap();
        assert!(last.version.len() <= MAX_LOG_TEXT && last.version.starts_with('é'));
        assert_eq!(last.detail.len(), MAX_LOG_TEXT);
        let parsed: Record =
            serde_json::from_str(r#"{"future":1,"packages":{"a":{"new":true}}}"#).unwrap();
        assert_eq!(parsed.version, 1);
        assert!(parsed.packages.contains_key("a"));
        let json = serde_json::to_string(&LogEvent::PayloadAccepted).unwrap();
        assert_eq!(json, "\"payload_accepted\"");
    }
}
