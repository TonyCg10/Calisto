//! AUR review rules: `.SRCINFO` and PKGBUILD text analysis, approvals and payload classes. Pure: no I/O, no children.

pub mod approval;
pub mod payload;
pub mod pkgbuild;
pub mod rules;
pub mod srcinfo;
pub mod text;

pub use approval::{Approval, LogEntry, LogEvent, Record, changed_files, combine};
pub use payload::{PayloadEntry, PayloadKind, TooManyEntries, classify_payload};
pub use pkgbuild::{Function, Scan, scan_pkgbuild};
pub use rules::{AurInfo, Facts, RuleId, Severity, Warning, judge, worst};
pub use srcinfo::{Source, SrcInfo, SrcInfoError, parse_srcinfo};
pub use text::{clean, valid_pkgbase};

/// Approvals kept in one record.
pub const MAX_PACKAGES: usize = 2048;
/// Warnings returned by one `judge` call, and per rule while scanning.
pub const MAX_WARNINGS: usize = 256;
/// Sources and package names read from one `.SRCINFO`.
pub const MAX_SOURCES: usize = 256;
/// Bytes of `.SRCINFO` that are parsed.
pub const MAX_SRCINFO: usize = 256 * 1024;
/// Bytes of PKGBUILD or `.install` text that are scanned.
pub const MAX_PKGBUILD: usize = 1024 * 1024;
/// Log entries kept in one record.
pub const MAX_LOG: usize = 500;
