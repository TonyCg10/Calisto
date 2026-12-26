//! The two state files of `/var/lib/calisto`: `rules.json` (kept rules only) and `starts` (failed starts).

use std::io;
use std::path::Path;

use calisto_core::netrule::{MAX_FILE, Rule, decode, encode, parse_starts};
use calisto_core::{read_capped, write_atomic_mode};

pub const RULES: &str = "rules.json";
pub const STARTS: &str = "starts";
const MAX_STARTS_FILE: u64 = 64;

/// What reading `rules.json` found.
#[derive(Debug, PartialEq, Eq)]
pub enum Loaded {
    Rules(Vec<Rule>),
    /// The file did not decode; it was kept as `rules.json.bad-<unix>` (or could not be moved).
    Bad {
        kept_as: Option<String>,
    },
}

/// Kept rules; no file is no rule. A bad file is moved aside and starts calistod with no rule (spec 6.6).
#[must_use]
pub fn read_rules(dir: &Path, unix: u64) -> Loaded {
    let path = dir.join(RULES);
    let bytes = match read_capped(&path, MAX_FILE as u64) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Rules(Vec::new()),
        Err(_) => Vec::new(),
    };
    if let Ok(rules) = decode(&bytes) {
        return Loaded::Rules(rules);
    }
    let name = format!("{RULES}.bad-{unix}");
    let kept_as = std::fs::rename(&path, dir.join(&name)).ok().map(|()| name);
    Loaded::Bad { kept_as }
}

/// Writes the kept rules (pending ones never reach the file), mode 0600, atomically.
///
/// # Errors
/// The file cannot be written.
pub fn write_rules(dir: &Path, rules: &[Rule]) -> io::Result<()> {
    write_atomic_mode(&dir.join(RULES), &encode(rules), 0o600)
}

/// Starts not yet confirmed healthy; no file is 0, a bad one counts as paused.
#[must_use]
pub fn read_starts(dir: &Path) -> u32 {
    match read_capped(&dir.join(STARTS), MAX_STARTS_FILE) {
        Ok(bytes) => parse_starts(&bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(_) => parse_starts(b""),
    }
}

/// # Errors
/// The file cannot be written.
pub fn write_starts(dir: &Path, starts: u32) -> io::Result<()> {
    write_atomic_mode(&dir.join(STARTS), format!("{starts}\n").as_bytes(), 0o600)
}
