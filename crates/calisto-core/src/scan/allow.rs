//! Exemption list («No volver a avisar»): detections keyed by SHA-256 and signature name.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fsutil::{create_dir_mode, read_capped, write_atomic_mode};

pub const MAX_ALLOW: usize = 1024;
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_FIELD: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowEntry {
    pub sha256: String,
    pub signature: String,
    pub name: String,
    pub from: String,
    /// RFC 3339 time the exemption was made.
    pub at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allow {
    entries: Vec<AllowEntry>,
}

impl Allow {
    #[must_use]
    pub fn entries(&self) -> &[AllowEntry] {
        &self.entries
    }

    #[must_use]
    pub fn matches(&self, sha256: &str, signature: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.sha256 == sha256 && e.signature == signature)
    }

    /// Adds `entry`; an existing entry with the same key stays. `false` when the list is full.
    pub fn add(&mut self, entry: AllowEntry) -> bool {
        if self.matches(&entry.sha256, &entry.signature) {
            return true;
        }
        if self.entries.len() >= MAX_ALLOW {
            return false;
        }
        self.entries.push(entry);
        true
    }

    /// `true` when an entry was removed.
    pub fn remove(&mut self, sha256: &str, signature: &str) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.sha256 == sha256 && e.signature == signature));
        self.entries.len() != before
    }

    /// An absent file is an empty list.
    ///
    /// # Errors
    /// Unreadable, over 1 MiB, not JSON, over 1024 entries, or an entry with a bad hash or an oversized field.
    pub fn load(path: &Path) -> io::Result<Allow> {
        let bytes = match read_capped(path, MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Allow::default()),
            Err(e) => return Err(e),
        };
        let entries: Vec<AllowEntry> = serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if entries.len() > MAX_ALLOW || !entries.iter().all(valid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid allow list",
            ));
        }
        Ok(Allow { entries })
    }

    /// # Errors
    /// The file cannot be written.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            create_dir_mode(dir, 0o700)?;
        }
        let bytes = serde_json::to_vec_pretty(&self.entries)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        write_atomic_mode(path, &bytes, 0o600)
    }
}

fn valid(e: &AllowEntry) -> bool {
    e.sha256.len() == 64
        && e.sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && [&e.signature, &e.name, &e.from, &e.at]
            .iter()
            .all(|s| s.len() <= MAX_FIELD)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(n: usize, sig: &str) -> AllowEntry {
        AllowEntry {
            sha256: format!("{n:064x}"),
            signature: sig.to_owned(),
            name: "eicar.com".into(),
            from: "/home/u/Descargas/eicar.com".into(),
            at: "2026-12-25T10:00:00Z".into(),
        }
    }

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("calisto-allow-{}-{name}", std::process::id()))
    }

    #[test]
    fn matches_needs_hash_and_signature() {
        let mut allow = Allow::default();
        assert!(allow.add(entry(1, "Eicar")));
        assert!(allow.matches(&format!("{:064x}", 1), "Eicar"));
        assert!(!allow.matches(&format!("{:064x}", 1), "Other"));
        assert!(!allow.matches(&format!("{:064x}", 2), "Eicar"));
        assert!(allow.add(entry(1, "Eicar")));
        assert_eq!(allow.entries().len(), 1);
        assert!(allow.remove(&format!("{:064x}", 1), "Eicar"));
        assert!(!allow.remove(&format!("{:064x}", 1), "Eicar"));
    }

    #[test]
    fn the_list_is_bounded() {
        let mut allow = Allow::default();
        for n in 0..MAX_ALLOW {
            assert!(allow.add(entry(n, "S")));
        }
        assert!(!allow.add(entry(MAX_ALLOW, "S")));
        assert!(allow.add(entry(0, "S")));
        let dir = temp("full");
        let path = dir.join("allow.json");
        allow.save(&path).unwrap();
        assert_eq!(Allow::load(&path).unwrap(), allow);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn save_load_round_trip_and_bad_files() {
        let dir = temp("rt");
        let path = dir.join("scan/allow.json");
        assert_eq!(Allow::load(&path).unwrap(), Allow::default());
        let mut allow = Allow::default();
        allow.add(entry(7, "Eicar"));
        allow.save(&path).unwrap();
        assert_eq!(Allow::load(&path).unwrap(), allow);
        for bad in [
            "not json".to_owned(),
            r#"[{"sha256":"zz","signature":"s","name":"n","from":"f","at":"a"}]"#.to_owned(),
            r#"[{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","signature":"s","name":"n","from":"f","at":"a","x":1}]"#.to_owned(),
            "[]".to_owned() + &" ".repeat(2 * 1024 * 1024),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Allow::load(&path).is_err());
        }
        let many =
            serde_json::to_string(&(0..=MAX_ALLOW).map(|n| entry(n, "S")).collect::<Vec<_>>())
                .unwrap();
        std::fs::write(&path, many).unwrap();
        assert!(Allow::load(&path).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
