//! What the scans keep between runs: the pass cursor and its dates (`pass.json`), the last 64 scans (`history.json`).

use std::collections::VecDeque;
use std::io;
use std::path::Path;

use calisto_core::{Stored, read_state, write_state};
use calisto_proto::ScanHistoryItem;
use serde::{Deserialize, Serialize};

pub const MAX_HISTORY: usize = 64;

/// Where an interrupted pass stopped: the place (a watched folder, or `quick`) and the last path scanned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub place: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassFile {
    /// Unix seconds of the last complete daily pass.
    pub last_complete: Option<u64>,
    /// When the service first looked, so a new install is not late on its first day.
    pub first_seen: Option<u64>,
    pub cursor: Option<Cursor>,
    /// Files the unfinished pass moved on its own: a resumed pass goes on counting towards its cap.
    pub moved: usize,
    /// The `late` marker a notice went out for: the last complete pass, or `never`.
    pub late_noticed: Option<String>,
}

#[must_use]
pub fn load_pass(path: &Path) -> PassFile {
    match read_state(path) {
        Stored::Found(pass) => pass,
        Stored::Missing | Stored::SetAside(_) => PassFile::default(),
    }
}

/// # Errors
/// The file cannot be written.
pub fn save_pass(path: &Path, pass: &PassFile) -> io::Result<()> {
    write_state(path, pass)
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct HistoryFile {
    next: u32,
    /// Newest first.
    entries: Vec<ScanHistoryItem>,
}

/// The newest 64 scans, keyed `s-NNNNNN`.
#[derive(Debug, Default)]
pub struct History {
    next: u32,
    entries: VecDeque<ScanHistoryItem>,
}

/// What a finished scan reports; `History::record` adds its key.
#[derive(Debug, Clone)]
pub struct Finished {
    pub at: String,
    pub kind: calisto_proto::ScanKind,
    pub scope: String,
    pub files: u64,
    pub found: u32,
    pub allowed: u32,
    pub errors: u32,
    pub seconds: u32,
    pub stopped: bool,
}

impl History {
    #[must_use]
    pub fn load(path: &Path) -> History {
        let Stored::Found(file) = read_state::<HistoryFile>(path) else {
            return History::default();
        };
        History {
            next: file.next,
            entries: file.entries.into_iter().take(MAX_HISTORY).collect(),
        }
    }

    /// # Errors
    /// The file cannot be written.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        write_state(
            path,
            &HistoryFile {
                next: self.next,
                entries: self.entries.iter().cloned().collect(),
            },
        )
    }

    pub fn record(&mut self, done: Finished) {
        self.next = self.next.saturating_add(1);
        self.entries.push_front(ScanHistoryItem {
            key: format!("s-{:06}", self.next),
            at: done.at,
            kind: done.kind,
            scope: done.scope,
            files: done.files,
            found: done.found,
            allowed: done.allowed,
            errors: done.errors,
            seconds: done.seconds,
            stopped: done.stopped,
        });
        self.entries.truncate(MAX_HISTORY);
    }

    #[must_use]
    pub fn items(&self) -> Vec<ScanHistoryItem> {
        self.entries.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use calisto_proto::ScanKind;

    use super::*;
    use crate::testutil::TempDir;

    fn finished(n: u64) -> Finished {
        Finished {
            at: "2026-12-24T10:00:00Z".to_owned(),
            kind: ScanKind::Quick,
            scope: "quick".to_owned(),
            files: n,
            found: 0,
            allowed: 0,
            errors: 0,
            seconds: 1,
            stopped: false,
        }
    }

    #[test]
    fn history_keeps_the_newest_64_and_survives_a_restart() {
        let tmp = TempDir::new("state-history");
        let file = tmp.path().join("scan/history.json");
        let mut history = History::load(&file);
        for n in 0..70 {
            history.record(finished(n));
        }
        history.save(&file).expect("save");
        let again = History::load(&file);
        let items = again.items();
        assert_eq!(items.len(), MAX_HISTORY);
        assert_eq!(items[0].key, "s-000070");
        assert_eq!(items[0].files, 69);
        assert_eq!(items[63].key, "s-000007");
        let mut again = again;
        again.record(finished(0));
        assert_eq!(again.items()[0].key, "s-000071");
    }

    #[test]
    fn the_pass_file_round_trips_and_a_bad_one_is_empty() {
        let tmp = TempDir::new("state-pass");
        let file = tmp.path().join("pass.json");
        assert_eq!(load_pass(&file), PassFile::default());
        let pass = PassFile {
            last_complete: Some(10),
            first_seen: Some(5),
            cursor: Some(Cursor {
                place: "quick".to_owned(),
                path: "/x".to_owned(),
            }),
            moved: 3,
            late_noticed: Some("never".to_owned()),
        };
        save_pass(&file, &pass).expect("save");
        assert_eq!(load_pass(&file), pass);
        std::fs::write(&file, "{").expect("write");
        assert_eq!(load_pass(&file), PassFile::default());
    }
}
