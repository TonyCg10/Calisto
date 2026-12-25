//! The folders a person added to the watched ones (`scan/paths.json`) and the rule that a folder may be watched.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::drift::{Stored, peek_state, read_state, write_state};

/// Folders a person may add.
pub const MAX_ADDED: usize = 256;

/// A watched folder is a real directory under the home: not a symlink, and no link on the way out of it.
#[must_use]
pub fn valid_watch(path: &Path, home: &Path) -> bool {
    if !path.is_absolute() || !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
    {
        return false;
    }
    match (std::fs::canonicalize(path), std::fs::canonicalize(home)) {
        (Ok(real), Ok(real_home)) => real != real_home && real.starts_with(real_home),
        _ => false,
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct AddedFile {
    paths: Vec<String>,
}

/// The folders added by the person (`scan/paths.json`); an unreadable file is set aside and counts as none.
#[must_use]
pub fn load_added(file: &Path) -> Vec<PathBuf> {
    match read_state::<AddedFile>(file) {
        Stored::Found(found) => found
            .paths
            .into_iter()
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .take(MAX_ADDED)
            .collect(),
        Stored::Missing | Stored::SetAside(_) => Vec::new(),
    }
}

/// Like `load_added`, but a bad file is left where it is: a dry run must write nothing.
#[must_use]
pub fn peek_added(file: &Path) -> Vec<PathBuf> {
    peek_state::<AddedFile>(file)
        .map(|found| {
            found
                .paths
                .into_iter()
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .take(MAX_ADDED)
                .collect()
        })
        .unwrap_or_default()
}

/// # Errors
/// The file cannot be written.
pub fn save_added(file: &Path, paths: &[PathBuf]) -> io::Result<()> {
    let paths = paths
        .iter()
        .take(MAX_ADDED)
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    write_state(file, &AddedFile { paths })
}
