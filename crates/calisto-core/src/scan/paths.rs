//! The folders a person added to the watched ones (`scan/paths.json`) and the rule that a folder may be watched.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::drift::{Stored, peek_state, read_state, write_state};

/// Folders a person may add.
pub const MAX_ADDED: usize = 256;

/// A watched folder is a real directory under the home: not a symlink, no link on the way out of it,
/// and neither inside the quarantine nor holding it (a watch there would quarantine the quarantine).
#[must_use]
pub fn valid_watch(path: &Path, home: &Path, quarantine: &Path) -> bool {
    if !path.is_absolute() || !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
    {
        return false;
    }
    match (std::fs::canonicalize(path), std::fs::canonicalize(home)) {
        (Ok(real), Ok(real_home)) => {
            real != real_home
                && real.starts_with(real_home)
                && !KeepOut::new(quarantine)
                    .0
                    .iter()
                    .any(|q| q.starts_with(&real) || real.starts_with(q))
        }
        _ => false,
    }
}

/// A folder no scan walks into and no watch covers: the quarantine, as given and as resolved (the
/// part that exists is resolved, so a folder made later still matches).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeepOut(Vec<PathBuf>);

impl KeepOut {
    #[must_use]
    pub fn new(dir: &Path) -> KeepOut {
        let mut forms = vec![dir.to_path_buf()];
        if let Some(real) = resolve_existing(dir)
            && real != dir
        {
            forms.push(real);
        }
        KeepOut(forms)
    }

    /// `path` is the folder or lies under it.
    #[must_use]
    pub fn covers(&self, path: &Path) -> bool {
        self.0.iter().any(|dir| path.starts_with(dir))
    }
}

/// The longest existing ancestor resolved, with the rest of `dir` appended.
fn resolve_existing(dir: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut at = dir;
    for _ in 0..64 {
        if let Ok(real) = std::fs::canonicalize(at) {
            return Some(rest.iter().rev().fold(real, |p: PathBuf, c| p.join(c)));
        }
        rest.push(at.file_name()?);
        at = at.parent()?;
    }
    None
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
