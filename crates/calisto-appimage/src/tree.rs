//! What an extracted `AppImage` tree says about the application (spec 5.3-5.6). Every path is resolved by hand
//! inside the tree's root, so no link of the image reaches outside it. Reads files, never runs one.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use calisto_proto::{Proposal, X11Rule};
use serde::{Deserialize, Serialize};

use crate::entry::{self, DesktopFacts};
use crate::{ReadError, electron, icon, propose, unsupported, version, x11};

/// Most links followed to resolve one path.
const MAX_HOPS: usize = 40;
/// Deepest directory the walk enters.
const MAX_WALK_DEPTH: usize = crate::MAX_DEPTH;

/// The facts of a tree. Paths are relative to its root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeFacts {
    /// File name of the root desktop entry.
    pub entry_file: String,
    pub entry: DesktopFacts,
    /// `AppRun`, or the path the entry's `Exec` names.
    pub program: String,
    /// The literal arguments of `Exec`, without the sandbox switches.
    pub args: Vec<String>,
    /// The first field code of `Exec` (`%U`, ...).
    pub field: Option<String>,
    pub icon: Option<PathBuf>,
    /// `png` or `svg`, by the icon's content.
    pub icon_ext: Option<String>,
    pub version: Option<String>,
    /// The files that show it carries Chromium.
    pub electron: Option<Vec<String>>,
    pub x11: Option<X11Rule>,
    pub proposals: Vec<Proposal>,
}

/// Reads the tree under `root`.
///
/// # Errors
/// The tree has no usable desktop entry, `Exec` line or program.
pub fn inspect_tree(root: &Path) -> Result<TreeFacts, ReadError> {
    let tree = Tree::open(root)?;
    let found = entry::read(&tree)?;
    let program = entry::program(&tree, &found.exec)?;
    let (icon, icon_ext) = match icon::find(&tree, found.facts.icon.as_deref()) {
        Some((path, ext)) => (Some(path), Some(ext.to_owned())),
        None => (None, None),
    };
    let files = tree.walk();
    let main = x11::main_binary(&tree, &program.path);
    let scan = x11::scan(&tree, main.as_deref(), &files);
    let electron = electron::signs(&tree, &program.path, &files);
    let version = found
        .app_image_version
        .or_else(|| version::from_metainfo(&tree, &found.file));
    Ok(TreeFacts {
        x11: x11::rule(
            &found.exec,
            main.is_some(),
            &scan,
            &files,
            electron.is_some(),
        ),
        proposals: propose::proposals(&scan, electron.as_deref()),
        entry_file: found.file,
        entry: found.facts,
        program: program.name,
        args: program.args,
        field: program.field,
        icon,
        icon_ext,
        version,
        electron,
    })
}

/// A tree's root, canonical.
pub(crate) struct Tree(PathBuf);

impl Tree {
    pub(crate) fn open(root: &Path) -> Result<Self, ReadError> {
        fs::canonicalize(root)
            .map(Self)
            .map_err(|e| ReadError::Io(format!("opening the tree: {e}")))
    }

    pub(crate) fn root(&self) -> &Path {
        &self.0
    }

    pub(crate) fn path(&self, relative: &Path) -> PathBuf {
        self.0.join(relative)
    }

    /// The path without links that `relative` names, if it exists and no link on the way is absolute or climbs
    /// above the root.
    pub(crate) fn resolve(&self, relative: &Path) -> Option<PathBuf> {
        let mut pending = parts(relative)?;
        let mut done = PathBuf::new();
        let mut hops = 0;
        while let Some(part) = pending.pop_front() {
            if part == ".." {
                if !done.pop() {
                    return None;
                }
                continue;
            }
            let next = done.join(&part);
            let meta = fs::symlink_metadata(self.path(&next)).ok()?;
            if meta.is_symlink() {
                hops += 1;
                if hops > MAX_HOPS {
                    return None;
                }
                let mut target = parts(&fs::read_link(self.path(&next)).ok()?)?;
                target.append(&mut pending);
                pending = target;
            } else if meta.is_dir() || pending.is_empty() {
                done = next;
            } else {
                return None;
            }
        }
        Some(done)
    }

    /// The resolved path of a regular file.
    pub(crate) fn file(&self, relative: impl AsRef<Path>) -> Option<PathBuf> {
        let real = self.resolve(relative.as_ref())?;
        fs::symlink_metadata(self.path(&real))
            .is_ok_and(|m| m.is_file())
            .then_some(real)
    }

    /// At most `cap` bytes from the start of a regular file.
    pub(crate) fn head(&self, real: &Path, cap: u64) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(self.path(real))
            .ok()?
            .take(cap)
            .read_to_end(&mut bytes)
            .ok()?;
        Some(bytes)
    }

    pub(crate) fn is_elf(&self, real: &Path) -> bool {
        self.head(real, 4).is_some_and(|b| b == b"\x7fELF")
    }

    /// The names in a directory, sorted.
    pub(crate) fn list(&self, relative: &Path) -> Vec<OsString> {
        let Ok(entries) = fs::read_dir(self.path(relative)) else {
            return Vec::new();
        };
        let mut names: Vec<OsString> = entries.flatten().map(|e| e.file_name()).collect();
        names.sort();
        names
    }

    /// Every file and link under the root, sorted within each directory; links are listed, never entered.
    fn walk(&self) -> Vec<Found> {
        let mut found = Vec::new();
        let mut pending = vec![(PathBuf::new(), 0)];
        let mut seen = 0u64;
        while let Some((dir, depth)) = pending.pop() {
            for name in self.list(&dir) {
                seen += 1;
                if seen > crate::MAX_INODES {
                    return found;
                }
                let path = dir.join(name);
                let Ok(meta) = fs::symlink_metadata(self.path(&path)) else {
                    continue;
                };
                if meta.is_dir() {
                    if depth < MAX_WALK_DEPTH {
                        pending.push((path, depth + 1));
                    }
                } else {
                    found.push(Found {
                        path,
                        link: meta.is_symlink(),
                    });
                }
            }
        }
        found.sort_by(|a, b| a.path.cmp(&b.path));
        found
    }
}

/// A non-directory of the walk.
pub(crate) struct Found {
    pub(crate) path: PathBuf,
    pub(crate) link: bool,
}

/// The components of a relative path; `None` for an absolute one.
fn parts(path: &Path) -> Option<VecDeque<OsString>> {
    let mut out = VecDeque::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => out.push_back(name.to_owned()),
            Component::ParentDir => out.push_back("..".into()),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

pub(crate) fn no_entry(detail: &str) -> ReadError {
    unsupported(format!("desktop entry: {detail}"))
}
