//! Cgroup id to path: the inode of a directory under the cgroup2 mount is its id.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_DEPTH: u32 = 12;
const MAX_DIRS: usize = 8192;
const REBUILD_EVERY: Duration = Duration::from_secs(1);

pub struct CgroupMap {
    root: std::path::PathBuf,
    paths: HashMap<u64, String>,
    walked: Option<Instant>,
}

impl CgroupMap {
    #[must_use]
    pub fn new(root: &Path) -> Self {
        CgroupMap {
            root: root.to_owned(),
            paths: HashMap::new(),
            walked: None,
        }
    }

    /// The path of a cgroup (`/user.slice/...`). A miss walks the tree again, at most once a second.
    pub fn path_of(&mut self, id: u64, now: Instant) -> Option<&str> {
        if !self.paths.contains_key(&id)
            && self
                .walked
                .is_none_or(|at| now.saturating_duration_since(at) >= REBUILD_EVERY)
        {
            self.rebuild(now);
        }
        self.paths.get(&id).map(String::as_str)
    }

    /// Every cgroup with its path, from a fresh walk, and whether the walk saw the whole tree (no bound
    /// hit, no unreadable directory): only a whole walk proves a cgroup is gone.
    pub fn all(&mut self, now: Instant) -> (Vec<(u64, String)>, bool) {
        let complete = self.rebuild(now);
        let all = self
            .paths
            .iter()
            .map(|(id, path)| (*id, path.clone()))
            .collect();
        (all, complete)
    }

    fn rebuild(&mut self, now: Instant) -> bool {
        let mut paths = HashMap::new();
        let mut complete = true;
        walk(&self.root, "", 0, &mut paths, &mut complete);
        self.paths = paths;
        self.walked = Some(now);
        complete
    }
}

fn walk(
    dir: &Path,
    relative: &str,
    depth: u32,
    paths: &mut HashMap<u64, String>,
    complete: &mut bool,
) {
    // Below the depth bound no cgroup can hold a rule's element (8 levels), so cutting there leaves
    // the walk complete; the directory bound does not.
    if depth > MAX_DEPTH {
        return;
    }
    if paths.len() >= MAX_DIRS {
        *complete = false;
        return;
    }
    if let Ok(meta) = fs::metadata(dir) {
        let shown = if relative.is_empty() { "/" } else { relative };
        paths.insert(meta.ino(), shown.to_owned());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        *complete = false;
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            *complete = false;
            continue;
        };
        // `file_type` of a directory entry does not follow symlinks.
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            *complete = false;
            continue;
        };
        walk(
            &entry.path(),
            &format!("{relative}/{name}"),
            depth + 1,
            paths,
            complete,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn a_directory_is_found_by_its_inode() {
        let tmp = TempDir::new("cg");
        fs::create_dir_all(tmp.path().join("user.slice/app.slice")).unwrap();
        let id = fs::metadata(tmp.path().join("user.slice/app.slice"))
            .unwrap()
            .ino();
        let mut map = CgroupMap::new(tmp.path());
        assert_eq!(
            map.path_of(id, Instant::now()),
            Some("/user.slice/app.slice")
        );
    }

    #[test]
    fn a_miss_rebuilds_at_most_once_a_second() {
        let tmp = TempDir::new("cg");
        let mut map = CgroupMap::new(tmp.path());
        let start = Instant::now();
        assert_eq!(map.path_of(u64::MAX, start), None);
        fs::create_dir_all(tmp.path().join("new.slice")).unwrap();
        let id = fs::metadata(tmp.path().join("new.slice")).unwrap().ino();
        assert_eq!(map.path_of(id, start), None, "too soon to walk again");
        assert_eq!(
            map.path_of(id, start + Duration::from_millis(1100)),
            Some("/new.slice")
        );
    }

    #[test]
    fn depth_is_bounded() {
        let tmp = TempDir::new("cg");
        let deep: std::path::PathBuf = (0..15).map(|i| format!("d{i}")).collect();
        fs::create_dir_all(tmp.path().join(&deep)).unwrap();
        let id = fs::metadata(tmp.path().join(&deep)).unwrap().ino();
        let mut map = CgroupMap::new(tmp.path());
        assert_eq!(map.path_of(id, Instant::now()), None);
        // Nothing that deep holds an element, so the cut does not make the walk partial.
        assert!(map.all(Instant::now()).1);
    }
}
