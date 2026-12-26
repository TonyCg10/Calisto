//! Where the antivirus looks: watched folders, a sorted bounded file walk, and the real filesystem view of the quick scan.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use calisto_core::scan::{DirEntry, Kind, Meta, Place, Process, Target, TargetFs};

pub use calisto_core::scan::paths::{KeepOut, MAX_ADDED, load_added, save_added, valid_watch};

use super::engine::open_target;

/// Files one pass may scan, and the depth below a root it may descend (spec 5.2).
pub const MAX_FILES: usize = 200_000;
pub const MAX_DEPTH: usize = 32;
/// Deeper in the `AppImage` store: a tree may nest 64 levels, below `<name>/v<k>/tree`.
const STORE_DEPTH: usize = 72;

/// Where `path` enters the `AppImage` store, as the components below `…/calisto/appimages`.
fn below_store(path: &Path) -> Option<std::path::Components<'_>> {
    let mut components = path.components();
    let mut calisto = false;
    for component in components.by_ref() {
        let name = component.as_os_str();
        if calisto && name == "appimages" {
            return Some(components);
        }
        calisto = name == "calisto";
    }
    None
}

/// `<store>/<name>/v<k>/tree` (or the one being extracted): covered by its install's job and the daily pass,
/// not watched.
pub(crate) fn is_store_tree(path: &Path) -> bool {
    let Some(rest) = below_store(path) else {
        return false;
    };
    let parts: Vec<_> = rest.map(Component::as_os_str).collect();
    matches!(parts.as_slice(), [_, version, tree]
        if version.as_bytes().starts_with(b"v") && (*tree == "tree" || *tree == "tree.tmp"))
}
const MAX_DIR_ENTRIES: usize = 100_000;
const MAX_PROCESSES: usize = 65_536;
const MAX_WANTS_DIRS: usize = 64;
const MAX_UNITS: usize = 4096;
const UNIT_BYTES: u64 = 64 * 1024;
const USER_DIRS_BYTES: u64 = 16 * 1024;
const CACHE_TAG: &str = "CACHEDIR.TAG";

/// The folders Calisto knows by name, and its state directory.
#[derive(Clone, Debug)]
pub struct Places {
    pub home: PathBuf,
    pub uid: u32,
    pub download: PathBuf,
    pub documents: PathBuf,
    /// `$XDG_DATA_HOME/calisto/appimages`, which F5 creates.
    pub appimages: PathBuf,
    /// `$XDG_STATE_HOME/calisto/scan`.
    pub scan_dir: PathBuf,
    /// `$XDG_DATA_HOME/calisto/quarantine`: never walked nor watched.
    pub quarantine: PathBuf,
}

impl Places {
    /// From `HOME` and the XDG variables. A user directory comes from its variable, else from
    /// `~/.config/user-dirs.dirs`, else it is `~/Downloads` or `~/Documents`.
    #[must_use]
    pub fn from_env(state_dir: &Path) -> Option<Places> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|h| h.is_absolute())?;
        let user_dirs = crate::xdg_dir("XDG_CONFIG_HOME", ".config")
            .and_then(|dir| {
                calisto_core::read_capped(&dir.join("user-dirs.dirs"), USER_DIRS_BYTES).ok()
            })
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        let named = |variable: &str, fallback: &str| {
            std::env::var(variable)
                .ok()
                .and_then(|v| user_dir_value(&v, &home))
                .or_else(|| parse_user_dir(&user_dirs, variable, &home))
                .unwrap_or_else(|| home.join(fallback))
        };
        let data = crate::xdg_dir("XDG_DATA_HOME", ".local/share")?;
        Some(Places {
            download: named("XDG_DOWNLOAD_DIR", "Downloads"),
            documents: named("XDG_DOCUMENTS_DIR", "Documents"),
            appimages: data.join("calisto/appimages"),
            quarantine: data.join("calisto/quarantine"),
            scan_dir: state_dir.join("scan"),
            uid: rustix::process::getuid().as_raw(),
            home,
        })
    }

    /// The folders watched without being added: downloads, documents, `AppImages`.
    #[must_use]
    pub fn defaults(&self) -> Vec<PathBuf> {
        vec![
            self.download.clone(),
            self.documents.clone(),
            self.appimages.clone(),
        ]
    }

    #[must_use]
    pub fn keep_out(&self) -> KeepOut {
        KeepOut::new(&self.quarantine)
    }

    #[must_use]
    pub fn paths_file(&self) -> PathBuf {
        self.scan_dir.join("paths.json")
    }

    #[must_use]
    pub fn pass_file(&self) -> PathBuf {
        self.scan_dir.join("pass.json")
    }

    #[must_use]
    pub fn history_file(&self) -> PathBuf {
        self.scan_dir.join("history.json")
    }
}

/// An absolute value, with a leading `$HOME` expanded; never the home itself and never with `..`.
fn user_dir_value(value: &str, home: &Path) -> Option<PathBuf> {
    let value = value.trim().trim_matches('"');
    let path = match value.strip_prefix("$HOME") {
        Some(rest) => home.join(rest.trim_start_matches('/')),
        None => PathBuf::from(value),
    };
    (path.is_absolute() && path != home && !path.components().any(|c| c == Component::ParentDir))
        .then_some(path)
}

/// `XDG_DOWNLOAD_DIR="$HOME/Descargas"` in the text of `user-dirs.dirs`.
#[must_use]
pub fn parse_user_dir(text: &str, key: &str, home: &Path) -> Option<PathBuf> {
    text.lines().find_map(|line| {
        let (name, value) = line.trim().split_once('=')?;
        (name.trim() == key).then(|| user_dir_value(value, home))?
    })
}

struct Frame {
    dir: PathBuf,
    entries: std::vec::IntoIter<(OsString, Kind)>,
    depth: usize,
}

/// Regular files under a root in the order of their paths, so a cursor can resume after one. No
/// symlink is followed; a directory holding `CACHEDIR.TAG` is skipped whole, and so is `keep_out`.
pub struct Walk {
    stack: Vec<Frame>,
    first: Option<PathBuf>,
    resume: Option<PathBuf>,
    files_left: usize,
    entries_left: usize,
    keep_out: KeepOut,
}

impl Walk {
    /// `resume_after`: the last path of an earlier walk; the first path yielded is the next one.
    #[must_use]
    pub fn new(
        root: &Path,
        resume_after: Option<&Path>,
        max_files: usize,
        keep_out: &KeepOut,
    ) -> Walk {
        let mut walk = Walk {
            stack: Vec::new(),
            first: None,
            resume: resume_after.map(Path::to_path_buf),
            files_left: max_files,
            entries_left: max_files.saturating_mul(4),
            keep_out: keep_out.clone(),
        };
        if keep_out.covers(root) {
            return walk;
        }
        match fs::symlink_metadata(root) {
            Ok(m) if m.file_type().is_file() => walk.first = Some(root.to_path_buf()),
            Ok(m) if m.file_type().is_dir() => walk.push_dir(root.to_path_buf(), 0),
            _ => {}
        }
        walk
    }

    fn push_dir(&mut self, dir: PathBuf, depth: usize) {
        let Ok(read) = fs::read_dir(&dir) else { return };
        let mut entries: Vec<(OsString, Kind)> = read
            .filter_map(Result::ok)
            .take(MAX_DIR_ENTRIES)
            .map(|e| (e.file_name(), kind_of(e.file_type().ok())))
            .collect();
        // An image's own files must not hide its tree from the scan.
        if below_store(&dir).is_none()
            && entries
                .iter()
                .any(|(name, kind)| *kind == Kind::File && name.as_bytes() == CACHE_TAG.as_bytes())
        {
            return;
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        self.stack.push(Frame {
            dir,
            entries: entries.into_iter(),
            depth,
        });
    }

    /// A directory entirely before the resume point holds nothing to scan.
    fn before_resume(&self, dir: &Path) -> bool {
        self.resume
            .as_deref()
            .is_some_and(|r| dir < r && !r.starts_with(dir))
    }

    /// `true` when `file` is at or before the resume point; the first one past it ends the resume.
    fn skipped_by_resume(&mut self, file: &Path) -> bool {
        match &self.resume {
            Some(r) if file <= r.as_path() => true,
            Some(_) => {
                self.resume = None;
                false
            }
            None => false,
        }
    }
}

impl Iterator for Walk {
    type Item = PathBuf;

    fn next(&mut self) -> Option<PathBuf> {
        loop {
            if self.files_left == 0 {
                return None;
            }
            if let Some(file) = self.first.take() {
                if self.skipped_by_resume(&file) {
                    continue;
                }
                self.files_left -= 1;
                return Some(file);
            }
            let frame = self.stack.last_mut()?;
            let Some((name, kind)) = frame.entries.next() else {
                self.stack.pop();
                continue;
            };
            if self.entries_left == 0 {
                return None;
            }
            self.entries_left -= 1;
            let path = frame.dir.join(name);
            let depth = frame.depth;
            match kind {
                Kind::Dir
                    if depth < MAX_DEPTH || depth < STORE_DEPTH && below_store(&path).is_some() =>
                {
                    if !self.before_resume(&path) && !self.keep_out.covers(&path) {
                        self.push_dir(path, depth + 1);
                    }
                }
                Kind::File if !self.skipped_by_resume(&path) => {
                    self.files_left -= 1;
                    return Some(path);
                }
                _ => {}
            }
        }
    }
}

/// How many files `Walk` yields, stopping at `max` or `deadline`.
#[must_use]
pub fn count_files(
    root: &Path,
    resume_after: Option<&Path>,
    max: usize,
    deadline: Instant,
    keep_out: &KeepOut,
) -> u64 {
    let mut count = 0_u64;
    for _ in Walk::new(root, resume_after, max, keep_out) {
        count += 1;
        if count.is_multiple_of(256) && Instant::now() >= deadline {
            break;
        }
    }
    count
}

fn kind_of(file_type: Option<fs::FileType>) -> Kind {
    match file_type {
        Some(t) if t.is_file() => Kind::File,
        Some(t) if t.is_dir() => Kind::Dir,
        Some(t) if t.is_symlink() => Kind::Symlink,
        _ => Kind::Other,
    }
}

/// The quick scan's view of the real system: `/proc` and the filesystem, no symlink followed, every read bounded.
pub struct RealFs {
    pub home: PathBuf,
}

impl TargetFs for RealFs {
    fn read_dir(&self, dir: &Path) -> io::Result<Vec<DirEntry>> {
        Ok(fs::read_dir(dir)?
            .filter_map(Result::ok)
            .take(MAX_DIR_ENTRIES)
            .map(|e| DirEntry {
                name: e.file_name(),
                kind: kind_of(e.file_type().ok()),
            })
            .collect())
    }

    fn lstat(&self, path: &Path) -> io::Result<Meta> {
        let meta = fs::symlink_metadata(path)?;
        Ok(Meta {
            kind: kind_of(Some(meta.file_type())),
            uid: meta.uid(),
            mode: meta.mode(),
        })
    }

    fn first_bytes(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        open_target(path, None)?.take(4).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn read_text(&self, path: &Path, cap: u64) -> io::Result<String> {
        let mut bytes = Vec::new();
        open_target(path, None)?
            .take(cap.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > cap {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "over its cap"));
        }
        String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn processes(&self) -> Vec<Process> {
        let Ok(read) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        read.filter_map(Result::ok)
            .filter_map(|entry| {
                let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
                let uid = entry.metadata().ok()?.uid();
                Some(Process {
                    pid,
                    uid,
                    exe: fs::read_link(entry.path().join("exe")).ok(),
                })
            })
            .take(MAX_PROCESSES)
            .collect()
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        fs::read_link(path)
    }

    /// Systemd is not asked: a user unit starts with the session when the symlink that enables it
    /// sits in a `*.target.wants` directory of `~/.config/systemd/user`; its `ExecStart=` lines come
    /// from the unit file there, or from the file the link names when that is under the home.
    fn session_exec_starts(&self) -> Vec<String> {
        let base = self.home.join(".config/systemd/user");
        let Ok(read) = fs::read_dir(&base) else {
            return Vec::new();
        };
        let mut wants: Vec<PathBuf> = read
            .filter_map(Result::ok)
            .filter(|e| e.file_name().as_bytes().ends_with(b".target.wants"))
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .take(MAX_WANTS_DIRS)
            .collect();
        wants.sort();
        let mut out = Vec::new();
        let mut units = 0;
        for dir in wants {
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.filter_map(Result::ok) {
                if units >= MAX_UNITS || !entry.file_name().as_bytes().ends_with(b".service") {
                    continue;
                }
                units += 1;
                let beside = base.join(entry.file_name());
                let linked = fs::read_link(entry.path())
                    .ok()
                    .filter(|t| t.is_absolute() && t.starts_with(&self.home));
                let text = [Some(beside), linked]
                    .into_iter()
                    .flatten()
                    .find_map(|path| self.read_text(&path, UNIT_BYTES).ok());
                if let Some(text) = text {
                    out.extend(
                        text.lines()
                            .filter_map(|l| l.trim().strip_prefix("ExecStart="))
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(str::to_owned),
                    );
                }
            }
        }
        out
    }
}

/// Opens a quick-scan target. A running program opens through `/proc/<pid>/exe`, a link the kernel
/// resolves to the very file that runs (even a deleted one), so `O_NOFOLLOW` would refuse it.
///
/// # Errors
/// The open fails, or the file is not a regular file of `uid`.
pub fn open_quick(target: &Target, uid: u32) -> io::Result<fs::File> {
    if target.place != Place::Running {
        return open_target(&target.path, Some(uid));
    }
    let file = fs::File::options()
        .read(true)
        .custom_flags(calisto_core::fsutil::open_flags(
            rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::NONBLOCK,
        ))
        .open(&target.path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file of ours",
        ));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        fs::write(path, path.to_string_lossy().as_bytes()).expect("write");
    }

    #[test]
    fn user_dirs_expand_home_and_refuse_the_home_itself() {
        let home = Path::new("/home/u");
        let text = "# c\nXDG_DESKTOP_DIR=\"$HOME/Escritorio\"\nXDG_DOWNLOAD_DIR=\"$HOME/Descargas\"\nXDG_DOCUMENTS_DIR=\"$HOME/\"\n";
        assert_eq!(
            parse_user_dir(text, "XDG_DOWNLOAD_DIR", home),
            Some(PathBuf::from("/home/u/Descargas"))
        );
        assert_eq!(parse_user_dir(text, "XDG_DOCUMENTS_DIR", home), None);
        assert_eq!(parse_user_dir(text, "XDG_MUSIC_DIR", home), None);
        assert_eq!(user_dir_value("../x", home), None);
        assert_eq!(user_dir_value("rel", home), None);
    }

    #[test]
    fn a_watch_is_a_real_directory_under_the_home() {
        let tmp = TempDir::new("places-valid");
        let home = tmp.path().join("home");
        let dir = home.join("Downloads");
        fs::create_dir_all(&dir).expect("dir");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).expect("outside");
        std::os::unix::fs::symlink(&outside, home.join("link")).expect("link");
        std::os::unix::fs::symlink(&outside, dir.join("via")).expect("link");
        let q = home.join(".local/share/calisto/quarantine");
        assert!(valid_watch(&dir, &home, &q));
        assert!(!valid_watch(&home, &home, &q), "the home itself");
        assert!(!valid_watch(&home.join("link"), &home, &q), "a symlink");
        assert!(
            !valid_watch(&dir.join("via"), &home, &q),
            "a symlink inside"
        );
        assert!(!valid_watch(&outside, &home, &q), "outside the home");
        assert!(!valid_watch(&home.join("absent"), &home, &q));
        assert!(!valid_watch(Path::new("rel"), &home, &q));
        fs::create_dir_all(q.join("q-000001")).expect("quarantine");
        assert!(
            !valid_watch(&home.join(".local/share"), &home, &q),
            "a folder holding the quarantine"
        );
        assert!(!valid_watch(&q.join("q-000001"), &home, &q), "inside it");
        let appimages = home.join(".local/share/calisto/appimages");
        fs::create_dir_all(&appimages).expect("appimages");
        assert!(valid_watch(&appimages, &home, &q), "a sibling of it");
    }

    #[test]
    fn the_walk_is_sorted_bounded_and_follows_no_link() {
        let tmp = TempDir::new("places-walk");
        let root = tmp.path().join("r");
        for name in ["b/2", "a/1", "a/b/3", "a.x", "c/CACHEDIR.TAG", "c/skipped"] {
            touch(&root.join(name));
        }
        std::os::unix::fs::symlink(tmp.path(), root.join("loop")).expect("link");
        let all: Vec<PathBuf> = Walk::new(&root, None, 100, &KeepOut::default()).collect();
        let names: Vec<String> = all
            .iter()
            .map(|p| {
                p.strip_prefix(&root)
                    .expect("under")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, ["a/1", "a/b/3", "a.x", "b/2"]);
        assert_eq!(Walk::new(&root, None, 2, &KeepOut::default()).count(), 2);
        let after = root.join("a/1");
        let rest: Vec<PathBuf> = Walk::new(&root, Some(&after), 100, &KeepOut::default()).collect();
        assert_eq!(rest, all[1..], "resumes right after the cursor");
        let gone = root.join("a/1-deleted");
        let rest: Vec<PathBuf> = Walk::new(&root, Some(&gone), 100, &KeepOut::default()).collect();
        assert_eq!(
            rest,
            all[1..],
            "a cursor whose file is gone still resumes in order"
        );
        assert_eq!(
            Walk::new(&all[0], None, 100, &KeepOut::default()).count(),
            1,
            "a file is a walk of one"
        );
    }

    #[test]
    fn the_walk_never_enters_the_quarantine() {
        let tmp = TempDir::new("places-keep-out");
        let home = tmp.path().join("home");
        let q = home.join(".local/share/calisto/quarantine");
        touch(&q.join("q-000001/data"));
        touch(&home.join(".local/share/calisto/appimages/a.AppImage"));
        touch(&home.join("notes"));
        let keep_out = KeepOut::new(&q);
        let found: Vec<PathBuf> = Walk::new(&home, None, 100, &keep_out).collect();
        assert_eq!(
            found,
            [
                home.join(".local/share/calisto/appimages/a.AppImage"),
                home.join("notes")
            ]
        );
        assert_eq!(Walk::new(&q, None, 100, &keep_out).count(), 0);
        assert_eq!(
            Walk::new(&q.join("q-000001/data"), None, 100, &keep_out).count(),
            0
        );
        // Reached through a link to the home, the resolved form still matches.
        let via = tmp.path().join("via");
        std::os::unix::fs::symlink(&home, &via).expect("link");
        let resolved = fs::canonicalize(&via).expect("real");
        assert_eq!(
            Walk::new(
                &resolved.join(".local/share"),
                None,
                100,
                &KeepOut::new(&via.join(".local/share/calisto/quarantine"))
            )
            .count(),
            1
        );
    }

    #[test]
    fn the_walk_stops_at_the_depth_bound() {
        let tmp = TempDir::new("places-depth");
        let mut deep = tmp.path().join("r");
        for _ in 0..=MAX_DEPTH {
            deep = deep.join("d");
        }
        touch(&deep.join("too-deep"));
        touch(&tmp.path().join("r/top"));
        let found: Vec<PathBuf> =
            Walk::new(&tmp.path().join("r"), None, 100, &KeepOut::default()).collect();
        assert_eq!(found, [tmp.path().join("r/top")]);
    }

    #[test]
    fn added_paths_round_trip_and_a_bad_file_counts_as_none() {
        let tmp = TempDir::new("places-added");
        let file = tmp.path().join("scan/paths.json");
        assert!(load_added(&file).is_empty());
        save_added(&file, &[PathBuf::from("/home/u/src")]).expect("save");
        assert_eq!(load_added(&file), [PathBuf::from("/home/u/src")]);
        fs::write(&file, "not json").expect("write");
        assert!(load_added(&file).is_empty());
    }

    #[test]
    fn session_units_come_from_the_wants_directories() {
        let tmp = TempDir::new("places-units");
        let home = tmp.path().to_path_buf();
        let base = home.join(".config/systemd/user");
        touch(&base.join("tool.service"));
        fs::write(
            base.join("tool.service"),
            "[Service]\nExecStart=/home/u/.local/bin/tool --x\nExecStart=\n",
        )
        .expect("unit");
        fs::create_dir_all(base.join("default.target.wants")).expect("wants");
        std::os::unix::fs::symlink(
            base.join("tool.service"),
            base.join("default.target.wants/tool.service"),
        )
        .expect("enable");
        touch(&base.join("loose.service"));
        let fs_view = RealFs { home };
        assert_eq!(
            fs_view.session_exec_starts(),
            ["/home/u/.local/bin/tool --x"]
        );
    }

    #[test]
    fn a_file_target_opens_and_a_link_does_not() {
        let tmp = TempDir::new("places-open");
        let file = tmp.path().join("f");
        fs::write(&file, b"x").expect("write");
        let link = tmp.path().join("l");
        std::os::unix::fs::symlink(&file, &link).expect("link");
        let me = rustix::process::getuid().as_raw();
        let target = |path: &Path, place| Target {
            path: path.to_path_buf(),
            shown: path.to_path_buf(),
            place,
        };
        assert!(open_quick(&target(&file, Place::LocalBin), me).is_ok());
        assert!(open_quick(&target(&link, Place::LocalBin), me).is_err());
        let own_exe = target(Path::new("/proc/self/exe"), Place::Running);
        assert!(
            open_quick(&own_exe, me).is_ok(),
            "the running program's own file"
        );
    }
}
