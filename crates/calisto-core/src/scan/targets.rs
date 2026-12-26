//! Quick-scan target lists (spec 5.4) over a fake-able filesystem view.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

const MAX_VISITED: usize = 200_000;
const MAX_DIR_ENTRIES: usize = 100_000;
const MAX_DESKTOP_FILES: usize = 4096;
const MAX_DESKTOP_BYTES: u64 = 64 * 1024;
const APPIMAGE_DEPTH: usize = 8;
const TEMP_DEPTH: usize = 2;
const TEMP_ROOTS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];
const CACHE_TAG: &str = "CACHEDIR.TAG";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: OsString,
    pub kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    pub uid: u32,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub uid: u32,
    /// What `readlink /proc/<pid>/exe` says, including a ` (deleted)` suffix.
    pub exe: Option<PathBuf>,
}

/// Everything quick-scan target discovery reads. Never follows symlinks: `lstat`, and `read_dir`
/// kinds come from the entry, not its target.
pub trait TargetFs {
    /// # Errors
    /// The directory cannot be read.
    fn read_dir(&self, dir: &Path) -> io::Result<Vec<DirEntry>>;
    /// # Errors
    /// The path does not exist or cannot be examined.
    fn lstat(&self, path: &Path) -> io::Result<Meta>;
    /// Up to the first 4 bytes of a regular file.
    ///
    /// # Errors
    /// The file cannot be opened or read.
    fn first_bytes(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// A text file read whole; over `cap` bytes is an error.
    ///
    /// # Errors
    /// The file cannot be read or is over `cap`.
    fn read_text(&self, path: &Path, cap: u64) -> io::Result<String>;
    /// Every process visible in `/proc`.
    fn processes(&self) -> Vec<Process>;
    /// Raw `ExecStart=` values of the user units that start with the session; the service decides
    /// which units those are (it needs systemd for that).
    fn session_exec_starts(&self) -> Vec<String>;
    /// What a symlink names, unresolved. A view without links says none.
    ///
    /// # Errors
    /// Not a link, or it cannot be read.
    fn read_link(&self, _path: &Path) -> io::Result<PathBuf> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Running,
    Startup,
    LocalBin,
    AppImage,
    Temp,
}

impl Place {
    /// A detection here is reported, not moved (A13).
    #[must_use]
    pub fn is_held(self) -> bool {
        matches!(self, Place::Running | Place::Startup)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// What to open. For a running program, `/proc/<pid>/exe`, which opens even a deleted file.
    pub path: PathBuf,
    /// What to show and record: the resolved path (for a running program, the `readlink` text).
    pub shown: PathBuf,
    pub place: Place,
}

/// The five places of spec 5.4, in order, each file once (the earlier place wins).
#[must_use]
pub fn quick_targets(fs: &dyn TargetFs, home: &Path, uid: u32) -> Vec<Target> {
    let mut out = Targets {
        seen: HashSet::new(),
        list: Vec::new(),
    };
    held_places(fs, home, uid, &mut out);

    local_bin(fs, home, &mut out);

    let mut budget = MAX_VISITED;
    walk(fs, home, APPIMAGE_DEPTH, &mut budget, &mut |path, _| {
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("appimage"))
        {
            out.push(path.to_path_buf(), path.to_path_buf(), Place::AppImage);
        }
    });

    for root in TEMP_ROOTS {
        let mut budget = MAX_VISITED;
        let mut found = Vec::new();
        walk(
            fs,
            Path::new(root),
            TEMP_DEPTH,
            &mut budget,
            &mut |path, _| {
                found.push(path.to_path_buf());
            },
        );
        for path in found {
            if is_program(fs, &path, uid) {
                out.push(path.clone(), path, Place::Temp);
            }
        }
    }
    out.list
}

/// Items 1 and 2 of spec 5.4: what runs now and what starts with the session (A13: held, not moved).
#[must_use]
pub fn held_targets(fs: &dyn TargetFs, home: &Path, uid: u32) -> Vec<Target> {
    let mut out = Targets {
        seen: HashSet::new(),
        list: Vec::new(),
    };
    held_places(fs, home, uid, &mut out);
    out.list
}

fn held_places(fs: &dyn TargetFs, home: &Path, uid: u32, out: &mut Targets) {
    for p in fs.processes() {
        let Some(exe) = p.exe else { continue };
        if p.uid != uid || exe.starts_with("/usr") || !exe.is_absolute() {
            continue;
        }
        out.push(
            PathBuf::from(format!("/proc/{}/exe", p.pid)),
            exe,
            Place::Running,
        );
    }

    let mut startup = fs.session_exec_starts();
    for entry in desktop_files(fs, &home.join(".config/autostart")) {
        if let Some(exec) = desktop_exec(fs, &entry) {
            startup.push(exec);
        }
    }
    for raw in &startup {
        if let Some(path) = exec_path(raw, home)
            .and_then(|path| program_file(fs, path, home))
            .filter(|path| !path.starts_with("/usr"))
        {
            out.push(path.clone(), path, Place::Startup);
        }
    }
}

/// The regular file a program path names: the path itself, or the target of one symlink when that
/// target lies under the home (`~/.local/bin/x` linked to a build in `~/src`).
fn program_file(fs: &dyn TargetFs, path: PathBuf, home: &Path) -> Option<PathBuf> {
    match fs.lstat(&path).ok()?.kind {
        Kind::File => Some(path),
        Kind::Symlink => {
            let target = fs.read_link(&path).ok()?;
            let target = match path.parent() {
                Some(dir) if target.is_relative() => dir.join(target),
                _ => target,
            };
            let target = without_parents(&target);
            (target.starts_with(home) && is_regular(fs, &target)).then_some(target)
        }
        Kind::Dir | Kind::Other => None,
    }
}

/// `..` taken out by name, as `ln -sr` writes it. A linked folder on the way can make this another path;
/// the caller then finds no regular file, or holds one more file than it had to.
fn without_parents(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        if part == Component::ParentDir {
            out.pop();
        } else {
            out.push(part);
        }
    }
    out
}

struct Targets {
    seen: HashSet<PathBuf>,
    list: Vec<Target>,
}

impl Targets {
    fn push(&mut self, path: PathBuf, shown: PathBuf, place: Place) {
        if self.seen.insert(shown.clone()) {
            self.list.push(Target { path, shown, place });
        }
    }
}

fn is_regular(fs: &dyn TargetFs, path: &Path) -> bool {
    fs.lstat(path).is_ok_and(|m| m.kind == Kind::File)
}

fn is_program(fs: &dyn TargetFs, path: &Path, uid: u32) -> bool {
    let Ok(meta) = fs.lstat(path) else {
        return false;
    };
    if meta.kind != Kind::File || meta.uid != uid {
        return false;
    }
    if meta.mode & 0o111 != 0 {
        return true;
    }
    fs.first_bytes(path)
        .is_ok_and(|b| b.starts_with(b"\x7fELF") || b.starts_with(b"#!"))
}

fn local_bin(fs: &dyn TargetFs, home: &Path, out: &mut Targets) {
    if let Ok(mut entries) = fs.read_dir(&home.join(".local/bin")) {
        entries.truncate(MAX_DIR_ENTRIES);
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for e in entries.into_iter().filter(|e| e.kind == Kind::File) {
            let path = home.join(".local/bin").join(e.name);
            out.push(path.clone(), path, Place::LocalBin);
        }
    }
    for entry in desktop_files(fs, &home.join(".local/share/applications")) {
        if let Some(exec) = desktop_exec(fs, &entry)
            && let Some(path) = exec_path(&exec, home)
            && path.starts_with(home)
            && is_regular(fs, &path)
        {
            out.push(path.clone(), path, Place::LocalBin);
        }
    }
}

fn desktop_files(fs: &dyn TargetFs, dir: &Path) -> Vec<PathBuf> {
    let Ok(mut entries) = fs.read_dir(dir) else {
        return Vec::new();
    };
    entries.truncate(MAX_DIR_ENTRIES);
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    entries
        .into_iter()
        .filter(|e| {
            e.kind == Kind::File
                && Path::new(&e.name)
                    .extension()
                    .is_some_and(|x| x == "desktop")
        })
        .take(MAX_DESKTOP_FILES)
        .map(|e| dir.join(e.name))
        .collect()
}

/// The `Exec=` value of the `[Desktop Entry]` group.
fn desktop_exec(fs: &dyn TargetFs, path: &Path) -> Option<String> {
    let text = fs.read_text(path, MAX_DESKTOP_BYTES).ok()?;
    let mut in_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
        } else if in_entry && let Some(v) = line.strip_prefix("Exec=") {
            return Some(v.trim().to_owned());
        }
    }
    None
}

/// First word of an `Exec=`/`ExecStart=` value as an absolute path without `..`. Systemd's leading
/// `@ - : + !` modifiers are dropped and its `%h` (the home) and `%%` expanded; a word with any other
/// specifier is none. A bare command name is looked for in `~/.local/bin` only: a program elsewhere in
/// `PATH` is a system one.
fn exec_path(raw: &str, home: &Path) -> Option<PathBuf> {
    let raw = raw
        .trim_start_matches(['@', '-', ':', '+', '!'])
        .trim_start();
    let word = if let Some(quoted) = raw.strip_prefix('"') {
        quoted.split('"').next()?
    } else {
        raw.split_whitespace().next()?
    };
    let word = expand_specifiers(word, home)?;
    let path = if word.contains('/') {
        PathBuf::from(word)
    } else {
        home.join(".local/bin").join(word)
    };
    (path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)).then_some(path)
}

fn expand_specifiers(word: &str, home: &Path) -> Option<String> {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next()? {
            '%' => out.push('%'),
            'h' => out.push_str(home.to_str()?),
            _ => return None,
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Depth-first, sorted, files only. A directory holding `CACHEDIR.TAG` is skipped whole. `depth` 0 is
/// the root's own files. `budget` caps the entries seen.
fn walk(
    fs: &dyn TargetFs,
    root: &Path,
    max_depth: usize,
    budget: &mut usize,
    visit: &mut dyn FnMut(&Path, &DirEntry),
) {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(mut entries) = fs.read_dir(&dir) else {
            continue;
        };
        entries.truncate(MAX_DIR_ENTRIES);
        if entries.iter().any(|e| e.name == CACHE_TAG) {
            continue;
        }
        entries.sort_by(|a, b| b.name.cmp(&a.name));
        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for e in entries {
            if *budget == 0 {
                return;
            }
            *budget -= 1;
            match e.kind {
                Kind::Dir if depth < max_depth => subdirs.push((dir.join(&e.name), depth + 1)),
                Kind::File => files.push(e),
                _ => {}
            }
        }
        for e in files.iter().rev() {
            visit(&dir.join(&e.name), e);
        }
        stack.extend(subdirs);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const UID: u32 = 1000;
    const HOME: &str = "/home/u";

    enum Node {
        File {
            uid: u32,
            mode: u32,
            head: Vec<u8>,
            text: String,
        },
        Dir,
        Link,
        LinkTo(PathBuf),
    }

    #[derive(Default)]
    struct Fake {
        nodes: BTreeMap<PathBuf, Node>,
        procs: Vec<Process>,
        units: Vec<String>,
    }

    impl Fake {
        fn file(&mut self, p: &str, mode: u32, head: &[u8]) -> &mut Self {
            self.add(
                p,
                Node::File {
                    uid: UID,
                    mode,
                    head: head.to_vec(),
                    text: String::new(),
                },
            )
        }
        fn text(&mut self, p: &str, text: &str) -> &mut Self {
            self.add(
                p,
                Node::File {
                    uid: UID,
                    mode: 0o644,
                    head: Vec::new(),
                    text: text.to_owned(),
                },
            )
        }
        fn add(&mut self, p: &str, node: Node) -> &mut Self {
            let mut path = PathBuf::from(p);
            self.nodes.insert(path.clone(), node);
            while path.pop() && path != Path::new("/") {
                self.nodes.entry(path.clone()).or_insert(Node::Dir);
            }
            self
        }
    }

    impl TargetFs for Fake {
        fn read_dir(&self, dir: &Path) -> io::Result<Vec<DirEntry>> {
            if !matches!(self.nodes.get(dir), Some(Node::Dir)) {
                return Err(io::ErrorKind::NotFound.into());
            }
            Ok(self
                .nodes
                .iter()
                .filter(|(p, _)| p.parent() == Some(dir))
                .map(|(p, n)| DirEntry {
                    name: p.file_name().unwrap_or_default().to_owned(),
                    kind: match n {
                        Node::File { .. } => Kind::File,
                        Node::Dir => Kind::Dir,
                        Node::Link | Node::LinkTo(_) => Kind::Symlink,
                    },
                })
                .collect())
        }
        fn lstat(&self, path: &Path) -> io::Result<Meta> {
            match self.nodes.get(path) {
                Some(Node::File { uid, mode, .. }) => Ok(Meta {
                    kind: Kind::File,
                    uid: *uid,
                    mode: *mode,
                }),
                Some(Node::Dir) => Ok(Meta {
                    kind: Kind::Dir,
                    uid: UID,
                    mode: 0o755,
                }),
                Some(Node::Link | Node::LinkTo(_)) => Ok(Meta {
                    kind: Kind::Symlink,
                    uid: UID,
                    mode: 0o777,
                }),
                None => Err(io::ErrorKind::NotFound.into()),
            }
        }
        fn first_bytes(&self, path: &Path) -> io::Result<Vec<u8>> {
            match self.nodes.get(path) {
                Some(Node::File { head, .. }) => Ok(head.clone()),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }
        fn read_text(&self, path: &Path, _cap: u64) -> io::Result<String> {
            match self.nodes.get(path) {
                Some(Node::File { text, .. }) => Ok(text.clone()),
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }
        fn processes(&self) -> Vec<Process> {
            self.procs.clone()
        }
        fn session_exec_starts(&self) -> Vec<String> {
            self.units.clone()
        }
        fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
            match self.nodes.get(path) {
                Some(Node::LinkTo(target)) => Ok(target.clone()),
                _ => Err(io::ErrorKind::InvalidInput.into()),
            }
        }
    }

    fn run(fs: &Fake) -> Vec<(String, Place)> {
        quick_targets(fs, Path::new(HOME), UID)
            .into_iter()
            .map(|t| (t.shown.display().to_string(), t.place))
            .collect()
    }

    #[test]
    fn held_places() {
        assert!(Place::Running.is_held() && Place::Startup.is_held());
        assert!(!Place::LocalBin.is_held() && !Place::AppImage.is_held() && !Place::Temp.is_held());
    }

    #[test]
    fn running_processes_outside_usr_and_own() {
        let mut fs = Fake::default();
        let p = |pid, uid, exe: Option<&str>| Process {
            pid,
            uid,
            exe: exe.map(PathBuf::from),
        };
        fs.procs = vec![
            p(1, UID, Some("/usr/bin/zsh")),
            p(2, UID, Some("/home/u/bin/app")),
            p(3, 0, Some("/opt/root")),
            p(4, UID, Some("/home/u/gone (deleted)")),
            p(5, UID, None),
            p(6, UID, Some("/home/u/bin/app")),
        ];
        let t = quick_targets(&fs, Path::new(HOME), UID);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].path, Path::new("/proc/2/exe"));
        assert_eq!(t[0].shown, Path::new("/home/u/bin/app"));
        assert_eq!(t[1].path, Path::new("/proc/4/exe"));
        assert!(t.iter().all(|x| x.place == Place::Running));
    }

    #[test]
    fn startup_programs_and_dedup_with_running() {
        let mut fs = Fake::default();
        fs.file("/home/u/bin/syncer", 0o755, b"")
            .file("/home/u/bin/other", 0o755, b"")
            .file("/usr/bin/true", 0o755, b"")
            .file("/home/u/.local/bin/melibea", 0o755, b"")
            .text(
                "/home/u/.config/autostart/a.desktop",
                "[Desktop Entry]\nName=A\nExec=\"/home/u/bin/other\" --x %U\n[Desktop Action x]\nExec=/home/u/bin/nope\n",
            );
        fs.units = vec![
            "/home/u/bin/syncer --flag".into(),
            "-/usr/bin/true".into(),
            "/home/u/../etc/x".into(),
            "bare".into(),
            "/home/u/bin/missing".into(),
            "/home/u/.local/bin/melibea".into(),
        ];
        fs.procs = vec![Process {
            pid: 9,
            uid: UID,
            exe: Some("/home/u/.local/bin/melibea".into()),
        }];
        let got = run(&fs);
        assert_eq!(
            got,
            vec![
                ("/home/u/.local/bin/melibea".to_owned(), Place::Running),
                ("/home/u/bin/syncer".to_owned(), Place::Startup),
                ("/home/u/bin/other".to_owned(), Place::Startup),
            ]
        );
    }

    #[test]
    fn startup_programs_expand_specifiers_find_bare_names_and_follow_one_link() {
        let mut fs = Fake::default();
        fs.file("/home/u/.local/bin/x", 0o755, b"")
            .file("/home/u/.local/bin/bare", 0o755, b"")
            .file("/home/u/src/build/tool", 0o755, b"")
            .file("/home/u/100%/p", 0o755, b"")
            .file("/opt/elsewhere", 0o755, b"")
            .add(
                "/home/u/.local/bin/linked",
                Node::LinkTo("../../src/build/tool".into()),
            )
            .add("/home/u/.local/bin/rel", Node::LinkTo("x".into()))
            .add(
                "/home/u/.local/bin/out",
                Node::LinkTo("../../../../opt/elsewhere".into()),
            );
        fs.units = vec![
            "%h/.local/bin/x --flag".into(),
            "bare".into(),
            "/home/u/100%%/p".into(),
            "%t/socket".into(),
            "/home/u/.local/bin/linked".into(),
            "/home/u/.local/bin/rel".into(),
            "/home/u/.local/bin/out".into(),
        ];
        let held: Vec<(String, Place)> = held_targets(&fs, Path::new(HOME), UID)
            .into_iter()
            .map(|t| (t.shown.display().to_string(), t.place))
            .collect();
        assert_eq!(
            held,
            vec![
                ("/home/u/.local/bin/x".to_owned(), Place::Startup),
                ("/home/u/.local/bin/bare".to_owned(), Place::Startup),
                ("/home/u/100%/p".to_owned(), Place::Startup),
                ("/home/u/src/build/tool".to_owned(), Place::Startup),
            ],
            "a link out of the home is not followed, `%t` is unknown"
        );
        fs.add(
            "/home/u/.local/bin/linked",
            Node::LinkTo("/home/u/src/build/tool".into()),
        );
        let shown: Vec<PathBuf> = held_targets(&fs, Path::new(HOME), UID)
            .into_iter()
            .map(|t| t.shown)
            .collect();
        assert!(
            shown.contains(&PathBuf::from("/home/u/src/build/tool")),
            "{shown:?}"
        );
        assert!(
            shown.contains(&PathBuf::from("/home/u/.local/bin/x")),
            "the relative link names x"
        );
    }

    #[test]
    fn local_bin_and_desktop_entries() {
        let mut fs = Fake::default();
        fs.file("/home/u/.local/bin/tool", 0o755, b"")
            .add("/home/u/.local/bin/link", Node::Link)
            .file("/home/u/.local/bin/sub/inner", 0o755, b"")
            .file("/home/u/apps/game", 0o755, b"")
            .file("/opt/x/y", 0o755, b"")
            .text(
                "/home/u/.local/share/applications/g.desktop",
                "[Desktop Entry]\nExec=/home/u/apps/game\n",
            )
            .text(
                "/home/u/.local/share/applications/o.desktop",
                "[Desktop Entry]\nExec=/opt/x/y\n",
            )
            .text(
                "/home/u/.local/share/applications/n.txt",
                "[Desktop Entry]\nExec=/home/u/apps/game\n",
            );
        assert_eq!(
            run(&fs),
            vec![
                ("/home/u/.local/bin/tool".to_owned(), Place::LocalBin),
                ("/home/u/apps/game".to_owned(), Place::LocalBin),
            ]
        );
    }

    #[test]
    fn appimages_case_insensitive_depth_and_cache_tag() {
        let mut fs = Fake::default();
        fs.file("/home/u/a.AppImage", 0o644, b"")
            .file("/home/u/x/b.appimage", 0o644, b"")
            .file("/home/u/1/2/3/4/5/6/7/8/ok.AppImage", 0o644, b"")
            .file("/home/u/1/2/3/4/5/6/7/8/9/deep.AppImage", 0o644, b"")
            .file("/home/u/cache/c.AppImage", 0o644, b"")
            .file("/home/u/cache/CACHEDIR.TAG", 0o644, b"")
            .file("/home/u/notes.txt", 0o644, b"")
            .add("/home/u/linked.AppImage", Node::Link);
        let got: Vec<String> = run(&fs).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            got,
            vec![
                "/home/u/a.AppImage",
                "/home/u/1/2/3/4/5/6/7/8/ok.AppImage",
                "/home/u/x/b.appimage"
            ]
        );
    }

    #[test]
    fn temp_files_by_mode_header_owner_and_depth() {
        let mut fs = Fake::default();
        fs.file("/tmp/exec-bit", 0o755, b"")
            .file("/tmp/elf-no-bit", 0o644, b"\x7fELF")
            .file("/tmp/script", 0o644, b"#!/b")
            .file("/tmp/plain", 0o644, b"hell")
            .file("/tmp/a/b/depth2", 0o755, b"")
            .file("/tmp/a/b/c/depth3", 0o755, b"")
            .file("/tmp/cache/x", 0o755, b"")
            .file("/tmp/cache/CACHEDIR.TAG", 0o644, b"")
            .file("/dev/shm/shmprog", 0o755, b"")
            .file("/var/tmp/v", 0o644, b"\x7fELF")
            .add("/tmp/link", Node::Link)
            .add(
                "/tmp/others",
                Node::File {
                    uid: 0,
                    mode: 0o755,
                    head: b"\x7fELF".to_vec(),
                    text: String::new(),
                },
            );
        let got: Vec<String> = run(&fs).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            got,
            vec![
                "/tmp/elf-no-bit",
                "/tmp/exec-bit",
                "/tmp/script",
                "/tmp/a/b/depth2",
                "/var/tmp/v",
                "/dev/shm/shmprog",
            ]
        );
    }

    #[test]
    fn a_walk_stops_at_its_budget() {
        let mut fs = Fake::default();
        for i in 0..10 {
            fs.file(&format!("/home/u/f{i}.AppImage"), 0o644, b"");
        }
        let mut budget = 4;
        let mut n = 0;
        walk(&fs, Path::new(HOME), 8, &mut budget, &mut |_, _| n += 1);
        assert!(n <= 4);
    }
}
