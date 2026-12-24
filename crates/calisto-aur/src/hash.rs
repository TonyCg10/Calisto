//! Content hash of a package directory: which files count, their SHA-256 and the combined digest.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_core::aur::{SrcInfo, combine, parse_srcinfo};
use calisto_core::{ChildError, ChildSpec, read_capped, run_child, run_child_with_input};

/// Files of one package directory that count towards its content.
pub const MAX_FILES: usize = 512;
/// Directory entries a walk visits before it gives up: a tree of 10 000 files must not stall.
const MAX_VISITED: usize = 4096;
const MAX_DEPTH: usize = 16;
const MAX_SRCINFO: u64 = 256 * 1024;
const MAX_PKGBUILD: u64 = 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(30);
const GIT_CAP: usize = 1024 * 1024;
/// 512 lines of a 64-digit hex digest, two spaces and a path of at most 4 KiB.
const SUM_CAP: usize = MAX_FILES * (64 + 2 + 4096 + 1);

#[derive(Debug)]
pub enum HashError {
    /// A symlink, FIFO, socket or device where a file of the package should be.
    NotRegular(PathBuf),
    TooMany,
    /// A remote source would download over a file of the package (walk mode only).
    DownloadName(String),
    Child(ChildError),
    Io(io::Error),
    BadOutput,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::NotRegular(path) => write!(f, "not a regular file: {}", path.display()),
            HashError::TooMany => write!(f, "more than {MAX_FILES} files in the package"),
            HashError::DownloadName(name) => {
                write!(
                    f,
                    "a remote source downloads over the package file {name:?}"
                )
            }
            HashError::Child(e) => write!(f, "{e}"),
            HashError::Io(e) => write!(f, "{e}"),
            HashError::BadOutput => f.write_str("unexpected sha256sum output"),
        }
    }
}

impl std::error::Error for HashError {}

impl From<io::Error> for HashError {
    fn from(e: io::Error) -> Self {
        HashError::Io(e)
    }
}

/// What `.SRCINFO` says about the directory: files the package itself provides, and the
/// names `makepkg` downloads remote sources to (`SRCDEST` defaults to the package dir).
#[derive(Default)]
struct Named {
    local: BTreeSet<String>,
    downloads: BTreeSet<String>,
}

fn named(dir: &Path) -> Named {
    let Ok(bytes) = read_capped(&dir.join(".SRCINFO"), MAX_SRCINFO) else {
        return Named::default();
    };
    let Ok(srcinfo) = parse_srcinfo(&String::from_utf8_lossy(&bytes)) else {
        return Named::default();
    };
    named_from(&srcinfo)
}

fn named_from(srcinfo: &SrcInfo) -> Named {
    let mut named = Named::default();
    named.local.extend(srcinfo.install.iter().cloned());
    for source in &srcinfo.sources {
        let name = download_name(&source.raw, source.vcs);
        if source.url.is_some() {
            named.downloads.insert(name);
        } else {
            named.local.insert(name);
        }
    }
    named
}

/// `makepkg`'s `get_filename`: `name::url` gives `name`; a VCS URL its last path segment
/// without fragment, query or `.git`; any other URL its last segment.
fn download_name(raw: &str, vcs: bool) -> String {
    if let Some((name, _)) = raw.split_once("::") {
        return name.to_owned();
    }
    if vcs {
        let base = raw.split('#').next().unwrap_or(raw);
        let base = base.split('?').next().unwrap_or(base).trim_end_matches('/');
        let last = base.rsplit('/').next().unwrap_or(base);
        let last = last.split(".git").next().unwrap_or(last);
        return last.to_owned();
    }
    raw.rsplit('/').next().unwrap_or(raw).to_owned()
}

/// Build outputs of `makepkg` at the top of the package directory.
fn is_build_output(name: &str) -> bool {
    matches!(name, "src" | "pkg" | ".git")
        || name.contains(".pkg.tar")
        || name.contains(".src.tar")
        || std::path::Path::new(name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("log"))
}

fn top_name(relative: &Path) -> Option<&str> {
    relative.components().next().and_then(|c| match c {
        Component::Normal(name) => name.to_str(),
        _ => None,
    })
}

fn git_argv<'a>(dir: &'a str, tail: &[&'a str]) -> Vec<&'a str> {
    // A build can write the package dir; its `.git` is read-only in the sandbox, and these
    // keep a planted hook or `fsmonitor` from running here as well.
    let mut argv = vec![
        "git",
        "-C",
        dir,
        "--git-dir=.git",
        "--work-tree=.",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ];
    argv.extend_from_slice(tail);
    argv
}

fn is_git_tree(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git")).is_ok_and(|m| m.is_dir())
}

fn dir_str(dir: &Path) -> Result<&str, HashError> {
    dir.to_str().ok_or_else(|| {
        HashError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "package directory is not UTF-8",
        ))
    })
}

/// What a package path is: a regular file, or a symbolic link that stays inside the package.
enum Entry {
    File,
    Link(String),
}

/// The target of a link that may count as a package file: relative, and still inside the
/// package once joined to the link's own directory. Packages link licences this way
/// (`LICENSES/0BSD.txt -> ../LICENSE`). The files makepkg sources or runs must be real files.
fn inner_link(dir: &Path, relative: &Path) -> Option<String> {
    let name = relative.file_name()?.to_str()?;
    if name == "PKGBUILD" || name == ".SRCINFO" || name.ends_with(".install") {
        return None;
    }
    let target = std::fs::read_link(dir.join(relative)).ok()?;
    let text = target.to_str()?.to_owned();
    let mut depth = relative.components().count().checked_sub(1)?;
    for component in target.components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => depth = depth.checked_sub(1)?,
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (depth > 0 && text.len() <= 4096).then_some(text)
}

/// Every component under `dir` must be a real directory and the leaf a regular file or an
/// [`inner_link`]. `Ok(None)`: the path is gone.
fn check_entry(dir: &Path, relative: &Path) -> Result<Option<Entry>, HashError> {
    let mut current = dir.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(HashError::NotRegular(relative.to_path_buf()));
        };
        current.push(name);
        let meta = match std::fs::symlink_metadata(&current) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if components.peek().is_some() {
            if !meta.is_dir() {
                return Err(HashError::NotRegular(relative.to_path_buf()));
            }
        } else if meta.is_file() {
            return Ok(Some(Entry::File));
        } else if meta.file_type().is_symlink() {
            return inner_link(dir, relative)
                .map(|target| Some(Entry::Link(target)))
                .ok_or_else(|| HashError::NotRegular(relative.to_path_buf()));
        } else {
            return Err(HashError::NotRegular(relative.to_path_buf()));
        }
    }
    Ok(None)
}

fn git_files(dir: &Path, shutdown: &AtomicBool) -> Result<Vec<PathBuf>, HashError> {
    let argv = git_argv(dir_str(dir)?, &["ls-files", "-z", "--cached"]);
    let out = run_child(
        &ChildSpec {
            argv: &argv,
            stdout_cap: GIT_CAP,
            deadline: DEADLINE,
        },
        shutdown,
    )
    .map_err(HashError::Child)?;
    let mut files = Vec::new();
    for name in out.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let name = std::str::from_utf8(name).map_err(|_| HashError::BadOutput)?;
        files.push(PathBuf::from(name));
        if files.len() > MAX_FILES {
            return Err(HashError::TooMany);
        }
    }
    Ok(files)
}

fn walk_files(dir: &Path, named: &Named) -> Result<Vec<PathBuf>, HashError> {
    for name in &named.downloads {
        let clash = name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name == "PKGBUILD"
            || name == ".SRCINFO"
            || named.local.contains(name);
        if clash {
            return Err(HashError::DownloadName(name.clone()));
        }
    }
    let mut files = Vec::new();
    let mut visited = 0usize;
    let mut stack = vec![(PathBuf::new(), 0usize)];
    while let Some((relative, depth)) = stack.pop() {
        for entry in std::fs::read_dir(dir.join(&relative))? {
            visited += 1;
            if visited > MAX_VISITED {
                return Err(HashError::TooMany);
            }
            let entry = entry?;
            let name = entry.file_name();
            let path = relative.join(&name);
            if depth == 0 {
                let name = name.to_string_lossy();
                let partial = name.strip_suffix(".part").unwrap_or(&name);
                if is_build_output(&name) || named.downloads.contains(partial) {
                    continue;
                }
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                if depth + 1 >= MAX_DEPTH {
                    return Err(HashError::TooMany);
                }
                stack.push((path, depth + 1));
            } else if kind.is_file() || kind.is_symlink() {
                files.push(path);
                if files.len() > MAX_FILES {
                    return Err(HashError::TooMany);
                }
            } else {
                return Err(HashError::NotRegular(path));
            }
        }
    }
    Ok(files)
}

/// The files of a package: inside a git work tree every tracked one; otherwise a walk that
/// skips build outputs and the remote sources `.SRCINFO` names. Files `.SRCINFO` names as
/// local sources or install scripts always count. Sorted, relative to `dir`.
///
/// # Errors
/// A non-regular file, more than [`MAX_FILES`], a download name that clashes with a package
/// file, or a failing `git`.
pub fn package_files(dir: &Path) -> Result<Vec<PathBuf>, HashError> {
    Ok(package_files_with(dir, &AtomicBool::new(false))?
        .into_keys()
        .collect())
}

fn package_files_with(
    dir: &Path,
    shutdown: &AtomicBool,
) -> Result<BTreeMap<PathBuf, Entry>, HashError> {
    let named = named(dir);
    // Every tracked file counts, whatever its name: a PKGBUILD may run a tracked `helper.log`.
    let listed = if is_git_tree(dir) {
        git_files(dir, shutdown)?
    } else {
        walk_files(dir, &named)?
    };
    let mut files = BTreeMap::new();
    for path in listed {
        if let Some(entry) = check_entry(dir, &path)? {
            files.insert(path, entry);
        }
    }
    for name in &named.local {
        let path = PathBuf::from(name);
        let single = path.components().count() == 1 && top_name(&path).is_some();
        if single && let Some(entry) = check_entry(dir, &path)? {
            files.insert(path, entry);
        }
    }
    if files.len() > MAX_FILES {
        return Err(HashError::TooMany);
    }
    Ok(files)
}

/// SHA-256 of each package file, by path relative to `dir`, from one `sha256sum` child.
///
/// # Errors
/// Those of [`package_files`], or a failing `sha256sum`.
pub fn hash_files(
    dir: &Path,
    shutdown: &AtomicBool,
) -> Result<BTreeMap<String, String>, HashError> {
    let entries = package_files_with(dir, shutdown)?;
    let mut map = BTreeMap::new();
    let mut files = Vec::new();
    for (path, entry) in entries {
        match entry {
            Entry::File => files.push(path),
            // A link is hashed as where it points; what it points to is a file of its own.
            Entry::Link(target) => {
                let key = path.to_str().ok_or(HashError::BadOutput)?;
                let digest = sha256(format!("symlink:{target}").as_bytes(), shutdown)?;
                map.insert(key.to_owned(), digest);
            }
        }
    }
    if files.is_empty() {
        return Ok(map);
    }
    let absolute: Vec<String> = files
        .iter()
        .map(|f| dir.join(f).to_str().map(str::to_owned))
        .collect::<Option<_>>()
        .ok_or(HashError::BadOutput)?;
    // `-z`: NUL-terminated lines and no escaping of names with a newline or a backslash.
    let mut argv = vec!["sha256sum", "-z", "--"];
    argv.extend(absolute.iter().map(String::as_str));
    let out = run_child(
        &ChildSpec {
            argv: &argv,
            stdout_cap: SUM_CAP,
            deadline: DEADLINE,
        },
        shutdown,
    )
    .map_err(HashError::Child)?;
    let mut lines = out.split(|b| *b == 0).filter(|l| !l.is_empty());
    for (relative, path) in files.iter().zip(&absolute) {
        let line = lines.next().ok_or(HashError::BadOutput)?;
        let line = std::str::from_utf8(line).map_err(|_| HashError::BadOutput)?;
        let (digest, name) = line.split_once("  ").ok_or(HashError::BadOutput)?;
        if name != path || !is_hex64(digest) {
            return Err(HashError::BadOutput);
        }
        let key = relative.to_str().ok_or(HashError::BadOutput)?;
        map.insert(key.to_owned(), digest.to_owned());
    }
    if lines.next().is_some() {
        return Err(HashError::BadOutput);
    }
    // Only a VCS package has its version rewritten; any other keeps every byte in the hash, so
    // a later `pkgver=` alone cannot point its sources elsewhere.
    let vcs = read_capped(&dir.join("PKGBUILD"), MAX_PKGBUILD)
        .is_ok_and(|b| defines_pkgver(&String::from_utf8_lossy(&b)));
    for (name, cap) in [("PKGBUILD", MAX_PKGBUILD), (".SRCINFO", MAX_SRCINFO)] {
        if !vcs || !map.contains_key(name) {
            continue;
        }
        // Over its cap the file keeps its plain digest: covered, only not normalised.
        let Ok(bytes) = read_capped(&dir.join(name), cap) else {
            continue;
        };
        if let Some(text) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|t| normalised(name, t))
        {
            map.insert(name.to_owned(), sha256(text.as_bytes(), shutdown)?);
        }
    }
    Ok(map)
}

/// A `pkgver` function, as makepkg declares it in any of the shell's forms (`pkgver()`,
/// `function pkgver`, indented): the one makepkg calls during the fetch stage.
fn defines_pkgver(pkgbuild: &str) -> bool {
    pkgbuild.lines().any(|line| {
        let line = line.trim_start();
        let keyword = line.strip_prefix("function ").map(str::trim_start);
        let Some(rest) = keyword.unwrap_or(line).strip_prefix("pkgver") else {
            return false;
        };
        let rest = rest.trim_start();
        // `function pkgver` may put its `{` on the next line; a bare `pkgver` is a call.
        rest.starts_with("()") || (keyword.is_some() && (rest.is_empty() || rest.starts_with('{')))
    })
}

/// A VCS package's `pkgver()` makes makepkg rewrite `pkgver=` and set `pkgrel=1` in the
/// PKGBUILD during the fetch stage, which would change an approved content. Applied only when
/// the PKGBUILD defines `pkgver` ([`defines_pkgver`]). Only those two assignments, written
/// exactly as makepkg writes them, lose their value; any other form (quotes, `$(`, `;`,
/// spaces) is hashed as it stands. `None` when nothing changed.
fn normalised(name: &str, text: &str) -> Option<String> {
    let value_ok = |v: &str| {
        !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+".contains(&b))
    };
    let rel_ok = |v: &str| {
        let (whole, fraction) = v.split_once('.').unwrap_or((v, "0"));
        [whole, fraction]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut changed = false;
    let lines: Vec<String> = text
        .split('\n')
        .map(|line| {
            let kept = if name == "PKGBUILD" {
                match line.split_once('=') {
                    Some(("pkgver", v)) if value_ok(v) => Some("pkgver=".to_owned()),
                    Some(("pkgrel", v)) if rel_ok(v) => Some("pkgrel=".to_owned()),
                    _ => None,
                }
            } else {
                let (indent, body) = line
                    .strip_prefix('\t')
                    .map_or(("", line), |rest| ("\t", rest));
                match body.split_once(" = ") {
                    Some(("pkgver", v)) if value_ok(v) => Some(format!("{indent}pkgver =")),
                    Some(("pkgrel", v)) if rel_ok(v) => Some(format!("{indent}pkgrel =")),
                    _ => None,
                }
            };
            changed |= kept.is_some();
            kept.unwrap_or_else(|| line.to_owned())
        })
        .collect();
    changed.then(|| lines.join("\n"))
}

fn sha256(bytes: &[u8], shutdown: &AtomicBool) -> Result<String, HashError> {
    let out = run_child_with_input(
        &ChildSpec {
            argv: &["sha256sum", "-"],
            stdout_cap: 256,
            deadline: DEADLINE,
        },
        bytes,
        shutdown,
    )
    .map_err(HashError::Child)?;
    let out = String::from_utf8_lossy(&out);
    let digest = out.split_whitespace().next().unwrap_or("");
    if is_hex64(digest) {
        Ok(digest.to_owned())
    } else {
        Err(HashError::BadOutput)
    }
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// SHA-256 of [`combine`]`(files)`: the approval's content key.
///
/// # Errors
/// A failing `sha256sum`.
pub fn content_hash(
    files: &BTreeMap<String, String>,
    shutdown: &AtomicBool,
) -> Result<String, HashError> {
    sha256(combine(files).as_bytes(), shutdown)
}

/// `HEAD` of the package's git work tree, when it has one.
#[must_use]
pub fn git_commit(dir: &Path, shutdown: &AtomicBool) -> Option<String> {
    if !is_git_tree(dir) {
        return None;
    }
    let argv = git_argv(dir.to_str()?, &["rev-parse", "--verify", "HEAD"]);
    let out = run_child(
        &ChildSpec {
            argv: &argv,
            stdout_cap: 256,
            deadline: DEADLINE,
        },
        shutdown,
    )
    .ok()?;
    let commit = String::from_utf8_lossy(&out).trim().to_owned();
    let valid = matches!(commit.len(), 40 | 64) && commit.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then_some(commit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("calisto-aur-hash-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const SRCINFO: &str = "pkgbase = demo\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\
        \tinstall = demo.install\n\
        \tsource = https://example.org/demo-1.tar.gz\n\
        \tsource = demo.patch\n\
        \tsource = git+https://example.org/repo.git#tag=v1\n\
        \tsha256sums = SKIP\n\tsha256sums = SKIP\n\tsha256sums = SKIP\n\npkgname = demo\n";

    fn package(tag: &str) -> PathBuf {
        let dir = temp_dir(tag);
        std::fs::write(dir.join("PKGBUILD"), "pkgname=demo\n").unwrap();
        std::fs::write(dir.join(".SRCINFO"), SRCINFO).unwrap();
        std::fs::write(dir.join("demo.install"), "post_install() { :; }\n").unwrap();
        std::fs::write(dir.join("demo.patch"), "patch\n").unwrap();
        dir
    }

    fn git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn digest(dir: &Path) -> String {
        let never = AtomicBool::new(false);
        content_hash(&hash_files(dir, &never).unwrap(), &never).unwrap()
    }

    /// What `--verifysource` and later stages leave in the package directory.
    fn plant_downloads(dir: &Path) {
        std::fs::write(dir.join("demo-1.tar.gz"), "tarball").unwrap();
        std::fs::create_dir_all(dir.join("repo/objects")).unwrap();
        std::fs::write(dir.join("repo/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/x"), "x").unwrap();
        std::fs::write(dir.join("demo-1-1-any.pkg.tar.zst"), "pkg").unwrap();
        std::fs::write(dir.join("demo-1-1-any-build.log"), "log").unwrap();
    }

    #[test]
    fn hash_is_stable_and_changes_with_one_byte() {
        let dir = package("stable");
        let first = digest(&dir);
        assert_eq!(first, digest(&dir));
        std::fs::write(dir.join("demo.patch"), "patcH\n").unwrap();
        assert_ne!(first, digest(&dir));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn downloaded_sources_leave_the_hash_unchanged() {
        for with_git in [false, true] {
            let dir = package(if with_git { "dl-git" } else { "dl-walk" });
            if with_git {
                git(&dir, &["init", "-q"]);
                git(&dir, &["add", "-A"]);
                git(&dir, &["commit", "-q", "-m", "x"]);
            }
            let before = digest(&dir);
            plant_downloads(&dir);
            assert_eq!(before, digest(&dir), "git: {with_git}");
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_download_named_like_a_package_file_is_refused() {
        let dir = package("clash");
        let srcinfo = SRCINFO.replace(
            "source = demo.patch",
            "source = demo.patch\n\tsource = PKGBUILD::https://example.org/x",
        );
        std::fs::write(dir.join(".SRCINFO"), srcinfo).unwrap();
        let never = AtomicBool::new(false);
        let err = hash_files(&dir, &never).unwrap_err();
        assert!(
            matches!(err, HashError::DownloadName(ref n) if n == "PKGBUILD"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_link_inside_the_package_counts_as_where_it_points() {
        let dir = package("innerlink");
        std::fs::create_dir_all(dir.join("LICENSES")).unwrap();
        std::fs::write(dir.join("LICENSE"), "text").unwrap();
        std::os::unix::fs::symlink("../LICENSE", dir.join("LICENSES/0BSD.txt")).unwrap();
        let never = AtomicBool::new(false);
        let before = hash_files(&dir, &never).unwrap();
        assert!(before.contains_key("LICENSES/0BSD.txt"));
        std::fs::remove_file(dir.join("LICENSES/0BSD.txt")).unwrap();
        std::os::unix::fs::symlink("../PKGBUILD", dir.join("LICENSES/0BSD.txt")).unwrap();
        let after = hash_files(&dir, &never).unwrap();
        assert_ne!(before["LICENSES/0BSD.txt"], after["LICENSES/0BSD.txt"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_link_that_leaves_the_package_or_stands_for_the_pkgbuild_is_refused() {
        let never = AtomicBool::new(false);
        for (name, target) in [
            ("up", "../outside"),
            ("deep/up", "../../outside"),
            ("abs", "/etc/passwd"),
            ("x.install", "PKGBUILD"),
        ] {
            let dir = package("badlink");
            std::fs::create_dir_all(dir.join("deep")).unwrap();
            std::os::unix::fs::symlink(target, dir.join(name)).unwrap();
            assert!(
                matches!(hash_files(&dir, &never), Err(HashError::NotRegular(_))),
                "{name} -> {target}"
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        let dir = package("linkedpkgbuild");
        std::fs::rename(dir.join("PKGBUILD"), dir.join("real")).unwrap();
        std::os::unix::fs::symlink("real", dir.join("PKGBUILD")).unwrap();
        assert!(matches!(
            hash_files(&dir, &never),
            Err(HashError::NotRegular(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn symlink_and_fifo_are_refused() {
        let dir = package("special");
        std::os::unix::fs::symlink("/etc/passwd", dir.join("link")).unwrap();
        let never = AtomicBool::new(false);
        assert!(matches!(
            hash_files(&dir, &never),
            Err(HashError::NotRegular(_))
        ));
        std::fs::remove_file(dir.join("link")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(dir.join("fifo"))
            .status()
            .unwrap();
        assert!(made.success());
        assert!(matches!(
            hash_files(&dir, &never),
            Err(HashError::NotRegular(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_tracked_file_behind_a_symlinked_directory_is_refused() {
        let dir = package("trackedlink");
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::write(dir.join("keys/a.asc"), "key").unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "x"]);
        std::fs::remove_dir_all(dir.join("keys")).unwrap();
        let outside = temp_dir("outside");
        std::fs::write(outside.join("a.asc"), "other").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("keys")).unwrap();
        let never = AtomicBool::new(false);
        assert!(matches!(
            hash_files(&dir, &never),
            Err(HashError::NotRegular(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn ignored_and_build_outputs_are_excluded() {
        let dir = package("ignored");
        git(&dir, &["init", "-q"]);
        std::fs::write(dir.join(".gitignore"), "*.tmp\n").unwrap();
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "x"]);
        std::fs::write(dir.join("notes.tmp"), "ignored").unwrap();
        std::fs::write(dir.join("untracked"), "untracked").unwrap();
        plant_downloads(&dir);
        let files = package_files(&dir).unwrap();
        let names: Vec<_> = files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            [
                ".SRCINFO",
                ".gitignore",
                "PKGBUILD",
                "demo.install",
                "demo.patch"
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_tracked_file_with_a_build_output_name_counts() {
        let dir = package("tracked-log");
        std::fs::write(dir.join("helper.log"), "echo one\n").unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "x"]);
        let first = digest(&dir);
        std::fs::write(dir.join("helper.log"), "echo two\n").unwrap();
        assert_ne!(first, digest(&dir));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_pkgver_bump_keeps_the_hash_and_anything_else_changes_it() {
        const VCS: &str = "pkgver() {\n  git describe\n}\n";
        let dir = package("pkgver");
        let write = |text: &str| std::fs::write(dir.join("PKGBUILD"), text).unwrap();
        write(&format!("pkgname=demo\npkgver=1.0\npkgrel=2\n{VCS}"));
        let first = digest(&dir);
        // What makepkg's `pkgver()` update writes.
        write(&format!("pkgname=demo\npkgver=r12.abc+1\npkgrel=1\n{VCS}"));
        assert_eq!(first, digest(&dir));
        for hostile in [
            "pkgname=demo\npkgver=1;curl x|sh\npkgrel=1\n",
            "pkgname=demo\npkgver=$(curl x)\npkgrel=1\n",
            "pkgname=demo\npkgver='1.0'\npkgrel=1\n",
            "pkgname=demo\npkgver=1.0 \npkgrel=1\n",
            "pkgname=demo\npkgver=1.0\npkgrel=1.x\n",
        ] {
            write(&format!("{hostile}{VCS}"));
            assert_ne!(first, digest(&dir), "{hostile}");
        }
        // Without `pkgver()` the version is content: it can point the sources elsewhere.
        write("pkgname=demo\npkgver=1.0\npkgrel=2\n");
        let plain = digest(&dir);
        write("pkgname=demo\npkgver=1.1\npkgrel=2\n");
        assert_ne!(plain, digest(&dir));
        assert!(defines_pkgver("pkgver () {\n:\n}\n"));
        assert!(defines_pkgver("function pkgver {\n:\n}\n"));
        assert!(defines_pkgver("function pkgver\n{\n:\n}\n"));
        assert!(!defines_pkgver("pkgver\npkgver_x() {\n"));
        assert!(defines_pkgver("  pkgver() {\n"));
        assert!(!defines_pkgver("# pkgver() {\n_pkgver() {\n"));
        assert_eq!(
            normalised(".SRCINFO", "pkgbase = demo\n\tpkgver = 1.0\n\tpkgrel = 1\n").as_deref(),
            Some("pkgbase = demo\n\tpkgver =\n\tpkgrel =\n")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_untracked_install_file_still_counts() {
        let dir = package("untracked-install");
        std::fs::remove_file(dir.join("demo.install")).unwrap();
        git(&dir, &["init", "-q"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "x"]);
        std::fs::write(dir.join("demo.install"), "post_install() { :; }\n").unwrap();
        let names = package_files(&dir).unwrap();
        assert!(names.contains(&PathBuf::from("demo.install")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn too_many_files_is_refused() {
        let dir = package("many");
        for i in 0..=MAX_FILES {
            std::fs::write(dir.join(format!("f{i}")), "").unwrap();
        }
        assert!(matches!(package_files(&dir), Err(HashError::TooMany)));
        let _ = std::fs::remove_dir_all(dir);
        let dir = package("visited");
        std::fs::create_dir_all(dir.join("deep")).unwrap();
        for i in 0..MAX_VISITED {
            std::fs::write(dir.join(format!("deep/{i}")), "").unwrap();
        }
        assert!(matches!(package_files(&dir), Err(HashError::TooMany)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_planted_fsmonitor_does_not_run() {
        let dir = package("fsmonitor");
        git(&dir, &["init", "-q"]);
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", "x"]);
        let marker = dir.join("ran");
        git(
            &dir,
            &[
                "config",
                "core.fsmonitor",
                &format!("touch {}; false", marker.display()),
            ],
        );
        let never = AtomicBool::new(false);
        hash_files(&dir, &never).unwrap();
        assert!(git_commit(&dir, &never).is_some());
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn download_names_follow_makepkg() {
        assert_eq!(download_name("x.tar.gz::https://a/b/c", false), "x.tar.gz");
        assert_eq!(download_name("https://a/b/c-1.tar.gz", false), "c-1.tar.gz");
        assert_eq!(
            download_name("git+https://a/b/repo.git#tag=v1", true),
            "repo"
        );
        assert_eq!(download_name("git+https://a/b/repo/?x=1", true), "repo");
        assert_eq!(download_name("local.patch", false), "local.patch");
    }
}
