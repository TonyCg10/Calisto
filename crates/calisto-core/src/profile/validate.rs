//! Profile validation: forbidden paths (symlinks resolved once), bus names, portals, Flatpak ids.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use calisto_proto::PathMode;

use super::boxspec::APPEARANCE;
use super::file::check_shape;
use super::{Offered, Profile, ProfileError, Why};

const MAX_USER_DIRS_BYTES: usize = 64 * 1024;
const MAX_BUS_NAME_BYTES: usize = 255;
/// The kernel's own bound on links in one path.
const MAX_LINKS: usize = 40;
const MAX_FLATPAK_IDS: usize = 2048;

/// Names under these never go through the proxy, nor does a wildcard that would reach them.
const FORBIDDEN_BUS: [&str; 5] = [
    "org.freedesktop.portal",
    "org.freedesktop.Flatpak",
    "org.freedesktop.systemd1",
    "org.freedesktop.DBus",
    "org.freedesktop.impl.portal",
];

/// System trees a profile never gets, whole. The two under `/tmp` hold the X server's and the session
/// manager's sockets, which would reach X11 even without network.
const FORBIDDEN_SYSTEM: [&str; 7] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/etc",
    "/tmp/.X11-unix",
    "/tmp/.ICE-unix",
];

/// Under `$HOME`: secrets, Calisto's own files and everything the session runs or reads at start-up.
const FORBIDDEN_HOME: [&str; 34] = [
    ".ssh",
    ".gnupg",
    ".local/share/keyrings",
    ".local/share/calisto",
    ".config/calisto",
    ".local/state/calisto",
    ".local/share/applications",
    ".local/share/dbus-1",
    ".local/share/flatpak",
    ".local/share/systemd",
    ".local/bin",
    ".local/lib",
    ".config/autostart",
    ".config/environment.d",
    ".config/fish",
    ".config/niri",
    ".config/systemd",
    ".config/xdg-desktop-portal",
    ".config/zsh",
    ".oh-my-zsh",
    ".pam_environment",
    ".inputrc",
    ".bash_aliases",
    ".xprofile",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
];

const XDG_NAMES: [(&str, &str); 8] = [
    ("XDG_DESKTOP_DIR", "xdg-desktop"),
    ("XDG_DOCUMENTS_DIR", "xdg-documents"),
    ("XDG_DOWNLOAD_DIR", "xdg-download"),
    ("XDG_MUSIC_DIR", "xdg-music"),
    ("XDG_PICTURES_DIR", "xdg-pictures"),
    ("XDG_PUBLICSHARE_DIR", "xdg-publicshare"),
    ("XDG_TEMPLATES_DIR", "xdg-templates"),
    ("XDG_VIDEOS_DIR", "xdg-videos"),
];

/// What the host looks like: everything `validate` and `box_spec` need from outside the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Env {
    pub home: PathBuf,
    pub runtime_dir: PathBuf,
    /// `$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `$XDG_STATE_HOME`.
    pub config_home: PathBuf,
    pub data_home: PathBuf,
    pub state_home: PathBuf,
    /// `xdg-videos` to its directory, from `parse_user_dirs`.
    pub user_dirs: BTreeMap<String, PathBuf>,
    /// Ids of the installed Flatpak applications.
    pub flatpak_ids: BTreeSet<String>,
    /// The host's `/dev/dri/renderD*` nodes and `/sys/devices/pci*` roots, listed by the caller so the box is deterministic.
    pub render_nodes: Vec<PathBuf>,
    pub pci_roots: Vec<PathBuf>,
    /// The host's session bus socket the proxy connects to.
    pub session_bus: PathBuf,
    /// Host environment variables; `box_spec` copies only the few the box may see.
    pub host_env: Vec<(String, String)>,
}

impl Env {
    /// The usual layout under `home`; the caller overrides what differs.
    #[must_use]
    pub fn new(home: &Path, runtime_dir: &Path) -> Env {
        Env {
            home: home.to_owned(),
            runtime_dir: runtime_dir.to_owned(),
            config_home: home.join(".config"),
            data_home: home.join(".local/share"),
            state_home: home.join(".local/state"),
            user_dirs: BTreeMap::new(),
            flatpak_ids: BTreeSet::new(),
            render_nodes: Vec::new(),
            pci_roots: Vec::new(),
            session_bus: runtime_dir.join("bus"),
            host_env: Vec::new(),
        }
    }

    /// Fills `user_dirs` from `<config>/user-dirs.dirs`; a missing or oversized file leaves it empty.
    pub fn read_user_dirs(&mut self) {
        let file = self.config_home.join("user-dirs.dirs");
        if let Some(text) = crate::fsutil::read_text_capped(&file, MAX_USER_DIRS_BYTES as u64) {
            self.user_dirs = parse_user_dirs(&text, &self.home);
        }
    }

    /// Fills `flatpak_ids` with the applications under each `<installation>/app`.
    pub fn read_flatpak_ids(&mut self, app_dirs: &[PathBuf]) {
        self.flatpak_ids = app_dirs
            .iter()
            .filter_map(|dir| std::fs::read_dir(dir).ok())
            .flat_map(|entries| entries.take(MAX_FLATPAK_IDS).flatten())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
    }

    /// The profile's own home on the host: `<data>/calisto/homes/<id>`.
    #[must_use]
    pub fn profile_home(&self, id: &str) -> PathBuf {
        self.data_home.join("calisto/homes").join(id)
    }
}

/// A granted path after resolution: the canonical target is what bwrap binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath {
    /// The key as the profile wrote it.
    pub key: String,
    pub path: PathBuf,
    pub mode: PathMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    /// The profile's own home on the host (not created here).
    pub home: PathBuf,
    pub paths: Vec<ResolvedPath>,
    /// Keys whose path does not exist: skipped, not an error.
    pub skipped: Vec<String>,
}

/// `user-dirs.dirs` text to `xdg-*` keys. Values are `"$HOME/…"` or absolute; anything else is ignored.
/// Content over 64 KiB is ignored whole.
#[must_use]
pub fn parse_user_dirs(content: &str, home: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    if content.len() > MAX_USER_DIRS_BYTES {
        return out;
    }
    for line in content.lines() {
        let Some((name, value)) = line.trim().split_once('=') else {
            continue;
        };
        let Some((_, key)) = XDG_NAMES.iter().find(|(n, _)| *n == name.trim()) else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        let path = if let Some(rest) = value.strip_prefix("$HOME") {
            let rest = rest.trim_start_matches('/');
            if rest.is_empty() {
                continue;
            }
            home.join(rest)
        } else if value.starts_with('/') {
            PathBuf::from(value)
        } else {
            continue;
        };
        out.insert((*key).to_owned(), path);
    }
    out
}

/// D-Bus name syntax with an optional `.*` last segment.
fn bus_name_ok(name: &str) -> bool {
    let (base, wild) = name.strip_suffix(".*").map_or((name, false), |b| (b, true));
    if name.len() > MAX_BUS_NAME_BYTES {
        return false;
    }
    let segments: Vec<&str> = base.split('.').collect();
    let minimum = if wild { 1 } else { 2 };
    segments.len() >= minimum
        && segments.iter().all(|s| {
            let mut b = s.bytes();
            b.next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && b.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        })
}

/// A name that is, is under, or (as a wildcard) could reach a forbidden name.
fn bus_name_forbidden(name: &str) -> bool {
    let (base, wild) = name.strip_suffix(".*").map_or((name, false), |b| (b, true));
    FORBIDDEN_BUS.iter().any(|f| {
        base == *f
            || base.starts_with(&format!("{f}."))
            || (wild && f.starts_with(&format!("{base}.")))
    })
}

/// Who owns this name answers the notice of a refused launch.
fn is_notice_server(name: &str) -> bool {
    name == "org.freedesktop.Notifications" || name.starts_with("org.freedesktop.Notifications.")
}

/// The name a D-Bus activated or single-instance application owns: its entry's stem, when that is one.
pub(super) fn own_name_of(entry: &str) -> Option<String> {
    let stem = entry.strip_suffix(".desktop")?;
    // A session service's name is never an application's by default.
    (!stem.starts_with("org.freedesktop.")
        && !stem.ends_with(".*")
        && bus_name_ok(stem)
        && !bus_name_forbidden(stem))
    .then(|| stem.to_owned())
}

fn lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::ParentDir => return None,
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    Some(out)
}

/// One walk of a path, as the kernel does it. Every question about a path is answered from the same walk:
/// a running application may swap a file for a link between two.
struct Walk {
    /// Where each link on the way sits, canonical. Whoever writes the folder of one decides where it leads.
    links: Vec<PathBuf>,
    /// The folders a `..` left. Whoever writes the folder of one can turn it into a link, and `..` then
    /// leads elsewhere.
    left: Vec<PathBuf>,
    /// The canonical end, which need not exist; `None` past the links the kernel follows.
    end: Option<PathBuf>,
}

impl Walk {
    fn of(path: &Path) -> Walk {
        let mut links = Vec::new();
        let mut left_by_parent = Vec::new();
        let mut at = PathBuf::from("/");
        let mut todo: Vec<PathBuf> = vec![path.to_owned()];
        while let Some(rest) = todo.pop() {
            let mut parts = rest.components();
            let Some(part) = parts.next() else { continue };
            let left = parts.as_path().to_owned();
            if !left.as_os_str().is_empty() {
                todo.push(left);
            }
            match part {
                Component::RootDir => at = PathBuf::from("/"),
                Component::ParentDir => {
                    left_by_parent.push(at.clone());
                    at.pop();
                }
                Component::Normal(name) => {
                    let next = at.join(name);
                    if let Ok(target) = std::fs::read_link(&next) {
                        links.push(next);
                        if links.len() > MAX_LINKS {
                            return Walk {
                                links,
                                left: left_by_parent,
                                end: None,
                            };
                        }
                        todo.push(target);
                    } else {
                        at = next;
                    }
                }
                Component::CurDir | Component::Prefix(_) => {}
            }
        }
        Walk {
            links,
            left: left_by_parent,
            end: Some(at),
        }
    }

    /// Whether something in a `writable` folder takes part in what the path means.
    fn controlled(&self, writable: &[PathBuf]) -> bool {
        self.links
            .iter()
            .chain(&self.left)
            .chain(&self.end)
            .any(|site| writable.iter().any(|dir| inside(site, dir)))
    }
}

/// `path` is under `dir`, not `dir` itself.
fn inside(path: &Path, dir: &Path) -> bool {
    path != dir && path.starts_with(dir)
}

/// `path` with every link resolved; it need not exist.
fn end_of(path: &Path) -> PathBuf {
    Walk::of(path).end.unwrap_or_else(|| path.to_owned())
}

/// Protected paths: as written, where they end (`~/.zshrc` may live in `~/dotfiles`), and the links between.
struct Protected {
    whole: Vec<PathBuf>,
    /// Where a link on the way sits. Whoever writes a folder above one chooses where it leads.
    links: Vec<PathBuf>,
}

impl Protected {
    fn new(written: Vec<PathBuf>) -> Protected {
        let mut whole = Vec::new();
        let mut links = Vec::new();
        for path in written {
            let walk = Walk::of(&path);
            whole.extend(walk.end);
            links.extend(walk.links);
            whole.push(path);
        }
        Protected { whole, links }
    }

    /// `path` is a protected path or inside one.
    fn holds(&self, path: &Path) -> bool {
        self.whole.iter().any(|root| path.starts_with(root))
    }

    /// `path` is a folder above a protected path or above a link that leads to it.
    fn is_under(&self, path: &Path) -> bool {
        self.whole
            .iter()
            .chain(&self.links)
            .any(|root| root.starts_with(path))
    }
}

/// The forbidden paths besides the home itself.
fn forbidden_roots(env: &Env) -> Protected {
    let mut roots: Vec<PathBuf> = FORBIDDEN_SYSTEM.iter().map(PathBuf::from).collect();
    roots.push(env.runtime_dir.clone());
    for rel in &FORBIDDEN_HOME {
        roots.push(env.home.join(rel));
        for (usual, dir) in [
            (".config/", &env.config_home),
            (".local/share/", &env.data_home),
            (".local/state/", &env.state_home),
        ] {
            if let Some(rest) = rel.strip_prefix(usual) {
                roots.push(dir.join(rest));
            }
        }
    }
    Protected::new(roots)
}

/// The reason `path` may not be granted, if any. The home counts only as an ancestor rule: everything
/// inside it is allowed unless a deeper root says no.
fn forbidden(path: &Path, env: &Env, roots: &Protected) -> Option<&'static str> {
    if path == Path::new("/") {
        return Some("the whole filesystem");
    }
    if env.home.starts_with(path) || end_of(&env.home).starts_with(path) {
        return Some("the home directory or one of its parents");
    }
    if roots.holds(path) {
        return Some("a path the box never gets");
    }
    if roots.is_under(path) {
        return Some("a folder that holds a path the box never gets");
    }
    None
}

/// The folders the profile's application writes: its own home and the `rw` grants.
fn writable(own_home: &Path, granted: &[ResolvedPath]) -> Vec<PathBuf> {
    let mut dirs = vec![end_of(own_home)];
    dirs.extend(
        granted
            .iter()
            .filter(|p| p.mode == PathMode::Rw)
            .map(|p| p.path.clone()),
    );
    dirs
}

/// Where a file argument leads, and whether to trust it: a link the application planted, or one into a
/// forbidden path, would hand it a file nobody chose. A path without links is the person's own choice, and
/// the links the home itself sits behind (`/home` → `/var/home`) are not one. `None`: it leads nowhere.
#[must_use]
pub fn follow_argument(
    path: &Path,
    env: &Env,
    own_home: &Path,
    granted: &[ResolvedPath],
) -> Option<(PathBuf, bool)> {
    let walk = Walk::of(path);
    let end = walk.end?;
    let links: Vec<&PathBuf> = walk
        .links
        .iter()
        .filter(|link| !env.home.starts_with(link))
        .collect();
    let writable = writable(own_home, granted);
    let planted = links
        .iter()
        .any(|link| writable.iter().any(|dir| inside(link, dir)));
    let trusted = !planted && (links.is_empty() || !forbidden_roots(env).holds(&end));
    Some((end, trusted))
}

/// The paths a command's word may name: the word itself, `--script=/…`, `-I/…`, `file:///…`, `/a.jar:/b.jar`.
fn paths_in(word: &str) -> impl Iterator<Item = &str> {
    std::iter::once(word)
        .chain(word.split([':', ',', '=']))
        .filter_map(|piece| piece.find('/').map(|at| &piece[at..]))
}

fn refuse(key: &str, text: &str) -> ProfileError {
    ProfileError::new(Why::ForbiddenPath, Some(key), format!("{text}: {key}"))
}

fn resolve_key(key: &str, env: &Env) -> Result<Option<PathBuf>, ProfileError> {
    if let Some(name) = key.strip_prefix("xdg-") {
        if !XDG_NAMES.iter().any(|(_, k)| *k == key) {
            return Err(ProfileError::new(
                Why::Invalid,
                Some(key),
                format!("unknown folder name xdg-{name}"),
            ));
        }
        return Ok(env.user_dirs.get(key).cloned());
    }
    let path = if key == "~" {
        env.home.clone()
    } else if let Some(rest) = key.strip_prefix("~/") {
        env.home.join(rest)
    } else if key.starts_with('/') {
        PathBuf::from(key)
    } else {
        return Err(ProfileError::new(
            Why::Invalid,
            Some(key),
            "a path is xdg-*, ~/… or absolute",
        ));
    };
    Ok(Some(path))
}

/// Resolves and checks the granted paths. The forbidden list is checked on the written path and again on
/// its canonical target, so a link into a forbidden place is refused and the target is what gets bound.
///
/// # Errors
/// `ForbiddenPath` for a refused path, `Invalid` for a bad name or key.
fn resolve_paths(profile: &Profile, env: &Env) -> Result<ResolvedPaths, ProfileError> {
    let roots = forbidden_roots(env);
    let appearance = Protected::new(APPEARANCE.iter().map(|rel| env.home.join(rel)).collect());
    let mut resolved = ResolvedPaths {
        home: env.profile_home(&profile.id),
        paths: Vec::new(),
        skipped: Vec::new(),
    };
    let mut walks = Vec::new();
    for (key, mode) in &profile.paths {
        let Some(written) = resolve_key(key, env)? else {
            resolved.skipped.push(key.clone());
            continue;
        };
        let Some(written) = lexical(&written) else {
            return Err(ProfileError::new(
                Why::Invalid,
                Some(key),
                "a path may not contain ..",
            ));
        };
        if let Some(why) = forbidden(&written, env, &roots) {
            return Err(refuse(key, why));
        }
        let walk = Walk::of(&written);
        let target = walk
            .end
            .clone()
            .filter(|end| std::fs::symlink_metadata(end).is_ok_and(|m| !m.is_symlink()));
        walks.push((key, walk));
        let Some(target) = target else {
            resolved.skipped.push(key.clone());
            continue;
        };
        if let Some(why) = forbidden(&target, env, &roots) {
            return Err(refuse(key, why));
        }
        // Other boxes mount the appearance files: a writer could swap one for a link to a secret.
        if *mode == PathMode::Rw && (appearance.holds(&target) || appearance.is_under(&target)) {
            return Err(refuse(
                key,
                "an appearance folder is read-only for every box",
            ));
        }
        resolved.paths.push(ResolvedPath {
            key: key.clone(),
            path: target,
            mode: *mode,
        });
    }
    // The application can turn anything inside a folder it writes into a link: such a place must not
    // decide what the next launch mounts, nor hold the program an unprofiled launch runs.
    // A path that does not exist yet counts too: the application may be the one that creates it.
    let writable = writable(&resolved.home, &resolved.paths);
    for (key, walk) in walks {
        if walk.controlled(&writable) {
            return Err(refuse(key, "it is inside a folder this profile can write"));
        }
    }
    // Any word of the command may be the code that runs (`python3 /…/main.py`), and which one is cannot be
    // told: a word that only names data there is refused too.
    for word in &profile.exec {
        if paths_in(word).any(|p| Walk::of(Path::new(p)).controlled(&writable)) {
            return Err(ProfileError::new(
                Why::ForbiddenPath,
                Some("exec"),
                format!(
                    "the command names something inside a folder this profile can write: {word}"
                ),
            ));
        }
    }
    Ok(resolved)
}

fn is_shell_exec(exec: &[String]) -> bool {
    let program = exec
        .first()
        .map_or("", |p| p.rsplit('/').next().unwrap_or(p));
    ["sh", "bash", "dash", "zsh", "ksh", "fish"].contains(&program)
        && exec
            .iter()
            .skip(1)
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
}

/// Everything a profile must satisfy before a box is built from it.
///
/// # Errors
/// The first problem found: `FlatpakId`, `ShellExec`, `NotOffered`, `ForbiddenPath` or `Invalid`.
pub fn validate(profile: &Profile, env: &Env) -> Result<ResolvedPaths, ProfileError> {
    validate_with(profile, env, &Offered::default())
}

/// `validate` against the portals the running build offers.
///
/// # Errors
/// As `validate`.
pub fn validate_with(
    profile: &Profile,
    env: &Env,
    offered: &Offered,
) -> Result<ResolvedPaths, ProfileError> {
    check_shape(profile)?;
    if env.flatpak_ids.contains(&profile.id) {
        return Err(ProfileError::new(
            Why::FlatpakId,
            Some("id"),
            "the id is an installed Flatpak id",
        ));
    }
    if is_shell_exec(&profile.exec) {
        return Err(ProfileError::new(
            Why::ShellExec,
            Some("exec"),
            "exec runs a shell line",
        ));
    }
    check_appimage(profile, env)?;
    if let Some(portal) = profile
        .portals
        .iter()
        .find(|p| !offered.portals.contains(p))
    {
        return Err(ProfileError::new(
            Why::NotOffered,
            Some("allow"),
            format!("portal {portal:?} is not offered"),
        ));
    }
    for name in profile.own.iter().chain(&profile.talk) {
        if !bus_name_ok(name) {
            return Err(ProfileError::new(
                Why::Invalid,
                Some(name),
                "not a D-Bus name (a `*` only as the whole last segment)",
            ));
        }
        if bus_name_forbidden(name) {
            return Err(ProfileError::new(
                Why::Invalid,
                Some(name),
                "this bus name belongs to the system, not to a profile",
            ));
        }
    }
    if let Some(name) = profile.own.iter().find(|n| is_notice_server(n)) {
        return Err(ProfileError::new(
            Why::Invalid,
            Some(name),
            "this bus name belongs to the system, not to a profile",
        ));
    }
    resolve_paths(profile, env)
}

/// A program in Calisto's `AppImage` store runs only from a profile whose `[appimage]` names that store
/// directory, and an `[appimage]` profile runs only a program of its own current tree (F5-B 7.1).
fn check_appimage(profile: &Profile, env: &Env) -> Result<(), ProfileError> {
    let program = Path::new(&profile.exec[0]);
    let found = super::appimage_of_program(&env.data_home, program);
    let in_store = program.starts_with(super::appimage_store(&env.data_home));
    let refuse = |text: &str| Err(ProfileError::new(Why::Invalid, Some("exec"), text));
    match (&profile.appimage, found) {
        (Some(table), Some((name, _))) if table.name == name => Ok(()),
        (Some(_), _) => refuse("an [appimage] profile runs a program of its own AppImage tree"),
        (None, _) if in_store => {
            refuse("a program in Calisto's AppImage store needs a matching [appimage] table")
        }
        (None, _) => Ok(()),
    }
}

/// Matches a file name against the profile's name; the editor and the loader share it.
///
/// # Errors
/// `Invalid` when `<stem>.toml` is not `<name>.toml`.
pub fn matches_file_name(profile: &Profile, file: &Path) -> Result<(), ProfileError> {
    let ok = file.extension().and_then(|e| e.to_str()) == Some("toml")
        && file.file_stem().and_then(|s| s.to_str()) == Some(profile.name.as_str());
    if ok {
        Ok(())
    } else {
        Err(ProfileError::new(
            Why::Invalid,
            Some("name"),
            "name differs from the file name",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::file::{EXAMPLE, parse};
    use calisto_proto::PortalKey;

    struct Sandbox {
        root: PathBuf,
        env: Env,
    }

    impl Sandbox {
        fn new(tag: &str) -> Sandbox {
            let root =
                std::env::temp_dir().join(format!("calisto-validate-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let root = {
                std::fs::create_dir_all(&root).expect("root");
                std::fs::canonicalize(&root).expect("canonical root")
            };
            let home = root.join("home/me");
            std::fs::create_dir_all(&home).expect("home");
            let mut env = Env::new(&home, &root.join("run/user/1000"));
            env.user_dirs
                .insert("xdg-videos".to_owned(), home.join("Videos"));
            Sandbox { root, env }
        }

        fn dir(&self, rel: &str) -> PathBuf {
            let path = self.env.home.join(rel);
            std::fs::create_dir_all(&path).expect("dir");
            path
        }

        fn profile(paths: &[(&str, PathMode)]) -> Profile {
            let mut profile = parse(EXAMPLE).expect("example");
            profile.paths = paths.iter().map(|(k, m)| ((*k).to_owned(), *m)).collect();
            profile
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn why(profile: &Profile, env: &Env) -> Option<Why> {
        validate(profile, env).err().map(|e| e.why)
    }

    #[test]
    fn appimage_exec_only_with_matching_table() {
        use crate::profile::AppimageTable;
        let env = Env::new(Path::new("/home/u"), Path::new("/run/user/1000"));
        let tree = "/home/u/.local/share/calisto/appimages/obsidian/current/tree";
        let table = |name: &str| {
            Some(AppimageTable {
                name: name.into(),
                electron: false,
            })
        };
        let cases = [
            (format!("{tree}/AppRun"), table("obsidian"), true),
            (format!("{tree}/usr/bin/obsidian"), table("obsidian"), true),
            (format!("{tree}/AppRun"), table("krita"), false),
            (format!("{tree}/AppRun"), None, false),
            (
                "/home/u/.local/share/calisto/appimages/obsidian/v2/tree/AppRun".into(),
                None,
                false,
            ),
            (
                "/home/u/.local/share/calisto/appimages/obsidian/v2/tree/AppRun".into(),
                table("obsidian"),
                false,
            ),
            ("/usr/bin/mpv".into(), table("obsidian"), false),
            ("/usr/bin/mpv".into(), None, true),
        ];
        for (program, appimage, ok) in cases {
            let mut profile = parse(EXAMPLE).expect("example");
            profile.exec = vec![program.clone()];
            profile.appimage = appimage;
            let got = check_appimage(&profile, &env);
            assert_eq!(got.is_ok(), ok, "{program}: {got:?}");
            if let Err(error) = got {
                assert_eq!(error.key.as_deref(), Some("exec"));
            }
        }
    }

    #[test]
    fn forbidden_paths_table() {
        let sandbox = Sandbox::new("table");
        for rel in [".ssh", ".gnupg", ".config/calisto", ".local/share/keyrings"] {
            sandbox.dir(rel);
        }
        let home = sandbox.env.home.display().to_string();
        let parent = sandbox
            .env
            .home
            .parent()
            .expect("parent")
            .display()
            .to_string();
        let cases: Vec<String> = vec![
            "/".into(),
            "~".into(),
            home.clone(),
            parent,
            "~/.ssh".into(),
            "~/.ssh/x".into(),
            "~/.gnupg".into(),
            "~/.config".into(),
            "~/.config/calisto".into(),
            "~/.config/calisto/profiles".into(),
            "~/.local/share/keyrings".into(),
            "~/.local/share/applications".into(),
            "~/.config/autostart".into(),
            "~/.config/systemd/user".into(),
            "~/.bashrc".into(),
            "~/.zshrc".into(),
            "~/.local/state/calisto".into(),
            "/proc".into(),
            "/proc/self".into(),
            "/sys".into(),
            "/dev".into(),
            "/run".into(),
            "/run/user".into(),
            "/etc".into(),
            "/etc/ssh".into(),
            "/tmp".into(),
            "/tmp/.X11-unix".into(),
            "~/.local/bin".into(),
            sandbox.env.runtime_dir.display().to_string(),
        ];
        for key in cases {
            let profile = Sandbox::profile(&[(key.as_str(), PathMode::Ro)]);
            assert_eq!(
                why(&profile, &sandbox.env),
                Some(Why::ForbiddenPath),
                "{key}"
            );
        }
    }

    // F5-B 7.2: `.local/share/calisto` already covers the store, wherever `XDG_DATA_HOME` is.
    #[test]
    fn appimages_dir_is_forbidden_in_filesystems() {
        let mut sandbox = Sandbox::new("appimages");
        let moved = sandbox.root.join("datos");
        for data_home in [sandbox.env.data_home.clone(), moved] {
            sandbox.env.data_home = data_home.clone();
            let store = crate::profile::appimage_store(&data_home);
            std::fs::create_dir_all(store.join("krita/v1/tree")).expect("store");
            for path in [
                store.join("krita/v1/tree"),
                store.clone(),
                data_home.join("calisto"),
            ] {
                for mode in [PathMode::Ro, PathMode::Rw] {
                    let key = path.to_str().expect("utf8");
                    let profile = Sandbox::profile(&[(key, mode)]);
                    assert_eq!(
                        why(&profile, &sandbox.env),
                        Some(Why::ForbiddenPath),
                        "{key}"
                    );
                }
            }
        }
    }

    #[test]
    fn ordinary_paths_pass_and_missing_ones_are_skipped() {
        let sandbox = Sandbox::new("ok");
        let music = sandbox.dir("Música");
        let outside = sandbox.root.join("data");
        std::fs::create_dir_all(&outside).expect("outside");
        let profile = Sandbox::profile(&[
            ("~/Música", PathMode::Rw),
            ("xdg-videos", PathMode::Ro),
            ("~/nada", PathMode::Ro),
            (outside.to_str().expect("utf8"), PathMode::Ro),
        ]);
        let resolved = validate(&profile, &sandbox.env).expect("valid");
        let got: Vec<&Path> = resolved.paths.iter().map(|p| p.path.as_path()).collect();
        assert!(got.contains(&music.as_path()) && got.contains(&outside.as_path()));
        assert_eq!(got.len(), 2);
        assert_eq!(resolved.skipped, ["xdg-videos", "~/nada"]);
        assert!(resolved.home.ends_with("calisto/homes/org.calisto.run.mpv"));
    }

    #[test]
    fn a_symlink_to_home_is_refused() {
        let sandbox = Sandbox::new("link");
        let link = sandbox.root.join("innocent");
        std::os::unix::fs::symlink(&sandbox.env.home, &link).expect("symlink");
        let profile = Sandbox::profile(&[(link.to_str().expect("utf8"), PathMode::Rw)]);
        assert_eq!(why(&profile, &sandbox.env), Some(Why::ForbiddenPath));
    }

    #[test]
    fn a_symlink_into_a_secret_is_refused_and_a_good_link_is_bound_by_target() {
        let sandbox = Sandbox::new("link2");
        let ssh = sandbox.dir(".ssh");
        let to_ssh = sandbox.root.join("to-ssh");
        std::os::unix::fs::symlink(&ssh, &to_ssh).expect("symlink");
        let profile = Sandbox::profile(&[(to_ssh.to_str().expect("utf8"), PathMode::Ro)]);
        assert_eq!(why(&profile, &sandbox.env), Some(Why::ForbiddenPath));

        let real = sandbox.dir("Real");
        let link = sandbox.root.join("good");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let profile = Sandbox::profile(&[(link.to_str().expect("utf8"), PathMode::Ro)]);
        let resolved = validate(&profile, &sandbox.env).expect("valid");
        assert_eq!(resolved.paths[0].path, real);
    }

    #[test]
    fn a_forbidden_root_is_also_forbidden_where_its_link_points() {
        let sandbox = Sandbox::new("roots");
        let zsh = sandbox.dir("dotfiles/zsh");
        std::fs::write(zsh.join("zshrc"), "").expect("zshrc");
        std::os::unix::fs::symlink(zsh.join("zshrc"), sandbox.env.home.join(".zshrc"))
            .expect("symlink");
        let data = sandbox.root.join("cfg");
        std::fs::create_dir_all(&data).expect("cfg");
        std::os::unix::fs::symlink(&data, sandbox.env.home.join(".config")).expect("symlink");
        for key in ["~/dotfiles", "~/dotfiles/zsh", data.to_str().expect("utf8")] {
            let profile = Sandbox::profile(&[(key, PathMode::Rw)]);
            assert_eq!(
                why(&profile, &sandbox.env),
                Some(Why::ForbiddenPath),
                "{key}"
            );
        }
        // Without links in play the same folder is ordinary.
        let other = Sandbox::new("roots-plain");
        other.dir("dotfiles/zsh");
        let profile = Sandbox::profile(&[("~/dotfiles", PathMode::Rw)]);
        assert_eq!(why(&profile, &other.env), None);
    }

    #[test]
    fn what_a_writable_folder_holds_decides_no_mount_and_no_program() {
        let sandbox = Sandbox::new("nested");
        let downloads = sandbox.dir("Descargas");
        let games = sandbox.dir("Descargas/juegos");
        let photos = sandbox.dir("Fotos");
        let nested =
            |mode| Sandbox::profile(&[("~/Descargas", mode), ("~/Descargas/juegos", PathMode::Ro)]);
        assert_eq!(
            why(&nested(PathMode::Rw), &sandbox.env),
            Some(Why::ForbiddenPath)
        );
        assert_eq!(why(&nested(PathMode::Ro), &sandbox.env), None);

        // A link outside that passes through a link inside: the target alone looks harmless.
        std::os::unix::fs::symlink(&photos, downloads.join("hop")).expect("symlink");
        std::os::unix::fs::symlink(downloads.join("hop"), sandbox.env.home.join("album"))
            .expect("symlink");
        let hop = Sandbox::profile(&[("~/Descargas", PathMode::Rw), ("~/album", PathMode::Ro)]);
        assert_eq!(why(&hop, &sandbox.env), Some(Why::ForbiddenPath));

        let mut program = Sandbox::profile(&[("~/Descargas", PathMode::Rw)]);
        program.exec = vec![games.join("start").display().to_string()];
        assert_eq!(why(&program, &sandbox.env), Some(Why::ForbiddenPath));
        // `juegos` may become a link, and `..` then leaves another folder.
        program.exec = vec![games.join("../../bin/run").display().to_string()];
        assert_eq!(why(&program, &sandbox.env), Some(Why::ForbiddenPath));
        program.exec = vec![photos.join("../bin/run").display().to_string()];
        assert_eq!(why(&program, &sandbox.env), None);
        program.exec = vec!["/usr/bin/mpv".to_owned()];
        assert_eq!(why(&program, &sandbox.env), None);
    }

    /// `~/.zshrc` → `~/cfg/zshrc` → `~/store/zshrc`, and a link to a file that is not there yet.
    #[test]
    fn every_hop_to_a_forbidden_root_is_protected() {
        use std::os::unix::fs::symlink;
        let sandbox = Sandbox::new("hops");
        let home = sandbox.env.home.clone();
        let (cfg, store) = (sandbox.dir("cfg"), sandbox.dir("store"));
        sandbox.dir("dot");
        std::fs::write(store.join("zshrc"), "").expect("zshrc");
        symlink(store.join("zshrc"), cfg.join("zshrc")).expect("symlink");
        symlink(cfg.join("zshrc"), home.join(".zshrc")).expect("symlink");
        symlink("dot/profile", home.join(".profile")).expect("symlink");
        sandbox.dir("other");
        for (key, expected) in [
            ("~/cfg", Some(Why::ForbiddenPath)),
            ("~/store", Some(Why::ForbiddenPath)),
            ("~/dot", Some(Why::ForbiddenPath)),
            ("~/other", None),
        ] {
            let profile = Sandbox::profile(&[(key, PathMode::Rw)]);
            assert_eq!(why(&profile, &sandbox.env), expected, "{key}");
        }
    }

    /// `/home` → `/var/home` on some systems: a link above everything forbids nothing by itself.
    #[test]
    fn a_home_behind_a_link_still_grants_its_folders() {
        let sandbox = Sandbox::new("linked-home");
        sandbox.dir("Música");
        let link = sandbox.root.join("h");
        std::os::unix::fs::symlink(sandbox.root.join("home"), &link).expect("symlink");
        let mut env = Env::new(&link.join("me"), &sandbox.env.runtime_dir);
        env.user_dirs.clear();
        let profile = Sandbox::profile(&[("~/Música", PathMode::Rw)]);
        assert_eq!(why(&profile, &env), None);
        // Nor is a file named under that home a planted link.
        std::fs::create_dir_all(env.home.join(".ssh")).expect("ssh");
        let own = env.profile_home("org.calisto.run.x");
        let named = follow_argument(&env.home.join(".ssh/config"), &env, &own, &[]);
        assert!(named.is_some_and(|(_, trusted)| trusted));
        let profile = Sandbox::profile(&[("~", PathMode::Ro)]);
        assert_eq!(why(&profile, &env), Some(Why::ForbiddenPath));
    }

    #[test]
    fn code_the_command_names_and_paths_not_there_yet_are_checked() {
        let sandbox = Sandbox::new("words");
        let app = sandbox.dir("app");
        let main = app.join("main.py").display().to_string();
        for exec in [
            vec!["/usr/bin/python3".to_owned(), main.clone()],
            vec!["/usr/bin/run".to_owned(), format!("--script={main}")],
            vec!["/usr/bin/run".to_owned(), format!("--app=file://{main}")],
            vec!["/usr/bin/run".to_owned(), format!("-I{main}")],
            vec!["/usr/bin/java".to_owned(), format!("/usr/a.jar:{main}")],
        ] {
            let mut profile = Sandbox::profile(&[("~/app", PathMode::Rw)]);
            profile.exec.clone_from(&exec);
            assert_eq!(
                why(&profile, &sandbox.env),
                Some(Why::ForbiddenPath),
                "{exec:?}"
            );
            profile.paths.insert("~/app".to_owned(), PathMode::Ro);
            assert_eq!(why(&profile, &sandbox.env), None, "{exec:?}");
        }
        let missing = Sandbox::profile(&[("~/app", PathMode::Rw), ("~/app/sub", PathMode::Ro)]);
        assert_eq!(why(&missing, &sandbox.env), Some(Why::ForbiddenPath));
    }

    #[test]
    fn a_planted_link_is_not_a_trusted_argument() {
        use std::os::unix::fs::symlink;
        let sandbox = Sandbox::new("argument");
        let docs = sandbox.dir("Documentos");
        let ssh = sandbox.dir(".ssh");
        std::fs::write(ssh.join("id"), "").expect("id");
        let plain = sandbox.dir("Fotos").join("a.png");
        std::fs::write(&plain, "").expect("png");
        symlink(&plain, docs.join("planted")).expect("symlink");
        symlink(&plain, sandbox.env.home.join("mine")).expect("symlink");
        symlink(ssh.join("id"), sandbox.env.home.join("key")).expect("symlink");
        let granted = [ResolvedPath {
            key: "~/Documentos".to_owned(),
            path: docs.clone(),
            mode: PathMode::Rw,
        }];
        let own = sandbox.env.profile_home("org.calisto.run.x");
        let follow = |p: PathBuf| {
            follow_argument(&p, &sandbox.env, &own, &granted).expect("leads somewhere")
        };
        assert_eq!(follow(docs.join("planted")), (plain.clone(), false));
        assert_eq!(follow(sandbox.env.home.join("mine")), (plain.clone(), true));
        assert_eq!(follow(plain.clone()), (plain, true));
        assert!(!follow(sandbox.env.home.join("key")).1);
        // Named without a link, the file is the person's choice.
        assert!(follow(ssh.join("id")).1);
    }

    /// The application, running, swaps its document for a link while the person opens it.
    #[test]
    fn a_link_swapped_in_during_the_check_is_never_trusted() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let sandbox = Sandbox::new("race");
        let docs = sandbox.dir("Documentos");
        let secret = sandbox.env.home.join(".zshrc");
        std::fs::write(&secret, "").expect("secret");
        let notes = docs.join("notes.txt");
        std::fs::write(&notes, "").expect("notes");
        let granted = [ResolvedPath {
            key: "~/Documentos".to_owned(),
            path: docs.clone(),
            mode: PathMode::Rw,
        }];
        let own = sandbox.env.profile_home("org.calisto.run.x");
        let done = AtomicBool::new(false);
        let (mut linked, mut plain, mut trusted_links) = (0, 0, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let spare = docs.join("spare");
                while !done.load(Ordering::Relaxed) {
                    let _ = std::os::unix::fs::symlink(&secret, &spare);
                    let _ = std::fs::rename(&spare, &notes);
                    let _ = std::fs::write(&spare, "");
                    let _ = std::fs::rename(&spare, &notes);
                }
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while (linked < 200 || plain < 200) && std::time::Instant::now() < deadline {
                let (end, trusted) =
                    follow_argument(&notes, &sandbox.env, &own, &granted).expect("leads somewhere");
                if end == secret {
                    linked += 1;
                    trusted_links += u32::from(trusted);
                } else {
                    plain += 1;
                }
            }
            done.store(true, Ordering::Relaxed);
        });
        // Asserted here: a panic inside the scope would wait for the swapping thread for ever.
        assert_eq!(trusted_links, 0, "a swapped link was trusted");
        assert!(linked > 0 && plain > 0, "no race seen: {linked} {plain}");
    }

    #[test]
    fn past_the_links_the_kernel_follows_a_path_leads_nowhere() {
        let sandbox = Sandbox::new("chain");
        let ssh = sandbox.dir(".ssh/sub");
        let link = |i: usize| sandbox.env.home.join(format!("l{i}"));
        std::os::unix::fs::symlink(ssh.parent().expect("ssh"), link(0)).expect("symlink");
        for i in 1..=MAX_LINKS {
            std::os::unix::fs::symlink(link(i - 1), link(i)).expect("symlink");
        }
        let key = |i: usize| format!("~/l{i}/sub");
        let within = Sandbox::profile(&[(key(MAX_LINKS - 1).as_str(), PathMode::Ro)]);
        assert_eq!(why(&within, &sandbox.env), Some(Why::ForbiddenPath));
        let past = Sandbox::profile(&[(key(MAX_LINKS).as_str(), PathMode::Ro)]);
        let resolved = validate(&past, &sandbox.env).expect("valid");
        assert!(resolved.paths.is_empty() && resolved.skipped == [key(MAX_LINKS)]);
    }

    #[test]
    fn appearance_folders_are_never_writable() {
        let sandbox = Sandbox::new("look");
        sandbox.dir(".config/gtk-3.0");
        for (key, mode, expected) in [
            ("~/.config/gtk-3.0", PathMode::Rw, Some(Why::ForbiddenPath)),
            ("~/.config/gtk-3.0", PathMode::Ro, None),
        ] {
            let profile = Sandbox::profile(&[(key, mode)]);
            assert_eq!(why(&profile, &sandbox.env), expected, "{key} {mode:?}");
        }
    }

    #[test]
    fn dotdot_and_relative_keys_are_invalid() {
        let sandbox = Sandbox::new("dots");
        for key in ["~/a/../.ssh", "relative/dir", "xdg-bogus"] {
            let profile = Sandbox::profile(&[(key, PathMode::Ro)]);
            assert_eq!(why(&profile, &sandbox.env), Some(Why::Invalid), "{key}");
        }
    }

    #[test]
    fn id_equal_to_a_flatpak_id_is_refused() {
        let sandbox = Sandbox::new("flatpak");
        let mut env = sandbox.env.clone();
        env.flatpak_ids.insert("org.calisto.run.mpv".to_owned());
        let profile = Sandbox::profile(&[]);
        assert_eq!(why(&profile, &env), Some(Why::FlatpakId));
        assert!(validate(&profile, &sandbox.env).is_ok());
    }

    #[test]
    fn shell_exec_and_portals_and_bus_rules() {
        let sandbox = Sandbox::new("rules");
        let mut shell = Sandbox::profile(&[]);
        shell.exec = vec!["/bin/sh".into(), "-c".into(), "x".into()];
        assert_eq!(why(&shell, &sandbox.env), Some(Why::ShellExec));

        let narrow = Offered {
            portals: vec![PortalKey::FileChooser],
        };
        let two = Sandbox::profile(&[]);
        assert_eq!(
            validate_with(&two, &sandbox.env, &narrow)
                .err()
                .map(|e| e.why),
            Some(Why::NotOffered)
        );
        assert!(validate(&two, &sandbox.env).is_ok());

        for name in [
            "org.freedesktop.portal.Desktop",
            "org.freedesktop.portal",
            "org.freedesktop.Flatpak",
            "org.freedesktop.Flatpak.SessionHelper",
            "org.freedesktop.systemd1",
            "org.freedesktop.DBus",
            "org.freedesktop.*",
            "org.*",
            "org.freedesktop.portal.*",
        ] {
            let mut profile = Sandbox::profile(&[]);
            profile.talk = vec![name.to_owned()];
            assert_eq!(why(&profile, &sandbox.env), Some(Why::Invalid), "{name}");
        }
        for name in [
            "noperiod", ":1.5", "org..x", "org.1x", "org.*.x", "org.a b", "*",
        ] {
            let mut profile = Sandbox::profile(&[]);
            profile.own = vec![name.to_owned()];
            assert_eq!(why(&profile, &sandbox.env), Some(Why::Invalid), "{name}");
        }
        let mut server = Sandbox::profile(&[]);
        server.own = vec!["org.freedesktop.Notifications".to_owned()];
        assert_eq!(why(&server, &sandbox.env), Some(Why::Invalid));
        for name in [
            "org.mpris.MediaPlayer2.mpv",
            "org.kde.*",
            "org.freedesktop.Notifications",
        ] {
            let mut profile = Sandbox::profile(&[]);
            profile.own.clear();
            profile.talk = vec![name.to_owned()];
            assert!(validate(&profile, &sandbox.env).is_ok(), "{name}");
        }
    }

    #[test]
    fn user_dirs_parse() {
        let home = Path::new("/home/me");
        let text = "# comment\nXDG_VIDEOS_DIR=\"$HOME/Vídeos\"\nXDG_MUSIC_DIR=\"/data/music\"\n\
                    XDG_DESKTOP_DIR=\"$HOME/\"\nXDG_DOWNLOAD_DIR=\"relative\"\nXDG_OTHER_DIR=\"$HOME/x\"\n";
        let dirs = parse_user_dirs(text, home);
        assert_eq!(dirs.len(), 2);
        assert_eq!(dirs["xdg-videos"], Path::new("/home/me/Vídeos"));
        assert_eq!(dirs["xdg-music"], Path::new("/data/music"));
        assert!(parse_user_dirs(&"x".repeat(70_000), home).is_empty());
    }

    #[test]
    fn file_name_must_match() {
        let profile = parse(EXAMPLE).expect("example");
        assert!(matches_file_name(&profile, Path::new("/x/mpv.toml")).is_ok());
        assert!(matches_file_name(&profile, Path::new("/x/vlc.toml")).is_err());
    }
}
