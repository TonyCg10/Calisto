//! Profile validation: forbidden paths (symlinks resolved once), bus names, portals, Flatpak ids.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use calisto_proto::PathMode;

use super::file::check_shape;
use super::{Offered, Profile, ProfileError, Why};

const MAX_USER_DIRS_BYTES: usize = 64 * 1024;
const MAX_BUS_NAME_BYTES: usize = 255;

/// Names under these never go through the proxy, nor does a wildcard that would reach them.
const FORBIDDEN_BUS: [&str; 5] = [
    "org.freedesktop.portal",
    "org.freedesktop.Flatpak",
    "org.freedesktop.systemd1",
    "org.freedesktop.DBus",
    "org.freedesktop.impl.portal",
];

/// System trees a profile never gets, whole.
const FORBIDDEN_SYSTEM: [&str; 5] = ["/proc", "/sys", "/dev", "/run", "/etc"];

/// Under `$HOME`: secrets, Calisto's own files, launchers and the shell's start-up files.
const FORBIDDEN_HOME: [&str; 21] = [
    ".ssh",
    ".gnupg",
    ".local/share/keyrings",
    ".local/share/calisto",
    ".config/calisto",
    ".local/state/calisto",
    ".local/share/applications",
    ".config/autostart",
    ".config/systemd",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".config/fish/config.fish",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".config/fish/conf.d",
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

/// The forbidden roots for `home`: a path is refused when it is inside one, or is an ancestor of one.
fn forbidden_roots(env: &Env, home: &Path) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = FORBIDDEN_SYSTEM.iter().map(PathBuf::from).collect();
    roots.push(env.runtime_dir.clone());
    roots.push(home.to_owned());
    for rel in &FORBIDDEN_HOME {
        roots.push(home.join(rel));
    }
    for dir in [&env.config_home, &env.state_home, &env.data_home] {
        roots.push(dir.join("calisto"));
    }
    roots.push(env.data_home.join("keyrings"));
    roots.push(env.data_home.join("applications"));
    roots.push(env.config_home.join("autostart"));
    roots.push(env.config_home.join("systemd"));
    roots
}

/// The reason `path` may not be granted, if any. The home itself is a root only as an ancestor rule:
/// everything inside it is allowed unless a deeper root says no.
fn forbidden(path: &Path, env: &Env) -> Option<&'static str> {
    let canonical_home = std::fs::canonicalize(&env.home).ok();
    let homes = std::iter::once(env.home.clone()).chain(canonical_home);
    for home in homes {
        if path == Path::new("/") {
            return Some("the whole filesystem");
        }
        for root in forbidden_roots(env, &home) {
            let is_home = root == home;
            if path.starts_with(&root) && !is_home {
                return Some("a path the box never gets");
            }
            if root.starts_with(path) {
                return Some(if is_home {
                    "the home directory or one of its parents"
                } else {
                    "a folder that holds a path the box never gets"
                });
            }
        }
    }
    None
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
    let mut resolved = ResolvedPaths {
        home: env.profile_home(&profile.id),
        paths: Vec::new(),
        skipped: Vec::new(),
    };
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
        if let Some(why) = forbidden(&written, env) {
            return Err(refuse(key, why));
        }
        let Ok(target) = std::fs::canonicalize(&written) else {
            resolved.skipped.push(key.clone());
            continue;
        };
        if let Some(why) = forbidden(&target, env) {
            return Err(refuse(key, why));
        }
        resolved.paths.push(ResolvedPath {
            key: key.clone(),
            path: target,
            mode: *mode,
        });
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
    resolve_paths(profile, env)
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
