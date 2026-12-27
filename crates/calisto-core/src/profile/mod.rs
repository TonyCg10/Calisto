//! Application profiles: the model, its strict TOML file, validation, the box shape, Exec and X11 rules. Pure: nothing here runs a program.

pub mod boxspec;
pub mod chromium;
pub mod entry;
pub mod exec;
pub mod file;
pub mod find;
pub mod validate;
pub mod x11;

use std::fmt;

use calisto_proto::{PortalKey, ProfileValues};

pub use boxspec::{BoxSpec, box_spec, flatpak_info, proxy_rules};
pub use chromium::chromium_sign;
pub use entry::{EntryError, appimage_entry, hider, is_hider, menu_entry};
pub use exec::{ExecArg, ExecError, FieldCode, env_items, expand, parse_exec, starts_with};
pub use file::{AppimageTable, Profile, load, parse, render};
pub use find::folders;
pub use validate::{
    Env, ResolvedPath, ResolvedPaths, matches_file_name, parse_user_dirs, validate, validate_with,
};
pub use x11::{ElfProbe, probe, verdict, verdict_of_binary};

pub const MAX_PROFILE_BYTES: u64 = 64 * 1024;
pub const MAX_PATHS: usize = 256;
pub const MAX_BUS_NAMES: usize = 64;
pub const MAX_ENTRY_BYTES: u64 = 64 * 1024;
pub const MAX_FILE_ARGS: usize = 64;
pub const MAX_FILE_ARG_BYTES: usize = 4096;

/// Every id of a profile starts with this; the rest is the profile name.
pub const ID_PREFIX: &str = "org.calisto.run.";

/// The portals F5 offers, in the order the editor lists them.
pub const OFFERED_PORTALS: [PortalKey; 6] = [
    PortalKey::FileChooser,
    PortalKey::Camera,
    PortalKey::Screenshot,
    PortalKey::Screencast,
    PortalKey::Notifications,
    PortalKey::OpenUri,
];

/// What the running build offers; a smaller list than `OFFERED_PORTALS` hides a portal that failed its live check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    pub portals: Vec<PortalKey>,
}

impl Default for Offered {
    fn default() -> Self {
        Offered {
            portals: OFFERED_PORTALS.to_vec(),
        }
    }
}

/// What went wrong, in the words the protocol's refusals use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Bad syntax, a wrong value, a bound exceeded, or an inconsistent field.
    Invalid,
    ForbiddenPath,
    FlatpakId,
    NotOffered,
    ShellExec,
    X11Required,
}

/// Why a profile cannot be used; `line` and `key` are set when the text of the file says where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError {
    pub line: Option<u32>,
    pub key: Option<String>,
    pub text: String,
    pub why: Why,
}

impl ProfileError {
    pub(crate) fn new(why: Why, key: Option<&str>, text: impl Into<String>) -> Self {
        ProfileError {
            line: None,
            key: key.map(str::to_owned),
            text: text.into(),
            why,
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        if let Some(key) = &self.key {
            write!(f, "{key}: ")?;
        }
        f.write_str(&self.text)
    }
}

impl std::error::Error for ProfileError {}

/// The application id of profile `name`: `org.calisto.run.<name>` (P4).
#[must_use]
pub fn id_of(name: &str) -> String {
    format!("{ID_PREFIX}{name}")
}

/// The profile name an entry file gets: its stem, lowercase, every other character a dash.
#[must_use]
pub fn name_of_entry(entry: &str) -> Option<String> {
    let stem = entry.strip_suffix(".desktop")?;
    let mut name = String::new();
    for c in stem.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name: String = name.trim_matches('-').chars().take(63).collect();
    let name = name.trim_end_matches('-').to_owned();
    calisto_proto::is_valid_profile_name(&name).then_some(name)
}

/// The profile a new application gets (I2): no network, GPU or sound, own home, the file chooser and
/// notifications when offered, «Tu apariencia» on, and its own bus name when the entry is named after one
/// (a `GApplication` exits when it cannot own it). The caller supplies the entry's `exec`.
#[must_use]
pub fn default_profile(entry: &str, name: &str, exec: Vec<String>, offered: &Offered) -> Profile {
    let wanted = [PortalKey::FileChooser, PortalKey::Notifications];
    Profile {
        id: id_of(name),
        name: name.to_owned(),
        entry: entry.to_owned(),
        exec,
        values: ProfileValues {
            network: false,
            pulseaudio: false,
            dri: false,
            look: true,
            x11: false,
        },
        paths: std::collections::BTreeMap::new(),
        portals: wanted
            .into_iter()
            .filter(|key| offered.portals.contains(key))
            .collect(),
        own: validate::own_name_of(entry).into_iter().collect(),
        talk: Vec::new(),
        appimage: None,
    }
}

/// `$XDG_DATA_HOME/calisto/appimages`: Calisto's `AppImage` store (F5-B 6.4).
#[must_use]
pub fn appimage_store(data_home: &std::path::Path) -> std::path::PathBuf {
    data_home.join("calisto/appimages")
}

/// The extracted tree of the store's current version: `<store>/<name>/current/tree`.
#[must_use]
pub fn appimage_tree(data_home: &std::path::Path, name: &str) -> std::path::PathBuf {
    appimage_store(data_home).join(name).join("current/tree")
}

/// The store name and tree of a program in `<store>/<name>/current/tree/…`. A pure path test (nothing is
/// read): the panic path uses it without a profile. `.`, `..` and an empty rest give `None`.
#[must_use]
pub fn appimage_of_program(
    data_home: &std::path::Path,
    program: &std::path::Path,
) -> Option<(String, std::path::PathBuf)> {
    use std::path::Component;
    let rest = program.strip_prefix(appimage_store(data_home)).ok()?;
    let mut parts = rest.components();
    let name = match parts.next()? {
        Component::Normal(name) => name.to_str()?.to_owned(),
        _ => return None,
    };
    let ok = calisto_proto::is_valid_profile_name(&name)
        && parts.next()? == Component::Normal("current".as_ref())
        && parts.next()? == Component::Normal("tree".as_ref());
    let inside: Vec<Component<'_>> = parts.collect();
    (ok && !inside.is_empty() && inside.iter().all(|c| matches!(c, Component::Normal(_)))).then(
        || {
            let tree = appimage_tree(data_home, &name);
            (name, tree)
        },
    )
}

#[cfg(test)]
mod default_tests {
    use super::*;

    #[test]
    fn appimage_program_paths() {
        let data = std::path::Path::new("/home/u/.local/share");
        let tree = data.join("calisto/appimages/obsidian/current/tree");
        assert_eq!(
            appimage_of_program(data, &tree.join("AppRun")),
            Some(("obsidian".into(), tree.clone()))
        );
        assert!(appimage_of_program(data, &tree.join("usr/bin/x")).is_some());
        for bad in [
            "calisto/appimages/obsidian/current/tree",
            "calisto/appimages/obsidian/current/tree/../../x",
            "calisto/appimages/obsidian/v1/tree/AppRun",
            "calisto/appimages/Obsidian/current/tree/AppRun",
            "calisto/appimages/obsidian/pending.AppImage",
            "calisto/other/obsidian/current/tree/AppRun",
        ] {
            assert_eq!(appimage_of_program(data, &data.join(bad)), None, "{bad}");
        }
    }

    #[test]
    fn a_new_profile_owns_the_name_its_entry_carries() {
        for (entry, own) in [
            ("org.gnome.Nautilus.desktop", Some("org.gnome.Nautilus")),
            ("mpv.desktop", None),
            ("org.freedesktop.portal.X.desktop", None),
            ("org.freedesktop.secrets.desktop", None),
            ("1bad.name.desktop", None),
        ] {
            let name = name_of_entry(entry).expect("a name");
            let profile = default_profile(entry, &name, vec!["/x".into()], &Offered::default());
            let got: Vec<&str> = profile.own.iter().map(String::as_str).collect();
            assert_eq!(got, own.into_iter().collect::<Vec<_>>(), "{entry}");
        }
        assert_eq!(
            name_of_entry("org.gnome.Nautilus.desktop").as_deref(),
            Some("org-gnome-nautilus")
        );
    }
}
