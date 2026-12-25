//! Application profiles: the model, its strict TOML file, validation, the box shape, Exec and X11 rules. Pure: nothing here runs a program.

pub mod boxspec;
pub mod entry;
pub mod exec;
pub mod file;
pub mod find;
pub mod validate;
pub mod x11;

use std::fmt;

use calisto_proto::{PortalKey, ProfileValues};

pub use boxspec::{BoxSpec, box_spec, flatpak_info, proxy_rules};
pub use entry::{EntryError, hider, is_hider, menu_entry};
pub use exec::{ExecArg, ExecError, FieldCode, env_items, expand, parse_exec, starts_with};
pub use file::{Profile, load, parse, render};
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

/// The profile a new application gets (I2): no network, GPU or sound, own home, the file chooser and
/// notifications when offered, «Tu apariencia» on. The caller supplies the entry's `exec`.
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
        },
        paths: std::collections::BTreeMap::new(),
        portals: wanted
            .into_iter()
            .filter(|key| offered.portals.contains(key))
            .collect(),
        own: Vec::new(),
        talk: Vec::new(),
    }
}
