//! The `profiles` and `profile_candidates` areas (protocol v8) and the words their actions share.

use serde::{Deserialize, Serialize};

use crate::{Area, Item};

/// Portals a profile may allow (kebab-case on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PortalKey {
    FileChooser,
    Camera,
    Screenshot,
    Screencast,
    Notifications,
    OpenUri,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMode {
    Ro,
    Rw,
}

/// The on/off values of a profile that `profile_set` changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKey {
    Network,
    Pulseaudio,
    Dri,
    Look,
    /// Protocol v11: windows through an X server of its own instead of Wayland.
    X11,
}

/// Policy of a `[bus]` name; `null` in `profile_bus` removes the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileBusPolicy {
    Own,
    Talk,
}

/// A profile name: `[a-z0-9][a-z0-9-]{0,62}`.
#[must_use]
pub fn is_valid_profile_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !bytes.is_empty()
        && bytes.len() <= 63
        && plain(bytes[0])
        && bytes.iter().all(|&b| plain(b) || b == b'-')
}

/// The switches of a profile; independent on/off grants, as Flatpak's, not a state.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProfileValues {
    pub network: bool,
    pub pulseaudio: bool,
    pub dri: bool,
    pub look: bool,
    /// Protocol v11; absent when off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub x11: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePathItem {
    pub path: String,
    pub mode: PathMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileBusItem {
    pub name: String,
    pub policy: ProfileBusPolicy,
}

/// Why the file cannot be used; `line` and `key` are `null` when the error has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileError {
    pub line: Option<u32>,
    pub key: Option<String>,
    pub text: String,
}

/// The last refused launch (`$XDG_STATE_HOME/calisto/run/<name>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastFailure {
    pub at: String,
    pub reason: String,
}

/// The launcher files: host paths of the menu entry and of the hiding entry, and whether the
/// person's own entry of the same name was replaced (`prior`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Launcher {
    pub menu: String,
    pub hides: String,
    pub prior: bool,
}

/// Key = profile name. When `error` is set the values may be empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileItem {
    pub key: String,
    pub id: String,
    pub name: String,
    pub entry: String,
    pub exec: Vec<String>,
    pub values: ProfileValues,
    pub paths: Vec<ProfilePathItem>,
    pub portals: Vec<PortalKey>,
    pub bus: Vec<ProfileBusItem>,
    /// Absolute path of the profile's own home.
    pub home: String,
    pub hand_edited: bool,
    pub error: Option<ProfileError>,
    /// Instances running now.
    pub running: u32,
    pub last_failure: Option<LastFailure>,
    pub launcher: Launcher,
    /// Types the hidden entry is bound to in `mimeapps.list`.
    pub mime: Vec<String>,
}

/// The explainable verdict that an entry needs X11: its profile gets an X server of its own (v11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X11Rule {
    /// The entry's `Exec` forces X11; the text is the matching word (`GDK_BACKEND=x11`, ...).
    ExecForces(String),
    /// The binary names `libX11` and no Wayland-capable toolkit.
    LoadsX11Only,
}

/// Key = desktop entry file name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateItem {
    pub key: String,
    pub entry: String,
    pub name: String,
    pub icon: Option<String>,
    pub exec: Vec<String>,
    pub x11: Option<X11Rule>,
    pub shell_exec: bool,
    /// The person already has an entry of this name in `~/.local/share/applications`.
    pub own_entry: bool,
    /// What shows that it carries Chromium (a path or a library): it will probably exit in the box. A
    /// warning, never a refusal; absent when nothing was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chromium: Option<String>,
}

/// One folder found by `profile_find`, with the rule that matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundFolder {
    pub path: String,
    pub why: String,
}

impl Item for ProfileItem {
    const AREA: Area = Area::Profiles;
    fn key(&self) -> &str {
        &self.key
    }
}

impl Item for CandidateItem {
    const AREA: Area = Area::ProfileCandidates;
    fn key(&self) -> &str {
        &self.key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_pattern() {
        for ok in ["a", "0", "mpv", "a-b-c", &"a".repeat(63)] {
            assert!(is_valid_profile_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "A",
            "a_b",
            "a.b",
            "é",
            "a/b",
            "a b",
            &"a".repeat(64),
        ] {
            assert!(!is_valid_profile_name(bad), "{bad}");
        }
    }
}
