//! The profile file: model, strict TOML parse and stable render (`format = 1`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use calisto_proto::{PathMode, PortalKey, ProfileValues, is_valid_profile_name};
use serde::Deserialize;

use super::{ID_PREFIX, MAX_BUS_NAMES, MAX_PATHS, MAX_PROFILE_BYTES, ProfileError, Why};
use crate::fsutil::read_capped;

const MAX_EXEC_ARGS: usize = 64;
const MAX_ARG_BYTES: usize = 4096;
const MAX_ENTRY_NAME: usize = 255;

/// One application's profile, as the file holds it. `wayland = true` is not a field: it is the only value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// `org.calisto.run.<name>`.
    pub id: String,
    pub name: String,
    /// Desktop entry file name, `mpv.desktop`.
    pub entry: String,
    /// Absolute program first; never a shell.
    pub exec: Vec<String>,
    pub values: ProfileValues,
    /// `[filesystems]`: `xdg-*`, `~/…` or absolute path to mode. Sorted, so a render is stable.
    pub paths: BTreeMap<String, PathMode>,
    /// `[portals] allow`, in file order.
    pub portals: Vec<PortalKey>,
    /// `[bus] own`.
    pub own: Vec<String>,
    /// `[bus] talk`.
    pub talk: Vec<String>,
    /// `[appimage]`: the program lives in Calisto's `AppImage` store (F5-B 7.1).
    pub appimage: Option<AppimageTable>,
}

/// `[appimage]` of a profile Calisto made for an `AppImage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppimageTable {
    /// The store directory `$XDG_DATA_HOME/calisto/appimages/<name>`.
    pub name: String,
    /// Chromium inside: `--no-sandbox --ozone-platform=…` go after the program, in the box only.
    pub electron: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    format: u32,
    id: String,
    name: String,
    entry: String,
    exec: Vec<String>,
    #[serde(default)]
    shared: RawShared,
    #[serde(default)]
    sockets: RawSockets,
    #[serde(default)]
    devices: RawDevices,
    #[serde(default)]
    filesystems: BTreeMap<String, PathMode>,
    #[serde(default)]
    appearance: RawAppearance,
    #[serde(default)]
    portals: RawPortals,
    #[serde(default)]
    bus: RawBus,
    appimage: Option<RawAppimage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAppimage {
    name: String,
    #[serde(default)]
    electron: bool,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawShared {
    network: bool,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSockets {
    wayland: bool,
    pulseaudio: bool,
    x11: bool,
}

impl Default for RawSockets {
    fn default() -> Self {
        RawSockets {
            wayland: true,
            pulseaudio: false,
            x11: false,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawDevices {
    dri: bool,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawAppearance {
    look: bool,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawPortals {
    allow: Vec<PortalKey>,
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct RawBus {
    own: Vec<String>,
    talk: Vec<String>,
}

/// 1-based line of the first line that starts the key `key` (bare or quoted) before an `=`.
fn locate(text: &str, key: &str) -> Option<u32> {
    let quoted = format!("\"{key}\"");
    text.lines()
        .position(|line| {
            let line = line.trim_start();
            [key, quoted.as_str()].iter().any(|k| {
                line.strip_prefix(k)
                    .is_some_and(|rest| rest.trim_start().starts_with('='))
            })
        })
        .and_then(|index| u32::try_from(index + 1).ok())
}

fn at(mut error: ProfileError, text: &str) -> ProfileError {
    if error.line.is_none() {
        error.line = error.key.as_deref().and_then(|key| locate(text, key));
    }
    error
}

fn toml_error(text: &str, error: &toml::de::Error) -> ProfileError {
    let start = error.span().map_or(0, |span| span.start.min(text.len()));
    let line_index = text
        .get(..start)
        .map_or(0, |before| before.matches('\n').count());
    let key = text.lines().nth(line_index).and_then(|line| {
        let line = line.trim();
        if line.starts_with('[') {
            Some(line.trim_matches(['[', ']']).to_owned())
        } else {
            line.split_once('=')
                .map(|(key, _)| key.trim().trim_matches('"').to_owned())
        }
    });
    ProfileError {
        line: u32::try_from(line_index + 1).ok(),
        key,
        text: error.message().to_owned(),
        why: Why::Invalid,
    }
}

/// Reads one profile.
///
/// # Errors
/// The file is over 64 KiB, is not TOML of this schema (unknown key, wrong type, `format` other than 1,
/// `wayland = false`), or breaks a bound or the name rules.
pub fn parse(text: &str) -> Result<Profile, ProfileError> {
    if text.len() as u64 > MAX_PROFILE_BYTES {
        return Err(ProfileError::new(
            Why::Invalid,
            None,
            "profile file over 64 KiB",
        ));
    }
    let raw: Raw = toml::from_str(text).map_err(|error| toml_error(text, &error))?;
    if raw.format != 1 {
        return Err(at(
            ProfileError::new(Why::Invalid, Some("format"), "format must be 1"),
            text,
        ));
    }
    if !raw.sockets.wayland {
        return Err(at(
            ProfileError::new(Why::Invalid, Some("wayland"), "wayland must be true"),
            text,
        ));
    }
    let profile = Profile {
        id: raw.id,
        name: raw.name,
        entry: raw.entry,
        exec: raw.exec,
        values: ProfileValues {
            network: raw.shared.network,
            pulseaudio: raw.sockets.pulseaudio,
            dri: raw.devices.dri,
            look: raw.appearance.look,
            x11: raw.sockets.x11,
        },
        paths: raw.filesystems,
        portals: raw.portals.allow,
        own: raw.bus.own,
        talk: raw.bus.talk,
        appimage: raw.appimage.map(|a| AppimageTable {
            name: a.name,
            electron: a.electron,
        }),
    };
    check_shape(&profile).map_err(|error| at(error, text))?;
    Ok(profile)
}

/// Reads `<dir>/<name>.toml` bounded, and checks the file name is the profile's name.
///
/// # Errors
/// The file cannot be read, is not UTF-8, does not parse, or its name differs from the file name.
pub fn load(path: &Path) -> Result<Profile, ProfileError> {
    let invalid = |text: String| ProfileError::new(Why::Invalid, None, text);
    let bytes = read_capped(path, MAX_PROFILE_BYTES)
        .map_err(|error| invalid(format!("cannot read the profile: {error}")))?;
    let text = String::from_utf8(bytes).map_err(|_| invalid("profile is not UTF-8".to_owned()))?;
    let profile = parse(&text)?;
    super::validate::matches_file_name(&profile, path).map_err(|error| at(error, &text))?;
    Ok(profile)
}

fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// Name, id, entry, exec, counts and duplicates: what a profile must satisfy before any path or bus rule.
pub(crate) fn check_shape(profile: &Profile) -> Result<(), ProfileError> {
    let bad = |key: &str, text: &str| Err(ProfileError::new(Why::Invalid, Some(key), text));
    if !is_valid_profile_name(&profile.name) {
        return bad("name", "name must match [a-z0-9][a-z0-9-]{0,62}");
    }
    if profile.id != format!("{ID_PREFIX}{}", profile.name) {
        return bad("id", "id must be org.calisto.run.<name>");
    }
    let entry = &profile.entry;
    if !std::path::Path::new(entry)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("desktop"))
        || entry.contains('/')
        || entry.len() > MAX_ENTRY_NAME
        || has_control(entry)
    {
        return bad("entry", "entry must be a desktop entry file name");
    }
    let exec = &profile.exec;
    if exec.is_empty()
        || exec.len() > MAX_EXEC_ARGS
        || exec
            .iter()
            .any(|a| a.len() > MAX_ARG_BYTES || a.contains('\0'))
        || !exec[0].starts_with('/')
    {
        return bad(
            "exec",
            "exec must start with an absolute program (at most 64 items)",
        );
    }
    if profile.paths.len() > MAX_PATHS {
        return bad("filesystems", "more than 256 paths");
    }
    if profile
        .paths
        .keys()
        .any(|k| k.is_empty() || k.len() > MAX_ARG_BYTES || has_control(k))
    {
        return bad(
            "filesystems",
            "a path is empty, too long or has a control character",
        );
    }
    if profile.own.len() + profile.talk.len() > MAX_BUS_NAMES {
        return bad("bus", "more than 64 bus names");
    }
    let mut seen = std::collections::BTreeSet::new();
    if !profile
        .own
        .iter()
        .chain(&profile.talk)
        .all(|n| seen.insert(n))
    {
        return bad("bus", "a bus name is listed twice");
    }
    let mut portals = std::collections::BTreeSet::new();
    if !profile.portals.iter().all(|p| portals.insert(*p)) {
        return bad("portals", "a portal is listed twice");
    }
    if profile
        .appimage
        .as_ref()
        .is_some_and(|a| !is_valid_profile_name(&a.name))
    {
        return bad(
            "appimage",
            "appimage name must match [a-z0-9][a-z0-9-]{0,62}",
        );
    }
    Ok(())
}

fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list<T>(items: &[T], text: impl Fn(&T) -> String) -> String {
    let inner: Vec<String> = items.iter().map(text).collect();
    format!("[{}]", inner.join(", "))
}

fn portal_word(key: PortalKey) -> &'static str {
    match key {
        PortalKey::FileChooser => "file-chooser",
        PortalKey::Camera => "camera",
        PortalKey::Screenshot => "screenshot",
        PortalKey::Screencast => "screencast",
        PortalKey::Notifications => "notifications",
        PortalKey::OpenUri => "open-uri",
    }
}

/// The text of a profile: fixed key order, a blank line between sections, `[filesystems]` sorted by key.
/// `parse(&render(p))` is `p`, and `render(&parse(t))` is `t` for a `t` that `render` wrote.
#[must_use]
pub fn render(profile: &Profile) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "format = 1");
    let _ = writeln!(out, "id = {}", quote(&profile.id));
    let _ = writeln!(out, "name = {}", quote(&profile.name));
    let _ = writeln!(out, "entry = {}", quote(&profile.entry));
    let _ = writeln!(out, "exec = {}", list(&profile.exec, |a| quote(a)));
    let values = &profile.values;
    let _ = write!(out, "\n[shared]\nnetwork = {}\n", values.network);
    let _ = write!(
        out,
        "\n[sockets]\nwayland = true\npulseaudio = {}\n",
        values.pulseaudio
    );
    // Only when on: a Calisto before 0.12 refuses the key, and with it the profile.
    if values.x11 {
        let _ = writeln!(out, "x11 = true");
    }
    let _ = write!(out, "\n[devices]\ndri = {}\n", values.dri);
    let _ = writeln!(out, "\n[filesystems]");
    for (path, mode) in &profile.paths {
        let word = match mode {
            PathMode::Ro => "ro",
            PathMode::Rw => "rw",
        };
        let _ = writeln!(out, "{} = {}", quote(path), quote(word));
    }
    let _ = write!(out, "\n[appearance]\nlook = {}\n", values.look);
    let _ = write!(
        out,
        "\n[portals]\nallow = {}\n",
        list(&profile.portals, |p| quote(portal_word(*p)))
    );
    let _ = write!(
        out,
        "\n[bus]\nown = {}\ntalk = {}\n",
        list(&profile.own, |n| quote(n)),
        list(&profile.talk, |n| quote(n))
    );
    if let Some(appimage) = &profile.appimage {
        let _ = write!(
            out,
            "\n[appimage]\nname = {}\nelectron = {}\n",
            quote(&appimage.name),
            appimage.electron
        );
    }
    out
}

#[cfg(test)]
pub(crate) const EXAMPLE: &str = r#"format = 1
id = "org.calisto.run.mpv"
name = "mpv"
entry = "mpv.desktop"
exec = ["/usr/bin/mpv", "--player-operation-mode=pseudo-gui", "--"]

[shared]
network = false

[sockets]
wayland = true
pulseaudio = true

[devices]
dri = true

[filesystems]
"xdg-videos" = "ro"
"~/Música" = "rw"

[appearance]
look = true

[portals]
allow = ["file-chooser", "notifications"]

[bus]
own = ["org.mpris.MediaPlayer2.mpv"]
talk = []
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_parse_round_trip_is_identical() {
        let profile = parse(EXAMPLE).expect("example parses");
        assert_eq!(render(&profile), EXAMPLE);
        assert_eq!(parse(&render(&profile)), Ok(profile));
    }

    #[test]
    fn x11_is_written_only_when_on() {
        assert!(!EXAMPLE.contains("x11"));
        let mut profile = parse(EXAMPLE).expect("example parses");
        profile.values.x11 = true;
        let text = render(&profile);
        assert_eq!(
            text,
            with("pulseaudio = true\n", "pulseaudio = true\nx11 = true\n")
        );
        assert_eq!(parse(&text), Ok(profile));
    }

    #[test]
    fn example_values() {
        let profile = parse(EXAMPLE).expect("example parses");
        assert_eq!(profile.id, "org.calisto.run.mpv");
        assert!(profile.values.pulseaudio && profile.values.dri && profile.values.look);
        assert!(!profile.values.network);
        assert_eq!(profile.paths["xdg-videos"], PathMode::Ro);
        assert_eq!(
            profile.portals,
            vec![PortalKey::FileChooser, PortalKey::Notifications]
        );
    }

    fn with(from: &str, to: &str) -> String {
        EXAMPLE.replacen(from, to, 1)
    }

    #[test]
    fn strict_schema_refuses() {
        let cases = [
            (with("[shared]\n", "[shared]\nextra = 1\n"), "extra"),
            (with("network = false", "network = \"no\""), "network"),
            (with("format = 1", "format = 2"), "format"),
            (with("wayland = true", "wayland = false"), "wayland"),
            (with("name = \"mpv\"", "name = \"Mpv\""), "name"),
            (with("org.calisto.run.mpv", "org.calisto.run.vlc"), "id"),
            (
                with("entry = \"mpv.desktop\"", "entry = \"a/b.desktop\""),
                "entry",
            ),
            (with("\"/usr/bin/mpv\"", "\"mpv\""), "exec"),
            (with("\"ro\"", "\"rx\""), "xdg-videos"),
            (with("\"notifications\"", "\"file-chooser\""), "portals"),
            (with("\"file-chooser\"", "\"x11\""), "allow"),
        ];
        for (text, key) in cases {
            let error = parse(&text).expect_err(&text);
            assert_eq!(error.why, Why::Invalid, "{text}");
            assert_eq!(error.key.as_deref(), Some(key), "{text}: {error}");
        }
    }

    #[test]
    fn error_carries_line_and_key() {
        let error = parse(&with("format = 1", "format = 2")).expect_err("format");
        assert_eq!(
            (error.line, error.key.as_deref()),
            (Some(1), Some("format"))
        );
        let error = parse(&with("dri = true", "dri = 3")).expect_err("type");
        assert_eq!((error.line, error.key.as_deref()), (Some(15), Some("dri")));
    }

    #[test]
    fn missing_required_key_is_refused() {
        let text = EXAMPLE.replace("entry = \"mpv.desktop\"\n", "");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn bounds_are_enforced() {
        let big = format!("{EXAMPLE}# {}\n", "x".repeat(70 * 1024));
        assert!(
            parse(&big)
                .expect_err("over 64 KiB")
                .text
                .contains("64 KiB")
        );

        let mut profile = parse(EXAMPLE).expect("example");
        for n in 0..=MAX_PATHS {
            profile.paths.insert(format!("/data/{n}"), PathMode::Ro);
        }
        assert!(parse(&render(&profile)).is_err());

        let mut profile = parse(EXAMPLE).expect("example");
        profile.own = (0..=MAX_BUS_NAMES).map(|n| format!("org.x.n{n}")).collect();
        assert!(parse(&render(&profile)).is_err());
    }

    #[test]
    fn quoting_survives_a_round_trip() {
        let mut profile = parse(EXAMPLE).expect("example");
        profile
            .exec
            .push("a \"quoted\" \\ tab\tüñí\u{1}".to_owned());
        assert_eq!(parse(&render(&profile)), Ok(profile));
    }

    #[test]
    fn appimage_table_round_trip_and_unknown_key_refused() {
        let text = format!("{EXAMPLE}\n[appimage]\nname = \"mpv\"\nelectron = true\n");
        let profile = parse(&text).expect("appimage profile parses");
        assert_eq!(
            profile.appimage,
            Some(AppimageTable {
                name: "mpv".into(),
                electron: true
            })
        );
        assert_eq!(render(&profile), text);
        assert_eq!(parse(EXAMPLE).expect("example").appimage, None);
        for (bad, key) in [
            (
                text.replace("electron = true", "electron = true\nextra = 1"),
                "extra",
            ),
            (
                text.replace("name = \"mpv\"\nelectron", "electron"),
                "appimage",
            ),
            (
                text.replace("\"mpv\"\nelectron", "\"Mpv\"\nelectron"),
                "appimage",
            ),
        ] {
            let error = parse(&bad).expect_err(&bad);
            assert_eq!(error.key.as_deref(), Some(key), "{bad}: {error}");
        }
    }

    #[test]
    fn load_checks_the_file_name() {
        let dir = std::env::temp_dir().join(format!("calisto-profile-load-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(dir.join("mpv.toml"), EXAMPLE).expect("write");
        std::fs::write(dir.join("other.toml"), EXAMPLE).expect("write");
        assert!(load(&dir.join("mpv.toml")).is_ok());
        assert_eq!(
            load(&dir.join("other.toml"))
                .expect_err("name")
                .key
                .as_deref(),
            Some("name")
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
