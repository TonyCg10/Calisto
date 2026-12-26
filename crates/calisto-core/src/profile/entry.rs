//! Launcher entries: the menu entry that runs `calisto-run`, and the entry that hides the original (I3).

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use calisto_proto::is_valid_profile_name;

use super::exec::{ExecArg, ExecError, parse_exec};
use super::{ID_PREFIX, MAX_ENTRY_BYTES};

const MAX_VALUE_BYTES: usize = 4096;
const GROUP: &str = "[Desktop Entry]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    TooLarge,
    InvalidName,
    NoName,
    NoExec,
    Exec(ExecError),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryError::TooLarge => f.write_str("the desktop entry is over 64 KiB"),
            EntryError::InvalidName => f.write_str("not a profile name"),
            EntryError::NoName => f.write_str("the desktop entry has no Name"),
            EntryError::NoExec => f.write_str("the desktop entry has no Exec"),
            EntryError::Exec(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for EntryError {}

/// The `[Desktop Entry]` pairs, the first of each key; other groups are ignored.
fn main_group(text: &str) -> BTreeMap<&str, &str> {
    let mut out = BTreeMap::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == GROUP;
        } else if inside
            && !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
        {
            out.entry(key.trim()).or_insert_with(|| value.trim());
        }
    }
    out
}

fn locale_key(key: &str) -> bool {
    key.strip_prefix("Name[")
        .and_then(|rest| rest.strip_suffix(']'))
        .is_some_and(|locale| {
            !locale.is_empty()
                && locale.len() <= 32
                && locale
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'.' | b'-'))
        })
}

fn copied(key: &str) -> bool {
    matches!(key, "Name" | "Icon" | "MimeType" | "Categories") || locale_key(key)
}

/// The desktop-file layer over an `Exec` value: `\` is written `\\`.
fn escape_value(text: &str) -> String {
    text.replace('\\', "\\\\")
}

fn quote_arg(arg: &str) -> String {
    let arg = arg.replace('%', "%%");
    let plain = !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c.is_control() || " \t\n\"'\\><~|&;$*?#()`".contains(c));
    if plain {
        return arg;
    }
    let mut out = String::from("\"");
    for c in arg.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The profile's menu entry from the system entry: `Name` (and its translations), `Icon`, `MimeType` and
/// `Categories` copied, `Actions` groups dropped, `Exec=calisto-run <name> -- <exec> <field code>`
/// (the field code is the first one the system entry's `Exec` has) and `X-Calisto-Profile=<name>`.
/// `no_display` copies `NoDisplay=true` from an own entry that hid the application.
///
/// # Errors
/// The entry is over 64 KiB, has no `Name` or `Exec`, or its `Exec` does not parse.
pub fn menu_entry(
    system: &str,
    name: &str,
    id: &str,
    exec: &[String],
    no_display: bool,
) -> Result<String, EntryError> {
    if system.len() as u64 > MAX_ENTRY_BYTES {
        return Err(EntryError::TooLarge);
    }
    if !is_valid_profile_name(name) {
        return Err(EntryError::InvalidName);
    }
    let pairs = main_group(system);
    let old_exec = pairs.get("Exec").ok_or(EntryError::NoExec)?;
    let field = parse_exec(old_exec)
        .map_err(EntryError::Exec)?
        .into_iter()
        .find_map(|arg| match arg {
            ExecArg::Field(code) => Some(code),
            _ => None,
        });
    if !pairs.contains_key("Name") {
        return Err(EntryError::NoName);
    }
    let mut out = format!("[Desktop Entry]\n# Calisto profile {id}\nType=Application\n");
    for (key, value) in &pairs {
        if copied(key) && value.len() <= MAX_VALUE_BYTES && !value.chars().any(char::is_control) {
            let _ = writeln!(out, "{key}={value}");
        }
    }
    let mut command = format!("calisto-run {name} --");
    for arg in exec {
        command.push(' ');
        command.push_str(&quote_arg(arg));
    }
    if let Some(code) = field {
        command.push(' ');
        command.push_str(code.word());
    }
    let _ = writeln!(out, "Exec={}", escape_value(&command));
    let _ = writeln!(out, "X-Calisto-Profile={name}");
    if no_display {
        out.push_str("NoDisplay=true\n");
    }
    Ok(out)
}

/// The menu entry of an `AppImage`'s profile (F5-B 7.1): [`menu_entry`] from the image's own entry, plus its
/// `Comment`, `Icon=` the absolute path of the stored icon (none without one) and
/// `X-Calisto-AppImage=<store name>`. There is no system entry, so nothing is hidden.
///
/// # Errors
/// As [`menu_entry`]; `InvalidName` for a profile without `[appimage]` or an icon path that is not plain text.
pub fn appimage_entry(
    image_entry: &str,
    profile: &super::Profile,
    icon: Option<&std::path::Path>,
) -> Result<String, EntryError> {
    let table = profile.appimage.as_ref().ok_or(EntryError::InvalidName)?;
    let icon = match icon {
        Some(path) => Some(
            path.to_str()
                .filter(|p| p.starts_with('/') && !p.chars().any(char::is_control))
                .ok_or(EntryError::InvalidName)?,
        ),
        None => None,
    };
    let base = menu_entry(
        image_entry,
        &profile.name,
        &profile.id,
        &profile.exec,
        false,
    )?;
    let comment = main_group(image_entry)
        .get("Comment")
        .filter(|c| c.len() <= MAX_VALUE_BYTES && !c.chars().any(char::is_control))
        .map(|c| (*c).to_owned());
    let mut out = String::new();
    for line in base.lines() {
        if line.starts_with("Icon=") {
            continue;
        }
        if let Some(types) = line.strip_prefix("MimeType=") {
            // An image does not become the web's handler: links would reach it before the browser.
            let kept: Vec<&str> = types
                .split(';')
                .filter(|t| {
                    !t.is_empty()
                        && !t.eq_ignore_ascii_case("x-scheme-handler/http")
                        && !t.eq_ignore_ascii_case("x-scheme-handler/https")
                })
                .collect();
            if !kept.is_empty() {
                let _ = writeln!(out, "MimeType={};", kept.join(";"));
            }
            continue;
        }
        if line.starts_with("Exec=") {
            if let Some(comment) = &comment {
                let _ = writeln!(out, "Comment={comment}");
            }
            if let Some(icon) = icon {
                let _ = writeln!(out, "Icon={icon}");
            }
        }
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out, "X-Calisto-AppImage={}", table.name);
    Ok(out)
}

/// The entry that takes the original's place in `~/.local/share/applications` and hides it.
#[must_use]
pub fn hider(id: &str) -> String {
    format!("[Desktop Entry]\nType=Application\nHidden=true\nX-Calisto-Hides={id}\n")
}

/// The id a hiding entry names; `None` for any other file, or when the id is not a profile id.
#[must_use]
pub fn is_hider(text: &str) -> Option<String> {
    if text.len() as u64 > MAX_ENTRY_BYTES {
        return None;
    }
    let pairs = main_group(text);
    let id = pairs.get("X-Calisto-Hides")?;
    let name = id.strip_prefix(ID_PREFIX)?;
    (pairs.get("Hidden") == Some(&"true") && is_valid_profile_name(name)).then(|| (*id).to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = "# a comment\n[Desktop Entry]\nType=Application\nName=mpv Media Player\n\
Name[de]=mpv Medienspieler\nName[es]=Reproductor mpv\nGenericName=Multimedia player\nIcon=mpv\n\
Exec=mpv --player-operation-mode=pseudo-gui -- %U\nMimeType=video/mp4;audio/flac;\n\
Categories=AudioVideo;Video;Player;\nActions=Pause;\nNoDisplay=false\nTerminal=false\n\n\
[Desktop Action Pause]\nName=Pause\nExec=mpv --pause\n";

    fn exec() -> Vec<String> {
        vec![
            "/usr/bin/mpv".into(),
            "--player-operation-mode=pseudo-gui".into(),
            "--".into(),
        ]
    }

    #[test]
    fn appimage_entry_drops_web_handlers() {
        let image = "[Desktop Entry]\nName=Web\nExec=AppRun %U\n\
MimeType=x-scheme-handler/https;text/html;X-Scheme-Handler/HTTP;x-scheme-handler/web;\n";
        let mut profile = crate::profile::default_profile(
            "web.desktop",
            "web",
            vec!["/t/AppRun".into()],
            &crate::profile::Offered::default(),
        );
        profile.appimage = Some(crate::profile::AppimageTable {
            name: "web".into(),
            electron: false,
        });
        let entry = appimage_entry(image, &profile, None).expect("entry");
        assert!(
            entry.contains("MimeType=text/html;x-scheme-handler/web;\n"),
            "{entry}"
        );
    }

    #[test]
    fn appimage_entry_golden() {
        let image = "[Desktop Entry]\nName=Obsidian\nExec=AppRun --no-sandbox %U\nIcon=obsidian\n\
Comment=Knowledge base\nMimeType=x-scheme-handler/obsidian;\nCategories=Office;\nActions=New;\n";
        let tree = "/home/u/.local/share/calisto/appimages/obsidian/current/tree";
        let mut profile = crate::profile::default_profile(
            "md.obsidian.Obsidian.desktop",
            "obsidian",
            vec![format!("{tree}/AppRun")],
            &crate::profile::Offered::default(),
        );
        profile.appimage = Some(crate::profile::AppimageTable {
            name: "obsidian".into(),
            electron: true,
        });
        let icon = std::path::Path::new("/home/u/.local/share/calisto/appimages/obsidian/icon.png");
        let text = appimage_entry(image, &profile, Some(icon)).expect("entry");
        assert_eq!(
            text,
            format!(
                "[Desktop Entry]\n# Calisto profile org.calisto.run.obsidian\nType=Application\n\
Categories=Office;\nMimeType=x-scheme-handler/obsidian;\nName=Obsidian\nComment=Knowledge base\n\
Icon={}\nExec=calisto-run obsidian -- {tree}/AppRun %U\nX-Calisto-Profile=obsidian\n\
X-Calisto-AppImage=obsidian\n",
                icon.display()
            )
        );
        assert!(!text.contains("sandbox") && !text.contains("Actions"));
        profile.appimage = None;
        assert_eq!(
            appimage_entry(image, &profile, None),
            Err(EntryError::InvalidName)
        );
    }

    #[test]
    fn menu_entry_golden() {
        let text = menu_entry(SYSTEM, "mpv", "org.calisto.run.mpv", &exec(), false).expect("entry");
        assert_eq!(
            text,
            "[Desktop Entry]\n# Calisto profile org.calisto.run.mpv\nType=Application\n\
Categories=AudioVideo;Video;Player;\nIcon=mpv\nMimeType=video/mp4;audio/flac;\n\
Name=mpv Media Player\nName[de]=mpv Medienspieler\nName[es]=Reproductor mpv\n\
Exec=calisto-run mpv -- /usr/bin/mpv --player-operation-mode=pseudo-gui -- %U\n\
X-Calisto-Profile=mpv\n"
        );
        assert!(!text.contains("Actions") && !text.contains("Pause"));
        let shown = menu_entry(SYSTEM, "mpv", "org.calisto.run.mpv", &exec(), true).expect("entry");
        assert!(shown.ends_with("NoDisplay=true\n"));
    }

    #[test]
    fn menu_entry_quotes_the_exec() {
        let system = "[Desktop Entry]\nName=x\nExec=x\n";
        let exec = vec![
            "/opt/My App/run".to_owned(),
            "100%".to_owned(),
            "a\\b".to_owned(),
        ];
        let text = menu_entry(system, "x", "org.calisto.run.x", &exec, false).expect("entry");
        assert!(
            text.contains("Exec=calisto-run x -- \"/opt/My App/run\" 100%% \"a\\\\\\\\b\"\n"),
            "{text}"
        );
        let line = text.lines().find(|l| l.starts_with("Exec=")).expect("exec");
        let parsed = parse_exec(line.strip_prefix("Exec=").expect("prefix")).expect("parse");
        assert_eq!(
            parsed[3..],
            [
                ExecArg::Lit("/opt/My App/run".into()),
                ExecArg::Lit("100%".into()),
                ExecArg::Lit("a\\b".into()),
            ]
        );
    }

    #[test]
    fn menu_entry_refuses() {
        let id = "org.calisto.run.x";
        assert_eq!(
            menu_entry("[Desktop Entry]\nName=x\n", "x", id, &[], false),
            Err(EntryError::NoExec)
        );
        assert_eq!(
            menu_entry("[Desktop Entry]\nExec=x\n", "x", id, &[], false),
            Err(EntryError::NoName)
        );
        assert_eq!(
            menu_entry(
                "[Desktop Entry]\nName=x\nExec=sh -c y\n",
                "x",
                id,
                &[],
                false
            ),
            Err(EntryError::Exec(ExecError::ShellExec))
        );
        assert_eq!(
            menu_entry("[Desktop Entry]\nName=x\nExec=x\n", "X", id, &[], false),
            Err(EntryError::InvalidName)
        );
        let big = format!(
            "[Desktop Entry]\nName=x\nExec=x\n# {}\n",
            "a".repeat(70 * 1024)
        );
        assert_eq!(
            menu_entry(&big, "x", id, &[], false),
            Err(EntryError::TooLarge)
        );
    }

    #[test]
    fn hider_round_trip() {
        let id = "org.calisto.run.mpv";
        let text = hider(id);
        assert_eq!(
            text,
            "[Desktop Entry]\nType=Application\nHidden=true\nX-Calisto-Hides=org.calisto.run.mpv\n"
        );
        assert_eq!(is_hider(&text).as_deref(), Some(id));
        assert_eq!(is_hider(SYSTEM), None);
        assert_eq!(
            is_hider("[Desktop Entry]\nX-Calisto-Hides=org.calisto.run.mpv\n"),
            None
        );
        assert_eq!(
            is_hider("[Desktop Entry]\nHidden=true\nX-Calisto-Hides=com.other.app\n"),
            None
        );
        assert_eq!(
            is_hider(&format!("{text}# {}\n", "a".repeat(70 * 1024))),
            None
        );
    }
}
