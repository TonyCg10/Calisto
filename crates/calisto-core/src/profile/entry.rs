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
        } else if inside && !line.starts_with('#') {
            if let Some((key, value)) = line.split_once('=') {
                out.entry(key.trim()).or_insert_with(|| value.trim());
            }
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
