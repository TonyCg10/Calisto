//! `calisto aur setup`: the paru.conf keys that route builds through Calisto, written and undone.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use calisto_core::{read_capped, write_atomic};

use crate::copy;

const MAX_CONF: u64 = 1024 * 1024;
const GATE_COMMAND: &str = "calisto aur gate";
const MAKEPKG_NAME: &str = "calisto-makepkg";
const BACKUP_SUFFIX: &str = ".calisto-backup";

/// Where the files are; tests point it at temporary directories.
pub struct Paths {
    /// `$XDG_CONFIG_HOME/paru/paru.conf`.
    pub target: PathBuf,
    /// `/etc/paru.conf`: copied first when the user has no file.
    pub system: PathBuf,
    /// Absolute path of the wrapper.
    pub makepkg: PathBuf,
}

fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|p| p.is_absolute())
}

#[must_use]
pub fn target_path(xdg_config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    absolute(xdg_config_home)
        .or_else(|| absolute(home).map(|h| h.join(".config")))
        .map(|dir| dir.join("paru/paru.conf"))
}

#[must_use]
pub fn makepkg_path(prefix: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    absolute(prefix)
        .or_else(|| absolute(home).map(|h| h.join(".local")))
        .map(|dir| dir.join("bin").join(MAKEPKG_NAME))
}

/// The real paths from the environment.
///
/// # Errors
/// No absolute `HOME`, `XDG_CONFIG_HOME` or `CALISTO_PREFIX` to start from.
pub fn paths_from_env() -> Result<Paths, String> {
    let var = |name: &str| std::env::var_os(name);
    Ok(Paths {
        target: target_path(var("XDG_CONFIG_HOME"), var("HOME"))
            .ok_or_else(|| copy::aur::NO_CONFIG_PATH.to_owned())?,
        system: PathBuf::from("/etc/paru.conf"),
        makepkg: makepkg_path(var("CALISTO_PREFIX"), var("HOME"))
            .ok_or_else(|| copy::aur::NO_PREFIX.to_owned())?,
    })
}

struct Entry {
    section: &'static str,
    key: &'static str,
    value: String,
}

impl Entry {
    fn line(&self) -> String {
        format!("{} = {}", self.key, self.value)
    }

    fn tag(&self, sign: char, line: &str) -> String {
        format!("{sign} [{}] {}", self.section, line.trim())
    }
}

fn entries(makepkg: &Path) -> [Entry; 3] {
    [
        Entry {
            section: "options",
            key: "MinimumReleaseAge",
            value: "3d".to_owned(),
        },
        Entry {
            section: "bin",
            key: "Makepkg",
            value: makepkg.display().to_string(),
        },
        Entry {
            section: "bin",
            key: "PreBuildCommand",
            value: GATE_COMMAND.to_owned(),
        },
    ]
}

/// `[name]` of a section header line.
fn header(line: &str) -> Option<&str> {
    line.trim().strip_prefix('[')?.strip_suffix(']')
}

/// Index of the active `key = value` line inside `section`, and its value.
fn find_key(lines: &[String], section: &str, key: &str) -> Option<(usize, String)> {
    let mut current = "";
    for (i, line) in lines.iter().enumerate() {
        if let Some(name) = header(line) {
            current = name;
            continue;
        }
        let trimmed = line.trim();
        if current != section || trimmed.starts_with(['#', ';']) {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == key {
                return Some((i, v.trim().to_owned()));
            }
        }
    }
    None
}

/// First line after the section's last non-blank line, or `None` for no such section.
fn section_end(lines: &[String], section: &str) -> Option<usize> {
    let start = lines.iter().position(|l| header(l) == Some(section))?;
    let stop = lines[start + 1..]
        .iter()
        .position(|l| header(l).is_some())
        .map_or(lines.len(), |p| start + 1 + p);
    let last = (start..stop)
        .rev()
        .find(|&i| !lines[i].trim().is_empty())
        .unwrap_or(start);
    Some(last + 1)
}

fn ours(key: &str, value: &str) -> bool {
    match key {
        "Makepkg" => Path::new(value)
            .file_name()
            .is_some_and(|n| n == MAKEPKG_NAME),
        "PreBuildCommand" => value == GATE_COMMAND,
        _ => true,
    }
}

fn split_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

fn join_lines(lines: &[String]) -> String {
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

/// The text with Calisto's keys added or replaced, and the diff lines.
///
/// # Errors
/// A `Makepkg` or `PreBuildCommand` that is not Calisto's.
pub fn apply_write(text: &str, makepkg: &Path) -> Result<(String, Vec<String>), String> {
    let entries = entries(makepkg);
    let mut lines = split_lines(text);
    for entry in entries.iter().filter(|e| e.section == "bin") {
        if let Some((_, value)) = find_key(&lines, entry.section, entry.key) {
            if !ours(entry.key, &value) {
                return Err(copy::aur::setup_foreign(entry.key, &value));
            }
        }
    }
    let mut diff = Vec::new();
    for entry in &entries {
        let wanted = entry.line();
        match find_key(&lines, entry.section, entry.key) {
            Some((i, _)) if lines[i].trim() == wanted => {}
            // The author's own release age stands, stricter or not: Calisto only adds one.
            Some(_) if entry.section == "options" => {}
            Some((i, _)) => {
                diff.push(entry.tag('-', &lines[i]));
                diff.push(entry.tag('+', &wanted));
                lines[i] = wanted;
            }
            None => {
                diff.push(entry.tag('+', &wanted));
                if let Some(at) = section_end(&lines, entry.section) {
                    lines.insert(at, wanted);
                } else {
                    if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                        lines.push(String::new());
                    }
                    lines.push(format!("[{}]", entry.section));
                    lines.push(wanted);
                }
            }
        }
    }
    Ok((join_lines(&lines), diff))
}

/// The text without the two `[bin]` keys Calisto wrote; `MinimumReleaseAge` stays.
#[must_use]
pub fn apply_remove(text: &str, makepkg: &Path) -> (String, Vec<String>) {
    let mut lines = split_lines(text);
    let mut diff = Vec::new();
    for entry in entries(makepkg).iter().filter(|e| e.section == "bin") {
        if let Some((i, value)) = find_key(&lines, entry.section, entry.key) {
            if ours(entry.key, &value) {
                diff.push(entry.tag('-', &lines[i]));
                lines.remove(i);
            }
        }
    }
    if !diff.is_empty() {
        if let Some(start) = lines.iter().position(|l| header(l) == Some("bin")) {
            if section_end(&lines, "bin") == Some(start + 1) {
                lines.remove(start);
                if start > 0 && lines[start - 1].trim().is_empty() {
                    lines.remove(start - 1);
                }
            }
        }
    }
    (join_lines(&lines), diff)
}

fn read_conf(path: &Path) -> io::Result<String> {
    read_capped(path, MAX_CONF).map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn backup_of(target: &Path) -> PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(BACKUP_SUFFIX);
    PathBuf::from(name)
}

/// What `calisto aur setup` prints without flags.
#[must_use]
pub fn show(paths: &Paths) -> String {
    let snippet: Vec<String> = {
        let mut out = Vec::new();
        let mut section = "";
        for e in entries(&paths.makepkg) {
            if e.section != section {
                section = e.section;
                out.push(format!("[{section}]"));
            }
            out.push(e.line());
        }
        out
    };
    format!(
        "{}\n\n{}\n\n{}\n{}",
        copy::aur::SETUP_INTRO,
        snippet.join("\n"),
        copy::aur::SETUP_HINT,
        copy::aur::SETUP_DIRS_NOTE
    )
}

/// `--write`: adds the keys to the user's paru.conf, copying `/etc/paru.conf` first when needed.
///
/// # Errors
/// A foreign `Makepkg` or `PreBuildCommand`, or a file that cannot be read or written.
pub fn write(paths: &Paths) -> Result<String, String> {
    let existed = paths.target.exists();
    let source = if existed {
        &paths.target
    } else {
        &paths.system
    };
    let original = match read_conf(source) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound && !existed => String::new(),
        Err(_) => return Err(copy::aur::setup_too_big(&source.display().to_string())),
    };
    let (text, diff) = apply_write(&original, &paths.makepkg)?;
    if diff.is_empty() && existed {
        return Ok(copy::aur::SETUP_UNCHANGED.to_owned());
    }
    let dir = paths.target.parent().ok_or("paru.conf sin directorio")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let backup = backup_of(&paths.target);
    if !backup.exists() {
        write_atomic(&backup, original.as_bytes()).map_err(|e| e.to_string())?;
    }
    write_atomic(&paths.target, text.as_bytes()).map_err(|e| e.to_string())?;
    let mut out = vec![
        copy::aur::setup_written(&paths.target.display().to_string()),
        copy::aur::setup_backup(&backup.display().to_string()),
    ];
    out.extend(diff);
    Ok(out.join("\n"))
}

/// `--remove`: takes Calisto's two `[bin]` keys out.
///
/// # Errors
/// The file cannot be read or written.
pub fn remove(paths: &Paths) -> Result<String, String> {
    let original = match read_conf(&paths.target) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(copy::aur::SETUP_NO_FILE.to_owned());
        }
        Err(_) => {
            return Err(copy::aur::setup_too_big(
                &paths.target.display().to_string(),
            ));
        }
    };
    let (text, diff) = apply_remove(&original, &paths.makepkg);
    if diff.is_empty() {
        return Ok(copy::aur::SETUP_NOTHING_TO_REMOVE.to_owned());
    }
    write_atomic(&paths.target, text.as_bytes()).map_err(|e| e.to_string())?;
    let mut out = vec![copy::aur::setup_written(
        &paths.target.display().to_string(),
    )];
    out.extend(diff);
    out.push(copy::aur::SETUP_REMOVE_NOTE.to_owned());
    Ok(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGINAL: &str = "[options]\nColor\nBottomUp\n\n[bin]\nFileManager = vifm\n";

    fn paths(tag: &str) -> (Paths, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("calisto-cli-setup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        (
            Paths {
                target: root.join("config/paru/paru.conf"),
                system: root.join("etc-paru.conf"),
                makepkg: PathBuf::from("/home/u/.local/bin/calisto-makepkg"),
            },
            root,
        )
    }

    #[test]
    fn setup_write_then_remove_restores_the_file() {
        let (p, root) = paths("roundtrip");
        std::fs::write(&p.system, ORIGINAL).unwrap();
        let out = write(&p).unwrap();
        assert!(
            out.contains("+ [bin] Makepkg = /home/u/.local/bin/calisto-makepkg"),
            "{out}"
        );
        let written = std::fs::read_to_string(&p.target).unwrap();
        assert_eq!(
            written,
            "[options]\nColor\nBottomUp\nMinimumReleaseAge = 3d\n\n[bin]\nFileManager = vifm\n\
             Makepkg = /home/u/.local/bin/calisto-makepkg\nPreBuildCommand = calisto aur gate\n"
        );
        assert_eq!(
            std::fs::read_to_string(backup_of(&p.target)).unwrap(),
            ORIGINAL
        );
        assert_eq!(write(&p).unwrap(), copy::aur::SETUP_UNCHANGED);

        let out = remove(&p).unwrap();
        assert!(
            out.contains("- [bin] PreBuildCommand = calisto aur gate"),
            "{out}"
        );
        assert!(out.contains(copy::aur::SETUP_REMOVE_NOTE));
        assert_eq!(
            std::fs::read_to_string(&p.target).unwrap(),
            "[options]\nColor\nBottomUp\nMinimumReleaseAge = 3d\n\n[bin]\nFileManager = vifm\n"
        );
        assert_eq!(remove(&p).unwrap(), copy::aur::SETUP_NOTHING_TO_REMOVE);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn remove_drops_a_bin_section_calisto_created() {
        let makepkg = Path::new("/home/u/.local/bin/calisto-makepkg");
        let original = "[options]\nColor\n";
        let (written, _) = apply_write(original, makepkg).unwrap();
        let (back, _) = apply_remove(&written, makepkg);
        assert_eq!(back, "[options]\nColor\nMinimumReleaseAge = 3d\n");
    }

    #[test]
    fn the_authors_release_age_stands() {
        let makepkg = Path::new("/home/u/.local/bin/calisto-makepkg");
        let original = "[options]\nMinimumReleaseAge = 14d\n";
        let (written, diff) = apply_write(original, makepkg).unwrap();
        assert!(written.starts_with(original), "{written}");
        assert!(
            diff.iter().all(|d| !d.contains("MinimumReleaseAge")),
            "{diff:?}"
        );
    }

    #[test]
    fn setup_refuses_a_foreign_makepkg() {
        let (p, root) = paths("foreign");
        std::fs::create_dir_all(p.target.parent().unwrap()).unwrap();
        let theirs = "[bin]\nMakepkg = /usr/local/bin/other-makepkg\n";
        std::fs::write(&p.target, theirs).unwrap();
        let err = write(&p).unwrap_err();
        assert!(
            err.contains("Makepkg") && err.contains("no es de Calisto"),
            "{err}"
        );
        assert_eq!(std::fs::read_to_string(&p.target).unwrap(), theirs);
        assert!(!backup_of(&p.target).exists());
        // A foreign PreBuildCommand too, and `remove` leaves both alone.
        let theirs = "[bin]\nPreBuildCommand = my-hook\n";
        std::fs::write(&p.target, theirs).unwrap();
        assert!(write(&p).is_err());
        assert_eq!(remove(&p).unwrap(), copy::aur::SETUP_NOTHING_TO_REMOVE);
        assert_eq!(std::fs::read_to_string(&p.target).unwrap(), theirs);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn commented_keys_are_ignored_and_paths_are_absolute() {
        let makepkg = Path::new("/p/bin/calisto-makepkg");
        let (text, _) = apply_write("[bin]\n#Makepkg = /usr/bin/other\n", makepkg).unwrap();
        assert!(text.contains("#Makepkg = /usr/bin/other\nMakepkg = /p/bin/calisto-makepkg"));
        assert_eq!(
            makepkg_path(Some("/opt/c".into()), Some("/home/u".into())),
            Some(PathBuf::from("/opt/c/bin/calisto-makepkg"))
        );
        assert_eq!(
            makepkg_path(Some("rel".into()), Some("/home/u".into())),
            Some(PathBuf::from("/home/u/.local/bin/calisto-makepkg"))
        );
        assert_eq!(makepkg_path(None, None), None);
        assert_eq!(
            target_path(None, Some("/home/u".into())),
            Some(PathBuf::from("/home/u/.config/paru/paru.conf"))
        );
    }

    #[test]
    fn show_prints_the_snippet_with_real_paths() {
        let (p, root) = paths("show");
        let text = show(&p);
        assert!(text.contains(
            "[options]\nMinimumReleaseAge = 3d\n[bin]\nMakepkg = /home/u/.local/bin/calisto-makepkg\nPreBuildCommand = calisto aur gate"
        ));
        let _ = std::fs::remove_dir_all(root);
    }
}
