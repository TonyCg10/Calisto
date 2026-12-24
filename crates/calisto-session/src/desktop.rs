//! Display names from `.desktop` files (`Name=` of `[Desktop Entry]`).

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_DESKTOP_BYTES: u64 = 64 * 1024;

fn absolute_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// `$XDG_DATA_HOME`, each `$XDG_DATA_DIRS` entry and both Flatpak export roots.
#[must_use]
pub fn default_data_dirs() -> Vec<PathBuf> {
    let data_home = absolute_env("XDG_DATA_HOME")
        .or_else(|| absolute_env("HOME").map(|home| home.join(".local/share")));
    let mut dirs: Vec<PathBuf> = data_home.iter().cloned().collect();
    let system = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
    dirs.extend(
        system
            .split(':')
            .map(PathBuf::from)
            .filter(|path| path.is_absolute()),
    );
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share"));
    if let Some(home) = data_home {
        dirs.push(home.join("flatpak/exports/share"));
    }
    dirs
}

fn name_key(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_DESKTOP_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let mut in_entry = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
        } else if in_entry && let Some(value) = line.strip_prefix("Name=") {
            let value = value.trim();
            return (!value.is_empty()).then(|| calisto_proto::bound_text(value));
        }
    }
    None
}

/// `Name=` of `<desktop_id>.desktop` under `<dir>/applications` for the first `dir` that has it.
#[must_use]
pub fn display_name(data_dirs: &[PathBuf], desktop_id: &str) -> Option<String> {
    let id = desktop_id.strip_suffix(".desktop").unwrap_or(desktop_id);
    // The id comes from a cgroup name: keep it one path component.
    if id.is_empty() || id.starts_with('.') || id.contains(['/', '\0']) {
        return None;
    }
    let file = format!("{id}.desktop");
    data_dirs
        .iter()
        .find_map(|dir| name_key(&dir.join("applications").join(&file)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn display_name_reads_the_name_key() {
        let tmp = TempDir::new("desktop");
        let apps = tmp.path().join("share/applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(
            apps.join("com.example.Chat.desktop"),
            "[Desktop Action x]\nName=Wrong\n[Desktop Entry]\nName[es]=Charla\nName=Chat\nExec=chat\n",
        )
        .unwrap();
        let dirs = vec![tmp.path().join("other"), tmp.path().join("share")];
        assert_eq!(
            display_name(&dirs, "com.example.Chat").as_deref(),
            Some("Chat")
        );
        assert_eq!(
            display_name(&dirs, "com.example.Chat.desktop").as_deref(),
            Some("Chat")
        );
        assert_eq!(display_name(&dirs, "com.example.Nope"), None);
        assert_eq!(display_name(&dirs, "../share/applications/x"), None);
    }
}
