//! The application's version (spec 5.3): the newest `AppStream` release, or the file name's pattern.

use std::path::{Path, PathBuf};

use calisto_core::vercmp;

use crate::tree::Tree;

const DIRS: [&str; 2] = ["usr/share/metainfo", "usr/share/appdata"];
const MAX_FILES: usize = 32;
const MAX_METAINFO: u64 = 1 << 20;
const MAX_VERSION: usize = 64;

/// The newest `<release version="…">` of the metainfo files named after the entry, else of all of them.
pub(crate) fn from_metainfo(tree: &Tree, entry_file: &str) -> Option<String> {
    let files: Vec<PathBuf> = DIRS
        .iter()
        .filter_map(|dir| tree.resolve(Path::new(dir)))
        .flat_map(|dir| {
            tree.list(&dir)
                .into_iter()
                .filter(|name| Path::new(name).extension().is_some_and(|e| e == "xml"))
                .map(move |name| dir.join(name))
        })
        .take(MAX_FILES)
        .collect();
    let stem = entry_file.trim_end_matches(".desktop");
    let own = |path: &&PathBuf| {
        path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.strip_prefix(stem)
                .is_some_and(|rest| matches!(rest, ".xml" | ".appdata.xml" | ".metainfo.xml"))
        })
    };
    newest(tree, files.iter().filter(own)).or_else(|| newest(tree, files.iter()))
}

fn newest<'a>(tree: &Tree, files: impl Iterator<Item = &'a PathBuf>) -> Option<String> {
    files
        .filter_map(|path| tree.head(&tree.file(path)?, MAX_METAINFO))
        .flat_map(|bytes| releases(&String::from_utf8_lossy(&bytes)))
        .max_by(|a, b| vercmp(a, b))
}

/// A bounded text scan, not an XML parser.
fn releases(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for tag in text.split("<release").skip(1) {
        if !tag.starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let tag = tag.split('>').next().unwrap_or_default();
        let value = tag.split("version").skip(1).find_map(|rest| {
            let rest = rest.trim_start().strip_prefix('=')?.trim_start();
            let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''))?;
            rest.get(1..)?.split_once(quote).map(|(value, _)| value)
        });
        if let Some(value) = value.filter(|v| is_version(v)) {
            found.push(value.to_owned());
        }
    }
    found
}

fn is_version(text: &str) -> bool {
    text.len() <= MAX_VERSION
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".+~:".contains(c) || c == '-')
}

/// The first dotted number of an `AppImage`'s file name (`Obsidian-1.16.2.AppImage` is `1.16.2`).
#[must_use]
pub fn from_file_name(name: &str) -> Option<String> {
    let stem = match name.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("appimage") => stem,
        _ => name,
    };
    stem.split(['-', '_', ' '])
        .map(|word| word.strip_prefix(['v', 'V']).unwrap_or(word))
        .find(|word| word.contains('.') && is_version(word))
        .map(str::to_owned)
}
