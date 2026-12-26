//! The application's icon (spec 5.3): a PNG or SVG of at most 1 MiB inside the tree.

use std::path::{Path, PathBuf};

use crate::tree::Tree;

const MAX_ICON: u64 = 1 << 20;
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const THEME: &str = "usr/share/icons/hicolor";
const SIZES: [&str; 3] = ["256x256", "128x128", "scalable"];
const EXTENSIONS: [&str; 2] = ["png", "svg"];

/// The first of `<Icon>.png|.svg` at the root, `.DirIcon`, and the hicolor theme: its path without links, and
/// `png` or `svg` by content.
pub(crate) fn find(tree: &Tree, icon: Option<&str>) -> Option<(PathBuf, &'static str)> {
    let name = icon.filter(|i| !i.contains('/') && *i != "..");
    let mut candidates = Vec::new();
    if let Some(name) = name {
        candidates.extend(EXTENSIONS.map(|ext| PathBuf::from(format!("{name}.{ext}"))));
    }
    candidates.push(PathBuf::from(".DirIcon"));
    if let Some(name) = name {
        for size in SIZES {
            candidates.extend(EXTENSIONS.map(|ext| {
                Path::new(THEME)
                    .join(size)
                    .join(format!("apps/{name}.{ext}"))
            }));
        }
    }
    candidates.into_iter().find_map(|candidate| {
        let real = tree.file(candidate)?;
        let bytes = tree.head(&real, MAX_ICON + 1)?;
        if bytes.len() as u64 > MAX_ICON {
            return None;
        }
        Some((real, kind(&bytes)?))
    })
}

fn kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(PNG) {
        return Some("png");
    }
    let text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let head = &text[..text.len().min(64 << 10)];
    (head.trim_ascii_start().starts_with(b"<") && head.windows(4).any(|w| w == b"<svg"))
        .then_some("svg")
}
