//! `profile_find`: folders an application keeps its data in, found by name and bounded.

use std::path::PathBuf;

use calisto_proto::FoundFolder;

const MAX_ENTRIES_PER_ROOT: usize = 2048;

/// Directories directly under each root whose name equals one of `names`, ignoring case. `why` is the
/// name that matched. Symbolic links and files are not listed; a root is read for at most 2048 entries.
#[must_use]
pub fn folders(roots: &[PathBuf], names: &[&str]) -> Vec<FoundFolder> {
    let wanted: Vec<(&str, String)> = names
        .iter()
        .filter(|n| !n.is_empty())
        .map(|n| (*n, n.to_lowercase()))
        .collect();
    let mut found = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.take(MAX_ENTRIES_PER_ROOT).flatten() {
            let file_name = entry.file_name();
            let Some(text) = file_name.to_str() else {
                continue;
            };
            let lower = text.to_lowercase();
            let Some((why, _)) = wanted.iter().find(|(_, w)| *w == lower) else {
                continue;
            };
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if let Some(path) = entry.path().to_str() {
                found.push(FoundFolder {
                    path: path.to_owned(),
                    why: (*why).to_owned(),
                });
            }
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found.dedup_by(|a, b| a.path == b.path);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_by_name_ignoring_case_and_bounds() {
        let base = std::env::temp_dir().join(format!("calisto-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (a, b) = (base.join("config"), base.join("data"));
        for dir in [
            a.join("MPV"),
            a.join("other"),
            b.join("mpv"),
            b.join("org.x.App"),
        ] {
            std::fs::create_dir_all(dir).expect("dir");
        }
        std::fs::write(a.join("mpv.conf"), "").expect("file");
        std::os::unix::fs::symlink(&b, a.join("Mpv2")).expect("link");
        let got = folders(
            &[a.clone(), b.clone(), base.join("absent")],
            &["mpv", "App", ""],
        );
        let paths: Vec<(&str, &str)> = got
            .iter()
            .map(|f| (f.path.as_str(), f.why.as_str()))
            .collect();
        assert_eq!(
            paths,
            [
                (a.join("MPV").to_str().expect("utf8"), "mpv"),
                (b.join("mpv").to_str().expect("utf8"), "mpv"),
            ]
        );
        assert!(folders(&[a], &[]).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }
}
