//! `mimeapps.list`, read only: the types whose default application is a hidden entry.

const MAX_LINES: usize = 4096;
const MAX_TYPES: usize = 256;
const MAX_TYPE_BYTES: usize = 255;

/// Types of `[Default Applications]` whose first listed application is `entry`.
pub(super) fn bound_types(text: &str, entry: &str) -> Vec<String> {
    let mut inside = false;
    let mut found = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[Default Applications]";
        } else if inside
            && !line.starts_with('#')
            && let Some((mime, list)) = line.split_once('=')
        {
            let first = list.split(';').map(str::trim).find(|app| !app.is_empty());
            let mime = mime.trim();
            if first == Some(entry) && !mime.is_empty() && mime.len() <= MAX_TYPE_BYTES {
                found.push(mime.to_owned());
                if found.len() >= MAX_TYPES {
                    break;
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_types_whose_default_is_the_entry() {
        let text = "[Added Associations]\nvideo/mkv=zen.desktop;\n\n[Default Applications]\n\
x-scheme-handler/http=zen.desktop;other.desktop;\ntext/html = zen.desktop\nvideo/mp4=mpv.desktop;zen.desktop;\n\
# note\nimage/png=;zen.desktop;\n";
        assert_eq!(
            bound_types(text, "zen.desktop"),
            ["x-scheme-handler/http", "text/html", "image/png"]
        );
        assert!(bound_types(text, "nothing.desktop").is_empty());
    }
}
