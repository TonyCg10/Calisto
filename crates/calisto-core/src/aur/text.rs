//! Package names and text from a package or the AUR: name validation and terminal-safe cleaning.

/// A pkgbase as the AUR accepts it: lowercase letters, digits and `@._+-`, at most 128 bytes.
#[must_use]
pub fn valid_pkgbase(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"@._+-".contains(&b))
}

fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{FEFF}'
    )
}

/// Text safe for a terminal: bidi and format characters dropped, control characters made spaces.
#[must_use]
pub fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !is_format(*c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_drops_bidi_and_blanks_controls() {
        assert_eq!(clean("a\u{202E}b\u{200B}c\x1b[31md\n"), "abc [31md ");
    }

    #[test]
    fn pkgbase_names() {
        assert!(valid_pkgbase("python-foo+bar@1.0"));
        assert!(!valid_pkgbase("Foo"));
        assert!(!valid_pkgbase("a/b"));
        assert!(!valid_pkgbase(""));
    }
}
