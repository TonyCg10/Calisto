//! Hostname validation for resolver answers: a hostile name is never stored.

const MAX_NAME: usize = 253;
const MAX_LABEL: usize = 63;

/// At most 253 bytes, labels of `[A-Za-z0-9_-]` of 1 to 63 bytes, no empty label.
/// One trailing dot is allowed.
#[must_use]
pub fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }
    let body = name.strip_suffix('.').unwrap_or(name);
    !body.is_empty()
        && body.split('.').all(|label| {
            (1..=MAX_LABEL).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn good_names() {
        for n in [
            "www.youtube.com",
            "a",
            "_dmarc.example.org",
            "xn--bcher-kva.example",
            "example.com.",
            "10-0-0-1.ip",
        ] {
            assert!(valid_hostname(n), "{n}");
        }
        assert!(valid_hostname(&format!("{}.com", "a".repeat(63))));
    }

    #[test]
    fn hostile_names() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long_name = "a.".repeat(150);
        let cases = [
            "",
            ".",
            "..",
            "a..b",
            ".a",
            "a.com..",
            "../etc/passwd",
            "a/b",
            "a\u{0}b.com",
            "a\nb.com",
            "a b.com",
            "é.com",
            "a\x1b[31m.com",
            &long_label,
            &long_name,
            &"x".repeat(300),
        ];
        for n in cases {
            assert!(!valid_hostname(n), "{n:?}");
        }
    }
}
