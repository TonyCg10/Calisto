//! Package version comparison: a port of alpm's `alpm_pkg_vercmp` (`epoch:version-release`).

use std::cmp::Ordering;

/// Compares two `[epoch:]version[-release]` strings by alpm's rules. A missing epoch is 0; a
/// missing release on either side makes the releases compare equal.
#[must_use]
pub fn vercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (ea, va, ra) = split_evr(a);
    let (eb, vb, rb) = split_evr(b);
    let order = segments(ea, eb).then_with(|| segments(va, vb));
    match (order, ra, rb) {
        (Ordering::Equal, Some(ra), Some(rb)) => segments(ra, rb),
        (order, _, _) => order,
    }
}

fn split_evr(text: &str) -> (&str, &str, Option<&str>) {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let (epoch, rest) = match text[digits..].strip_prefix(':') {
        Some(rest) => (if digits == 0 { "0" } else { &text[..digits] }, rest),
        None => ("0", text),
    };
    match rest.rsplit_once('-') {
        Some((version, release)) => (epoch, version, Some(release)),
        None => (epoch, rest, None),
    }
}

/// rpm's segment comparison: runs of digits or of letters, separators skipped.
fn segments(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let (mut prev_i, mut prev_j) = (0, 0);
    while i < a.len() && j < b.len() {
        while i < a.len() && !a[i].is_ascii_alphanumeric() {
            i += 1;
        }
        while j < b.len() && !b[j].is_ascii_alphanumeric() {
            j += 1;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        // Different separator lengths decide before the segments do.
        if i - prev_i != j - prev_j {
            return (i - prev_i).cmp(&(j - prev_j));
        }
        let numeric = a[i].is_ascii_digit();
        let end = |s: &[u8], from: usize| {
            from + s[from..]
                .iter()
                .take_while(|c| {
                    if numeric {
                        c.is_ascii_digit()
                    } else {
                        c.is_ascii_alphabetic()
                    }
                })
                .count()
        };
        let (end_i, end_j) = (end(a, i), end(b, j));
        if end_j == j {
            // The other side is of the other kind: a number beats a letter run.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let (mut seg_a, mut seg_b) = (&a[i..end_i], &b[j..end_j]);
        if numeric {
            seg_a = strip_zeros(seg_a);
            seg_b = strip_zeros(seg_b);
            if seg_a.len() != seg_b.len() {
                return seg_a.len().cmp(&seg_b.len());
            }
        }
        match seg_a.cmp(seg_b) {
            Ordering::Equal => {}
            order => return order,
        }
        (i, j) = (end_i, end_j);
        (prev_i, prev_j) = (i, j);
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) if !b[j].is_ascii_alphabetic() => Ordering::Less,
        (false, _) if a[i].is_ascii_alphabetic() => Ordering::Less,
        _ => Ordering::Greater,
    }
}

fn strip_zeros(segment: &[u8]) -> &[u8] {
    let zeros = segment.iter().take_while(|c| **c == b'0').count();
    &segment[zeros..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::{Equal, Greater, Less};

    /// Pairs from pacman's own `vercmp` tests, plus the cases this project relies on.
    const PAIRS: &[(&str, &str, Ordering)] = &[
        ("1.5.0", "1.5.0", Equal),
        ("1.5.1", "1.5.0", Greater),
        ("1.5.1", "1.5", Greater),
        ("1.5.0-1", "1.5.0-1", Equal),
        ("1.5.0-1", "1.5.0-2", Less),
        ("1.5.0-1", "1.5.1-1", Less),
        ("1.5.0-2", "1.5.1-1", Less),
        ("1.5-1", "1.5.b-2", Less),
        ("1.5-1", "1.5-b-2", Less),
        ("1.5b-1", "1.5-1", Less),
        ("1.5b", "1.5", Less),
        ("1.5b-1", "1.5", Less),
        ("1.5b", "1.5.1", Less),
        ("1.0a", "1.0alpha", Less),
        ("1.0alpha", "1.0b", Less),
        ("1.0b", "1.0beta", Less),
        ("1.0beta", "1.0rc", Less),
        ("1.0rc", "1.0", Less),
        ("1.0a", "1.0.1", Less),
        ("2.0rc1", "2.0", Less),
        ("1.10", "1.9", Greater),
        ("1.0", "1.0-5", Equal),
        ("1.0-1", "1.0-2", Less),
        ("1:1.0-1", "2.0-1", Greater),
        ("1:1.0", "1.0", Greater),
        ("0:1.0", "1.0", Equal),
        ("1:1.0", "2:0.5", Less),
        ("1.2.3-1.1", "1.2.3-1", Greater),
        ("1.2.3-1.1", "1.2.3-2", Less),
        ("1.0", "1.0.0", Less),
        ("1.001", "1.1", Equal),
        ("1.002", "1.1", Greater),
        ("1_0", "1.0", Equal),
        ("1.0", "1..0", Less),
        ("1+1", "1.1", Equal),
        ("a", "1", Less),
        ("1", "a", Greater),
        ("1.0.0.0.0.1", "1.0", Greater),
        ("2.38-3", "2.38-3.1", Less),
        ("6.12.1.arch1-1", "6.12.1.arch1-2", Less),
        ("20240101-1", "20231231-5", Greater),
        ("r123.abcdef-1", "r1234.abcdef-1", Less),
        ("1.0+git20240101", "1.0", Greater),
        ("", "", Equal),
        ("1", "", Greater),
    ];

    #[test]
    fn vercmp_follows_the_table() {
        assert!(PAIRS.len() >= 30);
        for (a, b, expected) in PAIRS {
            assert_eq!(vercmp(a, b), *expected, "{a} vs {b}");
            assert_eq!(vercmp(b, a), expected.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn vercmp_agrees_with_the_system_binary() {
        let binary = std::path::Path::new("/usr/bin/vercmp");
        if !binary.exists() {
            println!("skipped: /usr/bin/vercmp is not installed");
            return;
        }
        for (a, b, _) in PAIRS {
            let out = std::process::Command::new(binary)
                .args([a, b])
                .output()
                .expect("run vercmp");
            let text = String::from_utf8_lossy(&out.stdout);
            let expected = match text.trim() {
                "-1" => Less,
                "0" => Equal,
                "1" => Greater,
                other => panic!("vercmp {a} {b} printed {other:?}"),
            };
            assert_eq!(vercmp(a, b), expected, "{a} vs {b}");
        }
    }
}
