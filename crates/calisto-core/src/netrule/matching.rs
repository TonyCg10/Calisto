//! Name matching for the feeder and the address-set element timeout.

use std::time::Duration;

fn trim(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

/// Does a resolver answer name hit a rule name? Dot boundary for subdomains.
#[must_use]
pub fn name_matches(dest_name: &str, subdomains: bool, answer: &str) -> bool {
    let d = trim(dest_name);
    let a = trim(answer);
    if d.is_empty() || a.is_empty() {
        return false;
    }
    if a.eq_ignore_ascii_case(d) {
        return true;
    }
    subdomains
        && a.len() > d.len() + 1
        && a.as_bytes()[a.len() - d.len() - 1] == b'.'
        && a[a.len() - d.len()..].eq_ignore_ascii_case(d)
}

/// `max(ttl, 60 s) + 300 s`; 3600 s without a TTL.
#[must_use]
pub fn element_timeout(ttl: Option<u32>) -> Duration {
    match ttl {
        None => Duration::from_secs(3600),
        Some(t) => Duration::from_secs(u64::from(t).max(60) + 300),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_match_needs_a_dot() {
        assert!(!name_matches("example", false, "evil.example"));
        assert!(!name_matches("example.com", true, "xexample.com"));
        assert!(name_matches("example.com", true, "a.example.com"));
        assert!(!name_matches("example.com", false, "a.example.com"));
        assert!(name_matches("example.com", false, "example.com"));
        assert!(!name_matches("example.com", true, ".example.com"));
    }

    #[test]
    fn matching_ignores_ascii_case() {
        assert!(name_matches("Example.COM", false, "eXample.com."));
        assert!(name_matches("example.com.", true, "A.EXAMPLE.com"));
    }

    #[test]
    fn element_timeout_is_ttl_plus_300_with_a_60_floor() {
        assert_eq!(element_timeout(Some(10)), Duration::from_secs(360));
        assert_eq!(element_timeout(Some(3600)), Duration::from_secs(3900));
        assert_eq!(element_timeout(None), Duration::from_secs(3600));
        assert_eq!(
            element_timeout(Some(u32::MAX)),
            Duration::from_secs(u64::from(u32::MAX) + 300)
        );
    }
}
