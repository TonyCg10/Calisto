//! Arch security tracker JSON: parsing and matching groups against installed packages.

use std::collections::BTreeMap;
use std::fmt;

use calisto_proto::{MAX_ITEMS, Severity, VulnSource, VulnerabilityItem, bound_list, bound_text};
use serde::Deserialize;

use crate::vercmp::vercmp;

/// More groups than this is not the tracker.
pub const MAX_GROUPS: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub packages: Vec<String>,
    pub status: String,
    pub severity: String,
    pub kind: String,
    pub fixed: Option<String>,
    pub issues: Vec<String>,
}

#[derive(Debug)]
pub enum AdvisoryError {
    /// Not JSON of the expected shape (HTML, a cut-off body, a wrong type).
    Parse(String),
    TooManyGroups,
}

impl fmt::Display for AdvisoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdvisoryError::Parse(why) => write!(f, "tracker list is not valid: {why}"),
            AdvisoryError::TooManyGroups => {
                write!(f, "tracker list has more than {MAX_GROUPS} groups")
            }
        }
    }
}

impl std::error::Error for AdvisoryError {}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    packages: Option<Vec<String>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    issues: Option<Vec<String>>,
}

/// # Errors
/// The bytes are not a JSON list of groups, or there are more than 8192 groups.
pub fn parse_tracker(bytes: &[u8]) -> Result<Vec<Group>, AdvisoryError> {
    let raw: Vec<Raw> =
        serde_json::from_slice(bytes).map_err(|e| AdvisoryError::Parse(e.to_string()))?;
    if raw.len() > MAX_GROUPS {
        return Err(AdvisoryError::TooManyGroups);
    }
    Ok(raw
        .into_iter()
        .filter_map(|r| {
            Some(Group {
                name: r.name.filter(|n| !n.is_empty())?,
                packages: r.packages.unwrap_or_default(),
                status: r.status.unwrap_or_default(),
                severity: r.severity.unwrap_or_default(),
                kind: r.kind.unwrap_or_default(),
                fixed: r.fixed,
                issues: r.issues.unwrap_or_default(),
            })
        })
        .collect())
}

fn severity(word: &str) -> Severity {
    match word.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Unknown,
    }
}

fn rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Unknown => 4,
    }
}

/// One item per (group, installed package) that is unfixed or older than its fix. Ordered by
/// severity then key, and cut at the protocol's item limit.
#[must_use]
pub fn findings(
    groups: &[Group],
    installed: &BTreeMap<String, String>,
    data_as_of: &str,
) -> Vec<VulnerabilityItem> {
    let mut items = Vec::new();
    for group in groups {
        let vulnerable = group.status == "Vulnerable";
        if !vulnerable && group.status != "Fixed" {
            continue;
        }
        for package in &group.packages {
            let Some(version) = installed.get(package) else {
                continue;
            };
            let fixed = match &group.fixed {
                None if vulnerable => None,
                None => continue,
                Some(fix) if vercmp(version, fix).is_lt() => Some(bound_text(fix)),
                Some(_) => continue,
            };
            let (kinds, kinds_more) = bound_list(
                Some(&group.kind)
                    .filter(|k| !k.is_empty())
                    .map(|k| bound_text(k))
                    .into_iter()
                    .collect(),
            );
            let (advisories, advisories_more) =
                bound_list(group.issues.iter().map(|i| bound_text(i)).collect());
            items.push(VulnerabilityItem {
                key: bound_text(&format!("{}:{package}", group.name)),
                package: bound_text(package),
                installed: bound_text(version),
                fixed,
                severity: severity(&group.severity),
                kinds,
                kinds_more,
                advisories,
                advisories_more,
                source: VulnSource::ArchTracker,
                data_as_of: data_as_of.to_owned(),
            });
        }
    }
    items.sort_by(|a, b| (rank(a.severity), &a.key).cmp(&(rank(b.severity), &b.key)));
    items.dedup_by(|a, b| a.key == b.key);
    items.truncate(MAX_ITEMS);
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &[u8] = include_bytes!("../tests/data/tracker-small.json");
    const HTML: &[u8] = include_bytes!("../tests/data/tracker-html.txt");
    const TRUNCATED: &[u8] = include_bytes!("../tests/data/tracker-truncated.json");

    fn installed() -> BTreeMap<String, String> {
        [("foo", "1.0-1"), ("bar", "2.0-1"), ("baz", "3.0-1")]
            .into_iter()
            .map(|(n, v)| (n.to_owned(), v.to_owned()))
            .collect()
    }

    fn run() -> Vec<VulnerabilityItem> {
        findings(
            &parse_tracker(SMALL).expect("parse"),
            &installed(),
            "2026-12-24T10:00:00Z",
        )
    }

    fn find<'a>(items: &'a [VulnerabilityItem], key: &str) -> Option<&'a VulnerabilityItem> {
        items.iter().find(|i| i.key == key)
    }

    #[test]
    fn a_vulnerable_group_without_a_fix_is_reported_unfixed() {
        let items = run();
        let item = find(&items, "AVG-1:foo").expect("AVG-1:foo");
        assert_eq!(item.fixed, None);
        assert_eq!(item.severity, Severity::High);
        assert_eq!(item.kinds, ["denial of service"]);
        assert_eq!(item.advisories, ["CVE-2026-0001"]);
        assert_eq!(item.source, VulnSource::ArchTracker);
        assert_eq!(item.data_as_of, "2026-12-24T10:00:00Z");
    }

    #[test]
    fn an_older_installed_version_is_reported_with_its_fix() {
        let items = run();
        let item = find(&items, "AVG-2:bar").expect("AVG-2:bar");
        assert_eq!(item.fixed.as_deref(), Some("2.1-1"));
        assert_eq!(item.installed, "2.0-1");
        let fixed = find(&items, "AVG-6:foo").expect("AVG-6:foo");
        assert_eq!(fixed.fixed.as_deref(), Some("1.0-2"));
        assert_eq!(fixed.severity, Severity::Unknown);
    }

    #[test]
    fn an_up_to_date_package_is_not_reported() {
        let items = run();
        assert!(find(&items, "AVG-3:baz").is_none());
        assert!(find(&items, "AVG-6:bar").is_none());
    }

    #[test]
    fn a_package_that_is_not_installed_is_not_reported() {
        assert!(find(&run(), "AVG-4:ghost").is_none());
    }

    #[test]
    fn not_affected_is_ignored() {
        assert!(find(&run(), "AVG-5:foo").is_none());
        assert_eq!(run().len(), 3);
    }

    #[test]
    fn items_are_ordered_by_severity() {
        let keys: Vec<_> = run().into_iter().map(|i| i.key).collect();
        assert_eq!(keys, ["AVG-2:bar", "AVG-1:foo", "AVG-6:foo"]);
    }

    #[test]
    fn html_is_a_parse_error() {
        assert!(matches!(parse_tracker(HTML), Err(AdvisoryError::Parse(_))));
    }

    #[test]
    fn truncated_json_is_a_parse_error() {
        assert!(matches!(
            parse_tracker(TRUNCATED),
            Err(AdvisoryError::Parse(_))
        ));
        assert!(parse_tracker(b"").is_err());
        assert!(parse_tracker(b"{\"a\":1}").is_err());
    }

    #[test]
    fn nine_thousand_groups_are_refused() {
        let body = format!("[{}]", vec!["{\"name\":\"AVG-1\"}"; 9000].join(","));
        assert!(matches!(
            parse_tracker(body.as_bytes()),
            Err(AdvisoryError::TooManyGroups)
        ));
        let ok = format!("[{}]", vec!["{\"name\":\"AVG-1\"}"; 8192].join(","));
        assert_eq!(parse_tracker(ok.as_bytes()).expect("ok").len(), 8192);
    }
}
