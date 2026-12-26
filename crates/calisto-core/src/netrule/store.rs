//! rules.json encode/decode (strict, bounded) and the starts counter.

use super::rule::{Dest, IpNet, Rule, RuleId};
use super::validate::{normalize_name, validate};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const MAX_FILE: usize = 64 * 1024;
pub const MAX_RULES: usize = 256;
pub const MAX_PER_APP: usize = 64;
/// Running this long resets the failed-starts counter.
pub const HEALTHY_AFTER: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum DestJson {
    Name(NameJson),
    Addr(AddrJson),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameJson {
    name: String,
    subdomains: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AddrJson {
    addr: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleJson {
    id: String,
    app: String,
    dest: Option<DestJson>,
    created: u64,
    kept: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileJson {
    version: u32,
    rules: Vec<RuleJson>,
}

/// Only kept rules; a pending rule never reaches the file.
#[must_use]
pub fn encode(rules: &[Rule]) -> Vec<u8> {
    let rules = rules
        .iter()
        .filter_map(|r| {
            let kept = r.kept?;
            let dest = match &r.dest {
                Dest::All => None,
                Dest::Name { name, subdomains } => Some(DestJson::Name(NameJson {
                    name: name.clone(),
                    subdomains: *subdomains,
                })),
                Dest::Addr(n) => Some(DestJson::Addr(AddrJson {
                    addr: n.to_string(),
                })),
            };
            Some(RuleJson {
                id: r.id.to_string(),
                app: r.app.clone(),
                dest,
                created: r.created,
                kept,
            })
        })
        .collect();
    serde_json::to_vec(&FileJson { version: 1, rules }).unwrap_or_default()
}

/// Parse `rules.json`, strictly: unknown fields, a wrong version and broken bounds are refused.
///
/// # Errors
/// What made the file unreadable, for the log.
pub fn decode(bytes: &[u8]) -> Result<Vec<Rule>, String> {
    if bytes.len() > MAX_FILE {
        return Err("rules file over 64 KiB".into());
    }
    let file: FileJson =
        serde_json::from_slice(bytes).map_err(|e| format!("bad rules file: {e}"))?;
    if file.version != 1 {
        return Err(format!("unsupported rules version {}", file.version));
    }
    if file.rules.len() > MAX_RULES {
        return Err("more than 256 rules".into());
    }
    let mut out: Vec<Rule> = Vec::with_capacity(file.rules.len());
    for r in file.rules {
        let id: RuleId =
            r.id.parse()
                .map_err(|()| format!("bad rule id {:?}", r.id))?;
        if out.iter().any(|o| o.id == id) {
            return Err(format!("duplicate rule id {id}"));
        }
        let dest = match r.dest {
            None => Dest::All,
            Some(DestJson::Name(n)) => {
                if normalize_name(&n.name) != n.name {
                    return Err(format!("rule {id}: name not normalized"));
                }
                Dest::Name {
                    name: n.name,
                    subdomains: n.subdomains,
                }
            }
            Some(DestJson::Addr(a)) => {
                let net = IpNet::parse(&a.addr).ok_or_else(|| format!("rule {id}: bad address"))?;
                if net.to_string() != a.addr {
                    return Err(format!("rule {id}: address not canonical"));
                }
                Dest::Addr(net)
            }
        };
        validate(&out, &r.app, None, &dest, None)
            .map_err(|e| format!("rule {id}: refused ({})", e.code()))?;
        out.push(Rule {
            id,
            app: r.app,
            dest,
            created: r.created,
            kept: Some(r.kept),
        });
    }
    Ok(out)
}

/// Counter at a start. Healthy (30 s running) resets; otherwise +1 and paused from 3.
#[must_use]
pub fn starts_after(previous: u32, healthy: bool) -> (u32, bool) {
    if healthy {
        (0, false)
    } else {
        let n = previous.saturating_add(1);
        (n, n >= 3)
    }
}

/// Tolerant: anything unreadable counts as 3 (paused, fail open).
#[must_use]
pub fn parse_starts(bytes: &[u8]) -> u32 {
    if bytes.len() > 16 {
        return 3;
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(3)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Rule> {
        vec![
            Rule {
                id: RuleId(1),
                app: "desktop:foo".into(),
                dest: Dest::All,
                created: 1_767_000_000,
                kept: Some(1_767_000_060),
            },
            Rule {
                id: RuleId(2),
                app: "desktop:foo".into(),
                dest: Dest::Name {
                    name: "example.com".into(),
                    subdomains: true,
                },
                created: 1,
                kept: Some(2),
            },
            Rule {
                id: RuleId(5),
                app: "flatpak:a.B".into(),
                dest: Dest::Addr(IpNet::parse("10.0.0.0/8").unwrap()),
                created: 1,
                kept: Some(2),
            },
        ]
    }

    #[test]
    fn rules_file_round_trips() {
        let rules = sample();
        let bytes = encode(&rules);
        assert_eq!(decode(&bytes).unwrap(), rules);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(r#""dest":null"#));
        assert!(text.contains(r#""addr":"10.0.0.0/8""#));
        assert!(text.starts_with(r#"{"version":1,"rules":["#));
    }

    #[test]
    fn pending_is_not_encoded() {
        let mut rules = sample();
        rules[1].kept = None;
        let back = decode(&encode(&rules)).unwrap();
        assert_eq!(back.len(), 2);
        assert!(back.iter().all(|r| r.id != RuleId(2)));
    }

    #[test]
    fn unknown_fields_are_refused() {
        for bad in [
            r#"{"version":1,"rules":[],"x":1}"#,
            r#"{"version":1,"rules":[{"id":"n1","app":"desktop:a","dest":null,"created":1,"kept":2,"x":1}]}"#,
            r#"{"version":1,"rules":[{"id":"n1","app":"desktop:a","dest":{"name":"a.b","subdomains":false,"x":1},"created":1,"kept":2}]}"#,
            r#"{"version":1,"rules":[{"id":"n1","app":"desktop:a","dest":{"addr":"10.0.0.0/8","x":1},"created":1,"kept":2}]}"#,
            r#"{"version":1,"rules":[{"id":"n1","app":"desktop:a","dest":null,"created":1}]}"#,
        ] {
            assert!(decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bad_rules_file_starts_open_and_is_kept() {
        assert!(decode(b"not json").is_err());
        assert!(decode(&vec![b' '; MAX_FILE + 1]).is_err());
        assert!(decode(br#"{"version":2,"rules":[]}"#).is_err());
        let rule = |id: &str, app: &str, dest: &str| {
            format!(
                r#"{{"version":1,"rules":[{{"id":"{id}","app":"{app}","dest":{dest},"created":1,"kept":2}}]}}"#
            )
        };
        assert!(decode(rule("n1", "exe:/bin/x", "null").as_bytes()).is_err());
        assert!(decode(rule("n1", "unit:system:iwd.service", "null").as_bytes()).is_err());
        assert!(decode(rule("n01", "desktop:a", "null").as_bytes()).is_err());
        assert!(decode(rule("n1", "desktop:a", r#"{"addr":"127.0.0.1"}"#).as_bytes()).is_err());
        assert!(decode(rule("n1", "desktop:a", r#"{"addr":"10.0.0.1/8"}"#).as_bytes()).is_err());
        assert!(
            decode(rule("n1", "desktop:a", r#"{"name":"A.com","subdomains":false}"#).as_bytes())
                .is_err()
        );
        assert!(decode(rule("n1", "desktop:a", "null").as_bytes()).is_ok());
        let dup = r#"{"version":1,"rules":[{"id":"n1","app":"desktop:a","dest":null,"created":1,"kept":2},{"id":"n1","app":"desktop:b","dest":null,"created":1,"kept":2}]}"#;
        assert!(decode(dup.as_bytes()).is_err());
        let one = r#"{"id":"n1","app":"desktop:a","dest":null,"created":1,"kept":2}"#;
        let many = format!(r#"{{"version":1,"rules":[{}]}}"#, vec![one; 257].join(","));
        assert!(decode(many.as_bytes()).is_err());
        assert!(decode(br#"{"version":1,"rules":[]}"#).unwrap().is_empty());
    }

    #[test]
    fn third_failed_start_pauses() {
        assert_eq!(starts_after(0, false), (1, false));
        assert_eq!(starts_after(1, false), (2, false));
        assert_eq!(starts_after(2, false), (3, true));
        assert_eq!(starts_after(u32::MAX, false), (u32::MAX, true));
    }

    #[test]
    fn thirty_healthy_seconds_reset_the_counter() {
        assert_eq!(HEALTHY_AFTER, Duration::from_secs(30));
        assert_eq!(starts_after(2, true), (0, false));
    }

    #[test]
    fn starts_file_is_parsed_tolerantly() {
        assert_eq!(parse_starts(b"2\n"), 2);
        assert_eq!(parse_starts(b""), 3);
        assert_eq!(parse_starts(b"x"), 3);
        assert_eq!(parse_starts(&[b'1'; 40]), 3);
    }
}
