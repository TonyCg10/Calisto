//! Rule validation in refusal order (spec 6.1, B4, B8, B9).

use super::rule::{Dest, IpNet, Rule, v4, v6};
use super::store::{MAX_PER_APP, MAX_RULES};
use crate::net::hostname::valid_hostname;
use crate::protected::is_network_protected;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Protected,
    SelfTarget,
    UnblockableKind,
    NeverDestination,
    BadName,
    Limit,
    Duplicate,
}

impl Refusal {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Protected => "protected",
            Refusal::SelfTarget => "self",
            Refusal::UnblockableKind => "unblockable_kind",
            Refusal::NeverDestination => "never_destination",
            Refusal::BadName => "bad_name",
            Refusal::Limit => "limit",
            Refusal::Duplicate => "duplicate",
        }
    }
}

/// Lower case, one trailing dot removed.
#[must_use]
pub fn normalize_name(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

fn key_unit(app: &str) -> Option<&str> {
    app.strip_prefix("unit:system:")
        .or_else(|| app.strip_prefix("unit:user:"))
}

fn blockable(app: &str) -> bool {
    if app.len() > 255 || app.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    [
        "flatpak:",
        "desktop:",
        "profile:",
        "unit:system:",
        "unit:user:",
    ]
    .iter()
    .any(|p| app.strip_prefix(p).is_some_and(|id| !id.is_empty()))
}

fn never_net(n: &IpNet) -> bool {
    let loop4 = IpNet::new(v4(127, 0, 0, 0), 8);
    let loop6 = v6("::1").and_then(|a| IpNet::new(a, 128));
    let mapped = v6("::ffff:127.0.0.0").and_then(|a| IpNet::new(a, 104));
    [loop4, loop6, mapped]
        .into_iter()
        .flatten()
        .any(|l| l.overlaps(n))
        || (n.addr.is_unspecified() && n.prefix == if n.addr.is_ipv4() { 32 } else { 128 })
}

fn same_dest(left: &Dest, right: &Dest) -> bool {
    match (left, right) {
        (
            Dest::Name {
                name: left_name,
                subdomains: left_sub,
            },
            Dest::Name {
                name: right_name,
                subdomains: right_sub,
            },
        ) => left_sub == right_sub && normalize_name(left_name) == normalize_name(right_name),
        _ => left == right,
    }
}

/// Check a new rule against the existing ones. Order of checks = order of `Refusal`.
///
/// # Errors
/// The first `Refusal` the rule meets.
pub fn validate(
    rules: &[Rule],
    app: &str,
    unit: Option<&str>,
    dest: &Dest,
    requester: Option<&str>,
) -> Result<(), Refusal> {
    if unit.is_some_and(is_network_protected) || key_unit(app).is_some_and(is_network_protected) {
        return Err(Refusal::Protected);
    }
    if requester == Some(app) {
        return Err(Refusal::SelfTarget);
    }
    if !blockable(app) {
        return Err(Refusal::UnblockableKind);
    }
    match dest {
        Dest::Name { name, .. } => {
            let n = normalize_name(name);
            if n == "localhost" || n.ends_with(".localhost") {
                return Err(Refusal::NeverDestination);
            }
        }
        Dest::Addr(net) if never_net(net) => return Err(Refusal::NeverDestination),
        _ => {}
    }
    if let Dest::Name { name, .. } = dest
        && !valid_hostname(name)
    {
        return Err(Refusal::BadName);
    }
    if rules.len() >= MAX_RULES || rules.iter().filter(|r| r.app == app).count() >= MAX_PER_APP {
        return Err(Refusal::Limit);
    }
    if rules
        .iter()
        .any(|r| r.app == app && same_dest(&r.dest, dest))
    {
        return Err(Refusal::Duplicate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netrule::RuleId;

    const APP: &str = "desktop:foo";

    fn rule(k: u32, app: &str, dest: Dest) -> Rule {
        Rule {
            id: RuleId(k),
            app: app.into(),
            dest,
            created: 1,
            kept: Some(2),
        }
    }
    fn name(n: &str, s: bool) -> Dest {
        Dest::Name {
            name: n.into(),
            subdomains: s,
        }
    }
    fn addr(s: &str) -> Dest {
        Dest::Addr(IpNet::parse(s).unwrap())
    }

    #[test]
    fn every_refusal_has_its_code() {
        use Refusal::*;
        let all = [
            (Protected, "protected"),
            (SelfTarget, "self"),
            (UnblockableKind, "unblockable_kind"),
            (NeverDestination, "never_destination"),
            (BadName, "bad_name"),
            (Limit, "limit"),
            (Duplicate, "duplicate"),
        ];
        for (r, c) in all {
            assert_eq!(r.code(), c);
        }
    }

    #[test]
    fn network_protected_units_are_refused() {
        let units = [
            "greetd.service",
            "systemd-logind.service",
            "dbus.service",
            "dbus-broker.service",
            "polkit.service",
            "NetworkManager.service",
            "systemd-resolved.service",
            "systemd-journald.service",
            "niri.service",
            "celestina.service",
            "calistod.service",
            "calisto-session.service",
            "wpa_supplicant.service",
            "iwd.service",
            "systemd-networkd.service",
            "systemd-timesyncd.service",
            "chronyd.service",
            "dhcpcd.service",
            "ModemManager.service",
            "user@1000.service",
        ];
        for u in units {
            assert_eq!(
                validate(&[], APP, Some(u), &Dest::All, None),
                Err(Refusal::Protected),
                "{u}"
            );
            for scope in ["system", "user"] {
                let key = format!("unit:{scope}:{u}");
                assert_eq!(
                    validate(&[], &key, None, &Dest::All, None),
                    Err(Refusal::Protected),
                    "{key}"
                );
            }
        }
        assert_eq!(
            validate(&[], "unit:system:sshd.service", None, &Dest::All, None),
            Ok(())
        );
    }

    #[test]
    fn exe_keys_are_unblockable() {
        for k in [
            "exe:/usr/bin/curl",
            "unknown:x",
            "weird",
            "desktop:",
            "flatpak:",
            "desktop:a\nb",
        ] {
            assert_eq!(
                validate(&[], k, None, &Dest::All, None),
                Err(Refusal::UnblockableKind),
                "{k}"
            );
        }
        let long = format!("desktop:{}", "a".repeat(256));
        assert_eq!(
            validate(&[], &long, None, &Dest::All, None),
            Err(Refusal::UnblockableKind)
        );
        for k in [
            "flatpak:org.x.Y",
            "desktop:foo",
            "profile:p",
            "unit:user:foo.service",
        ] {
            assert_eq!(validate(&[], k, None, &Dest::All, None), Ok(()), "{k}");
        }
    }

    #[test]
    fn loopback_and_localhost_are_never_destinations() {
        for n in ["localhost", "LOCALHOST.", "a.localhost", "x.Localhost."] {
            assert_eq!(
                validate(&[], APP, None, &name(n, false), None),
                Err(Refusal::NeverDestination),
                "{n}"
            );
        }
        for a in [
            "127.0.0.1",
            "127.0.0.0/8",
            "127.1.2.3/32",
            "0.0.0.0/0",
            "::1",
            "::/0",
            "::ffff:127.0.0.1",
            "::ffff:7f00:0/104",
            "0.0.0.0",
            "::",
        ] {
            assert_eq!(
                validate(&[], APP, None, &addr(a), None),
                Err(Refusal::NeverDestination),
                "{a}"
            );
        }
        assert_eq!(validate(&[], APP, None, &addr("10.0.0.0/8"), None), Ok(()));
        assert_eq!(
            validate(&[], APP, None, &name("notlocalhost", false), None),
            Ok(())
        );
        assert_eq!(
            validate(&[], APP, None, &name("bad name", false), None),
            Err(Refusal::BadName)
        );
        assert_eq!(
            validate(&[], APP, None, &name("", false), None),
            Err(Refusal::BadName)
        );
    }

    #[test]
    fn the_requester_cannot_block_itself() {
        assert_eq!(
            validate(&[], APP, None, &Dest::All, Some(APP)),
            Err(Refusal::SelfTarget)
        );
        assert_eq!(
            validate(&[], APP, None, &Dest::All, Some("desktop:other")),
            Ok(())
        );
    }

    #[test]
    fn limits_256_and_64() {
        let mut rules: Vec<Rule> = (0..64)
            .map(|i| rule(i + 1, APP, addr(&format!("10.0.{i}.0/24"))))
            .collect();
        assert_eq!(
            validate(&rules, APP, None, &addr("11.0.0.0/8"), None),
            Err(Refusal::Limit)
        );
        assert_eq!(
            validate(&rules, "desktop:bar", None, &addr("11.0.0.0/8"), None),
            Ok(())
        );
        for i in 0..192u32 {
            rules.push(rule(
                100 + i,
                &format!("desktop:a{}", i / 60),
                addr(&format!("10.1.{i}.0/24")),
            ));
        }
        assert_eq!(rules.len(), 256);
        assert_eq!(
            validate(&rules, "desktop:bar", None, &addr("11.0.0.0/8"), None),
            Err(Refusal::Limit)
        );
    }

    #[test]
    fn duplicate_rule_is_refused() {
        let rules = vec![
            rule(1, APP, name("example.com", false)),
            rule(2, APP, Dest::All),
            rule(3, APP, addr("10.0.0.0/8")),
        ];
        for d in [name("EXAMPLE.com.", false), Dest::All, addr("10.0.0.0/8")] {
            assert_eq!(
                validate(&rules, APP, None, &d, None),
                Err(Refusal::Duplicate)
            );
        }
        assert_eq!(
            validate(&rules, APP, None, &name("example.com", true), None),
            Ok(())
        );
        assert_eq!(
            validate(&rules, "desktop:bar", None, &Dest::All, None),
            Ok(())
        );
    }
}
