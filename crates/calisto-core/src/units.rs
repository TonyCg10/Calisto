//! Systemd unit facts to `services` items: boot closure, bounds, protected marks.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use calisto_proto::{MAX_ITEMS, Scope, ServiceItem, bound_list, bound_text};

use crate::protected::is_protected;

/// Units visited when walking `Wants` and `Requires`; a larger graph is cut, not trusted.
const MAX_VISITED: usize = 4096;
/// Characters read from a description before the protocol bound; systemd text is not ours.
const MAX_DESCRIPTION_CHARS: usize = 10_000;
const KINDS: [&str; 3] = [".service", ".socket", ".timer"];

/// What systemd says about one unit, before bounds are applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitFacts {
    pub name: String,
    pub scope: Scope,
    pub description: String,
    pub fragment: Option<String>,
    pub enabled: String,
    pub active: String,
    pub required_by: Vec<String>,
    /// `<type>:<address>` from a socket unit's `Listen`.
    pub listens: Vec<String>,
}

/// The word of a scope in keys.
#[must_use]
pub fn scope_word(scope: Scope) -> &'static str {
    match scope {
        Scope::System => "system",
        Scope::User => "user",
    }
}

/// Units reachable from `roots` through `wants` (the union of `Wants` and `Requires`), roots
/// included, breadth first, at most 4096 visited. A cycle ends because a unit is visited once.
#[must_use]
pub fn boot_closure(roots: &[&str], wants: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    for root in roots {
        if seen.len() < MAX_VISITED && seen.insert((*root).to_owned()) {
            queue.push_back((*root).to_owned());
        }
    }
    while let Some(unit) = queue.pop_front() {
        for next in wants.get(&unit).into_iter().flatten() {
            if seen.len() >= MAX_VISITED {
                return seen;
            }
            if seen.insert(next.clone()) {
                queue.push_back(next.clone());
            }
        }
    }
    seen
}

/// Units nobody installed: no unit file behind them (`run-u12.service`, bus-activated
/// `dbus-:1.5-x@0.service`), or an instance of a template that is not enabled (`coredump@1-2.service`).
fn is_transient(unit: &UnitFacts) -> bool {
    let enabled = unit.enabled.starts_with("enabled");
    let backed = unit.fragment.is_some() && !unit.enabled.is_empty() && unit.enabled != "transient";
    let instance = unit.name.contains('@');
    !enabled && (!backed || instance)
}

/// Items for the services, sorted by key. `at_boot` holds `<scope>:<unit>` keys; `owners`
/// maps a fragment path to its package. Templates and kinds other than service, socket and
/// timer are left out.
#[must_use]
pub fn service_items(
    units: &[UnitFacts],
    at_boot: &BTreeSet<String>,
    owners: &BTreeMap<String, String>,
) -> Vec<ServiceItem> {
    let mut items = BTreeMap::new();
    for unit in units {
        if unit.name.contains("@.") || !KINDS.iter().any(|kind| unit.name.ends_with(kind)) {
            continue;
        }
        if is_transient(unit) {
            continue;
        }
        let key = format!("{}:{}", scope_word(unit.scope), unit.name);
        let mut required_by = unit.required_by.clone();
        required_by.sort_unstable();
        required_by.dedup();
        let (required_by, required_by_more) =
            bound_list(required_by.iter().map(|name| bound_text(name)).collect());
        let (listens, listens_more) =
            bound_list(unit.listens.iter().map(|text| bound_text(text)).collect());
        let description: String = unit
            .description
            .chars()
            .take(MAX_DESCRIPTION_CHARS)
            .collect();
        let item = ServiceItem {
            package: unit
                .fragment
                .as_ref()
                .and_then(|path| owners.get(path))
                .map(|package| bound_text(package)),
            at_boot: at_boot.contains(&key),
            protected: is_protected(&unit.name),
            unit: bound_text(&unit.name),
            scope: unit.scope,
            description: bound_text(&description),
            enabled: bound_text(&unit.enabled),
            active: bound_text(&unit.active),
            required_by,
            required_by_more,
            listens,
            listens_more,
            key: key.clone(),
            protected_by: None,
            protected_by_more: 0,
            triggered_by: None,
            triggered_by_more: 0,
        };
        items.insert(key, item);
    }
    items.into_values().take(MAX_ITEMS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wants(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(unit, list)| {
                (
                    (*unit).to_owned(),
                    list.iter().map(|name| (*name).to_owned()).collect(),
                )
            })
            .collect()
    }

    fn facts(name: &str) -> UnitFacts {
        UnitFacts {
            name: name.to_owned(),
            scope: Scope::System,
            description: String::new(),
            fragment: None,
            enabled: "enabled".to_owned(),
            active: "active".to_owned(),
            required_by: Vec::new(),
            listens: Vec::new(),
        }
    }

    #[test]
    fn the_boot_closure_follows_wants_and_requires() {
        let map = wants(&[
            ("default.target", &["multi-user.target"]),
            ("multi-user.target", &["sshd.service", "cron.service"]),
            ("sshd.service", &["sshd.socket"]),
            ("other.target", &["lonely.service"]),
        ]);
        let closure = boot_closure(&["default.target"], &map);
        for name in [
            "default.target",
            "multi-user.target",
            "sshd.service",
            "cron.service",
            "sshd.socket",
        ] {
            assert!(closure.contains(name), "{name}");
        }
        assert!(!closure.contains("lonely.service"));
    }

    #[test]
    fn a_cycle_ends() {
        let map = wants(&[("a", &["b"]), ("b", &["a", "b"])]);
        assert_eq!(boot_closure(&["a"], &map).len(), 2);
    }

    #[test]
    fn the_closure_stops_at_4096() {
        let names: Vec<String> = (0..6000).map(|n| format!("u{n}.service")).collect();
        let mut map = BTreeMap::new();
        map.insert("root".to_owned(), names);
        assert_eq!(boot_closure(&["root"], &map).len(), 4096);
    }

    #[test]
    fn a_template_unit_is_left_out() {
        let units = [
            facts("getty@.service"),
            facts("getty@tty1.service"),
            facts("sshd.service"),
            facts("home.mount"),
        ];
        let items = service_items(&units, &BTreeSet::new(), &BTreeMap::new());
        let keys: Vec<&str> = items.iter().map(|item| item.key.as_str()).collect();
        assert_eq!(keys, ["system:getty@tty1.service", "system:sshd.service"]);
    }

    #[test]
    fn a_description_of_ten_thousand_characters_is_bounded() {
        let mut unit = facts("big.service");
        unit.description = "é".repeat(10_000);
        unit.required_by = (0..100).map(|n| format!("r{n:03}.target")).collect();
        unit.listens = (0..40).map(|n| format!("Stream:{n}")).collect();
        let items = service_items(&[unit], &BTreeSet::new(), &BTreeMap::new());
        assert_eq!(items[0].description.encode_utf16().count(), 512);
        assert_eq!(items[0].required_by.len(), 32);
        assert_eq!(items[0].required_by_more, 68);
        assert_eq!(items[0].listens_more, 8);
    }

    #[test]
    fn boot_package_and_protection_are_filled_in() {
        let mut unit = facts("dbus.service");
        unit.fragment = Some("/usr/lib/systemd/system/dbus.service".to_owned());
        let at_boot = BTreeSet::from(["system:dbus.service".to_owned()]);
        let owners = BTreeMap::from([(
            "/usr/lib/systemd/system/dbus.service".to_owned(),
            "dbus".to_owned(),
        )]);
        let items = service_items(&[unit, facts("x.timer")], &at_boot, &owners);
        assert!(items[0].at_boot && items[0].protected);
        assert_eq!(items[0].package.as_deref(), Some("dbus"));
        assert!(!items[1].at_boot && items[1].package.is_none());
    }

    #[test]
    fn transient_units_and_idle_instances_are_left_out() {
        let backed = |name: &str, enabled: &str| UnitFacts {
            fragment: Some(format!("/usr/lib/systemd/system/{name}")),
            enabled: enabled.to_owned(),
            ..facts(name)
        };
        let transient = UnitFacts {
            enabled: String::new(),
            ..facts("dbus-:1.128-org.a11y@0.service")
        };
        let units = [
            transient,
            backed("systemd-coredump@1-2-x.service", "static"),
            backed("getty@tty1.service", "enabled"),
            backed("sshd.service", "enabled"),
            backed("static.service", "static"),
        ];
        let items = service_items(&units, &BTreeSet::new(), &BTreeMap::new());
        let names: Vec<&str> = items.iter().map(|i| i.unit.as_str()).collect();
        assert_eq!(
            names,
            ["getty@tty1.service", "sshd.service", "static.service"]
        );
    }
}
