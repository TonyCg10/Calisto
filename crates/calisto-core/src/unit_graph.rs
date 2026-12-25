//! Unit dependency graph and the protected rule's reach (F6 spec 5): `reach`, `protected_by`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use calisto_proto::Scope;

use crate::protected::is_protected_with;
use crate::units::scope_word;

/// Walks stop here, like `boot_closure`.
const MAX_VISITED: usize = 4096;
/// Bounds for text read by `from_show`: nodes, and entries in one list.
const MAX_NODES: usize = 16_384;
const MAX_LIST: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitNode {
    /// `Id` first, then the other `Names`.
    pub names: Vec<String>,
    pub enabled: String,
    pub active: String,
    pub required_by: Vec<String>,
    pub bound_by: Vec<String>,
    pub requisite_of: Vec<String>,
    pub consists_of: Vec<String>,
    pub wanted_by: Vec<String>,
    pub triggered_by: Vec<String>,
    pub triggers: Vec<String>,
    pub description: String,
    pub fragment: String,
}

impl UnitNode {
    fn is_active(&self) -> bool {
        matches!(self.active.as_str(), "active" | "activating" | "reloading")
    }
}

/// Nodes keyed by every name of a unit; an alias reaches the same data as the `Id`.
#[derive(Debug, Clone, Default)]
pub struct UnitGraph {
    nodes: BTreeMap<String, UnitNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitOpKind {
    Disable,
    Mask,
    Stop,
}

/// The walk passed 4096 units; the caller refuses the action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

impl UnitGraph {
    /// A node without names is dropped.
    pub fn insert(&mut self, node: &UnitNode) {
        for name in &node.names {
            self.nodes.insert(name.clone(), node.clone());
        }
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&UnitNode> {
        self.nodes.get(name)
    }

    /// Parses `systemctl show -p Id,Names,…` blocks separated by blank lines. For fixtures and tests.
    #[must_use]
    pub fn from_show(text: &str) -> UnitGraph {
        let mut graph = UnitGraph::default();
        let mut count = 0;
        for block in text.split("\n\n") {
            let mut id = "";
            let mut node = UnitNode::default();
            let mut names = Vec::new();
            for line in block.lines() {
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let list = || {
                    value
                        .split_whitespace()
                        .take(MAX_LIST)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                };
                match key {
                    "Id" => id = value,
                    "Names" => names = list(),
                    "RequiredBy" => node.required_by = list(),
                    "BoundBy" => node.bound_by = list(),
                    "RequisiteOf" => node.requisite_of = list(),
                    "ConsistsOf" => node.consists_of = list(),
                    "WantedBy" => node.wanted_by = list(),
                    "TriggeredBy" => node.triggered_by = list(),
                    "Triggers" => node.triggers = list(),
                    "ActiveState" => value.clone_into(&mut node.active),
                    "UnitFileState" => value.clone_into(&mut node.enabled),
                    "Description" => value.clone_into(&mut node.description),
                    "FragmentPath" => value.clone_into(&mut node.fragment),
                    _ => {}
                }
            }
            if id.is_empty() {
                continue;
            }
            count += 1;
            if count > MAX_NODES {
                break;
            }
            node.names.push(id.to_owned());
            node.names
                .extend(names.into_iter().filter(|name| name != id));
            graph.insert(&node);
        }
        graph
    }

    fn canonical<'a>(&'a self, name: &'a str) -> &'a str {
        self.get(name)
            .and_then(|node| node.names.first())
            .map_or(name, String::as_str)
    }
}

/// The units an action on `unit` reaches, canonical names, sorted and unique.
///
/// A unit the graph does not know is included by name and not expanded.
///
/// # Errors
/// `TooLarge` when the walk passes 4096 units.
pub fn reach(graph: &UnitGraph, unit: &str, op: UnitOpKind) -> Result<Vec<String>, TooLarge> {
    let start = graph.canonical(unit).to_owned();
    let mut seen = BTreeSet::from([start.clone()]);
    let Some(first) = graph.get(unit) else {
        return Ok(vec![start]);
    };
    let add = |name: &str, seen: &mut BTreeSet<String>| -> Result<bool, TooLarge> {
        let name = graph.canonical(name);
        if seen.contains(name) {
            return Ok(false);
        }
        if seen.len() >= MAX_VISITED {
            return Err(TooLarge);
        }
        seen.insert(name.to_owned());
        Ok(true)
    };
    if op != UnitOpKind::Stop {
        for next in &first.triggers {
            add(next, &mut seen)?;
        }
    }
    if op != UnitOpKind::Disable {
        let mut queue = VecDeque::from([unit.to_owned()]);
        while let Some(name) = queue.pop_front() {
            let Some(node) = graph.get(&name) else {
                continue;
            };
            let consists: &[String] = if op == UnitOpKind::Stop {
                &node.consists_of
            } else {
                &[]
            };
            let nexts = [&node.required_by, &node.bound_by, &node.requisite_of]
                .into_iter()
                .map(Vec::as_slice)
                .chain([consists])
                .flatten();
            for next in nexts {
                let known = graph.get(next);
                if op == UnitOpKind::Stop && known.is_some_and(|n| !n.is_active()) {
                    continue;
                }
                if add(next, &mut seen)? && known.is_some() {
                    queue.push_back(next.clone());
                }
            }
        }
    }
    Ok(seen.into_iter().collect())
}

/// The units of the reach that are protected: any of a unit's names is named or in `extra`, or
/// `<scope>:<name>` is in `own`. Each hit is the name that matched (an alias, when that is the one),
/// sorted and unique.
///
/// # Errors
/// `TooLarge`, see [`reach`].
pub fn protected_by(
    graph: &UnitGraph,
    scope: Scope,
    unit: &str,
    op: UnitOpKind,
    extra: &[String],
    own: &[String],
) -> Result<Vec<String>, TooLarge> {
    let word = scope_word(scope);
    let mut hits = BTreeSet::new();
    for name in reach(graph, unit, op)? {
        let names: &[String] = graph.get(&name).map_or(&[], |node| node.names.as_slice());
        let own_name = |n: &str| {
            own.iter()
                .any(|o| o.strip_prefix(word).and_then(|r| r.strip_prefix(':')) == Some(n))
        };
        let hit = std::iter::once(&name)
            .chain(names)
            .find(|n| is_protected_with(n, extra) || own_name(n));
        if let Some(hit) = hit {
            hits.insert(hit.clone());
        }
    }
    Ok(hits.into_iter().collect())
}

#[cfg(test)]
mod unit_graph_tests {
    use super::*;
    use UnitOpKind::{Disable, Mask, Stop};

    const SYSTEM: &str = include_str!("../tests/fixtures/units/system.show");
    const USER: &str = include_str!("../tests/fixtures/units/user.show");

    fn sys() -> UnitGraph {
        UnitGraph::from_show(SYSTEM)
    }

    fn check(g: &UnitGraph, scope: Scope, unit: &str, op: UnitOpKind) -> Vec<String> {
        protected_by(g, scope, unit, op, &[], &[]).unwrap()
    }

    fn node(name: &str, active: bool) -> UnitNode {
        UnitNode {
            names: vec![name.to_owned()],
            active: if active { "active" } else { "inactive" }.to_owned(),
            ..UnitNode::default()
        }
    }

    #[test]
    fn system_dbus_socket_stop_reaches_the_bus_clients() {
        let hits = check(&sys(), Scope::System, "dbus.socket", Stop);
        for want in [
            "NetworkManager.service",
            "dbus-broker.service",
            "wpa_supplicant.service",
        ] {
            assert!(hits.iter().any(|h| h == want), "{want} in {hits:?}");
        }
        for op in [Mask, Disable] {
            assert!(
                check(&sys(), Scope::System, "dbus.socket", op)
                    .contains(&"dbus-broker.service".to_owned())
            );
        }
    }

    #[test]
    fn the_journald_dev_log_socket_stop_is_free_and_mask_is_not() {
        let g = sys();
        let s = "systemd-journald-dev-log.socket";
        assert!(check(&g, Scope::System, s, Stop).is_empty());
        assert_eq!(
            check(&g, Scope::System, s, Mask),
            ["systemd-journald.service"]
        );
        assert_eq!(
            check(&g, Scope::System, s, Disable),
            ["systemd-journald.service"]
        );
    }

    #[test]
    fn user_dbus_socket_stop_reaches_the_broker() {
        let hits = check(
            &UnitGraph::from_show(USER),
            Scope::User,
            "dbus.socket",
            Stop,
        );
        assert!(hits.contains(&"dbus-broker.service".to_owned()), "{hits:?}");
    }

    #[test]
    fn avahi_reaches_nothing_protected() {
        let g = sys();
        for unit in ["avahi-daemon.service", "avahi-daemon.socket"] {
            for op in [Disable, Mask, Stop] {
                assert!(
                    check(&g, Scope::System, unit, op).is_empty(),
                    "{unit} {op:?}"
                );
            }
        }
    }

    #[test]
    fn every_named_unit_is_refused_for_every_op() {
        let g = sys();
        let mut names: Vec<&str> = crate::protected::NAMED.to_vec();
        names.push("user@1000.service");
        for name in names {
            let graph = if g.get(name).is_some() {
                g.clone()
            } else {
                let mut one = UnitGraph::default();
                one.insert(&node(name, true));
                one
            };
            for op in [Disable, Mask, Stop] {
                let hits = check(&graph, Scope::System, name, op);
                assert!(!hits.is_empty(), "{name} {op:?}");
            }
        }
    }

    #[test]
    fn an_alias_of_a_protected_unit_is_protected() {
        let g = sys();
        for op in [Disable, Mask, Stop] {
            assert!(
                !check(&g, Scope::System, "dbus-org.freedesktop.login1.service", op).is_empty(),
                "{op:?}"
            );
            assert!(
                !check(
                    &g,
                    Scope::System,
                    "dbus-org.freedesktop.resolve1.service",
                    op
                )
                .is_empty()
            );
        }
        // The canonical name is not named; only an alias is, and nothing points at it.
        let mut one = UnitGraph::default();
        one.insert(&UnitNode {
            names: vec![
                "odd.service".to_owned(),
                "systemd-logind.service".to_owned(),
            ],
            ..node("odd.service", true)
        });
        assert_eq!(
            check(&one, Scope::System, "odd.service", Stop),
            ["systemd-logind.service"]
        );
    }

    #[test]
    fn the_own_unit_is_protected() {
        let mut g = UnitGraph::default();
        g.insert(&node("term.service", true));
        let own = ["system:term.service".to_owned()];
        let hit = |scope| protected_by(&g, scope, "term.service", Stop, &[], &own).unwrap();
        assert_eq!(hit(Scope::System), ["term.service"]);
        assert!(hit(Scope::User).is_empty());
    }

    #[test]
    fn a_config_entry_extends_and_cannot_shorten() {
        let g = sys();
        let extra = ["avahi-daemon.service".to_owned()];
        let hits =
            protected_by(&g, Scope::System, "avahi-daemon.service", Stop, &extra, &[]).unwrap();
        assert_eq!(hits, ["avahi-daemon.service"]);
        let extra = ["other.service".to_owned()];
        assert!(
            !protected_by(&g, Scope::System, "niri.service", Stop, &extra, &[])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_cycle_ends() {
        let mut g = UnitGraph::default();
        let mut a = node("a.service", true);
        let mut b = node("b.service", true);
        a.required_by = vec!["b.service".to_owned()];
        b.required_by = vec!["a.service".to_owned()];
        g.insert(&a);
        g.insert(&b);
        assert_eq!(
            reach(&g, "a.service", Stop).unwrap(),
            ["a.service", "b.service"]
        );
    }

    #[test]
    fn a_long_chain_is_too_large() {
        let mut g = UnitGraph::default();
        for i in 0..6000 {
            let mut n = node(&format!("n{i}.service"), true);
            n.required_by = vec![format!("n{}.service", i + 1)];
            g.insert(&n);
        }
        assert_eq!(reach(&g, "n0.service", Stop), Err(TooLarge));
        assert_eq!(reach(&g, "n0.service", Mask), Err(TooLarge));
    }

    #[test]
    fn stop_walks_only_through_active_units() {
        let mut g = UnitGraph::default();
        let mut a = node("a.service", true);
        let mut b = node("b.service", false);
        a.required_by = vec!["b.service".to_owned()];
        b.required_by = vec!["c.service".to_owned()];
        g.insert(&a);
        g.insert(&b);
        assert_eq!(reach(&g, "a.service", Stop).unwrap(), ["a.service"]);
        assert_eq!(
            reach(&g, "a.service", Mask).unwrap(),
            ["a.service", "b.service", "c.service"]
        );
    }
}
