//! Area `services`: systemd units of the system and user managers over D-Bus.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use calisto_core::{
    UnitFacts, UnitGraph, UnitOpKind, boot_closure, is_protected_with, protected_by, scope_word,
    service_items,
};
use calisto_proto::{Area, Scope, ServiceItem, bound_list, bound_text};
use zbus::blocking::{Connection, MessageIterator, connection::Builder};

use super::SourceError;
use crate::log::warn;
use crate::systemd::{
    READ_DEADLINE, SYSTEMD, calisto_own, fragment_description, graph_of, properties, read_scope,
    unit_roots,
};
use crate::{Context, Source, package_owners};

const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LISTS: usize = 4096;
const KINDS: [&str; 3] = [".service", ".socket", ".timer"];
const POLL: Duration = Duration::from_secs(60);
const COALESCE: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_millis(250);

fn listens(connection: &Connection, path: &str) -> Vec<String> {
    let Some(mut map) = properties(connection, SYSTEMD, path, "org.freedesktop.systemd1.Socket")
    else {
        return Vec::new();
    };
    let pairs = map
        .remove("Listen")
        .and_then(|value| Vec::<(String, String)>::try_from(value).ok())
        .unwrap_or_default();
    pairs
        .into_iter()
        .take(MAX_LISTS)
        .map(|(kind, address)| format!("{kind}:{address}"))
        .collect()
}

/// Facts of one manager, its `Wants`/`Requires` map, the unit its boot starts from and its graph.
type ScopeFacts = (
    Vec<UnitFacts>,
    BTreeMap<String, Vec<String>>,
    String,
    UnitGraph,
);

/// `default.target` is an alias on the system manager (`graphical.target`), and units are
/// listed under their real name, so the closure must start from what the alias resolves to.
fn default_target(connection: &Connection) -> String {
    connection
        .call_method(
            Some(SYSTEMD),
            MANAGER_PATH,
            Some(MANAGER),
            "GetDefaultTarget",
            &(),
        )
        .ok()
        .and_then(|reply| reply.body().deserialize::<String>().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "default.target".to_owned())
}

/// `Description=` of the unit file when the bus gave none (units that are not loaded have no
/// `Description` property; `LoadUnit` would change what systemd holds).
fn described(bus_text: String, fragment: &str, roots: &[PathBuf]) -> String {
    if bus_text.is_empty() && !fragment.is_empty() {
        fragment_description(fragment, roots).unwrap_or_default()
    } else {
        bus_text
    }
}

fn collect_scope(
    connection: &Connection,
    scope: Scope,
    roots: &[PathBuf],
) -> Result<ScopeFacts, SourceError> {
    let read = read_scope(connection, SYSTEMD, READ_DEADLINE).map_err(SourceError)?;
    let graph = graph_of(&read);
    let mut facts = BTreeMap::new();
    let mut wants = BTreeMap::new();
    for unit in read.loaded {
        wants.insert(unit.name.clone(), unit.wants);
        if !KINDS.iter().any(|kind| unit.name.ends_with(kind)) {
            continue;
        }
        let mut required_by = unit.required_by;
        required_by.extend(unit.wanted_by);
        required_by.extend(unit.bound_by);
        let listens = if unit.name.ends_with(".socket") {
            listens(connection, &unit.object)
        } else {
            Vec::new()
        };
        facts.insert(
            unit.name.clone(),
            UnitFacts {
                scope,
                description: described(unit.description, &unit.fragment, roots),
                fragment: (!unit.fragment.is_empty()).then_some(unit.fragment),
                enabled: unit.enabled,
                active: unit.active,
                required_by,
                listens,
                name: unit.name,
            },
        );
    }
    // Files that are not loaded: the file's state is all systemd has to say.
    for (path, state) in read.files {
        let Some(name) = path.rsplit('/').next().map(str::to_owned) else {
            continue;
        };
        if !KINDS.iter().any(|kind| name.ends_with(kind)) {
            continue;
        }
        match facts.get_mut(&name) {
            Some(known) if known.enabled.is_empty() => known.enabled = state,
            Some(_) => {}
            None => {
                facts.insert(
                    name.clone(),
                    UnitFacts {
                        name,
                        scope,
                        description: described(String::new(), &path, roots),
                        fragment: Some(path),
                        enabled: state,
                        active: "inactive".to_owned(),
                        required_by: Vec::new(),
                        listens: Vec::new(),
                    },
                );
            }
        }
    }
    Ok((
        facts.into_values().collect(),
        wants,
        default_target(connection),
        graph,
    ))
}

#[cfg(test)]
pub(crate) fn collect_scope_for_tests(
    connection: &Connection,
    scope: Scope,
    roots: &[PathBuf],
) -> Result<ScopeFacts, SourceError> {
    collect_scope(connection, scope, roots)
}

/// What a `services` item says about the protected rule and the triggers, from the graph of its
/// own scope: `protected_by` is `[]`, `[name]` when the unit itself is protected, or the units its
/// disable, mask or stop would reach (at most 32); `triggered_by` is the units that start it.
/// An action whose reach passes 4096 units is refused when asked, so a walk cut short adds nothing here.
pub(crate) fn fill_protection(
    items: &mut [ServiceItem],
    graphs: &BTreeMap<Scope, UnitGraph>,
    extra: &[String],
    own: &[String],
) {
    for item in items {
        let Some(graph) = graphs.get(&item.scope) else {
            continue;
        };
        let word = scope_word(item.scope);
        let own_name = |name: &str| {
            own.iter()
                .any(|o| o.strip_prefix(word).and_then(|r| r.strip_prefix(':')) == Some(name))
        };
        let aliases = graph
            .get(&item.unit)
            .map_or(&[][..], |node| node.names.as_slice());
        let itself = std::iter::once(&item.unit)
            .chain(aliases)
            .any(|name| is_protected_with(name, extra) || own_name(name));
        let mut hits = BTreeSet::new();
        if itself {
            hits.insert(item.unit.clone());
        } else {
            for op in [UnitOpKind::Disable, UnitOpKind::Mask, UnitOpKind::Stop] {
                if let Ok(by) = protected_by(graph, item.scope, &item.unit, op, extra, own) {
                    hits.extend(by);
                }
            }
        }
        let (list, more) = bound_list(hits.iter().map(|name| bound_text(name)).collect());
        item.protected_by = Some(list);
        item.protected_by_more = more;
        let mut triggers: Vec<String> = graph
            .get(&item.unit)
            .map(|node| node.triggered_by.clone())
            .unwrap_or_default();
        triggers.sort_unstable();
        triggers.dedup();
        let (list, more) = bound_list(triggers.iter().map(|name| bound_text(name)).collect());
        item.triggered_by = Some(list);
        item.triggered_by_more = more;
    }
}

/// Units of the managers on the given buses, `package` filled from `pacman -Qo`; `extra` is
/// `[protected] units` of the configuration.
///
/// # Errors
/// Both buses are absent, or a bus given failed or ran past its deadline.
pub fn collect_units(
    system: Option<&Connection>,
    user: Option<&Connection>,
    extra: &[String],
) -> Result<Vec<ServiceItem>, SourceError> {
    let roots = unit_roots();
    let mut units = Vec::new();
    let mut at_boot = BTreeSet::new();
    let mut graphs = BTreeMap::new();
    let mut reached = 0;
    for (connection, scope) in [(system, Scope::System), (user, Scope::User)] {
        let Some(connection) = connection else {
            continue;
        };
        // One bus failing is the area failing: half a list would drift.
        let (facts, wants, root, graph) = collect_scope(connection, scope, &roots)?;
        reached += 1;
        for name in boot_closure(&[root.as_str()], &wants) {
            at_boot.insert(format!("{}:{name}", scope_word(scope)));
        }
        units.extend(facts);
        graphs.insert(scope, graph);
    }
    if reached == 0 {
        return Err(SourceError("no systemd bus".to_owned()));
    }
    let paths: Vec<String> = units
        .iter()
        .filter_map(|unit| unit.fragment.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut items = service_items(&units, &at_boot, &package_owners(&paths));
    fill_protection(&mut items, &graphs, extra, &calisto_own());
    Ok(items)
}

fn connect(system: bool) -> Option<Connection> {
    let builder = if system {
        Builder::system()
    } else {
        Builder::session()
    };
    builder.ok()?.method_timeout(CALL_TIMEOUT).build().ok()
}

/// Wakes `wake` on `UnitFilesChanged` and `Reloading` until the connection ends; the thread
/// ends with the process, as a blocked iterator cannot be woken.
fn watch(connection: &Connection, wake: Sender<()>) {
    let connection = connection.clone();
    let spawned = thread::Builder::new()
        .name("calisto-systemd-watch".to_owned())
        .spawn(move || {
            for member in ["UnitFilesChanged", "Reloading"] {
                let Ok(rule) = rule(member) else { return };
                let Ok(iterator) = MessageIterator::for_match_rule(rule, &connection, Some(16))
                else {
                    return;
                };
                let wake = wake.clone();
                if thread::Builder::new()
                    .name("calisto-systemd-signal".to_owned())
                    .spawn(move || {
                        for message in iterator {
                            if message.is_err() || wake.send(()).is_err() {
                                return;
                            }
                        }
                    })
                    .is_err()
                {
                    return;
                }
            }
        });
    if spawned.is_err() {
        warn("cannot start the systemd watcher");
    }
}

fn rule(member: &'static str) -> Result<zbus::MatchRule<'static>, zbus::Error> {
    Ok(zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(SYSTEMD)?
        .interface(MANAGER)?
        .member(member)?
        .build())
}

/// Publishes the `services` area; refreshes on systemd's change signals and every 60 s.
pub struct ServicesSource;

impl Source for ServicesSource {
    fn area(&self) -> Area {
        Area::Services
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx))
    }
}

/// One read of both buses, for the offline command line.
///
/// # Errors
/// No bus could be reached.
pub fn collect_units_once() -> Result<Vec<ServiceItem>, SourceError> {
    let system = connect(true);
    let user = connect(false);
    collect_units(system.as_ref(), user.as_ref(), &[])
}

fn run(ctx: &Context) {
    let extra = ctx.config.protected.units.clone();
    let system = connect(true);
    let user = connect(false);
    if system.is_none() && user.is_none() {
        ctx.publisher
            .unavailable(Area::Services, "no system bus and no session bus");
        return;
    }
    let detail = match (&system, &user) {
        (None, _) => Some("no_system_bus"),
        (_, None) => Some("no_user_bus"),
        _ => None,
    };
    let (wake, woken) = mpsc::channel();
    for connection in system.iter().chain(user.iter()) {
        watch(connection, wake.clone());
    }
    let refresh = || match collect_units(system.as_ref(), user.as_ref(), &extra) {
        Ok(items) => {
            ctx.publisher.publish(&items);
            ctx.publisher.detail(Area::Services, detail);
        }
        Err(error) => ctx
            .publisher
            .unavailable(Area::Services, &error.to_string()),
    };
    refresh();
    let mut last_run = Instant::now();
    let mut dirty = false;
    while !ctx.shutdown.load(Ordering::Acquire) {
        match woken.recv_timeout(TICK) {
            Ok(()) => dirty = true,
            Err(RecvTimeoutError::Timeout) => {}
            // `wake` lives in this frame, so the channel cannot close.
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if last_run.elapsed() >= POLL {
            dirty = true;
        }
        if dirty && last_run.elapsed() >= COALESCE {
            while woken.try_recv().is_ok() {}
            dirty = false;
            refresh();
            last_run = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: &str = include_str!("../../../calisto-core/tests/fixtures/units/system.show");

    fn facts(name: &str, enabled: &str) -> UnitFacts {
        UnitFacts {
            name: name.to_owned(),
            scope: Scope::System,
            description: String::new(),
            fragment: Some(format!("/usr/lib/systemd/system/{name}")),
            enabled: enabled.to_owned(),
            active: "active".to_owned(),
            required_by: Vec::new(),
            listens: Vec::new(),
        }
    }

    fn filled(names: &[&str], extra: &[String]) -> Vec<ServiceItem> {
        let units: Vec<UnitFacts> = names.iter().map(|n| facts(n, "enabled")).collect();
        let mut items = service_items(&units, &BTreeSet::new(), &BTreeMap::new());
        let graphs = BTreeMap::from([(Scope::System, UnitGraph::from_show(SYSTEM))]);
        fill_protection(&mut items, &graphs, extra, &calisto_own());
        items
    }

    fn item<'a>(items: &'a [ServiceItem], unit: &str) -> &'a ServiceItem {
        items.iter().find(|i| i.unit == unit).expect("item")
    }

    #[test]
    fn units_dbus_socket_lists_the_protected_units_its_actions_reach() {
        let items = filled(&["dbus.socket"], &[]);
        let by = item(&items, "dbus.socket")
            .protected_by
            .clone()
            .expect("v4 field");
        for want in [
            "dbus-broker.service",
            "NetworkManager.service",
            "wpa_supplicant.service",
        ] {
            assert!(by.iter().any(|b| b == want), "{want} in {by:?}");
        }
        assert!(
            !item(&items, "dbus.socket").protected,
            "the socket itself is not named"
        );
    }

    #[test]
    fn units_a_named_unit_lists_itself_and_a_free_one_lists_nothing() {
        let items = filled(
            &[
                "dbus-broker.service",
                "avahi-daemon.socket",
                "snapper-cleanup.service",
            ],
            &[],
        );
        assert_eq!(
            item(&items, "dbus-broker.service").protected_by,
            Some(vec!["dbus-broker.service".to_owned()])
        );
        assert_eq!(
            item(&items, "avahi-daemon.socket").protected_by,
            Some(Vec::new())
        );
        assert_eq!(
            item(&items, "snapper-cleanup.service").triggered_by,
            Some(vec!["snapper-cleanup.timer".to_owned()])
        );
    }

    #[test]
    fn units_the_configuration_extends_the_protected_list() {
        let extra = vec!["avahi-daemon.service".to_owned()];
        let items = filled(&["avahi-daemon.socket"], &extra);
        let by = item(&items, "avahi-daemon.socket")
            .protected_by
            .clone()
            .expect("field");
        assert!(by.iter().any(|b| b == "avahi-daemon.service"), "{by:?}");
    }

    #[test]
    fn units_protected_by_holds_at_most_32_names_and_counts_the_rest() {
        let mut graph = UnitGraph::default();
        let clients: Vec<String> = (0..50).map(|n| format!("c{n:02}.service")).collect();
        let node = |name: &str, required_by: Vec<String>| calisto_core::UnitNode {
            names: vec![name.to_owned()],
            active: "active".to_owned(),
            required_by,
            ..calisto_core::UnitNode::default()
        };
        graph.insert(&node("hub.socket", clients.clone()));
        for client in &clients {
            graph.insert(&node(client, Vec::new()));
        }
        let mut items = service_items(
            &[facts("hub.socket", "enabled")],
            &BTreeSet::new(),
            &BTreeMap::new(),
        );
        let graphs = BTreeMap::from([(Scope::System, graph)]);
        fill_protection(&mut items, &graphs, &clients, &[]);
        assert_eq!(items[0].protected_by.as_ref().map(Vec::len), Some(32));
        assert_eq!(items[0].protected_by_more, 18);
    }
}
