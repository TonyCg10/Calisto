//! Area `services`: systemd units of the system and user managers over D-Bus.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use calisto_core::{UnitFacts, boot_closure, scope_word, service_items};
use calisto_proto::{Area, Scope, ServiceItem};
use zbus::blocking::{Connection, MessageIterator, connection::Builder};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

use super::SourceError;
use crate::log::warn;
use crate::{Context, Source, package_owners};

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// A whole collection past this stops reading units and keeps what it has.
const COLLECT_DEADLINE: Duration = Duration::from_secs(30);
const MAX_UNITS: usize = 4096;
const MAX_FILES: usize = 8192;
const MAX_LISTS: usize = 4096;
const KINDS: [&str; 3] = [".service", ".socket", ".timer"];
const POLL: Duration = Duration::from_secs(60);
const COALESCE: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_millis(250);

type LoadedUnit = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

fn list_units(connection: &Connection) -> Result<Vec<LoadedUnit>, SourceError> {
    let reply = manager_call(connection, "ListUnits")?;
    let body = reply.body();
    body.deserialize()
        .map_err(|error| SourceError(format!("systemd ListUnits: {error}")))
}

fn list_unit_files(connection: &Connection) -> Result<Vec<(String, String)>, SourceError> {
    let reply = manager_call(connection, "ListUnitFiles")?;
    let body = reply.body();
    body.deserialize()
        .map_err(|error| SourceError(format!("systemd ListUnitFiles: {error}")))
}

fn manager_call(connection: &Connection, method: &str) -> Result<zbus::Message, SourceError> {
    connection
        .call_method(Some(SYSTEMD), MANAGER_PATH, Some(MANAGER), method, &())
        .map_err(|error| SourceError(format!("systemd {method}: {error}")))
}

fn properties(
    connection: &Connection,
    path: &str,
    interface: &str,
) -> Option<HashMap<String, OwnedValue>> {
    let reply = connection
        .call_method(
            Some(SYSTEMD),
            path,
            Some(PROPERTIES),
            "GetAll",
            &(interface,),
        )
        .ok()?;
    reply.body().deserialize().ok()
}

fn text(map: &mut HashMap<String, OwnedValue>, key: &str) -> String {
    map.remove(key)
        .and_then(|value| String::try_from(value).ok())
        .unwrap_or_default()
}

fn names(map: &mut HashMap<String, OwnedValue>, key: &str) -> Vec<String> {
    map.remove(key)
        .and_then(|value| Vec::<String>::try_from(value).ok())
        .unwrap_or_default()
}

fn listens(connection: &Connection, path: &str) -> Vec<String> {
    let Some(mut map) = properties(connection, path, "org.freedesktop.systemd1.Socket") else {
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

/// Facts of one manager, its `Wants`/`Requires` map and the unit its boot starts from.
type ScopeFacts = (Vec<UnitFacts>, BTreeMap<String, Vec<String>>, String);

/// `default.target` is an alias on the system manager (`graphical.target`), and units are
/// listed under their real name, so the closure must start from what the alias resolves to.
fn default_target(connection: &Connection) -> String {
    manager_call(connection, "GetDefaultTarget")
        .ok()
        .and_then(|reply| reply.body().deserialize::<String>().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "default.target".to_owned())
}

fn collect_scope(connection: &Connection, scope: Scope) -> Result<ScopeFacts, SourceError> {
    let started = Instant::now();
    let loaded = list_units(connection)?;
    let files = list_unit_files(connection)?;
    let mut facts = BTreeMap::new();
    let mut wants = BTreeMap::new();
    for unit in loaded.into_iter().take(MAX_UNITS) {
        if started.elapsed() > COLLECT_DEADLINE {
            // A partial list would read as mass removal, then mass addition.
            return Err(SourceError(
                "systemd collection ran past its deadline".to_owned(),
            ));
        }
        let (name, description, _, active, _, _, path, ..) = unit;
        if name.ends_with(".device") {
            continue;
        }
        let Some(mut map) = properties(connection, path.as_str(), "org.freedesktop.systemd1.Unit")
        else {
            continue;
        };
        let mut edges = names(&mut map, "Wants");
        edges.extend(names(&mut map, "Requires"));
        wants.insert(name.clone(), edges);
        if !KINDS.iter().any(|kind| name.ends_with(kind)) {
            continue;
        }
        let mut required_by = names(&mut map, "RequiredBy");
        required_by.extend(names(&mut map, "WantedBy"));
        required_by.extend(names(&mut map, "BoundBy"));
        let fragment = text(&mut map, "FragmentPath");
        let listens = if name.ends_with(".socket") {
            listens(connection, path.as_str())
        } else {
            Vec::new()
        };
        facts.insert(
            name.clone(),
            UnitFacts {
                name,
                scope,
                description,
                fragment: (!fragment.is_empty()).then_some(fragment),
                enabled: text(&mut map, "UnitFileState"),
                active,
                required_by,
                listens,
            },
        );
    }
    // Files that are not loaded: the file's state is all systemd has to say.
    for (path, state) in files.into_iter().take(MAX_FILES) {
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
                        description: String::new(),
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
    ))
}

/// Units of the managers on the given buses, `package` filled from `pacman -Qo`.
///
/// # Errors
/// Both buses are absent, or a bus given failed or ran past its deadline.
pub fn collect_units(
    system: Option<&Connection>,
    user: Option<&Connection>,
) -> Result<Vec<ServiceItem>, SourceError> {
    let mut units = Vec::new();
    let mut at_boot = BTreeSet::new();
    let mut reached = 0;
    for (connection, scope) in [(system, Scope::System), (user, Scope::User)] {
        let Some(connection) = connection else {
            continue;
        };
        match collect_scope(connection, scope) {
            Ok((facts, wants, root)) => {
                reached += 1;
                for name in boot_closure(&[root.as_str()], &wants) {
                    at_boot.insert(format!("{}:{name}", scope_word(scope)));
                }
                units.extend(facts);
            }
            // One bus failing is the area failing: half a list would drift.
            Err(error) => return Err(error),
        }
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
    Ok(service_items(&units, &at_boot, &package_owners(&paths)))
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
    collect_units(system.as_ref(), user.as_ref())
}

fn run(ctx: &Context) {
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
    let refresh = || match collect_units(system.as_ref(), user.as_ref()) {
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
