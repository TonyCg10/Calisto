//! systemd over D-Bus: the `UnitManager` that `calisto-session` and `calisto` act through, and the
//! bounded read of one manager's units that the `services` area shares with it.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use calisto_core::{Fail, LinkChange, Stopped, UnitGraph, UnitManager, UnitNode, read_capped};
use calisto_proto::{Reason, ResultStatus, Scope, UnitStateWire};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zbus::blocking::proxy::Builder as ProxyBuilder;
use zbus::blocking::{Connection, MessageIterator, Proxy, connection::Builder as ConnBuilder};
use zbus::proxy::{CacheProperties, MethodFlags};
use zbus::zvariant::{DynamicType, OwnedObjectPath, OwnedValue, Type};

pub(crate) const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const UNIT: &str = "org.freedesktop.systemd1.Unit";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// Every read of either manager.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// A write on the user manager: it asks nobody, but a reload or a job start can take seconds.
const USER_CALL_WAIT: Duration = Duration::from_secs(30);
/// Calls that can prompt: the person may take a while to answer polkit.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a stop waits for its job before it reports `StillStopping`.
const STOP_WAIT: Duration = Duration::from_secs(30);
/// The whole read of one manager.
pub(crate) const READ_DEADLINE: Duration = Duration::from_secs(30);
const MAX_UNITS: usize = 4096;
const MAX_FILES: usize = 8192;
const MAX_LIST: usize = 4096;
const MAX_LINKS: usize = 64;
const MAX_TEXT: usize = 4096;
/// Processes above the requester that count as its own.
const OWN_STEPS: usize = 64;
const FRAGMENT_CAP: u64 = 64 * 1024;
const PROC_CAP: u64 = 8192;

/// Calisto's own units, protected whoever asks.
#[must_use]
pub(crate) fn calisto_own() -> Vec<String> {
    vec![
        "user:calisto-session.service".to_owned(),
        "system:calistod.service".to_owned(),
    ]
}

// ---------------------------------------------------------------- reading

type LoadedTuple = (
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

/// What systemd says about one loaded unit, lists cut at 4096.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnitRead {
    pub name: String,
    pub object: String,
    pub description: String,
    pub active: String,
    pub enabled: String,
    pub fragment: String,
    pub names: Vec<String>,
    /// `Wants` and `Requires`: the edges of the boot closure.
    pub wants: Vec<String>,
    pub required_by: Vec<String>,
    pub bound_by: Vec<String>,
    pub requisite_of: Vec<String>,
    pub consists_of: Vec<String>,
    pub wanted_by: Vec<String>,
    pub triggered_by: Vec<String>,
    pub triggers: Vec<String>,
}

/// One manager's loaded units (devices left out) and its unit files.
#[derive(Debug, Default)]
pub(crate) struct ScopeRead {
    pub loaded: Vec<UnitRead>,
    pub files: Vec<(String, String)>,
}

fn call<B, R>(
    conn: &Connection,
    dest: &str,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
) -> Result<R, zbus::Error>
where
    B: Serialize + DynamicType,
    R: DeserializeOwned + Type,
{
    let reply = conn.call_method(Some(dest), path, Some(iface), method, body)?;
    let body = reply.body();
    body.deserialize::<R>()
}

pub(crate) fn properties(
    conn: &Connection,
    dest: &str,
    path: &str,
    interface: &str,
) -> Option<HashMap<String, OwnedValue>> {
    properties_checked(conn, dest, path, interface).ok()
}

fn properties_checked(
    conn: &Connection,
    dest: &str,
    path: &str,
    interface: &str,
) -> Result<HashMap<String, OwnedValue>, zbus::Error> {
    call(conn, dest, path, PROPERTIES, "GetAll", &(interface,))
}

pub(crate) fn text(map: &mut HashMap<String, OwnedValue>, key: &str) -> String {
    map.remove(key)
        .and_then(|value| String::try_from(value).ok())
        .unwrap_or_default()
}

pub(crate) fn names(map: &mut HashMap<String, OwnedValue>, key: &str) -> Vec<String> {
    let mut list = map
        .remove(key)
        .and_then(|value| Vec::<String>::try_from(value).ok())
        .unwrap_or_default();
    list.truncate(MAX_LIST);
    list
}

/// Why a read of one manager failed; `error` is set when a call failed, so the caller can tell a
/// broken transport from a budget or a cap.
#[derive(Debug)]
pub(crate) struct ReadFail {
    text: String,
    error: Option<zbus::Error>,
}

impl ReadFail {
    fn call(what: &str, error: zbus::Error) -> ReadFail {
        ReadFail {
            text: format!("systemd {what}: {error}"),
            error: Some(error),
        }
    }

    fn other(text: &str) -> ReadFail {
        ReadFail {
            text: text.to_owned(),
            error: None,
        }
    }
}

/// Reads the units of one manager within `budget`, skipping a unit whose properties cannot be read
/// and cutting lists at the caps. A read cut short is an error: a partial list would read as mass
/// removal.
///
/// # Errors
/// A call failed, or the budget ran out.
pub(crate) fn read_scope(
    conn: &Connection,
    dest: &str,
    budget: Duration,
) -> Result<ScopeRead, String> {
    read_units(conn, dest, budget, false, MAX_UNITS).map_err(|fail| fail.text)
}

/// With `strict`, a unit that cannot be read or a list over its cap is an error too: an action
/// judges the whole graph, and a missing unit would read as one that has no edges.
pub(crate) fn read_units(
    conn: &Connection,
    dest: &str,
    budget: Duration,
    strict: bool,
    cap: usize,
) -> Result<ScopeRead, ReadFail> {
    let started = Instant::now();
    let loaded: Vec<LoadedTuple> = call(conn, dest, MANAGER_PATH, MANAGER, "ListUnits", &())
        .map_err(|e| ReadFail::call("ListUnits", e))?;
    let files: Vec<(String, String)> =
        call(conn, dest, MANAGER_PATH, MANAGER, "ListUnitFiles", &())
            .map_err(|e| ReadFail::call("ListUnitFiles", e))?;
    let loaded: Vec<LoadedTuple> = loaded
        .into_iter()
        .filter(|unit| !unit.0.ends_with(".device"))
        .collect();
    if strict && (loaded.len() > cap || files.len() > MAX_FILES) {
        return Err(ReadFail::other("systemd list over its cap"));
    }
    let mut read = ScopeRead::default();
    for unit in loaded.into_iter().take(cap) {
        if started.elapsed() > budget {
            return Err(ReadFail::other("systemd collection ran past its deadline"));
        }
        let (name, description, _, active, _, _, path, ..) = unit;
        let mut map = match properties_checked(conn, dest, path.as_str(), UNIT) {
            Ok(map) => map,
            // A unit that went away since ListUnits (a transient scope) has no edges to judge.
            Err(error) if strict && !vanished(&error) => {
                return Err(ReadFail::call("GetAll", error));
            }
            Err(_) => continue,
        };
        let mut wants = names(&mut map, "Wants");
        wants.extend(names(&mut map, "Requires"));
        wants.truncate(MAX_LIST);
        read.loaded.push(UnitRead {
            object: path.to_string(),
            description,
            active,
            enabled: text(&mut map, "UnitFileState"),
            fragment: text(&mut map, "FragmentPath"),
            names: names(&mut map, "Names"),
            wants,
            required_by: names(&mut map, "RequiredBy"),
            bound_by: names(&mut map, "BoundBy"),
            requisite_of: names(&mut map, "RequisiteOf"),
            consists_of: names(&mut map, "ConsistsOf"),
            wanted_by: names(&mut map, "WantedBy"),
            triggered_by: names(&mut map, "TriggeredBy"),
            triggers: names(&mut map, "Triggers"),
            name,
        });
    }
    read.files = files.into_iter().take(MAX_FILES).collect();
    Ok(read)
}

/// Did the manager answer that the unit is gone, as opposed to a call that broke?
fn vanished(error: &zbus::Error) -> bool {
    matches!(
        error_name(error).as_deref(),
        Some("org.freedesktop.DBus.Error.UnknownObject" | "org.freedesktop.systemd1.NoSuchUnit")
    )
}

fn file_name(path: &str) -> Option<String> {
    path.rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// The graph of a read: every loaded unit with its edges, and the unit files that are not loaded
/// with their file state only (`LoadUnit` would load them; nobody asked).
#[must_use]
pub(crate) fn graph_of(read: &ScopeRead) -> UnitGraph {
    let file_state: HashMap<String, &str> = read
        .files
        .iter()
        .filter_map(|(path, state)| Some((file_name(path)?, state.as_str())))
        .collect();
    let mut graph = UnitGraph::default();
    for unit in &read.loaded {
        let mut all = vec![unit.name.clone()];
        all.extend(unit.names.iter().filter(|n| **n != unit.name).cloned());
        let enabled = if unit.enabled.is_empty() {
            file_state
                .get(&unit.name)
                .map_or_else(String::new, |state| (*state).to_owned())
        } else {
            unit.enabled.clone()
        };
        graph.insert(&UnitNode {
            names: all,
            enabled,
            active: unit.active.clone(),
            required_by: unit.required_by.clone(),
            bound_by: unit.bound_by.clone(),
            requisite_of: unit.requisite_of.clone(),
            consists_of: unit.consists_of.clone(),
            wanted_by: unit.wanted_by.clone(),
            triggered_by: unit.triggered_by.clone(),
            triggers: unit.triggers.clone(),
            description: unit.description.clone(),
            fragment: unit.fragment.clone(),
        });
    }
    for (path, state) in &read.files {
        let Some(name) = file_name(path) else {
            continue;
        };
        if graph.get(&name).is_some() {
            continue;
        }
        graph.insert(&UnitNode {
            names: vec![name],
            enabled: state.clone(),
            active: "inactive".to_owned(),
            fragment: path.clone(),
            ..UnitNode::default()
        });
    }
    graph
}

// ---------------------------------------------------------------- fragment descriptions

/// Directories whose unit files Calisto may read a description from.
#[must_use]
pub(crate) fn unit_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = [
        "/usr/lib/systemd",
        "/lib/systemd",
        "/usr/local/lib/systemd",
        "/usr/share/systemd",
        "/etc/systemd",
        "/run/systemd",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let home = absolute("HOME");
    let config = absolute("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
    let data = absolute("XDG_DATA_HOME").or_else(|| home.map(|h| h.join(".local/share")));
    roots.extend(config.map(|dir| dir.join("systemd")));
    roots.extend(data.map(|dir| dir.join("systemd")));
    roots
}

/// `Description=` of the first `[Unit]` section of a unit file, read from the file, never through
/// `LoadUnit`. The path must resolve under one of `roots` to a regular file of at most 64 KiB.
#[must_use]
pub(crate) fn fragment_description(path: &str, roots: &[PathBuf]) -> Option<String> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return None;
    }
    let real = std::fs::canonicalize(path).ok()?;
    if !roots.iter().any(|root| real.starts_with(root)) {
        return None;
    }
    let bytes = read_capped(&real, FRAGMENT_CAP).ok()?;
    let body = String::from_utf8_lossy(&bytes);
    let mut in_unit = false;
    for line in body.lines() {
        let line = line.trim();
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            if in_unit {
                return None;
            }
            in_unit = section == "Unit";
        } else if in_unit
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "Description"
        {
            return Some(value.trim().to_owned());
        }
    }
    None
}

// ---------------------------------------------------------------- own units

fn proc_text(proc_root: &Path, pid: u32, file: &str) -> Option<String> {
    let bytes = read_capped(&proc_root.join(pid.to_string()).join(file), PROC_CAP).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn parent_of(proc_root: &Path, pid: u32) -> Option<u32> {
    let stat = proc_text(proc_root, pid, "stat")?;
    // `comm` may hold spaces and parentheses; the fields start after the last `)`.
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// `<scope>:<unit>` of the service or scope that holds `pid`. A unit below `user@<uid>.service` is
/// a user unit; every other is a system unit.
fn unit_of(proc_root: &Path, pid: u32) -> Option<String> {
    let cgroup = proc_text(proc_root, pid, "cgroup")?;
    let path = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .or_else(|| cgroup.lines().next().and_then(|l| l.rsplit(':').next()))?;
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let manager = parts
        .iter()
        .position(|p| p.starts_with("user@") && p.ends_with(".service"));
    // Unit suffixes are case-sensitive in systemd, so this is not a file extension.
    #[allow(clippy::case_sensitive_file_extension_comparisons)]
    let at = parts
        .iter()
        .rposition(|p| p.ends_with(".service") || p.ends_with(".scope"))?;
    let scope = if manager.is_some_and(|m| m < at) {
        "user"
    } else {
        "system"
    };
    Some(format!("{scope}:{}", parts.get(at)?))
}

/// Calisto's own units plus the unit of `pid` and of each ancestor, at most 64 steps up.
#[must_use]
pub(crate) fn own_units_of(proc_root: &Path, pid: u32) -> Vec<String> {
    let mut own: BTreeSet<String> = calisto_own().into_iter().collect();
    let mut current = pid;
    for _ in 0..=OWN_STEPS {
        if current == 0 {
            break;
        }
        own.extend(unit_of(proc_root, current));
        match parent_of(proc_root, current) {
            Some(parent) if parent > 1 && parent != current => current = parent,
            _ => break,
        }
    }
    own.into_iter().collect()
}

// ---------------------------------------------------------------- the manager

type Connect = Box<dyn Fn(Duration) -> Option<Connection> + Send + Sync>;

/// One scope's bus: a connection for reads and one for calls that can prompt, made when first
/// needed and made again after a broken one. A zbus connection has one timeout, hence two.
pub(crate) struct Bus {
    connect: Connect,
    dest: &'static str,
    prompt_timeout: Duration,
    read: Mutex<Option<Connection>>,
    prompt: Mutex<Option<Connection>>,
}

impl Bus {
    pub(crate) fn new(connect: Connect, dest: &'static str, prompt_timeout: Duration) -> Bus {
        Bus {
            connect,
            dest,
            prompt_timeout,
            read: Mutex::new(None),
            prompt: Mutex::new(None),
        }
    }

    fn slot(&self, prompt: bool) -> &Mutex<Option<Connection>> {
        if prompt { &self.prompt } else { &self.read }
    }

    fn connection(&self, prompt: bool) -> Result<Connection, Reason> {
        let mut guard = self.slot(prompt).lock().map_err(|_| Reason::Bus)?;
        if guard.is_none() {
            let timeout = if prompt {
                self.prompt_timeout
            } else {
                READ_TIMEOUT
            };
            *guard = (self.connect)(timeout);
        }
        guard.clone().ok_or(Reason::Bus)
    }

    /// A broken transport is dropped so the next call connects again; an answer is not a break.
    fn forget(&self, prompt: bool, error: &zbus::Error) {
        if error_name(error).is_none() {
            self.drop_connection(prompt);
        }
    }

    /// A call nobody answered may still hold the connection (a prompt left open): the next call
    /// connects again.
    fn drop_connection(&self, prompt: bool) {
        if let Ok(mut guard) = self.slot(prompt).lock() {
            *guard = None;
        }
    }
}

struct Buses {
    system: Bus,
    user: Bus,
}

impl Buses {
    fn get(&self, scope: Scope) -> &Bus {
        match scope {
            Scope::System => &self.system,
            Scope::User => &self.user,
        }
    }
}

fn error_name(error: &zbus::Error) -> Option<String> {
    use zbus::DBusError;
    match error {
        zbus::Error::MethodError(name, ..) => Some(name.to_string()),
        zbus::Error::FDO(e) => Some(e.name().to_string()),
        _ => None,
    }
}

/// How Hematita maps the names: an unanswered prompt, a refusal, or any other failure.
#[must_use]
pub(crate) fn fail_of_name(name: Option<&str>) -> Fail {
    match name {
        Some("org.freedesktop.DBus.Error.InteractiveAuthorizationRequired") => {
            (ResultStatus::NoAgent, Reason::Bus)
        }
        Some(
            "org.freedesktop.DBus.Error.AccessDenied"
            | "org.freedesktop.PolicyKit1.Error.NotAuthorized",
        ) => (ResultStatus::Denied, Reason::Bus),
        _ => (ResultStatus::Failed, Reason::Bus),
    }
}

fn clip(mut text: String) -> String {
    if text.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

fn links(raw: Vec<(String, String, String)>) -> Vec<LinkChange> {
    raw.into_iter()
        .take(MAX_LINKS)
        .map(|(kind, path, dest)| LinkChange {
            kind: clip(kind),
            path: clip(path),
            dest: clip(dest),
        })
        .collect()
}

/// systemd's managers over D-Bus: the system bus for `system` units, the session bus for `user` units.
pub struct DbusUnitManager {
    buses: Arc<Buses>,
    own: Vec<String>,
    extra: Vec<String>,
    stop_wait: Duration,
    system_wait: Duration,
    user_wait: Duration,
}

impl DbusUnitManager {
    /// Managers with Calisto's own units as the only own units. `extra` is `[protected] units`.
    #[must_use]
    pub fn new(extra: Vec<String>) -> DbusUnitManager {
        let bus = |system: bool| {
            let connect: Connect = Box::new(move |timeout| {
                let builder = if system {
                    ConnBuilder::system()
                } else {
                    ConnBuilder::session()
                };
                builder.ok()?.method_timeout(timeout).build().ok()
            });
            let prompt = if system {
                PROMPT_TIMEOUT
            } else {
                USER_CALL_WAIT
            };
            Bus::new(connect, SYSTEMD, prompt)
        };
        DbusUnitManager::from_buses(bus(true), bus(false), extra)
    }

    /// Managers for a requester: its unit and its ancestors' units are protected.
    #[must_use]
    pub fn for_peer(pid: u32, extra: Vec<String>) -> DbusUnitManager {
        DbusUnitManager::new(extra).with_peer(Some(pid))
    }

    pub(crate) fn from_buses(system: Bus, user: Bus, extra: Vec<String>) -> DbusUnitManager {
        DbusUnitManager {
            buses: Arc::new(Buses { system, user }),
            own: calisto_own(),
            extra,
            stop_wait: STOP_WAIT,
            system_wait: PROMPT_TIMEOUT,
            user_wait: USER_CALL_WAIT,
        }
    }

    /// The same connections for another requester. Without a pid only Calisto's units are own.
    #[must_use]
    pub fn with_peer(&self, pid: Option<u32>) -> DbusUnitManager {
        self.with_peer_in(pid, Path::new("/proc"))
    }

    pub(crate) fn with_peer_in(&self, pid: Option<u32>, proc_root: &Path) -> DbusUnitManager {
        DbusUnitManager {
            buses: Arc::clone(&self.buses),
            own: pid.map_or_else(calisto_own, |pid| own_units_of(proc_root, pid)),
            extra: self.extra.clone(),
            stop_wait: self.stop_wait,
            system_wait: self.system_wait,
            user_wait: self.user_wait,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_stop_wait(mut self, wait: Duration) -> DbusUnitManager {
        self.stop_wait = wait;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_call_wait(mut self, wait: Duration) -> DbusUnitManager {
        self.system_wait = wait;
        self.user_wait = wait;
        self
    }

    /// A call with `AllowInteractiveAuth`, on the connection that waits for a prompt. The proxy
    /// call has no timer of its own, so it runs on a helper thread and this waits a bounded time;
    /// a call that is not answered in time is `Failed`, and its thread ends with the reply or the
    /// connection error.
    fn flagged<B, R>(&self, scope: Scope, method: &str, body: B) -> Result<R, Fail>
    where
        B: Serialize + DynamicType + Send + 'static,
        R: DeserializeOwned + Type + Send + 'static,
    {
        let bus = self.buses.get(scope);
        let conn = bus
            .connection(true)
            .map_err(|reason| (ResultStatus::Failed, reason))?;
        let wait = match scope {
            Scope::System => self.system_wait,
            Scope::User => self.user_wait,
        };
        let (tx, rx) = mpsc::channel();
        let (dest, method) = (bus.dest, method.to_owned());
        thread::Builder::new()
            .name("calisto-unit-call".to_owned())
            .spawn(move || {
                let outcome = (|| {
                    let proxy: Proxy<'_> = ProxyBuilder::new(&conn)
                        .destination(dest)?
                        .path(MANAGER_PATH)?
                        .interface(MANAGER)?
                        .cache_properties(CacheProperties::No)
                        .build()?;
                    proxy
                        .call_with_flags::<_, _, R>(
                            method.as_str(),
                            MethodFlags::AllowInteractiveAuth.into(),
                            &body,
                        )?
                        .ok_or(zbus::Error::InvalidReply)
                })();
                let _ = tx.send(outcome);
            })
            .map_err(|_| (ResultStatus::Failed, Reason::Bus))?;
        let Ok(outcome) = rx.recv_timeout(wait) else {
            bus.drop_connection(true);
            return Err((ResultStatus::Failed, Reason::Bus));
        };
        outcome.map_err(|error| {
            bus.forget(true, &error);
            fail_of_name(error_name(&error).as_deref())
        })
    }

    fn file_call(
        &self,
        scope: Scope,
        method: &str,
        body: (Vec<String>, u64),
    ) -> Result<Vec<LinkChange>, Fail> {
        self.flagged::<_, Vec<(String, String, String)>>(scope, method, body)
            .map(links)
    }

    /// `FragmentPath` of a loaded unit; unreadable or unloaded is `None`.
    fn fragment_of(&self, scope: Scope, unit: &str) -> Option<String> {
        let bus = self.buses.get(scope);
        let conn = bus.connection(false).ok()?;
        let path: OwnedObjectPath =
            call(&conn, bus.dest, MANAGER_PATH, MANAGER, "GetUnit", &(unit,)).ok()?;
        let value: OwnedValue = call(
            &conn,
            bus.dest,
            path.as_str(),
            PROPERTIES,
            "Get",
            &(UNIT, "FragmentPath"),
        )
        .ok()?;
        String::try_from(value)
            .ok()
            .filter(|path| !path.is_empty())
            .map(clip)
    }

    /// Subscribes to job results before a call that starts a job.
    fn watch(&self, scope: Scope) -> Result<Receiver<(String, String)>, Fail> {
        let bus = self.buses.get(scope);
        let conn = bus
            .connection(true)
            .map_err(|reason| (ResultStatus::Failed, reason))?;
        // Subscribed first: a job that ends before the call returns must not be missed.
        let jobs = watch_jobs(&conn).map_err(|reason| (ResultStatus::Failed, reason))?;
        // systemd sends JobRemoved only to clients that called Subscribe; an error (already
        // subscribed) changes nothing, and the state read after the wait covers a lost signal.
        let _ = call::<_, ()>(&conn, bus.dest, MANAGER_PATH, MANAGER, "Subscribe", &());
        Ok(jobs)
    }

    /// The result of `job`, or `None` when no signal came within the wait.
    fn await_job(
        &self,
        jobs: &Receiver<(String, String)>,
        job: &OwnedObjectPath,
    ) -> Option<String> {
        let deadline = Instant::now() + self.stop_wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match jobs.recv_timeout(left) {
                Ok((path, result)) if path == job.as_str() => return Some(result),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }
}

/// `JobRemoved` of the manager as `(job path, result)`, from a subscription made before the call
/// that starts the job. The thread ends with the next signal after the receiver is gone.
fn watch_jobs(conn: &Connection) -> Result<Receiver<(String, String)>, Reason> {
    let mut rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface(MANAGER)
        .and_then(|b| b.member("JobRemoved"))
        .and_then(|b| b.path(MANAGER_PATH))
        .map_err(|_| Reason::Bus)?;
    if conn.is_bus() {
        rule = rule.sender(SYSTEMD).map_err(|_| Reason::Bus)?;
    }
    let events =
        MessageIterator::for_match_rule(rule.build(), conn, Some(256)).map_err(|_| Reason::Bus)?;
    let (tx, rx) = mpsc::sync_channel(1024);
    thread::Builder::new()
        .name("calisto-job-watch".to_owned())
        .spawn(move || {
            for message in events {
                let Ok(message) = message else { return };
                let body = message.body();
                let Ok((_, job, _, result)) =
                    body.deserialize::<(u32, OwnedObjectPath, String, String)>()
                else {
                    continue;
                };
                if let Err(mpsc::TrySendError::Disconnected(_)) =
                    tx.try_send((job.to_string(), result))
                {
                    return;
                }
            }
        })
        .map_err(|_| Reason::Bus)?;
    Ok(rx)
}

impl UnitManager for DbusUnitManager {
    fn graph(&self, scope: Scope) -> Result<UnitGraph, Reason> {
        let bus = self.buses.get(scope);
        let conn = bus.connection(false)?;
        read_units(&conn, bus.dest, READ_DEADLINE, true, MAX_UNITS)
            .map(|read| graph_of(&read))
            .map_err(|fail| {
                if let Some(error) = &fail.error {
                    bus.forget(false, error);
                }
                Reason::Bus
            })
    }

    fn own_units(&self) -> Vec<String> {
        self.own.clone()
    }

    fn extra_protected(&self) -> Vec<String> {
        self.extra.clone()
    }

    fn disable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
        // systemd leaves `dest` empty on an unlink; the unit file is where the links pointed. Read
        // before the call: a unit nobody holds may unload once it is disabled.
        let own = self.fragment_of(scope, unit);
        let mut changes = self.file_call(
            scope,
            "DisableUnitFilesWithFlags",
            (vec![unit.to_owned()], 0u64),
        )?;
        // Each link points at the file of the unit it belongs to: `Also=` brings other units' links.
        let mut found: HashMap<String, Option<String>> = HashMap::new();
        for change in &mut changes {
            if change.kind != "unlink" || !change.dest.is_empty() {
                continue;
            }
            let Some(name) = file_name(&change.path) else {
                continue;
            };
            let fragment = found.entry(name.clone()).or_insert_with(|| {
                if name == unit {
                    own.clone()
                } else {
                    self.fragment_of(scope, &name)
                }
            });
            if let Some(fragment) = fragment {
                change.dest.clone_from(fragment);
            }
        }
        Ok(changes)
    }

    fn enable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
        self.flagged::<_, (bool, Vec<(String, String, String)>)>(
            scope,
            "EnableUnitFilesWithFlags",
            (vec![unit.to_owned()], 0u64),
        )
        .map(|(_, changes)| links(changes))
    }

    fn mask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
        self.flagged::<_, Vec<(String, String, String)>>(
            scope,
            "MaskUnitFiles",
            (vec![unit.to_owned()], false, false),
        )
        .map(links)
    }

    fn unmask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
        self.flagged::<_, Vec<(String, String, String)>>(
            scope,
            "UnmaskUnitFiles",
            (vec![unit.to_owned()], false),
        )
        .map(links)
    }

    fn reload(&self, scope: Scope) -> Result<(), Fail> {
        self.flagged::<_, ()>(scope, "Reload", ())
    }

    fn stop(&self, scope: Scope, unit: &str) -> Result<Stopped, Fail> {
        let jobs = self.watch(scope)?;
        let job: OwnedObjectPath =
            self.flagged(scope, "StopUnit", (unit.to_owned(), "replace".to_owned()))?;
        match self.await_job(&jobs, &job).as_deref() {
            Some("done" | "skipped") => Ok(Stopped::Done),
            Some(_) => Err((ResultStatus::Failed, Reason::Bus)),
            None => {
                let ended = self
                    .state(scope, unit)
                    .is_ok_and(|s| matches!(s.active.as_str(), "inactive" | "failed"));
                Ok(if ended {
                    Stopped::Done
                } else {
                    Stopped::StillStopping
                })
            }
        }
    }

    fn start(&self, scope: Scope, unit: &str) -> Result<(), Fail> {
        let jobs = self.watch(scope)?;
        let job: OwnedObjectPath =
            self.flagged(scope, "StartUnit", (unit.to_owned(), "replace".to_owned()))?;
        match self.await_job(&jobs, &job).as_deref() {
            Some("done") => Ok(()),
            Some(_) => Err((ResultStatus::Failed, Reason::Bus)),
            None => {
                // A start without a signal that is still coming up has not failed.
                let up = self.state(scope, unit).is_ok_and(|s| {
                    matches!(s.active.as_str(), "active" | "reloading" | "activating")
                });
                if up {
                    Ok(())
                } else {
                    Err((ResultStatus::Failed, Reason::Bus))
                }
            }
        }
    }

    fn state(&self, scope: Scope, unit: &str) -> Result<UnitStateWire, Reason> {
        let bus = self.buses.get(scope);
        let conn = bus.connection(false)?;
        let lost = |error: &zbus::Error| {
            bus.forget(false, error);
            Reason::Bus
        };
        let no_such = |error: &zbus::Error| {
            error_name(error).as_deref() == Some("org.freedesktop.systemd1.NoSuchUnit")
        };
        let active = match call::<_, OwnedObjectPath>(
            &conn,
            bus.dest,
            MANAGER_PATH,
            MANAGER,
            "GetUnit",
            &(unit,),
        ) {
            Ok(path) => {
                let value: OwnedValue = call(
                    &conn,
                    bus.dest,
                    path.as_str(),
                    PROPERTIES,
                    "Get",
                    &(UNIT, "ActiveState"),
                )
                .map_err(|e| lost(&e))?;
                String::try_from(value).map_err(|_| Reason::Bus)?
            }
            Err(error) if no_such(&error) => "inactive".to_owned(),
            Err(error) => return Err(lost(&error)),
        };
        let enabled = match call::<_, String>(
            &conn,
            bus.dest,
            MANAGER_PATH,
            MANAGER,
            "GetUnitFileState",
            &(unit,),
        ) {
            Ok(state) => state,
            // Loaded without a file (transient): no file state to report.
            Err(_) if active != "inactive" => String::new(),
            Err(error) if error_name(&error).is_some() => return Err(Reason::InvalidTarget),
            Err(error) => return Err(lost(&error)),
        };
        Ok(UnitStateWire {
            enabled: clip(enabled),
            active: clip(active),
        })
    }
}

/// A fake `org.freedesktop.systemd1.Manager` on private peer connections, never on a bus.
// The zbus macro reads the `_`-named arguments of the interface methods in its generated code.
#[allow(clippy::used_underscore_binding)]
#[cfg(test)]
pub(crate) mod fake {
    type FileChange = (String, String, String);
    use std::collections::BTreeMap;
    use std::os::unix::net::UnixStream;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, Ordering};

    use zbus::message::Header;
    use zbus::zvariant::ObjectPath;

    use super::*;

    #[derive(Clone, Default)]
    pub(crate) struct FakeUnit {
        pub active: String,
        pub enabled: String,
        pub description: String,
        pub fragment: String,
        pub wanted_by: Vec<String>,
        pub triggered_by: Vec<String>,
        pub triggers: Vec<String>,
        pub required_by: Vec<String>,
    }

    #[derive(Clone, Copy)]
    pub(crate) enum Fault {
        NoAgent,
        Denied,
        Failed,
    }

    pub(crate) struct State {
        pub units: Mutex<BTreeMap<String, FakeUnit>>,
        pub files: Mutex<Vec<(String, String)>>,
        pub calls: Mutex<Vec<String>>,
        pub unflagged: Mutex<Vec<String>>,
        pub fault: Mutex<Option<Fault>>,
        /// While set, `DisableUnitFilesWithFlags` waits, as a call waits on a polkit prompt.
        pub hold: (Mutex<bool>, Condvar),
        pub job_signal: AtomicBool,
        /// With `job_signal` off: the unit is down anyway, as when the signal is lost.
        pub job_down: AtomicBool,
        /// Units listed but with no object behind them: `GetAll` on them fails.
        pub unserved: Mutex<Vec<String>>,
        /// Other units whose links a disable reports too, as `Also=` does.
        pub also_unlinked: Mutex<Vec<String>>,
        /// What `JobRemoved` says for a start, and whether the unit is up after the call.
        pub start_result: Mutex<String>,
        pub start_up: AtomicBool,
        servers: Mutex<Vec<Connection>>,
    }

    impl State {
        pub(crate) fn new() -> Arc<State> {
            let unit = |active: &str, enabled: &str| FakeUnit {
                active: active.to_owned(),
                enabled: enabled.to_owned(),
                ..FakeUnit::default()
            };
            let mut units = BTreeMap::new();
            units.insert(
                "avahi-daemon.service".to_owned(),
                FakeUnit {
                    description: "Avahi mDNS/DNS-SD Stack".to_owned(),
                    fragment: "/usr/lib/systemd/system/avahi-daemon.service".to_owned(),
                    wanted_by: vec!["multi-user.target".to_owned()],
                    triggered_by: vec!["avahi-daemon.socket".to_owned()],
                    ..unit("active", "enabled")
                },
            );
            units.insert(
                "avahi-daemon.socket".to_owned(),
                FakeUnit {
                    triggers: vec!["avahi-daemon.service".to_owned()],
                    ..unit("active", "enabled")
                },
            );
            Arc::new(State {
                units: Mutex::new(units),
                files: Mutex::new(vec![
                    (
                        "/usr/lib/systemd/system/avahi-daemon.service".to_owned(),
                        "enabled".to_owned(),
                    ),
                    (
                        "/usr/lib/systemd/system/cups.service".to_owned(),
                        "disabled".to_owned(),
                    ),
                ]),
                calls: Mutex::new(Vec::new()),
                unflagged: Mutex::new(Vec::new()),
                fault: Mutex::new(None),
                hold: (Mutex::new(false), Condvar::new()),
                job_signal: AtomicBool::new(true),
                job_down: AtomicBool::new(false),
                unserved: Mutex::new(Vec::new()),
                also_unlinked: Mutex::new(Vec::new()),
                start_result: Mutex::new("done".to_owned()),
                start_up: AtomicBool::new(true),
                servers: Mutex::new(Vec::new()),
            })
        }

        pub(crate) fn called(&self, call: &str) -> bool {
            self.calls
                .lock()
                .is_ok_and(|calls| calls.iter().any(|c| c.starts_with(call)))
        }

        pub(crate) fn hold(&self, on: bool) {
            *self.hold.0.lock().expect("hold") = on;
            self.hold.1.notify_all();
        }
    }

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.systemd1")]
    enum SdError {
        #[zbus(error)]
        ZBus(zbus::Error),
        NoSuchUnit(String),
    }

    fn object_path(name: &str) -> String {
        let flat: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("/org/freedesktop/systemd1/unit/{flat}")
    }

    struct Manager {
        state: Arc<State>,
        me: Arc<Mutex<Option<Connection>>>,
    }

    impl Manager {
        fn enter(&self, call: &str, header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
            if let Ok(mut calls) = self.state.calls.lock() {
                calls.push(call.to_owned());
            }
            let flagged = header
                .primary()
                .flags()
                .contains(zbus::message::Flags::AllowInteractiveAuth);
            if !flagged && let Ok(mut list) = self.state.unflagged.lock() {
                list.push(call.to_owned());
            }
            let (lock, cv) = &self.state.hold;
            if call.starts_with("DisableUnitFilesWithFlags") {
                let mut held = lock
                    .lock()
                    .map_err(|_| zbus::fdo::Error::Failed("l".into()))?;
                while *held {
                    let (guard, timeout) = cv
                        .wait_timeout(held, Duration::from_secs(15))
                        .map_err(|_| zbus::fdo::Error::Failed("l".into()))?;
                    held = guard;
                    if timeout.timed_out() {
                        break;
                    }
                }
            }
            match self.state.fault.lock().ok().and_then(|f| *f) {
                Some(Fault::NoAgent) => Err(zbus::fdo::Error::InteractiveAuthorizationRequired(
                    "no agent".into(),
                )),
                Some(Fault::Denied) => Err(zbus::fdo::Error::AccessDenied("denied".into())),
                Some(Fault::Failed) => Err(zbus::fdo::Error::Failed("File exists".into())),
                None => Ok(()),
            }
        }

        fn set_enabled(&self, files: &[String], enabled: &str) {
            if let Ok(mut units) = self.state.units.lock() {
                for file in files {
                    if let Some(unit) = units.get_mut(file) {
                        enabled.clone_into(&mut unit.enabled);
                    }
                }
            }
        }
    }

    // zbus interface methods take `&self` and owned arguments by contract.
    #[allow(clippy::needless_pass_by_value, clippy::unused_self)]
    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Manager {
        fn list_units(&self) -> Vec<LoadedTuple> {
            let units = self
                .state
                .units
                .lock()
                .map(|u| u.clone())
                .unwrap_or_default();
            units
                .into_iter()
                .filter_map(|(name, u)| {
                    let path = OwnedObjectPath::try_from(object_path(&name)).ok()?;
                    let job = OwnedObjectPath::try_from("/").ok()?;
                    Some((
                        name,
                        u.description,
                        "loaded".to_owned(),
                        u.active,
                        "running".to_owned(),
                        String::new(),
                        path,
                        0,
                        String::new(),
                        job,
                    ))
                })
                .collect()
        }

        fn list_unit_files(&self) -> Vec<(String, String)> {
            self.state
                .files
                .lock()
                .map(|f| f.clone())
                .unwrap_or_default()
        }

        fn get_default_target(&self) -> String {
            "multi-user.target".to_owned()
        }

        fn get_unit(&self, name: String) -> Result<OwnedObjectPath, SdError> {
            let known = self.state.units.lock().is_ok_and(|u| u.contains_key(&name));
            if !known {
                return Err(SdError::NoSuchUnit(name));
            }
            OwnedObjectPath::try_from(object_path(&name))
                .map_err(|e| SdError::ZBus(zbus::Error::Variant(e)))
        }

        fn get_unit_file_state(&self, name: String) -> Result<String, SdError> {
            if let Some(unit) = self
                .state
                .units
                .lock()
                .ok()
                .and_then(|u| u.get(&name).cloned())
            {
                return Ok(unit.enabled);
            }
            self.state
                .files
                .lock()
                .ok()
                .and_then(|files| {
                    files
                        .iter()
                        .find(|(path, _)| path.ends_with(&format!("/{name}")))
                        .map(|(_, state)| state.clone())
                })
                .ok_or(SdError::NoSuchUnit(name))
        }

        fn disable_unit_files_with_flags(
            &self,
            files: Vec<String>,
            _flags: u64,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<Vec<FileChange>, zbus::fdo::Error> {
            self.enter("DisableUnitFilesWithFlags", &header)?;
            self.set_enabled(&files, "disabled");
            let also = self
                .state
                .also_unlinked
                .lock()
                .map(|a| a.clone())
                .unwrap_or_default();
            Ok(files
                .into_iter()
                .chain(also)
                .map(|f| {
                    (
                        "unlink".to_owned(),
                        format!("/etc/systemd/system/multi-user.target.wants/{f}"),
                        String::new(),
                    )
                })
                .collect())
        }

        fn enable_unit_files_with_flags(
            &self,
            files: Vec<String>,
            _flags: u64,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<(bool, Vec<FileChange>), zbus::fdo::Error> {
            self.enter("EnableUnitFilesWithFlags", &header)?;
            self.set_enabled(&files, "enabled");
            Ok((
                true,
                files
                    .into_iter()
                    .map(|f| {
                        (
                            "symlink".to_owned(),
                            format!("/etc/systemd/system/multi-user.target.wants/{f}"),
                            format!("/usr/lib/systemd/system/{f}"),
                        )
                    })
                    .collect(),
            ))
        }

        fn mask_unit_files(
            &self,
            files: Vec<String>,
            _runtime: bool,
            _force: bool,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<Vec<FileChange>, zbus::fdo::Error> {
            self.enter("MaskUnitFiles", &header)?;
            self.set_enabled(&files, "masked");
            Ok(Vec::new())
        }

        fn unmask_unit_files(
            &self,
            files: Vec<String>,
            _runtime: bool,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<Vec<FileChange>, zbus::fdo::Error> {
            self.enter("UnmaskUnitFiles", &header)?;
            self.set_enabled(&files, "enabled");
            Ok(Vec::new())
        }

        fn reload(&self, #[zbus(header)] header: Header<'_>) -> Result<(), zbus::fdo::Error> {
            self.enter("Reload", &header)
        }

        fn stop_unit(
            &self,
            name: String,
            _mode: String,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<OwnedObjectPath, zbus::fdo::Error> {
            self.enter("StopUnit", &header)?;
            if let Ok(mut units) = self.state.units.lock()
                && let Some(unit) = units.get_mut(&name)
            {
                // A job that never ends leaves the unit going down.
                let word = if self.state.job_signal.load(Ordering::Acquire)
                    || self.state.job_down.load(Ordering::Acquire)
                {
                    "inactive"
                } else {
                    "deactivating"
                };
                word.clone_into(&mut unit.active);
            }
            let job = "/org/freedesktop/systemd1/job/7";
            if self.state.job_signal.load(Ordering::Acquire)
                && let Some(conn) = self.me.lock().ok().and_then(|c| c.clone())
            {
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(100));
                    if let Ok(path) = ObjectPath::try_from(job) {
                        let _ = conn.emit_signal(
                            None::<&str>,
                            MANAGER_PATH,
                            MANAGER,
                            "JobRemoved",
                            &(7u32, path, name, "done"),
                        );
                    }
                });
            }
            OwnedObjectPath::try_from(job).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
        }

        fn start_unit(
            &self,
            name: String,
            _mode: String,
            #[zbus(header)] header: Header<'_>,
        ) -> Result<OwnedObjectPath, zbus::fdo::Error> {
            self.enter("StartUnit", &header)?;
            if self.state.start_up.load(Ordering::Acquire)
                && let Ok(mut units) = self.state.units.lock()
                && let Some(unit) = units.get_mut(&name)
            {
                "active".clone_into(&mut unit.active);
            }
            let job = "/org/freedesktop/systemd1/job/8";
            if self.state.job_signal.load(Ordering::Acquire)
                && let Some(conn) = self.me.lock().ok().and_then(|c| c.clone())
            {
                let result = self
                    .state
                    .start_result
                    .lock()
                    .map(|r| r.clone())
                    .unwrap_or_default();
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(100));
                    if let Ok(path) = ObjectPath::try_from(job) {
                        let _ = conn.emit_signal(
                            None::<&str>,
                            MANAGER_PATH,
                            MANAGER,
                            "JobRemoved",
                            &(8u32, path, name, result),
                        );
                    }
                });
            }
            OwnedObjectPath::try_from(job).map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
        }
    }

    struct UnitObj {
        state: Arc<State>,
        name: String,
    }

    impl UnitObj {
        fn get<T>(&self, read: impl FnOnce(&FakeUnit) -> T) -> Option<T> {
            self.state.units.lock().ok()?.get(&self.name).map(read)
        }
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl UnitObj {
        #[zbus(property)]
        fn id(&self) -> String {
            self.name.clone()
        }

        #[zbus(property)]
        fn names(&self) -> Vec<String> {
            vec![self.name.clone()]
        }

        #[zbus(property)]
        fn active_state(&self) -> String {
            self.get(|u| u.active.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn unit_file_state(&self) -> String {
            self.get(|u| u.enabled.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn description(&self) -> String {
            self.get(|u| u.description.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn fragment_path(&self) -> String {
            self.get(|u| u.fragment.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn wanted_by(&self) -> Vec<String> {
            self.get(|u| u.wanted_by.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn required_by(&self) -> Vec<String> {
            self.get(|u| u.required_by.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn triggered_by(&self) -> Vec<String> {
            self.get(|u| u.triggered_by.clone()).unwrap_or_default()
        }

        #[zbus(property)]
        fn triggers(&self) -> Vec<String> {
            self.get(|u| u.triggers.clone()).unwrap_or_default()
        }
    }

    fn pair(state: &Arc<State>, timeout: Duration) -> Option<Connection> {
        let (a, b) = UnixStream::pair().ok()?;
        let guid = zbus::Guid::generate();
        let shared = Arc::clone(state);
        let server = thread::spawn(move || {
            let me = Arc::new(Mutex::new(None));
            let hidden = shared
                .unserved
                .lock()
                .map(|u| u.clone())
                .unwrap_or_default();
            let names: Vec<String> = shared
                .units
                .lock()
                .map(|u| u.keys().filter(|n| !hidden.contains(n)).cloned().collect())
                .unwrap_or_default();
            let mut builder = zbus::blocking::connection::Builder::unix_stream(b)
                .server(guid)
                .ok()?
                .p2p()
                .serve_at(
                    MANAGER_PATH,
                    Manager {
                        state: Arc::clone(&shared),
                        me: Arc::clone(&me),
                    },
                )
                .ok()?;
            for name in names {
                builder = builder
                    .serve_at(
                        object_path(&name),
                        UnitObj {
                            state: Arc::clone(&shared),
                            name,
                        },
                    )
                    .ok()?;
            }
            let conn = builder.build().ok()?;
            *me.lock().ok()? = Some(conn.clone());
            Some(conn)
        });
        let client = zbus::blocking::connection::Builder::unix_stream(a)
            .p2p()
            .method_timeout(timeout)
            .build()
            .ok()?;
        let server = server.join().ok()??;
        state.servers.lock().ok()?.push(server);
        Some(client)
    }

    /// A bus whose connections reach the fake.
    pub(crate) fn bus(state: &Arc<State>) -> Bus {
        let state = Arc::clone(state);
        Bus::new(
            Box::new(move |timeout| pair(&state, timeout)),
            SYSTEMD,
            Duration::from_secs(20),
        )
    }

    /// A bus nobody answers on.
    pub(crate) fn missing_bus() -> Bus {
        Bus::new(Box::new(|_| None), SYSTEMD, READ_TIMEOUT)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use calisto_core::{PortalStore, Roots, run_actions, undo_journal};
    use calisto_proto::{Action, ActionResult};

    use super::fake::{self, Fault, State};
    use super::*;
    use crate::testutil::TempDir;

    const NOW: &str = "2026-12-25T10:00:00Z";

    fn manager(state: &Arc<State>) -> DbusUnitManager {
        DbusUnitManager::from_buses(fake::bus(state), fake::missing_bus(), Vec::new())
    }

    /// What `calisto_core::run` needs: the manager as the store's `units()`.
    pub(crate) struct Store<'a>(pub(crate) &'a DbusUnitManager);

    impl PortalStore for Store<'_> {
        fn units(&self) -> Option<&dyn UnitManager> {
            Some(self.0)
        }

        fn lookup(
            &self,
            _: &str,
            _: &str,
        ) -> Result<std::collections::BTreeMap<String, Vec<String>>, Reason> {
            Err(Reason::Bus)
        }

        fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
            Err(Reason::Bus)
        }

        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
    }

    fn roots(tmp: &TempDir) -> Roots {
        let state = tmp.path().join("state");
        fs::create_dir_all(&state).expect("state dir");
        Roots {
            overrides: tmp.path().join("overrides"),
            installations: Vec::new(),
            journal: state.join("journal"),
            drift_state: state.join("drift.json"),
            scan: calisto_core::ScanRoots::default(),
            enabled: true,
        }
    }

    fn disable_and_stop(scope: Scope) -> Vec<Action> {
        vec![
            Action::UnitDisable {
                scope,
                unit: "avahi-daemon.service".to_owned(),
            },
            Action::UnitStop {
                scope,
                unit: "avahi-daemon.service".to_owned(),
            },
        ]
    }

    fn act(m: &DbusUnitManager, tmp: &TempDir, actions: &[Action], dry: bool) -> ActionResult {
        run_actions(actions, dry, &roots(tmp), &Store(m), NOW)
    }

    #[test]
    fn systemd_an_applied_batch_disables_reloads_and_stops_with_the_prompt_flag() {
        let (tmp, state) = (TempDir::new("sd-apply"), State::new());
        let m = manager(&state);
        let result = act(&m, &tmp, &disable_and_stop(Scope::System), false);
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        assert!(!result.warnings.contains(&calisto_proto::Warning::Stopping));
        for call in ["DisableUnitFilesWithFlags", "Reload", "StopUnit"] {
            assert!(state.called(call), "{call}");
        }
        assert!(
            state.unflagged.lock().expect("lock").is_empty(),
            "every state-changing call asks for interactive auth"
        );
        let id = result.undo_id.expect("an undo id");
        let undone = undo_journal(&id, &roots(&tmp), &Store(&m), NOW);
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert!(state.called("EnableUnitFilesWithFlags") && state.called("StartUnit"));
    }

    #[test]
    fn systemd_no_agent_and_denied_come_back_as_their_statuses() {
        for (fault, want) in [
            (Fault::NoAgent, ResultStatus::NoAgent),
            (Fault::Denied, ResultStatus::Denied),
            (Fault::Failed, ResultStatus::Failed),
        ] {
            let (tmp, state) = (TempDir::new("sd-fault"), State::new());
            *state.fault.lock().expect("lock") = Some(fault);
            let result = act(
                &manager(&state),
                &tmp,
                &disable_and_stop(Scope::System),
                false,
            );
            assert_eq!(result.status, want, "{result:?}");
            assert_eq!(result.reason, Some(Reason::Bus));
        }
    }

    #[test]
    fn systemd_error_names_map_as_hematita_maps_them() {
        let bus = Some(Reason::Bus);
        let of = |name: &str| {
            let (status, reason) = fail_of_name(Some(name));
            (status, Some(reason))
        };
        assert_eq!(
            of("org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"),
            (ResultStatus::NoAgent, bus)
        );
        assert_eq!(
            of("org.freedesktop.DBus.Error.AccessDenied"),
            (ResultStatus::Denied, bus)
        );
        assert_eq!(
            of("org.freedesktop.PolicyKit1.Error.NotAuthorized"),
            (ResultStatus::Denied, bus)
        );
        assert_eq!(
            of("org.freedesktop.systemd1.UnitMasked"),
            (ResultStatus::Failed, bus)
        );
        assert_eq!(fail_of_name(None), (ResultStatus::Failed, Reason::Bus));
    }

    #[test]
    fn systemd_a_stop_waits_for_its_job_and_then_reports_done() {
        let state = State::new();
        let result = manager(&state).stop(Scope::System, "avahi-daemon.service");
        assert_eq!(result, Ok(Stopped::Done));
    }

    #[test]
    fn systemd_a_stop_whose_job_never_ends_is_still_stopping() {
        let state = State::new();
        state
            .job_signal
            .store(false, std::sync::atomic::Ordering::Release);
        let m = manager(&state).with_stop_wait(Duration::from_millis(300));
        let started = Instant::now();
        assert_eq!(
            m.stop(Scope::System, "avahi-daemon.service"),
            Ok(Stopped::StillStopping)
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn systemd_a_lost_job_signal_with_the_unit_down_is_done() {
        let state = State::new();
        state
            .job_signal
            .store(false, std::sync::atomic::Ordering::Release);
        state
            .job_down
            .store(true, std::sync::atomic::Ordering::Release);
        let m = manager(&state).with_stop_wait(Duration::from_millis(300));
        assert_eq!(
            m.stop(Scope::System, "avahi-daemon.service"),
            Ok(Stopped::Done)
        );
    }

    #[test]
    fn systemd_a_call_nobody_answers_fails_within_its_bound() {
        let state = State::new();
        let m = manager(&state).with_call_wait(Duration::from_millis(300));
        state.hold(true);
        let started = Instant::now();
        assert_eq!(
            m.disable(Scope::System, "avahi-daemon.service"),
            Err((ResultStatus::Failed, Reason::Bus))
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        state.hold(false);
    }

    #[test]
    fn systemd_a_start_waits_for_its_job_and_reports_its_result() {
        let state = State::new();
        assert_eq!(
            manager(&state).start(Scope::System, "avahi-daemon.service"),
            Ok(())
        );
        *state.start_result.lock().expect("lock") = "failed".to_owned();
        assert_eq!(
            manager(&state).start(Scope::System, "avahi-daemon.service"),
            Err((ResultStatus::Failed, Reason::Bus)),
            "a job that ends failed is a failure even if the unit reads active"
        );
    }

    #[test]
    fn systemd_a_start_without_a_signal_reads_the_state() {
        use std::sync::atomic::Ordering::Release;
        let state = State::new();
        state.job_signal.store(false, Release);
        let m = manager(&state).with_stop_wait(Duration::from_millis(300));
        assert_eq!(m.start(Scope::System, "avahi-daemon.service"), Ok(()));
        state.start_up.store(false, Release);
        if let Some(unit) = state
            .units
            .lock()
            .expect("lock")
            .get_mut("avahi-daemon.service")
        {
            "inactive".clone_into(&mut unit.active);
        }
        assert_eq!(
            m.start(Scope::System, "avahi-daemon.service"),
            Err((ResultStatus::Failed, Reason::Bus))
        );
    }

    #[test]
    fn systemd_a_start_without_a_signal_that_is_still_coming_up_is_not_a_failure() {
        use std::sync::atomic::Ordering::Release;
        let state = State::new();
        state.job_signal.store(false, Release);
        state.start_up.store(false, Release);
        let m = manager(&state).with_stop_wait(Duration::from_millis(200));
        let set = |word: &str| {
            if let Some(unit) = state
                .units
                .lock()
                .expect("lock")
                .get_mut("avahi-daemon.service")
            {
                word.clone_into(&mut unit.active);
            }
        };
        for up in ["activating", "reloading", "active"] {
            set(up);
            assert_eq!(
                m.start(Scope::System, "avahi-daemon.service"),
                Ok(()),
                "{up}"
            );
        }
        for down in ["inactive", "failed"] {
            set(down);
            assert_eq!(
                m.start(Scope::System, "avahi-daemon.service"),
                Err((ResultStatus::Failed, Reason::Bus)),
                "{down}"
            );
        }
    }

    #[test]
    fn systemd_a_disable_fills_the_empty_dest_of_an_unlink_with_the_fragment() {
        let state = State::new();
        let m = manager(&state);
        let changes = m
            .disable(Scope::System, "avahi-daemon.service")
            .expect("disable");
        assert!(!changes.is_empty());
        for change in &changes {
            assert_eq!(change.kind, "unlink");
            assert_eq!(change.dest, "/usr/lib/systemd/system/avahi-daemon.service");
        }
        state
            .units
            .lock()
            .expect("lock")
            .get_mut("avahi-daemon.socket")
            .expect("socket")
            .fragment
            .clear();
        let blank = m
            .disable(Scope::System, "avahi-daemon.socket")
            .expect("disable");
        assert!(
            blank.iter().all(|c| c.dest.is_empty()),
            "unreadable stays empty"
        );
    }

    #[test]
    fn systemd_a_disable_fills_each_link_from_its_own_unit_file() {
        let state = State::new();
        state
            .also_unlinked
            .lock()
            .expect("lock")
            .extend(["avahi-daemon.socket".to_owned(), "gone.service".to_owned()]);
        state
            .units
            .lock()
            .expect("lock")
            .get_mut("avahi-daemon.socket")
            .expect("socket")
            .fragment = "/usr/lib/systemd/system/avahi-daemon.socket".to_owned();
        let changes = m_disable(&state);
        let dest = |name: &str| {
            changes
                .iter()
                .find(|c| c.path.ends_with(&format!("/{name}")))
                .map(|c| c.dest.clone())
        };
        assert_eq!(
            dest("avahi-daemon.service").as_deref(),
            Some("/usr/lib/systemd/system/avahi-daemon.service")
        );
        assert_eq!(
            dest("avahi-daemon.socket").as_deref(),
            Some("/usr/lib/systemd/system/avahi-daemon.socket")
        );
        assert_eq!(
            dest("gone.service").as_deref(),
            Some(""),
            "unresolved stays empty"
        );
    }

    fn m_disable(state: &Arc<State>) -> Vec<LinkChange> {
        manager(state)
            .disable(Scope::System, "avahi-daemon.service")
            .expect("disable")
    }

    #[test]
    fn systemd_a_unit_that_vanished_from_the_graph_is_skipped_and_other_errors_fail() {
        let state = State::new();
        state.units.lock().expect("lock").insert(
            "ghost.service".to_owned(),
            fake::FakeUnit {
                active: "active".to_owned(),
                ..fake::FakeUnit::default()
            },
        );
        state
            .unserved
            .lock()
            .expect("lock")
            .push("ghost.service".to_owned());
        let graph = manager(&state).graph(Scope::System).expect("graph");
        assert!(graph.get("avahi-daemon.service").is_some());
        let unknown = zbus::Error::FDO(Box::new(zbus::fdo::Error::UnknownObject("x".into())));
        let denied = zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied("x".into())));
        let broken = zbus::Error::InvalidReply;
        assert!(vanished(&unknown));
        assert!(!vanished(&denied));
        assert!(!vanished(&broken));
    }

    #[test]
    fn systemd_user_writes_wait_30_seconds_and_reads_stay_at_5() {
        let m = DbusUnitManager::new(Vec::new());
        assert_eq!(m.user_wait, USER_CALL_WAIT);
        assert_eq!(m.buses.user.prompt_timeout, USER_CALL_WAIT);
        assert!(READ_TIMEOUT < USER_CALL_WAIT);
        assert!(m.system_wait > m.user_wait);
    }

    #[test]
    fn systemd_a_call_that_timed_out_drops_its_prompt_connection() {
        let state = State::new();
        let m = manager(&state).with_call_wait(Duration::from_millis(300));
        state.hold(true);
        assert!(m.disable(Scope::System, "avahi-daemon.service").is_err());
        let slot = m.buses.system.prompt.lock().expect("slot");
        assert!(slot.is_none(), "the next call connects again");
        drop(slot);
        state.hold(false);
        assert!(m.reload(Scope::System).is_ok());
        assert!(m.buses.system.prompt.lock().expect("slot").is_some());
    }

    #[test]
    fn systemd_a_lenient_read_skips_a_unit_it_cannot_read() {
        let state = State::new();
        state.units.lock().expect("lock").insert(
            "ghost.service".to_owned(),
            fake::FakeUnit {
                active: "active".to_owned(),
                ..fake::FakeUnit::default()
            },
        );
        state
            .unserved
            .lock()
            .expect("lock")
            .push("ghost.service".to_owned());
        let bus = fake::bus(&state);
        let conn = bus.connection(false).expect("connection");
        let lenient = read_scope(&conn, SYSTEMD, READ_DEADLINE).expect("services read");
        assert!(lenient.loaded.iter().all(|u| u.name != "ghost.service"));
        assert!(lenient.loaded.len() >= 2, "the others are kept");
    }

    #[test]
    fn systemd_an_action_graph_fails_closed_over_the_unit_cap() {
        let state = State::new();
        let bus = fake::bus(&state);
        let conn = bus.connection(false).expect("connection");
        assert!(read_units(&conn, SYSTEMD, READ_DEADLINE, true, 1).is_err());
        let lenient = read_units(&conn, SYSTEMD, READ_DEADLINE, false, 1).expect("lenient");
        assert_eq!(lenient.loaded.len(), 1);
    }

    #[test]
    fn systemd_a_missing_user_bus_fails_user_actions_and_serves_system_ones() {
        let (tmp, state) = (TempDir::new("sd-nouser"), State::new());
        let m = manager(&state);
        assert_eq!(
            m.disable(Scope::User, "avahi-daemon.service"),
            Err((ResultStatus::Failed, Reason::Bus))
        );
        assert!(m.graph(Scope::User).is_err());
        let user = act(&m, &tmp, &disable_and_stop(Scope::User), false);
        assert_eq!(user.status, ResultStatus::Failed, "{user:?}");
        assert_eq!(user.reason, Some(Reason::Bus));
        let system = act(&m, &tmp, &disable_and_stop(Scope::System), false);
        assert_eq!(system.status, ResultStatus::Applied, "{system:?}");
    }

    #[test]
    fn systemd_a_dry_run_answers_while_an_apply_waits_on_a_call() {
        let (tmp, state) = (TempDir::new("sd-dry"), State::new());
        let m = Arc::new(manager(&state));
        state.hold(true);
        let apply = {
            let (m, root) = (Arc::clone(&m), roots(&tmp));
            thread::spawn(move || {
                run_actions(
                    &disable_and_stop(Scope::System),
                    false,
                    &root,
                    &Store(&m),
                    NOW,
                )
            })
        };
        let begun = Instant::now();
        while !state.called("DisableUnitFilesWithFlags") {
            assert!(
                begun.elapsed() < Duration::from_secs(10),
                "apply never called"
            );
            thread::sleep(Duration::from_millis(20));
        }
        let dry = act(&m, &tmp, &disable_and_stop(Scope::System), true);
        assert!(
            dry.dry_run && dry.status == ResultStatus::Applied,
            "{dry:?}"
        );
        assert!(!apply.is_finished(), "the apply is still waiting");
        state.hold(false);
        let applied = apply.join().expect("apply thread");
        assert_eq!(applied.status, ResultStatus::Applied, "{applied:?}");
    }

    #[test]
    fn systemd_the_graph_holds_edges_and_the_file_state_of_unloaded_units() {
        let state = State::new();
        let m = manager(&state);
        let graph = m.graph(Scope::System).expect("graph");
        let avahi = graph.get("avahi-daemon.service").expect("loaded");
        assert_eq!(avahi.wanted_by, ["multi-user.target"]);
        assert_eq!(avahi.triggered_by, ["avahi-daemon.socket"]);
        assert_eq!(avahi.enabled, "enabled");
        let cups = graph.get("cups.service").expect("a unit file");
        assert_eq!(cups.enabled, "disabled");
        assert_eq!(cups.active, "inactive");
        assert!(!state.called("LoadUnit"));
        let loaded = m
            .state(Scope::System, "avahi-daemon.service")
            .expect("state");
        assert_eq!(
            (loaded.active.as_str(), loaded.enabled.as_str()),
            ("active", "enabled")
        );
        let idle = m.state(Scope::System, "cups.service").expect("state");
        assert_eq!(
            (idle.active.as_str(), idle.enabled.as_str()),
            ("inactive", "disabled")
        );
        assert_eq!(
            m.state(Scope::System, "nothing.service"),
            Err(Reason::InvalidTarget)
        );
    }

    fn proc_entry(root: &Path, pid: u32, parent: u32, cgroup: &str) {
        let dir = root.join(pid.to_string());
        fs::create_dir_all(&dir).expect("proc dir");
        fs::write(
            dir.join("stat"),
            format!("{pid} (a (b) c) S {parent} 1 1 0\n"),
        )
        .expect("stat");
        fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).expect("cgroup");
    }

    #[test]
    fn systemd_own_units_follow_the_ancestors_to_their_units() {
        let tmp = TempDir::new("sd-proc");
        let root = tmp.path();
        let user = "/user.slice/user-1000.slice/user@1000.service";
        proc_entry(root, 300, 200, &format!("{user}/app.slice/app-term.scope"));
        proc_entry(
            root,
            200,
            100,
            &format!("{user}/session.slice/niri.service"),
        );
        proc_entry(root, 100, 1, "/system.slice/greetd.service");
        let own = own_units_of(root, 300);
        for want in [
            "user:app-term.scope",
            "user:niri.service",
            "system:greetd.service",
            "user:calisto-session.service",
            "system:calistod.service",
        ] {
            assert!(own.iter().any(|o| o == want), "{want} in {own:?}");
        }
    }

    #[test]
    fn systemd_the_ancestor_walk_stops_at_64_steps_and_at_a_loop() {
        let tmp = TempDir::new("sd-chain");
        let root = tmp.path();
        for n in 2..=100u32 {
            proc_entry(root, n, n - 1, &format!("/system.slice/p{n}.service"));
        }
        proc_entry(root, 2, 2, "/system.slice/p2.service");
        let own = own_units_of(root, 100);
        assert!(own.iter().any(|o| o == "system:p100.service"));
        assert!(
            own.iter().any(|o| o == "system:p36.service"),
            "64 above the start"
        );
        assert!(!own.iter().any(|o| o == "system:p35.service"), "no further");
        let looped = own_units_of(root, 2);
        assert_eq!(looped.len(), 3, "{looped:?}");
    }

    #[test]
    fn systemd_without_a_peer_only_calistos_units_are_own() {
        let m = manager(&State::new());
        assert_eq!(m.with_peer(None).own_units(), calisto_own());
        let tmp = TempDir::new("sd-nopid");
        assert_eq!(
            m.with_peer_in(Some(4_000_000), tmp.path()).own_units(),
            {
                let mut own = calisto_own();
                own.sort();
                own
            },
            "a pid with no /proc entry adds nothing"
        );
    }

    #[test]
    fn systemd_a_fragment_description_comes_from_the_first_unit_section_under_a_unit_directory() {
        let tmp = TempDir::new("sd-fragment");
        let units = tmp.path().join("units");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&units).expect("units");
        fs::create_dir_all(&outside).expect("outside");
        let write = |dir: &Path, name: &str, body: &str| {
            let path = dir.join(name);
            fs::write(&path, body).expect("unit file");
            path.to_string_lossy().into_owned()
        };
        let roots = [units.clone()];
        let cups = write(
            &units,
            "cups.service",
            "[Unit]\nDescription = CUPS Scheduler\nAfter=network.target\n[Service]\nDescription=wrong\n",
        );
        assert_eq!(
            fragment_description(&cups, &roots).as_deref(),
            Some("CUPS Scheduler")
        );
        let late = write(
            &units,
            "late.service",
            "[Unit]\nAfter=x.target\n[Service]\nDescription=no\n[Unit]\nDescription=no\n",
        );
        assert_eq!(
            fragment_description(&late, &roots),
            None,
            "only the first section"
        );
        let elsewhere = write(&outside, "x.service", "[Unit]\nDescription=Hidden\n");
        assert_eq!(fragment_description(&elsewhere, &roots), None);
        let link = units.join("link.service");
        std::os::unix::fs::symlink(&elsewhere, &link).expect("symlink");
        assert_eq!(
            fragment_description(&link.to_string_lossy(), &roots),
            None,
            "a link out of the directory is refused"
        );
        assert_eq!(
            fragment_description("cups.service", &roots),
            None,
            "relative"
        );
        let big = write(
            &units,
            "big.service",
            &format!("[Unit]\nDescription=Big\n{}", "#".repeat(70_000)),
        );
        assert_eq!(fragment_description(&big, &roots), None, "over 64 KiB");
    }

    #[test]
    fn systemd_an_unloaded_unit_takes_its_description_from_its_file() {
        let (tmp, state) = (TempDir::new("sd-collect"), State::new());
        let units = tmp.path().join("system");
        fs::create_dir_all(&units).expect("units");
        let cups = units.join("cups.service");
        fs::write(&cups, "[Unit]\nDescription=CUPS Scheduler\n").expect("file");
        let cups_path = cups.to_string_lossy().into_owned();
        state
            .files
            .lock()
            .expect("lock")
            .iter_mut()
            .filter(|(path, _)| path.ends_with("cups.service"))
            .for_each(|(path, _)| path.clone_from(&cups_path));
        let bus = fake::bus(&state);
        let conn = bus.connection(false).expect("connection");
        let (facts, wants, root, graph) =
            crate::sources::units::collect_scope_for_tests(&conn, Scope::System, &[units])
                .expect("collect");
        let cups = facts
            .iter()
            .find(|f| f.name == "cups.service")
            .expect("cups");
        assert_eq!(cups.description, "CUPS Scheduler");
        let avahi = facts
            .iter()
            .find(|f| f.name == "avahi-daemon.service")
            .expect("avahi");
        assert_eq!(avahi.description, "Avahi mDNS/DNS-SD Stack");
        assert!(wants.contains_key("avahi-daemon.socket"));
        assert_eq!(root, "multi-user.target");
        assert!(graph.get("cups.service").is_some());
        assert!(!state.called("LoadUnit"));
    }
}
