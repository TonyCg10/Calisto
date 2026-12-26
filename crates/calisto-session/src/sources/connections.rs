//! Areas `connections` and `destinations`: calistod's raw destinations given names, packages, `new` marks and notices.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use calisto_core::net::{KnownApps, Seen};
use calisto_core::netrule::name_matches;
use calisto_core::{is_network_protected, parse_rfc3339, rfc3339};
use calisto_proto::{
    AppKind, AppRef, Area, BlockWhy, ConnectionItem, DestinationItem, MAX_DEST_ADDRESSES,
    NetRuleItem, NetRulesEntry, ProgramRef, RuleDest, bound_text,
};

use super::calistod::{Feed, Link};
use crate::log::warn;
use crate::netrules::{HitsToday, Memory, WindowNotifier, live_rules, local_offset};
use crate::netstate::{self, NetState, known_key};
use crate::notify::{Bus, DestinationNoticer, Notice};
use crate::{Context, Source, default_data_dirs, desktop_entry};

/// Programs listed per application.
const MAX_PROGRAMS: usize = 32;
/// Distinct executables remembered per application, to count the ones past the list once.
const MAX_PROGRAMS_SEEN: usize = 256;
const MAX_APPS: usize = 512;
const MAX_ANNOUNCED: usize = 65_536;
const MAX_CACHE: usize = 4096;
/// `expire_new` walks every key: once in a while is enough for a 7-day rule.
const EXPIRE_EVERY: Duration = Duration::from_secs(600);
const SAVE_EVERY: Duration = Duration::from_secs(60);
const REBUILD_EVERY: Duration = Duration::from_secs(5);
const WAIT: Duration = Duration::from_millis(500);

type Owner = Box<dyn Fn(&str) -> Option<String> + Send>;

/// What the model reads from the machine; tests replace it.
pub(crate) struct Env {
    pub(crate) data_dirs: Vec<PathBuf>,
    /// Package that owns a path under `/usr`.
    pub(crate) owner: Owner,
    /// Where notices go instead of the session bus; tests only.
    pub(crate) sink: Option<Sender<Notice>>,
    /// Local offset from UTC in seconds for `hits_today`; tests fix it, `None` asks the system.
    pub(crate) tz_offset: Option<i64>,
}

impl Env {
    pub(crate) fn system() -> Env {
        Env {
            data_dirs: default_data_dirs(),
            owner: Box::new(crate::proc::cached_owner),
            sink: None,
            tz_offset: None,
        }
    }
}

/// Builds both areas from the link to calistod. The thread also sends the notices.
pub struct ConnectionsSource {
    link: Arc<Link>,
    env: Env,
}

impl ConnectionsSource {
    pub(crate) fn new(link: Arc<Link>, env: Env) -> Self {
        ConnectionsSource { link, env }
    }
}

/// Covers the area `destinations`: `ConnectionsSource` publishes it together with `connections`.
pub struct DestinationsSource;

/// Covers the area `net_rules`: `ConnectionsSource` publishes it, as it holds the names and the notices.
pub struct NetRulesSource;

impl Source for NetRulesSource {
    fn area(&self) -> Area {
        Area::NetRules
    }

    fn spawn(self: Box<Self>, _ctx: Context) -> JoinHandle<()> {
        thread::spawn(|| {})
    }
}

impl Source for DestinationsSource {
    fn area(&self) -> Area {
        Area::Destinations
    }

    fn spawn(self: Box<Self>, _ctx: Context) -> JoinHandle<()> {
        thread::spawn(|| {})
    }
}

impl Source for ConnectionsSource {
    fn area(&self) -> Area {
        Area::Connections
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        self.link.start(&ctx.shutdown);
        // Made here, before the socket accepts anything, so an action never meets a missing state.
        let net = netstate::shared(&ctx.state_dir, ctx.config.connections.learning_days);
        let ConnectionsSource { link, env } = *self;
        thread::spawn(move || run(&ctx, &link, env, &net))
    }
}

fn secs_to_rfc3339(secs: u64) -> String {
    rfc3339(UNIX_EPOCH + Duration::from_secs(secs))
}

fn basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map_or_else(|| path.to_owned(), |n| n.to_string_lossy().into_owned())
}

/// The application as the session names it.
struct Resolved {
    key: String,
    app: AppRef,
    notify_default: bool,
}

#[derive(Default)]
struct Programs {
    list: Vec<ProgramRef>,
    seen: BTreeSet<String>,
    more: u32,
}

/// A raw destination of calistod that was not named a destination before.
pub(crate) struct Fresh {
    pub(crate) app: String,
    pub(crate) app_name: String,
    pub(crate) label: String,
}

pub(crate) struct Built {
    pub(crate) connections: Vec<ConnectionItem>,
    pub(crate) destinations: Vec<DestinationItem>,
    pub(crate) fresh: Vec<Fresh>,
}

struct Acc {
    app: AppRef,
    newest: String,
    notify_default: bool,
    dests: BTreeMap<String, (String, DestinationItem)>,
}

/// What persists between publications: names looked up, programs seen, notices already due.
pub(crate) struct Model {
    env: Env,
    #[allow(clippy::type_complexity)]
    // (app key, exe) to (key, app, demoted), kept inline for the one use
    resolved: HashMap<(String, Option<String>), Option<(String, AppRef, bool)>>,
    packages: HashMap<String, Option<String>>,
    programs: BTreeMap<String, Programs>,
    announced: HashSet<(String, String)>,
    primed: bool,
    /// Kept and pending rules of calistod (protocol v6): `cut`, `blocked`.
    rules: Vec<NetRuleItem>,
}

impl Model {
    pub(crate) fn new(env: Env) -> Self {
        Model {
            env,
            resolved: HashMap::new(),
            packages: HashMap::new(),
            programs: BTreeMap::new(),
            announced: HashSet::new(),
            primed: false,
            rules: Vec::new(),
        }
    }

    pub(crate) fn set_rules(&mut self, rules: Vec<NetRuleItem>) {
        self.rules = rules;
    }

    /// The name a person knows the application by.
    pub(crate) fn display_name(&mut self, key: &str) -> String {
        self.resolve(key, None)
            .map_or_else(|| key.to_owned(), |r| r.app.name)
    }

    fn package(&mut self, path: &str) -> Option<String> {
        if !path.starts_with("/usr/") {
            return None;
        }
        if self.packages.len() >= MAX_CACHE {
            self.packages.clear();
        }
        if let Some(found) = self.packages.get(path) {
            return found.clone();
        }
        let owner = (self.env.owner)(path);
        self.packages.insert(path.to_owned(), owner.clone());
        owner
    }

    fn resolve(&mut self, raw_app: &str, exe: Option<&str>) -> Option<Resolved> {
        let cache_key = (raw_app.to_owned(), exe.map(str::to_owned));
        if let Some(found) = self.resolved.get(&cache_key) {
            return found.as_ref().map(|(key, app, notify_default)| Resolved {
                key: key.clone(),
                app: app.clone(),
                notify_default: *notify_default,
            });
        }
        let found = self.resolve_uncached(raw_app, exe);
        if self.resolved.len() >= MAX_CACHE {
            self.resolved.clear();
        }
        self.resolved.insert(
            cache_key,
            found
                .as_ref()
                .map(|r| (r.key.clone(), r.app.clone(), r.notify_default)),
        );
        found
    }

    fn resolve_uncached(&mut self, raw_app: &str, exe: Option<&str>) -> Option<Resolved> {
        let (kind, rest) = raw_app.split_once(':')?;
        let exe_ref = exe.filter(|e| !e.is_empty());
        let app = |kind: AppKind, id: &str, name: &str, exe: Option<&str>, package| AppRef {
            kind,
            id: bound_text(id),
            name: bound_text(name),
            exe: exe.map(bound_text),
            unit: None,
            package,
        };
        let desktop = |model: &Model, id: &str| desktop_entry(&model.env.data_dirs, id);
        match kind {
            "flatpak" => {
                let entry = desktop(self, rest);
                let name = entry.as_ref().map_or(rest, |e| e.name.as_str());
                Some(Resolved {
                    key: raw_app.to_owned(),
                    app: app(AppKind::Flatpak, rest, name, exe_ref, None),
                    notify_default: entry.is_none_or(|e| !e.web_browser),
                })
            }
            "desktop" => match desktop(self, rest) {
                Some(entry) => Some(Resolved {
                    key: raw_app.to_owned(),
                    app: app(AppKind::Desktop, rest, &entry.name, exe_ref, None),
                    notify_default: !entry.web_browser,
                }),
                // A scope without a desktop file (a compositor spawning a shell) is its program.
                None => match exe_ref {
                    Some(path) => {
                        let package = self.package(path);
                        Some(Resolved {
                            key: format!("exe:{path}"),
                            app: app(AppKind::Exe, path, &basename(path), Some(path), package),
                            notify_default: true,
                        })
                    }
                    None => Some(Resolved {
                        key: raw_app.to_owned(),
                        app: app(AppKind::Desktop, rest, rest, None, None),
                        notify_default: true,
                    }),
                },
            },
            "profile" => Some(Resolved {
                key: raw_app.to_owned(),
                app: app(AppKind::Profile, rest, rest, exe_ref, None),
                notify_default: true,
            }),
            "exe" => {
                let package = self.package(rest);
                Some(Resolved {
                    key: raw_app.to_owned(),
                    app: app(AppKind::Exe, rest, &basename(rest), Some(rest), package),
                    notify_default: true,
                })
            }
            "unit" => {
                let (_scope, name) = rest.split_once(':')?;
                Some(Resolved {
                    key: raw_app.to_owned(),
                    app: app(AppKind::Unit, name, name, exe_ref, None),
                    notify_default: true,
                })
            }
            _ => None,
        }
    }

    fn note_program(&mut self, app: &str, exe: &str, exact: bool) {
        let package = self.package(exe);
        if self.programs.len() >= MAX_APPS && !self.programs.contains_key(app) {
            return;
        }
        let programs = self.programs.entry(app.to_owned()).or_default();
        if !programs.seen.insert(exe.to_owned()) {
            if exact && let Some(known) = programs.list.iter_mut().find(|p| p.exe == exe) {
                known.exact = true;
            }
            return;
        }
        if programs.list.len() < MAX_PROGRAMS {
            programs.list.push(ProgramRef {
                exe: bound_text(exe),
                package,
                exact,
            });
        } else if programs.seen.len() <= MAX_PROGRAMS_SEEN {
            programs.more += 1;
        }
    }

    /// Both areas from the raw destinations at `now` (unix seconds), updating `known`.
    pub(crate) fn build(
        &mut self,
        known: &mut KnownApps,
        raw: &[DestinationItem],
        now: u64,
    ) -> Built {
        let mut apps: BTreeMap<String, Acc> = BTreeMap::new();
        for item in raw {
            let Some(rest) = known_key(&item.app, &item.key) else {
                continue;
            };
            let exe = item.exe.as_deref();
            let Some(resolved) = self.resolve(&item.app, exe) else {
                continue;
            };
            if let Some(exe) = exe.filter(|e| !e.is_empty()) {
                self.note_program(&resolved.key, exe, item.exe_exact);
            }
            let acc = apps.entry(resolved.key.clone()).or_insert_with(|| Acc {
                app: resolved.app.clone(),
                newest: String::new(),
                notify_default: resolved.notify_default,
                dests: BTreeMap::new(),
            });
            if item.last_seen >= acc.newest {
                acc.newest.clone_from(&item.last_seen);
                acc.app = AppRef {
                    unit: item.unit.as_deref().map(bound_text),
                    ..resolved.app
                };
            }
            let key = format!("{}|{rest}", resolved.key);
            if let Some((_, merged)) = acc.dests.get_mut(&key) {
                merge(merged, item);
            } else {
                let mut dest = item.clone();
                dest.key.clone_from(&key);
                dest.app.clone_from(&resolved.key);
                dest.unit = None;
                dest.exe = None;
                dest.exe_exact = true;
                acc.dests.insert(key, (rest.to_owned(), dest));
            }
        }
        self.finish(known, apps, now)
    }

    fn finish(&mut self, known: &mut KnownApps, apps: BTreeMap<String, Acc>, now: u64) -> Built {
        let mut connections = Vec::new();
        let mut destinations = Vec::new();
        let mut current_new = HashSet::new();
        let mut fresh = Vec::new();
        for (app_key, acc) in apps {
            let mut new = 0u32;
            let count = acc.dests.len();
            for (rest, mut dest) in acc.dests.into_values() {
                dest.new = known.observe(&app_key, &rest, now) == Seen::New;
                dest.blocked = blocked_by(&self.rules, &app_key, &dest);
                if dest.new {
                    new += 1;
                    let id = (app_key.clone(), rest);
                    if !self.announced.contains(&id)
                        && let Some(label) = dest
                            .name
                            .clone()
                            .or_else(|| dest.addresses.first().cloned())
                    {
                        fresh.push(Fresh {
                            app: app_key.clone(),
                            app_name: acc.app.name.clone(),
                            label,
                        });
                    }
                    current_new.insert(id);
                }
                destinations.push(dest);
            }
            let programs = self.programs.get(&app_key);
            let why = unblockable(&app_key);
            connections.push(ConnectionItem {
                key: app_key.clone(),
                app: acc.app,
                destinations: u32::try_from(count).unwrap_or(u32::MAX),
                new,
                // calistod does not send the loopback count; it stays 0.
                loopback: 0,
                last_seen: acc.newest,
                notify: known.notify(&app_key, acc.notify_default),
                notify_default: acc.notify_default,
                learning_until: known.learning_until(&app_key, now).map(secs_to_rfc3339),
                programs: programs.map(|p| p.list.clone()).unwrap_or_default(),
                programs_more: programs.map_or(0, |p| p.more),
                cut: self
                    .rules
                    .iter()
                    .find(|r| r.app == app_key && r.dest.is_none())
                    .map(|r| r.id.clone()),
                blockable: why.is_none(),
                why,
            });
        }
        let live: BTreeSet<&str> = connections.iter().map(|c| c.key.as_str()).collect();
        self.programs.retain(|app, _| live.contains(app.as_str()));
        if !self.primed {
            // What was new before this session looked is not news.
            self.primed = true;
            fresh.clear();
        }
        self.announced.extend(current_new);
        self.announced
            .retain(|(app, key)| known.is_new(app, key, now));
        if self.announced.len() > MAX_ANNOUNCED {
            self.announced.clear();
        }
        Built {
            connections,
            destinations,
            fresh,
        }
    }
}

/// Why no rule can name the application, when none can (B8, B4).
fn unblockable(app_key: &str) -> Option<BlockWhy> {
    if app_key.starts_with("exe:") || app_key.starts_with("unknown") {
        return Some(BlockWhy::Exe);
    }
    let unit = app_key
        .strip_prefix("unit:system:")
        .or_else(|| app_key.strip_prefix("unit:user:"))?;
    is_network_protected(unit).then_some(BlockWhy::Protected)
}

/// The id of a rule of `app` whose name or address matches the destination.
fn blocked_by(rules: &[NetRuleItem], app: &str, dest: &DestinationItem) -> Option<String> {
    let addresses: Vec<std::net::IpAddr> = dest
        .addresses
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect();
    rules
        .iter()
        .filter(|r| r.app == app)
        .find(|r| match &r.dest {
            Some(RuleDest::Name(n)) => dest
                .name
                .as_deref()
                .is_some_and(|name| name_matches(&n.name, n.subdomains, name)),
            Some(RuleDest::Addr(a)) => calisto_core::netrule::IpNet::parse(&a.addr)
                .is_some_and(|net| addresses.iter().any(|ip| net.contains(*ip))),
            None => false,
        })
        .map(|r| r.id.clone())
}

/// Folds `other` (same destination under another scope of the same application) into `into`.
fn merge(into: &mut DestinationItem, other: &DestinationItem) {
    into.count = into.count.saturating_add(other.count);
    if other.first_seen < into.first_seen {
        into.first_seen.clone_from(&other.first_seen);
    }
    if other.last_seen > into.last_seen {
        into.last_seen.clone_from(&other.last_seen);
    }
    if into.name.is_none() {
        into.name.clone_from(&other.name);
    }
    into.addresses_more = into.addresses_more.saturating_add(other.addresses_more);
    for address in &other.addresses {
        if into.addresses.contains(address) {
            continue;
        }
        if into.addresses.len() < MAX_DEST_ADDRESSES {
            into.addresses.push(address.clone());
        } else {
            into.addresses_more = into.addresses_more.saturating_add(1);
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The `net_rules` side of the loop: the area, the memory of undone changes and the window notice.
struct Rules {
    hits: HitsToday,
    memory: Memory,
    notifier: WindowNotifier,
    tz: Option<(Instant, i64)>,
    /// A window is pending and its holder is not known yet: look again at the next tick.
    waiting: bool,
}

const TZ_EVERY: Duration = Duration::from_secs(300);

impl Rules {
    fn new() -> Self {
        Rules {
            hits: HitsToday::default(),
            memory: Memory::default(),
            notifier: WindowNotifier::default(),
            tz: None,
            waiting: false,
        }
    }

    fn offset(&mut self, ctx: &Context, fixed: Option<i64>) -> i64 {
        if let Some(fixed) = fixed {
            return fixed;
        }
        match self.tz {
            Some((at, offset)) if at.elapsed() < TZ_EVERY => offset,
            _ => {
                let offset = local_offset(&ctx.shutdown);
                self.tz = Some((Instant::now(), offset));
                offset
            }
        }
    }

    /// Publishes the area for a good view and returns the notice a new window earns, if any.
    fn publish(
        &mut self,
        ctx: &Context,
        model: &mut Model,
        entries: &[NetRulesEntry],
        tz: Option<i64>,
    ) -> Option<Notice> {
        let now = now_secs();
        let relay = &ctx.relay;
        self.memory.observe(
            entries,
            now,
            |rule| relay.take_ended(rule),
            |rule| relay.change_of(rule, Instant::now()),
        );
        let offset = self.offset(ctx, tz);
        let mut rules = live_rules(entries);
        let live: HashSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        self.hits.retain(&live);
        for rule in &mut rules {
            rule.hits_today = Some(self.hits.today(&rule.id, rule.hits, now, offset));
            rule.name = Some(model.display_name(&rule.app));
        }
        let pending = entries.iter().find_map(|e| match e {
            NetRulesEntry::Pending(p) => Some(p.clone()),
            _ => None,
        });
        let mut out: Vec<NetRulesEntry> = rules.iter().cloned().map(NetRulesEntry::Rule).collect();
        out.extend(pending.iter().cloned().map(NetRulesEntry::Pending));
        out.extend(self.memory.undone().iter().map(|u| {
            // calistod names no application: its items reach the memory with the key alone.
            let mut item = u.item();
            item.name = Some(model.display_name(&u.app));
            NetRulesEntry::Reverted(item)
        }));
        ctx.publisher.publish(&out);
        let hold = pending
            .as_ref()
            .map(|p| relay.hold(&p.change_rule, Instant::now()));
        self.waiting = matches!(hold, Some(crate::relay::Hold::Wait));
        let left = pending
            .as_ref()
            .and_then(|p| parse_rfc3339(&p.deadline))
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |at| at.as_secs().saturating_sub(now));
        let switches = &ctx.config.notifications;
        let enabled = switches.advisories || switches.drift || switches.destinations;
        let notice = self.notifier.observe(
            pending.as_ref(),
            hold.as_ref().unwrap_or(&crate::relay::Hold::Wait),
            &rules,
            left,
        );
        notice.filter(|_| enabled)
    }
}

fn run(ctx: &Context, link: &Link, mut env: Env, net: &NetState) {
    let sink = env.sink.take();
    let tz = env.tz_offset;
    let mut model = Model::new(env);
    let mut rules = Rules::new();
    let mut noticer = DestinationNoticer::new(ctx.config.notifications.destinations);
    let mut bus = Bus::new();
    let (mut generation, mut version) = (u64::MAX, 0);
    let (mut last_build, mut last_save, mut last_expire): (Option<Instant>, Instant, Instant) =
        (None, Instant::now(), Instant::now());
    let mut window_notice = None;
    while !ctx.shutdown.load(Ordering::Acquire) {
        let view = link.wait(generation, WAIT);
        let changed = view.generation != generation
            || net.version() != version
            || rules.waiting
            || last_build.is_none_or(|at| at.elapsed() >= REBUILD_EVERY);
        if changed {
            generation = view.generation;
            version = net.version();
            last_build = Some(Instant::now());
            match &view.net_rules {
                Feed::Down(reason) => {
                    ctx.publisher.unavailable(Area::NetRules, reason);
                    // A down calistod is not paused: the old word would hide why nothing blocks.
                    ctx.publisher.detail(Area::NetRules, None);
                    model.set_rules(Vec::new());
                }
                Feed::Ready(entries) => {
                    // Paused, calistod holds no table: no rule cuts anything, whatever the list says.
                    let paused = view.net_detail.as_deref() == Some("paused");
                    model.set_rules(if paused {
                        Vec::new()
                    } else {
                        live_rules(entries)
                    });
                    // The detail first: no message announces it, and a client asks for it on the items.
                    ctx.publisher
                        .detail(Area::NetRules, view.net_detail.as_deref());
                    window_notice = rules.publish(ctx, &mut model, entries, tz);
                }
            }
            match &view.destinations {
                Feed::Down(reason) => {
                    ctx.publisher.unavailable(Area::Connections, reason);
                    ctx.publisher.unavailable(Area::Destinations, reason);
                    net.set_apps(BTreeSet::new());
                }
                Feed::Ready(raw) => {
                    let now = net.now();
                    let built = net.with(|known| {
                        let before = (known.app_count(), known.key_total());
                        let built = model.build(known, raw, now);
                        let after = (known.app_count(), known.key_total());
                        (built, before != after)
                    });
                    net.set_apps(built.connections.iter().map(|c| c.key.clone()).collect());
                    ctx.publisher.publish(&built.connections);
                    ctx.publisher.publish(&built.destinations);
                    for fresh in &built.fresh {
                        let on = net.with(|known| {
                            let default = built
                                .connections
                                .iter()
                                .find(|c| c.key == fresh.app)
                                .is_none_or(|c| c.notify_default);
                            (known.notify(&fresh.app, default), false)
                        });
                        noticer.push(&fresh.app, &fresh.app_name, &fresh.label, on);
                    }
                }
            }
        }
        if last_expire.elapsed() >= EXPIRE_EVERY {
            last_expire = Instant::now();
            net.with(|known| ((), known.expire_new(net.now()) > 0));
        }
        if last_save.elapsed() >= SAVE_EVERY {
            last_save = Instant::now();
            net.save();
        }
        let mut due = noticer.release(now_secs(), |app| {
            net.with(|known| (known.notify_choice(app) != Some(false), false))
        });
        due.extend(window_notice.take());
        for notice in due {
            match &sink {
                Some(sink) => {
                    let _ = sink.send(notice);
                }
                None => {
                    if let Some(id) = bus.send(&notice)
                        && let Some(change) = &notice.keep
                    {
                        ctx.relay.remember_notice(id, change);
                    }
                }
            }
        }
    }
    net.save();
    if net.is_dirty() {
        warn("the known destinations were not written at shutdown");
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;
    use std::sync::mpsc::{self, Receiver};
    use std::time::Duration;

    use calisto_core::Config;
    use calisto_proto::{
        Action, ActionKind, Change, ErrorCode, Message, Reason, Request, ResultStatus,
    };
    use serde_json::{Value, json};

    use super::*;
    use crate::sources::calistod::Backoff;
    use crate::sources::calistod::fake::{Script, dest, send, serve, snapshot, unavailable};
    use crate::sources::listeners::ListenersSource;
    use crate::sources::overview::OverviewSource;
    use crate::testutil::{TempDir, ask_at, connect, read_message, send_at};
    use crate::{ActionsBackend, Service};
    use calisto_core::Roots;

    const FAST: Backoff = Backoff {
        first: Duration::from_millis(30),
        last: Duration::from_millis(120),
    };
    const FLOORP: &str = "flatpak:one.ablaze.floorp";
    const NIRI: &str = "exe:/usr/bin/niri";
    const SEEN: &str = "2026-12-25T01:30:00Z";

    struct Rig {
        tmp: TempDir,
        service: Service,
        notices: Receiver<Notice>,
    }

    fn write_desktop(share: &Path, id: &str, text: &str) {
        let apps = share.join("applications");
        std::fs::create_dir_all(&apps).unwrap();
        std::fs::write(apps.join(format!("{id}.desktop")), text).unwrap();
    }

    fn config(learning_days: u32, destinations: bool) -> Config {
        let mut config = Config::default();
        config.connections.learning_days = learning_days;
        config.notifications.destinations = destinations;
        config.notifications.advisories = false;
        config.notifications.drift = false;
        config
    }

    fn rig(script: Option<Script>, config: &Config, actions: bool) -> Rig {
        let tmp = TempDir::new("conn");
        let socket = tmp.path().join("calistod.sock");
        if let Some(script) = script {
            // The accept loop ends with the process.
            drop(serve(&socket, script));
        }
        let share = tmp.path().join("share");
        write_desktop(
            &share,
            "one.ablaze.floorp",
            "[Desktop Entry]\nName=Floorp\nCategories=Network;WebBrowser;\n",
        );
        let (sink, notices) = mpsc::channel();
        let socket_for_relay = socket.clone();
        let link = Link::new(socket, FAST);
        let env = Env {
            data_dirs: vec![share],
            owner: Box::new(|path| (path == "/usr/bin/niri").then(|| "niri".to_owned())),
            sink: Some(sink),
            tz_offset: Some(0),
        };
        let sources: Vec<Box<dyn Source>> = vec![
            Box::new(ListenersSource::with_link(Arc::clone(&link))),
            Box::new(ConnectionsSource::new(link, env)),
            Box::new(DestinationsSource),
            Box::new(NetRulesSource),
            Box::new(OverviewSource),
        ];
        let relay = Arc::new(crate::relay::Relay::new(
            socket_for_relay,
            Box::new(|_| AppRef {
                kind: AppKind::Desktop,
                id: "barita".to_owned(),
                name: "Barita".to_owned(),
                exe: None,
                unit: None,
                package: None,
            }),
        ));
        let state = tmp.path().join("state");
        let backend = actions.then(|| {
            let roots = Roots {
                overrides: tmp.path().join("overrides"),
                installations: Vec::new(),
                journal: state.join("journal"),
                drift_state: state.join("drift.json"),
                scan: calisto_core::ScanRoots::default(),
                enabled: true,
            };
            ActionsBackend::new(roots, Arc::new(NoPortal), tmp.path().join("kill"))
        });
        let service = Service::start_with_relay(
            &tmp.path().join("s.sock"),
            sources,
            config,
            &state,
            backend,
            relay,
        )
        .expect("service starts");
        Rig {
            tmp,
            service,
            notices,
        }
    }

    struct NoPortal;

    impl calisto_core::PortalStore for NoPortal {
        fn lookup(
            &self,
            _: &str,
            _: &str,
        ) -> Result<std::collections::BTreeMap<String, Vec<String>>, Reason> {
            Ok(std::collections::BTreeMap::new())
        }
        fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
    }

    fn get(rig: &Rig, area: Area, app: Option<&str>) -> Message {
        ask_at(
            &rig.service,
            3,
            Request::Get {
                area,
                app: app.map(str::to_owned),
            },
        )
    }

    fn items(message: Message) -> Vec<Value> {
        match message {
            Message::Snapshot { items, .. } => items,
            other => panic!("not a snapshot: {other:?}"),
        }
    }

    /// Polls `what` on the `connections` items until it holds.
    fn until_connections(rig: &Rig, what: impl Fn(&[Value]) -> bool) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Message::Snapshot { items, .. } = get(rig, Area::Connections, None)
                && what(&items)
            {
                return items;
            }
            assert!(Instant::now() < deadline, "timed out");
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn unavailable_reason(message: Message) -> String {
        match message {
            Message::Error(error) => {
                assert_eq!(error.code, ErrorCode::Unavailable);
                error.message
            }
            other => panic!("not unavailable: {other:?}"),
        }
    }

    fn two_apps(stream: &mut std::os::unix::net::UnixStream) {
        send(stream, &snapshot(Area::Listeners, 1, vec![]));
        send(
            stream,
            &snapshot(
                Area::Destinations,
                1,
                vec![
                    dest(
                        FLOORP,
                        "www.youtube.com",
                        SEEN,
                        Some("/app/lib/floorp/floorp"),
                    ),
                    dest(FLOORP, "example.org", SEEN, Some("/app/lib/floorp/floorp")),
                    dest(
                        "desktop:niri-sh",
                        "git.example",
                        SEEN,
                        Some("/usr/bin/niri"),
                    ),
                ],
            ),
        );
        thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn names_packages_new_marks_and_the_browser_default_come_out_of_raw_items() {
        let rig = rig(Some(Box::new(two_apps)), &config(0, true), false);
        let apps = until_connections(&rig, |items| items.len() == 2);
        let by_key = |key: &str| apps.iter().find(|a| a["key"] == key).cloned().unwrap();
        let floorp = by_key(FLOORP);
        assert_eq!(floorp["app"]["name"], "Floorp");
        assert_eq!(floorp["app"]["kind"], "flatpak");
        assert_eq!(floorp["destinations"], 2);
        assert_eq!(floorp["new"], 2, "learning 0 days: everything is new");
        assert_eq!(
            floorp["notify_default"], false,
            "Categories lists WebBrowser"
        );
        assert_eq!(floorp["notify"], false);
        assert_eq!(floorp["loopback"], 0);
        assert_eq!(floorp["learning_until"], Value::Null);
        assert_eq!(floorp["programs"][0]["exe"], "/app/lib/floorp/floorp");
        assert_eq!(floorp["programs"][0]["package"], Value::Null);
        // A scope with no desktop file becomes its program.
        let niri = by_key(NIRI);
        assert_eq!(niri["app"]["kind"], "exe");
        assert_eq!(niri["app"]["name"], "niri");
        assert_eq!(niri["app"]["package"], "niri");
        assert_eq!(niri["notify"], true);
        assert_eq!(niri["programs"][0]["package"], "niri");
        let dests = items(get(&rig, Area::Destinations, None));
        assert_eq!(dests.len(), 3);
        let niri_dest = dests.iter().find(|d| d["app"] == NIRI).unwrap();
        assert_eq!(niri_dest["key"], format!("{NIRI}|git.example:443/tcp"));
        assert_eq!(niri_dest["new"], true);
        // Fields only calistod sends are not forwarded.
        assert!(niri_dest.get("unit").is_none() && niri_dest.get("exe").is_none());
    }

    #[test]
    fn the_app_filter_keeps_only_that_application() {
        let rig = rig(Some(Box::new(two_apps)), &config(0, true), false);
        until_connections(&rig, |items| items.len() == 2);
        let floorp = items(get(&rig, Area::Destinations, Some(FLOORP)));
        assert_eq!(floorp.len(), 2);
        assert!(floorp.iter().all(|d| d["app"] == FLOORP));
        assert!(items(get(&rig, Area::Destinations, Some("flatpak:none"))).is_empty());
        // The same filter on a subscription.
        let mut stream = connect(&rig.service);
        send_at(
            &mut stream,
            3,
            Request::Subscribe {
                areas: vec![Area::Destinations],
                app: Some(NIRI.to_owned()),
            },
        );
        let mut reader = BufReader::new(stream);
        let Some(Message::Snapshot { items, .. }) = read_message(&mut reader) else {
            panic!("no snapshot")
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["app"], NIRI);
        // `app` with another area is refused.
        let mut stream = connect(&rig.service);
        send_at(
            &mut stream,
            3,
            Request::Get {
                area: Area::Connections,
                app: Some(NIRI.to_owned()),
            },
        );
        let Some(Message::Error(error)) = read_message(&mut BufReader::new(stream)) else {
            panic!("no error")
        };
        assert_eq!(error.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn a_change_for_another_application_does_not_reach_a_filtered_subscriber() {
        let upsert = |app: &str| Change::Upsert {
            key: format!("{app}|x:443/tcp"),
            item: json!({"key": format!("{app}|x:443/tcp"), "app": app}),
        };
        let changes = Message::Changes {
            area: Area::Destinations,
            revision: 7,
            changes: vec![
                upsert("a"),
                upsert("b"),
                Change::Remove {
                    key: "a|y:1/udp".to_owned(),
                },
                Change::Remove {
                    key: "ab|y:1/udp".to_owned(),
                },
            ],
        };
        let Message::Changes {
            changes, revision, ..
        } = crate::broker::adapt_for_tests(&changes, 3, Some("a"))
        else {
            panic!("not changes")
        };
        assert_eq!(revision, 7, "the revision stays: a client sees no gap");
        assert_eq!(changes.len(), 2);
        assert!(matches!(&changes[0], Change::Upsert { key, .. } if key == "a|x:443/tcp"));
        assert!(matches!(&changes[1], Change::Remove { key } if key == "a|y:1/udp"));
    }

    #[test]
    fn calistod_absent_leaves_both_areas_unavailable_and_listeners_on_their_own() {
        let rig = rig(None, &config(7, true), false);
        // The relay says "connecting" until its first attempt fails; under load that takes a while.
        let reason = |area| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let text = unavailable_reason(get(&rig, area, None));
                if text != "connecting to calistod" || Instant::now() >= deadline {
                    return text;
                }
                thread::sleep(Duration::from_millis(30));
            }
        };
        assert_eq!(reason(Area::Connections), "calistod is not running");
        assert_eq!(reason(Area::Destinations), "calistod is not running");
        let Message::Hello(hello) = ask_at(&rig.service, 3, Request::Hello) else {
            panic!("not a hello")
        };
        assert_eq!(
            hello.areas[&Area::Listeners].detail.as_deref(),
            Some("own_only")
        );
        assert!(hello.areas.contains_key(&Area::Connections));
        assert!(hello.areas.contains_key(&Area::Destinations));
        assert!(matches!(
            get(&rig, Area::Listeners, None),
            Message::Snapshot { .. }
        ));
    }

    #[test]
    fn calistod_refusing_the_session_is_named() {
        let script: Script = Box::new(|stream| {
            send(
                stream,
                &Message::Error(calisto_proto::ProtocolError::new(
                    ErrorCode::Unauthorized,
                    "not allowed",
                )),
            );
        });
        let rig = rig(Some(script), &config(7, true), false);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Message::Error(error) = get(&rig, Area::Connections, None)
                && error.message == "calistod refused this session"
            {
                break;
            }
            assert!(Instant::now() < deadline, "reason never came");
            thread::sleep(Duration::from_millis(30));
        }
    }

    #[test]
    fn a_disabled_calistod_gives_its_own_reason() {
        let script: Script = Box::new(|stream| {
            send(
                stream,
                &unavailable(Area::Destinations, 1, "area destinations is disabled"),
            );
            send(
                stream,
                &unavailable(Area::Listeners, 1, "area listeners is disabled"),
            );
            thread::sleep(Duration::from_secs(30));
        });
        let rig = rig(Some(script), &config(7, true), false);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Message::Error(error) = get(&rig, Area::Destinations, None)
                && error.message == "area destinations is disabled"
            {
                break;
            }
            assert!(Instant::now() < deadline, "reason never came");
            thread::sleep(Duration::from_millis(30));
        }
        let Message::Hello(hello) = ask_at(&rig.service, 3, Request::Hello) else {
            panic!("not a hello")
        };
        assert_eq!(
            hello.areas[&Area::Connections].reason.as_deref(),
            Some("area destinations is disabled")
        );
        assert_eq!(
            hello.areas[&Area::Listeners].detail.as_deref(),
            Some("own_only")
        );
    }

    #[test]
    fn a_version_2_client_sees_listeners_and_no_version_3_addition() {
        let rig = rig(Some(Box::new(two_apps)), &config(0, true), false);
        until_connections(&rig, |items| items.len() == 2);
        let Message::Hello(hello) = ask_at(&rig.service, 2, Request::Hello) else {
            panic!("not a hello")
        };
        assert!(hello.areas.contains_key(&Area::Listeners));
        assert!(!hello.areas.contains_key(&Area::Connections));
        assert!(!hello.areas.contains_key(&Area::Destinations));
        let Message::Hello(v3) = ask_at(&rig.service, 3, Request::Hello) else {
            panic!("not a hello")
        };
        assert!(
            v3.areas.contains_key(&Area::Connections) && v3.areas.contains_key(&Area::Destinations)
        );
        let mut stream = connect(&rig.service);
        send_at(
            &mut stream,
            2,
            Request::Get {
                area: Area::Destinations,
                app: None,
            },
        );
        let Some(Message::Error(error)) = read_message(&mut BufReader::new(stream)) else {
            panic!("no error")
        };
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        // The overview carries `connections` at 3 and nothing at 2.
        let overview = |version| {
            let reply = ask_at(
                &rig.service,
                version,
                Request::Get {
                    area: Area::Overview,
                    app: None,
                },
            );
            items(reply).remove(0)
        };
        assert!(overview(2).get("connections").is_none());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let at3 = overview(3);
            if at3["connections"]["apps"] == 2 {
                assert_eq!(at3["connections"]["destinations"], 3);
                assert_eq!(at3["connections"]["new"], 3);
                assert_eq!(at3["connections"]["learning"], false);
                break;
            }
            assert!(Instant::now() < deadline, "overview never counted: {at3}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    fn calistod_restarting_keeps_the_known_sets_and_gives_a_fresh_snapshot() {
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen = Arc::clone(&calls);
        let script: Script = Box::new(move |stream| {
            let n = seen.fetch_add(1, Ordering::AcqRel);
            if n > 0 {
                thread::sleep(Duration::from_millis(600));
            }
            send(stream, &snapshot(Area::Listeners, 1, vec![]));
            send(
                stream,
                &snapshot(
                    Area::Destinations,
                    1,
                    vec![dest(FLOORP, "www.youtube.com", SEEN, None)],
                ),
            );
            if n == 0 {
                // calistod dies: the stream ends.
                thread::sleep(Duration::from_millis(500));
            } else {
                thread::sleep(Duration::from_secs(30));
            }
        });
        let rig = rig(Some(script), &config(0, true), false);
        let mut stream = connect(&rig.service);
        send_at(
            &mut stream,
            3,
            Request::Subscribe {
                areas: vec![Area::Connections],
                app: None,
            },
        );
        let mut reader = BufReader::new(stream);
        let mut states = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match read_message(&mut reader) {
                Some(Message::Snapshot { items, .. }) if !items.is_empty() => {
                    states.push(format!("ready:{}", items[0]["new"]));
                }
                Some(Message::Unavailable { reason, .. }) => states.push(format!("down:{reason}")),
                Some(_) => {}
                None => break,
            }
            if states.iter().filter(|s| s.starts_with("ready")).count() == 2 {
                break;
            }
        }
        assert_eq!(
            states.iter().filter(|s| s.starts_with("ready")).count(),
            2,
            "{states:?}"
        );
        assert!(
            states.iter().any(|s| s == "down:calistod is not running"),
            "{states:?}"
        );
        // The destination is still new once, not new twice and not forgotten.
        let net = netstate::shared(&rig.tmp.path().join("state"), 0);
        assert_eq!(net.with(|known| (known.key_count(FLOORP), false)), 1);
        assert_eq!(
            net.with(|known| (known.new_count(FLOORP, net.now()), false)),
            1
        );
        assert_eq!(calls.load(Ordering::Acquire), 2);
    }

    #[test]
    fn only_a_destination_that_arrives_after_the_first_look_is_noticed() {
        let script: Script = Box::new(|stream| {
            send(stream, &snapshot(Area::Listeners, 1, vec![]));
            send(
                stream,
                &snapshot(
                    Area::Destinations,
                    1,
                    vec![dest("profile:work", "old.example", SEEN, None)],
                ),
            );
            thread::sleep(Duration::from_millis(700));
            let key = "profile:work|new.example:443/tcp";
            send(
                stream,
                &Message::Changes {
                    area: Area::Destinations,
                    revision: 2,
                    changes: vec![Change::Upsert {
                        key: key.to_owned(),
                        item: dest("profile:work", "new.example", SEEN, None),
                    }],
                },
            );
            thread::sleep(Duration::from_secs(30));
        });
        let rig = rig(Some(script), &config(0, true), false);
        let notice = rig
            .notices
            .recv_timeout(Duration::from_secs(10))
            .expect("a notice");
        assert_eq!(notice.summary, "work habló con un sitio nuevo");
        assert_eq!(notice.body, "new.example");
        assert_eq!(notice.app.as_deref(), Some("profile:work"));
        assert!(
            rig.notices
                .recv_timeout(Duration::from_millis(800))
                .is_err()
        );
    }

    #[test]
    fn destinations_false_sends_no_notice() {
        let script: Script = Box::new(|stream| {
            send(stream, &snapshot(Area::Listeners, 1, vec![]));
            send(stream, &snapshot(Area::Destinations, 1, vec![]));
            thread::sleep(Duration::from_millis(500));
            send(
                stream,
                &Message::Changes {
                    area: Area::Destinations,
                    revision: 2,
                    changes: vec![Change::Upsert {
                        key: "profile:work|new.example:443/tcp".to_owned(),
                        item: dest("profile:work", "new.example", SEEN, None),
                    }],
                },
            );
            thread::sleep(Duration::from_secs(30));
        });
        let rig = rig(Some(script), &config(0, false), false);
        let apps = until_connections(&rig, |items| items.len() == 1);
        assert_eq!(apps[0]["new"], 1);
        assert!(
            rig.notices
                .recv_timeout(Duration::from_millis(1500))
                .is_err()
        );
    }

    fn act(rig: &Rig, dry_run: bool, action: Action) -> calisto_proto::ActionResult {
        match ask_at(
            &rig.service,
            3,
            Request::Act {
                dry_run,
                actions: vec![action],
            },
        ) {
            Message::Result(result) => result,
            other => panic!("not a result: {other:?}"),
        }
    }

    fn ack(app: &str, keys: Option<Vec<String>>) -> Action {
        Action::DestinationAck {
            app: app.to_owned(),
            keys,
        }
    }

    fn notify_action(app: &str, on: Option<bool>) -> Action {
        Action::ConnectionNotify {
            app: app.to_owned(),
            on,
        }
    }

    #[test]
    fn both_actions_dry_run_journal_and_undo() {
        let rig = rig(Some(Box::new(two_apps)), &config(0, true), true);
        until_connections(&rig, |items| items.len() == 2);
        let Message::Hello(hello) = ask_at(&rig.service, 3, Request::Hello) else {
            panic!("not a hello")
        };
        assert!(hello.actions.contains(&ActionKind::ConnectionNotify));
        assert!(hello.actions.contains(&ActionKind::DestinationAck));
        let Message::Hello(v2) = ask_at(&rig.service, 2, Request::Hello) else {
            panic!("not a hello")
        };
        assert!(!v2.actions.contains(&ActionKind::DestinationAck));
        assert_eq!(v2.actions.len(), 7);

        let new_of = |rig: &Rig, key: &str| {
            until_connections(rig, |_| true)
                .iter()
                .find(|a| a["key"] == key)
                .map(|a| (a["new"].clone(), a["notify"].clone()))
                .unwrap()
        };
        assert_eq!(new_of(&rig, FLOORP), (json!(2), json!(false)));

        // dry run: says what would change, changes nothing, writes no record.
        let dry = act(&rig, true, notify_action(FLOORP, Some(true)));
        assert_eq!(
            (dry.status, dry.dry_run, dry.undo_id),
            (ResultStatus::Applied, true, None)
        );
        thread::sleep(Duration::from_millis(700));
        assert_eq!(new_of(&rig, FLOORP).1, json!(false));
        assert!(!rig.tmp.path().join("state/journal").exists());

        // the switch, journaled
        let on = act(&rig, false, notify_action(FLOORP, Some(true)));
        assert_eq!(on.status, ResultStatus::Applied, "{on:?}");
        let again = act(&rig, false, notify_action(FLOORP, Some(true)));
        assert_eq!(again.status, ResultStatus::Already);
        let deadline = Instant::now() + Duration::from_secs(10);
        while new_of(&rig, FLOORP).1 != json!(true) {
            assert!(Instant::now() < deadline, "switch never showed");
            thread::sleep(Duration::from_millis(50));
        }
        // the ack of one key, then of all
        let key = format!("{FLOORP}|www.youtube.com:443/tcp");
        let one = act(&rig, false, ack(FLOORP, Some(vec![key])));
        assert_eq!(one.status, ResultStatus::Applied, "{one:?}");
        let deadline = Instant::now() + Duration::from_secs(10);
        while new_of(&rig, FLOORP).0 != json!(1) {
            assert!(Instant::now() < deadline, "ack never showed");
            thread::sleep(Duration::from_millis(50));
        }
        let all = act(&rig, false, ack(FLOORP, None));
        assert_eq!(all.status, ResultStatus::Applied);
        let deadline = Instant::now() + Duration::from_secs(10);
        while new_of(&rig, FLOORP).0 != json!(0) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(50));
        }
        // undo the second ack: its key is new again
        let undone = match ask_at(
            &rig.service,
            3,
            Request::Undo {
                id: all.undo_id.clone().unwrap(),
            },
        ) {
            Message::Result(result) => result,
            other => panic!("{other:?}"),
        };
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        let deadline = Instant::now() + Duration::from_secs(10);
        while new_of(&rig, FLOORP).0 != json!(1) {
            assert!(Instant::now() < deadline, "undo never showed");
            thread::sleep(Duration::from_millis(50));
        }
        // The state file is private.
        let file = rig.tmp.path().join("state/net/apps.json");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&file).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn an_unknown_application_is_refused_like_any_other_bad_target() {
        let rig = rig(Some(Box::new(two_apps)), &config(0, true), true);
        until_connections(&rig, |items| items.len() == 2);
        let result = act(&rig, false, notify_action("flatpak:nope", Some(true)));
        assert_eq!(
            (result.status, result.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
        let result = act(&rig, false, ack("flatpak:nope", None));
        assert_eq!(result.reason, Some(Reason::InvalidTarget));
    }

    #[test]
    fn listeners_come_from_calistod_with_full_attribution_while_it_answers() {
        let script: Script = Box::new(|stream| {
            let listener = json!({
                "key": "tcp:0.0.0.0:49155", "proto": "tcp", "address": "0.0.0.0", "port": 49155,
                "exposure": "any", "pid": 812, "attribution": "full",
                "app": {"kind": "unit", "id": "systemd-resolved.service",
                        "name": "systemd-resolved.service", "exe": "/usr/lib/systemd/systemd-resolved",
                        "unit": "systemd-resolved.service", "package": null}
            });
            send(stream, &snapshot(Area::Listeners, 1, vec![listener]));
            send(stream, &snapshot(Area::Destinations, 1, vec![]));
            thread::sleep(Duration::from_secs(30));
        });
        let rig = rig(Some(script), &config(7, true), false);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Message::Snapshot { items, .. } = get(&rig, Area::Listeners, None)
                && items.iter().any(|i| i["port"] == 49155)
            {
                assert_eq!(
                    items.iter().find(|i| i["port"] == 49155).unwrap()["attribution"],
                    "full"
                );
                break;
            }
            assert!(Instant::now() < deadline, "calistod's listeners never came");
            thread::sleep(Duration::from_millis(50));
        }
        let Message::Hello(hello) = ask_at(&rig.service, 3, Request::Hello) else {
            panic!("not a hello")
        };
        assert_eq!(hello.areas[&Area::Listeners].detail, None);
    }

    const NM: &str = "unit:system:NetworkManager.service";

    /// Destinations of Floorp, a protected unit and an executable, plus two rules on Floorp:
    /// the whole network (kept) and `www.youtube.com` (kept).
    fn with_rules(stream: &mut std::os::unix::net::UnixStream) {
        let rule = |id: &str, dest: Value| {
            json!({"key": id, "id": id, "app": FLOORP, "dest": dest, "state": "kept",
                "since": "2026-12-25T09:00:00Z", "hits": 12, "addresses": 1, "cgroups": 1})
        };
        send(stream, &snapshot(Area::Listeners, 1, vec![]));
        send(
            stream,
            &snapshot(
                Area::Destinations,
                1,
                vec![
                    dest(
                        FLOORP,
                        "www.youtube.com",
                        SEEN,
                        Some("/app/lib/floorp/floorp"),
                    ),
                    dest(FLOORP, "example.org", SEEN, Some("/app/lib/floorp/floorp")),
                    dest(NM, "nm.example", SEEN, None),
                    dest(
                        "desktop:niri-sh",
                        "git.example",
                        SEEN,
                        Some("/usr/bin/niri"),
                    ),
                ],
            ),
        );
        send(
            stream,
            &snapshot(
                Area::NetRules,
                1,
                vec![
                    rule("n1", Value::Null),
                    rule(
                        "n2",
                        json!({"name": "www.youtube.com", "subdomains": false}),
                    ),
                ],
            ),
        );
        thread::sleep(Duration::from_secs(30));
    }

    fn get_at(rig: &Rig, version: u32, area: Area) -> Vec<Value> {
        items(ask_at(
            &rig.service,
            version,
            Request::Get { area, app: None },
        ))
    }

    /// A block whose window ends with the rule gone.
    fn with_an_undone_rule(stream: &mut std::os::unix::net::UnixStream) {
        send(stream, &snapshot(Area::Listeners, 1, vec![]));
        send(stream, &snapshot(Area::Destinations, 1, vec![]));
        let rule = json!({"key": "n1", "id": "n1", "app": FLOORP, "dest": null, "state": "pending",
            "since": "2026-12-25T09:00:00Z", "hits": 0, "addresses": 0, "cgroups": 1});
        let pending =
            json!({"key": "pending", "change_rule": "n1", "deadline": "2099-01-01T00:00:00Z"});
        send(stream, &snapshot(Area::NetRules, 1, vec![rule, pending]));
        thread::sleep(Duration::from_secs(1));
        send(stream, &snapshot(Area::NetRules, 2, vec![]));
        thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn an_undone_rule_carries_the_display_name() {
        let rig = rig(Some(Box::new(with_an_undone_rule)), &config(0, true), false);
        let deadline = Instant::now() + Duration::from_secs(10);
        let undone = loop {
            assert!(Instant::now() < deadline, "nothing undone was published");
            if let Message::Snapshot { items, .. } = ask_at(
                &rig.service,
                6,
                Request::Get {
                    area: Area::NetRules,
                    app: None,
                },
            ) && let Some(item) = items.iter().find(|i| i.get("why").is_some())
            {
                break item.clone();
            }
            thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(
            (&undone["app"], &undone["name"]),
            (&json!(FLOORP), &json!("Floorp"))
        );
    }

    #[test]
    fn exe_apps_are_not_blockable() {
        let rig = rig(Some(Box::new(with_rules)), &config(0, true), false);
        until_connections(&rig, |items| items.len() == 3);
        let apps = get_at(&rig, 6, Area::Connections);
        let by_key = |key: &str| apps.iter().find(|a| a["key"] == key).cloned().unwrap();
        let niri = by_key(NIRI);
        assert_eq!(
            (niri["blockable"].clone(), niri["why"].clone()),
            (json!(false), json!("exe"))
        );
        let nm = by_key(NM);
        assert_eq!(
            (nm["blockable"].clone(), nm["why"].clone()),
            (json!(false), json!("protected"))
        );
        let floorp = by_key(FLOORP);
        assert!(floorp.get("blockable").is_none() && floorp.get("why").is_none());
        assert_eq!(floorp["cut"], "n1");
        // The relay refuses them itself, before calistod hears of it.
        for app in [NIRI, "unknown:x"] {
            let mut stream = connect(&rig.service);
            send_at(
                &mut stream,
                6,
                Request::NetRuleAdd {
                    app: app.to_owned(),
                    dest: None,
                },
            );
            let Some(Message::Error(e)) = read_message(&mut BufReader::new(stream)) else {
                panic!("no error")
            };
            assert_eq!(
                (e.code, e.reason.as_deref()),
                (ErrorCode::Refused, Some("unblockable_kind")),
                "{app}"
            );
        }
        // And a protected unit and the requester itself (the fake identity is `desktop:barita`).
        for (app, reason) in [(NM, "protected"), ("desktop:barita", "self")] {
            let mut stream = connect(&rig.service);
            send_at(
                &mut stream,
                6,
                Request::NetRuleAdd {
                    app: app.to_owned(),
                    dest: None,
                },
            );
            let Some(Message::Error(e)) = read_message(&mut BufReader::new(stream)) else {
                panic!("no error")
            };
            assert_eq!(e.reason.as_deref(), Some(reason), "{app}");
        }
    }

    #[test]
    fn older_versions_see_no_f7_field() {
        let rig = rig(Some(Box::new(with_rules)), &config(0, true), false);
        until_connections(&rig, |items| items.len() == 3);
        let deadline = Instant::now() + Duration::from_secs(10);
        while get_at(&rig, 6, Area::NetRules).len() != 2 {
            assert!(Instant::now() < deadline, "net_rules never published");
            thread::sleep(Duration::from_millis(50));
        }
        let f7 = ["cut", "blockable", "why", "blocked"];
        let v6 = get_at(&rig, 6, Area::Connections);
        assert!(v6.iter().any(|c| c["cut"] == "n1"));
        let v6_dests = get_at(&rig, 6, Area::Destinations);
        let blocked: Vec<_> = v6_dests
            .iter()
            .filter(|d| d.get("blocked").is_some())
            .collect();
        assert_eq!(blocked.len(), 1);
        assert_eq!(
            (blocked[0]["name"].clone(), blocked[0]["blocked"].clone()),
            (json!("www.youtube.com"), json!("n2"))
        );
        for (area, items) in [
            (Area::Connections, get_at(&rig, 3, Area::Connections)),
            (Area::Destinations, get_at(&rig, 3, Area::Destinations)),
            (Area::Connections, get_at(&rig, 5, Area::Connections)),
            (Area::Destinations, get_at(&rig, 5, Area::Destinations)),
        ] {
            for item in items {
                for field in f7 {
                    assert!(item.get(field).is_none(), "{area:?} {field}");
                }
            }
        }
        // A v3 subscriber is not told either, nor of the area.
        let rules = get_at(&rig, 6, Area::NetRules);
        let n2 = rules.iter().find(|r| r["id"] == "n2").unwrap();
        assert_eq!(n2["name"], "Floorp");
        assert!(n2["hits_today"].is_u64());
        let Message::Hello(v3) = ask_at(&rig.service, 3, Request::Hello) else {
            panic!("not a hello")
        };
        assert!(!v3.areas.contains_key(&Area::NetRules));
        let Message::Hello(v6h) = ask_at(&rig.service, 6, Request::Hello) else {
            panic!("not a hello")
        };
        assert!(v6h.areas.contains_key(&Area::NetRules));
        let mut stream = connect(&rig.service);
        send_at(
            &mut stream,
            3,
            Request::Subscribe {
                areas: vec![Area::Connections],
                app: None,
            },
        );
        let mut reader = BufReader::new(stream);
        let Some(Message::Snapshot { items, .. }) = read_message(&mut reader) else {
            panic!("no snapshot")
        };
        assert!(items.iter().all(|i| f7.iter().all(|f| i.get(f).is_none())));
    }
}
