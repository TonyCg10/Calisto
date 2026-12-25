//! Desktop notices for new fixable findings and new drift: limits and memory are pure, the bus call is thin.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use calisto_core::{NoticeConfig, Stored, read_state, write_state};
use calisto_proto::{Area, AreaState, Change, DriftItem, VulnerabilityItem};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zbus::blocking::Connection;
use zbus::zvariant::Value as Variant;

use crate::copy;
use crate::follow::Follower;
use crate::log::warn;
use crate::{Context, Publisher};

const NOTICED_FILE: &str = "noticed.json";
const MAX_NOTICED: usize = 4096;
const PER_MINUTE: usize = 5;
const WINDOW_SECS: u64 = 60;
const POLL: Duration = Duration::from_millis(500);
const BUS_NAME: &str = "org.freedesktop.Notifications";
const BUS_PATH: &str = "/org/freedesktop/Notifications";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) summary: String,
    pub(crate) body: String,
}

/// What is kept between runs: the areas whose first population has passed, and the keys noticed.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Noticed {
    primed: Vec<String>,
    keys: Vec<String>,
}

/// The notice for one change of `area`, if it deserves one: a vulnerability that has a fix, or any
/// drift item. Whether the key was noticed before is the caller's to decide.
pub(crate) fn notice_for(change: &Change, area: Area) -> Option<Notice> {
    let Change::Upsert { item, .. } = change else {
        return None;
    };
    match area {
        Area::Vulnerabilities => {
            let finding: VulnerabilityItem = serde_json::from_value(item.clone()).ok()?;
            let fixed = finding.fixed?;
            Some(Notice {
                summary: copy::ADVISORY_SUMMARY.to_owned(),
                body: copy::advisory_body(&finding.package, &finding.installed, &fixed),
            })
        }
        Area::Drift => {
            let drift: DriftItem = serde_json::from_value(item.clone()).ok()?;
            Some(Notice {
                summary: copy::DRIFT_SUMMARY.to_owned(),
                body: copy::drift_body(drift.kind, &drift.subject),
            })
        }
        _ => None,
    }
}

/// Decides which notices go out: nothing twice, nothing on first sight of an area, at most five a
/// minute with the rest collapsed.
pub(crate) struct Noticer {
    switches: NoticeConfig,
    order: VecDeque<String>,
    known: HashSet<String>,
    primed: BTreeSet<String>,
    sent: VecDeque<u64>,
    held: u32,
    dirty: bool,
}

impl Noticer {
    pub(crate) fn new(stored: Noticed, switches: NoticeConfig) -> Self {
        let mut noticer = Noticer {
            switches,
            order: VecDeque::new(),
            known: HashSet::new(),
            primed: stored.primed.into_iter().collect(),
            sent: VecDeque::new(),
            held: 0,
            dirty: false,
        };
        for key in stored.keys {
            noticer.remember(key);
        }
        noticer.dirty = false;
        noticer
    }

    fn remember(&mut self, key: String) {
        if self.known.insert(key.clone()) {
            self.order.push_back(key);
            self.dirty = true;
            while self.order.len() > MAX_NOTICED {
                if let Some(oldest) = self.order.pop_front() {
                    self.known.remove(&oldest);
                }
            }
        }
    }

    /// The current list of a changed area. Only a ready `vulnerabilities` or `drift` matters.
    pub(crate) fn observe(
        &mut self,
        area: Area,
        state: AreaState,
        items: &[Value],
        now: u64,
    ) -> Vec<Notice> {
        let enabled = match area {
            Area::Vulnerabilities => self.switches.advisories,
            Area::Drift => self.switches.drift,
            _ => return Vec::new(),
        };
        if state != AreaState::Ready {
            return self.flush(now);
        }
        let first = self.primed.insert(area.name().to_owned());
        if first {
            self.dirty = true;
        }
        let silent = first || !enabled;
        let mut fresh = Vec::new();
        for item in items {
            let Some(key) = item.get("key").and_then(Value::as_str) else {
                continue;
            };
            let id = format!("{}:{key}", area.name());
            if self.known.contains(&id) {
                continue;
            }
            let change = Change::Upsert {
                key: key.to_owned(),
                item: item.clone(),
            };
            if let Some(notice) = notice_for(&change, area) {
                self.remember(id);
                if !silent {
                    fresh.push(notice);
                }
            }
        }
        self.release(fresh, now)
    }

    /// Sends the summary of notices that waited for the minute to pass.
    pub(crate) fn flush(&mut self, now: u64) -> Vec<Notice> {
        self.release(Vec::new(), now)
    }

    fn release(&mut self, mut fresh: Vec<Notice>, now: u64) -> Vec<Notice> {
        while self
            .sent
            .front()
            .is_some_and(|&at| now.saturating_sub(at) >= WINDOW_SECS)
        {
            self.sent.pop_front();
        }
        let budget = PER_MINUTE.saturating_sub(self.sent.len());
        let total = fresh.len() + self.held as usize;
        let out = if total == 0 {
            Vec::new()
        } else if total <= budget && self.held == 0 {
            fresh
        } else if budget == 0 {
            self.held = u32::try_from(total).unwrap_or(u32::MAX);
            Vec::new()
        } else {
            let take = (budget - 1).min(fresh.len());
            let rest = total - take;
            fresh.truncate(take);
            fresh.push(Notice {
                summary: copy::DRIFT_SUMMARY.to_owned(),
                body: copy::collapsed_body(u32::try_from(rest).unwrap_or(u32::MAX)),
            });
            self.held = 0;
            fresh
        };
        self.sent.extend(out.iter().map(|_| now));
        out
    }

    /// The state to write when it changed since the last call.
    pub(crate) fn take_dirty(&mut self) -> Option<Noticed> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        Some(Noticed {
            primed: self.primed.iter().cloned().collect(),
            keys: self.order.iter().cloned().collect(),
        })
    }
}

/// Notification servers may read the body as markup; a unit or file name must not inject any.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The session bus connection, made on first use; a failure is logged once.
struct Bus {
    connection: Option<Connection>,
    complained: bool,
}

impl Bus {
    fn send(&mut self, notice: &Notice) {
        if self.connection.is_none() {
            self.connection = crate::sources::portal::session_bus();
        }
        let Some(connection) = &self.connection else {
            self.complain("session bus not reachable");
            return;
        };
        let hints: HashMap<&str, Variant<'_>> = HashMap::new();
        let actions: Vec<&str> = Vec::new();
        let result = connection.call_method(
            Some(BUS_NAME),
            BUS_PATH,
            Some(BUS_NAME),
            "Notify",
            &(
                copy::APP_NAME,
                0u32,
                "",
                notice.summary.as_str(),
                escape_markup(&notice.body).as_str(),
                actions,
                hints,
                -1i32,
            ),
        );
        if let Err(error) = result {
            self.complain(&format!("notification not shown: {error}"));
        }
    }

    fn complain(&mut self, message: &str) {
        if !self.complained {
            self.complained = true;
            warn(message);
        }
    }
}

/// Starts the notice thread unless both switches are off.
pub(crate) fn spawn(ctx: &Context) -> Option<JoinHandle<()>> {
    let switches = ctx.config.notifications.clone();
    if !switches.advisories && !switches.drift {
        return None;
    }
    let (publisher, shutdown, state_dir) = (
        ctx.publisher.clone(),
        Arc::clone(&ctx.shutdown),
        ctx.state_dir.clone(),
    );
    thread::Builder::new()
        .name("calisto-notify".to_owned())
        .spawn(move || run(&publisher, &shutdown, &state_dir, switches))
        .ok()
}

fn run(
    publisher: &Publisher,
    shutdown: &AtomicBool,
    state_dir: &std::path::Path,
    switches: NoticeConfig,
) {
    let path = state_dir.join(NOTICED_FILE);
    let stored = match read_state::<Noticed>(&path) {
        Stored::Found(stored) => stored,
        Stored::Missing => Noticed::default(),
        Stored::SetAside(to) => {
            warn(&format!(
                "{} was unreadable; moved to {}",
                path.display(),
                to.display()
            ));
            Noticed::default()
        }
    };
    let mut noticer = Noticer::new(stored, switches);
    let mut follower = Follower::new(publisher);
    let mut bus = Bus {
        connection: None,
        complained: false,
    };
    while !shutdown.load(Ordering::Acquire) {
        let changed = follower.poll(POLL);
        let now = now_secs();
        let mut outgoing = noticer.flush(now);
        for area in changed {
            if let Some((state, items)) = follower.states.get(&area) {
                outgoing.extend(noticer.observe(area, *state, items, now));
            }
        }
        if let Some(stored) = noticer.take_dirty() {
            if let Err(error) = write_state(&path, &stored) {
                warn(&format!("{} not written: {error}", path.display()));
            }
        }
        for notice in &outgoing {
            bus.send(notice);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[allow(clippy::needless_pass_by_value)] // call sites pass json! literals
    fn finding(key: &str, fixed: Value) -> Value {
        json!({"key": key, "package": "openssl", "installed": "3.0-1", "fixed": fixed,
               "severity": "high", "kinds": [], "advisories": [], "source": "arch_tracker",
               "data_as_of": "2026-12-24T00:00:00Z"})
    }

    fn drift(key: &str) -> Value {
        json!({"key": key, "kind": "unit_added", "subject": "x.service", "detail": "",
               "first_seen": "2026-12-24T00:00:00Z"})
    }

    fn noticer(stored: Noticed) -> Noticer {
        Noticer::new(stored, NoticeConfig::default())
    }

    /// A noticer past the first population of both areas.
    fn primed() -> Noticer {
        let mut n = noticer(Noticed::default());
        assert!(
            n.observe(Area::Vulnerabilities, AreaState::Ready, &[], 0)
                .is_empty()
        );
        assert!(n.observe(Area::Drift, AreaState::Ready, &[], 0).is_empty());
        n
    }

    #[test]
    fn no_notice_for_an_unfixed_finding() {
        let mut n = primed();
        let out = n.observe(
            Area::Vulnerabilities,
            AreaState::Ready,
            &[finding("a", Value::Null)],
            1,
        );
        assert!(out.is_empty());
        // The fix arrives later: now it is noticed, once.
        let fixed = [finding("a", json!("3.1-1"))];
        let out = n.observe(Area::Vulnerabilities, AreaState::Ready, &fixed, 2);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].summary, "Paquete con fallo conocido");
        assert_eq!(out[0].body, "openssl 3.0-1: hay arreglo en 3.1-1");
        assert!(
            n.observe(Area::Vulnerabilities, AreaState::Ready, &fixed, 3)
                .is_empty()
        );
    }

    #[test]
    fn the_first_run_is_silent() {
        let mut n = noticer(Noticed::default());
        let items = [finding("a", json!("2")), finding("b", json!("2"))];
        assert!(
            n.observe(Area::Vulnerabilities, AreaState::Ready, &items, 0)
                .is_empty()
        );
        assert!(
            n.observe(
                Area::Drift,
                AreaState::Ready,
                &[drift("unit_added:system:x")],
                0
            )
            .is_empty()
        );
        // Later arrivals are noticed.
        let more = [finding("a", json!("2")), finding("c", json!("2"))];
        assert_eq!(
            n.observe(Area::Vulnerabilities, AreaState::Ready, &more, 1)
                .len(),
            1
        );
        let again = [drift("unit_added:system:x"), drift("unit_added:system:y")];
        let out = n.observe(Area::Drift, AreaState::Ready, &again, 1);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].body, "Nuevo servicio: x.service");
    }

    #[test]
    fn a_restart_does_not_replay() {
        let mut n = primed();
        let items = [finding("a", json!("2"))];
        assert_eq!(
            n.observe(Area::Vulnerabilities, AreaState::Ready, &items, 1)
                .len(),
            1
        );
        let stored = n.take_dirty().expect("changed");
        let json = serde_json::to_string(&stored).expect("json");
        let mut again = noticer(serde_json::from_str(&json).expect("round trip"));
        assert!(
            again
                .observe(Area::Vulnerabilities, AreaState::Ready, &items, 2)
                .is_empty()
        );
        assert!(again.take_dirty().is_none());
    }

    #[test]
    fn switches_silence_their_area_and_remember_the_keys() {
        let mut n = Noticer::new(
            Noticed::default(),
            NoticeConfig {
                advisories: true,
                drift: false,
                destinations: true,
            },
        );
        n.observe(Area::Drift, AreaState::Ready, &[], 0);
        assert!(
            n.observe(Area::Drift, AreaState::Ready, &[drift("k")], 1)
                .is_empty()
        );
        let stored = n.take_dirty().expect("changed");
        assert!(stored.keys.contains(&"drift:k".to_owned()));
    }

    #[test]
    fn the_sixth_notice_in_a_minute_collapses() {
        let mut n = primed();
        let items: Vec<Value> = (0..7).map(|i| drift(&format!("k{i}"))).collect();
        let out = n.observe(Area::Drift, AreaState::Ready, &items, 10);
        assert_eq!(out.len(), 5);
        assert_eq!(out[4].body, "3 cambios más");
        assert_eq!(out[0].body, "Nuevo servicio: x.service");
        // The minute is spent: later ones wait, then leave as one summary.
        let more = [items.clone(), vec![drift("late1"), drift("late2")]].concat();
        assert!(
            n.observe(Area::Drift, AreaState::Ready, &more, 20)
                .is_empty()
        );
        assert!(n.flush(69).is_empty());
        let out = n.flush(71);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].body, "2 cambios más");
        assert!(n.flush(72).is_empty());
    }

    #[test]
    fn noticed_keys_are_capped_oldest_first() {
        let mut n = primed();
        let items: Vec<Value> = (0..MAX_NOTICED + 10)
            .map(|i| drift(&format!("k{i}")))
            .collect();
        n.observe(Area::Drift, AreaState::Ready, &items, 0);
        let stored = n.take_dirty().expect("changed");
        assert_eq!(stored.keys.len(), MAX_NOTICED);
        assert!(!stored.keys.contains(&"drift:k0".to_owned()));
        assert!(stored.keys.contains(&format!("drift:k{}", MAX_NOTICED + 9)));
    }

    #[test]
    fn notice_for_ignores_removals_and_other_areas() {
        let remove = Change::Remove {
            key: "k".to_owned(),
        };
        assert!(notice_for(&remove, Area::Drift).is_none());
        let upsert = Change::Upsert {
            key: "k".to_owned(),
            item: drift("k"),
        };
        assert!(notice_for(&upsert, Area::Sensors).is_none());
        assert!(notice_for(&upsert, Area::Drift).is_some());
    }
}
