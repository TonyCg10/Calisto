//! Network rules enforced by calistod: the rule list, the 60 s change window, the start counter and the
//! area `net_rules`, over the table `inet calisto` (spec sections 6.3 to 6.7).

mod feeder;
pub mod file;
mod tracker;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use calisto_core::netrule::{
    self, Dest, HEALTHY_AFTER, IpNet, Refusal, Rule, RuleId, Window, WindowEnd, change_hex,
    next_id, parse_change, starts_after, validate,
};
use calisto_core::rfc3339;
use calisto_proto::{
    AddrDest, AreaState, AreaStatus, NameDest, NetRuleItem, NetRulesEntry, PendingItem, RuleDest,
    RuleState,
};

use crate::daemon::unix_now;
use crate::log;
use crate::nft::{AppChain, ChainDest, ChainRule, NftError, Ruleset};

/// Maps made when the table is built: system units (2) and user scopes and units (5).
pub const START_LEVELS: [u8; 2] = [2, 5];
const COUNTERS_EVERY: Duration = Duration::from_secs(5);

/// Why a request was not done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    Refused(Refusal),
    /// A window is open (B11).
    Busy,
    /// No open change has this id.
    NoChange,
    /// Enforcement is not running (paused, no table, or the request does not fit the state).
    Unavailable(String),
    /// The request does not parse into a rule (an address that is not one, a bad rule id).
    Invalid(String),
}

/// Enforcement state, as the area `net_rules` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Enforcing,
    /// Three starts in a row did not run 30 s: rules kept, none applied, until `net_resume` (B12).
    Paused,
    /// The table could not be built: no rule is applied (fail open).
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Add(RuleId),
    Resume,
}

#[derive(Debug)]
struct Open {
    window: Window,
    change: Change,
    /// The deadline in unix seconds, fixed when the window opens: recomputing it at each publish from
    /// two clocks rounds it a second either way, and clients key the window by it.
    deadline_unix: u64,
}

/// A fresh change id: 128 random bits.
pub type ChangeId = [u8; 16];

// Four independent flags of one state machine; an enum would not merge them.
#[allow(clippy::struct_excessive_bools)]
pub struct Enforcer {
    ruleset: Box<dyn Ruleset>,
    dir: PathBuf,
    status: Status,
    bad_file: bool,
    /// Kept and pending rules; the file holds only the kept ones.
    rules: Vec<Rule>,
    chains: BTreeMap<String, AppChain>,
    next_chain: u32,
    /// Whether the table exists (paused starts build it only on resume).
    built: bool,
    open: Option<Open>,
    /// Cgroup id to its level and the identity key it was added for.
    elements: BTreeMap<u64, (u8, String)>,
    hits: BTreeMap<RuleId, u64>,
    /// Addresses fed to each name rule, with when their element expires.
    addrs: BTreeMap<RuleId, BTreeMap<IpAddr, Instant>>,
    asks: BTreeMap<RuleId, feeder::Ask>,
    started: Instant,
    healthy_written: bool,
    last_counters: Option<Instant>,
    /// Set when the area's items or state changed.
    pub dirty: bool,
}

fn chain_dest(dest: &Dest) -> ChainDest {
    match dest {
        Dest::All => ChainDest::All,
        Dest::Name { .. } => ChainDest::Names,
        Dest::Addr(net) => ChainDest::Addr(*net),
    }
}

/// The wire form of a rule's destination.
#[must_use]
pub fn rule_dest(dest: &Dest) -> Option<RuleDest> {
    match dest {
        Dest::All => None,
        Dest::Name { name, subdomains } => Some(RuleDest::Name(NameDest {
            name: name.clone(),
            subdomains: *subdomains,
        })),
        Dest::Addr(net) => Some(RuleDest::Addr(AddrDest {
            addr: net.to_string(),
        })),
    }
}

/// The rule model's destination of a request; names are normalised (lower case, no trailing dot).
///
/// # Errors
/// An address that does not parse.
pub fn dest_of(dest: Option<&RuleDest>) -> Result<Dest, NetError> {
    match dest {
        None => Ok(Dest::All),
        Some(RuleDest::Name(n)) => Ok(Dest::Name {
            name: netrule::normalize_name(&n.name),
            subdomains: n.subdomains,
        }),
        Some(RuleDest::Addr(a)) => IpNet::parse(&a.addr)
            .map(Dest::Addr)
            .ok_or_else(|| NetError::Invalid("dest addr is not an address".to_owned())),
    }
}

impl Enforcer {
    /// Reads the start counter and the rules, then builds the table and applies the kept rules, unless
    /// the counter says to pause. Never fails: whatever goes wrong starts with no rule applied.
    #[must_use]
    pub fn start(ruleset: Box<dyn Ruleset>, dir: &Path, now: Instant) -> Self {
        let previous = file::read_starts(dir);
        let (starts, paused) = starts_after(previous, false);
        if let Err(e) = file::write_starts(dir, starts) {
            log::warn(&format!("cannot write the start counter: {e}"));
        }
        let (rules, bad_file) = match file::read_rules(dir, unix_now()) {
            file::Loaded::Rules(rules) => (rules, false),
            file::Loaded::Bad { kept_as } => {
                log::warn(&format!(
                    "rules file did not decode; starting with no rule (kept as {})",
                    kept_as
                        .as_deref()
                        .unwrap_or("nothing: it could not be moved")
                ));
                (Vec::new(), true)
            }
        };
        let mut enforcer = Enforcer {
            ruleset,
            dir: dir.to_owned(),
            status: Status::Paused,
            bad_file,
            rules,
            chains: BTreeMap::new(),
            next_chain: 0,
            built: false,
            open: None,
            elements: BTreeMap::new(),
            hits: BTreeMap::new(),
            addrs: BTreeMap::new(),
            asks: BTreeMap::new(),
            started: now,
            healthy_written: false,
            last_counters: None,
            dirty: true,
        };
        if paused {
            log::warn(&format!(
                "{starts} starts in a row did not run {} s: network rules are paused",
                HEALTHY_AFTER.as_secs()
            ));
            return enforcer;
        }
        enforcer.status = match enforcer.build() {
            Ok(()) => Status::Enforcing,
            Err(e) => {
                log::warn(&format!("network rules not applied: {e}"));
                Status::Unavailable(e.to_string())
            }
        };
        enforcer
    }

    /// The table, then every rule's chain. A chain the kernel refuses is left out and logged.
    fn build(&mut self) -> Result<(), NftError> {
        if !self.built {
            self.ruleset.create(&START_LEVELS)?;
            self.built = true;
        }
        let apps: BTreeSet<String> = self.rules.iter().map(|r| r.app.clone()).collect();
        for app in apps {
            if let Err(e) = self.apply_app(&app) {
                log::warn(&format!("rules of {app} not applied: {e}"));
            }
        }
        Ok(())
    }

    fn chain_of(&mut self, app: &str) -> AppChain {
        if let Some(chain) = self.chains.get(app) {
            return *chain;
        }
        self.next_chain += 1;
        let chain = AppChain(self.next_chain);
        self.chains.insert(app.to_owned(), chain);
        chain
    }

    /// Makes the table's chain of `app` match its rules: replaced, or removed with its elements.
    fn apply_app(&mut self, app: &str) -> Result<(), NftError> {
        let rules: Vec<ChainRule> = self
            .rules
            .iter()
            .filter(|r| r.app == app)
            .map(|r| ChainRule {
                id: r.id,
                dest: chain_dest(&r.dest),
            })
            .collect();
        self.dirty = true;
        if rules.is_empty() {
            let Some(chain) = self.chains.remove(app) else {
                return Ok(());
            };
            self.elements.retain(|_, (_, key)| key != app);
            return self.ruleset.remove_app(chain);
        }
        let chain = self.chain_of(app);
        self.ruleset.add_app(chain, &rules)
    }

    /// Takes every chain out of the table (a reverted resume): the table stays, empty.
    fn clear(&mut self) {
        for (app, chain) in std::mem::take(&mut self.chains) {
            if let Err(e) = self.ruleset.remove_app(chain) {
                log::warn(&format!("removing the rules of {app}: {e}"));
            }
        }
        self.elements.clear();
        self.addrs.clear();
        self.asks.clear();
        self.dirty = true;
    }

    fn write(&self) {
        if let Err(e) = file::write_rules(&self.dir, &self.rules) {
            log::warn(&format!("cannot write the rules file: {e}"));
        }
    }

    #[must_use]
    pub fn status(&self) -> &Status {
        &self.status
    }

    /// Whether the table exists and holds rules now (also during a resume window).
    #[must_use]
    pub fn enforcing(&self) -> bool {
        self.status == Status::Enforcing
            || self
                .open
                .as_ref()
                .is_some_and(|o| o.change == Change::Resume)
    }

    /// The identity keys with a rule now enforced.
    #[must_use]
    pub fn blocked_apps(&self) -> BTreeSet<String> {
        if !self.enforcing() {
            return BTreeSet::new();
        }
        self.rules.iter().map(|r| r.app.clone()).collect()
    }

    /// Adds a pending rule and opens its window. `requester` is the asking peer's identity key.
    ///
    /// # Errors
    /// Not enforcing, a window open, or a validation refusal.
    pub fn add(
        &mut self,
        app: &str,
        dest: Dest,
        requester: Option<&str>,
        change: ChangeId,
        now: Instant,
    ) -> Result<(String, RuleId), NetError> {
        if self.status != Status::Enforcing {
            return Err(NetError::Unavailable(self.unavailable_text()));
        }
        if self.open.is_some() {
            return Err(NetError::Busy);
        }
        validate(&self.rules, app, None, &dest, requester).map_err(NetError::Refused)?;
        let id = next_id(&self.rules).ok_or(NetError::Refused(Refusal::Limit))?;
        self.rules.push(Rule {
            id,
            app: app.to_owned(),
            dest,
            created: unix_now(),
            kept: None,
        });
        if let Err(e) = self.apply_app(app) {
            self.rules.retain(|r| r.id != id);
            let _ = self.apply_app(app);
            return Err(NetError::Unavailable(e.to_string()));
        }
        self.open = Some(Open {
            window: Window::open(id, change, now),
            change: Change::Add(id),
            deadline_unix: unix_now() + netrule::WINDOW.as_secs(),
        });
        Ok((change_hex(&change), id))
    }

    /// Removes a rule at once (B10); removing the pending rule ends its window as reverted (B18).
    ///
    /// # Errors
    /// No such rule, or the kernel refused the change.
    pub fn remove(&mut self, id: &str) -> Result<(), NetError> {
        let id: RuleId = id
            .parse()
            .map_err(|()| NetError::Invalid("not a rule id".to_owned()))?;
        let Some(rule) = self.rules.iter().find(|r| r.id == id).cloned() else {
            return Err(NetError::Invalid(format!("no rule {id}")));
        };
        if self
            .open
            .as_ref()
            .is_some_and(|o| o.change == Change::Add(id))
        {
            self.open = None;
            log::warn(&format!("change of {id} ended: {:?}", WindowEnd::Reverted));
        }
        self.rules.retain(|r| r.id != id);
        self.hits.remove(&id);
        self.addrs.remove(&id);
        self.asks.remove(&id);
        let applied = if self.enforcing() {
            self.apply_app(&rule.app)
        } else {
            Ok(())
        };
        self.write();
        self.dirty = true;
        applied.map_err(|e| NetError::Unavailable(e.to_string()))
    }

    fn open_matching(&self, change: &str) -> Result<Change, NetError> {
        let id = parse_change(change).ok_or(NetError::NoChange)?;
        match &self.open {
            Some(open) if open.window.id() == id => Ok(open.change),
            _ => Err(NetError::NoChange),
        }
    }

    /// # Errors
    /// No open change has this id.
    pub fn keep(&mut self, change: &str) -> Result<(), NetError> {
        let kind = self.open_matching(change)?;
        self.open = None;
        match kind {
            Change::Add(id) => {
                let unix = unix_now();
                if let Some(rule) = self.rules.iter_mut().find(|r| r.id == id) {
                    rule.kept = Some(unix);
                }
                self.write();
            }
            Change::Resume => {
                self.status = Status::Enforcing;
                self.reset_starts();
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// # Errors
    /// No open change has this id.
    pub fn revert(&mut self, change: &str) -> Result<(), NetError> {
        let kind = self.open_matching(change)?;
        self.end(kind, WindowEnd::Reverted);
        Ok(())
    }

    /// Opens a window that applies the kept rules of a paused start.
    ///
    /// # Errors
    /// Not paused, a window open, or the table cannot be built.
    pub fn resume(&mut self, change: ChangeId, now: Instant) -> Result<String, NetError> {
        if self.open.is_some() {
            return Err(NetError::Busy);
        }
        if self.status != Status::Paused {
            return Err(NetError::Invalid("network rules are not paused".to_owned()));
        }
        // The window opens first: `enforcing()` must hold while the chains are built.
        self.open = Some(Open {
            window: Window::open(RuleId(0), change, now),
            change: Change::Resume,
            deadline_unix: unix_now() + netrule::WINDOW.as_secs(),
        });
        if let Err(e) = self.build() {
            self.open = None;
            self.clear();
            return Err(NetError::Unavailable(e.to_string()));
        }
        self.dirty = true;
        Ok(change_hex(&change))
    }

    /// Undoes an open change: the pending rule leaves, or a resume clears the table again.
    fn end(&mut self, kind: Change, how: WindowEnd) {
        self.open = None;
        match kind {
            Change::Add(id) => {
                let app = self
                    .rules
                    .iter()
                    .find(|r| r.id == id)
                    .map(|r| r.app.clone());
                self.rules.retain(|r| r.id != id);
                self.hits.remove(&id);
                self.addrs.remove(&id);
                self.asks.remove(&id);
                if let Some(app) = app
                    && let Err(e) = self.apply_app(&app)
                {
                    log::warn(&format!("undoing {id}: {e}"));
                }
            }
            Change::Resume => self.clear(),
        }
        log::warn(&format!("change ended: {how:?}"));
        self.dirty = true;
    }

    fn reset_starts(&mut self) {
        let (starts, _) = starts_after(0, true);
        if let Err(e) = file::write_starts(&self.dir, starts) {
            log::warn(&format!("cannot reset the start counter: {e}"));
        }
        self.healthy_written = true;
    }

    /// Window deadline, the healthy-start reset and the counters.
    pub fn tick(&mut self, now: Instant) {
        if let Some(open) = &self.open
            && open.window.expired(now)
        {
            let kind = open.change;
            self.end(kind, WindowEnd::Timeout);
        }
        if !self.healthy_written
            && self.status == Status::Enforcing
            && now.saturating_duration_since(self.started) >= HEALTHY_AFTER
        {
            self.reset_starts();
        }
        if self.enforcing()
            && self
                .last_counters
                .is_none_or(|at| now.saturating_duration_since(at) >= COUNTERS_EVERY)
        {
            self.last_counters = Some(now);
            match self.ruleset.counters() {
                Ok(counts) => {
                    for (id, n) in counts {
                        if self.hits.insert(id, n) != Some(n) {
                            self.dirty = true;
                        }
                    }
                }
                Err(e) => log::warn(&format!("reading the rule counters: {e}")),
            }
        }
        for addrs in self.addrs.values_mut() {
            let before = addrs.len();
            addrs.retain(|_, until| *until > now);
            if addrs.len() != before {
                self.dirty = true;
            }
        }
    }

    fn unavailable_text(&self) -> String {
        match &self.status {
            Status::Enforcing => String::new(),
            Status::Paused => "network rules are paused; resume them first".to_owned(),
            Status::Unavailable(reason) => reason.clone(),
        }
    }

    /// The area's status for `hello` and subscribers.
    #[must_use]
    pub fn area_status(&self) -> AreaStatus {
        match &self.status {
            Status::Unavailable(reason) => AreaStatus {
                state: AreaState::Unavailable,
                reason: Some(reason.clone()),
                detail: None,
            },
            Status::Paused if !self.enforcing() => AreaStatus {
                state: AreaState::Ready,
                reason: None,
                detail: Some("paused".to_owned()),
            },
            _ => AreaStatus {
                state: AreaState::Ready,
                reason: None,
                detail: self.bad_file.then(|| "bad_file".to_owned()),
            },
        }
    }

    /// One item per rule plus `pending` while a window runs.
    #[must_use]
    pub fn items(&self) -> Vec<NetRulesEntry> {
        let time = |secs: u64| rfc3339(UNIX_EPOCH + Duration::from_secs(secs));
        let mut out: Vec<NetRulesEntry> = self
            .rules
            .iter()
            .map(|rule| {
                let cgroups = self
                    .elements
                    .values()
                    .filter(|(_, key)| *key == rule.app)
                    .count();
                let addresses = self.addrs.get(&rule.id).map_or(0, BTreeMap::len);
                NetRulesEntry::Rule(NetRuleItem {
                    key: rule.id.to_string(),
                    id: rule.id.to_string(),
                    app: rule.app.clone(),
                    dest: rule_dest(&rule.dest),
                    state: if rule.kept.is_some() {
                        RuleState::Kept
                    } else {
                        RuleState::Pending
                    },
                    since: time(rule.kept.unwrap_or(rule.created)),
                    hits: self.hits.get(&rule.id).copied().unwrap_or(0),
                    addresses: u32::try_from(addresses).unwrap_or(u32::MAX),
                    cgroups: u32::try_from(cgroups).unwrap_or(u32::MAX),
                    hits_today: None,
                    name: None,
                })
            })
            .collect();
        if let Some(open) = &self.open {
            let change_rule = match open.change {
                Change::Add(id) => id.to_string(),
                Change::Resume => "resume".to_owned(),
            };
            out.push(NetRulesEntry::Pending(PendingItem {
                key: "pending".to_owned(),
                change_rule,
                deadline: time(open.deadline_unix),
            }));
        }
        out
    }
}

#[cfg(test)]
mod tests;
