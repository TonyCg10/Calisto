//! Name feeder: resolver answers for a name rule's name become elements of its address sets, each with a
//! timeout (spec 6.4). resolved's monitor carries no TTL (C0), so every element lives 3600 s.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use calisto_core::net::canonical;
use calisto_core::netrule::{Dest, RuleId, element_timeout, name_matches};

use super::Enforcer;
use crate::log;

/// Live addresses one name rule may hold: answers come from a resolver an adversary can steer, and
/// each element lives an hour. New addresses past this are dropped; known ones still refresh.
pub const MAX_ADDRS_PER_RULE: usize = 4096;
/// A name is asked again this long before the addresses of its last answer leave the sets.
const ASK_BEFORE: Duration = Duration::from_secs(600);
/// Wait between two asks of one rule that brought nothing; it doubles up to the second value.
const ASK_WAIT: Duration = Duration::from_secs(60);
const ASK_WAIT_MAX: Duration = Duration::from_secs(600);

/// What is known of a name rule's own name. An application with a DNS of its own never makes resolved
/// answer for it, so calistod asks by itself before the sets run empty.
#[derive(Debug)]
pub(super) struct Ask {
    /// When the elements of the last answer for the exact name expire.
    covered: Option<Instant>,
    next: Instant,
    wait: Duration,
}

impl Enforcer {
    /// Current answers of resolved: `(address, question name)`.
    pub fn on_answers(&mut self, pairs: &[(IpAddr, String)], now: Instant) {
        for id in self.name_rules() {
            self.feed(id, pairs, now);
            self.note_covered(id, pairs, now);
        }
    }

    /// Addresses calistod remembers from any time ago: they join the sets, but the name is still asked.
    pub fn on_remembered(&mut self, pairs: &[(IpAddr, String)], now: Instant) {
        for id in self.name_rules() {
            self.feed(id, pairs, now);
        }
    }

    fn name_rules(&self) -> Vec<RuleId> {
        self.rules
            .iter()
            .filter(|r| matches!(r.dest, Dest::Name { .. }))
            .map(|r| r.id)
            .collect()
    }

    fn note_covered(&mut self, id: RuleId, pairs: &[(IpAddr, String)], now: Instant) {
        let Some(Dest::Name { name, .. }) = self.rules.iter().find(|r| r.id == id).map(|r| &r.dest)
        else {
            return;
        };
        // Only what reached the kernel counts: a refused batch leaves the rule to be asked again.
        let covered = pairs
            .iter()
            .filter(|(_, answer)| name_matches(name, false, answer))
            .filter_map(|(addr, _)| self.addrs.get(&id)?.get(&canonical(*addr)).copied())
            .max()
            .filter(|until| *until > now);
        if covered.is_some() {
            self.asks.insert(
                id,
                Ask {
                    covered,
                    next: now,
                    wait: ASK_WAIT,
                },
            );
        }
    }

    /// The names to ask resolved for now: those of name rules whose own addresses are missing or about to
    /// expire. Each call counts as an ask.
    pub fn names_to_ask(&mut self, now: Instant) -> Vec<String> {
        if !self.enforcing() {
            return Vec::new();
        }
        let ids = self.name_rules();
        self.asks.retain(|id, _| ids.contains(id));
        let mut names = Vec::new();
        for rule in &self.rules {
            let Dest::Name { name, .. } = &rule.dest else {
                continue;
            };
            let ask = self.asks.entry(rule.id).or_insert(Ask {
                covered: None,
                next: now,
                wait: ASK_WAIT,
            });
            if ask.next > now || ask.covered.is_some_and(|until| until > now + ASK_BEFORE) {
                continue;
            }
            ask.next = now + ask.wait;
            ask.wait = (ask.wait * 2).min(ASK_WAIT_MAX);
            if !names.contains(name) {
                names.push(name.clone());
            }
        }
        names
    }

    fn feed(&mut self, id: RuleId, pairs: &[(IpAddr, String)], now: Instant) {
        if !self.enforcing() {
            return;
        }
        let Some((name, subdomains)) =
            self.rules
                .iter()
                .find(|r| r.id == id)
                .and_then(|r| match &r.dest {
                    Dest::Name { name, subdomains } => Some((name.clone(), *subdomains)),
                    _ => None,
                })
        else {
            return;
        };
        let timeout: Duration = element_timeout(None);
        let known = self.addrs.get(&id);
        let mut room = MAX_ADDRS_PER_RULE.saturating_sub(known.map_or(0, BTreeMap::len));
        let mut wanted: BTreeMap<IpAddr, Duration> = BTreeMap::new();
        for (addr, answer) in pairs {
            if !name_matches(&name, subdomains, answer) {
                continue;
            }
            let addr = canonical(*addr);
            if known.is_some_and(|k| k.contains_key(&addr)) || wanted.contains_key(&addr) {
                wanted.insert(addr, timeout);
            } else if room > 0 {
                room -= 1;
                wanted.insert(addr, timeout);
            }
        }
        if wanted.is_empty() {
            return;
        }
        let addrs: Vec<(IpAddr, Duration)> = wanted.into_iter().collect();
        // One batch per 1024 addresses: a whole refeed in one would pass the socket's send buffer.
        for chunk in addrs.chunks(1024) {
            match self.ruleset.add_addrs(id, chunk) {
                Ok(()) => {
                    let known = self.addrs.entry(id).or_default();
                    for (addr, timeout) in chunk {
                        known.insert(*addr, now + *timeout);
                    }
                    self.dirty = true;
                }
                Err(e) => {
                    log::warn(&format!("feeding {id}: {e}"));
                    return;
                }
            }
        }
    }
}
