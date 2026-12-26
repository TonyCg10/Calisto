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

/// When a name rule's own name is asked next. An application that knows the address, or has a DNS of its
/// own, never makes resolved answer for it, so calistod asks by itself before the sets run empty.
#[derive(Debug)]
pub(super) struct Ask {
    next: Instant,
    wait: Duration,
}

impl Enforcer {
    /// Addresses resolved gave some program, or held in a cache: `(address, name)`. They may be only one
    /// family of the name, or old, so the name is still asked.
    pub fn on_answers(&mut self, pairs: &[(IpAddr, String)], now: Instant) {
        for id in self.name_rules() {
            self.feed(id, pairs, now);
        }
    }

    /// The answer to one of `names_to_ask`: its rules are not asked again until it is about to expire.
    pub fn on_asked(&mut self, name: &str, pairs: &[(IpAddr, String)], now: Instant) {
        for id in self.name_rules() {
            let own = self
                .rules
                .iter()
                .any(|r| r.id == id && matches!(&r.dest, Dest::Name { name: n, .. } if n == name));
            if self.feed(id, pairs, now) && own {
                let next = now + element_timeout(None).saturating_sub(ASK_BEFORE);
                self.asks.insert(
                    id,
                    Ask {
                        next,
                        wait: ASK_WAIT,
                    },
                );
            }
        }
    }

    fn name_rules(&self) -> Vec<RuleId> {
        self.rules
            .iter()
            .filter(|r| matches!(r.dest, Dest::Name { .. }))
            .map(|r| r.id)
            .collect()
    }

    /// The names to ask resolved for now: those of name rules with no answer to an ask, or whose
    /// last one is about to expire. A name returned counts as asked.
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
                next: now,
                wait: ASK_WAIT,
            });
            if ask.next > now {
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

    /// Whether any address of `pairs` belongs to the rule and the kernel took them all.
    fn feed(&mut self, id: RuleId, pairs: &[(IpAddr, String)], now: Instant) -> bool {
        if !self.enforcing() {
            return false;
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
            return false;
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
            return false;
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
                    return false;
                }
            }
        }
        true
    }
}
