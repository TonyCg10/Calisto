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

impl Enforcer {
    /// Answers from resolved's monitor: `(address, question name)`.
    pub fn on_answers(&mut self, pairs: &[(IpAddr, String)], now: Instant) {
        let ids: Vec<RuleId> = self
            .rules
            .iter()
            .filter(|r| matches!(r.dest, Dest::Name { .. }))
            .map(|r| r.id)
            .collect();
        for id in ids {
            self.feed(id, pairs, now);
        }
    }

    /// Feeds one rule; used at creation with the addresses the name cache already holds.
    pub fn feed(&mut self, id: RuleId, pairs: &[(IpAddr, String)], now: Instant) {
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
