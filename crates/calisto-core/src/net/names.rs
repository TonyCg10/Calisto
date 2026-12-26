//! Address to question-name cache fed by resolver answers; LRU, hostile names refused.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use super::hostname::valid_hostname;
use super::reach::canonical;

pub struct NameCache {
    capacity: usize,
    tick: u64,
    by_addr: HashMap<IpAddr, (String, u64)>,
    by_tick: BTreeMap<u64, IpAddr>,
}

impl NameCache {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        NameCache {
            capacity,
            tick: 0,
            by_addr: HashMap::new(),
            by_tick: BTreeMap::new(),
        }
    }

    /// Keeps the newest name per address. A name that is not a hostname is ignored.
    /// The stored form is lower case without the trailing dot.
    pub fn insert(&mut self, addr: IpAddr, name: &str) {
        if self.capacity == 0 || !valid_hostname(name) {
            return;
        }
        let addr = canonical(addr);
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        self.tick += 1;
        if let Some((_, old)) = self.by_addr.remove(&addr) {
            self.by_tick.remove(&old);
        }
        while self.by_addr.len() >= self.capacity {
            let Some((_, oldest)) = self.by_tick.pop_first() else {
                break;
            };
            self.by_addr.remove(&oldest);
        }
        self.by_tick.insert(self.tick, addr);
        self.by_addr.insert(addr, (name, self.tick));
    }

    /// Every cached address with its name; reading counts as no use.
    pub fn pairs(&self) -> impl Iterator<Item = (IpAddr, &str)> {
        self.by_addr
            .iter()
            .map(|(addr, (name, _))| (*addr, name.as_str()))
    }

    /// A hit counts as use.
    pub fn get(&mut self, addr: IpAddr) -> Option<&str> {
        let addr = canonical(addr);
        let (name, old) = self.by_addr.get_mut(&addr)?;
        self.tick += 1;
        self.by_tick.remove(old);
        *old = self.tick;
        self.by_tick.insert(self.tick, addr);
        Some(name.as_str())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.by_addr.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn newest_name_wins_and_mapped_matches() {
        let mut c = NameCache::new(4);
        c.insert(ip("1.2.3.4"), "Old.Example.com.");
        assert_eq!(c.get(ip("1.2.3.4")), Some("old.example.com"));
        c.insert(ip("::ffff:1.2.3.4"), "new.example.com");
        assert_eq!(c.get(ip("1.2.3.4")), Some("new.example.com"));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn hostile_names_are_not_stored() {
        let mut c = NameCache::new(4);
        c.insert(ip("1.1.1.1"), "a\u{1}b.com");
        c.insert(ip("1.1.1.2"), &"a".repeat(300));
        c.insert(ip("1.1.1.3"), "../etc");
        c.insert(ip("1.1.1.4"), "");
        assert!(c.is_empty());
        assert_eq!(c.get(ip("1.1.1.1")), None);
    }

    #[test]
    fn evicts_least_recently_used() {
        let mut c = NameCache::new(2);
        c.insert(ip("1.0.0.1"), "a.com");
        c.insert(ip("1.0.0.2"), "b.com");
        assert_eq!(c.get(ip("1.0.0.1")), Some("a.com")); // a is now newer than b
        c.insert(ip("1.0.0.3"), "c.com");
        assert_eq!(c.get(ip("1.0.0.2")), None);
        assert_eq!(c.get(ip("1.0.0.1")), Some("a.com"));
        assert_eq!(c.get(ip("1.0.0.3")), Some("c.com"));
        assert_eq!(c.len(), 2);
    }
}
