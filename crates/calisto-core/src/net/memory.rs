//! What each application talked to: bounded, least recently seen leaves first, entries expire after 24 h.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

use calisto_proto::{DestinationItem, MAX_DEST_ADDRESSES, Proto};

use super::hostname::valid_hostname;
use super::reach::{canonical, reach};
use crate::time::rfc3339;

/// Addresses past the stored ones that are told apart for `addresses_more`; later ones are not counted.
const OVERFLOW_TRACKED: usize = 24;
const LOOPBACK_APPS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub per_app: usize,
    pub total: usize,
    pub max_age_secs: u64,
    pub addresses: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_app: 1024,
            total: 8192,
            max_age_secs: 24 * 3600,
            addresses: MAX_DEST_ADDRESSES,
        }
    }
}

/// What the application reached: the resolved name when there is one, the port and the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dest {
    pub name: Option<String>,
    pub port: u16,
    pub proto: Proto,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSummary {
    pub key: String,
    pub destinations: u32,
    pub loopback: u32,
    /// Unix seconds of the newest destination.
    pub last_seen: u64,
}

type EntryKey = (String, String, u16, u8);

struct Entry {
    name: Option<String>,
    addrs: Vec<IpAddr>,
    overflow: HashSet<IpAddr>,
    reach: calisto_proto::Reach,
    count: u64,
    first: u64,
    last: u64,
    seq: u64,
}

pub struct Memory {
    limits: Limits,
    seq: u64,
    entries: HashMap<EntryKey, Entry>,
    per_app: HashMap<String, usize>,
    loopback: HashMap<String, (u64, u64)>,
}

fn proto_num(p: Proto) -> u8 {
    match p {
        Proto::Tcp => 6,
        Proto::Udp => 17,
    }
}

fn proto_word(n: u8) -> &'static str {
    if n == 6 { "tcp" } else { "udp" }
}

fn stamp(secs: u64) -> String {
    rfc3339(UNIX_EPOCH + Duration::from_secs(secs))
}

impl Memory {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Memory {
            limits,
            seq: 0,
            entries: HashMap::new(),
            per_app: HashMap::new(),
            loopback: HashMap::new(),
        }
    }

    /// Notes one connection at `now` (unix seconds). Loopback and unspecified addresses are not recorded.
    /// A name that is not a hostname is ignored and the address is used instead.
    pub fn record(&mut self, app: &str, dest: &Dest, addr: IpAddr, now: u64) {
        let addr = canonical(addr);
        let Some(addr_reach) = reach(addr) else {
            return;
        };
        if self.limits.per_app == 0 || self.limits.total == 0 {
            return;
        }
        let name = dest.name.as_deref().filter(|n| valid_hostname(n));
        let host = name.map_or_else(|| addr.to_string(), str::to_owned);
        let key: EntryKey = (app.to_owned(), host, dest.port, proto_num(dest.proto));
        self.seq += 1;
        let seq = self.seq;
        if let Some(e) = self.entries.get_mut(&key) {
            e.count = e.count.saturating_add(1);
            e.last = e.last.max(now);
            e.seq = seq;
            e.reach = addr_reach;
            Self::add_addr(e, addr, self.limits.addresses);
            return;
        }
        while self.per_app.get(app).copied().unwrap_or(0) >= self.limits.per_app {
            if !self.evict(Some(app)) {
                return;
            }
        }
        while self.entries.len() >= self.limits.total {
            if !self.evict(None) {
                return;
            }
        }
        let mut e = Entry {
            name: name.map(str::to_owned),
            addrs: Vec::new(),
            overflow: HashSet::new(),
            reach: addr_reach,
            count: 1,
            first: now,
            last: now,
            seq,
        };
        Self::add_addr(&mut e, addr, self.limits.addresses);
        *self.per_app.entry(app.to_owned()).or_insert(0) += 1;
        self.entries.insert(key, e);
    }

    fn add_addr(e: &mut Entry, addr: IpAddr, max: usize) {
        if e.addrs.contains(&addr) {
            return;
        }
        if e.addrs.len() < max {
            e.addrs.push(addr);
        } else if e.overflow.len() < OVERFLOW_TRACKED {
            e.overflow.insert(addr);
        }
    }

    /// Removes the least recently seen entry (of `app`, or of all). `false` when there was none.
    fn evict(&mut self, app: Option<&str>) -> bool {
        let victim = self
            .entries
            .iter()
            .filter(|(k, _)| app.is_none_or(|a| k.0 == a))
            .min_by_key(|(_, e)| (e.last, e.seq))
            .map(|(k, _)| k.clone());
        let Some(key) = victim else {
            return false;
        };
        self.remove(&key);
        true
    }

    fn remove(&mut self, key: &EntryKey) {
        if self.entries.remove(key).is_some()
            && let Some(n) = self.per_app.get_mut(&key.0)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_app.remove(&key.0);
            }
        }
    }

    /// Adds `n` loopback connections (a delta) to the application's counter.
    pub fn counted_loopback(&mut self, app: &str, n: u64) {
        if n == 0 {
            return;
        }
        self.seq += 1;
        let seq = self.seq;
        if let Some((count, s)) = self.loopback.get_mut(app) {
            *count = count.saturating_add(n);
            *s = seq;
            return;
        }
        if self.loopback.len() >= LOOPBACK_APPS {
            let oldest = self
                .loopback
                .iter()
                .min_by_key(|(_, (_, s))| *s)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.loopback.remove(&k);
            }
        }
        self.loopback.insert(app.to_owned(), (n, seq));
    }

    /// Drops destinations not seen for `max_age_secs`, and counters of applications left with none.
    /// Returns how many destinations left.
    pub fn expire(&mut self, now: u64) -> usize {
        let max = self.limits.max_age_secs;
        let stale: Vec<EntryKey> = self
            .entries
            .iter()
            .filter(|(_, e)| now.saturating_sub(e.last) > max)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &stale {
            self.remove(k);
        }
        let live = &self.per_app;
        self.loopback.retain(|app, _| live.contains_key(app));
        stale.len()
    }

    /// Newest first. `Some(app)` keeps that application's items only.
    #[must_use]
    pub fn destinations(&self, app: Option<&str>) -> Vec<DestinationItem> {
        let mut rows: Vec<(&EntryKey, &Entry)> = self
            .entries
            .iter()
            .filter(|(k, _)| app.is_none_or(|a| k.0 == a))
            .collect();
        rows.sort_by_key(|row| std::cmp::Reverse((row.1.last, row.1.seq)));
        rows.into_iter()
            .map(|((app, host, port, proto), e)| DestinationItem {
                key: format!("{app}|{host}:{port}/{}", proto_word(*proto)),
                app: app.clone(),
                name: e.name.clone(),
                addresses: e.addrs.iter().map(ToString::to_string).collect(),
                addresses_more: u32::try_from(e.overflow.len()).unwrap_or(u32::MAX),
                port: *port,
                proto: if *proto == 6 { Proto::Tcp } else { Proto::Udp },
                reach: e.reach,
                count: e.count,
                first_seen: stamp(e.first),
                last_seen: stamp(e.last),
                new: false,
                unit: None,
                exe: None,
                exe_exact: true,
                blocked: None,
            })
            .collect()
    }

    /// One row per application with a destination in memory, newest first.
    #[must_use]
    pub fn apps(&self) -> Vec<AppSummary> {
        let mut last: HashMap<&str, u64> = HashMap::new();
        for (k, e) in &self.entries {
            let l = last.entry(k.0.as_str()).or_insert(0);
            *l = (*l).max(e.last);
        }
        let mut rows: Vec<AppSummary> = self
            .per_app
            .iter()
            .map(|(app, n)| AppSummary {
                key: app.clone(),
                destinations: u32::try_from(*n).unwrap_or(u32::MAX),
                loopback: self
                    .loopback
                    .get(app)
                    .map_or(0, |(c, _)| u32::try_from(*c).unwrap_or(u32::MAX)),
                last_seen: last.get(app.as_str()).copied().unwrap_or(0),
            })
            .collect();
        rows.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| a.key.cmp(&b.key))
        });
        rows
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn named(name: &str, port: u16) -> Dest {
        Dest {
            name: Some(name.to_owned()),
            port,
            proto: Proto::Tcp,
        }
    }

    fn bare(port: u16) -> Dest {
        Dest {
            name: None,
            port,
            proto: Proto::Udp,
        }
    }

    #[test]
    fn records_and_reports_an_item() {
        let mut m = Memory::new(Limits::default());
        let d = named("www.youtube.com", 443);
        m.record("flatpak:fl", &d, ip("142.250.1.93"), 1_800_000_000);
        m.record("flatpak:fl", &d, ip("2607:f8b0::200e"), 1_800_000_060);
        m.record("flatpak:fl", &d, ip("142.250.1.93"), 1_800_000_120);
        let items = m.destinations(None);
        assert_eq!(items.len(), 1);
        let i = &items[0];
        assert_eq!(i.key, "flatpak:fl|www.youtube.com:443/tcp");
        assert_eq!(i.addresses, ["142.250.1.93", "2607:f8b0::200e"]);
        assert_eq!((i.count, i.addresses_more), (3, 0));
        assert_eq!(i.first_seen, "2027-01-15T08:00:00Z");
        assert_eq!(i.last_seen, "2027-01-15T08:02:00Z");
        assert!(!i.new);
    }

    #[test]
    fn nameless_destinations_key_by_address_and_loopback_is_not_kept() {
        let mut m = Memory::new(Limits::default());
        m.record("a", &bare(53), ip("::ffff:192.168.1.1"), 10);
        m.record("a", &bare(53), ip("127.0.0.1"), 10);
        m.record("a", &bare(53), ip("::1"), 10);
        m.record("a", &bare(53), ip("0.0.0.0"), 10);
        let items = m.destinations(Some("a"));
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].key, "a|192.168.1.1:53/udp");
        assert_eq!(items[0].name, None);
        assert_eq!(items[0].reach, calisto_proto::Reach::Lan);
        assert!(m.destinations(Some("b")).is_empty());
    }

    #[test]
    fn a_hostile_name_is_not_stored() {
        let mut m = Memory::new(Limits::default());
        m.record("a", &named("../etc/passwd", 80), ip("8.8.8.8"), 1);
        let i = &m.destinations(None)[0];
        assert_eq!(i.name, None);
        assert_eq!(i.key, "a|8.8.8.8:80/tcp");
    }

    #[test]
    fn extra_addresses_are_counted() {
        let mut m = Memory::new(Limits::default());
        let d = named("cdn.example.com", 443);
        for n in 1..=12u8 {
            m.record("a", &d, ip(&format!("8.8.8.{n}")), 1);
        }
        m.record("a", &d, ip("8.8.8.12"), 2);
        let i = &m.destinations(None)[0];
        assert_eq!(i.addresses.len(), 8);
        assert_eq!(i.addresses_more, 4);
        assert_eq!(i.count, 13);
    }

    #[test]
    fn per_app_limit_evicts_the_least_recently_seen() {
        let limits = Limits {
            per_app: 3,
            ..Limits::default()
        };
        let mut m = Memory::new(limits);
        m.record("a", &named("one.com", 1), ip("8.8.8.1"), 10);
        m.record("a", &named("two.com", 1), ip("8.8.8.2"), 20);
        m.record("a", &named("three.com", 1), ip("8.8.8.3"), 30);
        m.record("b", &named("other.com", 1), ip("8.8.8.4"), 5);
        m.record("a", &named("one.com", 1), ip("8.8.8.1"), 40); // one is now newest
        m.record("a", &named("four.com", 1), ip("8.8.8.5"), 50);
        let keys: Vec<String> = m
            .destinations(Some("a"))
            .into_iter()
            .map(|i| i.key)
            .collect();
        assert_eq!(
            keys,
            ["a|four.com:1/tcp", "a|one.com:1/tcp", "a|three.com:1/tcp"]
        );
        assert_eq!(m.destinations(Some("b")).len(), 1);
    }

    #[test]
    fn total_limit_evicts_across_applications() {
        let limits = Limits {
            total: 3,
            ..Limits::default()
        };
        let mut m = Memory::new(limits);
        m.record("a", &named("a.com", 1), ip("8.8.8.1"), 10);
        m.record("b", &named("b.com", 1), ip("8.8.8.2"), 20);
        m.record("c", &named("c.com", 1), ip("8.8.8.3"), 30);
        m.record("d", &named("d.com", 1), ip("8.8.8.4"), 40);
        assert_eq!(m.len(), 3);
        let apps: Vec<String> = m.apps().into_iter().map(|a| a.key).collect();
        assert_eq!(apps, ["d", "c", "b"]);
    }

    #[test]
    fn same_second_ties_go_to_the_first_inserted() {
        let limits = Limits {
            per_app: 2,
            ..Limits::default()
        };
        let mut m = Memory::new(limits);
        m.record("a", &named("one.com", 1), ip("8.8.8.1"), 10);
        m.record("a", &named("two.com", 1), ip("8.8.8.2"), 10);
        m.record("a", &named("three.com", 1), ip("8.8.8.3"), 10);
        let keys: Vec<String> = m.destinations(None).into_iter().map(|i| i.key).collect();
        assert_eq!(keys, ["a|three.com:1/tcp", "a|two.com:1/tcp"]);
    }

    #[test]
    fn entries_expire_after_a_day() {
        let mut m = Memory::new(Limits::default());
        m.record("a", &named("old.com", 1), ip("8.8.8.1"), 1000);
        m.record("a", &named("new.com", 1), ip("8.8.8.2"), 1000 + 3600);
        m.counted_loopback("a", 5);
        m.counted_loopback("gone", 5);
        assert_eq!(m.expire(1000 + 86_400), 0);
        assert_eq!(m.expire(1000 + 86_401), 1);
        let keys: Vec<String> = m.destinations(None).into_iter().map(|i| i.key).collect();
        assert_eq!(keys, ["a|new.com:1/tcp"]);
        assert_eq!(m.expire(1000 + 3600 + 86_401), 1);
        assert!(m.is_empty());
        assert!(m.apps().is_empty());
    }

    #[test]
    fn apps_summary() {
        let mut m = Memory::new(Limits::default());
        m.record("a", &named("x.com", 1), ip("8.8.8.1"), 10);
        m.record("a", &named("y.com", 1), ip("8.8.8.2"), 30);
        m.record("b", &named("z.com", 1), ip("8.8.8.3"), 20);
        m.counted_loopback("a", 3);
        m.counted_loopback("a", 4);
        m.counted_loopback("only-loopback", 9);
        assert_eq!(
            m.apps(),
            [
                AppSummary {
                    key: "a".into(),
                    destinations: 2,
                    loopback: 7,
                    last_seen: 30
                },
                AppSummary {
                    key: "b".into(),
                    destinations: 1,
                    loopback: 0,
                    last_seen: 20
                },
            ]
        );
    }
}
