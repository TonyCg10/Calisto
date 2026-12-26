//! Rule, rule id and destination types (`n<k>`, name, address or CIDR).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Rule id `n<k>`, k >= 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(pub u32);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "n{}", self.0)
    }
}

impl std::str::FromStr for RuleId {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let digits = s.strip_prefix('n').ok_or(())?;
        if digits.is_empty()
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(());
        }
        digits.parse::<u32>().map(RuleId).map_err(|_| ())
    }
}

/// Highest id plus one; `None` when `u32` is exhausted.
#[must_use]
pub fn next_id(rules: &[Rule]) -> Option<RuleId> {
    match rules.iter().map(|r| r.id.0).max() {
        None => Some(RuleId(1)),
        Some(m) => m.checked_add(1).map(RuleId),
    }
}

/// One network rule. `kept: None` = pending (inside its change window).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: RuleId,
    pub app: String,
    pub dest: Dest,
    pub created: u64,
    pub kept: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dest {
    All,
    Name { name: String, subdomains: bool },
    Addr(IpNet),
}

/// Address with prefix length; host bits are zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u128::from(u32::from(a)),
        IpAddr::V6(a) => u128::from(a),
    }
}

fn width(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// Mask keeping the top `prefix` bits of a `w`-bit value.
fn mask(w: u8, prefix: u8) -> u128 {
    let all = if w == 128 {
        u128::MAX
    } else {
        (1u128 << w) - 1
    };
    match prefix {
        0 => 0,
        p if p >= w => all,
        p => all & !(all >> p),
    }
}

impl IpNet {
    #[must_use]
    pub fn new(addr: IpAddr, prefix: u8) -> Option<IpNet> {
        let w = width(addr);
        if prefix > w || bits(addr) & !mask(w, prefix) != 0 {
            return None;
        }
        Some(IpNet { addr, prefix })
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<IpNet> {
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 3 {
                    return None;
                }
                (a, Some(p.parse::<u8>().ok()?))
            }
            None => (s, None),
        };
        let addr: IpAddr = a.parse().ok()?;
        // `::ffff:a.b.c.d` names an IPv4 host: a v6 line in the table would never match it.
        if let IpAddr::V6(v6) = addr
            && let Some(v4) = v6.to_ipv4_mapped()
            && p.is_none_or(|p| p >= 96)
        {
            return IpNet::new(IpAddr::V4(v4), p.map_or(32, |p| p - 96));
        }
        IpNet::new(addr, p.unwrap_or_else(|| width(addr)))
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.addr.is_ipv4() == ip.is_ipv4()
            && bits(ip) & mask(width(ip), self.prefix) == bits(self.addr)
    }

    #[must_use]
    pub fn overlaps(&self, other: &IpNet) -> bool {
        if self.addr.is_ipv4() != other.addr.is_ipv4() {
            return false;
        }
        let m = mask(width(self.addr), self.prefix.min(other.prefix));
        bits(self.addr) & m == bits(other.addr) & m
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.prefix == width(self.addr) {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}

pub(crate) fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub(crate) fn v6(s: &str) -> Option<IpAddr> {
    s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipnet_parse_and_display() {
        assert_eq!(
            IpNet::parse("10.0.0.0/8").unwrap().to_string(),
            "10.0.0.0/8"
        );
        assert_eq!(IpNet::parse("1.2.3.4").unwrap().to_string(), "1.2.3.4");
        assert_eq!(IpNet::parse("1.2.3.4/32").unwrap().to_string(), "1.2.3.4");
        assert_eq!(IpNet::parse("fd00::/8").unwrap().to_string(), "fd00::/8");
        assert!(IpNet::parse("10.0.0.1/8").is_none(), "host bits");
        assert!(IpNet::parse("10.0.0.0/33").is_none());
        assert!(IpNet::parse("::/129").is_none());
        assert!(IpNet::parse("10.0.0.0/").is_none());
        assert!(IpNet::parse("10.0.0.0/+8").is_none());
        assert!(IpNet::parse("nope").is_none());
        assert!(IpNet::parse("0.0.0.0/0").is_some());
        assert_eq!(
            IpNet::parse("::ffff:1.2.3.4").unwrap().to_string(),
            "1.2.3.4"
        );
        assert_eq!(
            IpNet::parse("::ffff:10.0.0.0/104").unwrap().to_string(),
            "10.0.0.0/8"
        );
    }

    #[test]
    fn ipnet_contains_and_overlaps() {
        let n = IpNet::parse("10.0.0.0/8").unwrap();
        assert!(n.contains(v4(10, 9, 9, 9)));
        assert!(!n.contains(v4(11, 0, 0, 0)));
        assert!(!n.contains(v6("::1").unwrap()));
        assert!(n.overlaps(&IpNet::parse("10.1.0.0/16").unwrap()));
        assert!(!n.overlaps(&IpNet::parse("192.168.0.0/16").unwrap()));
        assert!(!n.overlaps(&IpNet::parse("::/0").unwrap()));
    }

    #[test]
    fn rule_id_parse() {
        assert_eq!("n1".parse(), Ok(RuleId(1)));
        assert_eq!("n4294967295".parse(), Ok(RuleId(u32::MAX)));
        for bad in [
            "",
            "n",
            "n0",
            "n01",
            "n+1",
            "n-1",
            "1",
            "N1",
            "n4294967296",
            "n1 ",
        ] {
            assert!(bad.parse::<RuleId>().is_err(), "{bad}");
        }
        assert_eq!(RuleId(7).to_string(), "n7");
    }

    #[test]
    fn next_id_counts_up() {
        assert_eq!(next_id(&[]), Some(RuleId(1)));
        let r = |k| Rule {
            id: RuleId(k),
            app: "desktop:a".into(),
            dest: Dest::All,
            created: 0,
            kept: None,
        };
        assert_eq!(next_id(&[r(3), r(1)]), Some(RuleId(4)));
        assert_eq!(next_id(&[r(u32::MAX)]), None);
    }
}
