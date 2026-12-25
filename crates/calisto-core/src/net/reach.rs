//! Where an address lies: internet, local network or multicast; loopback has no class.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use calisto_proto::Reach;

/// An IPv4-mapped IPv6 address becomes the IPv4 address; anything else stays.
#[must_use]
pub fn canonical(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn reach_v4(a: Ipv4Addr) -> Option<Reach> {
    if a.is_loopback() || a.is_unspecified() {
        return None;
    }
    let [o0, o1, ..] = a.octets();
    let cgnat = o0 == 100 && (64..=127).contains(&o1);
    Some(if a.is_multicast() {
        Reach::Multicast
    } else if a.is_private() || a.is_link_local() || cgnat {
        Reach::Lan
    } else {
        Reach::Internet
    })
}

fn reach_v6(a: Ipv6Addr) -> Option<Reach> {
    if a.is_loopback() || a.is_unspecified() {
        return None;
    }
    let first = a.segments()[0];
    Some(if a.is_multicast() {
        Reach::Multicast
    } else if first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80 {
        Reach::Lan
    } else {
        Reach::Internet
    })
}

/// `None` for loopback and the unspecified address.
#[must_use]
pub fn reach(addr: IpAddr) -> Option<Reach> {
    match canonical(addr) {
        IpAddr::V4(a) => reach_v4(a),
        IpAddr::V6(a) => reach_v6(a),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> Option<Reach> {
        reach(s.parse().unwrap())
    }

    #[test]
    fn table() {
        assert_eq!(r("127.0.0.1"), None);
        assert_eq!(r("127.9.9.9"), None);
        assert_eq!(r("0.0.0.0"), None);
        assert_eq!(r("::1"), None);
        assert_eq!(r("::"), None);
        assert_eq!(r("::ffff:127.0.0.1"), None);
        assert_eq!(r("10.1.2.3"), Some(Reach::Lan));
        assert_eq!(r("172.16.0.1"), Some(Reach::Lan));
        assert_eq!(r("172.32.0.1"), Some(Reach::Internet));
        assert_eq!(r("192.168.1.1"), Some(Reach::Lan));
        assert_eq!(r("169.254.1.1"), Some(Reach::Lan));
        assert_eq!(r("100.64.0.1"), Some(Reach::Lan));
        assert_eq!(r("100.127.255.255"), Some(Reach::Lan));
        assert_eq!(r("100.128.0.1"), Some(Reach::Internet));
        assert_eq!(r("100.63.0.1"), Some(Reach::Internet));
        assert_eq!(r("224.0.0.251"), Some(Reach::Multicast));
        assert_eq!(r("ff02::fb"), Some(Reach::Multicast));
        assert_eq!(r("fe80::1"), Some(Reach::Lan));
        assert_eq!(r("febf::1"), Some(Reach::Lan));
        assert_eq!(r("fec0::1"), Some(Reach::Internet));
        assert_eq!(r("fd12::1"), Some(Reach::Lan));
        assert_eq!(r("fc00::1"), Some(Reach::Lan));
        assert_eq!(r("2607:f8b0::200e"), Some(Reach::Internet));
        assert_eq!(r("142.250.1.93"), Some(Reach::Internet));
        assert_eq!(r("::ffff:192.168.0.2"), Some(Reach::Lan));
        assert_eq!(r("::ffff:8.8.8.8"), Some(Reach::Internet));
    }

    #[test]
    fn mapped_becomes_v4() {
        assert_eq!(
            canonical("::ffff:1.2.3.4".parse().unwrap()),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical("2001:db8::1".parse().unwrap()),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
    }
}
