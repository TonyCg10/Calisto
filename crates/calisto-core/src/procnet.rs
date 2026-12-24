//! `/proc/net/{tcp,udp}` parsing: bound sockets, exposure and listener items.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use calisto_proto::{AppRef, Attribution, Exposure, ListenerItem, MAX_ITEMS, Proto, bound_text};

/// Lines read from one table; the kernel's tables are not ours to size.
const MAX_LINES: usize = 1 << 17;
const TCP_LISTEN: &str = "0A";

/// One bound socket of a `/proc/net` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundSocket {
    pub proto: Proto,
    pub address: IpAddr,
    pub port: u16,
    pub inode: u64,
    pub uid: u32,
}

/// `HHHHHHHH` words in the kernel's host byte order, then `:PPPP`.
fn parse_endpoint(text: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (host, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |chunk: &str| -> Option<[u8; 4]> {
        Some(u32::from_str_radix(chunk, 16).ok()?.to_ne_bytes())
    };
    if v6 {
        if host.len() != 32 || !host.is_ascii() {
            return None;
        }
        let mut octets = [0u8; 16];
        for (index, target) in octets.chunks_mut(4).enumerate() {
            target.copy_from_slice(&word(host.get(index * 8..index * 8 + 8)?)?);
        }
        Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
    } else {
        if host.len() != 8 {
            return None;
        }
        Some((IpAddr::V4(Ipv4Addr::from(word(host)?)), port))
    }
}

struct Row<'a> {
    local: (IpAddr, u16),
    remote: (IpAddr, u16),
    state: &'a str,
    uid: u32,
    inode: u64,
}

fn parse_row(line: &str, v6: bool) -> Option<Row<'_>> {
    let mut fields = line.split_whitespace();
    let _slot = fields.next()?;
    let local = parse_endpoint(fields.next()?, v6)?;
    let remote = parse_endpoint(fields.next()?, v6)?;
    let state = fields.next()?;
    // tx:rx queues, timer, retransmits
    let uid = fields.nth(3)?.parse().ok()?;
    let _timeout = fields.next()?;
    let inode = fields.next()?.parse().ok()?;
    Some(Row {
        local,
        remote,
        state,
        uid,
        inode,
    })
}

fn parse_table(text: &str, v6: bool, proto: Proto) -> Vec<BoundSocket> {
    text.lines()
        .take(MAX_LINES)
        .filter_map(|line| parse_row(line, v6))
        .filter(|row| match proto {
            Proto::Tcp => row.state == TCP_LISTEN,
            Proto::Udp => row.local.1 != 0 && row.remote.0.is_unspecified(),
        })
        .map(|row| BoundSocket {
            proto,
            address: row.local.0,
            port: row.local.1,
            inode: row.inode,
            uid: row.uid,
        })
        .collect()
}

/// Listening TCP sockets of a `tcp` or `tcp6` table. A line that does not parse is skipped.
#[must_use]
pub fn parse_tcp(text: &str, v6: bool) -> Vec<BoundSocket> {
    parse_table(text, v6, Proto::Tcp)
}

/// UDP sockets with a local port and no peer address.
#[must_use]
pub fn parse_udp(text: &str, v6: bool) -> Vec<BoundSocket> {
    parse_table(text, v6, Proto::Udp)
}

/// Loopback, then private, link-local and unique-local ranges as `lan`; the rest, the
/// unspecified addresses included, as `any`.
#[must_use]
pub fn exposure(address: IpAddr) -> Exposure {
    match address.to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => Exposure::Loopback,
        IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => Exposure::Lan,
        IpAddr::V6(v6) if v6.is_loopback() => Exposure::Loopback,
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            if first & 0xffc0 == 0xfe80 || first & 0xfe00 == 0xfc00 {
                Exposure::Lan
            } else {
                Exposure::Any
            }
        }
        IpAddr::V4(_) => Exposure::Any,
    }
}

/// One item per (proto, address, port), sorted by key. `owners` maps a socket inode to the
/// own process holding it; every other socket keeps `app` and `pid` null.
#[must_use]
pub fn listener_items(
    sockets: &[BoundSocket],
    owners: &BTreeMap<u64, (u32, AppRef)>,
) -> Vec<ListenerItem> {
    let mut items: BTreeMap<String, ListenerItem> = BTreeMap::new();
    for socket in sockets {
        let proto = match socket.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        let key = format!("{proto}:{}:{}", socket.address, socket.port);
        let owner = owners.get(&socket.inode);
        if items
            .get(&key)
            .is_some_and(|item| item.pid.is_some() || owner.is_none())
        {
            continue;
        }
        items.insert(
            key.clone(),
            ListenerItem {
                key,
                proto: socket.proto,
                address: bound_text(&socket.address.to_string()),
                port: socket.port,
                exposure: exposure(socket.address),
                app: owner.map(|(_, app)| app.clone()),
                pid: owner.map(|(pid, _)| *pid),
                attribution: Attribution::OwnOnly,
            },
        );
    }
    items.into_values().take(MAX_ITEMS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    #[test]
    fn a_listening_tcp_line_parses() {
        let text = format!(
            "{HEADER}   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   193        0 12345 1 0000 100 0 0 10 0\n"
        );
        let sockets = parse_tcp(&text, false);
        assert_eq!(
            sockets,
            [BoundSocket {
                proto: Proto::Tcp,
                address: "127.0.0.1".parse().unwrap(),
                port: 53,
                inode: 12345,
                uid: 193,
            }]
        );
    }

    #[test]
    fn a_connected_tcp_line_is_not_a_listener() {
        let text = format!(
            "{HEADER}   1: 0100007F:C350 0100007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 999 1 0000 100 0 0 10 0\n"
        );
        assert!(parse_tcp(&text, false).is_empty());
    }

    #[test]
    fn an_ipv6_any_address_parses() {
        let text = format!(
            "{HEADER}   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0000 100 0 0 10 0\n   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 778 1 0000 100 0 0 10 0\n"
        );
        let sockets = parse_tcp(&text, true);
        assert_eq!(sockets.len(), 2);
        assert_eq!(sockets[0].address, "::".parse::<IpAddr>().unwrap());
        assert_eq!(sockets[0].port, 22);
        assert_eq!(sockets[1].address, "::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn a_short_line_is_skipped() {
        let text = format!(
            "{HEADER}   0: 0100007F:0035 00000000:0000 0A\n   1: zzzzzzzz:0035 00000000:0000 0A 0:0 0:0 0 1 0 5\n\n"
        );
        assert!(parse_tcp(&text, false).is_empty());
    }

    #[test]
    fn a_bound_udp_socket_needs_a_port_and_no_peer() {
        let text = format!(
            "{HEADER}  10: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 55 2 0 0\n  11: 0100007F:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 56 2 0 0\n  12: 0100007F:0035 0100007F:0036 01 00000000:00000000 00:00000000 00000000     0        0 57 2 0 0\n"
        );
        let sockets = parse_udp(&text, false);
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].port, 68);
    }

    #[test]
    fn exposure_follows_the_address_ranges() {
        let cases = [
            ("127.0.0.53", Exposure::Loopback),
            ("192.168.1.5", Exposure::Lan),
            ("fe80::1", Exposure::Lan),
            ("fd00::1", Exposure::Lan),
            ("::1", Exposure::Loopback),
            ("0.0.0.0", Exposure::Any),
            ("::", Exposure::Any),
            ("8.8.8.8", Exposure::Any),
        ];
        for (text, expected) in cases {
            assert_eq!(exposure(text.parse().unwrap()), expected, "{text}");
        }
    }

    #[test]
    fn listener_items_merge_one_key_and_keep_the_owner() {
        let socket = |inode| BoundSocket {
            proto: Proto::Tcp,
            address: "0.0.0.0".parse().unwrap(),
            port: 80,
            inode,
            uid: 0,
        };
        let mut owners = BTreeMap::new();
        owners.insert(2, (77, AppRef::unknown()));
        let items = listener_items(&[socket(1), socket(2)], &owners);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].key, "tcp:0.0.0.0:80");
        assert_eq!(items[0].pid, Some(77));
        assert_eq!(items[0].attribution, Attribution::OwnOnly);
    }
}
