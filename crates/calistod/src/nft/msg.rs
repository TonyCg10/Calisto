//! `nf_tables` netlink messages of the table `inet calisto`, encoded by hand: only the messages calistod
//! sends, byte for byte as `nft --debug=mnl` showed them (docs/evidence/f7-netlink-golden/).

use std::net::IpAddr;
use std::time::Duration;

use calisto_core::netrule::IpNet;

pub const NFPROTO_INET: u8 = 1;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
pub const NFNL_MSG_BATCH_BEGIN: u16 = 16;
pub const NFNL_MSG_BATCH_END: u16 = 17;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;

/// `nf_tables` message types, as `NFNL_SUBSYS_NFTABLES << 8 | type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
    NewTable = 0,
    NewChain = 3,
    DelChain = 5,
    NewRule = 6,
    DelRule = 8,
    NewSet = 9,
    DelSet = 11,
    NewSetElem = 12,
    DelSetElem = 14,
    NewObj = 18,
    GetObj = 19,
    DelObj = 20,
}

impl Kind {
    #[must_use]
    pub fn wire(self) -> u16 {
        NFNL_SUBSYS_NFTABLES << 8 | self as u16
    }
}

pub const NFT_TABLE_F_OWNER: u32 = 0x2;
const NFT_SET_ANONYMOUS: u32 = 0x1;
const NFT_SET_CONSTANT: u32 = 0x2;
const NFT_SET_MAP: u32 = 0x8;
const NFT_SET_TIMEOUT: u32 = 0x10;
const NFT_OBJECT_COUNTER: u32 = 1;
const NF_INET_LOCAL_OUT: u32 = 3;
const NF_ACCEPT: i32 = 1;
const NFT_JUMP: i32 = -3;
const NFT_GOTO: i32 = -4;
const NFT_DATA_VERDICT: u32 = 0xffff_ff00;
const TYPE_IPV4_ADDR: u32 = 7;
const TYPE_IPV6_ADDR: u32 = 8;
const TYPE_INET_PROTO: u32 = 12;
const TYPE_INET_SERVICE: u32 = 13;
const TYPE_CGROUPSV2: u32 = 46;
const NFT_META_OIF: u32 = 5;
const NFT_META_NFPROTO: u32 = 15;
const NFT_META_L4PROTO: u32 = 16;
const NFT_PAYLOAD_NETWORK: u32 = 1;
const NFT_PAYLOAD_TRANSPORT: u32 = 2;
const NFT_SOCKET_CGROUPV2: u32 = 3;
const NFT_REJECT_TCP_RST: u32 = 1;
const NFT_REJECT_ICMPX_UNREACH: u32 = 2;
const NFT_REJECT_ICMPX_ADMIN_PROHIBITED: u8 = 3;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
/// The loopback device has this index in every network namespace (`LOOPBACK_IFINDEX`).
const LOOPBACK_IFINDEX: u32 = 1;
/// The verdict register; data registers are the 16-byte register 1.
const REG_VERDICT: u32 = 0;
const REG_1: u32 = 1;

/// One netlink message under construction: header, `nfgenmsg`, attributes.
pub struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Msg {
    fn raw(kind: u16, flags: u16, family: u8, res_id: u16) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&[0; 4]); // length, set in `finish`
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&[0; 8]); // sequence and port id, set in `finish`
        buf.push(family);
        buf.push(0);
        buf.extend_from_slice(&res_id.to_be_bytes());
        Self {
            buf,
            nests: Vec::new(),
        }
    }

    #[must_use]
    pub fn new(kind: Kind, flags: u16) -> Self {
        Self::raw(kind.wire(), NLM_F_REQUEST | flags, NFPROTO_INET, 0)
    }

    #[must_use]
    pub fn batch(kind: u16) -> Self {
        Self::raw(kind, NLM_F_REQUEST, 0, NFNL_SUBSYS_NFTABLES)
    }

    fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        // Attribute payloads here are names of at most 32 bytes and addresses: always far below u16.
        self.buf
            .extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.pad();
        self
    }

    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }

    pub fn str(&mut self, ty: u16, value: &str) -> &mut Self {
        let mut data = value.as_bytes().to_vec();
        data.push(0);
        self.attr(ty, &data)
    }

    pub fn u32(&mut self, ty: u16, value: u32) -> &mut Self {
        self.attr(ty, &value.to_be_bytes())
    }

    pub fn u64(&mut self, ty: u16, value: u64) -> &mut Self {
        self.attr(ty, &value.to_be_bytes())
    }

    pub fn bytes(&mut self, ty: u16, value: &[u8]) -> &mut Self {
        self.attr(ty, value)
    }

    pub fn begin(&mut self, ty: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&[0, 0]);
        self.buf
            .extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
        self
    }

    pub fn end(&mut self) -> &mut Self {
        if let Some(start) = self.nests.pop() {
            let len = u16::try_from(self.buf.len() - start).unwrap_or(u16::MAX);
            self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        }
        self
    }

    /// The finished message with its length and sequence number.
    #[must_use]
    pub fn finish(mut self, seq: u32) -> Vec<u8> {
        while !self.nests.is_empty() {
            self.end();
        }
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.buf
    }

    // ------------------------------------------------------------ expressions

    fn expr(&mut self, name: &str, body: impl FnOnce(&mut Self)) -> &mut Self {
        self.begin(1).str(1, name).begin(2);
        body(self);
        self.end().end()
    }

    fn data_value(&mut self, ty: u16, value: &[u8]) -> &mut Self {
        self.begin(ty).bytes(1, value).end()
    }

    pub fn meta(&mut self, key: u32) -> &mut Self {
        self.expr("meta", |m| {
            m.u32(2, key).u32(1, REG_1);
        })
    }

    pub fn cmp_eq(&mut self, value: &[u8]) -> &mut Self {
        self.expr("cmp", |m| {
            m.u32(1, REG_1).u32(2, 0).data_value(3, value);
        })
    }

    pub fn payload(&mut self, base: u32, offset: u32, len: u32) -> &mut Self {
        self.expr("payload", |m| {
            m.u32(1, REG_1).u32(2, base).u32(3, offset).u32(4, len);
        })
    }

    pub fn bitwise_mask(&mut self, mask: &[u8]) -> &mut Self {
        let zero = vec![0; mask.len()];
        self.expr("bitwise", |m| {
            m.u32(1, REG_1)
                .u32(2, REG_1)
                .u32(3, u32::try_from(mask.len()).unwrap_or(16))
                .data_value(4, mask)
                .data_value(5, &zero);
        })
    }

    pub fn lookup(&mut self, set: &str, set_id: u32, verdict_map: bool) -> &mut Self {
        self.expr("lookup", |m| {
            m.u32(2, REG_1);
            if verdict_map {
                m.u32(3, REG_VERDICT);
            }
            m.str(1, set).u32(4, set_id);
        })
    }

    pub fn socket_cgroup(&mut self, level: u8) -> &mut Self {
        self.expr("socket", |m| {
            m.u32(1, NFT_SOCKET_CGROUPV2)
                .u32(2, REG_1)
                .u32(3, u32::from(level));
        })
    }

    pub fn objref_counter(&mut self, name: &str) -> &mut Self {
        self.expr("objref", |m| {
            // nft sends this name without its NUL (the kernel copies it with a length).
            m.u32(1, NFT_OBJECT_COUNTER).bytes(2, name.as_bytes());
        })
    }

    fn verdict(&mut self, ty: u16, code: i32, chain: Option<&str>) -> &mut Self {
        self.begin(ty).begin(2).attr(1, &code.to_be_bytes());
        if let Some(chain) = chain {
            self.str(2, chain);
        }
        self.end().end()
    }

    pub fn accept(&mut self) -> &mut Self {
        self.expr("immediate", |m| {
            m.u32(1, REG_VERDICT).verdict(2, NF_ACCEPT, None);
        })
    }

    pub fn goto(&mut self, chain: &str) -> &mut Self {
        self.expr("immediate", |m| {
            m.u32(1, REG_VERDICT).verdict(2, NFT_GOTO, Some(chain));
        })
    }

    pub fn reject(&mut self, ty: u32, code: u8) -> &mut Self {
        self.expr("reject", |m| {
            m.u32(1, ty).attr(2, &[code]);
        })
    }
}

// ------------------------------------------------------------ messages

fn table_head(kind: Kind, flags: u16, table: &str) -> Msg {
    let mut m = Msg::new(kind, flags);
    m.str(1, table);
    m
}

#[must_use]
pub fn new_table(table: &str) -> Msg {
    let mut m = table_head(Kind::NewTable, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, table);
    m.u32(2, NFT_TABLE_F_OWNER);
    m
}

#[must_use]
pub fn new_chain(table: &str, name: &str) -> Msg {
    let mut m = table_head(Kind::NewChain, NLM_F_CREATE | NLM_F_ACK, table);
    m.str(3, name);
    m
}

/// The base chain: hook output, priority filter (0), policy accept.
#[must_use]
pub fn new_output_chain(table: &str, name: &str) -> Msg {
    let mut m = new_chain(table, name);
    m.u32(5, NF_ACCEPT as u32)
        .str(7, "filter")
        .begin(4)
        .u32(1, NF_INET_LOCAL_OUT)
        .u32(2, 0)
        .end();
    m
}

#[must_use]
pub fn del_chain(table: &str, name: &str) -> Msg {
    let mut m = table_head(Kind::DelChain, NLM_F_ACK, table);
    m.str(3, name);
    m
}

/// Deletes every rule of a chain (`flush chain`).
#[must_use]
pub fn flush_chain(table: &str, chain: &str) -> Msg {
    let mut m = table_head(Kind::DelRule, NLM_F_ACK, table);
    m.str(2, chain);
    m
}

/// A rule appended to `chain`; `body` writes the expressions.
pub fn new_rule(table: &str, chain: &str, body: impl FnOnce(&mut Msg)) -> Msg {
    let mut m = table_head(
        Kind::NewRule,
        NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK,
        table,
    );
    m.str(2, chain).begin(4);
    body(&mut m);
    m.end();
    m
}

#[must_use]
pub fn new_counter(table: &str, name: &str) -> Msg {
    let mut m = table_head(Kind::NewObj, NLM_F_CREATE | NLM_F_ACK, table);
    m.str(2, name)
        .u32(3, NFT_OBJECT_COUNTER)
        .begin(4)
        .u64(1, 0)
        .u64(2, 0)
        .end();
    m
}

#[must_use]
pub fn del_counter(table: &str, name: &str) -> Msg {
    let mut m = table_head(Kind::DelObj, NLM_F_ACK, table);
    m.str(2, name).u32(3, NFT_OBJECT_COUNTER);
    m
}

/// Dump of every counter of the table.
#[must_use]
pub fn get_counters(table: &str) -> Msg {
    let mut m = table_head(Kind::GetObj, NLM_F_DUMP | NLM_F_ACK, table);
    m.u32(3, NFT_OBJECT_COUNTER).begin(4).end();
    m
}

/// Kinds of named set calistod makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetKind {
    /// Addresses of a name rule, each element with a timeout.
    Addr4Timeout,
    Addr6Timeout,
    /// Cgroup id to verdict (`jump app_<k>`), one per level.
    CgroupMap,
}

#[must_use]
pub fn new_set(table: &str, name: &str, kind: SetKind, id: u32) -> Msg {
    let mut m = table_head(Kind::NewSet, NLM_F_CREATE | NLM_F_ACK, table);
    m.str(2, name);
    match kind {
        SetKind::Addr4Timeout => {
            m.u32(3, NFT_SET_TIMEOUT).u32(4, TYPE_IPV4_ADDR).u32(5, 4);
        }
        SetKind::Addr6Timeout => {
            m.u32(3, NFT_SET_TIMEOUT).u32(4, TYPE_IPV6_ADDR).u32(5, 16);
        }
        SetKind::CgroupMap => {
            m.u32(3, NFT_SET_MAP)
                .u32(4, TYPE_CGROUPSV2)
                .u32(5, 8)
                .u32(6, NFT_DATA_VERDICT)
                .u32(7, 0);
        }
    }
    m.u32(10, id);
    m
}

#[must_use]
pub fn del_set(table: &str, name: &str) -> Msg {
    let mut m = table_head(Kind::DelSet, NLM_F_ACK, table);
    m.str(2, name);
    m
}

/// An anonymous constant set (`{ tcp, udp }`, `{ 53, … }`), referred to by `id` in the same batch.
fn new_anon_set(table: &str, key_type: u32, key_len: u32, id: u32) -> Msg {
    let mut m = table_head(Kind::NewSet, NLM_F_CREATE | NLM_F_ACK, table);
    m.str(2, "__set%d")
        .u32(3, NFT_SET_ANONYMOUS | NFT_SET_CONSTANT)
        .u32(4, key_type)
        .u32(5, key_len)
        .u32(10, id);
    m
}

fn elems_head(kind: Kind, flags: u16, table: &str, set: &str, id: Option<u32>) -> Msg {
    let mut m = table_head(kind, flags, table);
    m.str(2, set);
    if let Some(id) = id {
        m.u32(4, id);
    }
    m.begin(3);
    m
}

fn anon_elems(table: &str, id: u32, keys: &[&[u8]]) -> Msg {
    let mut m = elems_head(
        Kind::NewSetElem,
        NLM_F_CREATE | NLM_F_ACK,
        table,
        "__set%d",
        Some(id),
    );
    for (n, key) in keys.iter().enumerate() {
        m.begin(u16::try_from(n + 1).unwrap_or(1))
            .data_value(1, key)
            .end();
    }
    m.end();
    m
}

/// Cgroup map elements `cgroup : jump chain`.
#[must_use]
pub fn add_cgroup_elem(table: &str, map: &str, cgroup: u64, chain: &str) -> Msg {
    let mut m = elems_head(Kind::NewSetElem, NLM_F_CREATE | NLM_F_ACK, table, map, None);
    m.begin(1)
        .data_value(1, &cgroup.to_ne_bytes())
        .verdict(2, NFT_JUMP, Some(chain))
        .end()
        .end();
    m
}

#[must_use]
pub fn del_cgroup_elem(table: &str, map: &str, cgroup: u64) -> Msg {
    let mut m = elems_head(Kind::DelSetElem, NLM_F_ACK, table, map, None);
    m.begin(1).data_value(1, &cgroup.to_ne_bytes()).end().end();
    m
}

fn ip_bytes(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Address elements with a timeout (ms). An element already present keeps its old expiry unless the
/// message carries `NFTA_SET_ELEM_EXPIRATION` (kernel commit 4201f3938914), so each element sends both:
/// a fresh answer restarts its clock.
#[must_use]
pub fn add_addr_elems(table: &str, set: &str, addrs: &[(IpAddr, Duration)]) -> Msg {
    let mut m = elems_head(Kind::NewSetElem, NLM_F_CREATE | NLM_F_ACK, table, set, None);
    for (n, (addr, timeout)) in addrs.iter().enumerate() {
        let ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        m.begin(u16::try_from(n + 1).unwrap_or(1))
            .u64(4, ms)
            .u64(5, ms)
            .data_value(1, &ip_bytes(*addr))
            .end();
    }
    m.end();
    m
}

// ------------------------------------------------------------ the lines of the table

/// `oif "lo" accept`
#[must_use]
pub fn rule_loopback(table: &str, chain: &str) -> Msg {
    new_rule(table, chain, |m| {
        m.meta(NFT_META_OIF)
            .cmp_eq(&LOOPBACK_IFINDEX.to_ne_bytes())
            .accept();
    })
}

/// `meta l4proto { tcp, udp } th dport { 53, 853, 67, 68, 546, 547 } accept`: two anonymous sets and the
/// rule, in one batch. Returns the messages in order.
#[must_use]
pub fn rule_never_ports(table: &str, chain: &str, ports: &[u16], ids: (u32, u32)) -> Vec<Msg> {
    let protos: [&[u8]; 2] = [&[IPPROTO_TCP], &[IPPROTO_UDP]];
    let port_keys: Vec<[u8; 2]> = ports.iter().map(|p| p.to_be_bytes()).collect();
    let port_refs: Vec<&[u8]> = port_keys.iter().map(<[u8; 2]>::as_slice).collect();
    vec![
        new_anon_set(table, TYPE_INET_PROTO, 1, ids.0),
        anon_elems(table, ids.0, &protos),
        new_anon_set(table, TYPE_INET_SERVICE, 2, ids.1),
        anon_elems(table, ids.1, &port_refs),
        new_rule(table, chain, |m| {
            m.meta(NFT_META_L4PROTO)
                .lookup("__set%d", ids.0, false)
                .payload(NFT_PAYLOAD_TRANSPORT, 2, 2)
                .lookup("__set%d", ids.1, false)
                .accept();
        }),
    ]
}

/// `socket cgroupv2 level N vmap @map`
#[must_use]
pub fn rule_vmap(table: &str, chain: &str, level: u8, map: &str, map_id: u32) -> Msg {
    new_rule(table, chain, |m| {
        m.socket_cgroup(level).lookup(map, map_id, true);
    })
}

/// `meta l4proto tcp reject with tcp reset`
#[must_use]
pub fn rule_reject_tcp(table: &str, chain: &str) -> Msg {
    new_rule(table, chain, |m| {
        m.meta(NFT_META_L4PROTO)
            .cmp_eq(&[IPPROTO_TCP])
            .reject(NFT_REJECT_TCP_RST, 0);
    })
}

/// `reject with icmpx admin-prohibited`
#[must_use]
pub fn rule_reject_icmpx(table: &str, chain: &str) -> Msg {
    new_rule(table, chain, |m| {
        m.reject(NFT_REJECT_ICMPX_UNREACH, NFT_REJECT_ICMPX_ADMIN_PROHIBITED);
    })
}

fn family_check(m: &mut Msg, v6: bool) {
    m.meta(NFT_META_NFPROTO)
        .cmp_eq(&[if v6 { NFPROTO_IPV6 } else { NFPROTO_IPV4 }]);
}

fn daddr(m: &mut Msg, v6: bool) {
    if v6 {
        m.payload(NFT_PAYLOAD_NETWORK, 24, 16);
    } else {
        m.payload(NFT_PAYLOAD_NETWORK, 16, 4);
    }
}

/// `ip[6] daddr @set counter name c goto target`
#[must_use]
pub fn rule_daddr_set(
    table: &str,
    chain: &str,
    v6: bool,
    set: &str,
    set_id: u32,
    counter: &str,
    target: &str,
) -> Msg {
    new_rule(table, chain, |m| {
        family_check(m, v6);
        daddr(m, v6);
        m.lookup(set, set_id, false)
            .objref_counter(counter)
            .goto(target);
    })
}

/// `ip[6] daddr <net> counter name c goto target`: payload, mask (unless a host), compare.
#[must_use]
pub fn rule_daddr_net(table: &str, chain: &str, net: &IpNet, counter: &str, target: &str) -> Msg {
    let v6 = net.addr.is_ipv6();
    let bytes = ip_bytes(net.addr);
    let full = u8::try_from(bytes.len() * 8).unwrap_or(128);
    new_rule(table, chain, |m| {
        family_check(m, v6);
        daddr(m, v6);
        if net.prefix < full {
            m.bitwise_mask(&prefix_mask(bytes.len(), net.prefix));
        }
        m.cmp_eq(&bytes).objref_counter(counter).goto(target);
    })
}

fn prefix_mask(len: usize, prefix: u8) -> Vec<u8> {
    let mut left = usize::from(prefix);
    (0..len)
        .map(|_| {
            let take = left.min(8);
            left -= take;
            if take == 0 { 0 } else { 0xffu8 << (8 - take) }
        })
        .collect()
}

/// `counter name c goto target`
#[must_use]
pub fn rule_all(table: &str, chain: &str, counter: &str, target: &str) -> Msg {
    new_rule(table, chain, |m| {
        m.objref_counter(counter).goto(target);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_masks() {
        assert_eq!(prefix_mask(4, 24), vec![255, 255, 255, 0]);
        assert_eq!(prefix_mask(4, 0), vec![0, 0, 0, 0]);
        assert_eq!(prefix_mask(4, 9), vec![255, 128, 0, 0]);
    }
}
