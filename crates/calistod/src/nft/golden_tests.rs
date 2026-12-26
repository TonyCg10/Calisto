//! Golden tests: each message the encoder builds equals what `nft --debug=mnl` sent for the same line
//! (docs/evidence/f7-netlink-golden/*.hex, made from the C0 dumps), once both drop the bytes nft adds
//! from its own cache: user data and set ids, which the kernel resolves by name.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use calisto_core::netrule::{IpNet, RuleId};

use super::super::msg::{self, Kind, Msg, SetKind};
use super::super::{AppChain, ChainDest, ChainRule, TABLE};
use super::{Batch, Mirror, parse_counter};

macro_rules! golden {
    ($name:literal) => {
        include_str!(concat!(
            "../../../../docs/evidence/f7-netlink-golden/",
            $name,
            ".hex"
        ))
    };
}

/// The test cgroup's id when C0 recorded the goldens.
const GOLDEN_CGROUP: u64 = 0x19a97;

#[derive(Debug, PartialEq, Eq)]
enum Node {
    Leaf(u16, Vec<u8>),
    Nest(u16, Vec<Node>),
}

fn parse(buf: &[u8]) -> Vec<Node> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 4 <= buf.len() {
        let len = usize::from(u16::from_ne_bytes([buf[at], buf[at + 1]]));
        let ty = u16::from_ne_bytes([buf[at + 2], buf[at + 3]]);
        assert!(len >= 4 && at + len <= buf.len(), "bad attribute at {at}");
        let data = &buf[at + 4..at + len];
        out.push(if ty & 0x8000 != 0 {
            Node::Nest(ty & 0x3fff, parse(data))
        } else {
            Node::Leaf(ty, data.to_vec())
        });
        at += (len + 3) & !3;
    }
    out
}

fn leaf_name(nodes: &[Node]) -> Option<&[u8]> {
    nodes.iter().find_map(|n| match n {
        Node::Leaf(1, data) => Some(data.as_slice()),
        _ => None,
    })
}

/// Drops set ids inside `lookup` expressions, at any depth.
fn strip_lookup_ids(nodes: Vec<Node>) -> Vec<Node> {
    let is_lookup = leaf_name(&nodes) == Some(b"lookup\0");
    nodes
        .into_iter()
        .map(|n| match n {
            Node::Nest(2, inner) if is_lookup => Node::Nest(
                2,
                inner
                    .into_iter()
                    .filter(|c| !matches!(c, Node::Leaf(4, _)))
                    .collect(),
            ),
            Node::Nest(ty, inner) => Node::Nest(ty, strip_lookup_ids(inner)),
            leaf @ Node::Leaf(..) => leaf,
        })
        .collect()
}

/// Drops `NFTA_SET_ELEM_EXPIRATION` (5) inside each element of the list (1): nft sends it only with
/// `expires`, which the goldens leave out. `elements_carry_their_expiration` checks it is there.
fn strip_expiration(nodes: Vec<Node>) -> Vec<Node> {
    nodes
        .into_iter()
        .map(|n| match n {
            Node::Nest(3, elems) => Node::Nest(
                3,
                elems
                    .into_iter()
                    .map(|e| match e {
                        Node::Nest(k, inner) => Node::Nest(
                            k,
                            inner
                                .into_iter()
                                .filter(|a| !matches!(a, Node::Leaf(5, _)))
                                .collect(),
                        ),
                        leaf @ Node::Leaf(..) => leaf,
                    })
                    .collect(),
            ),
            other => other,
        })
        .collect()
}

/// Message type and normalised attributes of one encoded payload (after the netlink header).
fn normal(ty: u16, payload: &[u8]) -> (u16, Vec<u8>, Vec<Node>) {
    let head = payload[..4].to_vec();
    let mut nodes = parse(&payload[4..]);
    let drop: &[u16] = match ty {
        t if t == Kind::NewTable.wire() => &[6],
        t if t == Kind::NewSet.wire() => &[10, 13],
        t if t == Kind::NewSetElem.wire() || t == Kind::DelSetElem.wire() => &[4],
        t if t == Kind::NewRule.wire() => &[7],
        _ => &[],
    };
    nodes.retain(|n| !matches!(n, Node::Leaf(t, _) if drop.contains(t)));
    if ty == Kind::NewSetElem.wire() {
        nodes = strip_expiration(nodes);
    }
    (ty, head, strip_lookup_ids(nodes))
}

/// Writing messages of a golden file, normalised; reads, gets and batch framing are left out.
fn golden_writes(text: &str) -> Vec<(u16, Vec<u8>, Vec<Node>)> {
    let reads = [2561, 2564, 2567, 2570, 2573, 2576, 16, 17];
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split(' ');
            let ty: u16 = parts.next()?.parse().ok()?;
            let _flags = parts.next()?;
            let hex = parts.next()?;
            if reads.contains(&ty) && ty != Kind::GetObj.wire() {
                return None;
            }
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
                .collect();
            Some(normal(ty, &bytes))
        })
        .collect()
}

fn ours(m: Msg) -> (u16, Vec<u8>, Vec<Node>) {
    let wire = m.finish(1);
    let ty = u16::from_ne_bytes([wire[4], wire[5]]);
    normal(ty, &wire[16..])
}

fn assert_golden(text: &str, built: Vec<Msg>) {
    let want = golden_writes(text);
    let got: Vec<_> = built.into_iter().map(ours).collect();
    assert_eq!(got, want);
}

/// The messages named `op` of a fresh create batch at level 2 (`Msg` is not `Clone`).
fn create_ops(op: &str) -> Vec<Msg> {
    let (batch, _) = Mirror::default().plan_create(&[2]).expect("create plans");
    find(batch, op)
}

fn find(batch: Batch, op: &str) -> Vec<Msg> {
    batch
        .into_iter()
        .filter(|(o, _)| *o == op)
        .map(|(_, m)| m)
        .collect()
}

#[test]
fn table_has_the_owner_flag() {
    assert_golden(golden!("g01-table-owner"), vec![msg::new_table(TABLE)]);
}

#[test]
fn create_has_no_persist_flag_and_refuses_level_nine() {
    let (got, _, _) = ours(msg::new_table(TABLE));
    assert_eq!(got, Kind::NewTable.wire());
    let nodes = parse(&msg::new_table(TABLE).finish(1)[20..]);
    assert!(nodes.contains(&Node::Leaf(
        2,
        msg::NFT_TABLE_F_OWNER.to_be_bytes().to_vec()
    )));
    assert!(Mirror::default().plan_create(&[2, 9]).is_err());
    assert!(Mirror::default().plan_create(&[0]).is_err());
}

#[test]
fn out_chain_accepts_loopback_and_never_ports_first() {
    let (batch, _) = Mirror::default().plan_create(&[2]).expect("plans");
    let ops: Vec<&str> = batch.iter().map(|(op, _)| *op).collect();
    let loopback = ops.iter().position(|o| *o == "loopback line");
    let ports = ops.iter().position(|o| *o == "never ports");
    let vmap = ops.iter().position(|o| *o == "vmap line");
    assert!(
        loopback < ports && ports < vmap && vmap.is_some(),
        "{ops:?}"
    );
    assert_eq!(ops[0], "new table");
    assert_golden(golden!("g02-chain-out"), create_ops("new chain out"));
    assert_golden(golden!("g11-rule-loopback"), create_ops("loopback line"));
    assert_golden(golden!("g12-rule-never-ports"), create_ops("never ports"));
}

#[test]
fn vmap_jumps_by_cgroup() {
    assert_golden(golden!("g10-map-level2"), create_ops("new map"));
    assert_golden(golden!("g13-rule-vmap"), create_ops("vmap line"));
    let (_, mirror) = Mirror::default().plan_create(&[2]).expect("create plans");
    let app = AppChain(1);
    let (_, mirror) = mirror
        .plan_app(
            app,
            &[ChainRule {
                id: RuleId(1),
                dest: ChainDest::All,
            }],
        )
        .expect("plans");
    let (batch, mirror) = mirror.plan_cgroup(2, GOLDEN_CGROUP, app).expect("plans");
    assert_golden(golden!("g20-elem-vmap"), find(batch, "add map element"));
    let (batch, _) = mirror.plan_remove_cgroup(2, GOLDEN_CGROUP).expect("plans");
    let want: Vec<_> = golden_writes(golden!("g25-del-elem-vmap"))
        .into_iter()
        .filter(|(ty, _, _)| *ty == Kind::DelSetElem.wire())
        .collect();
    let got: Vec<_> = find(batch, "delete map element")
        .into_iter()
        .map(ours)
        .collect();
    assert_eq!(got, want);
}

#[test]
fn a_new_level_adds_its_map_with_the_element() {
    let (_, mirror) = Mirror::default().plan_create(&[2]).expect("plans");
    let app = AppChain(1);
    let (_, mirror) = mirror
        .plan_app(
            app,
            &[ChainRule {
                id: RuleId(1),
                dest: ChainDest::All,
            }],
        )
        .expect("plans");
    let (batch, mirror) = mirror.plan_cgroup(5, 77, app).expect("plans");
    let ops: Vec<&str> = batch.iter().map(|(op, _)| *op).collect();
    assert_eq!(ops, ["new map", "vmap line", "add map element"]);
    let (batch, _) = mirror.plan_cgroup(5, 77, app).expect("plans");
    assert!(batch.is_empty());
    assert!(Mirror::default().plan_cgroup(2, 1, app).is_err());
}

#[test]
fn address_set_has_timeouts() {
    assert_golden(
        golden!("g06-set-addr4-timeout"),
        vec![msg::new_set(TABLE, "r1_4", SetKind::Addr4Timeout, 1)],
    );
    assert_golden(
        golden!("g07-set-addr6-timeout"),
        vec![msg::new_set(TABLE, "r1_6", SetKind::Addr6Timeout, 1)],
    );
    let six = Duration::from_secs(360);
    assert_golden(
        golden!("g21-elem-addr4-timeout"),
        vec![msg::add_addr_elems(
            TABLE,
            "r1_4",
            &[(IpAddr::V4(Ipv4Addr::new(10, 99, 0, 7)), six)],
        )],
    );
    let v6: Ipv6Addr = "2001:db8::7".parse().expect("an address");
    assert_golden(
        golden!("g22-elem-addr6-timeout"),
        vec![msg::add_addr_elems(TABLE, "r1_6", &[(IpAddr::V6(v6), six)])],
    );
}

#[test]
fn app_chain_lines_match_nft() {
    assert_golden(
        golden!("g03-chain-app"),
        vec![msg::new_chain(TABLE, "app_1")],
    );
    assert_golden(golden!("g05-counter"), vec![msg::new_counter(TABLE, "r1")]);
    assert_golden(
        golden!("g15-rule-dest4"),
        vec![msg::rule_daddr_set(
            TABLE, "app_1", false, "r1_4", 1, "r1", "rej",
        )],
    );
    assert_golden(
        golden!("g16-rule-dest6"),
        vec![msg::rule_daddr_set(
            TABLE, "app_1", true, "r1_6", 2, "r1", "rej",
        )],
    );
    assert_golden(
        golden!("g17-rule-all"),
        vec![msg::rule_all(TABLE, "app_1", "r1", "rej")],
    );
    assert_golden(
        golden!("g27-flush-chain"),
        vec![msg::flush_chain(TABLE, "app_1")],
    );
    assert_golden(
        golden!("g28-delete-chain"),
        vec![msg::del_chain(TABLE, "app_1")],
    );
    assert_golden(golden!("g26-list-counters"), vec![msg::get_counters(TABLE)]);
}

#[test]
fn reject_chain_resets_tcp() {
    assert_golden(golden!("g04-chain-rej"), vec![msg::new_chain(TABLE, "rej")]);
    assert_golden(
        golden!("g18-rule-rej-tcp"),
        vec![msg::rule_reject_tcp(TABLE, "rej")],
    );
    assert_golden(
        golden!("g19-rule-rej-icmpx"),
        vec![msg::rule_reject_icmpx(TABLE, "rej")],
    );
}

#[test]
fn whole_network_line_comes_last_and_replace_keeps_counters() {
    let (_, mirror) = Mirror::default().plan_create(&[2]).expect("plans");
    let app = AppChain(3);
    let all = ChainRule {
        id: RuleId(1),
        dest: ChainDest::All,
    };
    let names = ChainRule {
        id: RuleId(2),
        dest: ChainDest::Names,
    };
    let net = ChainRule {
        id: RuleId(3),
        dest: ChainDest::Addr(IpNet::parse("10.0.0.0/8").expect("a network")),
    };
    let (batch, mirror) = mirror
        .plan_app(app, &[all.clone(), names.clone(), net.clone()])
        .expect("plans");
    let lines: Vec<&str> = batch
        .iter()
        .map(|(op, _)| *op)
        .filter(|op| op.ends_with("line"))
        .collect();
    assert_eq!(
        lines,
        ["name line", "name line", "address line", "all line"]
    );
    let (batch, mirror) = mirror.plan_app(app, &[names.clone(), net]).expect("plans");
    let ops: Vec<&str> = batch.iter().map(|(op, _)| *op).collect();
    assert_eq!(ops[0], "flush chain");
    assert_eq!(ops.iter().filter(|o| **o == "new counter").count(), 0);
    assert_eq!(ops.iter().filter(|o| **o == "delete counter").count(), 1);
    assert!(mirror.plan_addrs(RuleId(2), &[]).is_ok());
    assert!(mirror.plan_addrs(RuleId(3), &[]).is_err());
    let (batch, _) = mirror.plan_remove_app(app).expect("plans");
    let ops: Vec<&str> = batch.iter().map(|(op, _)| *op).collect();
    let flush = ops.iter().position(|o| *o == "flush chain");
    let sets = ops.iter().position(|o| *o == "delete set");
    assert!(flush < sets && sets.is_some(), "{ops:?}");
}

#[test]
fn counter_replies_parse() {
    // NEWOBJ reply body (after nfgenmsg): table, name r7, type counter, data { bytes 9, packets 4 }.
    let mut m = Msg::new(Kind::NewObj, 0);
    m.str(1, TABLE)
        .str(2, "r7")
        .u32(3, 1)
        .begin(4)
        .u64(1, 9)
        .u64(2, 4)
        .end();
    let wire = m.finish(1);
    assert_eq!(parse_counter(&wire[20..]), Some((RuleId(7), 4)));
    assert_eq!(parse_counter(&wire[20..30]), None);
}

#[test]
fn elements_carry_their_expiration() {
    let wire = msg::add_addr_elems(
        TABLE,
        "r1_4",
        &[(
            IpAddr::V4(Ipv4Addr::new(10, 99, 0, 7)),
            Duration::from_secs(360),
        )],
    )
    .finish(1);
    let nodes = parse(&wire[20..]);
    let Some(Node::Nest(3, elems)) = nodes.iter().find(|n| matches!(n, Node::Nest(3, _))) else {
        panic!("no element list: {nodes:?}")
    };
    let Some(Node::Nest(_, attrs)) = elems.first() else {
        panic!("no element")
    };
    let ms = 360_000u64.to_be_bytes().to_vec();
    assert!(attrs.contains(&Node::Leaf(4, ms.clone())), "{attrs:?}");
    assert!(attrs.contains(&Node::Leaf(5, ms)), "{attrs:?}");
}
