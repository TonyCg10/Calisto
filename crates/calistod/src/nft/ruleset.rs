//! The table `inet calisto` over a netlink socket: a mirror of what was built, batches planned from it,
//! and the socket that owns the table for the life of the process (spec B6, B16).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use calisto_core::netrule::RuleId;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::msg::{self, Msg, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, SetKind};
use super::{AppChain, ChainDest, ChainRule, MAX_LEVEL, NEVER_PORTS, NftError, Ruleset, TABLE};

const OUT: &str = "out";
const REJ: &str = "rej";
/// One batch carries at most this many bytes; the largest calistod builds is a few KiB.
const MAX_BATCH: usize = 256 * 1024;
const MAX_REPLY: usize = 256 * 1024;
const ELEMS_PER_MESSAGE: usize = 256;
const REPLY_DEADLINE: Duration = Duration::from_secs(2);
/// A counter dump is read up to this many messages.
const MAX_DUMP_MESSAGES: usize = 4096;

fn map_name(level: u8) -> String {
    format!("apps_l{level}")
}

fn set_name(rule: RuleId, v6: bool) -> String {
    format!("r{}_{}", rule.0, if v6 { 6 } else { 4 })
}

fn counter_name(rule: RuleId) -> String {
    format!("r{}", rule.0)
}

fn bad(op: &'static str) -> NftError {
    NftError { op, errno: 22 }
}

/// What calistod built in the table; batches are planned against it and it changes only after the
/// kernel accepted a batch.
#[derive(Debug, Default, Clone)]
pub struct Mirror {
    created: bool,
    /// Level to the id its map had in its creating batch.
    levels: BTreeMap<u8, u32>,
    apps: BTreeMap<AppChain, Vec<ChainRule>>,
    cgroups: BTreeMap<(u8, u64), AppChain>,
    next_id: u32,
}

/// Messages of one batch, each named by the operation an error reports.
pub type Batch = Vec<(&'static str, Msg)>;

impl Mirror {
    fn id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.next_id
    }

    fn level_lines(&mut self, level: u8, batch: &mut Batch) -> u32 {
        let id = self.id();
        batch.push((
            "new map",
            msg::new_set(TABLE, &map_name(level), SetKind::CgroupMap, id),
        ));
        batch.push((
            "vmap line",
            msg::rule_vmap(TABLE, OUT, level, &map_name(level), id),
        ));
        id
    }

    /// The table, the reject chain, the output chain with its accept lines first, and the maps.
    ///
    /// # Errors
    /// A level is out of range, or the table exists already.
    pub fn plan_create(&mut self, levels: &[u8]) -> Result<(Batch, Mirror), NftError> {
        if self.created {
            return Err(NftError {
                op: "create",
                errno: 17,
            });
        }
        let mut next = self.clone();
        let mut batch: Batch = vec![
            ("new table", msg::new_table(TABLE)),
            ("new chain rej", msg::new_chain(TABLE, REJ)),
            ("reject tcp", msg::rule_reject_tcp(TABLE, REJ)),
            ("reject icmpx", msg::rule_reject_icmpx(TABLE, REJ)),
            ("new chain out", msg::new_output_chain(TABLE, OUT)),
            ("loopback line", msg::rule_loopback(TABLE, OUT)),
        ];
        let ids = (next.id(), next.id());
        for m in msg::rule_never_ports(TABLE, OUT, &NEVER_PORTS, ids) {
            batch.push(("never ports", m));
        }
        let unique: BTreeSet<u8> = levels.iter().copied().collect();
        for level in unique {
            if !(1..=MAX_LEVEL).contains(&level) {
                return Err(bad("create"));
            }
            let id = next.level_lines(level, &mut batch);
            next.levels.insert(level, id);
        }
        next.created = true;
        Ok((batch, next))
    }

    fn rule_lines(
        app: AppChain,
        rules: &[ChainRule],
        ids: &BTreeMap<(RuleId, bool), u32>,
    ) -> Batch {
        let chain = app.name();
        let mut batch = Batch::new();
        let ordered = rules
            .iter()
            .filter(|r| r.dest != ChainDest::All)
            .chain(rules.iter().filter(|r| r.dest == ChainDest::All));
        for rule in ordered {
            let counter = counter_name(rule.id);
            match &rule.dest {
                ChainDest::All => {
                    batch.push(("all line", msg::rule_all(TABLE, &chain, &counter, REJ)));
                }
                ChainDest::Names => {
                    for v6 in [false, true] {
                        let id = ids.get(&(rule.id, v6)).copied().unwrap_or(0);
                        batch.push((
                            "name line",
                            msg::rule_daddr_set(
                                TABLE,
                                &chain,
                                v6,
                                &set_name(rule.id, v6),
                                id,
                                &counter,
                                REJ,
                            ),
                        ));
                    }
                }
                ChainDest::Addr(net) => batch.push((
                    "address line",
                    msg::rule_daddr_net(TABLE, &chain, net, &counter, REJ),
                )),
            }
        }
        batch
    }

    fn drop_rule_objects(rule: &ChainRule, batch: &mut Batch) {
        if rule.dest == ChainDest::Names {
            for v6 in [false, true] {
                batch.push(("delete set", msg::del_set(TABLE, &set_name(rule.id, v6))));
            }
        }
        batch.push((
            "delete counter",
            msg::del_counter(TABLE, &counter_name(rule.id)),
        ));
    }

    /// Creates or replaces the chain of `app`. Counters and sets of rules present before and after stay.
    ///
    /// # Errors
    /// No table, or a rule id appears twice.
    pub fn plan_app(
        &self,
        app: AppChain,
        rules: &[ChainRule],
    ) -> Result<(Batch, Mirror), NftError> {
        if !self.created {
            return Err(NftError {
                op: "add_app",
                errno: 2,
            });
        }
        let unique: BTreeSet<RuleId> = rules.iter().map(|r| r.id).collect();
        if unique.len() != rules.len() {
            return Err(bad("add_app"));
        }
        let mut next = self.clone();
        let mut batch = Batch::new();
        let old = self.apps.get(&app);
        let had = |rule: &ChainRule| old.is_some_and(|o| o.contains(rule));
        match old {
            Some(old) => {
                batch.push(("flush chain", msg::flush_chain(TABLE, &app.name())));
                for rule in old.iter().filter(|r| !rules.contains(r)) {
                    Self::drop_rule_objects(rule, &mut batch);
                }
            }
            None => batch.push(("new chain", msg::new_chain(TABLE, &app.name()))),
        }
        let mut ids = BTreeMap::new();
        for rule in rules.iter().filter(|r| !had(r)) {
            batch.push((
                "new counter",
                msg::new_counter(TABLE, &counter_name(rule.id)),
            ));
            if rule.dest == ChainDest::Names {
                for (v6, kind) in [
                    (false, SetKind::Addr4Timeout),
                    (true, SetKind::Addr6Timeout),
                ] {
                    let id = next.id();
                    ids.insert((rule.id, v6), id);
                    batch.push((
                        "new set",
                        msg::new_set(TABLE, &set_name(rule.id, v6), kind, id),
                    ));
                }
            }
        }
        batch.extend(Self::rule_lines(app, rules, &ids));
        next.apps.insert(app, rules.to_vec());
        Ok((batch, next))
    }

    /// # Errors
    /// No table.
    pub fn plan_remove_app(&self, app: AppChain) -> Result<(Batch, Mirror), NftError> {
        if !self.created {
            return Err(NftError {
                op: "remove_app",
                errno: 2,
            });
        }
        let mut next = self.clone();
        let mut batch = Batch::new();
        let Some(rules) = next.apps.remove(&app) else {
            return Ok((batch, next));
        };
        for ((level, cgroup), _) in self.cgroups.iter().filter(|(_, a)| **a == app) {
            batch.push((
                "delete map element",
                msg::del_cgroup_elem(TABLE, &map_name(*level), *cgroup),
            ));
        }
        next.cgroups.retain(|_, a| *a != app);
        batch.push(("flush chain", msg::flush_chain(TABLE, &app.name())));
        batch.push(("delete chain", msg::del_chain(TABLE, &app.name())));
        for rule in &rules {
            Self::drop_rule_objects(rule, &mut batch);
        }
        Ok((batch, next))
    }

    /// # Errors
    /// No table, a level out of range, or no chain for `app`.
    pub fn plan_cgroup(
        &self,
        level: u8,
        cgroup: u64,
        app: AppChain,
    ) -> Result<(Batch, Mirror), NftError> {
        if !self.created || !self.apps.contains_key(&app) {
            return Err(NftError {
                op: "add_cgroup",
                errno: 2,
            });
        }
        if !(1..=MAX_LEVEL).contains(&level) {
            return Err(bad("add_cgroup"));
        }
        let mut next = self.clone();
        let mut batch = Batch::new();
        match self.cgroups.get(&(level, cgroup)) {
            Some(now) if *now == app => return Ok((batch, next)),
            Some(_) => batch.push((
                "delete map element",
                msg::del_cgroup_elem(TABLE, &map_name(level), cgroup),
            )),
            None => {}
        }
        if !next.levels.contains_key(&level) {
            let id = next.level_lines(level, &mut batch);
            next.levels.insert(level, id);
        }
        batch.push((
            "add map element",
            msg::add_cgroup_elem(TABLE, &map_name(level), cgroup, &app.name()),
        ));
        next.cgroups.insert((level, cgroup), app);
        Ok((batch, next))
    }

    /// # Errors
    /// No table.
    pub fn plan_remove_cgroup(&self, level: u8, cgroup: u64) -> Result<(Batch, Mirror), NftError> {
        if !self.created {
            return Err(NftError {
                op: "remove_cgroup",
                errno: 2,
            });
        }
        let mut next = self.clone();
        let mut batch = Batch::new();
        if next.cgroups.remove(&(level, cgroup)).is_some() {
            batch.push((
                "delete map element",
                msg::del_cgroup_elem(TABLE, &map_name(level), cgroup),
            ));
        }
        Ok((batch, next))
    }

    /// # Errors
    /// The rule has no name sets.
    pub fn plan_addrs(
        &self,
        rule: RuleId,
        addrs: &[(IpAddr, Duration)],
    ) -> Result<Batch, NftError> {
        let named = self
            .apps
            .values()
            .flatten()
            .any(|r| r.id == rule && r.dest == ChainDest::Names);
        if !named {
            return Err(NftError {
                op: "add_addrs",
                errno: 2,
            });
        }
        let mut batch = Batch::new();
        for v6 in [false, true] {
            let part: Vec<(IpAddr, Duration)> = addrs
                .iter()
                .copied()
                .filter(|(a, _)| a.is_ipv6() == v6)
                .collect();
            // An attribute's length is a u16: 256 elements stay well under it for either family.
            for chunk in part.chunks(ELEMS_PER_MESSAGE) {
                batch.push((
                    "add addresses",
                    msg::add_addr_elems(TABLE, &set_name(rule, v6), chunk),
                ));
            }
        }
        Ok(batch)
    }
}

/// The netlink socket and the mirror. Dropping it (or the process ending) deletes the table.
pub struct NetlinkRuleset {
    sock: OwnedFd,
    seq: u32,
    mirror: Mirror,
}

impl NetlinkRuleset {
    /// Opens the `NETLINK_NETFILTER` socket that will own the table.
    ///
    /// # Errors
    /// The socket cannot be made (no `CAP_NET_ADMIN` shows later, at `create`).
    pub fn open() -> Result<Self, NftError> {
        let sock = rustix::net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            Some(netlink::NETFILTER),
        )
        .map_err(|e| NftError {
            op: "socket",
            errno: e.raw_os_error(),
        })?;
        rustix::net::bind(&sock, &SocketAddrNetlink::new(0, 0)).map_err(|e| NftError {
            op: "bind",
            errno: e.raw_os_error(),
        })?;
        rustix::net::sockopt::set_socket_timeout(
            &sock,
            rustix::net::sockopt::Timeout::Recv,
            Some(Duration::from_millis(250)),
        )
        .map_err(|e| NftError {
            op: "timeout",
            errno: e.raw_os_error(),
        })?;
        Ok(Self {
            sock,
            seq: 0,
            mirror: Mirror::default(),
        })
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    /// Sends one batch and waits for the kernel's answer to each message (each carries `NLM_F_ACK`).
    fn send(&mut self, batch: Batch) -> Result<(), NftError> {
        if batch.is_empty() {
            return Ok(());
        }
        // nfnetlink reports a failed commit, a missing subsystem or EPERM on the begin message alone.
        let begin = self.next_seq();
        let mut wire = Msg::batch(NFNL_MSG_BATCH_BEGIN).finish(begin);
        let mut ops = BTreeMap::new();
        for (op, m) in batch {
            let seq = self.next_seq();
            ops.insert(seq, op);
            wire.extend(m.finish(seq));
        }
        wire.extend(Msg::batch(NFNL_MSG_BATCH_END).finish(self.next_seq()));
        if wire.len() > MAX_BATCH {
            return Err(NftError {
                op: "batch size",
                errno: 7,
            });
        }
        let kernel = SocketAddrNetlink::new(0, 0);
        rustix::net::sendto(&self.sock, &wire, SendFlags::empty(), &kernel).map_err(|e| {
            NftError {
                op: "send",
                errno: e.raw_os_error(),
            }
        })?;
        let deadline = Instant::now() + REPLY_DEADLINE;
        let mut first_error = None;
        let mut buf = vec![0u8; MAX_REPLY];
        while !ops.is_empty() && Instant::now() < deadline {
            let n = match rustix::net::recv(&self.sock, &mut buf, RecvFlags::empty()) {
                Ok((n, _)) => n,
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    return Err(NftError {
                        op: "recv",
                        errno: e.raw_os_error(),
                    });
                }
            };
            for (seq, errno) in acks(&buf[..n.min(buf.len())]) {
                if seq == begin && errno != 0 {
                    return Err(first_error.unwrap_or(NftError { op: "batch", errno }));
                }
                if let Some(op) = ops.remove(&seq)
                    && errno != 0
                    && first_error.is_none()
                {
                    first_error = Some(NftError { op, errno });
                }
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        if let Some(op) = ops.values().next() {
            return Err(NftError { op, errno: 62 });
        }
        Ok(())
    }

    fn dump_counters(&mut self) -> Result<Vec<(RuleId, u64)>, NftError> {
        let seq = self.next_seq();
        let wire = msg::get_counters(TABLE).finish(seq);
        let kernel = SocketAddrNetlink::new(0, 0);
        rustix::net::sendto(&self.sock, &wire, SendFlags::empty(), &kernel).map_err(|e| {
            NftError {
                op: "send",
                errno: e.raw_os_error(),
            }
        })?;
        let deadline = Instant::now() + REPLY_DEADLINE;
        let mut out = Vec::new();
        let mut seen = 0usize;
        let mut buf = vec![0u8; MAX_REPLY];
        while Instant::now() < deadline && seen < MAX_DUMP_MESSAGES {
            let n = match rustix::net::recv(&self.sock, &mut buf, RecvFlags::empty()) {
                Ok((n, _)) => n,
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    return Err(NftError {
                        op: "recv",
                        errno: e.raw_os_error(),
                    });
                }
            };
            match parse_dump(&buf[..n.min(buf.len())], seq, &mut out, &mut seen) {
                Dump::More => {}
                Dump::Done => return Ok(out),
                Dump::Error(errno) => {
                    return Err(NftError {
                        op: "list counters",
                        errno,
                    });
                }
            }
        }
        Err(NftError {
            op: "list counters",
            errno: 62,
        })
    }

    fn apply(&mut self, planned: Result<(Batch, Mirror), NftError>) -> Result<(), NftError> {
        let (batch, next) = planned?;
        self.send(batch)?;
        self.mirror = next;
        Ok(())
    }
}

impl Ruleset for NetlinkRuleset {
    fn create(&mut self, levels: &[u8]) -> Result<(), NftError> {
        let planned = self.mirror.plan_create(levels);
        self.apply(planned)
    }

    fn add_app(&mut self, app: AppChain, rules: &[ChainRule]) -> Result<(), NftError> {
        let planned = self.mirror.plan_app(app, rules);
        self.apply(planned)
    }

    fn remove_app(&mut self, app: AppChain) -> Result<(), NftError> {
        let planned = self.mirror.plan_remove_app(app);
        self.apply(planned)
    }

    fn add_cgroup(&mut self, level: u8, cgroup: u64, app: AppChain) -> Result<(), NftError> {
        let planned = self.mirror.plan_cgroup(level, cgroup, app);
        self.apply(planned)
    }

    fn remove_cgroup(&mut self, level: u8, cgroup: u64) -> Result<(), NftError> {
        let planned = self.mirror.plan_remove_cgroup(level, cgroup);
        self.apply(planned)
    }

    fn add_addrs(&mut self, rule: RuleId, addrs: &[(IpAddr, Duration)]) -> Result<(), NftError> {
        let batch = self.mirror.plan_addrs(rule, addrs)?;
        self.send(batch)
    }

    fn counters(&mut self) -> Result<Vec<(RuleId, u64)>, NftError> {
        if !self.mirror.created {
            return Ok(Vec::new());
        }
        self.dump_counters()
    }
}

// ------------------------------------------------------------ replies

/// Netlink messages of one datagram: (type, seq, payload). Stops at the first malformed header.
fn messages(buf: &[u8]) -> Vec<(u16, u32, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(head) = buf.get(at..at + 16) {
        let len = u32::from_ne_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if len < 16 {
            break;
        }
        let Some(body) = buf.get(at + 16..at + len) else {
            break;
        };
        let ty = u16::from_ne_bytes([head[4], head[5]]);
        let seq = u32::from_ne_bytes([head[8], head[9], head[10], head[11]]);
        out.push((ty, seq, body));
        at += (len + 3) & !3;
    }
    out
}

/// `(seq, errno)` of every `NLMSG_ERROR` (errno 0 is an ack).
fn acks(buf: &[u8]) -> Vec<(u32, i32)> {
    messages(buf)
        .into_iter()
        .filter(|(ty, _, _)| *ty == msg::NLMSG_ERROR)
        .filter_map(|(_, seq, body)| {
            let code = body.get(0..4)?;
            let code = i32::from_ne_bytes([code[0], code[1], code[2], code[3]]);
            Some((seq, code.saturating_neg()))
        })
        .collect()
}

/// Attributes of one level: (type without flags, data).
fn attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(head) = buf.get(at..at + 4) {
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]]));
        if len < 4 {
            break;
        }
        let Some(data) = buf.get(at + 4..at + len) else {
            break;
        };
        out.push((u16::from_ne_bytes([head[2], head[3]]) & 0x3fff, data));
        at += (len + 3) & !3;
    }
    out
}

enum Dump {
    More,
    Done,
    Error(i32),
}

fn parse_dump(buf: &[u8], seq: u32, out: &mut Vec<(RuleId, u64)>, seen: &mut usize) -> Dump {
    for (ty, got, body) in messages(buf) {
        if got != seq {
            continue;
        }
        *seen += 1;
        match ty {
            msg::NLMSG_DONE => return Dump::Done,
            msg::NLMSG_ERROR => {
                let errno = body.get(0..4).map_or(0, |c| {
                    i32::from_ne_bytes([c[0], c[1], c[2], c[3]]).saturating_neg()
                });
                if errno != 0 {
                    return Dump::Error(errno);
                }
            }
            _ => {
                if let Some(counter) = body.get(4..).and_then(parse_counter) {
                    out.push(counter);
                }
            }
        }
    }
    Dump::More
}

/// A `NEWOBJ` reply body (after `nfgenmsg`): the name `r<k>` and its packet count.
fn parse_counter(body: &[u8]) -> Option<(RuleId, u64)> {
    let top = attrs(body);
    let name = top.iter().find(|(t, _)| *t == 2)?.1;
    let name = std::str::from_utf8(name.split(|b| *b == 0).next()?).ok()?;
    let id: u32 = name.strip_prefix('r')?.parse().ok()?;
    let data = top.iter().find(|(t, _)| *t == 4)?.1;
    let packets = attrs(data).into_iter().find(|(t, _)| *t == 2)?.1;
    let packets: [u8; 8] = packets.try_into().ok()?;
    Some((RuleId(id), u64::from_be_bytes(packets)))
}

#[cfg(test)]
#[path = "golden_tests.rs"]
mod golden_tests;
