//! Wire records of the eBPF programs (connection event, task record, socket record, new cgroup), decoded
//! from bytes.
//!
//! | Record | Size | Where |
//! |---|---|---|
//! | connection event | 312 | ring buffer `events` |
//! | task record | 272 | iterator `exe_by_task` |
//! | socket record | 32 | iterator `socks_by_task` |
//! | cgroup event: `cgroup` u64, `level` u32, pad u32, `name` 64 bytes NUL-terminated | 80 | ring buffer `cgroups` |

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use calisto_proto::Proto;

pub const EVENT_SIZE: usize = 312;
pub const TASK_SIZE: usize = 272;
pub const SOCK_SIZE: usize = 32;
pub const CGROUP_EVENT_SIZE: usize = 80;
const CGROUP_NAME_AT: usize = 16;

const PARTS: usize = 8;
const PART_LEN: usize = 32;
const PATH_AT: usize = 56;
const TASK_PATH_LEN: usize = 256;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// A connection the kernel programs saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    /// Nanoseconds, kernel clock.
    pub ts: u64,
    pub cgroup: u64,
    pub tgid: u32,
    pub uid: u32,
    pub addr: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub exe_ino: u64,
    /// Dentry names, leaf first, as many as the record held (0 to 8).
    pub path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRecord {
    pub tgid: u32,
    pub exe_ino: u64,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SockRecord {
    pub tgid: u32,
    pub uid: u32,
    /// Local address.
    pub addr: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub state: u8,
}

fn array<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    array(b, at).map(u16::from_ne_bytes)
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    array(b, at).map(u32::from_ne_bytes)
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    array(b, at).map(u64::from_ne_bytes)
}

fn address(family: u16, raw: [u8; 16]) -> Option<IpAddr> {
    match family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))),
        AF_INET6 => {
            let v6 = Ipv6Addr::from(raw);
            Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4))
        }
        _ => None,
    }
}

fn protocol(byte: u8) -> Option<Proto> {
    match byte {
        6 => Some(Proto::Tcp),
        17 => Some(Proto::Udp),
        _ => None,
    }
}

/// Up to the first NUL, or the whole field when it has none. Invalid UTF-8 becomes U+FFFD.
fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(field.get(..end).unwrap_or_default()).into_owned()
}

/// A cgroup the kernel just made (tracepoint `cgroup_mkdir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupEvent {
    /// The cgroup id: the inode of its directory under the cgroup2 mount.
    pub cgroup: u64,
    pub level: u32,
    /// The last path component, as systemd wrote it (still escaped).
    pub name: String,
}

/// `None` for a record of the wrong size, an empty name or one that is not UTF-8.
#[must_use]
pub fn decode_cgroup_event(bytes: &[u8]) -> Option<CgroupEvent> {
    if bytes.len() != CGROUP_EVENT_SIZE {
        return None;
    }
    let cgroup = u64::from_ne_bytes(bytes.get(0..8)?.try_into().ok()?);
    let level = u32::from_ne_bytes(bytes.get(8..12)?.try_into().ok()?);
    let raw = bytes.get(CGROUP_NAME_AT..)?;
    let end = raw.iter().position(|b| *b == 0)?;
    let name = std::str::from_utf8(&raw[..end]).ok()?;
    (!name.is_empty()).then(|| CgroupEvent {
        cgroup,
        level,
        name: name.to_owned(),
    })
}

/// `None` unless `bytes` is exactly one record with a known family and protocol and `parts` of 0 to 8.
#[must_use]
pub fn decode_event(bytes: &[u8]) -> Option<RawEvent> {
    if bytes.len() != EVENT_SIZE {
        return None;
    }
    let parts = usize::from(*bytes.get(29)?);
    if parts > PARTS {
        return None;
    }
    let addr = address(u16_at(bytes, 24)?, array(bytes, 32)?)?;
    let proto = protocol(*bytes.get(28)?)?;
    let mut path = Vec::with_capacity(parts);
    for i in 0..parts {
        let at = PATH_AT + i * PART_LEN;
        path.push(cstr(bytes.get(at..at + PART_LEN)?));
    }
    Some(RawEvent {
        ts: u64_at(bytes, 0)?,
        cgroup: u64_at(bytes, 8)?,
        tgid: u32_at(bytes, 16)?,
        uid: u32_at(bytes, 20)?,
        addr,
        port: u16_at(bytes, 26)?,
        proto,
        exe_ino: u64_at(bytes, 48)?,
        path,
    })
}

/// Concatenated task records; a trailing partial record is ignored, a record with an empty path is skipped.
#[must_use]
pub fn decode_tasks(bytes: &[u8]) -> Vec<TaskRecord> {
    bytes
        .as_chunks::<TASK_SIZE>()
        .0
        .iter()
        .filter_map(|rec| {
            let path = cstr(rec.get(16..16 + TASK_PATH_LEN)?);
            (!path.is_empty()).then_some(TaskRecord {
                tgid: u32_at(rec, 0)?,
                exe_ino: u64_at(rec, 8)?,
                path,
            })
        })
        .collect()
}

/// Concatenated socket records; a trailing partial record and records of another family or protocol are skipped.
#[must_use]
pub fn decode_socks(bytes: &[u8]) -> Vec<SockRecord> {
    bytes
        .as_chunks::<SOCK_SIZE>()
        .0
        .iter()
        .filter_map(|rec| {
            Some(SockRecord {
                tgid: u32_at(rec, 0)?,
                uid: u32_at(rec, 4)?,
                addr: address(u16_at(rec, 8)?, array(rec, 16)?)?,
                port: u16_at(rec, 10)?,
                proto: protocol(*rec.get(12)?)?,
                state: *rec.get(13)?,
            })
        })
        .collect()
}

impl RawEvent {
    /// Root to leaf, `/`-joined with a leading `/`. The root name and empty names are dropped, and so is a
    /// first component that is exactly `@` (the btrfs subvolume). `None` when nothing is left.
    #[must_use]
    pub fn walked_path(&self) -> Option<String> {
        let mut parts: Vec<&str> = self
            .path
            .iter()
            .rev()
            .map(String::as_str)
            .filter(|p| !p.is_empty() && *p != "/")
            .collect();
        if parts.first() == Some(&"@") {
            parts.remove(0);
        }
        if parts.is_empty() {
            return None;
        }
        Some(format!("/{}", parts.join("/")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event_bytes(family: u16, proto: u8, parts: u8, names: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![0u8; EVENT_SIZE];
        b[0..8].copy_from_slice(&123_456_789u64.to_ne_bytes());
        b[8..16].copy_from_slice(&77u64.to_ne_bytes());
        b[16..20].copy_from_slice(&4242u32.to_ne_bytes());
        b[20..24].copy_from_slice(&1000u32.to_ne_bytes());
        b[24..26].copy_from_slice(&family.to_ne_bytes());
        b[26..28].copy_from_slice(&443u16.to_ne_bytes());
        b[28] = proto;
        b[29] = parts;
        b[48..56].copy_from_slice(&99u64.to_ne_bytes());
        for (i, n) in names.iter().enumerate() {
            let at = PATH_AT + i * PART_LEN;
            b[at..at + n.len()].copy_from_slice(n);
        }
        b
    }

    fn v4(b: &mut [u8], a: [u8; 4]) {
        b[32..36].copy_from_slice(&a);
    }

    #[test]
    fn decodes_a_fixed_event() {
        let mut b = event_bytes(2, 6, 4, &[b"floorp", b"bin", b"usr", b"/"]);
        v4(&mut b, [142, 250, 1, 93]);
        let e = decode_event(&b).unwrap();
        assert_eq!(e.ts, 123_456_789);
        assert_eq!((e.cgroup, e.tgid, e.uid), (77, 4242, 1000));
        assert_eq!(e.addr, "142.250.1.93".parse::<IpAddr>().unwrap());
        assert_eq!((e.port, e.proto, e.exe_ino), (443, Proto::Tcp, 99));
        assert_eq!(e.path, ["floorp", "bin", "usr", "/"]);
        assert_eq!(e.walked_path().as_deref(), Some("/usr/bin/floorp"));
    }

    #[test]
    fn v6_and_mapped() {
        let mut b = event_bytes(10, 17, 0, &[]);
        b[32..48].copy_from_slice(&"2607:f8b0::200e".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            decode_event(&b).unwrap().addr,
            "2607:f8b0::200e".parse::<IpAddr>().unwrap()
        );
        b[32..48].copy_from_slice(&"::ffff:10.1.2.3".parse::<Ipv6Addr>().unwrap().octets());
        let e = decode_event(&b).unwrap();
        assert_eq!(e.addr, "10.1.2.3".parse::<IpAddr>().unwrap());
        assert_eq!(e.proto, Proto::Udp);
        assert_eq!(e.walked_path(), None);
    }

    #[test]
    fn short_and_oversized_are_refused() {
        let b = event_bytes(2, 6, 1, &[b"a"]);
        assert!(decode_event(&b[..EVENT_SIZE - 1]).is_none());
        assert!(decode_event(&[]).is_none());
        let mut big = b.clone();
        big.push(0);
        assert!(decode_event(&big).is_none());
        assert!(decode_event(&b).is_some());
    }

    #[test]
    fn bad_fields_are_refused() {
        assert!(decode_event(&event_bytes(2, 6, 9, &[])).is_none());
        assert!(decode_event(&event_bytes(2, 6, 255, &[])).is_none());
        assert!(decode_event(&event_bytes(1, 6, 0, &[])).is_none());
        assert!(decode_event(&event_bytes(2, 1, 0, &[])).is_none());
        assert!(decode_event(&event_bytes(2, 6, 8, &[])).is_some());
    }

    #[test]
    fn a_component_without_nul_is_cut_at_its_limit() {
        let full = [b'x'; PART_LEN];
        let b = event_bytes(2, 6, 2, &[&full, b"y"]);
        let e = decode_event(&b).unwrap();
        assert_eq!(e.path[0].len(), PART_LEN);
        assert_eq!(e.path[1], "y");
    }

    #[test]
    fn non_utf8_is_lossy() {
        let b = event_bytes(2, 6, 1, &[&[0xff, 0xfe, b'a']]);
        let e = decode_event(&b).unwrap();
        assert_eq!(e.path[0], "\u{fffd}\u{fffd}a");
    }

    #[test]
    fn the_btrfs_subvolume_is_dropped_only_first() {
        let b = event_bytes(2, 6, 4, &[b"foo", b"bin", b"@", b"/"]);
        assert_eq!(
            decode_event(&b).unwrap().walked_path().as_deref(),
            Some("/bin/foo")
        );
        let b = event_bytes(2, 6, 3, &[b"@", b"foo", b"usr"]);
        assert_eq!(
            decode_event(&b).unwrap().walked_path().as_deref(),
            Some("/usr/foo/@")
        );
        let b = event_bytes(2, 6, 2, &[b"@x", b"@"]);
        assert_eq!(
            decode_event(&b).unwrap().walked_path().as_deref(),
            Some("/@x")
        );
    }

    fn task(tgid: u32, ino: u64, path: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; TASK_SIZE];
        b[0..4].copy_from_slice(&tgid.to_ne_bytes());
        b[8..16].copy_from_slice(&ino.to_ne_bytes());
        b[16..16 + path.len()].copy_from_slice(path);
        b
    }

    #[test]
    fn tasks_skip_a_partial_tail() {
        let mut b = task(1, 10, b"/usr/bin/a");
        b.extend(task(2, 20, b"/usr/bin/b"));
        b.extend([0u8; 100]);
        let t = decode_tasks(&b);
        assert_eq!(t.len(), 2);
        assert_eq!(
            t[1],
            TaskRecord {
                tgid: 2,
                exe_ino: 20,
                path: "/usr/bin/b".into()
            }
        );
        assert!(decode_tasks(&b[..TASK_SIZE - 1]).is_empty());
        assert!(decode_tasks(&[]).is_empty());
    }

    #[test]
    fn a_task_path_without_nul_is_cut_at_256() {
        let b = task(1, 1, &[b'p'; 256]);
        assert_eq!(decode_tasks(&b)[0].path.len(), 256);
        assert!(decode_tasks(&task(1, 1, b"")).is_empty());
    }

    fn sock(family: u16, proto: u8) -> Vec<u8> {
        let mut b = vec![0u8; SOCK_SIZE];
        b[0..4].copy_from_slice(&5u32.to_ne_bytes());
        b[4..8].copy_from_slice(&1000u32.to_ne_bytes());
        b[8..10].copy_from_slice(&family.to_ne_bytes());
        b[10..12].copy_from_slice(&8080u16.to_ne_bytes());
        b[12] = proto;
        b[13] = 10;
        b[16..20].copy_from_slice(&[0, 0, 0, 0]);
        b
    }

    #[test]
    fn socks_skip_bad_records_and_tail() {
        let mut b = sock(2, 6);
        b.extend(sock(7, 6));
        b.extend(sock(10, 17));
        b.extend(sock(2, 99));
        b.extend([1u8; 31]);
        let s = decode_socks(&b);
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].tgid, s[0].uid, s[0].port, s[0].proto, s[0].state),
            (5, 1000, 8080, Proto::Tcp, 10)
        );
        assert_eq!(s[1].proto, Proto::Udp);
        assert!(s[1].addr.is_unspecified());
    }

    #[test]
    fn cgroup_record_decodes_and_short_records_are_counted() {
        let mut rec = vec![0u8; CGROUP_EVENT_SIZE];
        rec[0..8].copy_from_slice(&0x19a97u64.to_ne_bytes());
        rec[8..12].copy_from_slice(&5u32.to_ne_bytes());
        rec[16..16 + 21].copy_from_slice(b"app-firefox-42.scope\0");
        assert_eq!(
            decode_cgroup_event(&rec),
            Some(CgroupEvent {
                cgroup: 0x19a97,
                level: 5,
                name: "app-firefox-42.scope".into()
            })
        );
        assert_eq!(decode_cgroup_event(&rec[..79]), None);
        let mut unterminated = rec.clone();
        unterminated[16..].fill(b'a');
        assert_eq!(decode_cgroup_event(&unterminated), None);
        let mut empty = rec.clone();
        empty[16] = 0;
        assert_eq!(decode_cgroup_event(&empty), None);
        let mut bad = rec;
        bad[16] = 0xff;
        assert_eq!(decode_cgroup_event(&bad), None);
    }
}
