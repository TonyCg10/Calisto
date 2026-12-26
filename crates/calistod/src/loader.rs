//! The kernel side as a trait: the aya loader (feature `embed`) and a fake for tests.

use std::io;
use std::time::Duration;

use calisto_core::net::{CgroupEvent, RawEvent, SockRecord, TaskRecord};

/// The new-cgroup ring, waited on by its own thread: a new scope of a blocked application must join
/// its rule before its first connection, and the main loop only wakes every 100 ms.
pub trait CgroupSource: Send {
    /// New cgroups, decoded; empty when none arrived within `timeout`.
    fn wait(&mut self, timeout: Duration) -> Vec<CgroupEvent>;
}

pub trait Kernel: Send {
    /// Connection events waiting in the ring buffer, decoded.
    fn events(&mut self) -> Vec<RawEvent>;
    /// The new-cgroup ring, once (F7 tracker); `None` without one or after the first call.
    fn take_cgroup_source(&mut self) -> Option<Box<dyn CgroupSource>>;
    /// # Errors
    /// The task iterator is not loaded or its run failed.
    fn tasks(&mut self) -> io::Result<Vec<TaskRecord>>;
    /// # Errors
    /// The socket iterator is not loaded or its run failed.
    fn socks(&mut self) -> io::Result<Vec<SockRecord>>;
    /// Loopback connections per cgroup since the last call.
    fn loopback(&mut self) -> Vec<(u64, u64)>;
    /// Events the kernel side could not queue, since start.
    fn dropped(&mut self) -> u64;
    /// Ring-buffer records that did not decode, since start.
    fn malformed(&self) -> u64;
    /// Names of the tracing functions whose program is attached.
    fn attached(&self) -> &[&'static str];
}

#[cfg(feature = "embed")]
pub use aya_kernel::AyaKernel;

#[cfg(feature = "embed")]
mod aya_kernel {
    use std::io::{self, Read};
    use std::os::fd::AsFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
    use aya::programs::{BtfTracePoint, FEntry, Iter};
    use aya::{Btf, Ebpf};
    use calisto_core::net::{
        CgroupEvent, RawEvent, SockRecord, TaskRecord, decode_cgroup_event, decode_event,
        decode_socks, decode_tasks,
    };

    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    use super::{CgroupSource, Kernel};
    use crate::log;

    static OBJECT: &[u8] = include_bytes!(env!("CALISTO_BPF_OBJECT"));
    /// One iterator run is read up to this many bytes.
    const MAX_ITER_BYTES: u64 = 8 * 1024 * 1024;
    const MAX_EVENTS_PER_CALL: usize = 65_536;
    const FENTRY: [(&str, &str); 3] = [
        ("on_tcp_connect", "tcp_connect"),
        ("on_udp_sendmsg", "udp_sendmsg"),
        ("on_udpv6_sendmsg", "udpv6_sendmsg"),
    ];

    pub struct AyaKernel {
        // The programs and their links live as long as this value.
        ebpf: Ebpf,
        ring: Option<RingBuf<MapData>>,
        cgroup_ring: Option<RingBuf<MapData>>,
        loopback: Option<BpfHashMap<MapData, u64, u64>>,
        dropped: Option<Array<MapData, u64>>,
        attached: Vec<&'static str>,
        tasks_ready: bool,
        socks_ready: bool,
        malformed: u64,
        cgroup_malformed: Arc<AtomicU64>,
    }

    struct AyaCgroupSource {
        ring: RingBuf<MapData>,
        malformed: Arc<AtomicU64>,
    }

    impl CgroupSource for AyaCgroupSource {
        fn wait(&mut self, timeout: Duration) -> Vec<CgroupEvent> {
            let pause = timeout;
            let ready = {
                let fd = self.ring.as_fd();
                let mut fds = [PollFd::new(&fd, PollFlags::IN)];
                let timeout = Timespec::try_from(timeout).ok();
                if let Ok(n) = poll(&mut fds, timeout.as_ref()) {
                    n > 0
                } else {
                    // A lasting poll error must not turn the thread into a busy loop.
                    std::thread::sleep(pause);
                    false
                }
            };
            let mut out = Vec::new();
            if !ready {
                return out;
            }
            while out.len() < MAX_EVENTS_PER_CALL {
                let Some(item) = self.ring.next() else { break };
                match decode_cgroup_event(&item) {
                    Some(event) => out.push(event),
                    None => {
                        self.malformed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            out
        }
    }

    /// The last 2 KiB of an error text: a verifier log says why at its end.
    fn tail(text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        chars[chars.len().saturating_sub(2048)..].iter().collect()
    }

    impl AyaKernel {
        /// Loads and attaches every program; one that fails is logged and left out.
        ///
        /// # Errors
        /// The object does not parse or the kernel's BTF cannot be read.
        pub fn load() -> Result<Self, String> {
            let mut ebpf = Ebpf::load(OBJECT).map_err(|e| tail(&format!("load object: {e:?}")))?;
            let btf = Btf::from_sys_fs().map_err(|e| format!("read kernel BTF: {e:?}"))?;
            let mut attached = Vec::new();
            for (program, function) in FENTRY {
                let result = (|| -> Result<(), String> {
                    let prog: &mut FEntry = ebpf
                        .program_mut(program)
                        .ok_or("program missing from the object")?
                        .try_into()
                        .map_err(|e| format!("{e:?}"))?;
                    prog.load(function, &btf)
                        .map_err(|e| format!("load: {e:?}"))?;
                    prog.attach().map_err(|e| format!("attach: {e:?}"))?;
                    Ok(())
                })();
                match result {
                    Ok(()) => attached.push(function),
                    Err(e) => log::warn(&format!("{function}: {}", tail(&e))),
                }
            }
            match load_tracepoint(&mut ebpf, "on_cgroup_mkdir", "cgroup_mkdir", &btf) {
                Ok(()) => attached.push("cgroup_mkdir"),
                Err(e) => log::warn(&format!("cgroup_mkdir: {}", tail(&e))),
            }
            let tasks_ready = load_iter(&mut ebpf, "exe_by_task", "task", &btf);
            let socks_ready = load_iter(&mut ebpf, "socks_by_task", "task_file", &btf);
            let ring = ebpf
                .take_map("events")
                .and_then(|m| RingBuf::try_from(m).ok());
            let cgroup_ring = ebpf
                .take_map("cgroups")
                .and_then(|m| RingBuf::try_from(m).ok());
            let loopback = ebpf
                .take_map("loopback")
                .and_then(|m| BpfHashMap::try_from(m).ok());
            let dropped = ebpf
                .take_map("dropped")
                .and_then(|m| Array::try_from(m).ok());
            Ok(AyaKernel {
                ebpf,
                ring,
                cgroup_ring,
                loopback,
                dropped,
                attached,
                tasks_ready,
                socks_ready,
                malformed: 0,
                cgroup_malformed: Arc::new(AtomicU64::new(0)),
            })
        }

        fn run_iter(&mut self, program: &str) -> io::Result<Vec<u8>> {
            let other = |e: String| io::Error::other(e);
            let prog: &mut Iter = self
                .ebpf
                .program_mut(program)
                .ok_or_else(|| other("program missing".into()))?
                .try_into()
                .map_err(|e| other(format!("{e:?}")))?;
            let id = prog.attach().map_err(|e| other(format!("attach: {e:?}")))?;
            let link = prog
                .take_link(id)
                .map_err(|e| other(format!("link: {e:?}")))?;
            let file = link
                .into_file()
                .map_err(|e| other(format!("file: {e:?}")))?;
            let mut bytes = Vec::new();
            file.take(MAX_ITER_BYTES).read_to_end(&mut bytes)?;
            Ok(bytes)
        }
    }

    fn load_tracepoint(
        ebpf: &mut Ebpf,
        program: &str,
        tracepoint: &str,
        btf: &Btf,
    ) -> Result<(), String> {
        let prog: &mut BtfTracePoint = ebpf
            .program_mut(program)
            .ok_or("program missing from the object")?
            .try_into()
            .map_err(|e| format!("{e:?}"))?;
        prog.load(tracepoint, btf)
            .map_err(|e| format!("load: {e:?}"))?;
        prog.attach().map_err(|e| format!("attach: {e:?}"))?;
        Ok(())
    }

    fn load_iter(ebpf: &mut Ebpf, program: &str, target: &str, btf: &Btf) -> bool {
        let result = (|| -> Result<(), String> {
            let prog: &mut Iter = ebpf
                .program_mut(program)
                .ok_or("program missing from the object")?
                .try_into()
                .map_err(|e| format!("{e:?}"))?;
            prog.load(target, btf).map_err(|e| format!("load: {e:?}"))
        })();
        if let Err(e) = &result {
            log::warn(&format!("{program}: {}", tail(e)));
        }
        result.is_ok()
    }

    impl Kernel for AyaKernel {
        fn events(&mut self) -> Vec<RawEvent> {
            let Some(ring) = self.ring.as_mut() else {
                return Vec::new();
            };
            let mut out = Vec::new();
            while out.len() < MAX_EVENTS_PER_CALL {
                let Some(item) = ring.next() else { break };
                match decode_event(&item) {
                    Some(event) => out.push(event),
                    None => self.malformed += 1,
                }
            }
            out
        }

        fn take_cgroup_source(&mut self) -> Option<Box<dyn CgroupSource>> {
            let ring = self.cgroup_ring.take()?;
            Some(Box::new(AyaCgroupSource {
                ring,
                malformed: Arc::clone(&self.cgroup_malformed),
            }))
        }

        fn tasks(&mut self) -> io::Result<Vec<TaskRecord>> {
            if !self.tasks_ready {
                return Err(io::Error::other("task iterator not loaded"));
            }
            self.run_iter("exe_by_task").map(|b| decode_tasks(&b))
        }

        fn socks(&mut self) -> io::Result<Vec<SockRecord>> {
            if !self.socks_ready {
                return Err(io::Error::other("socket iterator not loaded"));
            }
            self.run_iter("socks_by_task").map(|b| decode_socks(&b))
        }

        fn loopback(&mut self) -> Vec<(u64, u64)> {
            let Some(map) = self.loopback.as_mut() else {
                return Vec::new();
            };
            let keys: Vec<u64> = map.keys().flatten().take(4096).collect();
            let mut out = Vec::new();
            for key in keys {
                if let Ok(count) = map.get(&key, 0) {
                    // A count raised between the read and the remove is lost; the figure is a hint.
                    if map.remove(&key).is_ok() {
                        out.push((key, count));
                    }
                }
            }
            out
        }

        fn dropped(&mut self) -> u64 {
            self.dropped
                .as_ref()
                .and_then(|a| a.get(&0, 0).ok())
                .unwrap_or(0)
        }

        fn malformed(&self) -> u64 {
            self.malformed + self.cgroup_malformed.load(Ordering::Relaxed)
        }

        fn attached(&self) -> &[&'static str] {
            &self.attached
        }
    }
}

/// A kernel whose answers the test sets.
#[cfg(test)]
#[derive(Default)]
pub struct FakeKernel {
    pub event_queue: Vec<RawEvent>,
    pub task_list: Vec<TaskRecord>,
    pub sock_list: Vec<SockRecord>,
    pub loopback_counts: Vec<(u64, u64)>,
    pub dropped_total: u64,
    pub attached_list: Vec<&'static str>,
    pub task_runs: u32,
}

#[cfg(test)]
impl Kernel for FakeKernel {
    fn events(&mut self) -> Vec<RawEvent> {
        std::mem::take(&mut self.event_queue)
    }
    fn take_cgroup_source(&mut self) -> Option<Box<dyn CgroupSource>> {
        None
    }
    fn tasks(&mut self) -> io::Result<Vec<TaskRecord>> {
        self.task_runs += 1;
        Ok(self.task_list.clone())
    }
    fn socks(&mut self) -> io::Result<Vec<SockRecord>> {
        Ok(self.sock_list.clone())
    }
    fn loopback(&mut self) -> Vec<(u64, u64)> {
        std::mem::take(&mut self.loopback_counts)
    }
    fn dropped(&mut self) -> u64 {
        self.dropped_total
    }
    fn malformed(&self) -> u64 {
        0
    }
    fn attached(&self) -> &[&'static str] {
        &self.attached_list
    }
}
