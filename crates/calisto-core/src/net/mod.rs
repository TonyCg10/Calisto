//! Pure network rules of `calistod` and `calisto-session`: wire records, names, reach, memory, known sets.

pub mod event;
pub mod hostname;
pub mod known;
pub mod memory;
pub mod names;
pub mod reach;

pub use event::{
    CGROUP_EVENT_SIZE, CgroupEvent, EVENT_SIZE, RawEvent, SOCK_SIZE, SockRecord, TASK_SIZE,
    TaskRecord, decode_cgroup_event, decode_event, decode_socks, decode_tasks,
};
pub use hostname::valid_hostname;
pub use known::{KnownApps, KnownError, KnownUndo, Seen};
pub use memory::{AppSummary, Dest, Limits, Memory};
pub use names::NameCache;
pub use reach::{canonical, reach};
