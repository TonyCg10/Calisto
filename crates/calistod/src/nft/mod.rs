//! `nf_tables` of calistod: the owned table `inet calisto`, built and changed in netlink batches, behind a
//! trait with a fake for tests (spec section 5 and 6.2).

pub mod fake;
mod msg;
mod ruleset;

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use calisto_core::netrule::{IpNet, RuleId};

pub use fake::{Call, FakeRuleset, SharedFake};
pub use ruleset::NetlinkRuleset;

pub const TABLE: &str = "calisto";
/// Deepest cgroup level a map is made for (spec section 5).
pub const MAX_LEVEL: u8 = 8;
/// Ports never blocked, TCP and UDP: DNS, DNS over TLS, DHCP and `DHCPv6` (B4).
pub const NEVER_PORTS: [u16; 6] = [53, 853, 67, 68, 546, 547];

/// The chain `app_<k>` of one blocked application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppChain(pub u32);

impl AppChain {
    #[must_use]
    pub fn name(self) -> String {
        format!("app_{}", self.0)
    }
}

/// What one rule matches inside its application's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainDest {
    /// The whole network: the chain's last line.
    All,
    /// Addresses fed from resolver answers, each with a timeout.
    Names,
    /// Fixed networks, in interval sets.
    Addr(IpNet),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainRule {
    pub id: RuleId,
    pub dest: ChainDest,
}

/// A netlink refusal: the operation and the kernel's errno (0 when the reply itself was malformed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NftError {
    pub op: &'static str,
    pub errno: i32,
}

impl fmt::Display for NftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "nf_tables {} failed: errno {}", self.op, self.errno)
    }
}

impl std::error::Error for NftError {}

/// The table `inet calisto`. Each method is one atomic batch.
pub trait Ruleset: Send {
    /// The table (flag `owner`), chains `out` and `rej`, and one cgroup map per level.
    ///
    /// # Errors
    /// A level is 0 or over [`MAX_LEVEL`], or the kernel refused the batch.
    fn create(&mut self, levels: &[u8]) -> Result<(), NftError>;
    /// Creates or replaces the chain of `app` with one line per rule (whole-network last), with the sets
    /// and named counters the rules need. Counters of rules kept across a replace keep counting.
    ///
    /// # Errors
    /// The kernel refused the batch.
    fn add_app(&mut self, app: AppChain, rules: &[ChainRule]) -> Result<(), NftError>;
    /// Removes the chain of `app`, its map elements, sets and counters.
    ///
    /// # Errors
    /// The kernel refused the batch.
    fn remove_app(&mut self, app: AppChain) -> Result<(), NftError>;
    /// Sends traffic of the cgroup `cgroup` at `level` to the chain of `app`; adds the level's map first if
    /// it is new.
    ///
    /// # Errors
    /// The level is out of range, the chain does not exist, or the kernel refused the batch.
    fn add_cgroup(&mut self, level: u8, cgroup: u64, app: AppChain) -> Result<(), NftError>;
    /// # Errors
    /// The kernel refused the batch.
    fn remove_cgroup(&mut self, level: u8, cgroup: u64) -> Result<(), NftError>;
    /// Adds (or refreshes) addresses of a name rule, each with its timeout.
    ///
    /// # Errors
    /// The rule has no name sets, or the kernel refused the batch.
    fn add_addrs(&mut self, rule: RuleId, addrs: &[(IpAddr, Duration)]) -> Result<(), NftError>;
    /// Packets counted per rule since its counter was made.
    ///
    /// # Errors
    /// The dump failed.
    fn counters(&mut self) -> Result<Vec<(RuleId, u64)>, NftError>;
}

fn level_ok(level: u8) -> Result<(), NftError> {
    if (1..=MAX_LEVEL).contains(&level) {
        Ok(())
    } else {
        Err(NftError {
            op: "level",
            errno: 22,
        })
    }
}
