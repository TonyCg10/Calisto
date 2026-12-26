//! Recording stand-in for the `nf_tables` table: calls in order, a mirror of the table, injectable failures.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use calisto_core::netrule::RuleId;

use super::{AppChain, ChainDest, ChainRule, NftError, Ruleset, level_ok};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Create(Vec<u8>),
    AddApp(AppChain, Vec<ChainRule>),
    RemoveApp(AppChain),
    AddCgroup(u8, u64, AppChain),
    RemoveCgroup(u8, u64),
    AddAddrs(RuleId, Vec<(IpAddr, Duration)>),
    Counters,
}

#[derive(Debug, Default)]
pub struct FakeRuleset {
    pub calls: Vec<Call>,
    /// The next call (of any kind) fails with this error.
    pub fail_next: Option<NftError>,
    pub created: bool,
    pub apps: BTreeMap<AppChain, Vec<ChainRule>>,
    pub cgroups: BTreeMap<(u8, u64), AppChain>,
    pub addrs: BTreeMap<RuleId, BTreeSet<IpAddr>>,
    pub hits: BTreeMap<RuleId, u64>,
}

impl FakeRuleset {
    fn record(&mut self, call: Call) -> Result<(), NftError> {
        self.calls.push(call);
        match self.fail_next.take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn needs_table(&self, op: &'static str) -> Result<(), NftError> {
        if self.created {
            Ok(())
        } else {
            Err(NftError { op, errno: 2 })
        }
    }

    /// Applications whose chain the cgroup `cgroup` reaches, at any level.
    #[must_use]
    pub fn app_of(&self, cgroup: u64) -> Option<AppChain> {
        self.cgroups
            .iter()
            .find(|((_, id), _)| *id == cgroup)
            .map(|(_, app)| *app)
    }
}

impl Ruleset for FakeRuleset {
    fn create(&mut self, levels: &[u8]) -> Result<(), NftError> {
        self.record(Call::Create(levels.to_vec()))?;
        for level in levels {
            level_ok(*level)?;
        }
        self.created = true;
        Ok(())
    }

    fn add_app(&mut self, app: AppChain, rules: &[ChainRule]) -> Result<(), NftError> {
        self.record(Call::AddApp(app, rules.to_vec()))?;
        self.needs_table("add_app")?;
        let kept: BTreeSet<RuleId> = rules.iter().map(|r| r.id).collect();
        if let Some(old) = self.apps.get(&app) {
            for rule in old.iter().filter(|r| !kept.contains(&r.id)) {
                self.addrs.remove(&rule.id);
                self.hits.remove(&rule.id);
            }
        }
        for rule in rules {
            self.hits.entry(rule.id).or_insert(0);
            if rule.dest == ChainDest::Names {
                self.addrs.entry(rule.id).or_default();
            }
        }
        self.apps.insert(app, rules.to_vec());
        Ok(())
    }

    fn remove_app(&mut self, app: AppChain) -> Result<(), NftError> {
        self.record(Call::RemoveApp(app))?;
        self.needs_table("remove_app")?;
        if let Some(old) = self.apps.remove(&app) {
            for rule in old {
                self.addrs.remove(&rule.id);
                self.hits.remove(&rule.id);
            }
        }
        self.cgroups.retain(|_, a| *a != app);
        Ok(())
    }

    fn add_cgroup(&mut self, level: u8, cgroup: u64, app: AppChain) -> Result<(), NftError> {
        self.record(Call::AddCgroup(level, cgroup, app))?;
        self.needs_table("add_cgroup")?;
        level_ok(level)?;
        if !self.apps.contains_key(&app) {
            return Err(NftError {
                op: "add_cgroup",
                errno: 2,
            });
        }
        self.cgroups.insert((level, cgroup), app);
        Ok(())
    }

    fn remove_cgroup(&mut self, level: u8, cgroup: u64) -> Result<(), NftError> {
        self.record(Call::RemoveCgroup(level, cgroup))?;
        self.needs_table("remove_cgroup")?;
        self.cgroups.remove(&(level, cgroup));
        Ok(())
    }

    fn add_addrs(&mut self, rule: RuleId, addrs: &[(IpAddr, Duration)]) -> Result<(), NftError> {
        self.record(Call::AddAddrs(rule, addrs.to_vec()))?;
        self.needs_table("add_addrs")?;
        let Some(set) = self.addrs.get_mut(&rule) else {
            return Err(NftError {
                op: "add_addrs",
                errno: 2,
            });
        };
        set.extend(addrs.iter().map(|(addr, _)| *addr));
        Ok(())
    }

    fn counters(&mut self) -> Result<Vec<(RuleId, u64)>, NftError> {
        self.record(Call::Counters)?;
        self.needs_table("counters")?;
        Ok(self.hits.iter().map(|(id, n)| (*id, *n)).collect())
    }
}

/// A fake the test keeps a handle on while the enforcer owns the other.
pub type SharedFake = std::sync::Arc<std::sync::Mutex<FakeRuleset>>;

impl Ruleset for SharedFake {
    fn create(&mut self, levels: &[u8]) -> Result<(), NftError> {
        self.lock().map_err(|_| poisoned())?.create(levels)
    }
    fn add_app(&mut self, app: AppChain, rules: &[ChainRule]) -> Result<(), NftError> {
        self.lock().map_err(|_| poisoned())?.add_app(app, rules)
    }
    fn remove_app(&mut self, app: AppChain) -> Result<(), NftError> {
        self.lock().map_err(|_| poisoned())?.remove_app(app)
    }
    fn add_cgroup(&mut self, level: u8, cgroup: u64, app: AppChain) -> Result<(), NftError> {
        self.lock()
            .map_err(|_| poisoned())?
            .add_cgroup(level, cgroup, app)
    }
    fn remove_cgroup(&mut self, level: u8, cgroup: u64) -> Result<(), NftError> {
        self.lock()
            .map_err(|_| poisoned())?
            .remove_cgroup(level, cgroup)
    }
    fn add_addrs(&mut self, rule: RuleId, addrs: &[(IpAddr, Duration)]) -> Result<(), NftError> {
        self.lock().map_err(|_| poisoned())?.add_addrs(rule, addrs)
    }
    fn counters(&mut self) -> Result<Vec<(RuleId, u64)>, NftError> {
        self.lock().map_err(|_| poisoned())?.counters()
    }
}

fn poisoned() -> NftError {
    NftError {
        op: "fake lock",
        errno: 0,
    }
}
