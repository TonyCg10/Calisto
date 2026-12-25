//! Cgroup tracker: every cgroup of a blocked identity gets its map element, from the walk at start and on
//! rule changes, from the `cgroup_mkdir` program, and from a connection event as a backup (spec 6.3).

use std::collections::BTreeSet;

use calisto_core::identity;
use calisto_proto::AppKind;

use super::Enforcer;
use crate::log;
use crate::nft::MAX_LEVEL;

/// Depth of a cgroup path: `/system.slice/foo.service` is level 2.
#[must_use]
pub fn level_of(path: &str) -> usize {
    path.split('/').filter(|c| !c.is_empty()).count()
}

impl Enforcer {
    /// A full walk: `(cgroup id, path)` of every cgroup. Elements of cgroups gone from it are removed.
    pub fn track(&mut self, cgroups: &[(u64, String)]) {
        if !self.enforcing() {
            return;
        }
        let blocked = self.blocked_apps();
        for (id, path) in cgroups {
            self.consider(*id, path, &blocked);
        }
        let live: BTreeSet<u64> = cgroups.iter().map(|(id, _)| *id).collect();
        let gone: Vec<(u64, u8)> = self
            .elements
            .iter()
            .filter(|(id, _)| !live.contains(id))
            .map(|(id, (level, _))| (*id, *level))
            .collect();
        for (id, level) in gone {
            self.elements.remove(&id);
            self.dirty = true;
            if let Err(e) = self.ruleset.remove_cgroup(level, id) {
                log::warn(&format!("removing cgroup {id}: {e}"));
            }
        }
    }

    /// A new cgroup (tracepoint) or one seen in a connection event, with its path.
    pub fn on_cgroup(&mut self, id: u64, path: &str) {
        if !self.enforcing() || self.elements.contains_key(&id) {
            return;
        }
        let blocked = self.blocked_apps();
        self.consider(id, path, &blocked);
    }

    /// A new scope from the tracepoint, by its last component and level: a scope's identity does not
    /// depend on where it sits, so no walk is needed before the element (the leak window).
    pub fn on_new_scope(&mut self, id: u64, level: u32, name: &str) {
        if !self.enforcing() || self.elements.contains_key(&id) || name.contains('/') {
            return;
        }
        let who = identity::identify(&format!("/{name}"), None);
        if !matches!(
            who.kind,
            AppKind::Desktop | AppKind::Flatpak | AppKind::Profile
        ) {
            return;
        }
        let key = who.key(name);
        let Ok(level) = u8::try_from(level) else {
            return;
        };
        self.insert_element(id, level, key);
    }

    #[must_use]
    pub fn has_elements(&self) -> bool {
        !self.elements.is_empty()
    }

    fn consider(&mut self, id: u64, path: &str, blocked: &BTreeSet<String>) {
        if self.elements.contains_key(&id) {
            return;
        }
        let who = identity::identify(path, None);
        if matches!(who.kind, AppKind::Exe | AppKind::Unknown) {
            return;
        }
        let key = who.key(path);
        if !blocked.contains(&key) {
            return;
        }
        let Ok(level) = u8::try_from(level_of(path)) else {
            return;
        };
        self.insert_element(id, level, key);
    }

    fn insert_element(&mut self, id: u64, level: u8, key: String) {
        if !(1..=MAX_LEVEL).contains(&level) || !self.blocked_apps().contains(&key) {
            return;
        }
        let Some(chain) = self.chains.get(&key).copied() else {
            return;
        };
        match self.ruleset.add_cgroup(level, id, chain) {
            Ok(()) => {
                self.elements.insert(id, (level, key));
                self.dirty = true;
            }
            Err(e) => log::warn(&format!("blocking cgroup {id} of {key}: {e}")),
        }
    }
}
