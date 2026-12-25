//! Per-area state: items by key, a revision, and change computation.

use std::collections::BTreeMap;

use calisto_proto::{
    Area, AreaState, AreaStatus, Change, ErrorCode, Item, MAX_ITEMS, MAX_MESSAGE_BYTES, Message,
    ProtocolError,
};
use serde_json::Value;

/// Room kept for the envelope around the items of a snapshot.
const ENVELOPE_SLACK: usize = 512;

#[derive(Debug)]
pub struct AreaStore {
    area: Area,
    state: AreaState,
    reason: Option<String>,
    detail: Option<String>,
    revision: u64,
    items: BTreeMap<String, Value>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Replaced {
    Unchanged,
    Changes(Vec<Change>),
    /// The area just became ready: send a snapshot, not changes.
    Fresh,
}

impl AreaStore {
    #[must_use]
    pub fn new(area: Area) -> Self {
        AreaStore {
            area,
            state: AreaState::Starting,
            reason: None,
            detail: None,
            revision: 0,
            items: BTreeMap::new(),
        }
    }

    pub fn replace(&mut self, items: Vec<(String, Value)>) -> Replaced {
        let new: BTreeMap<String, Value> = items.into_iter().collect();
        if self.state != AreaState::Ready {
            self.state = AreaState::Ready;
            self.reason = None;
            self.revision += 1;
            self.items = new;
            return Replaced::Fresh;
        }
        let mut changes: Vec<Change> = self
            .items
            .keys()
            .filter(|key| !new.contains_key(*key))
            .map(|key| Change::Remove { key: key.clone() })
            .collect();
        changes.extend(
            new.iter()
                .filter(|(key, item)| self.items.get(*key) != Some(item))
                .map(|(key, item)| Change::Upsert {
                    key: key.clone(),
                    item: item.clone(),
                }),
        );
        if changes.is_empty() {
            return Replaced::Unchanged;
        }
        self.revision += 1;
        self.items = new;
        Replaced::Changes(changes)
    }

    /// Returns true when the state or the reason changed.
    pub fn set_unavailable(&mut self, reason: &str) -> bool {
        if self.state == AreaState::Unavailable && self.reason.as_deref() == Some(reason) {
            return false;
        }
        self.state = AreaState::Unavailable;
        self.reason = Some(reason.to_owned());
        self.items.clear();
        self.revision += 1;
        true
    }

    /// Returns true when the state changed.
    pub fn set_disabled(&mut self) -> bool {
        if self.state == AreaState::Disabled {
            return false;
        }
        self.state = AreaState::Disabled;
        self.reason = None;
        self.items.clear();
        self.revision += 1;
        true
    }

    #[must_use]
    pub fn snapshot(&self) -> Message {
        self.snapshot_for(None)
    }

    /// A snapshot of the items whose `app` field is `app` (protocol v3's filter), or of all of them.
    /// Unfiltered `destinations` keep the most recently seen when the snapshot has to be cut.
    #[must_use]
    pub fn snapshot_for(&self, app: Option<&str>) -> Message {
        if self.state != AreaState::Ready {
            let message = match (&self.state, &self.reason) {
                (AreaState::Unavailable, Some(reason)) => reason.clone(),
                (AreaState::Disabled, _) => format!("area {} is disabled", self.area.name()),
                _ => format!("area {} is not ready", self.area.name()),
            };
            return Message::Error(ProtocolError::new(ErrorCode::Unavailable, message));
        }
        let mut chosen: Vec<&Value> = self
            .items
            .values()
            .filter(|item| {
                app.is_none_or(|app| item.get("app").and_then(Value::as_str) == Some(app))
            })
            .collect();
        if app.is_none() && self.area == Area::Destinations {
            let seen = |item: &Value| {
                item.get("last_seen")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            };
            chosen.sort_by_key(|item| std::cmp::Reverse(seen(item)));
        }
        let mut items = Vec::new();
        let mut size = ENVELOPE_SLACK;
        let mut truncated = false;
        for item in chosen {
            let item_size = serde_json::to_vec(item).map_or(MAX_MESSAGE_BYTES, |v| v.len()) + 1;
            if items.len() >= MAX_ITEMS || size + item_size > MAX_MESSAGE_BYTES {
                truncated = true;
                break;
            }
            size += item_size;
            items.push(item.clone());
        }
        Message::Snapshot {
            area: self.area,
            revision: self.revision,
            truncated,
            items,
        }
    }

    #[must_use]
    pub fn status(&self) -> AreaStatus {
        AreaStatus {
            state: self.state,
            reason: self.reason.clone(),
            detail: self.detail.clone(),
        }
    }

    #[must_use]
    pub fn state(&self) -> AreaState {
        self.state
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn set_detail(&mut self, detail: Option<&str>) {
        self.detail = detail.map(str::to_owned);
    }

    /// Current items in key order (for taps and the overview).
    #[must_use]
    pub fn items(&self) -> Vec<Value> {
        self.items.values().cloned().collect()
    }
}

#[must_use]
pub fn to_entries<T: Item>(items: &[T]) -> Vec<(String, Value)> {
    items
        .iter()
        .filter_map(|item| {
            serde_json::to_value(item)
                .ok()
                .map(|v| (item.key().to_owned(), v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn entries(pairs: &[(&str, i64)]) -> Vec<(String, Value)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), json!({"key": k, "v": v})))
            .collect()
    }

    fn apply(state: &mut BTreeMap<String, Value>, changes: &[Change]) {
        for change in changes {
            match change {
                Change::Upsert { key, item } => {
                    state.insert(key.clone(), item.clone());
                }
                Change::Remove { key } => {
                    state.remove(key);
                }
            }
        }
    }

    #[test]
    fn first_replace_is_fresh_even_when_empty() {
        let mut s = AreaStore::new(Area::Sensors);
        assert_eq!(s.state(), AreaState::Starting);
        assert_eq!(s.revision(), 0);
        assert_eq!(s.replace(vec![]), Replaced::Fresh);
        assert_eq!(s.revision(), 1);
        assert_eq!(s.state(), AreaState::Ready);
    }

    #[test]
    fn identical_replace_is_unchanged() {
        let mut s = AreaStore::new(Area::Sensors);
        s.replace(entries(&[("a", 1)]));
        assert_eq!(s.replace(entries(&[("a", 1)])), Replaced::Unchanged);
        assert_eq!(s.revision(), 1);
    }

    #[test]
    fn changes_reproduce_the_new_state() {
        let mut s = AreaStore::new(Area::Sensors);
        s.replace(entries(&[("a", 1), ("b", 1), ("c", 1)]));
        let mut old: BTreeMap<String, Value> = entries(&[("a", 1), ("b", 1), ("c", 1)])
            .into_iter()
            .collect();
        let new = entries(&[("b", 2), ("c", 1), ("d", 1)]);
        let Replaced::Changes(changes) = s.replace(new.clone()) else {
            panic!("no changes")
        };
        assert!(
            matches!(changes[0], Change::Remove { .. }),
            "removals first"
        );
        apply(&mut old, &changes);
        assert_eq!(old, new.into_iter().collect::<BTreeMap<_, _>>());
        assert_eq!(s.revision(), 2);
    }

    #[test]
    fn replace_after_unavailable_is_fresh() {
        let mut s = AreaStore::new(Area::Sensors);
        s.replace(entries(&[("a", 1)]));
        assert!(s.set_unavailable("lost"));
        assert!(!s.set_unavailable("lost"));
        assert!(matches!(s.snapshot(), Message::Error(e) if e.code == ErrorCode::Unavailable));
        assert_eq!(s.replace(entries(&[("a", 1)])), Replaced::Fresh);
    }

    #[test]
    fn every_state_change_advances_the_revision() {
        let mut s = AreaStore::new(Area::Drift);
        let mut last = s.revision();
        s.replace(entries(&[("a", 1)]));
        assert!(s.revision() > last);
        last = s.revision();
        s.set_unavailable("x");
        assert!(s.revision() > last);
        last = s.revision();
        s.replace(vec![]);
        assert!(s.revision() > last);
        last = s.revision();
        assert!(s.set_disabled());
        assert!(s.revision() > last);
    }

    #[test]
    fn snapshot_stops_at_2048_items_and_says_so() {
        let mut s = AreaStore::new(Area::Services);
        let items: Vec<(String, Value)> = (0..2100)
            .map(|i| (format!("k{i:05}"), json!({"key": i})))
            .collect();
        s.replace(items);
        let Message::Snapshot {
            items, truncated, ..
        } = s.snapshot()
        else {
            panic!()
        };
        assert_eq!(items.len(), 2048);
        assert!(truncated);
    }

    #[test]
    fn snapshot_stops_before_one_mebibyte() {
        let mut s = AreaStore::new(Area::Services);
        let big = "x".repeat(100_000);
        let items: Vec<(String, Value)> = (0..20)
            .map(|i| (format!("k{i:02}"), json!({"key": i, "pad": big})))
            .collect();
        s.replace(items);
        let message = s.snapshot();
        let encoded = calisto_proto::encode_message(1, &message);
        assert!(encoded.len() <= MAX_MESSAGE_BYTES, "{}", encoded.len());
        let Message::Snapshot {
            items, truncated, ..
        } = message
        else {
            panic!()
        };
        assert!(truncated && items.len() < 20 && items.len() >= 9);
    }

    #[test]
    fn status_carries_reason_and_detail() {
        let mut s = AreaStore::new(Area::Listeners);
        s.set_detail(Some("own_only"));
        s.replace(vec![]);
        assert_eq!(s.status().detail.as_deref(), Some("own_only"));
        s.set_unavailable("gone");
        assert_eq!(s.status().reason.as_deref(), Some("gone"));
    }
}
