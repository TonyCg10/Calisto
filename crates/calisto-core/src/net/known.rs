//! Per-application known destinations: learning period, `new` marks, notify choice, bounded JSON state.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_APPS: usize = 512;
pub const MAX_KEYS: usize = 4096;
/// How long a destination stays `new` without an ack.
pub const NEW_SECS: u64 = 7 * 86_400;
pub const MAX_LEARNING_DAYS: u32 = 30;
const DAY: u64 = 86_400;
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// Inside the learning period: the destination joined the known set.
    Learning,
    Known,
    New,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyState {
    last_seen: u64,
    /// When the key was marked new; `None` once acknowledged or expired.
    new_since: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppState {
    /// Unix seconds of the first destination; `None` until there is one.
    first_seen: Option<u64>,
    last_seen: u64,
    notify: Option<bool>,
    known: BTreeMap<String, KeyState>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Doc {
    version: u32,
    apps: BTreeMap<String, AppState>,
}

/// What a mutation changed, enough to put it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KnownUndo {
    /// Keys that were `new` and the time they were marked.
    Ack {
        app: String,
        was_new: Vec<(String, u64)>,
    },
    /// The previous choice; `created` when the application had no state before.
    Notify {
        app: String,
        prev: Option<bool>,
        created: bool,
    },
}

#[derive(Debug)]
pub enum KnownError {
    TooLarge,
    Json(String),
}

impl fmt::Display for KnownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KnownError::TooLarge => write!(f, "state file over {MAX_STATE_BYTES} bytes"),
            KnownError::Json(e) => write!(f, "invalid state file: {e}"),
        }
    }
}

impl std::error::Error for KnownError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownApps {
    learning_days: u32,
    apps: BTreeMap<String, AppState>,
}

impl AppState {
    fn is_empty(&self) -> bool {
        self.first_seen.is_none() && self.notify.is_none() && self.known.is_empty()
    }

    fn evict_key(&mut self) {
        let victim = self
            .known
            .iter()
            .min_by(|a, b| (a.1.last_seen, a.0).cmp(&(b.1.last_seen, b.0)))
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.known.remove(&k);
        }
    }

    fn enforce_keys(&mut self) {
        while self.known.len() > MAX_KEYS {
            self.evict_key();
        }
    }
}

impl KnownApps {
    /// `learning_days` is clamped to 0..=30.
    #[must_use]
    pub fn new(learning_days: u32) -> Self {
        KnownApps {
            learning_days: learning_days.min(MAX_LEARNING_DAYS),
            apps: BTreeMap::new(),
        }
    }

    fn learning_secs(&self) -> u64 {
        u64::from(self.learning_days) * DAY
    }

    /// End of the application's learning period (unix seconds); `None` once over or before the first destination.
    #[must_use]
    pub fn learning_until(&self, app: &str, now: u64) -> Option<u64> {
        let end = self
            .apps
            .get(app)?
            .first_seen?
            .saturating_add(self.learning_secs());
        (now < end).then_some(end)
    }

    fn evict_app(&mut self) {
        let victim = self
            .apps
            .iter()
            .min_by(|a, b| (a.1.last_seen, a.0).cmp(&(b.1.last_seen, b.0)))
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.apps.remove(&k);
        }
    }

    /// Notes that `app` reached `key` (name or address, port, protocol) at `now`.
    pub fn observe(&mut self, app: &str, key: &str, now: u64) -> Seen {
        if !self.apps.contains_key(app) {
            while self.apps.len() >= MAX_APPS {
                self.evict_app();
            }
        }
        let secs = self.learning_secs();
        let state = self.apps.entry(app.to_owned()).or_default();
        let first = *state.first_seen.get_or_insert(now);
        state.last_seen = state.last_seen.max(now);
        let learning = now < first.saturating_add(secs);
        if let Some(k) = state.known.get_mut(key) {
            k.last_seen = k.last_seen.max(now);
            if let Some(since) = k.new_since {
                if now.saturating_sub(since) >= NEW_SECS {
                    k.new_since = None;
                } else if !learning {
                    return Seen::New;
                }
            }
            return if learning {
                Seen::Learning
            } else {
                Seen::Known
            };
        }
        let new_since = (!learning).then_some(now);
        state.known.insert(
            key.to_owned(),
            KeyState {
                last_seen: now,
                new_since,
            },
        );
        state.enforce_keys();
        if learning { Seen::Learning } else { Seen::New }
    }

    /// Is `key` marked new at `now`?
    #[must_use]
    pub fn is_new(&self, app: &str, key: &str, now: u64) -> bool {
        self.apps
            .get(app)
            .and_then(|a| a.known.get(key))
            .and_then(|k| k.new_since)
            .is_some_and(|since| now.saturating_sub(since) < NEW_SECS)
    }

    /// How many of the application's keys are new at `now`.
    #[must_use]
    pub fn new_count(&self, app: &str, now: u64) -> usize {
        self.apps.get(app).map_or(0, |a| {
            a.known
                .values()
                .filter(|k| {
                    k.new_since
                        .is_some_and(|s| now.saturating_sub(s) < NEW_SECS)
                })
                .count()
        })
    }

    /// Does the application have any state?
    #[must_use]
    pub fn has_app(&self, app: &str) -> bool {
        self.apps.contains_key(app)
    }

    /// The keys among `keys` (all for `None`) that are new at `now`, with the time they were marked.
    #[must_use]
    pub fn new_keys(&self, app: &str, keys: Option<&[String]>, now: u64) -> Vec<(String, u64)> {
        let Some(state) = self.apps.get(app) else {
            return Vec::new();
        };
        state
            .known
            .iter()
            .filter(|(k, _)| keys.is_none_or(|list| list.iter().any(|x| x == *k)))
            .filter_map(|(k, ks)| {
                ks.new_since
                    .filter(|since| now.saturating_sub(*since) < NEW_SECS)
                    .map(|since| (k.clone(), since))
            })
            .collect()
    }

    /// Acknowledges `keys`, or every new key of the application for `None`.
    pub fn ack(&mut self, app: &str, keys: Option<&[String]>) -> KnownUndo {
        let mut was_new = Vec::new();
        if let Some(state) = self.apps.get_mut(app) {
            for (k, ks) in &mut state.known {
                let wanted = keys.is_none_or(|list| list.iter().any(|x| x == k));
                if wanted && let Some(since) = ks.new_since.take() {
                    was_new.push((k.clone(), since));
                }
            }
        }
        KnownUndo::Ack {
            app: app.to_owned(),
            was_new,
        }
    }

    /// `None` returns to the default.
    pub fn set_notify(&mut self, app: &str, on: Option<bool>) -> KnownUndo {
        let created = !self.apps.contains_key(app);
        let prev = self.apps.get(app).and_then(|a| a.notify);
        if on.is_some() || !created {
            if created {
                while self.apps.len() >= MAX_APPS {
                    self.evict_app();
                }
            }
            self.apps.entry(app.to_owned()).or_default().notify = on;
        }
        KnownUndo::Notify {
            app: app.to_owned(),
            prev,
            created: created && on.is_some(),
        }
    }

    /// Puts back what `ack` or `set_notify` changed; keys that left the set meanwhile stay gone.
    pub fn apply_undo(&mut self, undo: &KnownUndo) {
        match undo {
            KnownUndo::Ack { app, was_new } => {
                if let Some(state) = self.apps.get_mut(app) {
                    for (k, since) in was_new {
                        if let Some(ks) = state.known.get_mut(k) {
                            ks.new_since = Some(*since);
                        }
                    }
                }
            }
            KnownUndo::Notify { app, prev, created } => {
                if let Some(state) = self.apps.get_mut(app) {
                    state.notify = *prev;
                    if *created && state.is_empty() {
                        self.apps.remove(app);
                    }
                }
            }
        }
    }

    /// The person's choice, else `default`.
    #[must_use]
    pub fn notify(&self, app: &str, default: bool) -> bool {
        self.apps.get(app).and_then(|a| a.notify).unwrap_or(default)
    }

    /// The person's choice, if any.
    #[must_use]
    pub fn notify_choice(&self, app: &str) -> Option<bool> {
        self.apps.get(app).and_then(|a| a.notify)
    }

    /// Unmarks keys that were new for 7 days; returns how many.
    pub fn expire_new(&mut self, now: u64) -> usize {
        let mut n = 0;
        for state in self.apps.values_mut() {
            for ks in state.known.values_mut() {
                if ks
                    .new_since
                    .is_some_and(|s| now.saturating_sub(s) >= NEW_SECS)
                {
                    ks.new_since = None;
                    n += 1;
                }
            }
        }
        n
    }

    /// Serialized state, at most `MAX_STATE_BYTES`: when the full state is larger, the least recently seen
    /// keys of all applications are dropped from the output (not from memory) until it fits.
    ///
    /// # Errors
    /// Serialization failure (not expected).
    pub fn to_json(&self) -> Result<String, KnownError> {
        let doc = Doc {
            version: VERSION,
            apps: self.apps.clone(),
        };
        let mut text = serde_json::to_string(&doc).map_err(|e| KnownError::Json(e.to_string()))?;
        if text.len() <= MAX_STATE_BYTES {
            return Ok(text);
        }
        let mut doc = doc;
        loop {
            let mut all: Vec<(u64, String, String)> = doc
                .apps
                .iter()
                .flat_map(|(a, s)| {
                    s.known
                        .iter()
                        .map(move |(k, v)| (v.last_seen, a.clone(), k.clone()))
                })
                .collect();
            if all.is_empty() {
                return Err(KnownError::TooLarge);
            }
            all.sort();
            for (_, a, k) in all.iter().take(all.len().div_ceil(8)) {
                if let Some(s) = doc.apps.get_mut(a) {
                    s.known.remove(k);
                }
            }
            text = serde_json::to_string(&doc).map_err(|e| KnownError::Json(e.to_string()))?;
            if text.len() <= MAX_STATE_BYTES {
                return Ok(text);
            }
        }
    }

    /// Strict: unknown fields, a wrong version and files over 4 MiB are refused. More than 512 applications or
    /// 4096 keys in one application are cut to the limit, least recently seen first.
    ///
    /// # Errors
    /// `TooLarge` or `Json`.
    pub fn from_json(text: &str, learning_days: u32) -> Result<Self, KnownError> {
        if text.len() > MAX_STATE_BYTES {
            return Err(KnownError::TooLarge);
        }
        let doc: Doc = serde_json::from_str(text).map_err(|e| KnownError::Json(e.to_string()))?;
        if doc.version != VERSION {
            return Err(KnownError::Json(format!(
                "version {} not supported",
                doc.version
            )));
        }
        let mut known = KnownApps::new(learning_days);
        known.apps = doc.apps;
        for state in known.apps.values_mut() {
            state.enforce_keys();
        }
        while known.apps.len() > MAX_APPS {
            known.evict_app();
        }
        Ok(known)
    }

    #[must_use]
    pub fn app_count(&self) -> usize {
        self.apps.len()
    }

    /// Keys of every application.
    #[must_use]
    pub fn key_total(&self) -> usize {
        self.apps.values().map(|a| a.known.len()).sum()
    }

    #[must_use]
    pub fn key_count(&self, app: &str) -> usize {
        self.apps.get(app).map_or(0, |a| a.known.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: u64 = 86_400;
    const T0: u64 = 1_800_000_000;

    #[test]
    fn learning_then_new_then_known_after_seven_days() {
        let mut k = KnownApps::new(7);
        assert_eq!(k.observe("a", "x.com:443/tcp", T0), Seen::Learning);
        assert_eq!(k.observe("a", "x.com:443/tcp", T0 + D), Seen::Learning);
        assert_eq!(k.learning_until("a", T0 + D), Some(T0 + 7 * D));
        let after = T0 + 7 * D;
        assert_eq!(k.observe("a", "x.com:443/tcp", after), Seen::Known);
        assert_eq!(k.learning_until("a", after), None);
        assert_eq!(k.observe("a", "y.com:443/tcp", after), Seen::New);
        assert!(k.is_new("a", "y.com:443/tcp", after + 10));
        assert_eq!(k.new_count("a", after + 10), 1);
        assert_eq!(k.observe("a", "y.com:443/tcp", after + 6 * D), Seen::New);
        assert_eq!(k.observe("a", "y.com:443/tcp", after + 7 * D), Seen::Known);
        assert!(!k.is_new("a", "y.com:443/tcp", after + 7 * D));
    }

    #[test]
    fn expire_new_after_seven_days() {
        let mut k = KnownApps::new(0);
        assert_eq!(k.observe("a", "y", T0), Seen::New);
        assert_eq!(k.expire_new(T0 + 7 * D - 1), 0);
        assert_eq!(k.expire_new(T0 + 7 * D), 1);
        assert_eq!(k.observe("a", "y", T0 + 7 * D), Seen::Known);
        assert_eq!(k.new_count("a", T0 + 7 * D), 0);
    }

    #[test]
    fn ack_clears_new_and_undo_restores_it() {
        let mut k = KnownApps::new(0);
        k.observe("a", "y", T0);
        k.observe("a", "z", T0 + 1);
        let undo = k.ack("a", Some(&["y".to_owned()]));
        assert_eq!(k.observe("a", "y", T0 + 5), Seen::Known);
        assert_eq!(k.observe("a", "z", T0 + 5), Seen::New);
        k.apply_undo(&undo);
        assert_eq!(k.observe("a", "y", T0 + 6), Seen::New);
        let all = k.ack("a", None);
        assert_eq!(k.new_count("a", T0 + 7), 0);
        let KnownUndo::Ack { was_new, .. } = &all else {
            panic!("not an ack");
        };
        assert_eq!(was_new.len(), 2);
        k.apply_undo(&all);
        assert_eq!(k.new_count("a", T0 + 7), 2);
    }

    #[test]
    fn learning_ends_per_application() {
        let mut k = KnownApps::new(7);
        k.observe("old", "x", T0);
        let later = T0 + 8 * D;
        assert_eq!(k.observe("new-app", "x", later), Seen::Learning);
        assert_eq!(k.observe("old", "y", later), Seen::New);
        assert_eq!(k.observe("new-app", "y", later + 1), Seen::Learning);
    }

    #[test]
    fn zero_learning_days_marks_the_first_destination() {
        let mut k = KnownApps::new(0);
        assert_eq!(k.observe("a", "x", T0), Seen::New);
        assert_eq!(k.learning_until("a", T0), None);
    }

    #[test]
    fn notify_choice_and_undo() {
        let mut k = KnownApps::new(7);
        assert!(!k.notify("a", false));
        assert!(k.notify("a", true));
        let u1 = k.set_notify("a", Some(false));
        assert!(!k.notify("a", true));
        let u2 = k.set_notify("a", Some(true));
        assert!(k.notify("a", false));
        k.apply_undo(&u2);
        assert_eq!(k.notify_choice("a"), Some(false));
        k.apply_undo(&u1);
        assert_eq!(k.notify_choice("a"), None);
        assert_eq!(k.app_count(), 0, "undo of a created state removes it");
        let u3 = k.set_notify("ghost", None);
        assert_eq!(k.app_count(), 0);
        k.apply_undo(&u3);
        assert_eq!(k.app_count(), 0);
    }

    #[test]
    fn the_513th_application_evicts_the_least_recently_seen() {
        let mut k = KnownApps::new(7);
        for i in 0..MAX_APPS {
            k.observe(&format!("app{i:04}"), "x", T0 + i as u64);
        }
        k.observe("app0000", "y", T0 + 1000); // refreshed: app0001 is now the oldest
        assert_eq!(k.app_count(), MAX_APPS);
        k.observe("app-new", "x", T0 + 2000);
        assert_eq!(k.app_count(), MAX_APPS);
        assert_eq!(k.key_count("app0001"), 0);
        assert_eq!(k.key_count("app0000"), 2);
        assert_eq!(k.key_count("app-new"), 1);
    }

    #[test]
    fn the_4097th_key_evicts_the_least_recently_seen() {
        let mut k = KnownApps::new(7);
        for i in 0..MAX_KEYS {
            k.observe("a", &format!("k{i:05}"), T0 + i as u64);
        }
        k.observe("a", "k00000", T0 + 10_000); // refreshed: k00001 is now the oldest
        k.observe("a", "extra", T0 + 10_001);
        assert_eq!(k.key_count("a"), MAX_KEYS);
        assert_eq!(k.observe("a", "k00000", T0 + 10_002), Seen::Learning);
        assert_eq!(k.key_count("a"), MAX_KEYS);
        let json = k.to_json().unwrap();
        assert!(!json.contains("\"k00001\""));
        assert!(json.contains("\"k00000\"") && json.contains("\"extra\""));
    }

    #[test]
    fn json_round_trips() {
        let mut k = KnownApps::new(0);
        k.observe("a", "y", T0);
        k.set_notify("a", Some(false));
        k.set_notify("b", Some(true));
        let back = KnownApps::from_json(&k.to_json().unwrap(), 0).unwrap();
        assert_eq!(back, k);
    }

    #[test]
    fn from_json_is_strict() {
        let ok = r#"{"version":1,"apps":{"a":{"first_seen":null,"last_seen":0,"notify":null,"known":{}}}}"#;
        assert!(KnownApps::from_json(ok, 7).is_ok());
        for bad in [
            r#"{"version":1,"apps":{},"extra":1}"#,
            r#"{"version":1,"apps":{"a":{"first_seen":null,"last_seen":0,"notify":null,"known":{},"x":1}}}"#,
            r#"{"version":1,"apps":{"a":{"first_seen":null,"last_seen":0,"notify":null,"known":{"k":{"last_seen":1,"new_since":null,"z":0}}}}}"#,
            r#"{"version":2,"apps":{}}"#,
            r#"{"apps":{}}"#,
            "not json",
            "",
        ] {
            assert!(KnownApps::from_json(bad, 7).is_err(), "{bad}");
        }
    }

    #[test]
    fn from_json_refuses_an_oversized_file() {
        let pad = " ".repeat(MAX_STATE_BYTES);
        let text = format!(r#"{{"version":1,"apps":{{}}}}{pad}"#);
        assert!(matches!(
            KnownApps::from_json(&text, 7),
            Err(KnownError::TooLarge)
        ));
    }

    #[test]
    fn from_json_cuts_to_the_limits() {
        let mut apps = BTreeMap::new();
        for i in 0..=MAX_APPS {
            apps.insert(
                format!("app{i:04}"),
                AppState {
                    first_seen: Some(1),
                    last_seen: i as u64 + 1,
                    ..AppState::default()
                },
            );
        }
        let text = serde_json::to_string(&Doc { version: 1, apps }).unwrap();
        let k = KnownApps::from_json(&text, 7).unwrap();
        assert_eq!(k.app_count(), MAX_APPS);
        assert_eq!(k.key_count("app0000"), 0);
        assert!(k.to_json().unwrap().contains("app0512"));
    }

    #[test]
    fn to_json_trims_to_the_size_cap() {
        let mut k = KnownApps::new(7);
        let long = "n".repeat(900);
        for a in 0..8 {
            for i in 0..MAX_KEYS {
                k.observe(
                    &format!("a{a}"),
                    &format!("{long}{i}"),
                    T0 + (a * MAX_KEYS + i) as u64,
                );
            }
        }
        let text = k.to_json().unwrap();
        assert!(text.len() <= MAX_STATE_BYTES);
        assert!(KnownApps::from_json(&text, 7).is_ok());
    }
}
