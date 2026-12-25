//! Drift: changes to the machine's standing state since the baseline, and the files that hold them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use calisto_proto::{DriftItem, DriftKind, Exposure, ListenerItem, MAX_ITEMS, Proto};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::time::parse_rfc3339;

pub const PART_UNITS: &str = "units";
pub const PART_LISTENERS: &str = "listeners";
pub const PART_AUTOSTART: &str = "autostart";
pub const PART_FOREIGN: &str = "foreign";
pub const PART_SETUID: &str = "setuid";
pub const PART_GRANTS: &str = "grants";

const KEEP: Duration = Duration::from_secs(30 * 24 * 3600);
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ACKS: usize = 2048;

/// What was standing when Calisto last looked. `recorded` names the parts that have been seen
/// at least once: a part is compared only after its first recording.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Baseline {
    /// `scope:unit` to its enablement state.
    pub units: BTreeMap<String, String>,
    pub listeners: BTreeSet<String>,
    pub autostart: BTreeSet<String>,
    pub foreign: BTreeSet<String>,
    pub setuid: BTreeSet<String>,
    pub grants: BTreeSet<String>,
    pub recorded: BTreeSet<String>,
}

/// One look at the machine; a part is `None` when its source could not be read this time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    pub units: Option<BTreeMap<String, String>>,
    pub listeners: Option<BTreeSet<String>>,
    pub autostart: Option<BTreeSet<String>>,
    pub foreign: Option<BTreeSet<String>>,
    pub setuid: Option<BTreeSet<String>>,
    pub grants: Option<BTreeSet<String>>,
}

fn is_enabled(state: &str) -> bool {
    matches!(state, "enabled" | "enabled-runtime")
}

fn item(
    kind: DriftKind,
    word: &str,
    id: &str,
    subject: &str,
    detail: &str,
    now: &str,
) -> DriftItem {
    DriftItem {
        key: calisto_proto::bound_text(&format!("{word}:{id}")),
        kind,
        subject: calisto_proto::bound_text(subject),
        detail: detail.to_owned(),
        first_seen: now.to_owned(),
    }
}

fn added(
    out: &mut Vec<DriftItem>,
    part: &str,
    old: &BTreeSet<String>,
    new: &BTreeSet<String>,
    recorded: &BTreeSet<String>,
    (kind, word, detail): (DriftKind, &str, &str),
    now: &str,
) {
    if !recorded.contains(part) {
        return;
    }
    for id in new.difference(old) {
        out.push(item(kind, word, id, id, detail, now));
    }
}

/// New items from `old` to `new`, stamped `now`. Removals produce nothing; a part `old` has
/// not recorded yet produces nothing.
#[must_use]
pub fn diff(old: &Baseline, new: &Baseline, now: &str) -> Vec<DriftItem> {
    let mut out = Vec::new();
    if old.recorded.contains(PART_UNITS) {
        for (id, state) in &new.units {
            let subject = id.split_once(':').map_or(id.as_str(), |(_, unit)| unit);
            match old.units.get(id) {
                None => {
                    let detail = if is_enabled(state) {
                        "enabled, starts at boot"
                    } else {
                        "new unit file"
                    };
                    out.push(item(
                        DriftKind::UnitAdded,
                        "unit_added",
                        id,
                        subject,
                        detail,
                        now,
                    ));
                }
                Some(before) if !is_enabled(before) && is_enabled(state) => out.push(item(
                    DriftKind::UnitEnabled,
                    "unit_enabled",
                    id,
                    subject,
                    "enabled, starts at boot",
                    now,
                )),
                Some(_) => {}
            }
        }
    }
    let rec = &old.recorded;
    added(
        &mut out,
        PART_LISTENERS,
        &same_port_view(&old.listeners, &new.listeners),
        &new.listeners,
        rec,
        (DriftKind::ListenerAdded, "listener_added", "new open port"),
        now,
    );
    added(
        &mut out,
        PART_AUTOSTART,
        &old.autostart,
        &new.autostart,
        rec,
        (
            DriftKind::AutostartAdded,
            "autostart_added",
            "new autostart entry",
        ),
        now,
    );
    added(
        &mut out,
        PART_FOREIGN,
        &old.foreign,
        &new.foreign,
        rec,
        (
            DriftKind::ForeignPackageAdded,
            "foreign_package_added",
            "package not in the sync databases",
        ),
        now,
    );
    added(
        &mut out,
        PART_SETUID,
        &old.setuid,
        &new.setuid,
        rec,
        (
            DriftKind::SetuidAdded,
            "setuid_added",
            "new setuid or setgid file",
        ),
        now,
    );
    added(
        &mut out,
        PART_GRANTS,
        &old.grants,
        &new.grants,
        rec,
        (
            DriftKind::PermissionGranted,
            "permission_granted",
            "new portal grant",
        ),
        now,
    );
    out
}

/// The baseline after looking, and the drift it shows. A part that was not observed keeps its
/// old value, so an area that is down never reads as a mass removal or a mass addition.
#[must_use]
pub fn advance(old: &Baseline, observed: &Observed, now: &str) -> (Baseline, Vec<DriftItem>) {
    let mut new = old.clone();
    let mut record = |part: &str, seen: bool| {
        if seen {
            new.recorded.insert(part.to_owned());
        }
    };
    record(PART_UNITS, observed.units.is_some());
    record(PART_LISTENERS, observed.listeners.is_some());
    record(PART_AUTOSTART, observed.autostart.is_some());
    record(PART_FOREIGN, observed.foreign.is_some());
    record(PART_SETUID, observed.setuid.is_some());
    record(PART_GRANTS, observed.grants.is_some());
    if let Some(units) = &observed.units {
        new.units.clone_from(units);
    }
    if let Some(set) = &observed.listeners {
        new.listeners.clone_from(set);
    }
    if let Some(set) = &observed.autostart {
        new.autostart.clone_from(set);
    }
    if let Some(set) = &observed.foreign {
        new.foreign.clone_from(set);
    }
    if let Some(set) = &observed.setuid {
        new.setuid.clone_from(set);
    }
    if let Some(set) = &observed.grants {
        new.grants.clone_from(set);
    }
    let items = diff(old, &new, now);
    (new, items)
}

/// Keeps the items whose `first_seen` is at most 30 days before `now`.
#[must_use]
pub fn expire(items: Vec<DriftItem>, now: SystemTime) -> Vec<DriftItem> {
    items
        .into_iter()
        .filter(|item| {
            parse_rfc3339(&item.first_seen)
                .is_some_and(|seen| now.duration_since(seen).map_or(true, |age| age <= KEEP))
        })
        .collect()
}

/// `existing` plus the `fresh` items it does not hold yet: a known key keeps its first `first_seen`.
/// The newest `MAX_ITEMS` stay.
#[must_use]
pub fn merge(existing: Vec<DriftItem>, fresh: Vec<DriftItem>) -> Vec<DriftItem> {
    let mut merged = existing;
    for item in fresh {
        if !merged.iter().any(|known| known.key == item.key) {
            merged.push(item);
        }
    }
    if merged.len() > MAX_ITEMS {
        merged.drain(..merged.len() - MAX_ITEMS);
    }
    merged
}

/// Like `merge`, without the items whose key is in `acks`.
#[must_use]
pub fn merge_acked(
    existing: Vec<DriftItem>,
    fresh: Vec<DriftItem>,
    acks: &[String],
) -> Vec<DriftItem> {
    let keep = |item: &DriftItem| !acks.contains(&item.key);
    merge(
        existing.into_iter().filter(keep).collect(),
        fresh.into_iter().filter(keep).collect(),
    )
}

/// Where the acknowledged keys live: beside the drift list.
#[must_use]
pub fn acks_path(drift_state: &Path) -> PathBuf {
    drift_state.with_file_name("drift-acks.json")
}

/// The acknowledged keys, oldest first; an absent or broken file is none.
#[must_use]
pub fn read_acks(path: &Path) -> Vec<String> {
    peek_state(path).unwrap_or_default()
}

/// Keeps the newest `MAX_ACKS` keys. No key left removes the file.
///
/// # Errors
/// The file cannot be written or removed.
pub fn write_acks(path: &Path, acks: &[String]) -> std::io::Result<()> {
    if acks.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let start = acks.len().saturating_sub(MAX_ACKS);
    write_state(path, &acks[start..])
}

/// `<proto>:<port>:<app id or "-">`; `None` for a loopback listener or a port in `ephemeral`
/// (inclusive), which tools open at random.
#[must_use]
pub fn listener_key(item: &ListenerItem, ephemeral: (u16, u16)) -> Option<String> {
    if item.exposure == Exposure::Loopback || (ephemeral.0..=ephemeral.1).contains(&item.port) {
        return None;
    }
    let proto = match item.proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    let app = item
        .app
        .as_ref()
        .filter(|app| !app.id.is_empty())
        .map_or("-", |app| app.id.as_str());
    Some(format!("{proto}:{}:{app}", item.port))
}

/// The old listener keys plus every new key that only gained or lost its attribution: the same
/// `<proto>:<port>` with `-` (unknown) on one side. Naming the owner of a known port is not a new port.
fn same_port_view(old: &BTreeSet<String>, new: &BTreeSet<String>) -> BTreeSet<String> {
    fn split(key: &str) -> (&str, &str) {
        let mut cut = key.match_indices(':').map(|(i, _)| i);
        match (cut.next(), cut.next()) {
            (Some(_), Some(second)) => (&key[..second], &key[second + 1..]),
            _ => (key, ""),
        }
    }
    let mut view = old.clone();
    for key in new {
        let (port, app) = split(key);
        if old.iter().any(|other| {
            let (other_port, other_app) = split(other);
            other_port == port && (app == "-" || other_app == "-") && !new.contains(other)
        }) {
            view.insert(key.clone());
        }
    }
    view
}

/// Result of reading a state file.
#[derive(Debug, PartialEq, Eq)]
pub enum Stored<T> {
    Missing,
    Found(T),
    /// Unreadable or malformed; renamed to this path and to be treated as missing.
    SetAside(PathBuf),
}

/// Reads a JSON state file (at most 4 MiB). A bad file is renamed to `<name>.broken`.
#[must_use]
pub fn read_state<T: DeserializeOwned>(path: &Path) -> Stored<T> {
    let bytes = match crate::fsutil::read_capped(path, MAX_STATE_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Stored::Missing,
        Err(_) => return set_aside(path),
    };
    match serde_json::from_slice(&bytes) {
        Ok(value) => Stored::Found(value),
        Err(_) => set_aside(path),
    }
}

/// Reads a JSON state file without touching it: `None` when absent, unreadable or malformed.
pub(crate) fn peek_state<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = crate::fsutil::read_capped(path, MAX_STATE_BYTES).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn set_aside<T>(path: &Path) -> Stored<T> {
    let mut name = path.as_os_str().to_owned();
    name.push(".broken");
    let target = PathBuf::from(name);
    let _ = std::fs::rename(path, &target);
    Stored::SetAside(target)
}

/// Writes `value` as JSON to a temporary file beside `path` and renames it over `path`.
///
/// # Errors
/// The directory or the file cannot be written.
pub fn write_state<T: Serialize + ?Sized>(path: &Path, value: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    crate::fsutil::write_atomic(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_proto::{AppRef, Attribution};
    use std::time::UNIX_EPOCH;

    const NOW: &str = "2026-12-24T10:00:00Z";

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn units(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn full() -> Observed {
        Observed {
            units: Some(units(&[("system:a.service", "enabled")])),
            listeners: Some(set(&["tcp:80:-"])),
            autostart: Some(set(&["a.desktop"])),
            foreign: Some(set(&["paru"])),
            setuid: Some(set(&["/usr/bin/su"])),
            grants: Some(set(&["com.x:camera"])),
        }
    }

    fn listener(port: u16, exposure: Exposure) -> ListenerItem {
        ListenerItem {
            key: "k".to_owned(),
            proto: Proto::Tcp,
            address: "0.0.0.0".to_owned(),
            port,
            exposure,
            app: None,
            pid: None,
            attribution: Attribution::OwnOnly,
        }
    }

    fn drift_item(key: &str, first_seen: &str) -> DriftItem {
        DriftItem {
            key: key.to_owned(),
            kind: DriftKind::UnitAdded,
            subject: "s".to_owned(),
            detail: String::new(),
            first_seen: first_seen.to_owned(),
        }
    }

    #[test]
    fn the_first_baseline_produces_no_drift() {
        let (baseline, items) = advance(&Baseline::default(), &full(), NOW);
        assert!(items.is_empty());
        assert_eq!(baseline.units.len(), 1);
        assert_eq!(baseline.recorded.len(), 6);
    }

    #[test]
    fn a_new_enabled_unit_is_drift() {
        let (base, _) = advance(&Baseline::default(), &full(), NOW);
        let mut seen = full();
        seen.units = Some(units(&[
            ("system:a.service", "enabled"),
            ("user:b.service", "enabled"),
            ("system:c.service", "disabled"),
        ]));
        let (_, items) = advance(&base, &seen, NOW);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].key, "unit_added:system:c.service");
        assert_eq!(items[1].key, "unit_added:user:b.service");
        assert_eq!(items[1].subject, "b.service");
        assert_eq!(items[0].kind, DriftKind::UnitAdded);
        // A known unit that becomes enabled.
        let (base, _) = advance(&Baseline::default(), &seen, NOW);
        let mut later = seen.clone();
        later.units = Some(units(&[("system:c.service", "enabled-runtime")]));
        let (_, items) = advance(&base, &later, NOW);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind, DriftKind::UnitEnabled);
        assert_eq!(items[0].key, "unit_enabled:system:c.service");
    }

    #[test]
    fn a_removed_unit_is_not_drift() {
        let (base, _) = advance(&Baseline::default(), &full(), NOW);
        let mut seen = full();
        seen.units = Some(BTreeMap::new());
        let (next, items) = advance(&base, &seen, NOW);
        assert!(items.is_empty());
        assert!(next.units.is_empty());
    }

    #[test]
    fn naming_the_owner_of_a_known_port_is_not_a_new_port() {
        let old = set(&["tcp:22:-", "udp:53:resolved"]);
        let new = set(&[
            "tcp:22:sshd.service",
            "udp:53:-",
            "tcp:80:nginx",
            "udp:53:other",
        ]);
        let view = same_port_view(&old, &new);
        assert!(view.contains("tcp:22:sshd.service"));
        assert!(view.contains("udp:53:-"));
        assert!(
            !view.contains("udp:53:other"),
            "another named owner is a change"
        );
        assert!(!view.contains("tcp:80:nginx"));
        // The unknown owner is still there and a second one appeared: that is another listener.
        let extra = same_port_view(&set(&["tcp:22:-"]), &set(&["tcp:22:-", "tcp:22:evil"]));
        assert!(!extra.contains("tcp:22:evil"));
        assert!(!same_port_view(&set(&["tcp:22:a"]), &set(&["tcp:22:b"])).contains("tcp:22:b"));
    }

    #[test]
    fn a_loopback_listener_is_not_drift() {
        assert_eq!(
            listener_key(&listener(8080, Exposure::Loopback), (32768, 60999)),
            None
        );
        assert_eq!(
            listener_key(&listener(8080, Exposure::Any), (32768, 60999)),
            Some("tcp:8080:-".to_owned())
        );
        let mut with_app = listener(22, Exposure::Lan);
        with_app.app = Some(AppRef {
            id: "sshd".to_owned(),
            ..AppRef::unknown()
        });
        assert_eq!(
            listener_key(&with_app, (32768, 60999)),
            Some("tcp:22:sshd".to_owned())
        );
    }

    #[test]
    fn an_ephemeral_port_is_not_drift() {
        assert_eq!(
            listener_key(&listener(40000, Exposure::Any), (32768, 60999)),
            None
        );
        assert_eq!(
            listener_key(&listener(32768, Exposure::Any), (32768, 60999)),
            None
        );
        assert_eq!(
            listener_key(&listener(60999, Exposure::Any), (32768, 60999)),
            None
        );
        assert!(listener_key(&listener(61000, Exposure::Any), (32768, 60999)).is_some());
    }

    #[test]
    fn a_known_item_keeps_its_first_seen() {
        let old = vec![drift_item("k1", "2026-12-01T00:00:00Z")];
        let merged = merge(
            old,
            vec![
                drift_item("k1", "2026-12-24T00:00:00Z"),
                drift_item("k2", "2026-12-24T00:00:00Z"),
            ],
        );
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].first_seen, "2026-12-01T00:00:00Z");
    }

    #[test]
    fn items_older_than_thirty_days_expire() {
        let now = parse_rfc3339("2026-12-24T00:00:00Z").unwrap_or(UNIX_EPOCH);
        let kept = expire(
            vec![
                drift_item("old", "2026-11-23T23:59:59Z"),
                drift_item("edge", "2026-11-24T00:00:00Z"),
                drift_item("new", "2026-12-23T00:00:00Z"),
                drift_item("bad", "yesterday"),
            ],
            now,
        );
        let keys: Vec<&str> = kept.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["edge", "new"]);
    }

    #[test]
    fn an_unavailable_area_is_not_compared() {
        let (base, _) = advance(&Baseline::default(), &full(), NOW);
        let mut seen = full();
        seen.units = None;
        let (next, items) = advance(&base, &seen, NOW);
        assert!(items.is_empty());
        assert_eq!(next.units, base.units);
        // When it returns unchanged there is still no drift.
        let (_, items) = advance(&next, &full(), NOW);
        assert!(items.is_empty());
    }

    #[test]
    fn a_part_first_seen_late_is_recorded_without_drift() {
        let mut first = full();
        first.units = None;
        let (base, items) = advance(&Baseline::default(), &first, NOW);
        assert!(items.is_empty() && !base.recorded.contains(PART_UNITS));
        let (_, items) = advance(&base, &full(), NOW);
        assert!(items.is_empty());
    }

    #[test]
    fn each_other_part_reports_additions() {
        let (base, _) = advance(&Baseline::default(), &full(), NOW);
        let mut seen = full();
        seen.listeners = Some(set(&["tcp:80:-", "udp:53:-"]));
        seen.autostart = Some(set(&["a.desktop", "b.desktop"]));
        seen.foreign = Some(set(&["paru", "x-bin"]));
        seen.setuid = Some(set(&["/usr/bin/su", "/usr/bin/evil"]));
        seen.grants = Some(set(&["com.x:camera", "com.y:location"]));
        let (_, items) = advance(&base, &seen, NOW);
        let kinds: Vec<DriftKind> = items.iter().map(|i| i.kind).collect();
        assert_eq!(
            kinds,
            [
                DriftKind::ListenerAdded,
                DriftKind::AutostartAdded,
                DriftKind::ForeignPackageAdded,
                DriftKind::SetuidAdded,
                DriftKind::PermissionGranted
            ]
        );
    }

    #[test]
    fn a_malformed_baseline_is_set_aside() {
        let dir = std::env::temp_dir().join(format!("calisto-drift-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        let path = dir.join("baseline.json");
        assert_eq!(read_state::<Baseline>(&path), Stored::Missing);
        std::fs::write(&path, b"{not json").unwrap_or_default();
        let Stored::SetAside(broken) = read_state::<Baseline>(&path) else {
            panic!("not set aside")
        };
        assert!(broken.is_file() && !path.exists());
        assert_eq!(read_state::<Baseline>(&path), Stored::Missing);
        let (base, _) = advance(&Baseline::default(), &full(), NOW);
        write_state(&path, &base).unwrap_or_default();
        assert_eq!(read_state::<Baseline>(&path), Stored::Found(base));
        assert!(!dir.join("baseline.json.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_acknowledged_key_does_not_come_back_with_merge_acked() {
        let acks = vec!["a".to_owned()];
        let merged = merge_acked(
            vec![drift_item("b", "2026-12-01T00:00:00Z")],
            vec![
                drift_item("a", NOW),
                drift_item("b", NOW),
                drift_item("c", NOW),
            ],
            &acks,
        );
        let keys: Vec<&str> = merged.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["b", "c"]);
        assert_eq!(merged[0].first_seen, "2026-12-01T00:00:00Z");
        assert_eq!(merge(vec![], vec![drift_item("a", NOW)]).len(), 1);
    }

    #[test]
    fn acks_keep_insertion_order_cap_at_2048_and_vanish_when_empty() {
        let dir = std::env::temp_dir().join(format!("calisto-acks-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        let path = acks_path(&dir.join("drift.json"));
        assert_eq!(path, dir.join("drift-acks.json"));
        assert!(read_acks(&path).is_empty());
        let many: Vec<String> = (0..MAX_ACKS + 5).map(|n| format!("k{n}")).collect();
        write_acks(&path, &many).unwrap_or_default();
        let back = read_acks(&path);
        assert_eq!(back.len(), MAX_ACKS);
        assert_eq!(back[0], "k5");
        write_acks(&path, &[]).unwrap_or_default();
        assert!(!path.exists());
        write_acks(&path, &[]).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
