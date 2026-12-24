//! Direct reading for a stopped service: the session library's collectors, run in-process.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::time::SystemTime;

use calisto_core::overview;
use calisto_proto::{
    Area, AreaState, AreaStatus, DriftItem, Hello, Mode, OverviewItem, PROTOCOL_VERSION,
};
use calisto_session::sources::{advisories, flatpak, listeners, sensors, units};
use calisto_session::state_dir;
use serde::Serialize;
use serde_json::Value;

use crate::copy;
use crate::views::{StatusParts, decode};

const MAX_DRIFT_BYTES: u64 = 4 * 1024 * 1024;
const AREAS: [Area; 6] = [
    Area::Vulnerabilities,
    Area::Services,
    Area::Listeners,
    Area::Sensors,
    Area::Permissions,
    Area::Drift,
];

fn values<T: Serialize>(items: &[T]) -> Vec<Value> {
    items
        .iter()
        .filter_map(|item| serde_json::to_value(item).ok())
        .collect()
}

/// `drift.json` as the service last wrote it; nothing is written or moved aside.
fn stored_drift() -> Result<Vec<Value>, String> {
    let path = state_dir()
        .ok_or_else(|| copy::NO_STATE_DIR.to_owned())?
        .join("drift.json");
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(copy::DRIFT_UNREADABLE.to_owned()),
    };
    let mut bytes = Vec::new();
    if file
        .take(MAX_DRIFT_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > MAX_DRIFT_BYTES
    {
        return Err(copy::DRIFT_UNREADABLE.to_owned());
    }
    let items: Vec<DriftItem> =
        serde_json::from_slice(&bytes).map_err(|_| copy::DRIFT_UNREADABLE.to_owned())?;
    Ok(values(&items))
}

/// One area read in this process; `Err` is the reason it is not available.
pub fn read_area(area: Area) -> Result<Vec<Value>, String> {
    let failed = |e: calisto_session::sources::SourceError| e.to_string();
    match area {
        Area::Overview => Ok(Vec::new()),
        Area::Vulnerabilities => advisories::collect_vulnerabilities_once(None)
            .map(|items| values(&items))
            .map_err(failed),
        Area::Services => units::collect_units_once()
            .map(|items| values(&items))
            .map_err(failed),
        Area::Listeners => Ok(values(&listeners::collect_listeners_once())),
        Area::Sensors => sensors::collect_sensors_once()
            .map(|items| values(&items))
            .map_err(failed),
        Area::Permissions => flatpak::collect_permissions_once()
            .map(|items| values(&items))
            .map_err(failed),
        Area::Drift => stored_drift(),
    }
}

/// Everything `calisto status` needs, read directly.
pub fn status(now: SystemTime) -> (OverviewItem, Hello, StatusParts) {
    let mut states = BTreeMap::new();
    let mut statuses = BTreeMap::new();
    for area in AREAS {
        let (state, items, reason) = match read_area(area) {
            Ok(items) => (AreaState::Ready, items, None),
            Err(reason) => (AreaState::Unavailable, Vec::new(), Some(reason)),
        };
        statuses.insert(
            area,
            AreaStatus {
                state,
                reason,
                detail: None,
            },
        );
        states.insert(area, (state, items));
    }
    let cache = state_dir().and_then(|dir| advisories::cache_time(&dir));
    let overview = overview(&states, now, cache.as_deref());
    let items_of = |area| {
        states
            .get(&area)
            .map(|(_, items)| items.as_slice())
            .unwrap_or_default()
    };
    let parts = StatusParts {
        running: false,
        sensors: decode(items_of(Area::Sensors)),
        listeners: decode(items_of(Area::Listeners)),
        drift: decode(items_of(Area::Drift)),
    };
    let hello = Hello {
        service: "calisto".to_owned(),
        calisto_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_versions: vec![PROTOCOL_VERSION],
        mode: Mode::Observe,
        areas: statuses,
    };
    (overview, hello, parts)
}
