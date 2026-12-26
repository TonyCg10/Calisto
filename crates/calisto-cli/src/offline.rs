//! Direct reading for a stopped service: the session library's collectors, run in-process.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::SystemTime;

use calisto_core::overview;
use calisto_proto::{
    Area, AreaState, AreaStatus, DriftItem, Hello, Mode, OverviewItem, PROTOCOL_VERSION,
};
use calisto_session::sources::{advisories, flatpak, listeners, reviews, sensors, units};
use calisto_session::state_dir;
use serde::Serialize;
use serde_json::Value;

use crate::copy;
use crate::views::{StatusParts, decode};

const MAX_DRIFT_BYTES: u64 = 4 * 1024 * 1024;
const AREAS: [Area; 10] = [
    Area::Vulnerabilities,
    Area::Services,
    Area::Listeners,
    Area::Sensors,
    Area::Permissions,
    Area::Drift,
    Area::Reviews,
    Area::Connections,
    Area::Scans,
    Area::Appimages,
];

/// The `AppImage` surroundings of a command line: boxes run as its own children. A configuration that
/// does not load keeps the defaults, so reading and undo still work.
pub fn appimage_env(config: Option<&Path>) -> Option<calisto_session::appimage::Env> {
    let path = config
        .map(Path::to_owned)
        .or_else(calisto_session::config_path);
    let config = calisto_core::load_config(path.as_deref()).unwrap_or_default();
    let mut env = calisto_session::appimage::Env::discover(&config, &state_dir()?)?;
    env.tools.units = false;
    Some(env)
}

/// The user's roots with actions on: the command line reads and undoes with the service stopped.
pub fn journal_roots() -> Option<calisto_core::Roots> {
    calisto_session::user_roots(&state_dir()?, true)
}

/// The user's roots for a new change made with the service stopped: off when `[actions]` or the kill
/// switch say so, as in the service. A configuration that does not load is an error.
pub fn action_roots(
    config: Option<&Path>,
    kill_switch: &Path,
    state: &Path,
) -> Result<calisto_core::Roots, String> {
    let config = calisto_core::load_config(config).map_err(|e| copy::config_invalid(&e))?;
    calisto_session::user_roots(state, config.actions.enabled)
        .map(|roots| crate::services_act::gated(roots, kill_switch))
        .ok_or_else(|| copy::NO_JOURNAL_DIR.to_owned())
}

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
    let bytes = match calisto_core::read_capped(&path, MAX_DRIFT_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(copy::DRIFT_UNREADABLE.to_owned()),
    };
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
        Area::Reviews => reviews::collect_reviews_once()
            .map(|items| values(&items))
            .map_err(failed),
        Area::Flatpak => Ok(values(
            &calisto_session::sources::flatpak_apps::collect_flatpak_once(),
        )),
        Area::Journal => {
            let roots = journal_roots().ok_or_else(|| copy::NO_JOURNAL_DIR.to_owned())?;
            Ok(values(&calisto_core::list_journal(&roots)))
        }
        // The engine lives in calisto-session; the quarantine is files this process can read.
        Area::Scans => Err(copy::av::SCANS_NEED_SERVICE.to_owned()),
        Area::Quarantine => {
            let roots = journal_roots().ok_or_else(|| copy::NO_JOURNAL_DIR.to_owned())?;
            let (files, allowed) = calisto_core::qstore::items(&roots);
            let mut items = values(&files);
            items.extend(values(&allowed));
            Ok(items)
        }
        Area::Appimages => appimage_env(None)
            .map(|env| values(&calisto_session::appimage::list(&env)))
            .ok_or_else(|| copy::appimage::NEEDS_DIRS.to_owned()),
        // Served by calistod through calisto-session; not read in this process, and without the
        // session nothing says whether calistod runs.
        // `calisto aur pending` and `calisto perfil` read their own directories.
        Area::Connections
        | Area::Destinations
        | Area::NetRules
        | Area::AurPending
        | Area::Profiles
        | Area::ProfileCandidates => Err(crate::views::REASON_SESSION_DOWN.to_owned()),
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
        reviews: decode(items_of(Area::Reviews)),
        net_rules: None,
        engine: None,
        panic_since: None,
    };
    let hello = Hello {
        service: "calisto".to_owned(),
        calisto_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_versions: vec![PROTOCOL_VERSION],
        mode: Mode::Observe,
        areas: statuses,
        actions: Vec::new(),
    };
    (overview, hello, parts)
}

/// The `AppImage` trees an undo rebuilds, in this process.
pub struct OfflineTrees(pub calisto_session::appimage::Env);

impl calisto_core::appimage::AppimageTrees for OfflineTrees {
    fn build(&self, version_dir: &Path) -> Result<(), calisto_proto::Reason> {
        self.trees(&|name| self.running(name)).build(version_dir)
    }

    fn running(&self, name: &str) -> bool {
        calisto_session::appimage::running_instances(&self.0, name) > 0
    }
}

impl OfflineTrees {
    fn trees<'a>(
        &'a self,
        running: &'a (dyn Fn(&str) -> bool + Sync),
    ) -> calisto_session::appimage::Trees<'a> {
        calisto_session::appimage::Trees {
            env: &self.0,
            running,
        }
    }
}

/// The permission store plus the AUR record: what `calisto undo` and `calisto aur approve` act
/// through with the service stopped.
pub struct CliPortal {
    dbus: calisto_session::DbusPortalStore,
    aur: calisto_session::sources::aur_pending::SessionAur,
    pub appimages: Option<OfflineTrees>,
}

impl CliPortal {
    pub fn new(state_dir: &std::path::Path) -> CliPortal {
        CliPortal {
            dbus: calisto_session::DbusPortalStore::default(),
            aur: calisto_session::sources::aur_pending::SessionAur::new(state_dir),
            appimages: None,
        }
    }

    pub fn aur_store(&self) -> &calisto_session::sources::aur_pending::SessionAur {
        &self.aur
    }
}

impl calisto_core::PortalStore for CliPortal {
    fn aur(&self) -> Option<&dyn calisto_core::AurStore> {
        Some(&self.aur)
    }

    fn appimages(&self) -> Option<&dyn calisto_core::appimage::AppimageTrees> {
        self.appimages
            .as_ref()
            .map(|trees| trees as &dyn calisto_core::appimage::AppimageTrees)
    }

    fn id_state(
        &self,
        table: &str,
        id: &str,
    ) -> Result<Option<calisto_core::IdState>, calisto_proto::Reason> {
        self.dbus.id_state(table, id)
    }

    fn put(
        &self,
        table: &str,
        id: &str,
        state: &calisto_core::IdState,
    ) -> Result<(), calisto_proto::Reason> {
        self.dbus.put(table, id, state)
    }

    fn lookup(
        &self,
        table: &str,
        id: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<String>>, calisto_proto::Reason> {
        self.dbus.lookup(table, id)
    }

    fn set(
        &self,
        table: &str,
        id: &str,
        app: &str,
        value: &[String],
    ) -> Result<(), calisto_proto::Reason> {
        self.dbus.set(table, id, app, value)
    }

    fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), calisto_proto::Reason> {
        self.dbus.delete(table, id, app)
    }
}
