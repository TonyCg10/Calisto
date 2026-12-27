//! The overview: counts folded from every area's current items.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use calisto_proto::{
    AppimageItem, Area, AreaState, ConnectionItem, DriftItem, Exposure, ListenerItem,
    OverviewAntivirus, OverviewAppimages, OverviewConnections, OverviewDrift, OverviewItem,
    OverviewListeners, OverviewPermissions, OverviewProfiles, OverviewReviews, OverviewSensors,
    OverviewServices, OverviewVulnerabilities, PermSource, PermissionItem, ProfileItem,
    QuarantineItem, QuarantineState, ReviewItem, ReviewState, ScanEngineItem, Scope, SensorItem,
    SensorKind, ServiceItem, VulnerabilityItem,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::time::parse_rfc3339;

const DAY: Duration = Duration::from_secs(24 * 3600);

/// The items of `area` when it is ready; an item that does not parse is skipped.
fn ready<T: DeserializeOwned>(
    states: &BTreeMap<Area, (AreaState, Vec<Value>)>,
    area: Area,
) -> Option<Vec<T>> {
    let (state, items) = states.get(&area)?;
    (*state == AreaState::Ready).then(|| {
        items
            .iter()
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect()
    })
}

fn count<T>(items: &[T], keep: impl Fn(&T) -> bool) -> u32 {
    u32::try_from(items.iter().filter(|item| keep(item)).count()).unwrap_or(u32::MAX)
}

/// Counts for `calisto status` and the shell. `cache_as_of` is when the advisory list was
/// fetched: the date shown when there are no findings. A count is `None` when its area is not
/// ready.
#[must_use]
#[allow(clippy::too_many_lines)] // one block per area, kept in the order of the item
pub fn overview(
    states: &BTreeMap<Area, (AreaState, Vec<Value>)>,
    now: SystemTime,
    cache_as_of: Option<&str>,
) -> OverviewItem {
    let vulnerabilities = ready::<VulnerabilityItem>(states, Area::Vulnerabilities);
    let sensors = ready::<SensorItem>(states, Area::Sensors);
    let listeners = ready::<ListenerItem>(states, Area::Listeners);
    let permissions = ready::<PermissionItem>(states, Area::Permissions);
    let drift = ready::<DriftItem>(states, Area::Drift);
    let services = ready::<ServiceItem>(states, Area::Services);
    let reviews = ready::<ReviewItem>(states, Area::Reviews);
    // The history items of the same area do not parse as the engine item and are skipped.
    let antivirus = ready::<ScanEngineItem>(states, Area::Scans)
        .and_then(|items| {
            items
                .into_iter()
                .find(|item| item.key == ScanEngineItem::KEY)
        })
        .map(|engine| OverviewAntivirus {
            state: engine.state,
            quarantined: ready::<QuarantineItem>(states, Area::Quarantine).map_or(0, |items| {
                count(&items, |item| item.state == QuarantineState::Quarantined)
            }),
            old: engine.old,
            late: engine.daily.late,
        });
    let connections = ready::<ConnectionItem>(states, Area::Connections).map(|items| {
        let total = |field: fn(&ConnectionItem) -> u32| {
            items.iter().map(field).fold(0u32, u32::saturating_add)
        };
        OverviewConnections {
            apps: u32::try_from(items.len()).unwrap_or(u32::MAX),
            destinations: total(|item| item.destinations),
            new: total(|item| item.new),
            learning: items.iter().any(|item| item.learning_until.is_some()),
        }
    });

    // `panic` and `x11_ready` are the state of files, which no area carries: the service sets them after this.
    let profiles = ready::<ProfileItem>(states, Area::Profiles).map(|items| OverviewProfiles {
        count: u32::try_from(items.len()).unwrap_or(u32::MAX),
        running: items
            .iter()
            .map(|i| i.running)
            .fold(0u32, u32::saturating_add),
        panic: false,
        errors: count(&items, |item| item.error.is_some()),
        x11_ready: None,
    });

    let appimages = ready::<AppimageItem>(states, Area::Appimages).map(|items| OverviewAppimages {
        count: u32::try_from(items.len()).unwrap_or(u32::MAX),
        updates: count(&items, |item| item.update.available.is_some()),
        reviews: count(&items, |item| item.review.is_some()),
    });

    let sensor_count = |kind: SensorKind| {
        sensors
            .as_deref()
            .map(|items| count(items, |item| item.kind == kind))
    };
    // Ports, not sockets: one port open on IPv4, IPv6, TCP and UDP is one thing to a person.
    let exposure_count = |exposure: Exposure| {
        listeners.as_deref().map(|items| {
            let ports: BTreeSet<u16> = items
                .iter()
                .filter(|item| item.exposure == exposure)
                .map(|item| item.port)
                .collect();
            u32::try_from(ports.len()).unwrap_or(u32::MAX)
        })
    };
    let at_boot = |scope: Scope| {
        services
            .as_deref()
            .map(|items| count(items, |item| item.scope == scope && item.at_boot))
    };
    let newest = vulnerabilities.as_deref().map(|items| {
        items
            .iter()
            .map(|item| item.data_as_of.as_str())
            .max()
            .map(str::to_owned)
            .or_else(|| cache_as_of.map(str::to_owned))
    });
    OverviewItem {
        antivirus: Some(antivirus),
        connections: Some(connections),
        profiles: Some(profiles),
        appimages: Some(appimages),
        key: OverviewItem::KEY.to_owned(),
        vulnerabilities: OverviewVulnerabilities {
            total: vulnerabilities
                .as_deref()
                .map(|items| count(items, |_| true)),
            fixable: vulnerabilities
                .as_deref()
                .map(|items| count(items, |item| item.fixed.is_some())),
            data_as_of: newest.flatten(),
        },
        sensors: OverviewSensors {
            camera: sensor_count(SensorKind::Camera),
            microphone: sensor_count(SensorKind::Microphone),
            screen: sensor_count(SensorKind::Screen),
        },
        listeners: OverviewListeners {
            any: exposure_count(Exposure::Any),
            lan: exposure_count(Exposure::Lan),
            loopback: exposure_count(Exposure::Loopback),
        },
        permissions: OverviewPermissions {
            broad: permissions.as_deref().map(|items| {
                let apps: BTreeSet<(String, &str)> = items
                    .iter()
                    .filter(|item| item.broad)
                    .map(|item| (format!("{:?}", item.app.kind), item.app.id.as_str()))
                    .collect();
                u32::try_from(apps.len()).unwrap_or(u32::MAX)
            }),
            orphan: permissions.as_deref().map(|items| {
                count(items, |item| {
                    item.source == PermSource::Flatpak
                        && item.permission == "override"
                        && !item.installed
                })
            }),
        },
        drift: OverviewDrift {
            last_day: drift.as_deref().map(|items| {
                count(items, |item| {
                    parse_rfc3339(&item.first_seen)
                        .is_some_and(|seen| now.duration_since(seen).map_or(true, |age| age <= DAY))
                })
            }),
        },
        services: OverviewServices {
            system_at_boot: at_boot(Scope::System),
            user_at_boot: at_boot(Scope::User),
        },
        reviews: OverviewReviews {
            never: reviews
                .as_deref()
                .map(|items| count(items, |item| item.state == ReviewState::Never)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn states(
        entries: Vec<(Area, AreaState, Vec<Value>)>,
    ) -> BTreeMap<Area, (AreaState, Vec<Value>)> {
        entries
            .into_iter()
            .map(|(area, state, items)| (area, (state, items)))
            .collect()
    }

    fn drift_json(key: &str, first_seen: &str) -> Value {
        json!({"key": key, "kind": "unit_added", "subject": "s", "detail": "", "first_seen": first_seen})
    }

    fn app(id: &str) -> Value {
        json!({"kind": "flatpak", "id": id, "name": id, "exe": null, "unit": null, "package": null})
    }

    fn perm(key: &str, id: &str, permission: &str, broad: bool, installed: bool) -> Value {
        json!({"key": key, "app": app(id), "source": "flatpak", "permission": permission,
               "value": [], "set_by": "user", "broad": broad, "installed": installed})
    }

    fn review(key: &str, state: &str) -> Value {
        json!({"key": key, "pkgbase": key, "installed": "1-1", "approved": null,
               "approved_at": null, "state": state, "accepted": [], "network_in_build": false,
               "payload": []})
    }

    #[test]
    fn connections_fold_counts_and_stay_null_until_ready() {
        let none = overview(&states(vec![]), SystemTime::UNIX_EPOCH, None);
        assert_eq!(none.connections, Some(None));
        let item = |key: &str, destinations: u32, new: u32, learning: Option<&str>| {
            json!({"key": key, "app": app(key), "destinations": destinations, "new": new,
                   "loopback": 0, "last_seen": "2026-12-24T10:00:00Z", "notify": true,
                   "notify_default": true, "learning_until": learning, "programs": []})
        };
        let ready = overview(
            &states(vec![(
                Area::Connections,
                AreaState::Ready,
                vec![
                    item("a", 5, 1, None),
                    item("b", 3, 2, Some("2026-12-31T00:00:00Z")),
                ],
            )]),
            SystemTime::UNIX_EPOCH,
            None,
        );
        assert_eq!(
            ready.connections,
            Some(Some(OverviewConnections {
                apps: 2,
                destinations: 8,
                new: 3,
                learning: true
            }))
        );
    }

    #[test]
    fn overview_counts_are_null_for_an_unready_area() {
        let item = overview(
            &states(vec![
                (Area::Sensors, AreaState::Unavailable, vec![]),
                (Area::Drift, AreaState::Ready, vec![]),
            ]),
            SystemTime::UNIX_EPOCH,
            None,
        );
        assert_eq!(item.key, "overview");
        assert_eq!(item.sensors.camera, None);
        assert_eq!(item.listeners.any, None, "an area never seen");
        assert_eq!(item.vulnerabilities.total, None);
        assert_eq!(item.vulnerabilities.data_as_of, None);
        assert_eq!(item.drift.last_day, Some(0));
        let json = serde_json::to_value(&item).unwrap_or_default();
        assert!(json["sensors"]["camera"].is_null());
    }

    #[test]
    fn drift_last_day_counts_only_the_last_24_hours() {
        let now = parse_rfc3339("2026-12-24T12:00:00Z").unwrap_or(SystemTime::UNIX_EPOCH);
        let item = overview(
            &states(vec![(
                Area::Drift,
                AreaState::Ready,
                vec![
                    drift_json("a", "2026-12-24T11:00:00Z"),
                    drift_json("b", "2026-12-23T12:00:00Z"),
                    drift_json("c", "2026-12-23T11:59:59Z"),
                    drift_json("d", "2026-12-01T00:00:00Z"),
                ],
            )]),
            now,
            None,
        );
        assert_eq!(item.drift.last_day, Some(2));
    }

    #[test]
    fn a_port_open_on_several_sockets_counts_once() {
        let socket = |proto: &str, address: &str, port: u16, exposure: &str| {
            json!({"key": format!("{proto}:{address}:{port}"), "proto": proto, "address": address,
                   "port": port, "exposure": exposure, "app": null, "pid": null,
                   "attribution": "own_only"})
        };
        let item = overview(
            &states(vec![(
                Area::Listeners,
                AreaState::Ready,
                vec![
                    socket("tcp", "0.0.0.0", 5355, "any"),
                    socket("tcp", "::", 5355, "any"),
                    socket("udp", "0.0.0.0", 5355, "any"),
                    socket("udp", "0.0.0.0", 1760, "any"),
                    socket("tcp", "127.0.0.53", 53, "loopback"),
                    socket("udp", "127.0.0.53", 53, "loopback"),
                ],
            )]),
            SystemTime::UNIX_EPOCH,
            None,
        );
        assert_eq!(item.listeners.any, Some(2));
        assert_eq!(item.listeners.lan, Some(0));
        assert_eq!(item.listeners.loopback, Some(1));
    }

    #[test]
    fn counts_follow_each_area() {
        let vuln = |key: &str, fixed: Value, as_of: &str| {
            json!({"key": key, "package": "p", "installed": "1", "fixed": fixed,
                   "severity": "high", "kinds": [], "advisories": [], "source": "arch_tracker",
                   "data_as_of": as_of})
        };
        let svc = |key: &str, scope: &str, at_boot: bool| {
            json!({"key": key, "unit": key, "scope": scope, "description": "", "package": null,
                   "enabled": "enabled", "active": "active", "at_boot": at_boot,
                   "required_by": [], "listens": [], "protected": false})
        };
        let item = overview(
            &states(vec![
                (
                    Area::Vulnerabilities,
                    AreaState::Ready,
                    vec![
                        vuln("a", json!("2"), "2026-12-23T00:00:00Z"),
                        vuln("b", Value::Null, "2026-12-24T00:00:00Z"),
                    ],
                ),
                (
                    Area::Services,
                    AreaState::Ready,
                    vec![
                        svc("s1", "system", true),
                        svc("s2", "user", true),
                        svc("s3", "system", false),
                    ],
                ),
                (
                    Area::Reviews,
                    AreaState::Ready,
                    vec![
                        review("a", "never"),
                        review("b", "approved"),
                        review("c", "never"),
                    ],
                ),
                (
                    Area::Permissions,
                    AreaState::Ready,
                    vec![
                        perm("1", "a.b.C", "filesystems", true, true),
                        perm("2", "a.b.C", "sockets", true, true),
                        perm("flatpak:x:override", "x.y.Z", "override", false, false),
                    ],
                ),
            ]),
            SystemTime::UNIX_EPOCH,
            Some("2026-01-01T00:00:00Z"),
        );
        assert_eq!(item.vulnerabilities.total, Some(2));
        assert_eq!(item.vulnerabilities.fixable, Some(1));
        assert_eq!(
            item.vulnerabilities.data_as_of.as_deref(),
            Some("2026-12-24T00:00:00Z")
        );
        assert_eq!(item.services.system_at_boot, Some(1));
        assert_eq!(item.services.user_at_boot, Some(1));
        assert_eq!(item.permissions.broad, Some(1));
        assert_eq!(item.permissions.orphan, Some(1));
        assert_eq!(item.reviews.never, Some(2));
        let none = overview(
            &states(vec![(Area::Vulnerabilities, AreaState::Ready, vec![])]),
            SystemTime::UNIX_EPOCH,
            Some("2026-01-01T00:00:00Z"),
        );
        assert_eq!(none.vulnerabilities.total, Some(0));
        assert_eq!(
            none.vulnerabilities.data_as_of.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
    }
    #[test]
    fn profiles_fold_counts_and_stay_null_until_ready() {
        let none = overview(&states(vec![]), SystemTime::UNIX_EPOCH, None);
        assert_eq!(none.profiles, Some(None));
        let item = |name: &str, running: u32, error: Value| {
            json!({"key": name, "id": format!("org.calisto.run.{name}"), "name": name,
                   "entry": format!("{name}.desktop"), "exec": ["/usr/bin/x"],
                   "values": {"network": false, "pulseaudio": false, "dri": false, "look": true},
                   "paths": [], "portals": [], "bus": [], "home": "/h", "hand_edited": false,
                   "error": error, "running": running, "last_failure": null,
                   "launcher": {"menu": "/m", "hides": "/h", "prior": false}, "mime": []})
        };
        let ready = overview(
            &states(vec![(
                Area::Profiles,
                AreaState::Ready,
                vec![
                    item("a", 2, Value::Null),
                    item("b", 1, json!({"line": 3, "key": "id", "text": "bad"})),
                ],
            )]),
            SystemTime::UNIX_EPOCH,
            None,
        );
        assert_eq!(
            ready.profiles,
            Some(Some(calisto_proto::OverviewProfiles {
                count: 2,
                running: 3,
                panic: false,
                errors: 1,
                x11_ready: None,
            }))
        );
    }

    #[test]
    fn antivirus_folds_the_engine_item_and_counts_quarantined_files() {
        let none = overview(&states(vec![]), SystemTime::UNIX_EPOCH, None);
        assert_eq!(
            none.antivirus,
            Some(None),
            "null until the engine item is there"
        );
        let engine = json!({"key": "engine", "state": "idle", "clamav": null,
            "signatures": {"built": null, "fetched": null, "count": 0, "daily": null},
            "old": true, "watched": [], "job": null, "daily": {"last": null, "late": true}});
        let history = json!({"key": "s-000001", "at": "2026-12-24T10:00:00Z", "kind": "quick",
            "scope": "quick", "files": 1, "found": 0, "allowed": 0, "errors": 0, "seconds": 1,
            "stopped": false});
        let quarantined = |key: &str, state: &str| {
            json!({"key": key, "name": "a", "from": "/a", "size": 1, "sha256": "00", "signature": "S",
                   "how": "arrival", "at": "2026-12-24T10:00:00Z", "state": state})
        };
        let allow =
            json!({"key": "allow:00:S", "name": "a", "from": "/a", "at": "2026-12-24T10:00:00Z"});
        let item = overview(
            &states(vec![
                (Area::Scans, AreaState::Ready, vec![history, engine]),
                (
                    Area::Quarantine,
                    AreaState::Ready,
                    vec![
                        quarantined("q-000001", "quarantined"),
                        quarantined("q-000002", "held"),
                        quarantined("q-000003", "quarantined"),
                        allow,
                    ],
                ),
            ]),
            SystemTime::UNIX_EPOCH,
            None,
        );
        assert_eq!(
            item.antivirus,
            Some(Some(OverviewAntivirus {
                state: calisto_proto::EngineState::Idle,
                quarantined: 2,
                old: true,
                late: true,
            }))
        );
    }
}
