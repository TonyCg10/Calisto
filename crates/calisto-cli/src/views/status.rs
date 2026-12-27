//! `calisto status`: one line per area, with the names the counts alone do not give.

use calisto_proto::{
    Area, DriftItem, Exposure, Hello, ListenerItem, NetRulesEntry, OverviewItem, ReviewItem,
    ScanEngineItem, SensorItem, SensorKind,
};

use super::{RenderOptions, app_name, relative, short_date};
use crate::copy;

const MAX_SENSORS: usize = 3;
const MAX_PORT_NAMES: usize = 3;

/// What the overview's counts cannot name.
#[derive(Debug, Clone, Default)]
pub struct StatusParts {
    pub running: bool,
    pub sensors: Vec<SensorItem>,
    pub listeners: Vec<ListenerItem>,
    pub drift: Vec<DriftItem>,
    pub reviews: Vec<ReviewItem>,
    /// `None` when the area could not be read (service stopped or too old).
    pub net_rules: Option<Vec<NetRulesEntry>>,
    /// The antivirus engine item, for the folder count and the signatures' age.
    pub engine: Option<ScanEngineItem>,
    /// The panic flag is up, set at this local time (`hoy, 22:10`).
    pub panic_since: Option<String>,
}

fn why(hello: &Hello, area: Area) -> String {
    hello.areas.get(&area).map_or_else(
        || copy::area_state_reason(calisto_proto::AreaState::Unavailable, None),
        |status| copy::area_state_reason(status.state, status.reason.as_deref()),
    )
}

fn line(label: &str, text: &str) -> String {
    format!("{label:<width$}{text}", width = copy::LABEL_WIDTH)
}

fn vulns(overview: &OverviewItem) -> Option<String> {
    let v = &overview.vulnerabilities;
    let (total, fixable) = (v.total?, v.fixable?);
    let date = v.data_as_of.as_deref().and_then(short_date);
    Some(copy::status_vulns(fixable, total, date.as_deref()))
}

fn sensors(
    overview: &OverviewItem,
    parts: &StatusParts,
    options: &RenderOptions,
) -> Option<String> {
    let s = &overview.sensors;
    let counts = [
        (SensorKind::Microphone, s.microphone?),
        (SensorKind::Camera, s.camera?),
        (SensorKind::Screen, s.screen?),
    ];
    if counts.iter().all(|&(_, n)| n == 0) {
        return Some(copy::STATUS_NO_SENSORS.to_owned());
    }
    let named: Vec<String> = parts
        .sensors
        .iter()
        .take(MAX_SENSORS)
        .map(|item| {
            copy::status_sensor(
                item.kind,
                &app_name(&item.app),
                &relative(&item.since, options.now),
            )
        })
        .collect();
    if named.is_empty() {
        let counted: Vec<String> = counts
            .iter()
            .filter(|&&(_, n)| n > 0)
            .map(|&(kind, n)| copy::status_sensor_counts(kind, n))
            .collect();
        return Some(counted.join(" · "));
    }
    Some(named.join(" · "))
}

fn listeners(overview: &OverviewItem, parts: &StatusParts) -> Option<String> {
    let l = &overview.listeners;
    let (any, lan, local) = (l.any?, l.lan?, l.loopback?);
    let mut exposed: Vec<&ListenerItem> = parts
        .listeners
        .iter()
        .filter(|item| item.exposure != Exposure::Loopback)
        .collect();
    exposed.sort_by_key(|item| item.exposure != Exposure::Any);
    let mut names: Vec<String> = Vec::new();
    for item in exposed {
        let name = item.app.as_ref().map(app_name);
        let text = name.map_or_else(
            || copy::port_of_another_user(item.port),
            |n| format!("{n} {}", item.port),
        );
        if !names.contains(&text) {
            names.push(text);
        }
        if names.len() == MAX_PORT_NAMES {
            break;
        }
    }
    Some(copy::status_listeners(
        any.saturating_add(lan),
        &names,
        local,
    ))
}

fn drift(overview: &OverviewItem, parts: &StatusParts) -> Option<String> {
    let count = overview.drift.last_day?;
    let newest = parts
        .drift
        .iter()
        .max_by(|a, b| a.first_seen.cmp(&b.first_seen));
    Some(copy::status_drift(
        count,
        newest.map(|item| (item.kind, item.subject.as_str())),
    ))
}

fn blocks(hello: &Hello, parts: &StatusParts) -> Option<String> {
    let status = hello.areas.get(&Area::NetRules);
    if status.is_some_and(|s| s.detail.as_deref() == Some("paused")) {
        return Some(copy::STATUS_BLOCKS_PAUSED.to_owned());
    }
    let Some(status) = status else {
        return Some(copy::STATUS_BLOCKS_OLD.to_owned());
    };
    if status.reason.as_deref() == Some(super::connections::REASON_CALISTOD_DOWN) {
        return Some(copy::STATUS_BLOCKS_DOWN.to_owned());
    }
    let entries = parts.net_rules.as_ref()?;
    let rules = entries
        .iter()
        .filter(|e| matches!(e, NetRulesEntry::Rule(_)))
        .count();
    let pending = entries
        .iter()
        .any(|e| matches!(e, NetRulesEntry::Pending(_)));
    Some(copy::status_blocks(rules, pending))
}

/// The summary. Lines are not cut to the width: the preview's longest is 82 characters.
pub fn render_status(
    overview: &OverviewItem,
    hello: &Hello,
    parts: &StatusParts,
    options: &RenderOptions,
) -> String {
    let rows = [
        (copy::LABEL_VULNS, Area::Vulnerabilities, vulns(overview)),
        (
            copy::LABEL_SENSORS,
            Area::Sensors,
            sensors(overview, parts, options),
        ),
        (
            copy::LABEL_PERMISSIONS,
            Area::Permissions,
            overview
                .permissions
                .broad
                .zip(overview.permissions.orphan)
                .map(|(broad, orphan)| copy::status_permissions(broad, orphan)),
        ),
        (
            copy::LABEL_AUR,
            Area::Reviews,
            overview
                .reviews
                .never
                .map(|never| copy::status_reviews(never, parts.reviews.len())),
        ),
        (
            copy::LABEL_LISTENERS,
            Area::Listeners,
            listeners(overview, parts),
        ),
        (
            copy::LABEL_CONNECTIONS,
            Area::Connections,
            Some(super::connections::status_line(overview, hello)),
        ),
        (copy::LABEL_BLOCKS, Area::NetRules, blocks(hello, parts)),
        (
            copy::LABEL_SERVICES,
            Area::Services,
            overview
                .services
                .system_at_boot
                .zip(overview.services.user_at_boot)
                .map(|(system, user)| copy::status_services(system, user)),
        ),
        (copy::LABEL_DRIFT, Area::Drift, drift(overview, parts)),
        (
            copy::av::LABEL,
            Area::Scans,
            overview
                .antivirus
                .as_ref()
                .and_then(Option::as_ref)
                .map(|av| super::scans::status_line(av, parts.engine.as_ref(), options.now)),
        ),
    ];
    let profiles = overview
        .profiles
        .as_ref()
        .and_then(Option::as_ref)
        .map(|p| p.count);
    let mut out = Vec::new();
    if let Some(since) = &parts.panic_since {
        out.push(copy::profiles::panic_status(since));
    }
    out.push(copy::status_header(
        &hello.calisto_version,
        hello.mode,
        parts.running,
        profiles,
    ));
    out.push(String::new());
    for (label, area, text) in rows {
        let text = text.unwrap_or_else(|| copy::unavailable_status(&why(hello, area)));
        out.push(line(label, &text));
    }
    if let Some(Some(counts)) = &overview.appimages
        && counts.count > 0
    {
        out.push(line(copy::appimage::LABEL, &copy::appimage::status(counts)));
    }
    out.push(String::new());
    out.push(copy::STATUS_FOOTER.to_owned());
    // Names and subjects come from other programs' files: no control bytes reach the terminal.
    out.join("\n")
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use calisto_proto::{
        AreaState, AreaStatus, Attribution, DriftKind, Mode, OverviewDrift, OverviewListeners,
        OverviewPermissions, OverviewReviews, OverviewSensors, OverviewServices,
        OverviewVulnerabilities, Proto, ReviewState,
    };

    use super::super::fixtures::options;
    use super::super::sensors::tests::{app, sensor};
    use super::*;

    fn hello(areas: BTreeMap<Area, AreaStatus>) -> Hello {
        Hello {
            service: "calisto-session".to_owned(),
            calisto_version: "0.1.0".to_owned(),
            supported_versions: vec![1],
            mode: Mode::Observe,
            areas,
            actions: Vec::new(),
        }
    }

    fn overview() -> OverviewItem {
        OverviewItem {
            connections: None,
            profiles: None,
            appimages: None,
            key: "overview".to_owned(),
            vulnerabilities: OverviewVulnerabilities {
                total: Some(22),
                fixable: Some(3),
                data_as_of: Some("2026-12-23T08:00:00Z".to_owned()),
            },
            sensors: OverviewSensors {
                camera: Some(0),
                microphone: Some(1),
                screen: Some(0),
            },
            listeners: OverviewListeners {
                any: Some(2),
                lan: Some(0),
                loopback: Some(14),
            },
            permissions: OverviewPermissions {
                broad: Some(12),
                orphan: Some(7),
            },
            drift: OverviewDrift { last_day: Some(1) },
            services: OverviewServices {
                system_at_boot: Some(12),
                user_at_boot: Some(4),
            },
            reviews: OverviewReviews { never: Some(2) },
            antivirus: None,
        }
    }

    fn listener(port: u16, name: &str) -> ListenerItem {
        ListenerItem {
            key: format!("tcp:{port}"),
            proto: Proto::Tcp,
            address: "0.0.0.0".to_owned(),
            port,
            exposure: Exposure::Any,
            app: Some(app(name)),
            pid: None,
            attribution: Attribution::OwnOnly,
        }
    }

    fn parts() -> StatusParts {
        StatusParts {
            running: true,
            engine: None,
            sensors: vec![sensor(
                SensorKind::Microphone,
                "Floorp",
                "2026-12-24T11:48:00Z",
            )],
            listeners: vec![listener(27036, "Steam"), listener(1760, "magnetitad")],
            drift: vec![DriftItem {
                key: "k".to_owned(),
                kind: DriftKind::UnitEnabled,
                subject: "example.service".to_owned(),
                detail: String::new(),
                first_seen: "2026-12-24T10:00:00Z".to_owned(),
            }],
            reviews: ["a", "b", "c", "d", "e"]
                .iter()
                .map(|name| ReviewItem {
                    key: (*name).to_owned(),
                    pkgbase: (*name).to_owned(),
                    installed: Some("1-1".to_owned()),
                    approved: None,
                    approved_at: None,
                    state: ReviewState::Never,
                    accepted: Vec::new(),
                    network_in_build: false,
                    payload: Vec::new(),
                })
                .collect(),
            net_rules: None,
            panic_since: None,
        }
    }

    #[test]
    fn control_bytes_in_a_name_never_reach_the_terminal() {
        let mut parts = StatusParts::default();
        let mut item = sensor(SensorKind::Microphone, "x", "2026-12-24T10:00:00Z");
        item.app.name = "evil\u{1b}[2K\u{1b}]0;x\u{7}".to_owned();
        parts.sensors = vec![item];
        let text = render_status(&overview(), &hello(BTreeMap::new()), &parts, &options(80));
        assert!(!text.contains('\u{1b}') && !text.contains('\u{7}'));
    }

    #[test]
    fn ports_name_a_service_without_its_suffix_and_mark_another_users() {
        let mut parts = parts();
        let mut service = listener(1760, "magnetitad.service");
        if let Some(app) = service.app.as_mut() {
            app.kind = calisto_proto::AppKind::Unit;
        }
        let mut unowned = listener(5355, "");
        unowned.app = None;
        parts.listeners = vec![service, unowned];
        let text = render_status(&overview(), &hello(BTreeMap::new()), &parts, &options(80));
        assert!(
            text.contains("(magnetitad 1760, 5355 de otro usuario)"),
            "{text}"
        );
    }

    #[test]
    fn status_matches_the_preview() {
        let expected = "\
Calisto 0.1.0 · solo lectura · servicio activo

Vulnerabilidades   3 con arreglo disponible · 19 sin arreglo (datos del 23 dic)
Cámara y micro     Micrófono: Floorp, desde hace 12 min
Permisos Flatpak   12 apps con permisos amplios · 7 ajustes huérfanos
AUR                2 de 5 paquetes sin revisar
Puertos            2 abiertos a la red (Steam 27036, magnetitad 1760) · 14 locales
Conexiones         este calisto-session no las conoce; actualízalo
Bloqueos           no disponible con este servicio
Inicio             12 unidades de sistema · 4 de usuario
Cambios (24 h)     1 nuevo: «example.service» arranca al inicio
Antivirus          no disponible: sin datos

Detalle: calisto vulns | sensors | permissions | reviews | listeners | connections | services | drift";
        assert_eq!(
            render_status(&overview(), &hello(BTreeMap::new()), &parts(), &options(80)),
            expected
        );
    }

    #[test]
    fn status_has_the_antivirus_line() {
        let mut o = overview();
        o.antivirus = Some(Some(calisto_proto::OverviewAntivirus {
            state: calisto_proto::EngineState::Idle,
            quarantined: 0,
            old: false,
            late: false,
        }));
        let out = render_status(&o, &hello(BTreeMap::new()), &parts(), &options(80));
        assert!(
            out.contains("Antivirus          vigilando · firmas al día · nada en cuarentena\n"),
            "{out}"
        );
    }

    #[test]
    fn status_names_an_unavailable_area() {
        let mut o = overview();
        o.listeners = OverviewListeners {
            any: None,
            lan: None,
            loopback: None,
        };
        let areas = BTreeMap::from([(
            Area::Listeners,
            AreaStatus {
                state: AreaState::Unavailable,
                reason: Some("no /proc/net".to_owned()),
                detail: None,
            },
        )]);
        let out = render_status(&o, &hello(areas), &parts(), &options(80));
        assert!(
            out.contains("Puertos            no disponible: no /proc/net\n"),
            "{out}"
        );
    }

    #[test]
    fn a_stopped_service_says_so() {
        let mut p = parts();
        p.running = false;
        let out = render_status(&overview(), &hello(BTreeMap::new()), &p, &options(80));
        assert!(
            out.starts_with("Calisto 0.1.0 · solo lectura · servicio parado, lectura directa\n")
        );
    }

    #[test]
    fn appimages_get_a_line_only_when_one_is_installed() {
        let mut o = overview();
        o.appimages = Some(Some(calisto_proto::OverviewAppimages {
            count: 3,
            updates: 1,
            reviews: 1,
        }));
        let out = render_status(&o, &hello(BTreeMap::new()), &parts(), &options(80));
        assert!(
            out.contains("3 instalados · 1 con versión nueva · 1 espera revisión"),
            "{out}"
        );
        o.appimages = Some(Some(calisto_proto::OverviewAppimages {
            count: 0,
            updates: 0,
            reviews: 0,
        }));
        let out = render_status(&o, &hello(BTreeMap::new()), &parts(), &options(80));
        assert!(!out.contains("AppImage"), "{out}");
    }

    #[test]
    fn the_panic_line_comes_first_and_profiles_are_counted() {
        let mut p = parts();
        p.panic_since = Some("hoy, 22:10".to_owned());
        let mut o = overview();
        o.profiles = Some(Some(calisto_proto::OverviewProfiles {
            count: 3,
            running: 1,
            panic: true,
            errors: 0,
            x11_ready: None,
        }));
        let out = render_status(&o, &hello(BTreeMap::new()), &p, &options(80));
        let mut lines = out.lines();
        assert_eq!(
            lines.next(),
            Some("Modo pánico: las aplicaciones aisladas arrancan sin perfil (desde hoy, 22:10).")
        );
        assert_eq!(
            lines.next(),
            Some("Calisto 0.1.0 · solo lectura · servicio activo · 3 perfiles")
        );
    }
}
