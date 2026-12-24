//! `calisto sensors`: who uses the camera, the microphone or the screen.

use calisto_proto::SensorItem;

use super::{Cell, RenderOptions, app_name, relative, table};
use crate::copy;

pub fn render(items: &[SensorItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_SENSORS.to_owned();
    }
    let rows: Vec<Vec<Cell>> = items
        .iter()
        .map(|item| {
            vec![
                Cell::plain(copy::sensor_kind(item.kind)),
                Cell::plain(&app_name(&item.app)),
                Cell::plain(&relative(&item.since, options.now)),
                Cell::plain(copy::sensor_via(item.via)),
            ]
        })
        .collect();
    table(&copy::HEAD_SENSORS, &rows, options)
}

#[cfg(test)]
pub(crate) mod tests {
    use calisto_proto::{AppKind, AppRef, SensorKind, SensorVia};

    use super::super::fixtures::options;
    use super::*;

    pub fn app(name: &str) -> AppRef {
        AppRef {
            kind: AppKind::Desktop,
            id: name.to_lowercase(),
            name: name.to_owned(),
            exe: None,
            unit: None,
            package: None,
        }
    }

    pub fn sensor(kind: SensorKind, name: &str, since: &str) -> SensorItem {
        SensorItem {
            key: format!("{kind:?}{name}"),
            kind,
            app: app(name),
            pid: None,
            since: since.to_owned(),
            via: SensorVia::Pipewire,
        }
    }

    #[test]
    fn sensors_at_width_80() {
        let items = [sensor(
            SensorKind::Microphone,
            "Floorp",
            "2026-12-24T11:48:00Z",
        )];
        assert_eq!(
            render(&items, &options(80)),
            "\
Qué        Aplicación  Desde        Vía
Micrófono  Floorp      hace 12 min  PipeWire"
        );
    }

    #[test]
    fn sensors_at_width_50() {
        let items = [sensor(
            SensorKind::Camera,
            "A Very Long Application Name Here",
            "2026-12-24T09:00:00Z",
        )];
        assert_eq!(
            render(&items, &options(50)),
            "\
Qué     Aplicación              Desde     Vía
Cámara  A Very Long Applicati…  hace 3 h  PipeWire"
        );
    }

    #[test]
    fn sensors_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_SENSORS);
    }

    #[test]
    fn a_long_application_name_is_cut_with_an_ellipsis() {
        let items = [sensor(
            SensorKind::Screen,
            &"x".repeat(100),
            "2026-12-24T11:59:59Z",
        )];
        let out = render(&items, &options(50));
        assert!(out.lines().all(|l| l.chars().count() <= 50), "{out}");
        assert!(out.contains('…'));
    }
}
