//! `calisto drift`: what changed since the baseline, newest first.

use calisto_proto::DriftItem;

use super::{Cell, RenderOptions, relative, table};
use crate::copy;

pub fn render(items: &[DriftItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_DRIFT.to_owned();
    }
    let mut sorted: Vec<&DriftItem> = items.iter().collect();
    sorted.sort_by(|a, b| b.first_seen.cmp(&a.first_seen));
    let rows: Vec<Vec<Cell>> = sorted
        .iter()
        .map(|item| {
            vec![
                Cell::plain(&relative(&item.first_seen, options.now)),
                Cell::plain(copy::drift_kind(item.kind)),
                Cell::plain(&format!("«{}»", item.subject)),
            ]
        })
        .collect();
    table(&copy::HEAD_DRIFT, &rows, options)
}

#[cfg(test)]
mod tests {
    use calisto_proto::DriftKind;

    use super::super::fixtures::options;
    use super::*;

    fn change(kind: DriftKind, subject: &str, first_seen: &str) -> DriftItem {
        DriftItem {
            key: format!("{subject}{first_seen}"),
            kind,
            subject: subject.to_owned(),
            detail: String::new(),
            first_seen: first_seen.to_owned(),
        }
    }

    fn items() -> Vec<DriftItem> {
        vec![
            change(
                DriftKind::SetuidAdded,
                "/usr/bin/odd",
                "2026-12-22T09:00:00Z",
            ),
            change(
                DriftKind::UnitEnabled,
                "example.service",
                "2026-12-24T11:00:00Z",
            ),
        ]
    }

    #[test]
    fn drift_at_width_80() {
        assert_eq!(
            render(&items(), &options(80)),
            "\
Cuándo    Qué                Detalle
hace 1 h  Servicio activado  «example.service»
22 dic    Archivo setuid     «/usr/bin/odd»"
        );
    }

    #[test]
    fn drift_at_width_50() {
        let mut long = items();
        long[1].subject = "a-really-long-unit-name-that-keeps-going.service".to_owned();
        assert_eq!(
            render(&long, &options(50)),
            "\
Cuándo    Qué                Detalle
hace 1 h  Servicio activado  «a-really-long-unit-…
22 dic    Archivo setuid     «/usr/bin/odd»"
        );
    }

    #[test]
    fn drift_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_DRIFT);
    }
}
