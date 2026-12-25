//! `calisto quarantine`: quarantined files with the id that restores them, and the exemptions.

use calisto_proto::{AllowItem, QuarantineItem, QuarantineState};
use serde_json::Value;

use super::scans::tilde;
use super::{Cell, RenderOptions, decode, relative};
use crate::copy::av;

const ALLOW_PREFIX: &str = "allow:";
const GAP: &str = "  ";

fn dir_of(from: &str, home: Option<&str>) -> String {
    let dir = from.rsplit_once('/').map_or("", |(dir, _)| dir);
    tilde(if dir.is_empty() { "/" } else { dir }, home)
}

/// Pads each cell but the last to the widest of its column.
fn columns(rows: &[Vec<String>]) -> Vec<String> {
    let width = |col: usize| {
        rows.iter()
            .filter(|row| col + 1 < row.len())
            .map(|row| row[col].chars().count())
            .max()
            .unwrap_or(0)
    };
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (col, cell) in row.iter().enumerate() {
                if col > 0 {
                    line.push_str(GAP);
                }
                line.push_str(cell);
                if col + 1 < row.len() {
                    let pad = width(col).saturating_sub(cell.chars().count());
                    line.push_str(&" ".repeat(pad));
                }
            }
            line
        })
        .collect()
}

pub fn render_with(
    items: &[QuarantineItem],
    allowed: &[AllowItem],
    options: &RenderOptions,
    home: Option<&str>,
) -> String {
    // Names come from files other programs wrote: no control byte reaches the terminal.
    let clean = |text: &str| Cell::plain(text).text;
    let mut out: Vec<String> = Vec::new();
    if items.is_empty() {
        out.push(av::EMPTY_QUARANTINE.to_owned());
    } else {
        let rows: Vec<Vec<String>> = items
            .iter()
            .map(|item| {
                let mut row = vec![
                    clean(&item.key),
                    clean(&item.name),
                    clean(&item.signature),
                    av::from_dir(&clean(&dir_of(&item.from, home))),
                    relative(&item.at, options.now),
                ];
                match item.state {
                    QuarantineState::Quarantined => {}
                    QuarantineState::Held => row.push(av::HELD_MARK.to_owned()),
                    QuarantineState::Gone => row.push(av::GONE_MARK.to_owned()),
                }
                row
            })
            .collect();
        out.extend(columns(&rows));
    }
    if !allowed.is_empty() {
        out.push(String::new());
        out.push(av::EXEMPT_HEADING.to_owned());
        let rows: Vec<Vec<String>> = allowed
            .iter()
            .map(|item| {
                vec![
                    clean(&item.key),
                    clean(&item.name),
                    av::from_dir(&clean(&dir_of(&item.from, home))),
                    av::exempt_ago(&relative(&item.at, options.now)),
                ]
            })
            .collect();
        out.extend(columns(&rows));
    }
    out.join("\n")
}

/// The raw items of area `quarantine`: files (`q-NNNNNN`) and exemptions (`allow:…`).
pub fn render(values: &[Value], options: &RenderOptions) -> String {
    let (allowed, files): (Vec<Value>, Vec<Value>) = values.iter().cloned().partition(|v| {
        v["key"]
            .as_str()
            .is_some_and(|key| key.starts_with(ALLOW_PREFIX))
    });
    let home = std::env::var("HOME").ok();
    render_with(&decode(&files), &decode(&allowed), options, home.as_deref())
}

#[cfg(test)]
mod tests {
    use calisto_proto::ScanKind;

    use super::super::fixtures::options;
    use super::*;

    const HOME: Option<&str> = Some("/home/u");

    fn item(key: &str, state: QuarantineState) -> QuarantineItem {
        QuarantineItem {
            key: key.to_owned(),
            name: "eicar.com".to_owned(),
            from: "/home/u/Descargas/eicar.com".to_owned(),
            size: 68,
            sha256: "ab".repeat(32),
            signature: "Eicar-Test-Signature".to_owned(),
            how: ScanKind::Arrival,
            at: "2026-12-24T11:59:00Z".to_owned(),
            state,
            reason: None,
        }
    }

    #[test]
    fn one_item_matches_the_preview_line() {
        let text = render_with(
            &[item("q-000001", QuarantineState::Quarantined)],
            &[],
            &options(80),
            HOME,
        );
        assert_eq!(
            text,
            "q-000001  eicar.com  Eicar-Test-Signature  de ~/Descargas  hace 1 min"
        );
    }

    #[test]
    fn held_and_gone_items_are_marked_and_columns_align() {
        let mut long = item("q-000002", QuarantineState::Held);
        long.name = "installer-long.exe".to_owned();
        let text = render_with(
            &[item("q-000001", QuarantineState::Gone), long],
            &[],
            &options(80),
            HOME,
        );
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].starts_with("q-000001  eicar.com           Eicar"),
            "{text}"
        );
        assert!(lines[0].ends_with("el archivo ya no está"), "{text}");
        assert!(lines[1].ends_with("hace 1 min  sin mover"), "{text}");
    }

    #[test]
    fn exemptions_follow_with_their_whole_id() {
        let allow = AllowItem {
            key: format!("allow:{}:Eicar-Test-Signature", "ab".repeat(32)),
            name: "eicar.com".to_owned(),
            from: "/home/u/Descargas/eicar.com".to_owned(),
            at: "2026-12-24T09:00:00Z".to_owned(),
        };
        let text = render_with(&[], std::slice::from_ref(&allow), &options(80), HOME);
        assert_eq!(
            text,
            format!(
                "{}\n\nNo volver a avisar\n{}  eicar.com  de ~/Descargas  devuelto hace 3 h",
                av::EMPTY_QUARANTINE,
                allow.key
            )
        );
    }

    #[test]
    fn raw_values_split_files_from_exemptions() {
        let values = vec![
            serde_json::to_value(item("q-000001", QuarantineState::Quarantined)).unwrap(),
            serde_json::json!({"key": "allow:x:Sig", "name": "a", "from": "/tmp/a", "at": "2026-12-24T09:00:00Z"}),
        ];
        let text = render(&values, &options(80));
        assert!(
            text.contains("q-000001") && text.contains("allow:x:Sig"),
            "{text}"
        );
        assert_eq!(text.matches("q-000001").count(), 1);
    }
}
