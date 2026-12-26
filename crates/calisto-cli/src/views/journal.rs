//! `calisto journal`: changes Calisto made, oldest first, with the id that undoes them.

use calisto_proto::{JournalItem, JournalState};

use super::{Cell, RenderOptions, relative, table};
use crate::copy;

/// What a record did, one phrase per action.
pub fn summary_text(summary: &[calisto_proto::JournalSummary]) -> String {
    let what: Vec<String> = summary
        .iter()
        .map(|s| match (&s.app, &s.unit) {
            (Some(app), _) => format!("{} {app}", copy::action_kind(s.kind)),
            (None, Some(unit)) => {
                format!("{} {}", copy::action_kind(s.kind), copy::journal_unit(unit))
            }
            (None, None) => copy::action_kind(s.kind).to_owned(),
        })
        .collect();
    what.join("; ")
}

pub fn render(items: &[JournalItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_JOURNAL.to_owned();
    }
    let rows: Vec<Vec<Cell>> = items
        .iter()
        .map(|item| {
            let state = match (item.state, item.undoable) {
                (JournalState::Applied, true) => copy::JOURNAL_APPLIED,
                (JournalState::Applied, false) => copy::JOURNAL_KEPT,
                (JournalState::Undone, _) => copy::JOURNAL_UNDONE,
            };
            vec![
                Cell::plain(&item.key),
                Cell::plain(&relative(&item.at, options.now)),
                Cell::plain(&summary_text(&item.summary)),
                Cell::plain(state),
            ]
        })
        .collect();
    table(&copy::HEAD_JOURNAL, &rows, options)
}

#[cfg(test)]
mod tests {
    use calisto_proto::{ActionKind, JournalSummary};

    use super::super::fixtures::options;
    use super::*;

    #[test]
    fn journal_lists_ids_and_states() {
        let items = vec![JournalItem {
            key: "j-000001".to_owned(),
            at: "2026-12-24T11:00:00Z".to_owned(),
            summary: vec![JournalSummary {
                kind: ActionKind::FlatpakReset,
                app: Some("com.example.Chat".to_owned()),
                unit: None,
            }],
            state: JournalState::Applied,
            undoable: true,
        }];
        let text = render(&items, &options(80));
        assert!(
            text.contains("j-000001") && text.contains("com.example.Chat"),
            "{text}"
        );
        assert!(text.contains(copy::JOURNAL_APPLIED), "{text}");
    }

    #[test]
    fn unit_actions_name_their_unit() {
        let items = vec![JournalItem {
            key: "j-000002".to_owned(),
            at: "2026-12-24T11:00:00Z".to_owned(),
            summary: vec![
                JournalSummary {
                    kind: ActionKind::UnitDisable,
                    app: None,
                    unit: Some("system:avahi-daemon.service".to_owned()),
                },
                JournalSummary {
                    kind: ActionKind::UnitStop,
                    app: None,
                    unit: Some("user:pipewire.service".to_owned()),
                },
            ],
            state: JournalState::Applied,
            undoable: true,
        }];
        let text = render(&items, &options(120));
        assert!(
            text.contains("Desactivar avahi-daemon.service; Parar pipewire.service (usuario)"),
            "{text}"
        );
    }

    #[test]
    fn empty_journal_says_so() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_JOURNAL);
    }
}
