//! `calisto flatpak`: each application's override and the broad permissions that are on.

use calisto_proto::FlatpakItem;

use super::{Cell, RenderOptions, Style, app_name, table};
use crate::copy;

pub fn render(items: &[FlatpakItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_FLATPAK.to_owned();
    }
    let rows: Vec<Vec<Cell>> = items
        .iter()
        .filter(|item| options.all || item.has_override || item.key == "global")
        .map(|item| {
            let broad: Vec<&str> = item
                .context
                .iter()
                .filter(|entry| entry.broad)
                .map(|entry| entry.entry.as_str())
                .chain(item.bus.iter().filter(|b| b.broad).map(|b| b.name.as_str()))
                .collect();
            let user = item
                .context
                .iter()
                .filter(|e| e.origin == calisto_proto::Origin::User)
                .count()
                + item
                    .bus
                    .iter()
                    .filter(|b| b.origin == calisto_proto::Origin::User)
                    .count()
                + item
                    .env
                    .iter()
                    .filter(|e| e.origin == calisto_proto::Origin::User)
                    .count();
            vec![
                Cell::plain(&app_name(&item.app)),
                Cell::plain(copy::flatpak_state(item)),
                Cell::plain(&user.to_string()),
                if broad.is_empty() {
                    Cell::plain(copy::NONE_CELL)
                } else {
                    Cell::styled(&broad.join(", "), Style::Yellow)
                },
            ]
        })
        .collect();
    if rows.is_empty() {
        return copy::EMPTY_FLATPAK.to_owned();
    }
    table(&copy::HEAD_FLATPAK, &rows, options)
}

#[cfg(test)]
mod tests {
    use calisto_proto::{AppKind, AppRef, ContextEntry, EntryMode, Origin, Permission};

    use super::super::fixtures::options;
    use super::*;

    fn item(id: &str, installed: bool, entries: Vec<ContextEntry>) -> FlatpakItem {
        FlatpakItem {
            key: id.to_owned(),
            app: AppRef {
                kind: AppKind::Flatpak,
                id: id.to_owned(),
                name: id.to_owned(),
                exe: None,
                unit: None,
                package: None,
            },
            installed,
            version: None,
            runtime: None,
            has_override: true,
            context: entries,
            bus: Vec::new(),
            env: Vec::new(),
            raw: None,
            raw_truncated: false,
        }
    }

    #[test]
    fn flatpak_table_marks_leftovers_and_broad_entries() {
        let home = ContextEntry {
            permission: Permission::Filesystems,
            entry: "home".to_owned(),
            mode: None::<EntryMode>,
            on: true,
            declared: false,
            origin: Origin::User,
            broad: true,
        };
        let text = render(
            &[
                item("com.example.Chat", true, vec![home]),
                item("com.example.Gone", false, Vec::new()),
            ],
            &options(80),
        );
        assert!(text.contains("com.example.Chat"), "{text}");
        assert!(text.contains("home"), "{text}");
        assert!(text.contains("sobrante"), "{text}");
    }
}
