//! `calisto permissions`: Flatpak and portal grants; broad ones and orphan settings by default.

use calisto_proto::PermissionItem;

use super::{Cell, RenderOptions, Style, app_name, table};
use crate::copy;

fn value(item: &PermissionItem) -> String {
    let text = item.value.join(", ");
    if item.value_more > 0 {
        format!("{text} +{}", item.value_more)
    } else {
        text
    }
}

fn rows(items: &[&PermissionItem]) -> Vec<Vec<Cell>> {
    items
        .iter()
        .map(|item| {
            let permission = if item.broad {
                format!("{}: {}", copy::BROAD_MARK, item.permission)
            } else {
                item.permission.clone()
            };
            let style = if item.broad {
                Style::Yellow
            } else {
                Style::Plain
            };
            vec![
                Cell::plain(&app_name(&item.app)),
                Cell::styled(&permission, style),
                Cell::plain(&value(item)),
                Cell::plain(copy::set_by(item.set_by)),
            ]
        })
        .collect()
}

pub fn render(items: &[PermissionItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_PERMISSIONS.to_owned();
    }
    let mut installed: Vec<&PermissionItem> = items
        .iter()
        .filter(|item| item.installed && (options.all || item.broad))
        .collect();
    let mut orphans: Vec<&PermissionItem> = items.iter().filter(|item| !item.installed).collect();
    let by_app = |a: &&PermissionItem, b: &&PermissionItem| {
        (app_name(&a.app), &a.permission).cmp(&(app_name(&b.app), &b.permission))
    };
    installed.sort_by(by_app);
    orphans.sort_by(by_app);
    let mut sections = Vec::new();
    if !installed.is_empty() {
        sections.push(table(&copy::HEAD_PERMISSIONS, &rows(&installed), options));
    }
    if !orphans.is_empty() {
        sections.push(format!(
            "{}\n{}",
            copy::ORPHAN_HEADING,
            table(&copy::HEAD_PERMISSIONS, &rows(&orphans), options)
        ));
    }
    if sections.is_empty() {
        return copy::EMPTY_PERMISSIONS_NARROW.to_owned();
    }
    sections.join("\n\n")
}

#[cfg(test)]
mod tests {
    use calisto_proto::{PermSource, SetBy};

    use super::super::fixtures::options;
    use super::super::sensors::tests::app;
    use super::*;

    fn grant(
        name: &str,
        permission: &str,
        value: &str,
        broad: bool,
        installed: bool,
    ) -> PermissionItem {
        PermissionItem {
            key: format!("{name}{permission}{value}"),
            app: app(name),
            source: PermSource::Flatpak,
            permission: permission.to_owned(),
            value: vec![value.to_owned()],
            value_more: 0,
            set_by: SetBy::App,
            broad,
            installed,
        }
    }

    fn items() -> Vec<PermissionItem> {
        vec![
            grant("Chat", "filesystem", "host", true, true),
            grant("Chat", "sockets", "wayland", false, true),
            grant("Gone", "override", "devices=all", true, false),
        ]
    }

    #[test]
    fn permissions_at_width_80() {
        assert_eq!(
            render(&items(), &options(80)),
            "\
Aplicación  Permiso             Valor  Puesto por
Chat        amplio: filesystem  host   la aplicación

Ajustes de aplicaciones no instaladas
Aplicación  Permiso           Valor        Puesto por
Gone        amplio: override  devices=all  la aplicación"
        );
    }

    #[test]
    fn permissions_at_width_50() {
        let mut long = items();
        long[0].value = vec!["a-very-long-path-that-goes-on-and-on-forever".to_owned()];
        assert_eq!(
            render(&long, &options(50)),
            "\
Aplicación  Permiso      Valor        Puesto por
Chat        amplio: fi…  a-very-lon…  la aplicaci…

Ajustes de aplicaciones no instaladas
Aplicación  Permiso      Valor        Puesto por
Gone        amplio: ov…  devices=all  la aplicaci…"
        );
    }

    #[test]
    fn all_shows_the_narrow_grants_too() {
        let mut all = options(80);
        all.all = true;
        assert!(render(&items(), &all).contains("wayland"));
        assert!(!render(&items(), &options(80)).contains("wayland"));
    }

    #[test]
    fn permissions_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_PERMISSIONS);
        let narrow = [grant("Chat", "sockets", "wayland", false, true)];
        assert_eq!(
            render(&narrow, &options(80)),
            copy::EMPTY_PERMISSIONS_NARROW
        );
    }
}
