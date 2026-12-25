//! `calisto services`: units that start at boot, or all of them with `--all`.

use std::collections::BTreeMap;

use calisto_proto::{ActionKind, Scope, ServiceItem};

use super::{Cell, RenderOptions, table};
use crate::copy;

/// Units changed by an applied record that can still be undone, as `<scope>:<unit>`.
pub type Marks = BTreeMap<String, ActionKind>;

pub fn render(items: &[ServiceItem], options: &RenderOptions) -> String {
    render_marked(items, options, &Marks::new())
}

/// The table, with a second line under a unit Calisto changed or one the rule protects.
pub fn render_marked(items: &[ServiceItem], options: &RenderOptions, marks: &Marks) -> String {
    let mut shown: Vec<&ServiceItem> = items
        .iter()
        .filter(|item| options.all || item.at_boot)
        .collect();
    if shown.is_empty() {
        return if options.all || items.is_empty() {
            copy::EMPTY_SERVICES
        } else {
            copy::EMPTY_SERVICES_BOOT
        }
        .to_owned();
    }
    shown.sort_by(|a, b| {
        ((a.scope == Scope::User), &a.unit).cmp(&((b.scope == Scope::User), &b.unit))
    });
    let rows: Vec<Vec<Cell>> = shown
        .iter()
        .map(|item| {
            vec![
                Cell::plain(&item.unit),
                Cell::plain(copy::scope(item.scope)),
                Cell::plain(copy::at_boot(item.at_boot)),
                Cell::plain(copy::unit_active(&item.active)),
                Cell::plain(item.package.as_deref().unwrap_or(copy::NONE_CELL)),
                Cell::plain(&item.description),
            ]
        })
        .collect();
    let text = table(&copy::HEAD_SERVICES, &rows, options);
    let mut lines = text.lines();
    let mut out: Vec<String> = lines.next().map(str::to_owned).into_iter().collect();
    for (item, line) in shown.iter().zip(lines) {
        out.push(line.to_owned());
        let key = format!("{}:{}", calisto_core::scope_word(item.scope), item.unit);
        let mut notes = Vec::new();
        if let Some(kind) = marks.get(&key) {
            notes.push(copy::changed_mark(*kind).to_owned());
        }
        if item.protected || !item.protected_by.as_deref().unwrap_or(&[]).is_empty() {
            let by = item.protected_by.as_deref().unwrap_or(&[]);
            notes.push(copy::protected_mark(
                item.protected,
                by,
                item.protected_by_more,
            ));
        }
        out.extend(notes.into_iter().map(|note| format!("  {note}")));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::options;
    use super::*;

    fn unit(name: &str, scope: Scope, at_boot: bool, description: &str) -> ServiceItem {
        ServiceItem {
            key: name.to_string(),
            unit: name.to_owned(),
            scope,
            description: description.to_owned(),
            package: Some("systemd".to_owned()),
            enabled: "enabled".to_owned(),
            active: "active".to_owned(),
            at_boot,
            required_by: vec![],
            required_by_more: 0,
            listens: vec![],
            listens_more: 0,
            protected: false,
            protected_by: None,
            protected_by_more: 0,
            triggered_by: None,
            triggered_by_more: 0,
        }
    }

    fn items() -> Vec<ServiceItem> {
        vec![
            unit(
                "pipewire.service",
                Scope::User,
                true,
                "PipeWire Multimedia Service",
            ),
            unit("sshd.service", Scope::System, true, "OpenSSH Daemon"),
            unit("cups.service", Scope::System, false, "CUPS Scheduler"),
        ]
    }

    #[test]
    fn services_at_width_80() {
        assert_eq!(
            render(&items(), &options(80)),
            "\
Unidad            Ámbito   Inicio     Estado  Paquete  Qué hace
sshd.service      sistema  al inicio  activo  systemd  OpenSSH Daemon
pipewire.service  usuario  al inicio  activo  systemd  PipeWire Multimedia Serv…"
        );
    }

    #[test]
    fn services_at_width_50() {
        assert_eq!(
            render(&items(), &options(50)),
            "\
Unidad  Ámbito   Inicio   Estado  Paquete  Qué ha…
sshd.…  sistema  al ini…  activo  systemd  OpenSS…
pipew…  usuario  al ini…  activo  systemd  PipeWi…"
        );
    }

    #[test]
    fn all_shows_every_unit() {
        let mut all = options(80);
        all.all = true;
        assert_eq!(render(&items(), &all).lines().count(), 4);
        assert_eq!(render(&items(), &options(80)).lines().count(), 3);
    }

    #[test]
    fn a_changed_unit_gets_a_second_line() {
        let mut list = items();
        list[0].protected_by = Some(vec!["dbus.socket".to_owned()]);
        let marks = Marks::from([("system:sshd.service".to_owned(), ActionKind::UnitDisable)]);
        let text = render_marked(&list, &options(80), &marks);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[1].starts_with("sshd.service"), "{text}");
        assert_eq!(lines[2], "  desactivada con Calisto");
        assert!(lines[3].starts_with("pipewire.service"), "{text}");
        assert_eq!(lines.len(), 5, "{text}");
        assert_eq!(lines[4], "  protegida: la necesitan dbus.socket");
        let plain = render(&items(), &options(80));
        assert_eq!(plain.lines().count(), 3);
    }

    #[test]
    fn services_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_SERVICES);
        let only_manual = [unit("cups.service", Scope::System, false, "x")];
        assert_eq!(
            render(&only_manual, &options(80)),
            copy::EMPTY_SERVICES_BOOT
        );
    }
}
