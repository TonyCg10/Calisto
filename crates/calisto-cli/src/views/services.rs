//! `calisto services`: units that start at boot, or all of them with `--all`.

use calisto_proto::{Scope, ServiceItem};

use super::{Cell, RenderOptions, table};
use crate::copy;

pub fn render(items: &[ServiceItem], options: &RenderOptions) -> String {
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
    table(&copy::HEAD_SERVICES, &rows, options)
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
    fn services_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_SERVICES);
        let only_manual = [unit("cups.service", Scope::System, false, "x")];
        assert_eq!(
            render(&only_manual, &options(80)),
            copy::EMPTY_SERVICES_BOOT
        );
    }
}
