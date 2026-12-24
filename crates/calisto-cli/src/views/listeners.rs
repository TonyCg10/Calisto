//! `calisto listeners`: open ports, exposed ones first.

use calisto_proto::{Attribution, Exposure, ListenerItem};

use super::{Cell, RenderOptions, Style, app_name, table};
use crate::copy;

fn rank(exposure: Exposure) -> u8 {
    match exposure {
        Exposure::Any => 0,
        Exposure::Lan => 1,
        Exposure::Loopback => 2,
    }
}

pub fn render(items: &[ListenerItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_LISTENERS.to_owned();
    }
    let mut sorted: Vec<&ListenerItem> = items.iter().collect();
    sorted.sort_by_key(|item| (rank(item.exposure), item.port));
    let rows: Vec<Vec<Cell>> = sorted
        .iter()
        .map(|item| {
            let style = if item.exposure == Exposure::Any {
                Style::Yellow
            } else {
                Style::Plain
            };
            vec![
                Cell::plain(&item.port.to_string()),
                Cell::plain(copy::proto(item.proto)),
                Cell::plain(&item.address),
                Cell::styled(copy::exposure(item.exposure), style),
                Cell::plain(
                    &item
                        .app
                        .as_ref()
                        .map_or_else(|| copy::NONE_CELL.to_owned(), app_name),
                ),
            ]
        })
        .collect();
    let mut out = table(&copy::HEAD_LISTENERS, &rows, options);
    if items
        .iter()
        .any(|item| item.attribution == Attribution::OwnOnly)
    {
        out.push_str("\n\n");
        out.push_str(copy::OWN_ONLY_FOOTER);
    }
    out
}

#[cfg(test)]
mod tests {
    use calisto_proto::Proto;

    use super::super::fixtures::options;
    use super::super::sensors::tests::app;
    use super::*;

    fn listener(port: u16, exposure: Exposure, name: Option<&str>) -> ListenerItem {
        ListenerItem {
            key: format!("tcp:{port}"),
            proto: Proto::Tcp,
            address: if exposure == Exposure::Loopback {
                "127.0.0.1"
            } else {
                "0.0.0.0"
            }
            .to_owned(),
            port,
            exposure,
            app: name.map(app),
            pid: None,
            attribution: Attribution::OwnOnly,
        }
    }

    fn items() -> Vec<ListenerItem> {
        vec![
            listener(631, Exposure::Loopback, None),
            listener(27036, Exposure::Any, Some("Steam")),
        ]
    }

    #[test]
    fn listeners_at_width_80() {
        assert_eq!(
            render(&items(), &options(80)),
            "\
Puerto  Protocolo  Dirección  Alcance     Aplicación
27036   TCP        0.0.0.0    cualquiera  Steam
631     TCP        127.0.0.1  local       -

Solo se identifican tus procesos; el resto llega con calistod"
        );
    }

    #[test]
    fn listeners_at_width_50() {
        let mut long = items();
        long[1].app = Some(app("An Application With A Remarkably Long Name"));
        assert_eq!(
            render(&long, &options(50)),
            "\
Puerto  Protocolo  Dirección  Alcance    Aplicaci…
27036   TCP        0.0.0.0    cualquie…  An Appli…
631     TCP        127.0.0.1  local      -

Solo se identifican tus procesos; el resto llega con calistod"
        );
    }

    #[test]
    fn listeners_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_LISTENERS);
    }
}
