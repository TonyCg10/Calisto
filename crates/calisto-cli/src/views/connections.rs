//! `calisto connections` and its `status` line: who talks to whom, per application.

use calisto_proto::{
    AppKind, Area, AreaState, ConnectionItem, DestinationItem, Hello, Message, OverviewItem,
    Request,
};
use serde_json::Value;

use super::{RenderOptions, app_name, decode, relative, short_date};
use crate::client::ClientError;
use crate::copy;

/// The reason `calisto-session` gives while `calistod` is down.
pub const REASON_CALISTOD_DOWN: &str = "calistod is not running";
/// The reason the CLI gives itself when `calisto-session` is not running: it cannot know about `calistod`.
pub const REASON_SESSION_DOWN: &str = "calisto-session is not running";
/// The reason `calisto-session` gives before its first try to reach `calistod` has ended.
const REASON_CONNECTING: &str = "connecting to calistod";
const REASON_REFUSED: &str = "calistod refused this session";
const TOP_DESTINATIONS: usize = 3;
const NAME_WIDTH: usize = 38;
const SERVICE_WIDTH: usize = 16;

/// Why the area cannot be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Down {
    Absent,
    Disabled,
    Refused,
    Starting,
    /// No `calisto-session` to ask; `calistod` may be fine.
    NeedsSession,
    OldService,
    Failed(String),
}

impl Down {
    pub fn of(state: AreaState, reason: Option<&str>) -> Down {
        match (state, reason) {
            (AreaState::Disabled, _) => Down::Disabled,
            (AreaState::Starting, _) | (_, Some(REASON_CONNECTING)) => Down::Starting,
            (_, Some(REASON_SESSION_DOWN)) => Down::NeedsSession,
            (_, Some(REASON_CALISTOD_DOWN)) => Down::Absent,
            (_, Some(REASON_REFUSED)) => Down::Refused,
            (state, reason) => Down::Failed(copy::area_state_reason(state, reason)),
        }
    }

    /// The text of the command when the area is not there.
    fn render(&self) -> String {
        match self {
            Down::Absent => format!(
                "{}\n\n  {}",
                copy::CONNECTIONS_DOWN_ABSENT,
                copy::START_CALISTOD
            ),
            Down::Disabled => format!(
                "{}\n\n  {}",
                copy::CONNECTIONS_DOWN_DISABLED,
                copy::DISABLED_FILE
            ),
            Down::Refused => copy::CONNECTIONS_DOWN_REFUSED.to_owned(),
            Down::Starting => copy::EMPTY_CONNECTIONS.to_owned(),
            Down::NeedsSession => format!(
                "{}\n\n  {}",
                copy::CONNECTIONS_NEED_SESSION,
                copy::START_SESSION
            ),
            Down::OldService => copy::CONNECTIONS_DOWN_OLD.to_owned(),
            Down::Failed(reason) => copy::connections_unreadable(reason),
        }
    }
}

/// The text for a reason the service gave (or `REASON_CALISTOD_DOWN`).
pub fn down_text(reason: &str) -> String {
    Down::of(AreaState::Unavailable, Some(reason)).render()
}

/// What a `calisto connections` run cannot finish.
#[derive(Debug)]
pub enum RunError {
    Client(ClientError),
    /// A reason for stderr: an unknown application, or `--json` with nothing to print.
    Failed(String),
}

impl From<ClientError> for RunError {
    fn from(error: ClientError) -> Self {
        RunError::Client(error)
    }
}

/// What `calisto connections` was asked.
#[derive(Debug, Clone, Copy)]
pub struct Query<'a> {
    pub app: Option<&'a str>,
    pub new_only: bool,
    pub json: bool,
}

enum Fetch {
    Down(Down),
    Client(ClientError),
}

impl From<ClientError> for Fetch {
    fn from(error: ClientError) -> Self {
        Fetch::Client(error)
    }
}

fn fetch(
    ask: &mut dyn FnMut(&Request) -> Result<Message, ClientError>,
    area: Area,
    app: Option<&str>,
) -> Result<Vec<Value>, Fetch> {
    let request = Request::Get {
        area,
        app: app.map(str::to_owned),
    };
    match ask(&request)? {
        Message::Snapshot { items, .. } => Ok(items),
        Message::Unavailable { reason, .. } => {
            Err(Fetch::Down(Down::of(AreaState::Unavailable, Some(&reason))))
        }
        Message::Error(e) if e.code == calisto_proto::ErrorCode::Unavailable => Err(Fetch::Down(
            Down::of(AreaState::Unavailable, Some(&e.message)),
        )),
        Message::Error(e) if e.code == calisto_proto::ErrorCode::IncompatibleVersion => {
            Err(Fetch::Down(Down::OldService))
        }
        Message::Error(e) => Err(Fetch::Client(ClientError::Protocol(e))),
        _ => Err(Fetch::Client(ClientError::BadMessage(
            "unexpected message".to_owned(),
        ))),
    }
}

fn is_new_connection(value: &Value) -> bool {
    value.get("new").and_then(Value::as_u64).unwrap_or(0) > 0
}

fn is_new_destination(value: &Value) -> bool {
    value.get("new").and_then(Value::as_bool) == Some(true)
}

/// One `calisto connections`: `ask` sends a request to the session service.
///
/// # Errors
/// The service cannot be reached, answers badly, or `--app` names no single application.
pub fn run_connections(
    ask: &mut dyn FnMut(&Request) -> Result<Message, ClientError>,
    query: &Query<'_>,
    options: &RenderOptions,
) -> Result<String, RunError> {
    let down = |down: Down| {
        if query.json {
            Err(RunError::Failed(
                down.render().lines().next().unwrap_or_default().to_owned(),
            ))
        } else {
            Ok(down.render())
        }
    };
    let Message::Hello(hello) = ask(&Request::Hello)? else {
        return Err(ClientError::BadMessage("expected a hello".to_owned()).into());
    };
    match hello.areas.get(&Area::Connections) {
        None => return down(Down::OldService),
        Some(status) if status.state != AreaState::Ready => {
            return down(Down::of(status.state, status.reason.as_deref()));
        }
        Some(_) => {}
    }
    let fetched = |result: Result<Vec<Value>, Fetch>| match result {
        Ok(values) => Ok(Ok(values)),
        Err(Fetch::Down(d)) => Ok(Err(d)),
        Err(Fetch::Client(e)) => Err(RunError::Client(e)),
    };
    let connections = match fetched(fetch(ask, Area::Connections, None))? {
        Ok(values) => values,
        Err(d) => return down(d),
    };
    let items: Vec<ConnectionItem> = decode(&connections);

    let Some(wanted) = query.app else {
        if query.json {
            let shown = connections
                .into_iter()
                .filter(|v| !query.new_only || is_new_connection(v))
                .collect();
            return Ok(Value::Array(shown).to_string());
        }
        let destinations = match fetched(fetch(ask, Area::Destinations, None))? {
            Ok(values) => values,
            Err(d) => return down(d),
        };
        return Ok(clean(&render(
            &items,
            &decode(&destinations),
            query.new_only,
            options,
        )));
    };

    let item = resolve(&items, wanted).map_err(RunError::Failed)?;
    let destinations = match fetched(fetch(ask, Area::Destinations, Some(&item.key)))? {
        Ok(values) => values,
        Err(d) => return down(d),
    };
    if query.json {
        let shown = destinations
            .into_iter()
            .filter(|v| !query.new_only || is_new_destination(v))
            .collect();
        return Ok(Value::Array(shown).to_string());
    }
    Ok(clean(&render_app(
        item,
        &decode(&destinations),
        query.new_only,
        options,
    )))
}

/// The application `query` names: its key, then its id, then its name, ignoring case.
///
/// # Errors
/// Nothing matches, or several applications do (the message names their keys).
pub fn resolve<'a>(items: &'a [ConnectionItem], query: &str) -> Result<&'a ConnectionItem, String> {
    let wanted = query.trim().to_lowercase();
    let stages: [&dyn Fn(&ConnectionItem) -> bool; 3] = [
        &|item| item.key.to_lowercase() == wanted,
        &|item| !item.app.id.is_empty() && item.app.id.to_lowercase() == wanted,
        &|item| {
            app_name(&item.app).to_lowercase() == wanted
                || (!item.app.name.is_empty() && item.app.name.to_lowercase() == wanted)
        },
    ];
    for stage in stages {
        let found: Vec<&ConnectionItem> = items.iter().filter(|item| stage(item)).collect();
        match found.as_slice() {
            [] => {}
            [one] => return Ok(one),
            many => {
                let keys: Vec<String> = many.iter().map(|item| item.key.clone()).collect();
                return Err(copy::app_ambiguous(query, &keys));
            }
        }
    }
    Err(copy::app_unknown(query))
}

fn rule(item: &ConnectionItem) -> &'static str {
    match item.app.kind {
        AppKind::Flatpak => copy::RULE_FLATPAK,
        AppKind::Profile | AppKind::Desktop => copy::RULE_APP,
        AppKind::Unit if item.key.starts_with("unit:system:") => copy::RULE_SYSTEM_UNIT,
        AppKind::Unit => copy::RULE_USER_UNIT,
        AppKind::Exe | AppKind::Unknown => copy::RULE_EXE,
    }
}

/// How the "…and N more" line names the application to `--app`.
fn app_hint(item: &ConnectionItem) -> String {
    if item.app.kind == AppKind::Flatpak && !item.app.id.is_empty() {
        item.app.id.clone()
    } else {
        format!("{:?}", app_name(&item.app))
    }
}

fn busiest<'a>(
    destinations: &'a [DestinationItem],
    key: &str,
    new_only: bool,
) -> Vec<&'a DestinationItem> {
    let mut mine: Vec<&DestinationItem> = destinations
        .iter()
        .filter(|d| d.app == key && (!new_only || d.new))
        .collect();
    mine.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| a.key.cmp(&b.key))
    });
    mine
}

fn row(d: &DestinationItem, options: &RenderOptions) -> String {
    let name = d
        .name
        .as_deref()
        .or_else(|| d.addresses.first().map(String::as_str))
        .unwrap_or(copy::NONE_CELL);
    let mut line = format!(
        "  {name:<NAME_WIDTH$} {:<SERVICE_WIDTH$} {:>3} · {}",
        copy::port_service(d.proto, d.port),
        d.count,
        relative(&d.last_seen, options.now),
    );
    if d.new {
        line.push_str("  ");
        line.push_str(copy::NEW_MARK);
    }
    if d.blocked.is_some() {
        line.push_str("  ");
        line.push_str(copy::MARK_BLOCKED);
    }
    line
}

/// An application whose whole network a rule cuts says so on its heading.
fn with_cut(head: String, item: &ConnectionItem) -> String {
    if item.cut.is_some() {
        format!("{head}  {}", copy::MARK_NO_NETWORK)
    } else {
        head
    }
}

fn learning_until(items: &[ConnectionItem]) -> Option<String> {
    let latest = items
        .iter()
        .filter_map(|i| i.learning_until.as_deref())
        .max()?;
    short_date(latest)
}

/// Per application, its three busiest destinations and the rest as a count.
pub fn render(
    items: &[ConnectionItem],
    destinations: &[DestinationItem],
    new_only: bool,
    options: &RenderOptions,
) -> String {
    let mut apps: Vec<&ConnectionItem> = items
        .iter()
        .filter(|item| !new_only || item.new > 0)
        .collect();
    if apps.is_empty() {
        return if new_only {
            copy::NO_NEW_DESTINATIONS
        } else {
            copy::EMPTY_CONNECTIONS
        }
        .to_owned();
    }
    apps.sort_by(|a, b| {
        b.destinations
            .cmp(&a.destinations)
            .then_with(|| app_name(&a.app).cmp(&app_name(&b.app)))
    });
    let header = if new_only {
        let total: u64 = apps.iter().map(|i| u64::from(i.new)).sum();
        copy::new_summary(total, apps.len())
    } else {
        let total: u64 = apps.iter().map(|i| u64::from(i.destinations)).sum();
        let new: u64 = apps.iter().map(|i| u64::from(i.new)).sum();
        copy::connections_summary(apps.len(), total, new, learning_until(items).as_deref())
    };
    let mut out = vec![header, String::new()];
    for item in apps {
        out.push(with_cut(
            copy::app_group(&app_name(&item.app), rule(item)),
            item,
        ));
        let mine = busiest(destinations, &item.key, new_only);
        for d in mine.iter().take(TOP_DESTINATIONS) {
            out.push(row(d, options));
        }
        let total = u64::from(if new_only {
            item.new
        } else {
            item.destinations
        });
        let shown = mine.len().min(TOP_DESTINATIONS) as u64;
        if total > shown {
            out.push(copy::more_destinations(total - shown, &app_hint(item)));
        }
    }
    out.join("\n")
}

/// Every destination of one application.
pub fn render_app(
    item: &ConnectionItem,
    destinations: &[DestinationItem],
    new_only: bool,
    options: &RenderOptions,
) -> String {
    let mine = busiest(destinations, &item.key, new_only);
    let head = with_cut(
        copy::app_group_total(
            &app_name(&item.app),
            rule(item),
            u64::from(item.destinations),
        ),
        item,
    );
    if mine.is_empty() {
        let body = if new_only {
            copy::NO_NEW_DESTINATIONS
        } else {
            copy::EMPTY_CONNECTIONS
        };
        return format!("{head}\n\n{body}");
    }
    let mut out = vec![head, String::new()];
    out.extend(mine.iter().map(|d| row(d, options)));
    out.join("\n")
}

/// Names and addresses come from other programs: no control byte reaches the terminal.
pub(super) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

/// The `Conexiones` row of `calisto status`.
pub fn status_line(overview: &OverviewItem, hello: &Hello) -> String {
    if let Some(Some(c)) = &overview.connections {
        return copy::status_connections(c.apps, c.destinations, c.new, c.learning);
    }
    let down = match hello.areas.get(&Area::Connections) {
        None => Down::OldService,
        Some(status) => Down::of(status.state, status.reason.as_deref()),
    };
    match down {
        Down::Absent => copy::STATUS_CONNECTIONS_ABSENT.to_owned(),
        Down::Disabled => copy::STATUS_CONNECTIONS_DISABLED.to_owned(),
        Down::Refused => copy::STATUS_CONNECTIONS_REFUSED.to_owned(),
        Down::Starting => copy::STATUS_CONNECTIONS_STARTING.to_owned(),
        Down::NeedsSession => copy::STATUS_CONNECTIONS_NEED_SESSION.to_owned(),
        Down::OldService => copy::STATUS_CONNECTIONS_OLD.to_owned(),
        Down::Failed(reason) => copy::unavailable_status(&reason),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use calisto_proto::{ErrorCode, Mode, decode_message};

    use super::*;

    const HELLOS: &str = include_str!("../../../../proto/fixtures/v3/hello.jsonl");
    const CONNECTIONS: &str = include_str!("../../../../proto/fixtures/v3/connections.jsonl");
    const DESTINATIONS: &str = include_str!("../../../../proto/fixtures/v3/destinations.jsonl");
    const OVERVIEWS: &str = include_str!("../../../../proto/fixtures/v3/overview.jsonl");

    /// The service messages of a fixture file, in order.
    fn messages(file: &str) -> Vec<Message> {
        file.lines()
            .filter(|line| line.contains("\"message\""))
            .map(|line| decode_message(line.as_bytes()).expect("fixture decodes").1)
            .collect()
    }

    fn snapshot_of(file: &str, nth: usize) -> Message {
        messages(file)
            .into_iter()
            .filter(|m| matches!(m, Message::Snapshot { .. }))
            .nth(nth)
            .expect("snapshot")
    }

    /// 2026-12-25T01:33:00Z.
    fn options() -> RenderOptions {
        RenderOptions {
            width: 80,
            colour: false,
            now: UNIX_EPOCH + Duration::from_secs(1_798_162_380),
            all: false,
        }
    }

    /// A service that answers with fixtures: hello number `hello`.
    fn ask_with(hello: usize) -> impl FnMut(&Request) -> Result<Message, ClientError> {
        move |request| match request {
            Request::Hello => Ok(messages(HELLOS)[hello].clone()),
            Request::Get {
                area: Area::Connections,
                ..
            } => Ok(snapshot_of(CONNECTIONS, 0)),
            Request::Get {
                area: Area::Destinations,
                app: None,
            } => Ok(snapshot_of(DESTINATIONS, 0)),
            Request::Get {
                area: Area::Destinations,
                app: Some(app),
            } if app == "flatpak:one.ablaze.floorp" => Ok(snapshot_of(DESTINATIONS, 1)),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn run(hello: usize, query: &Query<'_>) -> Result<String, RunError> {
        run_connections(&mut ask_with(hello), query, &options())
    }

    const PLAIN: Query<'static> = Query {
        app: None,
        new_only: false,
        json: false,
    };

    fn text(result: Result<String, RunError>) -> String {
        match result {
            Ok(text) => text,
            Err(RunError::Failed(why)) => panic!("failed: {why}"),
            Err(RunError::Client(e)) => panic!("client: {e}"),
        }
    }

    #[test]
    fn the_list_names_each_application_with_its_busiest_destinations() {
        assert_eq!(
            text(run(0, &PLAIN)),
            "\
2 aplicaciones · 263 destinos hoy · aprendiendo hasta el 31 dic · 3 nuevos

Steam  (servicio de usuario)
  … y 210 más: calisto connections --app \"Steam\"
Floorp  (flatpak)
  www.youtube.com                        HTTPS             51 · ahora
  224.0.0.251                            mDNS               9 · hace 2 min
  192.168.1.20                           TCP 631            2 · hace 6 min  nuevo
  … y 50 más: calisto connections --app one.ablaze.floorp"
        );
    }

    #[test]
    fn app_by_name_lists_all_its_destinations() {
        let query = Query {
            app: Some("floorp"),
            ..PLAIN
        };
        assert_eq!(
            text(run(0, &query)),
            "\
Floorp  (flatpak) · 53 destinos

  www.youtube.com                        HTTPS             51 · ahora
  192.168.1.20                           TCP 631            2 · hace 6 min  nuevo"
        );
        let by_key = Query {
            app: Some("FLATPAK:one.ablaze.floorp"),
            ..PLAIN
        };
        assert_eq!(text(run(0, &by_key)), text(run(0, &query)));
    }

    #[test]
    fn new_shows_only_new_destinations() {
        let query = Query {
            new_only: true,
            ..PLAIN
        };
        assert_eq!(
            text(run(0, &query)),
            "\
3 destinos nuevos · 1 aplicación

Steam  (servicio de usuario)
  … y 3 más: calisto connections --app \"Steam\""
        );
        let connections = |new: u32| {
            let Message::Snapshot { items, .. } = snapshot_of(CONNECTIONS, 0) else {
                panic!("snapshot")
            };
            let mut items: Vec<ConnectionItem> = decode(&items);
            items[0].new = new;
            items
        };
        let Message::Snapshot { items, .. } = snapshot_of(DESTINATIONS, 0) else {
            panic!("snapshot")
        };
        assert_eq!(
            render(&connections(1), &decode(&items), true, &options()),
            "\
4 destinos nuevos · 2 aplicaciones

Steam  (servicio de usuario)
  … y 3 más: calisto connections --app \"Steam\"
Floorp  (flatpak)
  192.168.1.20                           TCP 631            2 · hace 6 min  nuevo"
        );
        let none: Vec<ConnectionItem> = connections(0).into_iter().take(1).collect();
        assert_eq!(
            render(&none, &[], true, &options()),
            copy::NO_NEW_DESTINATIONS
        );
    }

    #[test]
    fn json_prints_the_items_untouched() {
        let query = Query {
            json: true,
            ..PLAIN
        };
        let Message::Snapshot { items, .. } = snapshot_of(CONNECTIONS, 0) else {
            panic!("snapshot")
        };
        assert_eq!(text(run(0, &query)), Value::Array(items).to_string());
        let new = Query {
            json: true,
            new_only: true,
            app: Some("Floorp"),
        };
        let out: Value = serde_json::from_str(&text(run(0, &new))).expect("json");
        let keys: Vec<&str> = out
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|v| v["name"].as_str().or(v["addresses"][0].as_str()))
            .collect();
        assert_eq!(keys, ["192.168.1.20"]);
    }

    #[test]
    fn an_unknown_or_ambiguous_application_is_a_clear_error() {
        let unknown = Query {
            app: Some("nada"),
            ..PLAIN
        };
        let Err(RunError::Failed(why)) = run(0, &unknown) else {
            panic!("expected a refusal")
        };
        assert_eq!(
            why,
            "ninguna aplicación se llama «nada»; mira «calisto connections»"
        );

        let mut items: Vec<ConnectionItem> = decode(&{
            let Message::Snapshot { items, .. } = snapshot_of(CONNECTIONS, 0) else {
                panic!("snapshot")
            };
            items
        });
        items[1].app.name = "FLOORP".to_owned();
        assert_eq!(
            resolve(&items, "floorp").unwrap_err(),
            "«floorp» coincide con varias aplicaciones; usa su clave: flatpak:one.ablaze.floorp, user:app-steam@1234.service"
        );
    }

    #[test]
    fn without_calisto_session_the_text_never_blames_calistod() {
        let text = down_text(REASON_SESSION_DOWN);
        assert!(text.contains("calisto-session"));
        assert!(
            !text.contains("calistod") && !text.contains("sudo"),
            "{text}"
        );
    }

    #[test]
    fn a_link_still_connecting_is_starting_not_absent() {
        assert!(matches!(
            Down::of(AreaState::Unavailable, Some("connecting to calistod")),
            Down::Starting
        ));
    }

    #[test]
    fn calistod_absent_says_how_to_start_it() {
        assert_eq!(
            text(run(1, &PLAIN)),
            "\
Falta el servicio de sistema de Calisto.
Las conexiones las ve calistod, que corre aparte con permisos del sistema. Las demás áreas no lo necesitan. Para arrancarlo:

  sudo systemctl enable --now calistod"
        );
        let json = Query {
            json: true,
            ..PLAIN
        };
        let Err(RunError::Failed(why)) = run(1, &json) else {
            panic!("--json has nothing to print")
        };
        assert_eq!(why, "Falta el servicio de sistema de Calisto.");
    }

    #[test]
    fn disabled_names_the_file_to_delete() {
        assert_eq!(
            text(run(2, &PLAIN)),
            "\
La vista de red está desactivada.
El interruptor de emergencia está puesto: calistod no mira nada. Para volver a activarla, borra este archivo y reinicia el servicio:

  /etc/calisto/disabled"
        );
    }

    #[test]
    fn refused_and_starting_and_other_reasons() {
        assert_eq!(
            Down::of(AreaState::Unavailable, Some(REASON_REFUSED)),
            Down::Refused
        );
        assert!(
            Down::Refused
                .render()
                .starts_with("Esta sesión no puede ver las conexiones.")
        );
        assert!(
            Down::Starting
                .render()
                .starts_with("Todavía no hay conexiones.")
        );
        assert_eq!(
            Down::of(
                AreaState::Unavailable,
                Some("kernel 7.4.1 has no function tcp_connect to attach to")
            )
            .render(),
            "\
No se pueden leer las conexiones.
Calisto dice: kernel 7.4.1 has no function tcp_connect to attach to
La red funciona igual: Calisto solo mira. Las demás áreas siguen funcionando."
        );
    }

    #[test]
    fn a_service_without_the_area_is_too_old() {
        let mut old = |request: &Request| match request {
            Request::Hello => {
                let mut hello = messages(HELLOS)[0].clone();
                if let Message::Hello(h) = &mut hello {
                    h.areas.remove(&Area::Connections);
                    h.mode = Mode::Observe;
                }
                Ok(hello)
            }
            other => panic!("unexpected {other:?}"),
        };
        let out = run_connections(&mut old, &PLAIN, &options()).expect("text");
        assert!(out.starts_with("Este calisto-session no conoce las conexiones."));
    }

    #[test]
    fn a_get_the_service_refuses_is_the_unavailable_text() {
        let mut ask = |request: &Request| match request {
            Request::Hello => Ok(messages(HELLOS)[0].clone()),
            _ => Ok(Message::Error(calisto_proto::ProtocolError::new(
                ErrorCode::Unavailable,
                REASON_CALISTOD_DOWN,
            ))),
        };
        let out = run_connections(&mut ask, &PLAIN, &options()).expect("text");
        assert!(out.ends_with("  sudo systemctl enable --now calistod"));
    }

    #[test]
    fn the_status_line_follows_the_overview_and_the_hello() {
        let overviews = messages(OVERVIEWS);
        let overview = |n: usize| {
            let Message::Snapshot { items, .. } = &overviews[n] else {
                panic!("snapshot")
            };
            serde_json::from_value::<OverviewItem>(items[0].clone()).expect("overview")
        };
        let hello = |n: usize| {
            let Message::Hello(h) = messages(HELLOS)[n].clone() else {
                panic!("hello")
            };
            h
        };
        assert_eq!(
            status_line(&overview(0), &hello(0)),
            "12 aplicaciones · 341 destinos hoy · 3 nuevos"
        );
        assert_eq!(
            status_line(&overview(1), &hello(0)),
            "2 aplicaciones · 40 destinos hoy · aprendiendo"
        );
        assert_eq!(
            status_line(&overview(2), &hello(1)),
            "calistod no está en marcha: sudo systemctl enable --now calistod"
        );
        assert_eq!(
            status_line(&overview(2), &hello(2)),
            "desactivadas (interruptor de emergencia)"
        );
    }
}
