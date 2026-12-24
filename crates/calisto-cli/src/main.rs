//! `calisto`: asks the session service and prints what it answers.

mod args;
mod aur;
mod client;
mod copy;
mod offline;
mod views;

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

use calisto_core::load_config;
use calisto_proto::{
    Area, Change, ErrorCode, Message, OverviewDrift, OverviewItem, OverviewListeners,
    OverviewPermissions, OverviewReviews, OverviewSensors, OverviewServices,
    OverviewVulnerabilities, Request,
};
use serde_json::Value;

use args::{Args, Command, parse_args};
use client::{ClientError, request, request_line, subscribe, subscribe_lines};
use views::{RenderOptions, StatusParts};

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const DEFAULT_WIDTH: usize = 80;

fn print_line(line: &[u8]) {
    println!("{}", String::from_utf8_lossy(line).trim_end());
}

fn fail(message: &str) -> ExitCode {
    eprintln!("calisto: {message}");
    ExitCode::from(EXIT_ERROR)
}

fn check_config(config: Option<&Path>) -> ExitCode {
    let Some(path) = config
        .map(Path::to_owned)
        .or_else(calisto_session::config_path)
    else {
        return fail(copy::NO_CONFIG_PATH);
    };
    match load_config(Some(&path)) {
        Ok(_) => {
            println!("{}", copy::config_valid(&path, path.exists()));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&copy::config_invalid(&e)),
    }
}

fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|width| *width >= 20)
        .unwrap_or(DEFAULT_WIDTH)
}

fn render_options(args: &Args) -> RenderOptions {
    RenderOptions {
        width: terminal_width(),
        colour: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        now: SystemTime::now(),
        all: args.all,
    }
}

fn not_running(error: &ClientError) -> bool {
    matches!(error, ClientError::NotRunning | ClientError::NoSocket)
}

fn items_of(socket: &Path, area: Area) -> Vec<Value> {
    match request(socket, &Request::Get { area }) {
        Ok(Message::Snapshot { items, .. }) => items,
        _ => Vec::new(),
    }
}

fn empty_overview() -> OverviewItem {
    OverviewItem {
        key: OverviewItem::KEY.to_owned(),
        vulnerabilities: OverviewVulnerabilities {
            total: None,
            fixable: None,
            data_as_of: None,
        },
        sensors: OverviewSensors {
            camera: None,
            microphone: None,
            screen: None,
        },
        listeners: OverviewListeners {
            any: None,
            lan: None,
            loopback: None,
        },
        permissions: OverviewPermissions {
            broad: None,
            orphan: None,
        },
        drift: OverviewDrift { last_day: None },
        services: OverviewServices {
            system_at_boot: None,
            user_at_boot: None,
        },
        reviews: OverviewReviews { never: None },
    }
}

fn status_live(socket: &Path, options: &RenderOptions) -> Result<String, ClientError> {
    let Message::Hello(hello) = request(socket, &Request::Hello)? else {
        return Err(ClientError::BadMessage("expected a hello".to_owned()));
    };
    let overview = items_of(socket, Area::Overview)
        .first()
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_else(empty_overview);
    let parts = StatusParts {
        running: true,
        sensors: views::decode(&items_of(socket, Area::Sensors)),
        listeners: views::decode(&items_of(socket, Area::Listeners)),
        drift: views::decode(&items_of(socket, Area::Drift)),
        reviews: views::decode(&items_of(socket, Area::Reviews)),
    };
    Ok(views::render_status(&overview, &hello, &parts, options))
}

fn area_live(socket: &Path, area: Area, options: &RenderOptions) -> Result<String, ClientError> {
    match request(socket, &Request::Get { area })? {
        Message::Snapshot { items, .. } => {
            Ok(views::render_area(area, &items, options).unwrap_or_default())
        }
        Message::Unavailable { reason, .. } => Ok(copy::unavailable_area(&reason)),
        Message::Error(e) if e.code == ErrorCode::Unavailable => {
            Ok(copy::unavailable_area(&e.message))
        }
        Message::Error(e) => Err(ClientError::Protocol(e)),
        _ => Err(ClientError::BadMessage("unexpected message".to_owned())),
    }
}

fn area_offline(area: Area, options: &RenderOptions) -> String {
    let body = match offline::read_area(area) {
        Ok(items) => views::render_area(area, &items, options).unwrap_or_default(),
        Err(reason) => copy::unavailable_area(&reason),
    };
    format!("{}\n\n{body}", copy::SERVICE_STOPPED_NOTE)
}

/// Applies a service message to what is held for its area and prints the area again.
fn watch_print(
    held: &mut BTreeMap<Area, BTreeMap<String, Value>>,
    message: &Message,
    options: &RenderOptions,
) {
    let area = match message {
        Message::Snapshot { area, items, .. } => {
            let map = items
                .iter()
                .filter_map(|v| Some((v.get("key")?.as_str()?.to_owned(), v.clone())))
                .collect();
            held.insert(*area, map);
            *area
        }
        Message::Changes { area, changes, .. } => {
            let map = held.entry(*area).or_default();
            for change in changes {
                match change {
                    Change::Upsert { key, item } => {
                        map.insert(key.clone(), item.clone());
                    }
                    Change::Remove { key } => {
                        map.remove(key);
                    }
                }
            }
            *area
        }
        Message::Unavailable { area, reason, .. } => {
            println!("{}\n{}\n", area.name(), copy::unavailable_area(reason));
            return;
        }
        Message::Error(e) => {
            eprintln!("calisto: {}", e.message);
            return;
        }
        Message::Hello(_) | Message::Result(_) => return,
    };
    let items: Vec<Value> = held
        .get(&area)
        .map(|map| map.values().cloned().collect())
        .unwrap_or_default();
    if let Some(text) = views::render_area(area, &items, options) {
        println!("{text}\n");
    } else {
        println!("{}\n", area.name());
    }
}

/// Why a command failed: the service said so, or the command needs one that is not there.
enum Failure {
    Client(ClientError),
    NeedsService(&'static str),
}

impl From<ClientError> for Failure {
    fn from(error: ClientError) -> Self {
        Failure::Client(error)
    }
}

fn talk(args: &Args) -> Result<(), Failure> {
    let options = render_options(args);
    let socket = calisto_session::socket_path().map_err(|_| ClientError::NoSocket);
    let get = |area| Request::Get { area };
    let live = |result: Result<(), ClientError>, needs: &'static str| match result {
        Err(e) if not_running(&e) => Err(Failure::NeedsService(needs)),
        other => other.map_err(Failure::from),
    };
    match (&args.command, args.json) {
        (Command::Watch(areas), json) => {
            let socket = socket?;
            let mut held = BTreeMap::new();
            let result = if json {
                subscribe_lines(&socket, areas, &mut |line| {
                    print_line(line);
                    true
                })
            } else {
                subscribe(&socket, areas, &mut |message| {
                    watch_print(&mut held, &message, &options);
                    true
                })
            };
            live(result, copy::WATCH_NEEDS_SERVICE)
        }
        (Command::Status | Command::Area(Area::Overview), true) => live(
            request_line(&socket?, &get(Area::Overview)).map(|line| print_line(&line)),
            copy::JSON_NEEDS_SERVICE,
        ),
        (Command::Area(area), true) => live(
            request_line(&socket?, &get(*area)).map(|line| print_line(&line)),
            copy::JSON_NEEDS_SERVICE,
        ),
        (Command::Status | Command::Area(Area::Overview), false) => {
            let live = socket.and_then(|socket| status_live(&socket, &options));
            match live {
                Ok(text) => println!("{text}"),
                Err(e) if not_running(&e) => {
                    let (overview, hello, parts) = offline::status(options.now);
                    println!(
                        "{}",
                        views::render_status(&overview, &hello, &parts, &options)
                    );
                }
                Err(e) => return Err(e.into()),
            }
            Ok(())
        }
        (Command::Area(area), false) => {
            let live = socket.and_then(|socket| area_live(&socket, *area, &options));
            match live {
                Ok(text) => println!("{text}"),
                Err(e) if not_running(&e) => println!("{}", area_offline(*area, &options)),
                Err(e) => return Err(e.into()),
            }
            Ok(())
        }
        (Command::CheckConfig | Command::Version | Command::Help | Command::Aur(_), _) => Ok(()),
    }
}

fn main() -> ExitCode {
    let args = match parse_args(
        std::env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned()),
    ) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("calisto: {e}");
            eprintln!("Prueba «calisto help».");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match args.command {
        Command::Help => {
            println!("{}", copy::USAGE);
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("{}", copy::VERSION_LINE);
            ExitCode::SUCCESS
        }
        Command::CheckConfig => check_config(args.config.as_deref()),
        Command::Aur(ref command) => aur::run(command, &args, &render_options(&args)),
        _ => match talk(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(Failure::Client(e)) => fail(&e.to_string()),
            Err(Failure::NeedsService(why)) => fail(why),
        },
    }
}
