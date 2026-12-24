//! `calisto`: asks the session service and prints what it answers.

mod args;
mod client;
mod copy;

use std::path::Path;
use std::process::ExitCode;

use calisto_core::load_config;
use calisto_proto::{Area, Message, PROTOCOL_VERSION, Request, encode_message};

use args::{Args, Command, parse_args};
use client::{ClientError, request, request_line, subscribe, subscribe_lines};

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;

fn print_line(line: &[u8]) {
    println!("{}", String::from_utf8_lossy(line).trim_end());
}

/// The seam where each area's view plugs in; until then a message prints as its JSON line.
fn render(message: &Message) {
    print_line(&encode_message(PROTOCOL_VERSION, message));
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

fn talk(args: &Args) -> Result<(), ClientError> {
    let socket = calisto_session::socket_path().map_err(|_| ClientError::NoSocket)?;
    let get = |area| Request::Get { area };
    match (&args.command, args.json) {
        (Command::Status, true) => print_line(&request_line(&socket, &get(Area::Overview))?),
        (Command::Status, false) => render(&request(&socket, &get(Area::Overview))?),
        (Command::Area(area), true) => print_line(&request_line(&socket, &get(*area))?),
        (Command::Area(area), false) => render(&request(&socket, &get(*area))?),
        (Command::Watch(areas), true) => subscribe_lines(&socket, areas, &mut |line| {
            print_line(line);
            true
        })?,
        (Command::Watch(areas), false) => subscribe(&socket, areas, &mut |message| {
            render(&message);
            true
        })?,
        (Command::CheckConfig | Command::Version | Command::Help, _) => {}
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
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
        _ => match talk(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e.to_string()),
        },
    }
}
