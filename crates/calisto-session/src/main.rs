//! `calisto-session`: the user service that serves every area on the session socket.

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::ExitCode;

use calisto_core::load_config;
use calisto_session::{ActionsBackend, Service, config_path, socket_path, sources, state_dir};

const USAGE: &str = "usage: calisto-session [--config PATH]";

fn parse_args() -> Result<Option<PathBuf>, String> {
    let mut args = std::env::args_os().skip(1);
    let mut config = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => {
                config = Some(PathBuf::from(args.next().ok_or("--config needs a path")?));
            }
            Some("--help" | "-h") => return Err(String::new()),
            _ => return Err(format!("unexpected argument {}", arg.to_string_lossy())),
        }
    }
    Ok(config)
}

fn main() -> ExitCode {
    let explicit = match parse_args() {
        Ok(config) => config,
        Err(message) => {
            if !message.is_empty() {
                eprintln!("calisto-session: {message}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let config_file = explicit.or_else(config_path);
    let config = match load_config(config_file.as_deref()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("calisto-session: invalid configuration: {e}");
            return ExitCode::FAILURE;
        }
    };
    let path = match socket_path() {
        Ok(path) => path,
        Err(e) => {
            eprintln!("calisto-session: {e}");
            return ExitCode::FAILURE;
        }
    };
    let Some(state) = state_dir() else {
        eprintln!("calisto-session: neither XDG_STATE_HOME nor HOME is set");
        return ExitCode::FAILURE;
    };
    if let Err(e) = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
    {
        eprintln!("calisto-session: cannot create {}: {e}", state.display());
        return ExitCode::FAILURE;
    }
    let sources = sources(&config);
    // SIGTERM's default action ends the process; the cgroup kill reaps any child.
    let service = match Service::start_with(
        &path,
        sources,
        &config,
        &state,
        ActionsBackend::discover(&config, &state),
    ) {
        Ok(service) => service,
        Err(e) => {
            eprintln!("calisto-session: {e}");
            return ExitCode::FAILURE;
        }
    };
    service.watch_notice_actions();
    loop {
        std::thread::park();
    }
}
