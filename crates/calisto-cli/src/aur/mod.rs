//! `calisto aur`: the review gate paru runs, `review`, `pending`, `approve`, `status`, `log` and `setup`.

mod allow;
mod gate;
mod pending;
mod report;
mod setup;

// The terminal prompt `calisto quarantine restore` shares with `aur allow-network`.
pub(crate) use gate::{Terminal, answer, put};

use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

use calisto_aur::{PACMAN_LOCAL, RpcError, by_base, fetch_aur_info, load_record, record_path};

use crate::args::{Args, AurCommand, SetupMode};
use crate::copy;
use crate::views::RenderOptions;

const EXIT_ERROR: u8 = gate::EXIT_ERROR;

fn fail(message: &str) -> ExitCode {
    eprintln!("{}", copy::aur::error(message));
    ExitCode::from(EXIT_ERROR)
}

/// Runs one `calisto aur` command. Exit codes are documented in the plan: gate 0/1/2/3,
/// review 0/10/20/2.
pub fn run(command: &AurCommand, args: &Args, options: &RenderOptions) -> ExitCode {
    let shutdown = AtomicBool::new(false);
    match command {
        AurCommand::Gate | AurCommand::Review(_) => {
            let Some(record) = record_path() else {
                return fail(copy::aur::NO_RECORD_PATH);
            };
            let (dir, expected) = match command {
                AurCommand::Review(dir) => (dir.clone(), None),
                _ => match std::env::current_dir() {
                    Ok(dir) => (dir, std::env::var("PKGBASE").ok().filter(|v| !v.is_empty())),
                    Err(e) => return fail(&e.to_string()),
                },
            };
            // An unreadable configuration keeps the default: the lookup stays on.
            let lookup = calisto_core::load_config(calisto_session::config_path().as_deref())
                .map_or(true, |c| c.aur.lookup);
            let fetch = |pkgbase: &str, names: &[String]| {
                if lookup {
                    fetch_aur_info(pkgbase, names, &shutdown)
                } else {
                    Err(RpcError::Disabled)
                }
            };
            let env = gate::Env {
                dir: &dir,
                expected: expected.as_deref(),
                record: &record,
                fetch: &fetch,
                sandbox: &gate::sandboxed_srcinfo,
                shutdown: &shutdown,
                now: SystemTime::now(),
            };
            let code = if matches!(command, AurCommand::Gate) {
                gate::run_gate(&env, gate::Terminal::open())
            } else {
                gate::run_review(&env, args.json, options.colour)
            };
            ExitCode::from(code)
        }
        AurCommand::Status => status(args, options),
        AurCommand::Pending => pending_command(args, options),
        AurCommand::Approve(pkgbase) => approve(pkgbase),
        AurCommand::AllowNetwork { pkgbase, revoke } => {
            let Some(record) = record_path() else {
                return fail(copy::aur::NO_RECORD_PATH);
            };
            let terminal = if *revoke {
                None
            } else {
                gate::Terminal::open()
            };
            ExitCode::from(allow::run_allow(
                &record,
                pkgbase,
                *revoke,
                terminal,
                SystemTime::now(),
            ))
        }
        AurCommand::Log(pkgbase) => {
            let Some(path) = record_path() else {
                return fail(copy::aur::NO_RECORD_PATH);
            };
            let record = load_record(&path);
            if args.json {
                println!("{}", report::log_json(&record, pkgbase.as_deref()));
            } else {
                println!(
                    "{}",
                    report::render_log(&record, pkgbase.as_deref(), options)
                );
            }
            ExitCode::SUCCESS
        }
        AurCommand::Setup(mode) => {
            let paths = match setup::paths_from_env() {
                Ok(paths) => paths,
                Err(e) => return fail(&e),
            };
            let result = match mode {
                SetupMode::Show => Ok(setup::show(&paths)),
                SetupMode::Write => setup::write(&paths),
                SetupMode::Remove => setup::remove(&paths),
            };
            match result {
                Ok(text) => {
                    println!("{text}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            }
        }
    }
}

fn pending_command(args: &Args, options: &RenderOptions) -> ExitCode {
    let Some(record) = record_path() else {
        return fail(copy::aur::NO_RECORD_PATH);
    };
    let Some(aur) = record.parent() else {
        return fail(copy::aur::NO_RECORD_PATH);
    };
    match pending::list(aur, args.json, options) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn approve(pkgbase: &str) -> ExitCode {
    let Some(state) = calisto_session::state_dir() else {
        return fail(copy::aur::NO_RECORD_PATH);
    };
    let Some(roots) = crate::offline::journal_roots() else {
        return fail(copy::NO_JOURNAL_DIR);
    };
    let portal = crate::offline::CliPortal::new(&state);
    let env = pending::Env {
        aur: &calisto_session::sources::aur_pending::aur_dir(&state),
        roots: &roots,
        portal: &portal,
        store: portal.aur_store(),
        kill_switch: Path::new(crate::services_act::KILL_SWITCH),
        now: SystemTime::now(),
    };
    ExitCode::from(pending::run_approve(&env, pkgbase, gate::Terminal::open()))
}

fn status(args: &Args, options: &RenderOptions) -> ExitCode {
    let Some(path) = record_path() else {
        return fail(copy::aur::NO_RECORD_PATH);
    };
    let Ok(foreign) = calisto_session::foreign_versions() else {
        return fail(copy::aur::NO_PACMAN);
    };
    // Keyed by package base like the record and the `reviews` area.
    let installed = by_base(&foreign, Path::new(PACMAN_LOCAL));
    let record = load_record(&path);
    if args.json {
        println!("{}", report::status_json(&installed, &record));
    } else {
        println!("{}", report::render_status(&installed, &record, options));
    }
    ExitCode::SUCCESS
}
