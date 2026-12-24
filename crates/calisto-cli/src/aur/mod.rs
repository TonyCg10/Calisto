//! `calisto aur`: the review gate paru runs, `review`, `status`, `log` and `setup`.

mod gate;
mod report;
mod setup;

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

use calisto_aur::{fetch_aur_info, load_record, record_path};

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
            let fetch = |pkgbase: &str| fetch_aur_info(pkgbase, &shutdown);
            let env = gate::Env {
                dir: &dir,
                expected: expected.as_deref(),
                record: &record,
                fetch: &fetch,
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

fn status(args: &Args, options: &RenderOptions) -> ExitCode {
    let Some(path) = record_path() else {
        return fail(copy::aur::NO_RECORD_PATH);
    };
    let (Ok(foreign), Ok(installed)) = (
        calisto_session::foreign_packages(),
        calisto_session::installed_packages(),
    ) else {
        return fail(copy::aur::NO_PACMAN);
    };
    let installed: BTreeMap<String, String> = installed
        .into_iter()
        .filter(|(name, _)| foreign.contains(name))
        .collect();
    let record = load_record(&path);
    if args.json {
        println!("{}", report::status_json(&installed, &record));
    } else {
        println!("{}", report::render_status(&installed, &record, options));
    }
    ExitCode::SUCCESS
}
