//! `calisto-run`: the launcher a profiled menu entry runs (spec 5).

use std::ffi::OsString;
use std::process::ExitCode;

use calisto_run::real::{RealHost, close_inherited_fds, run_env_from_process};
use calisto_run::{copy, run};

fn main() -> ExitCode {
    // First thing: whatever the launcher left open must not reach the box.
    if close_inherited_fds().is_err() {
        eprint!("{}", copy::INHERITED);
        return ExitCode::from(1);
    }
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some(env) = run_env_from_process() else {
        eprint!(
            "calisto-run: faltan HOME o XDG_RUNTIME_DIR\n{}",
            copy::USAGE
        );
        return ExitCode::from(2);
    };
    let mut host = RealHost::new(env);
    let code = run(&argv, &mut host).code();
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}
