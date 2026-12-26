//! `calisto-appimage-read --report [--stdin] [--out <dir>]`: reads the `AppImage` on fd 3 (or stdin), extracts it into
//! `/out` and prints one JSON line. The session runs it inside bubblewrap, with `/proc` mounted.

use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::ExitCode;

use calisto_appimage::elf;
use calisto_appimage::extract::{self, Dir};
use calisto_appimage::report::{Refusal, Report};
use calisto_appimage::{ReadError, inspect_tree};

/// Address space of the reader: backhand keeps every fragment it decompressed, so a crafted image could
/// ask for many GiB; the real samples peak at 140 MB resident. The CLI's boxes have no unit to cap them.
const MAX_ADDRESS_SPACE: u64 = 2 << 30;

fn main() -> ExitCode {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    // A lower hard limit already set (`ulimit -v`) stays: raising it would fail.
    let cap = getrlimit(Resource::As)
        .maximum
        .map_or(MAX_ADDRESS_SPACE, |hard| hard.min(MAX_ADDRESS_SPACE));
    let cap = Rlimit {
        current: Some(cap),
        maximum: Some(cap),
    };
    if setrlimit(Resource::As, cap).is_err() {
        return ExitCode::FAILURE;
    }
    let mut arguments = std::env::args_os().skip(1);
    let mut report = false;
    let mut out = PathBuf::from("/out");
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--report") => report = true,
            // The image is always stdin; the flag stays for callers that name it.
            Some("--stdin") => {}
            Some("--out") => match arguments.next() {
                Some(path) => out = path.into(),
                None => return usage(),
            },
            _ => return usage(),
        }
    }
    if !report {
        return usage();
    }
    // Exit 0 with a report, 1 with a refusal.
    let (line, code) = match read(&out) {
        Ok(line) => (line, ExitCode::SUCCESS),
        Err(error) => match serde_json::to_string(&Refusal::from(&error)) {
            Ok(line) => (line, ExitCode::FAILURE),
            Err(_) => return ExitCode::FAILURE,
        },
    };
    if writeln!(std::io::stdout(), "{line}").is_err() {
        return ExitCode::FAILURE;
    }
    code
}

fn read(out: &std::path::Path) -> Result<String, ReadError> {
    // A duplicate keeps the caller's read-only open; reopening `/proc/self/fd/0` could open it for writing.
    let image = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .map_err(|e| ReadError::Io(format!("taking the image on stdin: {e}")))?;
    let dir =
        Dir::open(out).map_err(|e| ReadError::Io(format!("opening the output directory: {e}")))?;
    let probe = elf::probe(&image)?;
    let counts = extract::extract(&image, probe.payload_offset, &dir)?;
    let tree = serde_json::to_value(inspect_tree(out)?)
        .map_err(|e| ReadError::Io(format!("report: {e}")))?;
    let mut report = Report::new(probe, counts);
    report.tree = Some(tree);
    report.to_line()
}

fn usage() -> ExitCode {
    let _ = writeln!(
        std::io::stderr(),
        "usage: calisto-appimage-read --report [--stdin] [--out <dir>] 3<image"
    );
    ExitCode::from(2)
}
