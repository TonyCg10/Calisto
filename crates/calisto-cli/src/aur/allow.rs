//! `calisto aur allow-network PKGBASE [--revoke]`: network in the build stage for one approved
//! package, granted only by typing its name on the terminal.

use std::path::Path;
use std::time::SystemTime;

use calisto_aur::{load_record, update_record};
use calisto_core::aur::{LogEntry, LogEvent, valid_pkgbase};
use calisto_core::rfc3339;

use super::gate::{
    EXIT_APPROVED, EXIT_DECLINED, EXIT_ERROR, EXIT_NO_TERMINAL, Terminal, answer, put,
};
use super::report::clean;
use crate::copy;

/// Sets or clears `network_in_build` on the approval of `pkgbase`. Granting asks for the name on
/// `terminal` (exit 3 without one, 1 when not typed); revoking asks nothing. Both are logged.
pub fn run_allow(
    record: &Path,
    pkgbase: &str,
    revoke: bool,
    terminal: Option<Terminal>,
    now: SystemTime,
) -> u8 {
    if !valid_pkgbase(pkgbase) {
        eprintln!("{}", copy::aur::error(copy::aur::BAD_NAME));
        return EXIT_ERROR;
    }
    let Some(approval) = load_record(record).packages.get(pkgbase).cloned() else {
        eprintln!("{}", copy::aur::error(&copy::aur::not_approved(pkgbase)));
        return EXIT_ERROR;
    };
    if approval.network_in_build != revoke {
        let note = if revoke {
            copy::aur::network_not_allowed(pkgbase)
        } else {
            copy::aur::network_already(pkgbase)
        };
        println!("{note}");
        return EXIT_APPROVED;
    }
    if !revoke {
        let Some(mut t) = terminal else {
            eprintln!("{}", copy::aur::error(copy::aur::NETWORK_NO_TERMINAL));
            return EXIT_NO_TERMINAL;
        };
        let typed = put(
            &mut t.output,
            &copy::aur::allow_network_prompt(&clean(pkgbase)),
        )
        .ok()
        .and_then(|()| answer(&mut t.input));
        if typed.as_deref() != Some(pkgbase) {
            println!("{}", copy::aur::NETWORK_CANCELLED);
            return EXIT_DECLINED;
        }
    }
    let event = if revoke {
        LogEvent::NetworkRevoked
    } else {
        LogEvent::NetworkAllowed
    };
    let mut changed = false;
    let stored = update_record(record, |r| {
        // Only the approval that was shown: a new review in between keeps its own choice.
        if let Some(current) = r.packages.get_mut(pkgbase)
            && current.content == approval.content
        {
            current.network_in_build = !revoke;
            changed = true;
            r.push_log(LogEntry {
                at: rfc3339(now),
                pkgbase: pkgbase.to_owned(),
                version: approval.version.clone(),
                event,
                detail: String::new(),
            });
        }
    });
    match stored {
        Ok(()) if changed => {
            let done = if revoke {
                copy::aur::network_revoked(pkgbase)
            } else {
                copy::aur::network_allowed(pkgbase)
            };
            println!("{done}");
            EXIT_APPROVED
        }
        Ok(()) => {
            eprintln!("{}", copy::aur::error(&copy::aur::not_approved(pkgbase)));
            EXIT_ERROR
        }
        Err(e) => {
            eprintln!("{}", copy::aur::error(&e.to_string()));
            EXIT_ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_core::aur::{Approval, Record};
    use std::io;
    use std::time::UNIX_EPOCH;

    fn record(tag: &str, network: bool) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("calisto-allow-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("approvals.json");
        let mut r = Record::default();
        r.packages.insert(
            "foo".to_owned(),
            Approval {
                pkgbase: "foo".to_owned(),
                version: "1-1".to_owned(),
                content: "c".to_owned(),
                network_in_build: network,
                ..Approval::default()
            },
        );
        calisto_aur::save_record(&path, &r).unwrap();
        path
    }

    fn typed(text: &str) -> Terminal {
        Terminal {
            input: Box::new(io::Cursor::new(text.as_bytes().to_vec())),
            output: Box::new(io::sink()),
            colour: false,
        }
    }

    fn network(path: &Path) -> bool {
        load_record(path).packages["foo"].network_in_build
    }

    #[test]
    fn allow_needs_the_name_and_revoke_takes_it_back() {
        let path = record("both", false);
        assert_eq!(
            run_allow(&path, "foo", false, Some(typed("s\n")), UNIX_EPOCH),
            EXIT_DECLINED
        );
        assert!(!network(&path));
        assert_eq!(
            run_allow(&path, "foo", false, Some(typed("foo\n")), UNIX_EPOCH),
            EXIT_APPROVED
        );
        assert!(network(&path));
        assert_eq!(
            run_allow(&path, "foo", true, None, UNIX_EPOCH),
            EXIT_APPROVED
        );
        assert!(!network(&path));
        let events: Vec<LogEvent> = load_record(&path).log.iter().map(|e| e.event).collect();
        assert_eq!(events, [LogEvent::NetworkAllowed, LogEvent::NetworkRevoked]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn no_terminal_is_3_and_no_approval_is_2() {
        let path = record("tty", false);
        assert_eq!(
            run_allow(&path, "foo", false, None, UNIX_EPOCH),
            EXIT_NO_TERMINAL
        );
        assert!(!network(&path));
        assert_eq!(
            run_allow(&path, "bar", false, Some(typed("bar\n")), UNIX_EPOCH),
            EXIT_ERROR
        );
        assert_eq!(
            run_allow(&path, "Bad Name", false, None, UNIX_EPOCH),
            EXIT_ERROR
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
