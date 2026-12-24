//! AUR RPC v5 `info` for one package base: maintainer, out-of-date flag, first submission.

use std::fmt;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use calisto_core::aur::AurInfo;
use calisto_core::{ChildError, ChildSpec, run_child};
use serde::Deserialize;

const MAX_REPLY: usize = 256 * 1024;
const DEADLINE: Duration = Duration::from_secs(20);

#[derive(Debug)]
pub enum RpcError {
    /// The name is not a valid package base; no request was made.
    BadName,
    NotInAur,
    Child(ChildError),
    BadReply,
    /// `aur.lookup = false` in the configuration; no request was made.
    Disabled,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::BadName => f.write_str("not a valid package base name"),
            RpcError::NotInAur => f.write_str("not in the AUR"),
            RpcError::Child(e) => write!(f, "curl: {e}"),
            RpcError::BadReply => f.write_str("unexpected AUR reply"),
            RpcError::Disabled => f.write_str("AUR lookup is off in the configuration"),
        }
    }
}

impl std::error::Error for RpcError {}

/// Package names asked about in one request.
const MAX_NAMES: usize = 8;

/// Asks the AUR about `pkgbase` through `curl -q`. The `info` call looks packages up by name,
/// and a split package's base need not be one of its names, so the request names the base and
/// up to seven of `pkgnames`; the reply is matched by package base.
///
/// # Errors
/// `BadName` before any request; `NotInAur`, a failing `curl` or an unexpected reply.
pub fn fetch_aur_info(
    pkgbase: &str,
    pkgnames: &[String],
    shutdown: &AtomicBool,
) -> Result<AurInfo, RpcError> {
    let mut names = vec![pkgbase];
    names.extend(
        pkgnames
            .iter()
            .map(String::as_str)
            .filter(|n| *n != pkgbase)
            .take(MAX_NAMES - 1),
    );
    if !names.iter().all(|n| calisto_core::aur::valid_pkgbase(n)) {
        return Err(RpcError::BadName);
    }
    // `+` is a space in a query string; every other allowed byte is literal.
    let query: Vec<String> = names
        .iter()
        .map(|n| format!("arg[]={}", n.replace('+', "%2B")))
        .collect();
    let url = format!("https://aur.archlinux.org/rpc/v5/info?{}", query.join("&"));
    // `-q` first: a `~/.curlrc` adds nothing. `--globoff`: `[]` is part of the URL.
    let argv = [
        "curl",
        "-q",
        "--silent",
        "--show-error",
        "--fail",
        "--globoff",
        "--max-time",
        "15",
        "--max-filesize",
        "262144",
        "--proto",
        "=https",
        "--tlsv1.2",
        &url,
    ];
    let reply = run_child(
        &ChildSpec {
            argv: &argv,
            stdout_cap: MAX_REPLY,
            deadline: DEADLINE,
        },
        shutdown,
    )
    .map_err(RpcError::Child)?;
    parse_aur_info(&reply, pkgbase)
}

#[derive(Deserialize)]
struct Reply {
    resultcount: u32,
    results: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    #[serde(rename = "PackageBase")]
    base: String,
    #[serde(rename = "Maintainer")]
    maintainer: Option<String>,
    #[serde(rename = "OutOfDate")]
    out_of_date: Option<u64>,
    #[serde(rename = "FirstSubmitted")]
    first_submitted: u64,
}

/// The `info` reply for `pkgbase`. A split package answers once per package name; the first
/// result with that package base counts.
///
/// # Errors
/// `NotInAur` for no result, `BadReply` for anything malformed.
pub fn parse_aur_info(json: &[u8], pkgbase: &str) -> Result<AurInfo, RpcError> {
    let reply: Reply = serde_json::from_slice(json).map_err(|_| RpcError::BadReply)?;
    if reply.resultcount == 0 || reply.results.is_empty() {
        return Err(RpcError::NotInAur);
    }
    let package = reply
        .results
        .iter()
        .find(|p| p.base == pkgbase)
        .ok_or(RpcError::NotInAur)?;
    let first_submitted = UNIX_EPOCH
        .checked_add(Duration::from_secs(package.first_submitted))
        .ok_or(RpcError::BadReply)?;
    Ok(AurInfo {
        maintainer: package.maintainer.clone(),
        out_of_date: package.out_of_date.is_some(),
        first_submitted: first_submitted.min(SystemTime::now()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_reply_parses_and_bad_name_never_runs_curl() {
        let reply = br#"{"resultcount":1,"results":[{"PackageBase":"example-bin","Name":"example-bin",
            "Maintainer":"alice","OutOfDate":null,"FirstSubmitted":1700000000}],"type":"multiinfo","version":5}"#;
        let info = parse_aur_info(reply, "example-bin").unwrap();
        assert_eq!(info.maintainer.as_deref(), Some("alice"));
        assert!(!info.out_of_date);
        assert_eq!(
            info.first_submitted,
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );

        let orphan = br#"{"resultcount":1,"results":[{"PackageBase":"x","Maintainer":null,
            "OutOfDate":1700000001,"FirstSubmitted":1}]}"#;
        let info = parse_aur_info(orphan, "x").unwrap();
        assert!(info.maintainer.is_none() && info.out_of_date);

        let none = br#"{"resultcount":0,"results":[]}"#;
        assert!(matches!(parse_aur_info(none, "x"), Err(RpcError::NotInAur)));
        assert!(matches!(
            parse_aur_info(b"<html>", "x"),
            Err(RpcError::BadReply)
        ));

        // A shutdown flag already set would interrupt curl; `BadName` must come first.
        let stop = AtomicBool::new(true);
        for name in ["", "Upper", "a b", "a/b", "a&arg[]=b", &"a".repeat(129)] {
            assert!(
                matches!(fetch_aur_info(name, &[], &stop), Err(RpcError::BadName)),
                "{name}"
            );
        }
        assert!(matches!(
            fetch_aur_info("ok", &["a&b".to_owned()], &stop),
            Err(RpcError::BadName)
        ));
        assert!(matches!(
            fetch_aur_info("ok", &["ok-split".to_owned()], &stop),
            Err(RpcError::Child(_))
        ));
    }
}
