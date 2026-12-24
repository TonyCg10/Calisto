//! `pacman -Q`, `-Qm` and `-Qo` through bounded children, and their parsers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::child::{ChildError, ChildSpec, Output, run_child_output};

const OWNER_BATCH: usize = 200;
const OUTPUT_CAP: usize = 4 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(30);

fn pacman(args: &[&str]) -> Result<Output, ChildError> {
    let mut command = vec!["pacman"];
    command.extend_from_slice(args);
    let never = AtomicBool::new(false);
    run_child_output(
        &ChildSpec {
            argv: &command,
            stdout_cap: OUTPUT_CAP,
            deadline: DEADLINE,
        },
        &never,
    )
}

/// Lines `<path> is owned by <package> <version>`; anything else is ignored.
#[must_use]
pub fn parse_owner_lines(text: &str) -> BTreeMap<String, String> {
    const SEPARATOR: &str = " is owned by ";
    text.lines()
        .filter_map(|line| {
            // Package and version hold no spaces, the path may.
            let (path, rest) = line.rsplit_once(SEPARATOR)?;
            let package = rest.split_whitespace().next()?;
            (!path.is_empty()).then(|| (path.to_owned(), package.to_owned()))
        })
        .collect()
}

/// Owning package per path; unowned paths and a missing `pacman` give no entry.
#[must_use]
pub fn package_owners(paths: &[String]) -> BTreeMap<String, String> {
    let mut owners = BTreeMap::new();
    for batch in paths.chunks(OWNER_BATCH) {
        let mut args = vec!["-Qo", "--"];
        args.extend(batch.iter().map(String::as_str));
        // `pacman -Qo` exits 1 when any path is unowned, yet still prints the others.
        if let Ok(output) = pacman(&args) {
            owners.extend(parse_owner_lines(&String::from_utf8_lossy(&output.stdout)));
        }
    }
    owners
}

fn listing(args: &[&str]) -> Result<String, ChildError> {
    let output = pacman(args)?;
    // `-Qm` exits 1 with no output when nothing is foreign.
    match output.code {
        Some(0) => {}
        Some(1) if output.stdout.is_empty() => {}
        code => return Err(ChildError::Failed { code }),
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[must_use]
pub fn parse_package_list(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((fields.next()?.to_owned(), fields.next()?.to_owned()))
        })
        .collect()
}

/// Name to version of every installed package.
///
/// # Errors
/// `pacman` missing, failing or slow.
pub fn installed_packages() -> Result<BTreeMap<String, String>, ChildError> {
    Ok(parse_package_list(&listing(&["-Q"])?))
}

/// Name to version of the packages no sync database knows (AUR and local builds).
///
/// # Errors
/// `pacman` missing, failing or slow.
pub fn foreign_versions() -> Result<BTreeMap<String, String>, ChildError> {
    Ok(parse_package_list(&listing(&["-Qm"])?))
}

/// Names of the packages no sync database knows (AUR and local builds).
///
/// # Errors
/// `pacman` missing, failing or slow.
pub fn foreign_packages() -> Result<BTreeSet<String>, ChildError> {
    Ok(parse_package_list(&listing(&["-Qm"])?)
        .into_keys()
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacman_owner_lines_parse() {
        let owners = parse_owner_lines(
            "/usr/lib/systemd/system/sshd.service is owned by openssh 9.9p1-1\n\
             /usr/bin/a b is owned by weird 1-1\n",
        );
        assert_eq!(
            owners
                .get("/usr/lib/systemd/system/sshd.service")
                .map(String::as_str),
            Some("openssh")
        );
        assert_eq!(
            owners.get("/usr/bin/a b").map(String::as_str),
            Some("weird")
        );
    }

    #[test]
    fn an_unowned_path_has_no_package() {
        let owners = parse_owner_lines(
            "error: No package owns /opt/thing/bin\n\
             /usr/bin/ls is owned by coreutils 9.5-1\n\
             garbage\n",
        );
        assert_eq!(owners.len(), 1);
        assert!(!owners.contains_key("/opt/thing/bin"));
    }

    #[test]
    fn package_lists_parse_name_and_version() {
        let list = parse_package_list("openssh 9.9p1-1\nparu 2.0.4-1\n\nodd\n");
        assert_eq!(list.len(), 2);
        assert_eq!(list.get("paru").map(String::as_str), Some("2.0.4-1"));
    }
}
