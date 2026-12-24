//! Classification of the `makepkg` argument lists paru sends: which stage, or a refusal.

use std::ffi::OsString;
use std::path::PathBuf;

/// What a `makepkg` call does, which decides its network and whether it needs an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// `--printsrcinfo` or `--packagelist`: sources the PKGBUILD, builds nothing, no network.
    ReadOnly,
    /// `--verifysource` or `-o`: downloads, extracts, runs `prepare()` and `pkgver()`.
    Fetch,
    /// `-e` with `--noprepare`: `build()`, `check()`, `package()`.
    Build,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub stage: Stage,
    /// The arguments as received, `--config` included, passed on verbatim.
    pub argv: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    UnknownArguments(String),
    NotApproved {
        pkgbase: String,
    },
    Changed {
        pkgbase: String,
    },
    /// The real `makepkg` is not owned by root, or group or others can write it.
    UnsafeMakepkg,
    /// A directory that would be writable in the sandbox exposes the home or the session.
    UnsafePath(PathBuf),
    NoPkgbuild,
    /// `HOME` is missing or relative, or `USER` is not a plain name.
    NoHome,
}

const SHORT: &str = "AfcCdeo";
const LONG: [&str; 14] = [
    "--ignorearch",
    "--noconfirm",
    "--holdver",
    "--skippgpcheck",
    "--skipchecksums",
    "--skipinteg",
    "--nocheck",
    "--nocolor",
    "--needed",
    "--noprogressbar",
    "--printsrcinfo",
    "--packagelist",
    "--verifysource",
    "--noprepare",
];

fn unknown(arg: &str) -> Refusal {
    Refusal::UnknownArguments(arg.chars().filter(|c| !c.is_control()).take(80).collect())
}

/// Sorts a `makepkg` argument list into a stage. `--config <path>` and `--config=<path>` are
/// kept in [`Call::argv`] and ignored here; anything outside the allowed set is refused.
///
/// # Errors
/// [`Refusal::UnknownArguments`] for an argument or a combination paru does not send.
pub fn classify(args: &[OsString]) -> Result<Call, Refusal> {
    let mut long: Vec<&str> = Vec::new();
    let mut letters: Vec<char> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(text) = arg.to_str() else {
            return Err(unknown(&arg.to_string_lossy()));
        };
        if text == "--config" {
            if iter.next().is_none() {
                return Err(unknown(text));
            }
            continue;
        }
        if text.starts_with("--config=") {
            continue;
        }
        if text.starts_with("--") {
            if !LONG.contains(&text) {
                return Err(unknown(text));
            }
            long.push(text);
        } else if let Some(cluster) = text.strip_prefix('-')
            && !cluster.is_empty()
            && cluster.chars().all(|c| SHORT.contains(c))
        {
            letters.extend(cluster.chars());
        } else {
            return Err(unknown(text));
        }
    }
    let has = |flag: &str| long.contains(&flag);
    let only =
        |allowed: &[&str]| letters.is_empty() && long.iter().all(|flag| allowed.contains(flag));
    let stage = if has("--printsrcinfo") || has("--packagelist") {
        let read_only = (has("--printsrcinfo") && long.len() == 1 && letters.is_empty())
            || (!has("--printsrcinfo") && only(&["--packagelist", "--ignorearch"]));
        if !read_only {
            return Err(unknown(&join(args)));
        }
        Stage::ReadOnly
    } else if has("--verifysource") || letters.contains(&'o') {
        Stage::Fetch
    } else if letters.contains(&'e') && has("--noprepare") {
        Stage::Build
    } else {
        return Err(unknown(&join(args)));
    };
    Ok(Call {
        stage,
        argv: args.to_vec(),
    })
}

fn join(args: &[OsString]) -> String {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<OsString> {
        line.split_whitespace().map(OsString::from).collect()
    }

    fn stage(line: &str) -> Result<Stage, Refusal> {
        classify(&args(line)).map(|call| call.stage)
    }

    #[test]
    fn classify_accepts_the_five_paru_calls() {
        assert_eq!(stage("--printsrcinfo"), Ok(Stage::ReadOnly));
        assert_eq!(stage("--verifysource -Af -Cc"), Ok(Stage::Fetch));
        assert_eq!(stage("-ofA -C"), Ok(Stage::Fetch));
        assert_eq!(stage("--packagelist --ignorearch"), Ok(Stage::ReadOnly));
        assert_eq!(
            stage("-feA --noconfirm --noprepare --holdver -c"),
            Ok(Stage::Build)
        );
        assert_eq!(stage("--packagelist"), Ok(Stage::ReadOnly));
        let call = classify(&args("-ofA -C")).unwrap();
        assert_eq!(call.argv, args("-ofA -C"));
    }

    #[test]
    fn classify_refuses_syncdeps_install_and_unknown() {
        for line in [
            "-s",
            "-si",
            "-fi",
            "-r",
            "-R",
            "--asroot",
            "-p other.sh --printsrcinfo",
            "--allsource",
            "-S",
            "-g",
            "--geninteg",
            "--install",
            "--syncdeps",
            "-feA --noconfirm --holdver -c",
            "-f",
            "",
            "-",
            "--",
            "--printsrcinfo --nocolor",
            "--printsrcinfo --packagelist",
            "--packagelist -A",
            "--packagelist --ignorearch -f",
            "-feA --noprepare --repackage",
            "PKGBUILD",
            "--config",
        ] {
            assert!(
                matches!(stage(line), Err(Refusal::UnknownArguments(_))),
                "{line:?}"
            );
        }
    }

    #[test]
    fn config_flag_is_kept_and_ignored_for_classification() {
        let list = args("--config /home/a/my.conf -feA --noconfirm --noprepare --holdver -c");
        let call = classify(&list).unwrap();
        assert_eq!(call.stage, Stage::Build);
        assert_eq!(call.argv, list);
        assert_eq!(
            stage("--config=/etc/x.conf --printsrcinfo"),
            Ok(Stage::ReadOnly)
        );
        // The value after `--config` is never read as a flag.
        assert_eq!(stage("--config -si --printsrcinfo"), Ok(Stage::ReadOnly));
    }
}
