//! Command-line parsing for `calisto`: no arguments, flags and the area words.

use std::fmt;
use std::path::PathBuf;

use calisto_proto::Area;

use crate::copy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Status,
    Area(Area),
    Watch(Vec<Area>),
    /// `calisto connections [--app KEY|NAME] [--new]`.
    Connections {
        app: Option<String>,
        new_only: bool,
    },
    CheckConfig,
    /// `calisto undo ID`; `None` is `undo --all`.
    Undo(Option<String>),
    Aur(AurCommand),
    /// `calisto scan …` other than the bare status, which is `Area(Scans)`.
    Scan(ScanCommand),
    /// `calisto quarantine restore …`; the bare list is `Area(Quarantine)`.
    Quarantine(QuarantineCommand),
    Version,
    Help,
}

/// What `calisto aur` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AurCommand {
    Gate,
    Review(PathBuf),
    Status,
    /// Reviews the gate left for a window.
    Pending,
    /// Approves one of them from this terminal.
    Approve(String),
    Log(Option<String>),
    Setup(SetupMode),
    /// Network in the build stage for one approved package, or `--revoke` to take it back.
    AllowNetwork {
        pkgbase: String,
        revoke: bool,
    },
}

/// What `calisto scan` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanCommand {
    Quick,
    Stop,
    Path(String),
    Watch {
        path: String,
        remove: bool,
    },
    /// `scan allow --revoke ID`, the id being `allow:<sha256>:<signature>`.
    AllowRevoke(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineCommand {
    Restore { id: String, allow: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMode {
    Show,
    Write,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub command: Command,
    pub json: bool,
    pub all: bool,
    pub config: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsError {
    UnknownCommand(String),
    UnknownArea(String),
    UnknownFlag(String),
    MissingValue(&'static str),
    UnexpectedArgument(String),
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&copy::args_error(self))
    }
}

impl std::error::Error for ArgsError {}

/// The area a word names; `vulns` and `status` are the short forms of two areas.
fn area_word(word: &str) -> Option<Area> {
    match word {
        "vulns" => Some(Area::Vulnerabilities),
        "status" => Some(Area::Overview),
        other => Area::from_name(other),
    }
}

/// Parses the arguments after the program name.
///
/// # Errors
/// An unknown command, area or flag, a flag without its value, or a stray argument.
pub fn parse_args(args: impl Iterator<Item = String>) -> Result<Args, ArgsError> {
    let mut json = false;
    let mut all = false;
    let mut config = None;
    let mut help = false;
    let mut version = false;
    let mut words: Vec<String> = Vec::new();
    let mut setup_flags: Vec<String> = Vec::new();
    let mut app: Option<String> = None;
    let mut new_only = false;
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--all" => all = true,
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            "--new" => new_only = true,
            "--app" => app = Some(args.next().ok_or(ArgsError::MissingValue("--app"))?),
            flag if flag.starts_with("--app=") => app = Some(flag["--app=".len()..].to_owned()),
            "--write" | "--remove" | "--revoke" | "--no-allow" => setup_flags.push(arg),
            "--config" => {
                config = Some(PathBuf::from(
                    args.next().ok_or(ArgsError::MissingValue("--config"))?,
                ));
            }
            flag if flag.starts_with("--config=") => {
                config = Some(PathBuf::from(&flag["--config=".len()..]));
            }
            flag if flag.starts_with('-') && flag.len() > 1 => {
                return Err(ArgsError::UnknownFlag(arg));
            }
            _ => words.push(arg),
        }
    }
    let command = if help {
        Command::Help
    } else if version {
        Command::Version
    } else {
        command_of(&words, &setup_flags)?
    };
    let command = match command {
        Command::Connections { .. } => Command::Connections { app, new_only },
        _ if app.is_some() => return Err(ArgsError::UnexpectedArgument("--app".to_owned())),
        _ if new_only => return Err(ArgsError::UnexpectedArgument("--new".to_owned())),
        Command::Undo(Some(_)) if all => {
            return Err(ArgsError::UnexpectedArgument("--all".to_owned()));
        }
        Command::Undo(None) if !all => return Err(ArgsError::MissingValue("undo")),
        other => other,
    };
    Ok(Args {
        command,
        json,
        all,
        config,
    })
}

fn aur_of(rest: &[String], setup_flags: &[String]) -> Result<Command, ArgsError> {
    let Some((sub, rest)) = rest.split_first() else {
        return Err(ArgsError::MissingValue("aur"));
    };
    let stray = |rest: &[String]| rest.first().cloned().map(ArgsError::UnexpectedArgument);
    let allowed: &[&str] = match sub.as_str() {
        "setup" => &["--write", "--remove"],
        "allow-network" => &["--revoke"],
        _ => &[],
    };
    if let Some(flag) = setup_flags.iter().find(|f| !allowed.contains(&f.as_str())) {
        return Err(ArgsError::UnexpectedArgument(flag.clone()));
    }
    let command = match sub.as_str() {
        "gate" | "status" | "pending" => {
            if let Some(e) = stray(rest) {
                return Err(e);
            }
            match sub.as_str() {
                "gate" => AurCommand::Gate,
                "pending" => AurCommand::Pending,
                _ => AurCommand::Status,
            }
        }
        "approve" => match rest {
            [pkgbase] => AurCommand::Approve(pkgbase.clone()),
            [] => return Err(ArgsError::MissingValue("approve")),
            [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
        },
        "review" => match rest {
            [dir] => AurCommand::Review(PathBuf::from(dir)),
            [] => return Err(ArgsError::MissingValue("review")),
            [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
        },
        "log" => match rest {
            [] => AurCommand::Log(None),
            [pkgbase] => AurCommand::Log(Some(pkgbase.clone())),
            [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
        },
        "setup" => {
            if let Some(e) = stray(rest) {
                return Err(e);
            }
            match setup_flags {
                [] => AurCommand::Setup(SetupMode::Show),
                [flag] if flag == "--write" => AurCommand::Setup(SetupMode::Write),
                [flag] if flag == "--remove" => AurCommand::Setup(SetupMode::Remove),
                [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
                [other] => return Err(ArgsError::UnexpectedArgument(other.clone())),
            }
        }
        "allow-network" => match rest {
            [pkgbase] => AurCommand::AllowNetwork {
                pkgbase: pkgbase.clone(),
                revoke: !setup_flags.is_empty(),
            },
            [] => return Err(ArgsError::MissingValue("allow-network")),
            [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
        },
        other => return Err(ArgsError::UnknownCommand(format!("aur {other}"))),
    };
    Ok(Command::Aur(command))
}

/// The flags a subcommand takes; any other one in `flags` is a stray argument.
fn check_flags(flags: &[String], allowed: &[&str]) -> Result<(), ArgsError> {
    match flags.iter().find(|f| !allowed.contains(&f.as_str())) {
        Some(flag) => Err(ArgsError::UnexpectedArgument(flag.clone())),
        None => Ok(()),
    }
}

fn scan_of(rest: &[String], flags: &[String]) -> Result<Command, ArgsError> {
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let (allowed, command): (&[&str], _) = match words.as_slice() {
        [] => (&[], Command::Area(Area::Scans)),
        ["quick"] => (&[], Command::Scan(ScanCommand::Quick)),
        ["stop"] => (&[], Command::Scan(ScanCommand::Stop)),
        ["watch"] => return Err(ArgsError::MissingValue("watch")),
        ["watch", path] => (
            &["--remove"],
            Command::Scan(ScanCommand::Watch {
                path: (*path).to_owned(),
                remove: flags.iter().any(|f| f == "--remove"),
            }),
        ),
        ["allow"] => return Err(ArgsError::MissingValue("allow")),
        ["allow", id] => {
            if !flags.iter().any(|f| f == "--revoke") {
                return Err(ArgsError::MissingValue("--revoke"));
            }
            (
                &["--revoke"],
                Command::Scan(ScanCommand::AllowRevoke((*id).to_owned())),
            )
        }
        [path] => (&[], Command::Scan(ScanCommand::Path((*path).to_owned()))),
        [_, _, extra, ..] if matches!(words[0], "watch" | "allow") => {
            return Err(ArgsError::UnexpectedArgument((*extra).to_owned()));
        }
        [_, extra, ..] => return Err(ArgsError::UnexpectedArgument((*extra).to_owned())),
    };
    check_flags(flags, allowed)?;
    Ok(command)
}

fn quarantine_of(rest: &[String], flags: &[String]) -> Result<Command, ArgsError> {
    let Some((sub, rest)) = rest.split_first() else {
        check_flags(flags, &[])?;
        return Ok(Command::Area(Area::Quarantine));
    };
    if sub != "restore" {
        return Err(ArgsError::UnknownCommand(format!("quarantine {sub}")));
    }
    check_flags(flags, &["--no-allow"])?;
    match rest {
        [id] => Ok(Command::Quarantine(QuarantineCommand::Restore {
            id: id.clone(),
            allow: flags.is_empty(),
        })),
        [] => Err(ArgsError::MissingValue("restore")),
        [_, extra, ..] => Err(ArgsError::UnexpectedArgument(extra.clone())),
    }
}

fn command_of(words: &[String], setup_flags: &[String]) -> Result<Command, ArgsError> {
    let Some((first, rest)) = words.split_first() else {
        return match setup_flags.first() {
            Some(flag) => Err(ArgsError::UnexpectedArgument(flag.clone())),
            None => Ok(Command::Status),
        };
    };
    if first == "aur" {
        return aur_of(rest, setup_flags);
    }
    if first == "scan" {
        return scan_of(rest, setup_flags);
    }
    if first == "quarantine" {
        return quarantine_of(rest, setup_flags);
    }
    if let Some(flag) = setup_flags.first() {
        return Err(ArgsError::UnexpectedArgument(flag.clone()));
    }
    if first == "undo" {
        return match rest {
            [] => Ok(Command::Undo(None)),
            [id] => Ok(Command::Undo(Some(id.clone()))),
            [_, extra, ..] => Err(ArgsError::UnexpectedArgument(extra.clone())),
        };
    }
    if first == "watch" {
        let mut areas = Vec::new();
        for word in rest {
            let area = area_word(word).ok_or_else(|| ArgsError::UnknownArea(word.clone()))?;
            if !areas.contains(&area) {
                areas.push(area);
            }
        }
        if areas.is_empty() {
            areas = Area::for_version(calisto_proto::PROTOCOL_VERSION);
        }
        return Ok(Command::Watch(areas));
    }
    let command = match first.as_str() {
        "connections" => Command::Connections {
            app: None,
            new_only: false,
        },
        "status" | "overview" => Command::Status,
        "check-config" => Command::CheckConfig,
        "version" => Command::Version,
        "help" => Command::Help,
        other => match area_word(other) {
            Some(area) => Command::Area(area),
            None => return Err(ArgsError::UnknownCommand(other.to_owned())),
        },
    };
    match rest.first() {
        Some(extra) => Err(ArgsError::UnexpectedArgument(extra.clone())),
        None => Ok(command),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Args, ArgsError> {
        parse_args(line.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn no_arguments_is_status() {
        assert_eq!(
            parse("").unwrap(),
            Args {
                command: Command::Status,
                json: false,
                all: false,
                config: None
            }
        );
    }

    #[test]
    fn an_area_word_with_json() {
        let args = parse("vulns --json").unwrap();
        assert_eq!(args.command, Command::Area(Area::Vulnerabilities));
        assert!(args.json);
        assert_eq!(
            parse("--json sensors").unwrap().command,
            Command::Area(Area::Sensors)
        );
        assert_eq!(
            parse("vulnerabilities").unwrap().command,
            Command::Area(Area::Vulnerabilities)
        );
    }

    #[test]
    fn all_is_a_flag() {
        let args = parse("services --all").unwrap();
        assert_eq!(args.command, Command::Area(Area::Services));
        assert!(args.all);
        assert!(!parse("services").unwrap().all);
    }

    #[test]
    fn watch_takes_areas() {
        assert_eq!(
            parse("watch sensors listeners").unwrap().command,
            Command::Watch(vec![Area::Sensors, Area::Listeners])
        );
        assert_eq!(
            parse("watch sensors sensors").unwrap().command,
            Command::Watch(vec![Area::Sensors])
        );
        assert_eq!(
            parse("watch").unwrap().command,
            Command::Watch(Area::for_version(calisto_proto::PROTOCOL_VERSION))
        );
    }

    #[test]
    fn undo_takes_an_id_or_all() {
        assert_eq!(
            parse("undo j-000042").unwrap().command,
            Command::Undo(Some("j-000042".to_owned()))
        );
        assert_eq!(parse("undo --all").unwrap().command, Command::Undo(None));
        assert!(parse("undo").is_err());
        assert!(parse("undo j-000042 --all").is_err());
        assert!(parse("undo a b").is_err());
    }

    #[test]
    fn journal_and_flatpak_are_areas() {
        assert_eq!(
            parse("journal --json").unwrap().command,
            Command::Area(Area::Journal)
        );
        assert_eq!(
            parse("flatpak").unwrap().command,
            Command::Area(Area::Flatpak)
        );
    }

    #[test]
    fn watch_nonsense_is_a_usage_error() {
        assert_eq!(
            parse("watch nonsense"),
            Err(ArgsError::UnknownArea("nonsense".to_owned()))
        );
    }

    #[test]
    fn other_commands_and_flags() {
        assert_eq!(
            parse("check-config --config /x/c.toml").unwrap().config,
            Some(PathBuf::from("/x/c.toml"))
        );
        assert_eq!(
            parse("check-config --config=/y.toml").unwrap().config,
            Some(PathBuf::from("/y.toml"))
        );
        assert_eq!(parse("version").unwrap().command, Command::Version);
        assert_eq!(parse("--version").unwrap().command, Command::Version);
        assert_eq!(parse("services --help").unwrap().command, Command::Help);
        assert_eq!(parse("help").unwrap().command, Command::Help);
    }

    #[test]
    fn aur_commands_parse() {
        let aur = |line: &str| parse(line).map(|a| a.command);
        assert_eq!(aur("aur gate"), Ok(Command::Aur(AurCommand::Gate)));
        assert_eq!(aur("aur status"), Ok(Command::Aur(AurCommand::Status)));
        assert_eq!(aur("aur pending"), Ok(Command::Aur(AurCommand::Pending)));
        assert_eq!(
            aur("aur approve foo"),
            Ok(Command::Aur(AurCommand::Approve("foo".to_owned())))
        );
        assert!(aur("aur approve").is_err());
        assert!(aur("aur approve a b").is_err());
        assert!(aur("aur pending x").is_err());
        assert_eq!(
            aur("aur review /tmp/x"),
            Ok(Command::Aur(AurCommand::Review(PathBuf::from("/tmp/x"))))
        );
        assert_eq!(
            aur("aur log foo"),
            Ok(Command::Aur(AurCommand::Log(Some("foo".to_owned()))))
        );
        assert_eq!(aur("aur log"), Ok(Command::Aur(AurCommand::Log(None))));
        assert_eq!(
            aur("aur setup --write"),
            Ok(Command::Aur(AurCommand::Setup(SetupMode::Write)))
        );
        assert_eq!(
            aur("aur setup"),
            Ok(Command::Aur(AurCommand::Setup(SetupMode::Show)))
        );
        assert!(parse("aur setup --write --remove").is_err());
        assert_eq!(
            aur("aur allow-network foo --revoke"),
            Ok(Command::Aur(AurCommand::AllowNetwork {
                pkgbase: "foo".to_owned(),
                revoke: true
            }))
        );
        assert_eq!(
            aur("aur allow-network foo"),
            Ok(Command::Aur(AurCommand::AllowNetwork {
                pkgbase: "foo".to_owned(),
                revoke: false
            }))
        );
        assert!(parse("aur allow-network foo --write").is_err());
        assert!(parse("aur setup --revoke").is_err());
        assert!(parse("aur allow-network").is_err());
        assert!(parse("aur gate --write").is_err());
        assert!(parse("--write").is_err());
        assert!(parse("aur").is_err());
        assert!(parse("aur review").is_err());
        assert!(parse("aur gate extra").is_err());
    }

    #[test]
    fn scan_commands_parse() {
        let scan = |line: &str| parse(line).map(|a| a.command);
        assert_eq!(scan("scan"), Ok(Command::Area(Area::Scans)));
        assert_eq!(scan("scan quick"), Ok(Command::Scan(ScanCommand::Quick)));
        assert_eq!(scan("scan stop"), Ok(Command::Scan(ScanCommand::Stop)));
        assert_eq!(
            scan("scan /tmp/x.zip"),
            Ok(Command::Scan(ScanCommand::Path("/tmp/x.zip".to_owned())))
        );
        assert_eq!(
            scan("scan watch /home/u/src --remove"),
            Ok(Command::Scan(ScanCommand::Watch {
                path: "/home/u/src".to_owned(),
                remove: true
            }))
        );
        assert_eq!(
            scan("scan watch /home/u/src"),
            Ok(Command::Scan(ScanCommand::Watch {
                path: "/home/u/src".to_owned(),
                remove: false
            }))
        );
        assert_eq!(
            scan("scan allow --revoke allow:ab:Sig"),
            Ok(Command::Scan(ScanCommand::AllowRevoke(
                "allow:ab:Sig".to_owned()
            )))
        );
        assert_eq!(
            scan("scan allow allow:ab:Sig"),
            Err(ArgsError::MissingValue("--revoke"))
        );
        assert_eq!(scan("scan watch"), Err(ArgsError::MissingValue("watch")));
        assert!(parse("scan quick --remove").is_err());
        assert!(parse("scan quick extra").is_err());
        assert!(parse("scan watch a b").is_err());
        assert!(parse("scan a b").is_err());
        assert!(parse("scan --revoke").is_err());
    }

    #[test]
    fn quarantine_commands_parse() {
        let q = |line: &str| parse(line).map(|a| a.command);
        assert_eq!(q("quarantine"), Ok(Command::Area(Area::Quarantine)));
        assert_eq!(
            q("quarantine restore q-000001"),
            Ok(Command::Quarantine(QuarantineCommand::Restore {
                id: "q-000001".to_owned(),
                allow: true
            }))
        );
        assert_eq!(
            q("quarantine restore q-000001 --no-allow"),
            Ok(Command::Quarantine(QuarantineCommand::Restore {
                id: "q-000001".to_owned(),
                allow: false
            }))
        );
        assert_eq!(
            q("quarantine restore"),
            Err(ArgsError::MissingValue("restore"))
        );
        assert!(parse("quarantine --no-allow").is_err());
        assert!(parse("quarantine move q-000001").is_err());
        assert!(parse("quarantine restore a b").is_err());
        assert!(parse("restore q-000001 --no-allow").is_err());
    }

    #[test]
    fn connections_takes_app_and_new() {
        assert_eq!(
            parse("connections").unwrap().command,
            Command::Connections {
                app: None,
                new_only: false
            }
        );
        assert_eq!(
            parse("connections --new --app Floorp --json")
                .unwrap()
                .command,
            Command::Connections {
                app: Some("Floorp".to_owned()),
                new_only: true
            }
        );
        assert_eq!(
            parse("connections --app=flatpak:x.y").unwrap().command,
            Command::Connections {
                app: Some("flatpak:x.y".to_owned()),
                new_only: false
            }
        );
        assert_eq!(
            parse("connections --app"),
            Err(ArgsError::MissingValue("--app"))
        );
        assert_eq!(
            parse("listeners --new"),
            Err(ArgsError::UnexpectedArgument("--new".to_owned()))
        );
        assert_eq!(
            parse("--app x"),
            Err(ArgsError::UnexpectedArgument("--app".to_owned()))
        );
    }

    #[test]
    fn bad_input_is_refused() {
        assert_eq!(
            parse("frobnicate"),
            Err(ArgsError::UnknownCommand("frobnicate".to_owned()))
        );
        assert_eq!(
            parse("--nope"),
            Err(ArgsError::UnknownFlag("--nope".to_owned()))
        );
        assert_eq!(parse("--config"), Err(ArgsError::MissingValue("--config")));
        assert_eq!(
            parse("drift extra"),
            Err(ArgsError::UnexpectedArgument("extra".to_owned()))
        );
    }
}
