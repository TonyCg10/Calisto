//! Command-line parsing for `calisto`: no arguments, flags and the area words.

use std::fmt;
use std::path::PathBuf;

use calisto_proto::{Area, is_valid_profile_name};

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
    Profile(ProfileCommand),
    /// `calisto panic [--off]`: `on` is false with `--off`.
    Panic {
        on: bool,
    },
    Version,
    Help,
}

/// What `calisto aur` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AurCommand {
    Gate,
    Review(PathBuf),
    Status,
    Log(Option<String>),
    Setup(SetupMode),
    /// Network in the build stage for one approved package, or `--revoke` to take it back.
    AllowNetwork {
        pkgbase: String,
        revoke: bool,
    },
}

/// What `calisto perfil` was asked to do; `Create` holds the entry file name (`mpv.desktop`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileCommand {
    List,
    Create(String),
    View(String),
    Remove(String),
    Edit(String),
    Find(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupMode {
    Show,
    Write,
    Remove,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent command-line switches
pub struct Args {
    pub command: Command,
    pub json: bool,
    pub all: bool,
    pub config: Option<PathBuf>,
    /// `--yes`: no confirmation question.
    pub yes: bool,
    /// `--dry-run`: the service checks and reports; nothing changes.
    pub dry_run: bool,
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
    let (mut yes, mut dry_run, mut off) = (false, false, false);
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--all" => all = true,
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            "--new" => new_only = true,
            "--yes" | "-y" => yes = true,
            "--dry-run" => dry_run = true,
            "--off" => off = true,
            "--app" => app = Some(args.next().ok_or(ArgsError::MissingValue("--app"))?),
            flag if flag.starts_with("--app=") => app = Some(flag["--app=".len()..].to_owned()),
            "--write" | "--remove" | "--revoke" => setup_flags.push(arg),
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
        Command::Panic { .. } => Command::Panic { on: !off },
        other => other,
    };
    let changes = matches!(
        command,
        Command::Panic { .. }
            | Command::Profile(ProfileCommand::Create(_) | ProfileCommand::Remove(_))
    );
    let stray = [("--yes", yes), ("--dry-run", dry_run)]
        .into_iter()
        .find(|&(_, given)| given && !changes);
    if let Some((flag, _)) = stray {
        return Err(ArgsError::UnexpectedArgument(flag.to_owned()));
    }
    if off && !matches!(command, Command::Panic { .. }) {
        return Err(ArgsError::UnexpectedArgument("--off".to_owned()));
    }
    Ok(Args {
        command,
        json,
        all,
        config,
        yes,
        dry_run,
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
        "gate" | "status" => {
            if let Some(e) = stray(rest) {
                return Err(e);
            }
            if sub == "gate" {
                AurCommand::Gate
            } else {
                AurCommand::Status
            }
        }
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

fn profile_of(rest: &[String]) -> Result<Command, ArgsError> {
    let Some((sub, rest)) = rest.split_first() else {
        return Ok(Command::Profile(ProfileCommand::List));
    };
    let make: fn(String) -> ProfileCommand = match sub.as_str() {
        "crear" => |word| {
            let entry = if word.ends_with(".desktop") {
                word
            } else {
                format!("{word}.desktop")
            };
            ProfileCommand::Create(entry)
        },
        "ver" => ProfileCommand::View,
        "quitar" => ProfileCommand::Remove,
        "editar" => ProfileCommand::Edit,
        "buscar" => ProfileCommand::Find,
        other => return Err(ArgsError::UnknownCommand(format!("perfil {other}"))),
    };
    let word = match rest {
        [word] => word,
        [] => return Err(ArgsError::MissingValue("perfil")),
        [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
    };
    let creates = sub == "crear";
    let fine = if creates {
        !word.is_empty() && !word.contains('/') && !word.starts_with('.')
    } else {
        is_valid_profile_name(word)
    };
    if !fine {
        return Err(ArgsError::UnexpectedArgument(word.clone()));
    }
    Ok(Command::Profile(make(word.clone())))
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
    if let Some(flag) = setup_flags.first() {
        return Err(ArgsError::UnexpectedArgument(flag.clone()));
    }
    if first == "perfil" {
        return profile_of(rest);
    }
    if first == "panic" {
        return match rest {
            [] => Ok(Command::Panic { on: true }),
            [extra, ..] => Err(ArgsError::UnexpectedArgument(extra.clone())),
        };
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
                config: None,
                yes: false,
                dry_run: false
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

    #[test]
    fn profile_commands_and_panic() {
        assert_eq!(
            parse("perfil").unwrap().command,
            Command::Profile(ProfileCommand::List)
        );
        assert_eq!(
            parse("perfil crear mpv").unwrap().command,
            Command::Profile(ProfileCommand::Create("mpv.desktop".to_owned()))
        );
        assert_eq!(
            parse("perfil crear org.gimp.GIMP.desktop --dry-run")
                .unwrap()
                .command,
            Command::Profile(ProfileCommand::Create("org.gimp.GIMP.desktop".to_owned()))
        );
        assert!(parse("perfil quitar mpv --yes").unwrap().yes);
        assert_eq!(
            parse("perfil editar mpv").unwrap().command,
            Command::Profile(ProfileCommand::Edit("mpv".to_owned()))
        );
        assert!(parse("perfil editar ../x").is_err());
        assert!(parse("perfil ver").is_err());
        assert!(parse("perfil ver a b").is_err());
        assert!(parse("perfil saltar a").is_err());
        assert_eq!(parse("panic").unwrap().command, Command::Panic { on: true });
        assert_eq!(
            parse("panic --off").unwrap().command,
            Command::Panic { on: false }
        );
        assert!(parse("panic --dry-run").unwrap().dry_run);
        assert!(parse("vulns --off").is_err());
        assert!(parse("perfil ver mpv --yes").is_err());
        assert!(parse("status --dry-run").is_err());
    }
}
