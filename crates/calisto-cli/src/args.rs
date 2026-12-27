//! Command-line parsing for `calisto`: no arguments, flags and the area words.

use std::fmt;
use std::path::PathBuf;

use calisto_proto::{Area, Scope, UnitOp, is_valid_profile_name, valid_unit_name};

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
    /// `calisto undo ID [--print]`; a `None` target is `undo --all`.
    Undo {
        target: Option<String>,
        print: bool,
    },
    /// `calisto services disable|mask|stop UNIT`.
    Services(ServiceAct),
    Aur(AurCommand),
    Profile(ProfileCommand),
    Appimage(AppimageCommand),
    /// `calisto panic [--off]` (`on` is false with `--off`): isolated applications start without their
    /// profile; as root, stop `calistod` and write the kill switch.
    Panic {
        on: bool,
    },
    Net(NetCommand),
    /// `calisto scan …` other than the bare status, which is `Area(Scans)`.
    Scan(ScanCommand),
    /// `calisto quarantine restore …`; the bare list is `Area(Quarantine)`.
    Quarantine(QuarantineCommand),
    Version,
    Help,
}

/// One `calisto services disable|mask|stop` request; `now` is false for `stop`.
// One bool per command-line flag; a state enum would only rename them.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAct {
    pub op: UnitOp,
    pub unit: String,
    pub scope: Scope,
    pub now: bool,
    pub only: bool,
    pub dry_run: bool,
    pub yes: bool,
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

/// What `calisto perfil` was asked to do; `Create` holds the entry file name (`mpv.desktop`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileCommand {
    List,
    Create(String),
    View(String),
    Remove(String),
    Edit(String),
    Find(String),
    /// `retirar NOMBRE RUTA`, or `--todo` (`path` is `None`).
    Withdraw {
        name: String,
        path: Option<String>,
    },
}

/// What `calisto appimage` was asked to do; `Install` holds the file's path, `View` a path or a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppimageCommand {
    List,
    View(String),
    Install(String),
    Check(Option<String>),
    Update(String),
    Rollback(String),
    Remove(String),
    Review(String),
}

/// What `calisto net` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetCommand {
    List,
    /// `dest` is the word as typed: a name, an address or a CIDR; `None` is the whole network.
    Block {
        app: String,
        dest: Option<String>,
        subdomains: bool,
    },
    Unblock(String),
    Keep,
    Revert,
    Resume,
    Protected,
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
    /// A unit name that protocol v5 would refuse.
    InvalidUnit(String),
    /// `--json` never asks, so it needs `--yes` or `--dry-run`.
    JsonNeedsYes,
    /// `stop` already stops: `--now` has no meaning there.
    NowOnStop,
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&copy::args_error(self))
    }
}

impl std::error::Error for ArgsError {}

/// The flags only the unit actions and `undo` take, kept until the command is known.
// One bool per command-line flag; a state enum would only rename them.
#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct ActFlags {
    user: bool,
    now: bool,
    only: bool,
    dry_run: bool,
    yes: bool,
    print: bool,
    off: bool,
    todo: bool,
}

impl ActFlags {
    /// The first flag that is set and not in `allowed`.
    fn reject(&self, allowed: &[&str]) -> Result<(), ArgsError> {
        let set = [
            ("--user", self.user),
            ("--now", self.now),
            ("--only", self.only),
            ("--dry-run", self.dry_run),
            ("--yes", self.yes),
            ("--print", self.print),
            ("--off", self.off),
            ("--todo", self.todo),
        ];
        match set.iter().find(|(name, on)| *on && !allowed.contains(name)) {
            Some((name, _)) => Err(ArgsError::UnexpectedArgument((*name).to_owned())),
            None => Ok(()),
        }
    }
}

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
    let mut subdomains = false;
    let mut flags = ActFlags::default();
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--all" => all = true,
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            "--new" => new_only = true,
            "--subdomains" => subdomains = true,
            "--user" => flags.user = true,
            "--now" => flags.now = true,
            "--only" => flags.only = true,
            "--dry-run" => flags.dry_run = true,
            "--yes" | "-y" => flags.yes = true,
            "--print" => flags.print = true,
            "--off" => flags.off = true,
            "--todo" => flags.todo = true,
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
        Command::Connections { .. } if !subdomains => {
            flags.reject(&[])?;
            Command::Connections { app, new_only }
        }
        Command::Net(NetCommand::Block {
            app: target,
            dest: Some(dest),
            ..
        }) if app.is_none() && !new_only && !(subdomains && is_address(&dest)) => {
            flags.reject(&[])?;
            Command::Net(NetCommand::Block {
                app: target,
                dest: Some(dest),
                subdomains,
            })
        }
        _ if subdomains => return Err(ArgsError::UnexpectedArgument("--subdomains".to_owned())),
        _ if app.is_some() => return Err(ArgsError::UnexpectedArgument("--app".to_owned())),
        _ if new_only => return Err(ArgsError::UnexpectedArgument("--new".to_owned())),
        Command::Undo {
            target: Some(_), ..
        } if all => {
            return Err(ArgsError::UnexpectedArgument("--all".to_owned()));
        }
        other => with_flags(other, &flags, json, all)?,
    };
    Ok(Args {
        command,
        json,
        all,
        config,
        yes: flags.yes,
        dry_run: flags.dry_run,
    })
}

/// The flags the change commands take, applied; any other command takes none.
fn with_flags(
    command: Command,
    flags: &ActFlags,
    json: bool,
    all: bool,
) -> Result<Command, ArgsError> {
    let command = match command {
        Command::Undo { target: None, .. } if !all => return Err(ArgsError::MissingValue("undo")),
        Command::Undo { target, .. } => {
            flags.reject(&["--print"])?;
            if target.is_none() && flags.print {
                return Err(ArgsError::UnexpectedArgument("--print".to_owned()));
            }
            Command::Undo {
                target,
                print: flags.print,
            }
        }
        Command::Services(act) => services_with_flags(act, flags, json)?,
        Command::Panic { .. } => {
            flags.reject(&["--dry-run", "--yes", "--off"])?;
            Command::Panic { on: !flags.off }
        }
        Command::Profile(change @ (ProfileCommand::Create(_) | ProfileCommand::Remove(_))) => {
            flags.reject(&["--dry-run", "--yes"])?;
            Command::Profile(change)
        }
        Command::Profile(ProfileCommand::Withdraw { name, path }) => {
            flags.reject(&["--dry-run", "--yes", "--todo"])?;
            match (&path, flags.todo) {
                (Some(_), true) => {
                    return Err(ArgsError::UnexpectedArgument("--todo".to_owned()));
                }
                (None, false) => return Err(ArgsError::MissingValue("retirar")),
                _ => {}
            }
            Command::Profile(ProfileCommand::Withdraw { name, path })
        }
        Command::Appimage(change) => {
            appimage_flags(&change, flags, json)?;
            Command::Appimage(change)
        }
        other => {
            flags.reject(&[])?;
            other
        }
    };
    Ok(command)
}

fn appimage_flags(
    command: &AppimageCommand,
    flags: &ActFlags,
    json: bool,
) -> Result<(), ArgsError> {
    use AppimageCommand::{Install, Remove, Review, Rollback, Update};
    match command {
        Install(_) | Rollback(_) | Remove(_) => {
            flags.reject(&["--dry-run", "--yes"])?;
            if json && !(flags.yes || flags.dry_run) {
                return Err(ArgsError::JsonNeedsYes);
            }
            Ok(())
        }
        Update(_) => flags.reject(&["--dry-run", "--yes"]),
        // The typed name is the confirmation; `--yes` does not replace it.
        Review(_) => flags.reject(&["--dry-run"]),
        _ => flags.reject(&[]),
    }
}

/// Whether a `net block` destination is an address or a CIDR rather than a name.
pub fn is_address(word: &str) -> bool {
    word.contains('/') || word.parse::<std::net::IpAddr>().is_ok()
}

/// Applies the unit-action flags to a `services` request.
fn services_with_flags(
    mut act: ServiceAct,
    flags: &ActFlags,
    json: bool,
) -> Result<Command, ArgsError> {
    flags.reject(&["--user", "--now", "--only", "--dry-run", "--yes"])?;
    if act.op == UnitOp::Stop && flags.now {
        return Err(ArgsError::NowOnStop);
    }
    if json && !(flags.yes || flags.dry_run) {
        return Err(ArgsError::JsonNeedsYes);
    }
    act.scope = if flags.user {
        Scope::User
    } else {
        Scope::System
    };
    act.now = flags.now;
    act.only = flags.only;
    act.dry_run = flags.dry_run;
    act.yes = flags.yes;
    Ok(Command::Services(act))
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

fn profile_of(rest: &[String]) -> Result<Command, ArgsError> {
    let Some((sub, rest)) = rest.split_first() else {
        return Ok(Command::Profile(ProfileCommand::List));
    };
    if sub == "retirar" {
        return withdraw_of(rest);
    }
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

/// Whether `--todo` stands in for the path is checked with the flags.
fn withdraw_of(rest: &[String]) -> Result<Command, ArgsError> {
    let (name, path) = match rest {
        [name] => (name, None),
        [name, path] => (name, Some(path.clone())),
        [] => return Err(ArgsError::MissingValue("retirar")),
        [_, _, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
    };
    if !is_valid_profile_name(name) {
        return Err(ArgsError::UnexpectedArgument(name.clone()));
    }
    // It would name the current directory: what an unset variable in a script gives.
    if path.as_deref() == Some("") {
        return Err(ArgsError::MissingValue("retirar"));
    }
    Ok(Command::Profile(ProfileCommand::Withdraw {
        name: name.clone(),
        path,
    }))
}

fn appimage_of(rest: &[String]) -> Result<Command, ArgsError> {
    use AppimageCommand::{Check, Install, List, Remove, Review, Rollback, Update, View};
    let Some((sub, rest)) = rest.split_first() else {
        return Ok(Command::Appimage(List));
    };
    let word = match rest {
        [] => None,
        [word] => Some(word.clone()),
        [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
    };
    let path = |word: Option<String>| word.ok_or(ArgsError::MissingValue("appimage"));
    let name = |word: Option<String>| {
        let word = path(word)?;
        if is_valid_profile_name(&word) {
            Ok(word)
        } else {
            Err(ArgsError::UnexpectedArgument(word))
        }
    };
    let command = match sub.as_str() {
        "ver" => View(path(word)?),
        "instalar" => Install(path(word)?),
        "buscar" => Check(match word {
            Some(word) => Some(name(Some(word))?),
            None => None,
        }),
        "actualizar" => Update(name(word)?),
        "atras" => Rollback(name(word)?),
        "quitar" => Remove(name(word)?),
        "revisar" => Review(name(word)?),
        other => return Err(ArgsError::UnknownCommand(format!("appimage {other}"))),
    };
    Ok(Command::Appimage(command))
}

fn net_of(rest: &[String]) -> Result<Command, ArgsError> {
    let Some((sub, rest)) = rest.split_first() else {
        return Ok(Command::Net(NetCommand::List));
    };
    let stray = |rest: &[String]| rest.first().cloned().map(ArgsError::UnexpectedArgument);
    let command = match (sub.as_str(), rest) {
        ("block", []) => return Err(ArgsError::MissingValue("block")),
        ("block", [app]) => NetCommand::Block {
            app: app.clone(),
            dest: None,
            subdomains: false,
        },
        ("block", [app, dest]) => NetCommand::Block {
            app: app.clone(),
            dest: Some(dest.clone()),
            subdomains: false,
        },
        ("block", [_, _, extra, ..]) | ("unblock", [_, extra, ..]) => {
            return Err(ArgsError::UnexpectedArgument(extra.clone()));
        }
        ("unblock", []) => return Err(ArgsError::MissingValue("unblock")),
        ("unblock", [id]) => NetCommand::Unblock(id.clone()),
        ("keep" | "revert" | "resume" | "protected", _) => {
            if let Some(e) = stray(rest) {
                return Err(e);
            }
            match sub.as_str() {
                "keep" => NetCommand::Keep,
                "revert" => NetCommand::Revert,
                "resume" => NetCommand::Resume,
                _ => NetCommand::Protected,
            }
        }
        _ => return Err(ArgsError::UnknownCommand(format!("net {sub}"))),
    };
    Ok(Command::Net(command))
}

/// `services disable|mask|stop UNIT`; the flags are filled in by the caller.
fn services_of(rest: &[String]) -> Result<Command, ArgsError> {
    let (verb, rest) = rest
        .split_first()
        .ok_or(ArgsError::MissingValue("services"))?;
    let (op, missing) = match verb.as_str() {
        "disable" => (UnitOp::Disable, "disable"),
        "mask" => (UnitOp::Mask, "mask"),
        "stop" => (UnitOp::Stop, "stop"),
        other => return Err(ArgsError::UnexpectedArgument(other.to_owned())),
    };
    let unit = match rest {
        [unit] => unit,
        [] => return Err(ArgsError::MissingValue(missing)),
        [_, extra, ..] => return Err(ArgsError::UnexpectedArgument(extra.clone())),
    };
    if !valid_unit_name(unit) {
        return Err(ArgsError::InvalidUnit(unit.clone()));
    }
    Ok(Command::Services(ServiceAct {
        op,
        unit: unit.clone(),
        scope: Scope::System,
        now: false,
        only: false,
        dry_run: false,
        yes: false,
    }))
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
    if first == "perfil" {
        return profile_of(rest);
    }
    if first == "appimage" {
        return appimage_of(rest);
    }
    if first == "net" {
        return net_of(rest);
    }
    if first == "undo" {
        let undo = |target| Command::Undo {
            target,
            print: false,
        };
        return match rest {
            [] => Ok(undo(None)),
            [id] => Ok(undo(Some(id.clone()))),
            [_, extra, ..] => Err(ArgsError::UnexpectedArgument(extra.clone())),
        };
    }
    if first == "services" && !rest.is_empty() {
        return services_of(rest);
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
        "panic" => Command::Panic { on: true },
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

    fn undo(target: Option<&str>, print: bool) -> Command {
        Command::Undo {
            target: target.map(str::to_owned),
            print,
        }
    }

    fn act(line: &str) -> ServiceAct {
        match parse(line).unwrap().command {
            Command::Services(act) => act,
            other => panic!("not a services action: {other:?}"),
        }
    }

    #[test]
    fn undo_takes_an_id_or_all() {
        assert_eq!(
            parse("undo j-000042").unwrap().command,
            undo(Some("j-000042"), false)
        );
        assert_eq!(parse("undo --all").unwrap().command, undo(None, false));
        assert!(parse("undo").is_err());
        assert!(parse("undo j-000042 --all").is_err());
        assert!(parse("undo a b").is_err());
    }

    #[test]
    fn undo_print_needs_an_id() {
        assert_eq!(
            parse("undo j-000042 --print").unwrap().command,
            undo(Some("j-000042"), true)
        );
        assert!(parse("undo --all --print").is_err());
        assert_eq!(
            parse("undo j-000042 --yes"),
            Err(ArgsError::UnexpectedArgument("--yes".to_owned()))
        );
    }

    #[test]
    fn unit_actions_parse_with_every_flag() {
        let all = act("services disable avahi-daemon.service --user --now --only --dry-run --yes");
        assert_eq!(
            all,
            ServiceAct {
                op: UnitOp::Disable,
                unit: "avahi-daemon.service".to_owned(),
                scope: Scope::User,
                now: true,
                only: true,
                dry_run: true,
                yes: true,
            }
        );
        let bare = act("services mask a.socket");
        assert_eq!(bare.op, UnitOp::Mask);
        assert_eq!(bare.scope, Scope::System);
        assert!(!bare.now && !bare.only && !bare.dry_run && !bare.yes);
        let stop = act("--user services stop a.timer --yes");
        assert_eq!(
            (stop.op, stop.scope, stop.yes),
            (UnitOp::Stop, Scope::User, true)
        );
        assert_eq!(
            act("services disable x.service --json --yes").unit,
            "x.service"
        );
    }

    #[test]
    fn unit_actions_are_checked_before_anything() {
        assert_eq!(
            parse("services disable avahi"),
            Err(ArgsError::InvalidUnit("avahi".to_owned()))
        );
        assert_eq!(
            parse("services mask a.service.d"),
            Err(ArgsError::InvalidUnit("a.service.d".to_owned()))
        );
        assert_eq!(
            parse("services disable a.service --json"),
            Err(ArgsError::JsonNeedsYes)
        );
        assert!(parse("services disable a.service --json --dry-run").is_ok());
        assert_eq!(
            parse("services stop a.service --now"),
            Err(ArgsError::NowOnStop)
        );
        assert_eq!(
            parse("services disable"),
            Err(ArgsError::MissingValue("disable"))
        );
        assert_eq!(
            parse("services restart a.service"),
            Err(ArgsError::UnexpectedArgument("restart".to_owned()))
        );
        assert_eq!(
            parse("services disable a.service b.service"),
            Err(ArgsError::UnexpectedArgument("b.service".to_owned()))
        );
        assert_eq!(
            parse("services --now"),
            Err(ArgsError::UnexpectedArgument("--now".to_owned()))
        );
        assert_eq!(
            parse("drift --yes"),
            Err(ArgsError::UnexpectedArgument("--yes".to_owned()))
        );
        assert_eq!(
            parse("services").unwrap().command,
            Command::Area(Area::Services)
        );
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
    fn net_commands_parse() {
        let net = |line: &str| parse(line).map(|a| a.command);
        assert_eq!(net("net"), Ok(Command::Net(NetCommand::List)));
        assert_eq!(
            net("net block Floorp mozilla.com --subdomains"),
            Ok(Command::Net(NetCommand::Block {
                app: "Floorp".to_owned(),
                dest: Some("mozilla.com".to_owned()),
                subdomains: true
            }))
        );
        assert_eq!(
            net("net block Floorp"),
            Ok(Command::Net(NetCommand::Block {
                app: "Floorp".to_owned(),
                dest: None,
                subdomains: false
            }))
        );
        assert_eq!(
            net("net unblock n2"),
            Ok(Command::Net(NetCommand::Unblock("n2".to_owned())))
        );
        assert_eq!(
            net("net protected"),
            Ok(Command::Net(NetCommand::Protected))
        );
        assert_eq!(net("panic"), Ok(Command::Panic { on: true }));
        assert!(parse("net block").is_err());
        assert!(parse("net block Floorp --subdomains").is_err());
        assert!(parse("net keep now").is_err());
        assert!(parse("net frob").is_err());
        assert!(parse("status --subdomains").is_err());
        assert!(parse("connections --subdomains").is_err());
        assert!(parse("net block Floorp 10.0.0.1 --subdomains").is_err());
        assert!(parse("net block Floorp 10.0.0.0/8 --subdomains").is_err());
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
    fn appimage_commands() {
        use AppimageCommand::{Check, Install, List, Review, View};
        let command = |line| parse(line).unwrap().command;
        assert_eq!(command("appimage"), Command::Appimage(List));
        assert_eq!(
            command("appimage instalar ./Krita.AppImage --dry-run"),
            Command::Appimage(Install("./Krita.AppImage".to_owned()))
        );
        assert_eq!(command("appimage buscar"), Command::Appimage(Check(None)));
        assert_eq!(
            command("appimage ver krita"),
            Command::Appimage(View("krita".to_owned()))
        );
        assert_eq!(
            command("appimage revisar krita"),
            Command::Appimage(Review("krita".to_owned()))
        );
        assert!(parse("appimage quitar obsidian --yes").unwrap().yes);
        assert_eq!(
            parse("appimage instalar a.AppImage --json"),
            Err(ArgsError::JsonNeedsYes)
        );
        for line in [
            "appimage instalar",
            "appimage quitar ../x",
            "appimage revisar krita --yes",
            "appimage buscar a b",
            "appimage saltar krita",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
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
        let withdraw = |line: &str| parse(line).map(|args| args.command);
        let of = |path: Option<&str>| {
            Command::Profile(ProfileCommand::Withdraw {
                name: "mpv".to_owned(),
                path: path.map(str::to_owned),
            })
        };
        assert_eq!(
            withdraw("perfil retirar mpv ~/Notas"),
            Ok(of(Some("~/Notas")))
        );
        assert_eq!(withdraw("perfil retirar mpv --todo"), Ok(of(None)));
        assert!(
            parse("perfil retirar mpv /x --dry-run --json")
                .unwrap()
                .dry_run
        );
        assert!(parse("perfil retirar mpv --todo --yes").unwrap().yes);
        for wrong in [
            "perfil retirar",
            "perfil retirar mpv",
            "perfil retirar mpv /x --todo",
            "perfil retirar mpv /x /y",
            "perfil retirar ../x --todo",
            "perfil ver mpv --todo",
            "perfil quitar mpv --todo",
            "status --todo",
            "panic --todo",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
        let empty = ["perfil", "retirar", "mpv", ""].map(str::to_owned);
        assert!(parse_args(empty.into_iter()).is_err());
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
