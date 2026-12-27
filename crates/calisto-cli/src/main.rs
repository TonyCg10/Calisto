//! `calisto`: asks the session service and prints what it answers.

mod appimage_cmd;
mod args;
mod aur;
mod av;
mod client;
mod copy;
mod offline;
mod panic;
mod profile_cmd;
mod profile_edit;
mod services_act;
mod ttyagent;
mod views;

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use calisto_core::load_config;
use calisto_proto::{
    Area, Change, ErrorCode, Message, OverviewDrift, OverviewItem, OverviewListeners,
    OverviewPermissions, OverviewReviews, OverviewSensors, OverviewServices,
    OverviewVulnerabilities, Request,
};
use serde_json::Value;

use args::{AppimageCommand, Args, Command, NetCommand, ProfileCommand, parse_args};
use calisto_proto::ResultStatus;
use client::{
    ClientError, request, request_at, request_line, request_profile, request_within, subscribe,
    subscribe_lines,
};
use profile_cmd::{Cmd, Done, Env, Flags, Stop};
use views::{RenderOptions, StatusParts};

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const DEFAULT_WIDTH: usize = 80;

fn print_line(line: &[u8]) {
    println!("{}", String::from_utf8_lossy(line).trim_end());
}

fn fail(message: &str) -> ExitCode {
    eprintln!("calisto: {message}");
    ExitCode::from(EXIT_ERROR)
}

fn check_config(config: Option<&Path>) -> ExitCode {
    let Some(path) = config
        .map(Path::to_owned)
        .or_else(calisto_session::config_path)
    else {
        return fail(copy::NO_CONFIG_PATH);
    };
    match load_config(Some(&path)) {
        Ok(_) => {
            println!("{}", copy::config_valid(&path, path.exists()));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&copy::config_invalid(&e)),
    }
}

/// Whether an undo may re-apply a change. Undoing an original only puts things back and always
/// runs; undoing an undo (a redo) runs the original calls again, so it follows the same switches
/// and the same protected list as a new action.
enum Forward {
    Allowed,
    /// The kill switch or `[actions] enabled = false`.
    Off,
    /// The configuration does not load: the protected list is unknown.
    Unknown(String),
}

/// Undoes `target` (or every original change, newest first); the lines to print, or the failure.
fn undo_ids(
    roots: &calisto_core::Roots,
    portal: &dyn calisto_core::PortalStore,
    target: Option<&str>,
    now: &str,
    forward: &Forward,
) -> Result<Vec<String>, (Vec<String>, String)> {
    let ids = ids_to_undo(roots, target);
    if ids.is_empty() {
        return Ok(vec![copy::NOTHING_TO_UNDO.to_owned()]);
    }
    let mut lines = Vec::new();
    for id in ids {
        if calisto_core::is_redo(&id, roots) {
            match forward {
                Forward::Allowed => {}
                Forward::Off => {
                    let message = copy::undo_failed(
                        &id,
                        ResultStatus::Refused,
                        Some(calisto_proto::Reason::Disabled),
                    );
                    return Err((lines, message));
                }
                Forward::Unknown(message) => return Err((lines, message.clone())),
            }
        }
        // `--all` already leaves these out.
        if target.is_some() && withdraws(&id, roots) {
            return Err((lines, copy::withdrawal_kept(&id)));
        }
        let result = calisto_core::undo_journal(&id, roots, portal, now);
        match result.status {
            ResultStatus::Applied => {
                lines.push(copy::undone(&id, result.undo_id.as_deref().unwrap_or("-")));
                if result
                    .warnings
                    .contains(&calisto_proto::Warning::InstallDiffers)
                {
                    lines.push(copy::INSTALL_DIFFERS.to_owned());
                    // The links the change removed; `enable` did not make all of them again.
                    if let Ok(links) = calisto_core::link_lines(&id, roots)
                        && !links.is_empty()
                    {
                        lines.push(copy::LINKS_TO_REMAKE.to_owned());
                        lines.extend(links);
                    }
                }
            }
            ResultStatus::Already => lines.push(copy::already_undone(&id)),
            status => {
                let mut message = copy::undo_failed(&id, status, result.reason);
                if let Some(left) = result.undo_id.as_deref() {
                    message = format!("{message}\n{}", copy::partly_done(left));
                }
                if status == ResultStatus::NoAgent {
                    let by_hand = calisto_core::undo_commands(&id, roots).unwrap_or_default();
                    if !by_hand.is_empty() {
                        message = format!("{message}\n{}\n{}", copy::BY_HAND, by_hand.join("\n"));
                    }
                }
                return Err((lines, message));
            }
        }
    }
    Ok(lines)
}

/// The extra protected units for an undo and what a redo may do. An undo must still run when the
/// configuration is broken, so one that does not load adds no protected unit and only blocks a redo.
fn undo_policy(
    path: Option<&std::path::Path>,
    kill_switch: &std::path::Path,
) -> (Vec<String>, Forward) {
    let off = calisto_session::kill_switch_present(kill_switch);
    match calisto_core::load_config(path) {
        Ok(config) => {
            let forward = if off || !config.actions.enabled {
                Forward::Off
            } else {
                Forward::Allowed
            };
            (config.protected.units, forward)
        }
        Err(_) if off => (Vec::new(), Forward::Off),
        Err(e) => (Vec::new(), Forward::Unknown(copy::config_invalid(&e))),
    }
}

/// Whether the record withdrew handed files, which `undo` cannot give back.
fn withdraws(id: &str, roots: &calisto_core::Roots) -> bool {
    calisto_core::list_journal(roots).iter().any(|item| {
        item.key == id
            && item
                .summary
                .iter()
                .any(|s| s.kind == calisto_proto::ActionKind::HandedWithdraw)
    })
}

fn ids_to_undo(roots: &calisto_core::Roots, target: Option<&str>) -> Vec<String> {
    match target {
        Some(id) => vec![id.to_owned()],
        None => calisto_core::undoable_originals(roots),
    }
}

/// `calisto undo ID --print`: the commands that undo a record, from the journal alone.
fn print_undo(roots: &calisto_core::Roots, id: &str) -> ExitCode {
    let Ok(commands) = calisto_core::undo_commands(id, roots) else {
        return fail(&copy::print_refused(id));
    };
    let what = calisto_core::list_journal(roots)
        .into_iter()
        .find(|item| item.key == id)
        .map(|item| views::summary_text(&item.summary))
        .unwrap_or_default();
    println!("{}", copy::print_head(id, &what));
    for line in commands {
        println!("{line}");
    }
    ExitCode::SUCCESS
}

/// `calisto undo ID` and `undo --all`: the journal and the files are read here, so the service may be stopped.
fn undo_command(target: Option<&str>, print: bool, args: &Args) -> ExitCode {
    let Some(roots) = offline::journal_roots() else {
        return fail(copy::NO_JOURNAL_DIR);
    };
    if print {
        return match target {
            Some(id) => print_undo(&roots, id),
            None => fail(copy::NOTHING_TO_UNDO),
        };
    }
    let Some(state) = calisto_session::state_dir() else {
        return fail(copy::NO_JOURNAL_DIR);
    };
    let (extra, forward) = undo_policy(
        args.config
            .clone()
            .or_else(calisto_session::config_path)
            .as_deref(),
        std::path::Path::new(services_act::KILL_SWITCH),
    );
    let manager = calisto_session::DbusUnitManager::for_peer(std::process::id(), extra);
    let mut portal = offline::CliPortal::new(&state);
    portal.appimages = offline::appimage_env(args.config.as_deref()).map(offline::OfflineTrees);
    let store = services_act::Store {
        units: &manager,
        portal: Some(&portal),
    };
    let now = calisto_core::rfc3339(SystemTime::now());
    let wants_agent = ttyagent::wanted(
        services_act::touches_system(
            &calisto_core::list_journal(&roots),
            &ids_to_undo(&roots, target),
        ),
        ttyagent::stdin_is_terminal(),
    );
    let agent = wants_agent
        .then(|| ttyagent::TtyAgent::start(std::process::id()))
        .flatten();
    let outcome = undo_ids(&roots, &store, target, &now, &forward);
    if let Some(agent) = agent {
        agent.stop();
    }
    match outcome {
        Ok(lines) => {
            for line in &lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err((done, message)) => {
            for line in &done {
                println!("{line}");
            }
            fail(&message)
        }
    }
}

fn panic_since() -> Option<String> {
    profile_cmd::panic_since(&Env::from_process()?)
}

/// `calisto perfil …` (`Some`) and `calisto panic` (`None`, the flag comes from `args.command`).
fn profile_command(command: Option<&ProfileCommand>, args: &Args) -> ExitCode {
    let Some(env) = Env::from_process() else {
        return fail(copy::NO_STATE_DIR);
    };
    let options = render_options(args);
    let socket = calisto_session::socket_path().ok();
    let mut ask = |req: &Request| match &socket {
        Some(path) => request_profile(path, req),
        None => Err(ClientError::NoSocket),
    };
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut cmd = Cmd {
        ask: Some(&mut ask),
        input: &mut input,
        out: &mut out,
        env: &env,
        flags: Flags {
            json: args.json,
            yes: args.yes,
            dry_run: args.dry_run,
        },
        options: &options,
    };
    let result = match (command, &args.command) {
        (Some(ProfileCommand::List), _) => cmd.list(),
        (Some(ProfileCommand::View(name)), _) => cmd.view(name),
        (Some(ProfileCommand::Create(entry)), _) => cmd.create(entry),
        (Some(ProfileCommand::Remove(name)), _) => cmd.remove(name),
        (Some(ProfileCommand::Find(name)), _) => cmd.find(name),
        (Some(ProfileCommand::Withdraw { name, path }), _) => cmd.withdraw(name, path.as_deref()),
        (Some(ProfileCommand::Edit(name)), _) => {
            let visual = std::env::var("VISUAL").ok();
            let editor = std::env::var("EDITOR").ok();
            cmd.edit(name, &mut |path| {
                let search = std::env::var("PATH").unwrap_or_default();
                let command = profile_edit::editor_argv(
                    visual.as_deref(),
                    editor.as_deref(),
                    &|name| calisto_core::profile::x11::resolve_on_path(name, &search).is_some(),
                    path,
                );
                profile_edit::run_editor(&command)
            })
        }
        (None, Command::Panic { on }) => {
            cmd.panic(*on, panic::for_json(*on, args.dry_run, &mut panic::System))
        }
        (None, _) => return ExitCode::SUCCESS,
    };
    match result {
        Ok(Done::Ok) => ExitCode::SUCCESS,
        Ok(Done::Refused) => ExitCode::from(EXIT_ERROR),
        Err(Stop::Client(e)) if not_running(&e) => fail(copy::profiles::NEEDS_SERVICE),
        Err(Stop::Client(e)) => fail(&e.to_string()),
        Err(Stop::Say(why)) => fail(&why),
    }
}

/// How long the service may take to answer a request that reads or extracts an image.
const APPIMAGE_REPLY: Duration = Duration::from_secs(720);
const APPIMAGE_POLL: Duration = Duration::from_millis(300);

/// The first Ctrl-C asks an offline job to stop before its switch; the second ends the process.
fn cancel_on_interrupt() -> Arc<AtomicBool> {
    use nix::sys::signal::{SigSet, Signal};
    let cancel = Arc::new(AtomicBool::new(false));
    let mut set = SigSet::empty();
    set.add(Signal::SIGINT);
    // Blocked before the thread starts, so it inherits the mask and the signal reaches only `wait`.
    if set.thread_block().is_ok() {
        let cancel = Arc::clone(&cancel);
        std::thread::spawn(move || {
            while set.wait().is_ok() {
                if cancel.swap(true, Ordering::AcqRel) {
                    std::process::exit(130);
                }
            }
        });
    }
    cancel
}

fn appimage_command(command: &AppimageCommand, args: &Args) -> ExitCode {
    let Some(env) = Env::from_process() else {
        return fail(copy::NO_STATE_DIR);
    };
    let config = args.config.clone().or_else(calisto_session::config_path);
    let local = load_config(config.as_deref())
        .map_err(|e| copy::config_invalid(&e))
        .and_then(|_| {
            offline::appimage_env(args.config.as_deref())
                .ok_or_else(|| copy::appimage::NEEDS_DIRS.to_owned())
        });
    let options = render_options(args);
    let socket = calisto_session::socket_path().ok();
    let mut ask = |req: &Request| match &socket {
        Some(path) => request_within(path, req, APPIMAGE_REPLY),
        None => Err(ClientError::NoSocket),
    };
    let journal = || {
        offline::journal_roots()
            .map(|roots| calisto_core::list_journal(&roots))
            .unwrap_or_default()
    };
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut cmd = appimage_cmd::Cmd {
        ask: &mut ask,
        local: local.as_ref().map_err(String::as_str),
        journal: &journal,
        cancel: &cancel_on_interrupt,
        pause: APPIMAGE_POLL,
        input: &mut input,
        out: &mut out,
        env: &env,
        flags: Flags {
            json: args.json,
            yes: args.yes,
            dry_run: args.dry_run,
        },
        options: &options,
    };
    match cmd.run(command) {
        Ok(Done::Ok) => ExitCode::SUCCESS,
        Ok(Done::Refused) => ExitCode::from(EXIT_ERROR),
        Err(Stop::Client(e)) => fail(&e.to_string()),
        Err(Stop::Say(why)) => fail(&why),
    }
}

/// The units a still-undoable record changed, newest record first; a record that both masks (or
/// disables) and stops a unit counts as the file change. Undo records are left out: they carry
/// their original's actions.
fn marks_of(items: &[calisto_proto::JournalItem], originals: &[String]) -> views::Marks {
    use calisto_proto::ActionKind;
    let rank = |kind: ActionKind| match kind {
        ActionKind::UnitMask => 3,
        ActionKind::UnitDisable => 2,
        _ => 1,
    };
    let mut marks = views::Marks::new();
    for id in originals {
        let Some(item) = items.iter().find(|item| &item.key == id) else {
            continue;
        };
        let mut record = views::Marks::new();
        for summary in &item.summary {
            let (Some(unit), true) = (
                &summary.unit,
                matches!(
                    summary.kind,
                    ActionKind::UnitDisable | ActionKind::UnitMask | ActionKind::UnitStop
                ),
            ) else {
                continue;
            };
            let slot = record.entry(unit.clone()).or_insert(summary.kind);
            if rank(summary.kind) > rank(*slot) {
                *slot = summary.kind;
            }
        }
        for (unit, kind) in record {
            marks.entry(unit).or_insert(kind);
        }
    }
    marks
}

fn unit_marks() -> views::Marks {
    let Some(roots) = offline::journal_roots() else {
        return views::Marks::new();
    };
    marks_of(
        &calisto_core::list_journal(&roots),
        &calisto_core::undoable_originals(&roots),
    )
}

/// One area's text; the services table also shows what Calisto changed.
fn area_text(area: Area, items: &[Value], options: &RenderOptions) -> String {
    let marks = if area == Area::Services {
        unit_marks()
    } else {
        views::Marks::new()
    };
    views::render_area_marked(area, items, options, &marks).unwrap_or_default()
}

fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|width| *width >= 20)
        .unwrap_or(DEFAULT_WIDTH)
}

fn render_options(args: &Args) -> RenderOptions {
    RenderOptions {
        width: terminal_width(),
        colour: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        now: SystemTime::now(),
        all: args.all,
    }
}

fn not_running(error: &ClientError) -> bool {
    matches!(error, ClientError::NotRunning | ClientError::NoSocket)
}

fn items_of(socket: &Path, area: Area) -> Vec<Value> {
    match request(socket, &Request::Get { area, app: None }) {
        Ok(Message::Snapshot { items, .. }) => items,
        _ => Vec::new(),
    }
}

/// The overview at version 3 when the service speaks it: only there does it carry `connections`.
fn overview_of(socket: &Path, hello: &calisto_proto::Hello) -> Vec<Value> {
    let get = Request::Get {
        area: Area::Overview,
        app: None,
    };
    // The newest version the service speaks that has an overview field this command line shows.
    let version = calisto_proto::SUPPORTED_VERSIONS
        .iter()
        .rev()
        .copied()
        .find(|v| *v >= 3 && hello.supported_versions.contains(v));
    if let Some(version) = version {
        return match request_at(socket, &get, version) {
            Ok(Message::Snapshot { items, .. }) => items,
            _ => Vec::new(),
        };
    }
    items_of(socket, Area::Overview)
}

/// The `net_rules` items when the service reads them; `None` while calistod is down or old.
fn net_rules_of(
    socket: &Path,
    hello: &calisto_proto::Hello,
) -> Option<Vec<calisto_proto::NetRulesEntry>> {
    let ready = hello
        .areas
        .get(&Area::NetRules)
        .is_some_and(|status| status.state == calisto_proto::AreaState::Ready);
    ready.then(|| views::decode(&items_of(socket, Area::NetRules)))
}

fn empty_overview() -> OverviewItem {
    OverviewItem {
        connections: None,
        profiles: None,
        appimages: None,
        key: OverviewItem::KEY.to_owned(),
        vulnerabilities: OverviewVulnerabilities {
            total: None,
            fixable: None,
            data_as_of: None,
        },
        sensors: OverviewSensors {
            camera: None,
            microphone: None,
            screen: None,
        },
        listeners: OverviewListeners {
            any: None,
            lan: None,
            loopback: None,
        },
        permissions: OverviewPermissions {
            broad: None,
            orphan: None,
        },
        drift: OverviewDrift { last_day: None },
        services: OverviewServices {
            system_at_boot: None,
            user_at_boot: None,
        },
        reviews: OverviewReviews { never: None },
        antivirus: None,
    }
}

fn status_live(socket: &Path, options: &RenderOptions) -> Result<String, ClientError> {
    let Message::Hello(hello) = request(socket, &Request::Hello)? else {
        return Err(ClientError::BadMessage("expected a hello".to_owned()));
    };
    let overview = overview_of(socket, &hello)
        .first()
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_else(empty_overview);
    let parts = StatusParts {
        running: true,
        sensors: views::decode(&items_of(socket, Area::Sensors)),
        listeners: views::decode(&items_of(socket, Area::Listeners)),
        drift: views::decode(&items_of(socket, Area::Drift)),
        reviews: views::decode(&items_of(socket, Area::Reviews)),
        panic_since: panic_since(),
        net_rules: net_rules_of(socket, &hello),
        engine: hello
            .supported_versions
            .contains(&Area::Scans.min_version())
            .then(|| items_of(socket, Area::Scans))
            .and_then(|items| {
                items
                    .into_iter()
                    .find(|item| item["key"] == calisto_proto::ScanEngineItem::KEY)
            })
            .and_then(|item| serde_json::from_value(item).ok()),
    };
    Ok(views::render_status(&overview, &hello, &parts, options))
}

fn area_live(socket: &Path, area: Area, options: &RenderOptions) -> Result<String, ClientError> {
    match request(socket, &Request::Get { area, app: None })? {
        Message::Snapshot { items, .. } => Ok(area_text(area, &items, options)),
        Message::Unavailable { reason, .. } => Ok(copy::unavailable_area(&reason)),
        Message::Error(e) if e.code == ErrorCode::Unavailable => {
            Ok(copy::unavailable_area(&e.message))
        }
        Message::Error(e) => Err(ClientError::Protocol(e)),
        _ => Err(ClientError::BadMessage("unexpected message".to_owned())),
    }
}

fn area_offline(area: Area, options: &RenderOptions) -> String {
    let body = match offline::read_area(area) {
        Ok(items) => area_text(area, &items, options),
        Err(reason) => copy::unavailable_area(&reason),
    };
    format!("{}\n\n{body}", copy::SERVICE_STOPPED_NOTE)
}

/// Applies a service message to what is held for its area and prints the area again.
fn watch_print(
    held: &mut BTreeMap<Area, BTreeMap<String, Value>>,
    message: &Message,
    options: &RenderOptions,
) {
    let area = match message {
        Message::Snapshot { area, items, .. } => {
            let map = items
                .iter()
                .filter_map(|v| Some((v.get("key")?.as_str()?.to_owned(), v.clone())))
                .collect();
            held.insert(*area, map);
            *area
        }
        Message::Changes { area, changes, .. } => {
            let map = held.entry(*area).or_default();
            for change in changes {
                match change {
                    Change::Upsert { key, item } => {
                        map.insert(key.clone(), item.clone());
                    }
                    Change::Remove { key } => {
                        map.remove(key);
                    }
                }
            }
            *area
        }
        Message::Unavailable { area, reason, .. } => {
            println!("{}\n{}\n", area.name(), copy::unavailable_area(reason));
            return;
        }
        Message::Error(e) => {
            eprintln!("calisto: {}", e.message);
            return;
        }
        Message::Hello(_)
        | Message::Result(_)
        | Message::NetResult { .. }
        | Message::FoundFolders { .. }
        | Message::Inspected(_)
        | Message::Checked { .. }
        | Message::Handed { .. } => return,
    };
    let items: Vec<Value> = held
        .get(&area)
        .map(|map| map.values().cloned().collect())
        .unwrap_or_default();
    if let Some(text) = views::render_area(area, &items, options) {
        println!("{text}\n");
    } else {
        println!("{}\n", area.name());
    }
}

/// Why a command failed: the service said so, or the command needs one that is not there.
enum Failure {
    Client(ClientError),
    Message(String),
    NeedsService(&'static str),
}

impl From<ClientError> for Failure {
    fn from(error: ClientError) -> Self {
        Failure::Client(error)
    }
}

fn connections_command(
    socket: &Path,
    app: Option<&str>,
    new_only: bool,
    args: &Args,
    options: &RenderOptions,
) -> Result<(), Failure> {
    let query = views::ConnectionsQuery {
        app,
        new_only,
        json: args.json,
    };
    let result = views::run_connections(&mut |req| request(socket, req), &query, options);
    match result {
        Ok(text) => println!("{text}"),
        Err(views::RunError::Failed(why)) => return Err(Failure::Message(why)),
        Err(views::RunError::Client(e)) if not_running(&e) && !args.json => {
            println!(
                "{}\n\n{}",
                copy::SERVICE_STOPPED_NOTE,
                views::down_text(views::REASON_SESSION_DOWN)
            );
        }
        Err(views::RunError::Client(e)) if not_running(&e) => {
            return Err(Failure::NeedsService(copy::JSON_NEEDS_SERVICE));
        }
        Err(views::RunError::Client(e)) => return Err(e.into()),
    }
    Ok(())
}

fn talk(args: &Args) -> Result<(), Failure> {
    let options = render_options(args);
    let socket = calisto_session::socket_path().map_err(|_| ClientError::NoSocket);
    let get = |area| Request::Get { area, app: None };
    let live = |result: Result<(), ClientError>, needs: &'static str| match result {
        Err(e) if not_running(&e) => Err(Failure::NeedsService(needs)),
        other => other.map_err(Failure::from),
    };
    match (&args.command, args.json) {
        (Command::Watch(areas), json) => {
            let socket = socket?;
            let mut held = BTreeMap::new();
            let result = if json {
                subscribe_lines(&socket, areas, &mut |line| {
                    print_line(line);
                    true
                })
            } else {
                subscribe(&socket, areas, &mut |message| {
                    watch_print(&mut held, &message, &options);
                    true
                })
            };
            live(result, copy::WATCH_NEEDS_SERVICE)
        }
        (Command::Connections { app, new_only }, _) => {
            connections_command(&socket?, app.as_deref(), *new_only, args, &options)
        }
        (Command::Area(Area::Journal), json) => {
            let items = offline::read_area(Area::Journal)
                .map_err(|_| Failure::NeedsService(copy::NO_JOURNAL_DIR))?;
            if json {
                println!("{}", Value::Array(items));
            } else {
                println!(
                    "{}",
                    views::render_area(Area::Journal, &items, &options).unwrap_or_default()
                );
            }
            Ok(())
        }
        (Command::Status | Command::Area(Area::Overview), true) => live(
            request_line(&socket?, &get(Area::Overview)).map(|line| print_line(&line)),
            copy::JSON_NEEDS_SERVICE,
        ),
        (Command::Area(area), true) => live(
            request_line(&socket?, &get(*area)).map(|line| print_line(&line)),
            copy::JSON_NEEDS_SERVICE,
        ),
        (Command::Status | Command::Area(Area::Overview), false) => {
            let live = socket.and_then(|socket| status_live(&socket, &options));
            match live {
                Ok(text) => println!("{text}"),
                Err(e) if not_running(&e) => {
                    let (overview, hello, mut parts) = offline::status(options.now);
                    parts.panic_since = panic_since();
                    println!(
                        "{}",
                        views::render_status(&overview, &hello, &parts, &options)
                    );
                }
                Err(e) => return Err(e.into()),
            }
            Ok(())
        }
        (Command::Area(area), false) => {
            let live = socket.and_then(|socket| area_live(&socket, *area, &options));
            match live {
                Ok(text) => println!("{text}"),
                Err(e) if not_running(&e) => println!("{}", area_offline(*area, &options)),
                Err(e) => return Err(e.into()),
            }
            Ok(())
        }
        (
            Command::CheckConfig
            | Command::Version
            | Command::Help
            | Command::Aur(_)
            | Command::Net(_)
            | Command::Profile(_)
            | Command::Appimage(_)
            | Command::Panic { .. }
            | Command::Services(_)
            | Command::Undo { .. }
            | Command::Scan(_)
            | Command::Quarantine(_),
            _,
        ) => Ok(()),
    }
}

/// `calisto net ...`: the list, `block` with its keep question, and the one-shot requests.
fn net_command(command: &NetCommand, args: &Args) -> ExitCode {
    use views::net::{self, Live, TerminalConfirm};
    match command {
        NetCommand::Protected => {
            println!("{}", net::protected_text());
            return ExitCode::SUCCESS;
        }
        NetCommand::Keep => return fail(copy::NET_KEEP_ELSEWHERE),
        _ => {}
    }
    let Ok(socket) = calisto_session::socket_path() else {
        return fail(&ClientError::NoSocket.to_string());
    };
    if args.json && *command == NetCommand::List {
        return match request_line(
            &socket,
            &Request::Get {
                area: Area::NetRules,
                app: None,
            },
        ) {
            Ok(line) => {
                print_line(&line);
                ExitCode::SUCCESS
            }
            Err(e) if not_running(&e) => fail(copy::JSON_NEEDS_SERVICE),
            Err(e) => fail(&e.to_string()),
        };
    }
    let mut live = Live::new(socket);
    let outcome = match command {
        NetCommand::List => match net::run_list(&mut live, &render_options(args)) {
            Ok(text) => Ok(text),
            Err(e) if not_running(&e) => Ok(format!(
                "{}\n\n{}\n\n  {}",
                copy::SERVICE_STOPPED_NOTE,
                copy::NET_NEED_SESSION,
                copy::START_SESSION
            )),
            Err(e) => Err(e.to_string()),
        },
        NetCommand::Block {
            app,
            dest,
            subdomains,
        } => {
            let mut confirm = TerminalConfirm {
                tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
            };
            net::run_block(
                &mut live,
                &mut confirm,
                &mut |line| println!("{line}"),
                app,
                dest.as_deref(),
                *subdomains,
                &SystemTime::now,
            )
            .map(|()| String::new())
        }
        NetCommand::Unblock(id) => net::run_unblock(&mut live, id),
        NetCommand::Revert => net::run_revert(&mut live),
        NetCommand::Resume => {
            let mut confirm = TerminalConfirm {
                tty: std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
            };
            net::run_resume(
                &mut live,
                &mut confirm,
                &mut |line| println!("{line}"),
                &SystemTime::now,
            )
        }
        NetCommand::Keep | NetCommand::Protected => Ok(String::new()),
    };
    match outcome {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(why) => fail(&why),
    }
}

/// Both halves of `calisto panic`. As the person: their applications first, then the network with the
/// password. As root: the applications as whoever ran `sudo`, then the network.
fn panic_command(on: bool, args: &Args) -> ExitCode {
    let json = args.json;
    let mut say = |line: &str| {
        if !json {
            println!("{line}");
        }
    };
    if panic::effective_uid() == 0 {
        let report = panic::as_root(on, args.dry_run, &mut panic::System, &mut say);
        if json {
            println!(
                "{}",
                serde_json::json!({"panic": on, "apps": report.apps, "network": report.network})
            );
        }
        return if report.complete() {
            ExitCode::SUCCESS
        } else if args.dry_run {
            ExitCode::from(EXIT_ERROR)
        } else {
            fail(copy::PANIC_PARTIAL)
        };
    }
    let apps = profile_command(None, args);
    if json {
        // Nobody asks for a password here: the answer says `needs_root`.
        let network = panic::for_json(on, args.dry_run, &mut panic::System);
        return if network == "needs_root" {
            ExitCode::from(EXIT_ERROR)
        } else {
            apps
        };
    }
    let ask = panic::can_ask();
    let network = panic::network_as_person(on, args.dry_run, ask, &mut panic::System, &mut say);
    if matches!(network, "failed" | "needs_root") {
        return fail(copy::PANIC_PARTIAL);
    }
    apps
}

fn main() -> ExitCode {
    let args = match parse_args(
        std::env::args_os()
            .skip(1)
            .map(|a| a.to_string_lossy().into_owned()),
    ) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("calisto: {e}");
            eprintln!("Prueba «calisto help».");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match args.command {
        Command::Help => {
            println!("{}", copy::USAGE);
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("{}", copy::VERSION_LINE);
            ExitCode::SUCCESS
        }
        Command::CheckConfig => check_config(args.config.as_deref()),
        Command::Undo { ref target, print } => undo_command(target.as_deref(), print, &args),
        Command::Services(ref act) => services_act::run(act, &args),
        Command::Net(ref command) => net_command(command, &args),
        Command::Scan(ref command) => av::run_scan(command, args.config.as_deref()),
        Command::Quarantine(ref command) => av::run_quarantine(command),
        Command::Aur(ref command) => aur::run(command, &args, &render_options(&args)),
        Command::Panic { on } => panic_command(on, &args),
        Command::Profile(ref command) => profile_command(Some(command), &args),
        Command::Appimage(ref command) => appimage_command(command, &args),
        _ => match talk(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(Failure::Client(e)) => fail(&e.to_string()),
            Err(Failure::NeedsService(why)) => fail(why),
            Err(Failure::Message(why)) => fail(&why),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use calisto_core::{PortalStore, Roots, run_actions};
    use calisto_proto::{Action, EntryState, Permission, Reason};

    use super::*;

    struct NoBus;

    impl PortalStore for NoBus {
        fn lookup(&self, _: &str, _: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
            Err(Reason::Bus)
        }
        fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
            Err(Reason::Bus)
        }
    }

    fn roots(tag: &str) -> Roots {
        let base: PathBuf =
            std::env::temp_dir().join(format!("calisto-cli-undo-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        Roots {
            overrides: base.join("overrides"),
            installations: Vec::new(),
            journal: base.join("state/journal"),
            drift_state: base.join("state/drift.json"),
            scan: calisto_core::ScanRoots::default(),
            enabled: true,
        }
    }

    fn grant(app: &str) -> Action {
        Action::FlatpakEntry {
            app: app.to_owned(),
            permission: Permission::Filesystems,
            entry: "home".to_owned(),
            mode: None,
            state: EntryState::Grant,
        }
    }

    fn unit_item(
        key: &str,
        kinds: &[(calisto_proto::ActionKind, &str)],
    ) -> calisto_proto::JournalItem {
        calisto_proto::JournalItem {
            key: key.to_owned(),
            at: "2026-12-25T10:00:00Z".to_owned(),
            summary: kinds
                .iter()
                .map(|(kind, unit)| calisto_proto::JournalSummary {
                    kind: *kind,
                    app: None,
                    unit: Some((*unit).to_owned()),
                })
                .collect(),
            state: calisto_proto::JournalState::Applied,
            undoable: true,
        }
    }

    #[test]
    fn undo_says_why_a_withdrawal_stays() {
        let roots = roots("handed");
        let action = Action::HandedWithdraw {
            name: "obsidian".to_owned(),
            ids: None,
        };
        let id = calisto_core::record_withdrawal(&roots, &action, "2026-12-26T10:00:00Z").unwrap();
        let outcome = undo_ids(&roots, &NoBus, Some(&id), "", &Forward::Allowed);
        assert_eq!(outcome, Err((Vec::new(), copy::withdrawal_kept(&id))));
        assert_eq!(
            undo_ids(&roots, &NoBus, None, "", &Forward::Allowed),
            Ok(vec![copy::NOTHING_TO_UNDO.to_owned()])
        );
    }

    #[test]
    fn marks_come_from_undoable_originals_newest_first() {
        use calisto_proto::ActionKind::{UnitDisable, UnitMask, UnitStop};
        let items = [
            unit_item(
                "j-000001",
                &[
                    (UnitDisable, "system:a.service"),
                    (UnitStop, "system:a.service"),
                ],
            ),
            unit_item(
                "j-000002",
                &[(UnitStop, "system:a.service"), (UnitMask, "user:b.service")],
            ),
            // An undo record carries its original's actions but is not an original.
            unit_item("j-000003", &[(UnitMask, "system:c.service")]),
        ];
        let originals = ["j-000002".to_owned(), "j-000001".to_owned()];
        let marks = marks_of(&items, &originals);
        assert_eq!(marks.get("system:a.service"), Some(&UnitStop));
        assert_eq!(marks.get("user:b.service"), Some(&UnitMask));
        assert!(!marks.contains_key("system:c.service"));
        let older = marks_of(&items, &originals[1..]);
        assert_eq!(older.get("system:a.service"), Some(&UnitDisable));
    }

    #[test]
    fn undo_restores_the_file_with_the_service_stopped() {
        let roots = roots("one");
        let result = run_actions(
            &[grant("com.example.Chat")],
            false,
            &roots,
            &NoBus,
            "2026-12-24T10:00:00Z",
        );
        let id = result.undo_id.expect("a record");
        let lines = undo_ids(
            &roots,
            &NoBus,
            Some(&id),
            "2026-12-24T10:01:00Z",
            &Forward::Allowed,
        )
        .expect("undone");
        assert!(lines[0].contains(&id));
        assert!(!roots.overrides.join("com.example.Chat").exists());
        let _ = std::fs::remove_dir_all(roots.overrides.parent().expect("base"));
    }

    #[test]
    fn undo_all_walks_originals_newest_first_and_skips_undos() {
        let roots = roots("all");
        for app in ["com.example.A", "com.example.B"] {
            let _ = run_actions(&[grant(app)], false, &roots, &NoBus, "2026-12-24T10:00:00Z");
        }
        let lines = undo_ids(
            &roots,
            &NoBus,
            None,
            "2026-12-24T10:01:00Z",
            &Forward::Allowed,
        )
        .expect("undone");
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("j-000002"), "{lines:?}");
        assert!(!roots.overrides.join("com.example.A").exists());
        let again = undo_ids(
            &roots,
            &NoBus,
            None,
            "2026-12-24T10:02:00Z",
            &Forward::Allowed,
        )
        .expect("nothing");
        assert_eq!(again, [copy::NOTHING_TO_UNDO]);
        let _ = std::fs::remove_dir_all(roots.overrides.parent().expect("base"));
    }

    #[test]
    fn a_portal_effect_without_a_bus_says_so_in_one_line() {
        let roots = roots("bus");
        let result = run_actions(
            &[grant("com.example.Chat")],
            false,
            &roots,
            &NoBus,
            "2026-12-24T10:00:00Z",
        );
        assert!(result.undo_id.is_some());
        let refused = undo_ids(
            &roots,
            &NoBus,
            Some("j-999999"),
            "2026-12-24T10:01:00Z",
            &Forward::Allowed,
        )
        .expect_err("unknown id");
        assert!(refused.1.contains("j-999999"));
        assert!(copy::undo_refused("j-000001", Some(Reason::Bus)).contains("bus de sesión"));
        let _ = std::fs::remove_dir_all(roots.overrides.parent().expect("base"));
    }

    #[test]
    fn undo_runs_with_a_broken_configuration_but_a_redo_does_not() {
        let dir = std::env::temp_dir().join(format!("calisto-cli-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let absent = dir.join("no-kill-switch");
        let bad = dir.join("config.toml");
        std::fs::write(&bad, "this is = = not toml [").expect("config");
        let (extra, forward) = undo_policy(Some(&bad), &absent);
        assert!(extra.is_empty());
        assert!(matches!(forward, Forward::Unknown(_)));
        let good = dir.join("good.toml");
        std::fs::write(&good, "[protected]\nunits = [\"sshd.service\"]\n").expect("config");
        let (extra, forward) = undo_policy(Some(&good), &absent);
        assert_eq!(extra, ["sshd.service"]);
        assert!(matches!(forward, Forward::Allowed));
        let off = dir.join("off.toml");
        std::fs::write(&off, "[actions]\nenabled = false\n").expect("config");
        assert!(matches!(undo_policy(Some(&off), &absent).1, Forward::Off));
        // The kill switch counts even when the configuration is broken.
        let switch = dir.join("disabled");
        std::fs::write(&switch, "").expect("switch");
        assert!(matches!(undo_policy(Some(&good), &switch).1, Forward::Off));
        assert!(matches!(undo_policy(Some(&bad), &switch).1, Forward::Off));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_redo_follows_the_switches_and_a_plain_undo_does_not() {
        let roots = roots("redo");
        let id = run_actions(
            &[grant("com.example.Chat")],
            false,
            &roots,
            &NoBus,
            "2026-12-24T10:00:00Z",
        )
        .undo_id
        .expect("a record");
        let now = "2026-12-24T10:01:00Z";
        // The original goes back whatever the switches say.
        let off = Forward::Off;
        undo_ids(&roots, &NoBus, Some(&id), now, &off).expect("plain undo");
        let undo = "j-000002";
        let refused = undo_ids(&roots, &NoBus, Some(undo), now, &off).expect_err("redo off");
        assert!(refused.1.contains("desactivadas"), "{refused:?}");
        assert!(!roots.overrides.join("com.example.Chat").exists());
        let broken = Forward::Unknown("Configuración no válida: x".to_owned());
        let refused = undo_ids(&roots, &NoBus, Some(undo), now, &broken).expect_err("redo broken");
        assert!(refused.1.contains("Configuración no válida"), "{refused:?}");
        assert!(!roots.overrides.join("com.example.Chat").exists());
        undo_ids(&roots, &NoBus, Some(undo), now, &Forward::Allowed).expect("redo");
        assert!(roots.overrides.join("com.example.Chat").exists());
        let _ = std::fs::remove_dir_all(roots.overrides.parent().expect("base"));
    }
}
