//! `calisto scan …` and `calisto quarantine restore`: ask the session service, or work in-process
//! when it is stopped (only the actions; an engine run needs the service).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread::sleep;
use std::time::{Duration, SystemTime};

use calisto_core::rfc3339;
use calisto_proto::{
    Action, ActionResult, Area, Effect, Message, QuarantineItem, QuarantineState, Request,
    ResultStatus, ScanEngineItem, ScanHistoryItem, ScanKind, ScanWhat,
};
use serde_json::Value;

use crate::args::{QuarantineCommand, ScanCommand};
use crate::aur::{Terminal, answer, put};
use crate::client::{ClientError, request, request_at};
use crate::copy::{self, av};
use crate::offline;
use crate::services_act::KILL_SWITCH;
use crate::views::{decode, tilde};

const EXIT_ERROR: u8 = 1;
const EXIT_DECLINED: u8 = 1;
const EXIT_NO_TERMINAL: u8 = 3;
const V7: u32 = 7;
const POLL: Duration = Duration::from_secs(1);
/// Polls with no job running and no new history entry before the command gives up waiting.
const IDLE_POLLS: u32 = 8;
const ALLOW_PREFIX: &str = "allow:";

fn fail(message: &str) -> ExitCode {
    eprintln!("calisto: {message}");
    ExitCode::from(EXIT_ERROR)
}

fn not_running(error: &ClientError) -> bool {
    matches!(error, ClientError::NotRunning | ClientError::NoSocket)
}

fn socket() -> Option<PathBuf> {
    calisto_session::socket_path().ok()
}

fn home() -> Option<String> {
    std::env::var("HOME").ok()
}

fn base_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or(path)
}

/// The route to a path the service gets: absolute, links resolved when the path exists.
fn absolute(path: &str) -> Result<String, String> {
    let given = Path::new(path);
    let full = std::fs::canonicalize(given)
        .or_else(|_| std::path::absolute(given))
        .map_err(|_| av::BAD_PATH.to_owned())?;
    full.to_str()
        .map(str::to_owned)
        .ok_or_else(|| av::BAD_PATH.to_owned())
}

/// The items of `area` from the service; `None` when it is not running.
fn items_of(socket: &Path, area: Area) -> Result<Option<Vec<Value>>, String> {
    match request(socket, &Request::Get { area, app: None }) {
        Ok(Message::Snapshot { items, .. }) => Ok(Some(items)),
        Ok(Message::Unavailable { reason, .. }) => Err(copy::unavailable_area(&reason)),
        Ok(Message::Error(e)) => Err(e.message),
        Ok(_) => Err(copy::client_error(&ClientError::BadMessage(
            "unexpected message".to_owned(),
        ))),
        Err(e) if not_running(&e) => Ok(None),
        Err(e) => Err(copy::client_error(&e)),
    }
}

fn history_of(items: &[Value]) -> Vec<ScanHistoryItem> {
    decode(
        &items
            .iter()
            .filter(|v| v["key"] != ScanEngineItem::KEY)
            .cloned()
            .collect::<Vec<_>>(),
    )
}

fn engine_of(items: &[Value]) -> Option<ScanEngineItem> {
    items
        .iter()
        .find(|v| v["key"] == ScanEngineItem::KEY)
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

fn quarantine_files(items: &[Value]) -> Vec<QuarantineItem> {
    decode(
        &items
            .iter()
            .filter(|v| {
                !v["key"]
                    .as_str()
                    .is_some_and(|k| k.starts_with(ALLOW_PREFIX))
            })
            .cloned()
            .collect::<Vec<_>>(),
    )
}

/// One action: through the service when it runs, in this process when it does not.
fn act(
    socket: Option<&Path>,
    action: &Action,
    config: Option<&Path>,
    local: &dyn Fn(&calisto_core::Roots, &str) -> ActionResult,
) -> Result<ActionResult, String> {
    if let Some(socket) = socket {
        let ask = Request::Act {
            dry_run: false,
            actions: vec![action.clone()],
        };
        match request_at(socket, &ask, V7) {
            Ok(Message::Result(result)) => return Ok(result),
            Ok(Message::Error(e)) => return Err(e.message),
            Ok(_) => return Err(copy::av::refused(None).to_owned()),
            Err(e) if not_running(&e) => {}
            Err(e) => return Err(copy::client_error(&e)),
        }
    }
    let roots = local_roots(action, config)?;
    Ok(local(&roots, &rfc3339(SystemTime::now())))
}

/// Giving a file back only undoes what Calisto did, so it runs with the actions off too, like `calisto
/// undo`. Any other change obeys the switches the service obeys.
fn local_roots(action: &Action, config: Option<&Path>) -> Result<calisto_core::Roots, String> {
    if matches!(action, Action::QuarantineRestore { .. }) {
        return offline::journal_roots().ok_or_else(|| copy::NO_JOURNAL_DIR.to_owned());
    }
    let path = config
        .map(Path::to_owned)
        .or_else(calisto_session::config_path)
        .ok_or_else(|| copy::NO_CONFIG.to_owned())?;
    let state = calisto_session::state_dir().ok_or_else(|| copy::NO_JOURNAL_DIR.to_owned())?;
    offline::action_roots(Some(&path), Path::new(KILL_SWITCH), &state)
}

fn act_local(action: &Action) -> impl Fn(&calisto_core::Roots, &str) -> ActionResult + '_ {
    move |roots, now| {
        let portal = calisto_session::DbusPortalStore::default();
        calisto_core::run_actions(std::slice::from_ref(action), false, roots, &portal, now)
    }
}

pub fn run_scan(command: &ScanCommand, config: Option<&Path>) -> ExitCode {
    match command {
        ScanCommand::Quick => start(ScanWhat::Quick, None),
        ScanCommand::Path(path) => match absolute(path) {
            Ok(path) => start(ScanWhat::Path, Some(path)),
            Err(why) => fail(&why),
        },
        ScanCommand::Stop => stop(),
        ScanCommand::Watch { path, remove } => match absolute(path) {
            Ok(path) => watch(&path, *remove, config),
            Err(why) => fail(&why),
        },
        ScanCommand::AllowRevoke(id) => revoke(id, config),
    }
}

fn watch(path: &str, remove: bool, config: Option<&Path>) -> ExitCode {
    let action = if remove {
        Action::ScanPathRemove {
            path: path.to_owned(),
        }
    } else {
        Action::ScanPathAdd {
            path: path.to_owned(),
        }
    };
    let socket = socket();
    match act(socket.as_deref(), &action, config, &act_local(&action)) {
        Ok(result) => match result.status {
            ResultStatus::Applied => {
                let name = base_name(path);
                println!(
                    "{}",
                    if remove {
                        av::watch_removed(name)
                    } else {
                        av::watch_added(name)
                    }
                );
                ExitCode::SUCCESS
            }
            ResultStatus::Already => {
                println!(
                    "{}",
                    av::watch_already(&tilde(path, home().as_deref()), !remove)
                );
                ExitCode::SUCCESS
            }
            _ => fail(&av::failed(result.reason)),
        },
        Err(why) => fail(&why),
    }
}

/// `allow:<sha256>:<signature>` into its two parts.
fn split_allow_id(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix(ALLOW_PREFIX)?;
    let (sha, signature) = rest.split_once(':')?;
    (calisto_proto::is_sha256_hex(sha) && !signature.is_empty()).then_some((sha, signature))
}

fn revoke(id: &str, config: Option<&Path>) -> ExitCode {
    let Some((sha256, signature)) = split_allow_id(id) else {
        return fail(av::BAD_ALLOW_ID);
    };
    let action = Action::ScanAllowRevoke {
        sha256: sha256.to_owned(),
        signature: signature.to_owned(),
    };
    let socket = socket();
    match act(socket.as_deref(), &action, config, &act_local(&action)) {
        Ok(result) => match result.status {
            ResultStatus::Applied => {
                let name = result.effects.iter().find_map(|e| match e {
                    Effect::ScanAllow {
                        before: Some(entry),
                        ..
                    } => Some(entry.name.clone()),
                    _ => None,
                });
                println!(
                    "{}",
                    av::allow_revoked(name.as_deref().unwrap_or(signature))
                );
                ExitCode::SUCCESS
            }
            ResultStatus::Already => {
                println!("{}", av::ALLOW_ALREADY);
                ExitCode::SUCCESS
            }
            _ => fail(&av::failed(result.reason)),
        },
        Err(why) => fail(&why),
    }
}

fn stop() -> ExitCode {
    let Some(socket) = socket() else {
        return fail(av::SCAN_NEEDS_SERVICE);
    };
    let items = match items_of(&socket, Area::Scans) {
        Ok(Some(items)) => items,
        Ok(None) => return fail(av::SCAN_NEEDS_SERVICE),
        Err(why) => return fail(&why),
    };
    if engine_of(&items).is_none_or(|e| e.job.is_none()) {
        println!("{}", av::STOP_NONE);
        return ExitCode::SUCCESS;
    }
    match request_at(&socket, &Request::ScanStop, V7) {
        Ok(Message::Result(r)) if r.status == ResultStatus::Applied => {
            println!("{}", av::STOPPED);
            ExitCode::SUCCESS
        }
        Ok(Message::Result(r)) => fail(av::scan_refused(r.reason)),
        Ok(Message::Error(e)) => fail(&e.message),
        Ok(_) => fail(av::scan_refused(None)),
        Err(e) => fail(&copy::client_error(&e)),
    }
}

/// The newest history key and the quarantine keys, to tell what a scan added.
struct Before {
    history_key: Option<String>,
    quarantine: Vec<String>,
}

fn before(socket: &Path) -> Result<Before, String> {
    let scans = items_of(socket, Area::Scans)?.ok_or_else(|| av::SCAN_NEEDS_SERVICE.to_owned())?;
    let quarantine = items_of(socket, Area::Quarantine)?.unwrap_or_default();
    Ok(Before {
        history_key: history_of(&scans).into_iter().map(|h| h.key).max(),
        quarantine: quarantine_files(&quarantine)
            .into_iter()
            .map(|q| q.key)
            .collect(),
    })
}

fn start(what: ScanWhat, path: Option<String>) -> ExitCode {
    let Some(socket) = socket() else {
        return fail(av::SCAN_NEEDS_SERVICE);
    };
    let before = match before(&socket) {
        Ok(before) => before,
        Err(why) => return fail(&why),
    };
    let ask = Request::Scan { what, path };
    match request_at(&socket, &ask, V7) {
        Ok(Message::Result(r)) if r.status == ResultStatus::Applied => {}
        Ok(Message::Result(r)) => {
            eprintln!("{}", av::scan_refused(r.reason));
            return ExitCode::from(EXIT_ERROR);
        }
        Ok(Message::Error(e)) => return fail(&e.message),
        Ok(_) => return fail(av::scan_refused(None)),
        Err(e) if not_running(&e) => return fail(av::SCAN_NEEDS_SERVICE),
        Err(e) => return fail(&copy::client_error(&e)),
    }
    if what == ScanWhat::Quick {
        println!("{}", av::QUICK_INTRO);
    }
    let kind = if what == ScanWhat::Quick {
        ScanKind::Quick
    } else {
        ScanKind::Path
    };
    match wait_for(&socket, &before, kind) {
        Ok((entry, added)) => {
            for line in finish_lines(&entry, &added, home().as_deref()) {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(why) => fail(&why),
    }
}

/// Polls until the job writes its history entry.
fn wait_for(
    socket: &Path,
    before: &Before,
    kind: ScanKind,
) -> Result<(ScanHistoryItem, Vec<QuarantineItem>), String> {
    let mut idle = 0;
    loop {
        sleep(POLL);
        let items = items_of(socket, Area::Scans)?.ok_or_else(|| av::WAIT_LOST.to_owned())?;
        let entry = history_of(&items)
            .into_iter()
            .filter(|h| h.kind == kind && Some(&h.key) > before.history_key.as_ref())
            .max_by(|a, b| a.key.cmp(&b.key));
        if let Some(entry) = entry {
            let now = items_of(socket, Area::Quarantine)?.unwrap_or_default();
            let added = quarantine_files(&now)
                .into_iter()
                .filter(|q| !before.quarantine.contains(&q.key))
                .collect();
            return Ok((entry, added));
        }
        if engine_of(&items).is_none_or(|e| e.job.is_none()) {
            idle += 1;
            if idle >= IDLE_POLLS {
                return Err(av::WAIT_LOST.to_owned());
            }
        } else {
            idle = 0;
        }
    }
}

/// What a finished scan prints: its detections, or the clean summary.
fn finish_lines(
    entry: &ScanHistoryItem,
    added: &[QuarantineItem],
    home: Option<&str>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for item in added {
        lines.push(av::detection(&tilde(&item.from, home), &item.signature));
        lines.push(match item.state {
            QuarantineState::Quarantined => av::moved(&item.key),
            QuarantineState::Held | QuarantineState::Gone => av::not_moved(&item.key),
        });
    }
    if entry.found == 0 {
        lines.push(av::scan_clean(entry.files, entry.seconds));
    } else if added.is_empty() {
        lines.push(av::detections(entry.found));
    }
    if entry.stopped {
        lines.push(av::STOPPED.to_owned());
    }
    lines
}

pub fn run_quarantine(command: &QuarantineCommand) -> ExitCode {
    let QuarantineCommand::Restore { id, allow } = command;
    let socket = socket();
    let items = match quarantine_items(socket.as_deref()) {
        Ok(items) => items,
        Err(why) => return fail(&why),
    };
    let Some(item) = items.iter().find(|i| &i.key == id) else {
        return fail(&av::no_such_item(id));
    };
    if item.state != QuarantineState::Quarantined {
        return fail(&av::not_restorable(id, item.state == QuarantineState::Held));
    }
    let action = Action::QuarantineRestore {
        id: id.clone(),
        allow: *allow,
    };
    let apply = || {
        act(socket.as_deref(), &action, None, &|roots, now| {
            calisto_core::qstore::restore(roots, id, *allow, now)
        })
    };
    ExitCode::from(restore_flow(
        item,
        *allow,
        Terminal::open(),
        &apply,
        home().as_deref(),
    ))
}

fn quarantine_items(socket: Option<&Path>) -> Result<Vec<QuarantineItem>, String> {
    if let Some(socket) = socket
        && let Some(items) = items_of(socket, Area::Quarantine)?
    {
        return Ok(quarantine_files(&items));
    }
    let roots = offline::journal_roots().ok_or_else(|| copy::NO_JOURNAL_DIR.to_owned())?;
    Ok(calisto_core::qstore::items(&roots).0)
}

/// Asks for the file's name on `terminal`; only the exact name runs `apply`.
fn restore_flow(
    item: &QuarantineItem,
    allow: bool,
    terminal: Option<Terminal>,
    apply: &dyn Fn() -> Result<ActionResult, String>,
    home: Option<&str>,
) -> u8 {
    let Some(mut t) = terminal else {
        eprintln!("calisto: {}", av::NO_TERMINAL);
        return EXIT_NO_TERMINAL;
    };
    let clean = |text: &str| {
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect::<String>()
    };
    let name = clean(&item.name);
    let mut prompt = av::restore_intro(
        &name,
        &clean(&item.signature),
        &clean(&tilde(&item.from, home)),
    );
    if Path::new(&item.from).symlink_metadata().is_ok() {
        prompt.push_str(&av::restore_busy(&name));
    }
    prompt.push_str(&av::restore_prompt(&name));
    let typed = put(&mut t.output, &prompt)
        .ok()
        .and_then(|()| answer(&mut t.input));
    if typed.as_deref() != Some(name.as_str()) {
        println!("{}", av::not_restored(&name));
        return EXIT_DECLINED;
    }
    let result = match apply() {
        Ok(result) => result,
        Err(why) => {
            eprintln!("calisto: {why}");
            return EXIT_ERROR;
        }
    };
    if result.status != ResultStatus::Applied {
        eprintln!("calisto: {}", av::failed(result.reason));
        return EXIT_ERROR;
    }
    let moved_to = result.effects.iter().find_map(|e| match e {
        Effect::Quarantine { to, .. } if *to != item.from => Some(to.as_str()),
        _ => None,
    });
    let mut line = moved_to.map_or_else(
        || av::RESTORED.to_owned(),
        |to| av::restored_as(&clean(&tilde(to, home))),
    );
    if allow {
        line.push(' ');
        line.push_str(av::NO_MORE_NOTICES);
    }
    println!("{line}");
    let exempt = result.effects.iter().find_map(|e| match e {
        Effect::ScanAllow {
            sha256,
            signature,
            after: Some(_),
            ..
        } => Some(format!("{ALLOW_PREFIX}{sha256}:{signature}")),
        _ => None,
    });
    if let Some(id) = exempt {
        println!("{}", av::revoke_hint(&id));
    }
    0
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io;

    use calisto_core::qstore::{Found, Intake, intake, restore};
    use calisto_core::{Roots, ScanRoots};
    use calisto_proto::Reason;

    use super::*;

    const NOW: &str = "2026-12-24T12:00:00Z";
    const SIG: &str = "Test.Sig";

    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn roots(tag: &str) -> (Temp, Roots) {
        let base =
            std::env::temp_dir().join(format!("calisto-cli-av-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("home/Descargas")).unwrap();
        let roots = Roots {
            overrides: base.join("overrides"),
            installations: Vec::new(),
            journal: base.join("state/journal"),
            drift_state: base.join("state/drift.json"),
            scan: ScanRoots {
                home: base.join("home"),
                quarantine: base.join("data/quarantine"),
                allow: base.join("state/scan/allow.json"),
                paths: base.join("state/scan/paths.json"),
            },
            enabled: true,
        };
        (Temp(base), roots)
    }

    /// A file the engine flagged on arrival, moved into the temporary quarantine.
    fn quarantined(roots: &Roots) -> (QuarantineItem, PathBuf) {
        let path = roots.scan.home.join("Descargas/tool.exe");
        std::fs::write(&path, b"bytes that are only a test").unwrap();
        let file = File::open(&path).unwrap();
        let found = Found {
            file: &file,
            path: &path,
            shown: &path,
            signature: SIG,
            how: ScanKind::Arrival,
            held: None,
            engine: None,
        };
        assert!(matches!(intake(roots, &found, NOW), Intake::Quarantined(_)));
        assert!(!path.exists());
        let item = calisto_core::qstore::items(roots).0.remove(0);
        (item, path)
    }

    fn typed(text: &str) -> Terminal {
        Terminal {
            input: Box::new(io::Cursor::new(text.as_bytes().to_vec())),
            output: Box::new(io::sink()),
            colour: false,
        }
    }

    fn allowed(roots: &Roots) -> usize {
        calisto_core::qstore::items(roots).1.len()
    }

    #[test]
    fn the_typed_name_restores_the_file_and_adds_the_exemption() {
        let (_tmp, roots) = roots("ok");
        let (item, path) = quarantined(&roots);
        let apply = || Ok(restore(&roots, &item.key, true, NOW));
        let code = restore_flow(&item, true, Some(typed("tool.exe\n")), &apply, None);
        assert_eq!(code, 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"bytes that are only a test");
        assert_eq!(allowed(&roots), 1);
        assert!(calisto_core::qstore::items(&roots).0.is_empty());
    }

    #[test]
    fn no_allow_restores_without_an_exemption() {
        let (_tmp, roots) = roots("noallow");
        let (item, path) = quarantined(&roots);
        let apply = || Ok(restore(&roots, &item.key, false, NOW));
        assert_eq!(
            restore_flow(&item, false, Some(typed("tool.exe\n")), &apply, None),
            0
        );
        assert!(path.exists());
        assert_eq!(allowed(&roots), 0);
    }

    #[test]
    fn a_wrong_name_restores_nothing() {
        let (_tmp, roots) = roots("wrong");
        let (item, path) = quarantined(&roots);
        let ran = std::cell::Cell::new(false);
        let apply = || {
            ran.set(true);
            Ok(restore(&roots, &item.key, true, NOW))
        };
        for answer in ["tool.EXE\n", "\n", "y\n", "tool.exe extra\n", ""] {
            assert_eq!(
                restore_flow(&item, true, Some(typed(answer)), &apply, None),
                EXIT_DECLINED,
                "{answer:?}"
            );
        }
        assert!(!ran.get());
        assert!(!path.exists());
        assert_eq!(calisto_core::qstore::items(&roots).0.len(), 1);
        assert_eq!(allowed(&roots), 0);
    }

    #[test]
    fn the_question_names_the_file_and_not_the_signature() {
        let intro = av::restore_intro("tool.exe", SIG, "~/Descargas/tool.exe");
        assert!(intro.starts_with("Archivo: tool.exe\n"), "{intro}");
        assert!(av::restore_prompt("tool.exe").contains("tool.exe"));
        assert!(av::not_restored("tool.exe").contains("tool.exe"));
    }

    #[test]
    fn with_the_service_stopped_a_new_change_obeys_the_switches() {
        let (tmp, _) = roots("switches");
        let (config, kill) = (tmp.0.join("config.toml"), tmp.0.join("disabled"));
        let enabled =
            || offline::action_roots(Some(&config), &kill, &tmp.0.join("state")).map(|r| r.enabled);
        std::fs::write(&config, "").unwrap();
        assert_eq!(enabled(), Ok(true));
        std::fs::write(&kill, "").unwrap();
        assert_eq!(enabled(), Ok(false), "the kill switch");
        std::fs::remove_file(&kill).unwrap();
        std::fs::write(&config, "[actions]\nenabled = false\n").unwrap();
        assert_eq!(enabled(), Ok(false), "[actions] enabled = false");
        std::fs::write(&config, "[actions\n").unwrap();
        assert!(enabled().is_err(), "a broken configuration");
        let watch = Action::ScanPathAdd {
            path: "/x".to_owned(),
        };
        std::fs::write(&config, "[actions]\nenabled = false\n").unwrap();
        assert!(local_roots(&watch, Some(&config)).is_ok_and(|r| !r.enabled));
        let restore = Action::QuarantineRestore {
            id: "q-000001".to_owned(),
            allow: false,
        };
        assert!(local_roots(&restore, Some(&config)).is_ok_and(|r| r.enabled));
    }

    #[test]
    fn no_terminal_restores_nothing() {
        let (_tmp, roots) = roots("tty");
        let (item, path) = quarantined(&roots);
        let apply = || Ok(restore(&roots, &item.key, true, NOW));
        assert_eq!(
            restore_flow(&item, true, None, &apply, None),
            EXIT_NO_TERMINAL
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_taken_name_returns_the_file_under_another_one() {
        let (_tmp, roots) = roots("busy");
        let (item, path) = quarantined(&roots);
        std::fs::write(&path, b"another file").unwrap();
        let apply = || Ok(restore(&roots, &item.key, false, NOW));
        assert_eq!(
            restore_flow(&item, false, Some(typed("tool.exe\n")), &apply, None),
            0
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"another file");
        let returned = std::fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(returned, 2);
    }

    #[test]
    fn an_unknown_or_unrestorable_item_is_not_offered() {
        let (_tmp, roots) = roots("none");
        let (item, _) = quarantined(&roots);
        let refused = restore(&roots, "q-999999", false, NOW);
        assert_eq!(refused.status, ResultStatus::Refused);
        assert_eq!(refused.reason, Some(Reason::InvalidTarget));
        assert!(av::not_restorable(&item.key, true).contains("no se movió"));
    }

    #[test]
    fn finished_scans_print_the_preview_lines() {
        let entry = |found, stopped| ScanHistoryItem {
            key: "s-000009".to_owned(),
            at: NOW.to_owned(),
            kind: ScanKind::Quick,
            scope: "quick".to_owned(),
            files: 10_137,
            found,
            allowed: 0,
            errors: 0,
            seconds: 52,
            stopped,
        };
        assert_eq!(
            finish_lines(&entry(0, false), &[], Some("/home/u")),
            ["10 137 archivos en 52 s. Nada encontrado."]
        );
        let item = QuarantineItem {
            key: "q-000001".to_owned(),
            name: "eicar.com".to_owned(),
            from: "/home/u/Descargas/eicar.com".to_owned(),
            size: 68,
            sha256: "ab".repeat(32),
            signature: "Eicar-Test-Signature".to_owned(),
            how: ScanKind::Path,
            at: NOW.to_owned(),
            state: QuarantineState::Quarantined,
            reason: None,
        };
        assert_eq!(
            finish_lines(&entry(1, false), &[item], Some("/home/u")),
            [
                "~/Descargas/eicar.com: Eicar-Test-Signature",
                "Movido a cuarentena como q-000001. Para devolverlo: calisto quarantine restore q-000001"
            ]
        );
        assert_eq!(
            finish_lines(&entry(0, true), &[], None)
                .last()
                .map(String::as_str),
            Some(av::STOPPED)
        );
    }

    #[test]
    fn an_allow_id_needs_a_hash_and_a_signature() {
        let sha = "ab".repeat(32);
        assert_eq!(
            split_allow_id(&format!("allow:{sha}:Win.Trojan:X")),
            Some((sha.as_str(), "Win.Trojan:X"))
        );
        assert_eq!(split_allow_id("allow:ab:Sig"), None);
        assert_eq!(split_allow_id(&format!("q:{sha}:Sig")), None);
        assert_eq!(split_allow_id(&format!("allow:{sha}:")), None);
        assert_eq!(split_allow_id("q-000001"), None);
    }
}
