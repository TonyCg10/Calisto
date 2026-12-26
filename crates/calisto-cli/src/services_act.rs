//! `calisto services disable|mask|stop`: plan, ask, apply in this process, print what happened.

use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::time::SystemTime;

use calisto_core::{PortalStore, Roots, UnitManager, run_actions};
use calisto_proto::{
    Action, ActionResult, Effect, LATEST_VERSION, Reason, ResultStatus, Scope, UnitOp,
    encode_message, valid_unit_name,
};
use calisto_session::DbusUnitManager;

use crate::args::{Args, ServiceAct};
use crate::{copy, ttyagent};

const EXIT_ERROR: u8 = 1;
const MAX_TRIGGERS: usize = 32;

/// What the request turned into: the actions of one batch and what was left out of it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Batch {
    pub actions: Vec<Action>,
    /// Units that start the unit again and joined the change.
    pub triggers: Vec<String>,
    /// Triggers the protected rule refuses, with the protected units it reaches.
    pub left_out: Vec<(String, Vec<String>)>,
    pub description: String,
}

fn ops_of(act: &ServiceAct) -> Vec<UnitOp> {
    match act.op {
        UnitOp::Stop => vec![UnitOp::Stop],
        op if act.now => vec![op, UnitOp::Stop],
        op => vec![op],
    }
}

fn action_of(op: UnitOp, scope: Scope, unit: &str) -> Action {
    let unit = unit.to_owned();
    match op {
        UnitOp::Disable => Action::UnitDisable { scope, unit },
        UnitOp::Mask => Action::UnitMask { scope, unit },
        UnitOp::Stop => Action::UnitStop { scope, unit },
    }
}

/// The batch for a request: the unit with its ops, and its triggers with the same ops unless
/// `--only`. Each trigger is tried alone through `dry` so the core's own table of what fits, and
/// the protected rule, decide: a trigger that does not fit is left out quietly, a protected one
/// is named.
///
/// # Errors
/// `Bus` when the manager cannot be read.
pub fn build(
    act: &ServiceAct,
    units: &dyn UnitManager,
    dry: &dyn Fn(&[Action]) -> ActionResult,
) -> Result<Batch, Reason> {
    let ops = ops_of(act);
    let mut batch = Batch {
        actions: ops
            .iter()
            .map(|op| action_of(*op, act.scope, &act.unit))
            .collect(),
        ..Batch::default()
    };
    let graph = units.graph(act.scope)?;
    let node = graph.get(&act.unit);
    batch.description = node.map(|n| n.description.clone()).unwrap_or_default();
    if act.only {
        return Ok(batch);
    }
    let mut triggers: Vec<String> = Vec::new();
    for name in node.map(|n| n.triggered_by.as_slice()).unwrap_or_default() {
        let own = node.is_some_and(|n| n.names.contains(name));
        if !own
            && valid_unit_name(name)
            && !triggers.contains(name)
            && triggers.len() < MAX_TRIGGERS
        {
            triggers.push(name.clone());
        }
    }
    for trigger in triggers {
        let mut added = Vec::new();
        let mut protected = None;
        for op in &ops {
            let action = action_of(*op, act.scope, &trigger);
            let result = dry(std::slice::from_ref(&action));
            match (result.status, result.reason) {
                (ResultStatus::Refused, Some(Reason::Protected)) => {
                    protected = Some(result.protected_by);
                    break;
                }
                (ResultStatus::Applied | ResultStatus::Already, _) => added.push(action),
                _ => {}
            }
        }
        match protected {
            Some(by) => batch.left_out.push((trigger, by)),
            None if !added.is_empty() => {
                batch.actions.extend(added);
                batch.triggers.push(trigger);
            }
            None => {}
        }
    }
    Ok(batch)
}

struct Row<'a> {
    unit: &'a str,
    ops: &'a [UnitOp],
    before: &'a calisto_proto::UnitStateWire,
    after: &'a calisto_proto::UnitStateWire,
}

/// The names of several effects' lists, each once, as one sentence's list; `None` when empty.
fn joined(lists: &[(&[String], u32)]) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    for name in lists.iter().flat_map(|(list, _)| list.iter()) {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    let more = lists.iter().map(|(_, more)| more).sum();
    (!names.is_empty()).then(|| copy::unit_list(&names, more))
}

/// The plan of a dry run, as the preview's terminal board shows it.
pub fn plan_text(act: &ServiceAct, batch: &Batch, result: &ActionResult) -> String {
    let mut lines = vec![
        copy::unit_header(&act.unit, &batch.description, act.scope),
        String::new(),
    ];
    let mut rows: Vec<Row> = Vec::new();
    let mut stops_with: Vec<(&[String], u32)> = Vec::new();
    let mut cannot_start: Vec<(&[String], u32)> = Vec::new();
    let mut wanted_by: Vec<(&[String], u32)> = Vec::new();
    let mut triggered_by: Vec<(&[String], u32)> = Vec::new();
    for effect in &result.effects {
        let Effect::Unit {
            unit,
            ops,
            before,
            after,
            stops_with: s,
            stops_with_more: sm,
            cannot_start: c,
            cannot_start_more: cm,
            wanted_by: w,
            wanted_by_more: wm,
            triggered_by: t,
            triggered_by_more: tm,
            ..
        } = effect
        else {
            continue;
        };
        rows.push(Row {
            unit,
            ops,
            before,
            after,
        });
        stops_with.push((s, *sm));
        cannot_start.push((c, *cm));
        wanted_by.push((w, *wm));
        triggered_by.push((t, *tm));
    }
    if rows.is_empty() {
        lines.push(copy::ALREADY_SO.to_owned());
    }
    let width = rows
        .iter()
        .map(|r| r.unit.chars().count())
        .max()
        .unwrap_or(0);
    for op in [UnitOp::Disable, UnitOp::Mask] {
        let mine: Vec<&Row> = rows.iter().filter(|r| r.ops.contains(&op)).collect();
        if mine.is_empty() {
            continue;
        }
        lines.push(copy::plan_heading(op).to_owned());
        for row in mine {
            let mut line = format!(
                "  {:<width$}  {} → {}",
                row.unit,
                copy::enabled_es(&row.before.enabled),
                copy::enabled_es(&row.after.enabled),
            );
            if batch.triggers.iter().any(|t| t == row.unit) {
                line.push_str("   ");
                line.push_str(copy::TRIGGER_NOTE);
            }
            lines.push(line);
        }
    }
    let stopped: Vec<&str> = rows
        .iter()
        .filter(|r| r.ops.contains(&UnitOp::Stop))
        .map(|r| r.unit)
        .collect();
    if !stopped.is_empty() {
        lines.push(copy::plan_heading(UnitOp::Stop).to_owned());
        lines.push(format!("  {}", stopped.join(", ")));
    }
    let (stops, cannot) = (joined(&stops_with), joined(&cannot_start));
    if let Some(text) = &stops {
        lines.push(copy::also_stops(text));
    }
    if let Some(text) = &cannot {
        lines.push(copy::cannot_start(text));
    }
    if let Some(text) = joined(&wanted_by) {
        lines.push(copy::wanted_by(&text));
    }
    if let Some(text) = joined(&triggered_by) {
        lines.push(copy::comes_back(&text));
    }
    for (unit, by) in &batch.left_out {
        lines.push(copy::left_out(unit, by));
    }
    if !rows.is_empty() && stops.is_none() && cannot.is_none() {
        lines.push(copy::NOTHING_DEPENDS.to_owned());
    }
    lines.join("\n")
}

/// What the apply said, as the person reads it.
pub fn result_text(act: &ServiceAct, batch: &Batch, result: &ActionResult) -> String {
    match result.status {
        ResultStatus::Applied => {
            let mut lines = Vec::new();
            for warning in &result.warnings {
                match warning {
                    calisto_proto::Warning::Stopping => lines.push(copy::STOPPING.to_owned()),
                    calisto_proto::Warning::InstallDiffers => {
                        lines.push(copy::INSTALL_DIFFERS.to_owned());
                    }
                    calisto_proto::Warning::Broad => {}
                }
            }
            lines.push(match &result.undo_id {
                Some(id) => copy::done_undo(id),
                None => copy::ALREADY_SO.to_owned(),
            });
            lines.join("\n")
        }
        ResultStatus::Already => copy::ALREADY_SO.to_owned(),
        ResultStatus::Refused => copy::refusal(result.reason, &act.unit, &result.protected_by),
        ResultStatus::Denied => with_leftover(copy::DENIED.to_owned(), result),
        ResultStatus::NoAgent => {
            let mut lines = vec![copy::NO_AGENT.to_owned(), copy::BY_HAND.to_owned()];
            lines.extend(commands(batch));
            with_leftover(lines.join("\n"), result)
        }
        // A unit action is never `accepted`: that status is for AppImage jobs.
        ResultStatus::Accepted | ResultStatus::Failed => match &result.undo_id {
            Some(_) => with_leftover(copy::failed_partly(result.reason), result),
            None => copy::failed(result.reason),
        },
    }
}

/// A change that stopped half way left a record: say what stays and how to take it back.
fn with_leftover(text: String, result: &ActionResult) -> String {
    match &result.undo_id {
        Some(id) => format!("{text}\n{}", copy::partly_done(id)),
        None => text,
    }
}

/// The `systemctl` commands for what the batch would have done: files first, then the stops, a
/// socket before the service it starts.
pub fn commands(batch: &Batch) -> Vec<String> {
    let mut files = Vec::new();
    let mut stops: Vec<(bool, String)> = Vec::new();
    for action in &batch.actions {
        let (verb, scope, unit) = match action {
            Action::UnitDisable { scope, unit } => ("disable", *scope, unit),
            Action::UnitMask { scope, unit } => ("mask", *scope, unit),
            Action::UnitStop { scope, unit } => ("stop", *scope, unit),
            _ => continue,
        };
        let Some(line) = calisto_core::systemctl_command(scope, verb, unit) else {
            continue;
        };
        if verb == "stop" {
            stops.push((!batch.triggers.contains(unit), line));
        } else {
            files.push(line);
        }
    }
    stops.sort_by_key(|(after, _)| *after);
    files
        .into_iter()
        .chain(stops.into_iter().map(|(_, line)| line))
        .collect()
}

fn exit_of(status: ResultStatus) -> u8 {
    match status {
        ResultStatus::Applied | ResultStatus::Already => 0,
        _ => EXIT_ERROR,
    }
}

fn json_line(result: &ActionResult) -> String {
    let bytes = encode_message(
        LATEST_VERSION,
        &calisto_proto::Message::Result(result.clone()),
    );
    String::from_utf8_lossy(&bytes).trim_end().to_owned()
}

/// The unit managers plus, for `undo`, the portal store that F3 records need.
pub struct Store<'a> {
    pub units: &'a dyn UnitManager,
    pub portal: Option<&'a dyn PortalStore>,
}

impl PortalStore for Store<'_> {
    fn known(&self) -> Option<&dyn calisto_core::KnownStore> {
        self.portal.and_then(PortalStore::known)
    }

    fn aur(&self) -> Option<&dyn calisto_core::AurStore> {
        self.portal.and_then(PortalStore::aur)
    }

    fn appimages(&self) -> Option<&dyn calisto_core::appimage::AppimageTrees> {
        self.portal.and_then(PortalStore::appimages)
    }

    fn units(&self) -> Option<&dyn UnitManager> {
        Some(self.units)
    }

    fn id_state(&self, table: &str, id: &str) -> Result<Option<calisto_core::IdState>, Reason> {
        self.portal.ok_or(Reason::Bus)?.id_state(table, id)
    }

    fn put(&self, table: &str, id: &str, state: &calisto_core::IdState) -> Result<(), Reason> {
        self.portal.ok_or(Reason::Bus)?.put(table, id, state)
    }

    fn lookup(
        &self,
        table: &str,
        id: &str,
    ) -> Result<std::collections::BTreeMap<String, Vec<String>>, Reason> {
        self.portal.ok_or(Reason::Bus)?.lookup(table, id)
    }

    fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason> {
        self.portal.ok_or(Reason::Bus)?.set(table, id, app, value)
    }

    fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason> {
        self.portal.ok_or(Reason::Bus)?.delete(table, id, app)
    }
}

/// Where the command talks to the person: text out, one answer in, and the polkit agent around
/// the apply.
pub trait Terminal {
    fn say(&mut self, text: &str);
    fn confirm(&mut self) -> bool;
    /// Runs the apply, with the terminal agent around it when it is wanted.
    fn apply(&mut self, touches_system_unit: bool, call: &dyn Fn() -> ActionResult)
    -> ActionResult;
}

pub struct Tty;

impl Terminal for Tty {
    fn say(&mut self, text: &str) {
        println!("{text}");
    }

    fn confirm(&mut self) -> bool {
        print!("{}", copy::CONFIRM_PROMPT);
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).is_ok() && matches!(line.trim(), "s" | "S")
    }

    fn apply(
        &mut self,
        touches_system_unit: bool,
        call: &dyn Fn() -> ActionResult,
    ) -> ActionResult {
        let agent = ttyagent::wanted(touches_system_unit, ttyagent::stdin_is_terminal())
            .then(|| ttyagent::TtyAgent::start(std::process::id()))
            .flatten();
        let result = call();
        if let Some(agent) = agent {
            agent.stop();
        }
        result
    }
}

/// The whole command against any manager and terminal; the exit code.
pub fn execute(
    act: &ServiceAct,
    json: bool,
    roots: &Roots,
    store: &Store,
    now: &str,
    term: &mut dyn Terminal,
) -> u8 {
    let dry = |actions: &[Action]| run_actions(actions, true, roots, store, now);
    let batch = match build(act, store.units, &dry) {
        Ok(batch) => batch,
        Err(reason) => {
            term.say(&copy::refusal(Some(reason), &act.unit, &[]));
            return EXIT_ERROR;
        }
    };
    let preview = dry(&batch.actions);
    let fine = matches!(
        preview.status,
        ResultStatus::Applied | ResultStatus::Already
    );
    if json {
        if act.dry_run || !fine || preview.effects.is_empty() {
            term.say(&json_line(&preview));
            return exit_of(preview.status);
        }
    } else {
        if !fine {
            term.say(&result_text(act, &batch, &preview));
            return EXIT_ERROR;
        }
        term.say(&plan_text(act, &batch, &preview));
        if preview.effects.is_empty() {
            return 0;
        }
        if act.dry_run {
            term.say(copy::DRY_RUN_NOTE);
            return 0;
        }
        if !act.yes && !term.confirm() {
            term.say(copy::NOT_CONFIRMED);
            return EXIT_ERROR;
        }
    }
    let system = batch.actions.iter().any(|a| {
        matches!(
            a,
            Action::UnitDisable {
                scope: Scope::System,
                ..
            } | Action::UnitMask {
                scope: Scope::System,
                ..
            } | Action::UnitStop {
                scope: Scope::System,
                ..
            }
        )
    });
    let result = term.apply(system, &|| {
        run_actions(&batch.actions, false, roots, store, now)
    });
    term.say(&if json {
        json_line(&result)
    } else {
        result_text(act, &batch, &result)
    });
    exit_of(result.status)
}

/// The kill switch the service honours too: while it exists, no action runs.
pub const KILL_SWITCH: &str = "/etc/calisto/disabled";

/// `roots` with actions off when the kill switch file exists.
pub fn gated(mut roots: Roots, kill_switch: &std::path::Path) -> Roots {
    roots.enabled &= !calisto_session::kill_switch_present(kill_switch);
    roots
}

fn fail(message: &str) -> ExitCode {
    eprintln!("calisto: {message}");
    ExitCode::from(EXIT_ERROR)
}

/// `calisto services disable|mask|stop`: in this process, with this process as polkit's subject.
pub fn run(act: &ServiceAct, args: &Args) -> ExitCode {
    let Some(path) = args.config.clone().or_else(calisto_session::config_path) else {
        return fail(copy::NO_CONFIG);
    };
    let config = match calisto_core::load_config(Some(&path)) {
        Ok(config) => config,
        Err(e) => return fail(&copy::config_invalid(&e)),
    };
    let Some(roots) = calisto_session::state_dir()
        .and_then(|dir| calisto_session::user_roots(&dir, config.actions.enabled))
    else {
        return fail(copy::NO_JOURNAL_DIR);
    };
    let roots = gated(roots, std::path::Path::new(KILL_SWITCH));
    let manager = DbusUnitManager::for_peer(std::process::id(), config.protected.units);
    let store = Store {
        units: &manager,
        portal: None,
    };
    let now = calisto_core::rfc3339(SystemTime::now());
    ExitCode::from(execute(act, args.json, &roots, &store, &now, &mut Tty))
}

/// Does any of these records change a system unit? Then `undo` wants the terminal agent.
pub fn touches_system(items: &[calisto_proto::JournalItem], ids: &[String]) -> bool {
    items
        .iter()
        .filter(|item| ids.contains(&item.key))
        .flat_map(|item| item.summary.iter())
        .any(|s| s.unit.as_deref().is_some_and(|u| u.starts_with("system:")))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use calisto_core::{Fail, LinkChange, Stopped, UnitGraph};
    use calisto_proto::UnitStateWire;

    use super::*;

    const SYSTEM: &str = include_str!("../../calisto-core/tests/fixtures/units/system.show");
    const USER: &str = include_str!("../../calisto-core/tests/fixtures/units/user.show");
    const NOW: &str = "2026-12-25T10:00:00Z";

    /// The fixtures' units in memory; every call is recorded and changes what `state` reads.
    struct FakeManager {
        system: UnitGraph,
        user: UnitGraph,
        calls: RefCell<Vec<String>>,
    }

    impl FakeManager {
        fn new() -> FakeManager {
            FakeManager {
                system: UnitGraph::from_show(SYSTEM),
                user: UnitGraph::from_show(USER),
                calls: RefCell::default(),
            }
        }

        fn graph_of(&self, scope: Scope) -> &UnitGraph {
            match scope {
                Scope::System => &self.system,
                Scope::User => &self.user,
            }
        }

        fn record(&self, verb: &str, scope: Scope, unit: &str) {
            self.calls
                .borrow_mut()
                .push(format!("{verb} {} {unit}", calisto_core::scope_word(scope)));
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }

    impl UnitManager for FakeManager {
        fn graph(&self, scope: Scope) -> Result<UnitGraph, Reason> {
            Ok(self.graph_of(scope).clone())
        }
        fn own_units(&self) -> Vec<String> {
            Vec::new()
        }
        fn extra_protected(&self) -> Vec<String> {
            Vec::new()
        }
        fn disable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            self.record("disable", scope, unit);
            Ok(Vec::new())
        }
        fn enable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            self.record("enable", scope, unit);
            Ok(Vec::new())
        }
        fn mask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            self.record("mask", scope, unit);
            Ok(Vec::new())
        }
        fn unmask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            self.record("unmask", scope, unit);
            Ok(Vec::new())
        }
        fn reload(&self, scope: Scope) -> Result<(), Fail> {
            self.record("reload", scope, "");
            Ok(())
        }
        fn stop(&self, scope: Scope, unit: &str) -> Result<Stopped, Fail> {
            self.record("stop", scope, unit);
            Ok(Stopped::Done)
        }
        fn start(&self, scope: Scope, unit: &str) -> Result<(), Fail> {
            self.record("start", scope, unit);
            Ok(())
        }
        fn state(&self, scope: Scope, unit: &str) -> Result<UnitStateWire, Reason> {
            let node = self.graph_of(scope).get(unit).ok_or(Reason::Bus)?;
            let (mut enabled, mut active) = (node.enabled.clone(), node.active.clone());
            let word = calisto_core::scope_word(scope);
            for call in self.calls.borrow().iter() {
                let Some(rest) = call.strip_suffix(&format!(" {unit}")) else {
                    continue;
                };
                match rest.strip_suffix(&format!(" {word}")) {
                    Some("disable") => "disabled".clone_into(&mut enabled),
                    Some("mask") => "masked".clone_into(&mut enabled),
                    Some("stop") => "inactive".clone_into(&mut active),
                    _ => {}
                }
            }
            Ok(UnitStateWire { enabled, active })
        }
    }

    /// Scripted terminal: the answers it gives and everything it was told.
    struct TestTerm {
        said: Vec<String>,
        answer: bool,
        asked: usize,
        applied: usize,
    }

    impl TestTerm {
        fn new(answer: bool) -> TestTerm {
            TestTerm {
                said: Vec::new(),
                answer,
                asked: 0,
                applied: 0,
            }
        }
    }

    impl Terminal for TestTerm {
        fn say(&mut self, text: &str) {
            self.said.push(text.to_owned());
        }
        fn confirm(&mut self) -> bool {
            self.asked += 1;
            self.answer
        }
        fn apply(&mut self, _: bool, call: &dyn Fn() -> ActionResult) -> ActionResult {
            self.applied += 1;
            call()
        }
    }

    fn roots(tag: &str) -> Roots {
        let base: PathBuf =
            std::env::temp_dir().join(format!("calisto-cli-act-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let journal = base.join("state/journal");
        std::fs::create_dir_all(&journal).expect("journal dir");
        Roots {
            overrides: base.join("overrides"),
            installations: Vec::new(),
            journal,
            drift_state: base.join("state/drift.json"),
            scan: calisto_core::ScanRoots::default(),
            enabled: true,
        }
    }

    fn act(op: UnitOp, unit: &str, scope: Scope) -> ServiceAct {
        ServiceAct {
            op,
            unit: unit.to_owned(),
            scope,
            now: false,
            only: false,
            dry_run: false,
            yes: false,
        }
    }

    fn batch_and_plan(act: &ServiceAct, tag: &str) -> (Batch, ActionResult) {
        let manager = FakeManager::new();
        let roots = roots(tag);
        let store = Store {
            units: &manager,
            portal: None,
        };
        let dry = |a: &[Action]| run_actions(a, true, &roots, &store, NOW);
        let batch = build(act, &manager, &dry).expect("batch");
        let plan = dry(&batch.actions);
        (batch, plan)
    }

    #[test]
    fn avahi_disable_now_joins_its_socket_and_prints_the_board() {
        let mut ask = act(UnitOp::Disable, "avahi-daemon.service", Scope::System);
        ask.now = true;
        let (batch, plan) = batch_and_plan(&ask, "board");
        assert_eq!(batch.triggers, ["avahi-daemon.socket"]);
        assert_eq!(batch.actions.len(), 4);
        assert_eq!(
            plan_text(&ask, &batch, &plan),
            "\
avahi-daemon.service · Avahi mDNS/DNS-SD Stack · del sistema

Se desactiva:
  avahi-daemon.service  activada → desactivada
  avahi-daemon.socket   activada → desactivada   la vuelve a arrancar cuando alguien la usa
Se para ahora:
  avahi-daemon.service, avahi-daemon.socket
Nada más depende de ella."
        );
    }

    #[test]
    fn only_leaves_the_trigger_out_and_says_it_comes_back() {
        let mut ask = act(UnitOp::Disable, "avahi-daemon.service", Scope::System);
        ask.only = true;
        let (batch, plan) = batch_and_plan(&ask, "only");
        assert!(batch.triggers.is_empty());
        assert_eq!(batch.actions.len(), 1);
        let text = plan_text(&ask, &batch, &plan);
        assert!(
            text.contains("Ojo: avahi-daemon.socket la volverá a arrancar"),
            "{text}"
        );
        assert!(!text.contains("Se para ahora"), "{text}");
    }

    #[test]
    fn a_protected_unit_is_refused_with_the_board_words() {
        let ask = act(UnitOp::Stop, "dbus.socket", Scope::System);
        let (batch, plan) = batch_and_plan(&ask, "protected");
        assert_eq!(plan.status, ResultStatus::Refused);
        assert_eq!(plan.reason, Some(Reason::Protected));
        assert_eq!(
            result_text(&ask, &batch, &plan),
            "No: dbus.socket está protegida.\nLa necesitan NetworkManager.service, dbus-broker.service y wpa_supplicant.service; tocarla las dejaría sin lo que usan. Calisto no la toca."
        );
        assert_eq!(
            copy::protected_refusal(
                "avahi-daemon.service",
                &[
                    "dbus.socket".to_owned(),
                    "NetworkManager.service".to_owned()
                ]
            ),
            "No: avahi-daemon.service está protegida.\nLa necesitan dbus.socket y NetworkManager.service; tocarla las dejaría sin lo que usan. Calisto no la toca."
        );
    }

    #[test]
    fn no_agent_prints_the_commands_it_would_have_run() {
        let mut ask = act(UnitOp::Disable, "avahi-daemon.service", Scope::System);
        ask.now = true;
        let (batch, _) = batch_and_plan(&ask, "noagent");
        let result = ActionResult::failure(ResultStatus::NoAgent, Reason::Bus, false);
        assert_eq!(
            result_text(&ask, &batch, &result),
            format!(
                "{}\n{}\n{}",
                copy::NO_AGENT,
                copy::BY_HAND,
                "\
sudo systemctl disable avahi-daemon.service
sudo systemctl disable avahi-daemon.socket
sudo systemctl stop avahi-daemon.socket
sudo systemctl stop avahi-daemon.service"
            )
        );
        let user = Batch {
            actions: vec![
                Action::UnitStop {
                    scope: Scope::User,
                    unit: "wireplumber.service".to_owned(),
                },
                Action::UnitStop {
                    scope: Scope::User,
                    unit: "-x.service".to_owned(),
                },
            ],
            ..Batch::default()
        };
        assert_eq!(
            commands(&user),
            ["systemctl --user stop wireplumber.service"]
        );
    }

    #[test]
    fn dry_run_prints_the_plan_and_changes_nothing() {
        let manager = FakeManager::new();
        let roots = roots("dry");
        let store = Store {
            units: &manager,
            portal: None,
        };
        let mut ask = act(UnitOp::Mask, "avahi-daemon.service", Scope::System);
        ask.dry_run = true;
        let mut term = TestTerm::new(true);
        let code = execute(&ask, false, &roots, &store, NOW, &mut term);
        assert_eq!(code, 0);
        assert_eq!(term.asked + term.applied, 0);
        assert!(manager.calls().is_empty());
        assert_eq!(
            term.said.last().map(String::as_str),
            Some(copy::DRY_RUN_NOTE)
        );
        assert!(term.said[0].contains("Se enmascara:"), "{:?}", term.said);
    }

    #[test]
    fn only_an_s_applies_and_yes_skips_the_question() {
        let ask = act(UnitOp::Stop, "avahi-daemon.service", Scope::System);
        let manager = FakeManager::new();
        let roots = roots("confirm");
        let store = Store {
            units: &manager,
            portal: None,
        };
        let mut no = TestTerm::new(false);
        assert_eq!(execute(&ask, false, &roots, &store, NOW, &mut no), 1);
        assert_eq!((no.asked, no.applied), (1, 0));
        assert_eq!(
            no.said.last().map(String::as_str),
            Some(copy::NOT_CONFIRMED)
        );
        assert!(manager.calls().is_empty());

        let mut yes = ask.clone();
        yes.yes = true;
        let mut term = TestTerm::new(false);
        assert_eq!(execute(&yes, false, &roots, &store, NOW, &mut term), 0);
        assert_eq!((term.asked, term.applied), (0, 1));
        assert_eq!(
            term.said.last().map(String::as_str),
            Some("Hecho. Para deshacerlo: calisto undo j-000001")
        );
        assert!(
            manager
                .calls()
                .contains(&"stop system avahi-daemon.service".to_owned())
        );
    }

    #[test]
    fn json_prints_the_result_message_and_never_asks() {
        let manager = FakeManager::new();
        let roots = roots("json");
        let store = Store {
            units: &manager,
            portal: None,
        };
        let mut ask = act(UnitOp::Stop, "dbus.socket", Scope::System);
        ask.dry_run = true;
        let mut term = TestTerm::new(true);
        assert_eq!(execute(&ask, true, &roots, &store, NOW, &mut term), 1);
        assert_eq!(term.asked, 0);
        let line = &term.said[0];
        assert!(line.starts_with("{\"version\":"), "{line}");
        assert!(
            line.contains("\"status\":\"refused\"") && line.contains("\"reason\":\"protected\""),
            "{line}"
        );
    }

    #[test]
    fn exit_codes_follow_the_status() {
        assert_eq!(exit_of(ResultStatus::Applied), 0);
        assert_eq!(exit_of(ResultStatus::Already), 0);
        for status in [
            ResultStatus::Refused,
            ResultStatus::Denied,
            ResultStatus::NoAgent,
            ResultStatus::Failed,
        ] {
            assert_eq!(exit_of(status), 1);
        }
    }

    #[test]
    fn undo_needs_the_agent_only_for_system_units() {
        use calisto_proto::{ActionKind, JournalItem, JournalState, JournalSummary};
        let item = |key: &str, unit: &str| JournalItem {
            key: key.to_owned(),
            at: NOW.to_owned(),
            summary: vec![JournalSummary {
                kind: ActionKind::UnitStop,
                app: None,
                unit: Some(unit.to_owned()),
            }],
            state: JournalState::Applied,
            undoable: true,
        };
        let items = [
            item("j-000001", "user:a.service"),
            item("j-000002", "system:b.service"),
        ];
        assert!(!touches_system(&items, &["j-000001".to_owned()]));
        assert!(touches_system(&items, &["j-000002".to_owned()]));
        assert!(!touches_system(&items, &[]));
    }

    #[test]
    fn the_kill_switch_refuses_without_a_single_call() {
        let dir = std::env::temp_dir().join(format!("calisto-cli-kill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let switch = dir.join("disabled");
        std::fs::write(&switch, "").expect("switch");
        let roots = gated(roots("kill"), &switch);
        assert!(!roots.enabled);
        let manager = FakeManager::new();
        let store = Store {
            units: &manager,
            portal: None,
        };
        let mut term = TestTerm::new(true);
        let mut ask = act(UnitOp::Disable, "avahi-daemon.service", Scope::System);
        ask.yes = true;
        let code = execute(&ask, false, &roots, &store, NOW, &mut term);
        assert_eq!(code, EXIT_ERROR);
        assert!(manager.calls().is_empty());
        assert_eq!(term.applied, 0);
        assert!(gated(self::roots("kill-off"), &dir.join("absent")).enabled);
        // A path that cannot be read as missing keeps actions off.
        assert!(!gated(self::roots("kill-unreadable"), &switch.join("below")).enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_partial_failure_says_what_stays_and_how_to_undo() {
        let ask = act(UnitOp::Disable, "avahi-daemon.service", Scope::System);
        let (batch, _) = batch_and_plan(&ask, "partial");
        for status in [
            ResultStatus::Failed,
            ResultStatus::Denied,
            ResultStatus::NoAgent,
        ] {
            let mut result = ActionResult::failure(status, Reason::Bus, false);
            result.undo_id = Some("j-000007".to_owned());
            let text = result_text(&ask, &batch, &result);
            assert!(text.contains("calisto undo j-000007"), "{status:?}: {text}");
            assert!(text.contains("parte del cambio"));
            result.undo_id = None;
            assert!(!result_text(&ask, &batch, &result).contains("calisto undo"));
        }
    }
}
