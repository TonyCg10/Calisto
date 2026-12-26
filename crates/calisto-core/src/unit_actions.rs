//! Unit actions of protocol v5: plan, apply and undo disable, mask and stop of a systemd unit behind the journal.

use std::collections::{BTreeMap, BTreeSet};

use calisto_proto::{
    Action, ActionResult, Effect, Reason, ResultStatus, Scope, UnitOp, UnitStateWire, Warning,
    valid_unit_name,
};
use serde::{Deserialize, Serialize};

use crate::actions::{Fail, JEffect, PortalStore, Roots, Side, failed, refused};
use crate::journal::{self, Record};
use crate::unit_graph::{UnitGraph, UnitNode, UnitOpKind, protected_by, reach};

/// Symlink changes kept per effect.
const MAX_LINKS: usize = 64;
/// Units in each list of a unit effect.
const MAX_LISTED: usize = 32;
const MAX_STATE_WORD: usize = 32;
const MAX_PATH_BYTES: usize = 4096;
/// Kinds the effect lists name; targets, slices and mounts are left out.
const KINDS: [&str; 4] = [".service", ".socket", ".timer", ".path"];

/// A symlink systemd made or removed, as `[type, path, destination]` of its change list.
/// A removed link's `dest` may be empty when the manager did not read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkChange {
    pub kind: String,
    pub path: String,
    pub dest: String,
}

/// What a stop did when it returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    Done,
    /// The job did not end in time; the unit is still going down.
    StillStopping,
}

/// What `calisto-session` and `calisto` call on systemd; core takes no D-Bus dependency.
pub trait UnitManager {
    /// A snapshot of the scope's units, read now.
    ///
    /// # Errors
    /// The manager cannot be read.
    fn graph(&self, scope: Scope) -> Result<UnitGraph, Reason>;
    /// `<scope>:<unit>` keys of the unit that owns the requester and of its ancestors, and Calisto's own.
    fn own_units(&self) -> Vec<String>;
    /// Names the configuration adds to the protected list.
    fn extra_protected(&self) -> Vec<String>;
    /// # Errors
    /// The call failed; the status says how (`denied`, `no_agent`, `failed`).
    fn disable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail>;
    /// # Errors
    /// As [`UnitManager::disable`].
    fn enable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail>;
    /// # Errors
    /// As [`UnitManager::disable`].
    fn mask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail>;
    /// # Errors
    /// As [`UnitManager::disable`].
    fn unmask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail>;
    /// # Errors
    /// As [`UnitManager::disable`].
    fn reload(&self, scope: Scope) -> Result<(), Fail>;
    /// # Errors
    /// As [`UnitManager::disable`].
    fn stop(&self, scope: Scope, unit: &str) -> Result<Stopped, Fail>;
    /// # Errors
    /// As [`UnitManager::disable`].
    fn start(&self, scope: Scope, unit: &str) -> Result<(), Fail>;
    /// # Errors
    /// The unit cannot be read.
    fn state(&self, scope: Scope, unit: &str) -> Result<UnitStateWire, Reason>;
}

fn is_active(word: &str) -> bool {
    matches!(word, "active" | "reloading" | "activating")
}

/// Two `active` words that mean the same for an undo: any running state is the same.
fn same_active(a: &str, b: &str) -> bool {
    a == b || (is_active(a) && is_active(b))
}

fn is_file(op: UnitOp) -> bool {
    op != UnitOp::Stop
}

fn canonical(graph: &UnitGraph, name: &str) -> String {
    graph
        .get(name)
        .and_then(|node| node.names.first())
        .map_or_else(|| name.to_owned(), Clone::clone)
}

// ---------------------------------------------------------------- planning

enum Refusal {
    Fail(Fail),
    Protected(Vec<String>),
}

impl From<Fail> for Refusal {
    fn from(fail: Fail) -> Self {
        Refusal::Fail(fail)
    }
}

impl Refusal {
    fn into_result(self, dry_run: bool) -> ActionResult {
        match self {
            Refusal::Fail((status, reason)) => ActionResult::failure(status, reason, dry_run),
            Refusal::Protected(by) => ActionResult {
                protected_by: by,
                ..ActionResult::failure(ResultStatus::Refused, Reason::Protected, dry_run)
            },
        }
    }
}

struct Plan {
    effects: Vec<JEffect>,
    /// What a client sees, one per effect, with the lists the graph gives.
    wire: Vec<Effect>,
}

struct Wanted {
    scope: Scope,
    unit: String,
    ops: Vec<UnitOp>,
}

enum Fit {
    Change,
    Nothing,
    Never,
}

/// Which states allow each action (spec 6). A unit already where the action leads is `Nothing`.
fn fit(op: UnitOp, node: &UnitNode) -> Fit {
    match op {
        UnitOp::Disable => match node.enabled.as_str() {
            "enabled" | "enabled-runtime" | "indirect" => Fit::Change,
            "disabled" => Fit::Nothing,
            _ => Fit::Never,
        },
        UnitOp::Mask => match node.enabled.as_str() {
            "enabled" | "enabled-runtime" | "indirect" | "static" | "disabled" => Fit::Change,
            "masked" | "masked-runtime" => Fit::Nothing,
            _ => Fit::Never,
        },
        UnitOp::Stop => match node.active.as_str() {
            word if is_active(word) || word == "deactivating" => Fit::Change,
            "inactive" | "failed" => Fit::Nothing,
            _ => Fit::Never,
        },
    }
}

fn to_kind(op: UnitOp) -> UnitOpKind {
    match op {
        UnitOp::Disable => UnitOpKind::Disable,
        UnitOp::Mask => UnitOpKind::Mask,
        UnitOp::Stop => UnitOpKind::Stop,
    }
}

/// One want per unit, by its real name, so an alias and the name are one change.
fn merge_wanted(
    asked: &[(Scope, &str, UnitOp)],
    graphs: &BTreeMap<Scope, UnitGraph>,
) -> Result<Vec<Wanted>, Refusal> {
    let mut wanted: Vec<Wanted> = Vec::new();
    for (scope, unit, op) in asked {
        let Some(graph) = graphs.get(scope) else {
            continue;
        };
        let name = canonical(graph, unit);
        let at = wanted
            .iter()
            .position(|w| w.scope == *scope && w.unit == name);
        let at = at.unwrap_or_else(|| {
            wanted.push(Wanted {
                scope: *scope,
                unit: name,
                ops: Vec::new(),
            });
            wanted.len() - 1
        });
        let Some(entry) = wanted.get_mut(at) else {
            continue;
        };
        let clash = entry.ops.contains(op)
            || (is_file(*op) && entry.ops.iter().any(|other| is_file(*other)));
        if clash {
            return Err(refused(Reason::InvalidTarget).into());
        }
        entry.ops.push(*op);
    }
    Ok(wanted)
}

/// Plans the batch against the managers as they are now.
fn plan(actions: &[Action], units: &dyn UnitManager) -> Result<Plan, Refusal> {
    let mut asked: Vec<(Scope, &str, UnitOp)> = Vec::new();
    for action in actions {
        asked.push(match action {
            Action::UnitDisable { scope, unit } => (*scope, unit.as_str(), UnitOp::Disable),
            Action::UnitMask { scope, unit } => (*scope, unit.as_str(), UnitOp::Mask),
            Action::UnitStop { scope, unit } => (*scope, unit.as_str(), UnitOp::Stop),
            _ => return Err(refused(Reason::InvalidTarget).into()),
        });
    }
    let mut graphs: BTreeMap<Scope, UnitGraph> = BTreeMap::new();
    for (scope, _, _) in &asked {
        if !graphs.contains_key(scope) {
            let graph = units.graph(*scope).map_err(failed)?;
            graphs.insert(*scope, graph);
        }
    }
    let (extra, own) = (units.extra_protected(), units.own_units());
    let mut hits = BTreeSet::new();
    for (scope, unit, op) in &asked {
        let Some(graph) = graphs.get(scope) else {
            continue;
        };
        match protected_by(graph, *scope, unit, to_kind(*op), &extra, &own) {
            Ok(by) => hits.extend(by),
            Err(_) => return Err(refused(Reason::TooLarge).into()),
        }
    }
    if !hits.is_empty() {
        return Err(Refusal::Protected(hits.into_iter().collect()));
    }

    // One want per unit, by its real name, so an alias and the name are one change.
    let mut wanted = merge_wanted(&asked, &graphs)?;

    let mut effects = Vec::new();
    for want in &mut wanted {
        let Some(node) = graphs.get(&want.scope).and_then(|g| g.get(&want.unit)) else {
            return Err(refused(Reason::InvalidTarget).into());
        };
        // Files first, then the stop.
        want.ops.sort_by_key(|op| u8::from(!is_file(*op)));
        let mut ops = Vec::new();
        for op in &want.ops {
            match fit(*op, node) {
                Fit::Change => ops.push(*op),
                Fit::Nothing => {}
                Fit::Never => return Err(refused(Reason::InvalidTarget).into()),
            }
        }
        if ops.is_empty() {
            continue;
        }
        let before = UnitStateWire {
            enabled: node.enabled.clone(),
            active: node.active.clone(),
        };
        let mut after = before.clone();
        for op in &ops {
            match op {
                UnitOp::Disable => "disabled".clone_into(&mut after.enabled),
                UnitOp::Mask => "masked".clone_into(&mut after.enabled),
                UnitOp::Stop => "inactive".clone_into(&mut after.active),
            }
        }
        effects.push(JEffect::Unit {
            scope: want.scope,
            unit: want.unit.clone(),
            ops,
            before,
            after,
            links: Vec::new(),
            reversed: false,
            stop_rank: 0,
        });
    }
    rank_stops(&mut effects, &graphs);
    let wire = effects
        .iter()
        .filter_map(|effect| {
            let JEffect::Unit { scope, .. } = effect else {
                return None;
            };
            let graph = graphs.get(scope)?;
            let batch = asked
                .iter()
                .filter(|(s, _, _)| s == scope)
                .map(|(_, unit, _)| canonical(graph, unit))
                .collect();
            wire_effect(graph, effect, &batch)
        })
        .collect();
    Ok(Plan { effects, wire })
}

/// Numbers the stops so that a unit that triggers another one of the batch stops first (a socket
/// before its service, so it cannot start the service again in between).
fn rank_stops(effects: &mut [JEffect], graphs: &BTreeMap<Scope, UnitGraph>) {
    let stoppers: Vec<usize> = effects
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e, JEffect::Unit { ops, .. } if ops.contains(&UnitOp::Stop)))
        .map(|(i, _)| i)
        .collect();
    let triggers = |first: usize, second: usize| -> bool {
        let (
            Some(JEffect::Unit {
                scope: s1, unit: a, ..
            }),
            Some(JEffect::Unit {
                scope: s2, unit: b, ..
            }),
        ) = (effects.get(first), effects.get(second))
        else {
            return false;
        };
        let Some(graph) = graphs.get(s1).filter(|_| s1 == s2) else {
            return false;
        };
        let points_at = |list: &[String], name: &str| {
            list.iter()
                .any(|n| canonical(graph, n) == canonical(graph, name))
        };
        graph.get(a).is_some_and(|n| points_at(&n.triggers, b))
            || graph.get(b).is_some_and(|n| points_at(&n.triggered_by, a))
    };
    let mut left = stoppers;
    let mut order = Vec::new();
    while !left.is_empty() {
        // A cycle falls back to the batch order.
        let at = left
            .iter()
            .position(|&b| !left.iter().any(|&a| a != b && triggers(a, b)))
            .unwrap_or(0);
        order.push(left.remove(at));
    }
    for (rank, index) in order.into_iter().enumerate() {
        if let Some(JEffect::Unit { stop_rank, .. }) = effects.get_mut(index) {
            *stop_rank = u32::try_from(rank).unwrap_or(u32::MAX);
        }
    }
}

fn capped(list: BTreeSet<String>) -> (Vec<String>, u32) {
    let more = u32::try_from(list.len().saturating_sub(MAX_LISTED)).unwrap_or(u32::MAX);
    (list.into_iter().take(MAX_LISTED).collect(), more)
}

/// The effect with the lists of spec 6, from the graph the plan used. `batch` holds the real names
/// of the units the batch names, which no list repeats.
fn wire_effect(graph: &UnitGraph, effect: &JEffect, batch: &BTreeSet<String>) -> Option<Effect> {
    let JEffect::Unit {
        scope,
        unit,
        ops,
        before,
        after,
        ..
    } = effect
    else {
        return None;
    };
    let outside = |names: Vec<String>| -> (Vec<String>, u32) {
        capped(
            names
                .into_iter()
                .filter(|name| KINDS.iter().any(|kind| name.ends_with(kind)))
                .map(|name| canonical(graph, &name))
                .filter(|name| name != unit.as_str() && !batch.contains(name))
                .collect(),
        )
    };
    let reached = |op| reach(graph, unit, op).unwrap_or_default();
    let node = graph.get(unit);
    let (stops_with, stops_with_more) = outside(if ops.contains(&UnitOp::Stop) {
        reached(UnitOpKind::Stop)
    } else {
        Vec::new()
    });
    let (cannot_start, cannot_start_more) = outside(if ops.contains(&UnitOp::Mask) {
        reached(UnitOpKind::Mask)
    } else {
        Vec::new()
    });
    let (wanted_by, wanted_by_more) = outside(
        if ops.iter().any(|op| is_file(*op)) {
            node.map(|n| n.wanted_by.clone())
        } else {
            None
        }
        .unwrap_or_default(),
    );
    let (triggered_by, triggered_by_more) =
        outside(node.map(|n| n.triggered_by.clone()).unwrap_or_default());
    Some(Effect::Unit {
        scope: *scope,
        unit: unit.clone(),
        ops: ops.clone(),
        before: before.clone(),
        after: after.clone(),
        stops_with,
        stops_with_more,
        cannot_start,
        cannot_start_more,
        wanted_by,
        wanted_by_more,
        triggered_by,
        triggered_by_more,
    })
}

/// A unit effect without the graph's lists.
pub(crate) fn bare_wire(
    scope: Scope,
    unit: String,
    ops: Vec<UnitOp>,
    before: UnitStateWire,
    after: UnitStateWire,
) -> Effect {
    Effect::Unit {
        scope,
        unit,
        ops,
        before,
        after,
        stops_with: Vec::new(),
        stops_with_more: 0,
        cannot_start: Vec::new(),
        cannot_start_more: 0,
        wanted_by: Vec::new(),
        wanted_by_more: 0,
        triggered_by: Vec::new(),
        triggered_by_more: 0,
    }
}

/// The planned effect's lists with what actually happened.
fn wire_of(effect: &JEffect, planned: &[Effect]) -> Effect {
    let JEffect::Unit {
        scope,
        unit,
        ops,
        before,
        after,
        ..
    } = effect
    else {
        return bare_wire(Scope::System, String::new(), Vec::new(), blank(), blank());
    };
    let mut wire = planned
        .iter()
        .find(|w| matches!(w, Effect::Unit { scope: s, unit: u, .. } if s == scope && u == unit))
        .cloned()
        .unwrap_or_else(|| {
            bare_wire(
                *scope,
                unit.clone(),
                Vec::new(),
                before.clone(),
                after.clone(),
            )
        });
    if let Effect::Unit {
        ops: o,
        before: b,
        after: a,
        ..
    } = &mut wire
    {
        o.clone_from(ops);
        b.clone_from(before);
        a.clone_from(after);
    }
    wire
}

fn blank() -> UnitStateWire {
    UnitStateWire {
        enabled: String::new(),
        active: String::new(),
    }
}

/// A record read back from disk is not trusted: names and words must be ones the service would write.
pub(crate) fn is_sane(effect: &JEffect) -> bool {
    let JEffect::Unit {
        unit,
        ops,
        before,
        after,
        links,
        ..
    } = effect
    else {
        return false;
    };
    let word = |w: &str| {
        w.len() <= MAX_STATE_WORD && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let text = |t: &str| t.len() <= MAX_PATH_BYTES && !t.chars().any(char::is_control);
    let distinct = ops.iter().enumerate().all(|(i, op)| !ops[..i].contains(op));
    valid_unit_name(unit)
        && !ops.is_empty()
        && distinct
        && ops.iter().filter(|op| is_file(**op)).count() <= 1
        && [before, after]
            .iter()
            .all(|s| word(&s.enabled) && word(&s.active))
        && links.len() <= MAX_LINKS
        && links
            .iter()
            .all(|l| l.kind.len() <= 16 && text(&l.kind) && text(&l.path) && text(&l.dest))
}

// ---------------------------------------------------------------- standing

/// Does the unit's `active` word match `want` for an undo? A stopped unit is `inactive` or `failed`
/// alike; a unit that was going down when it was read has ended since, whichever side recorded it.
fn active_is(live: &str, want: &str) -> bool {
    match want {
        "deactivating" => matches!(live, "deactivating" | "inactive" | "failed"),
        "inactive" | "failed" => matches!(live, "inactive" | "failed"),
        _ => same_active(live, want),
    }
}

/// Does the unit hold, for this op, what `want` says? A file op counts `enabled`, a stop `active`.
fn op_at(op: UnitOp, live: &UnitStateWire, want: &UnitStateWire) -> bool {
    if is_file(op) {
        live.enabled == want.enabled
    } else {
        active_is(&live.active, &want.active)
    }
}

/// Does the unit hold what this effect has on `side`? Only what the effect's ops changed counts.
pub(crate) fn at_side(
    units: &dyn UnitManager,
    effect: &JEffect,
    side: Side,
) -> Result<bool, Reason> {
    let JEffect::Unit {
        scope,
        unit,
        ops,
        before,
        after,
        ..
    } = effect
    else {
        return Err(Reason::InvalidTarget);
    };
    let live = units.state(*scope, unit)?;
    let want = side.pick(before, after);
    Ok(ops.iter().all(|op| op_at(*op, &live, want)))
}

enum Standing {
    /// The ops that still hold what the record wrote; the others are back where they were.
    Held(Vec<UnitOp>),
    Done,
    Changed,
}

/// Judges each op of the effect alone: one that is still at `after` is undone, one already at
/// `before` is done, and any other makes the effect `Changed`.
fn standing(units: &dyn UnitManager, effect: &JEffect) -> Result<Standing, Reason> {
    let JEffect::Unit {
        scope,
        unit,
        ops,
        before,
        after,
        ..
    } = effect
    else {
        return Err(Reason::InvalidTarget);
    };
    let live = units.state(*scope, unit)?;
    let mut held = Vec::new();
    for op in ops {
        if op_at(*op, &live, after) {
            held.push(*op);
        } else if !op_at(*op, &live, before) {
            return Ok(Standing::Changed);
        }
    }
    Ok(if held.is_empty() {
        Standing::Done
    } else {
        Standing::Held(held)
    })
}

// ---------------------------------------------------------------- execution

#[derive(Clone, Copy)]
enum Step {
    Op(usize, UnitOp),
    Reload(Scope),
}

/// The calls of a set of effects: file calls in list order, one reload per scope that had some, then
/// the stops or, for an undo, the starts, both with triggers first. A reversed effect
/// starts only a unit that was running.
fn steps_for(effects: &[JEffect]) -> Vec<Step> {
    let mut calls = Vec::new();
    let mut scopes: Vec<Scope> = Vec::new();
    let mut stops: Vec<(u32, usize)> = Vec::new();
    let mut starts: Vec<(u32, usize)> = Vec::new();
    for (i, effect) in effects.iter().enumerate() {
        let JEffect::Unit {
            scope,
            ops,
            reversed,
            after,
            stop_rank,
            ..
        } = effect
        else {
            continue;
        };
        for op in ops.iter().filter(|op| is_file(**op)) {
            calls.push(Step::Op(i, *op));
            if !scopes.contains(scope) {
                scopes.push(*scope);
            }
        }
        if ops.contains(&UnitOp::Stop) {
            if !*reversed {
                stops.push((*stop_rank, i));
            } else if is_active(&after.active) {
                starts.push((*stop_rank, i));
            }
        }
    }
    calls.extend(scopes.into_iter().map(Step::Reload));
    stops.sort_unstable();
    starts.sort_unstable();
    calls.extend(
        stops
            .into_iter()
            .chain(starts)
            .map(|(_, i)| Step::Op(i, UnitOp::Stop)),
    );
    calls
}

/// What the calls of a run did to one effect.
#[derive(Clone, Default)]
struct Done {
    ops: Vec<UnitOp>,
    links: Vec<LinkChange>,
    stopping: bool,
}

struct Exec {
    done: Vec<Done>,
    error: Option<Fail>,
    /// The call that failed; it may have taken place anyway.
    failed_at: Option<(usize, UnitOp)>,
}

fn execute(units: &dyn UnitManager, effects: &[JEffect], stop_on_error: bool) -> Exec {
    let mut exec = Exec {
        done: vec![Done::default(); effects.len()],
        error: None,
        failed_at: None,
    };
    for step in steps_for(effects) {
        let result = match step {
            Step::Reload(scope) => units.reload(scope),
            Step::Op(i, op) => run_op(units, effects, i, op, &mut exec),
        };
        if let Err(fail) = result {
            exec.error.get_or_insert(fail);
            if let Step::Op(i, op) = step {
                exec.failed_at.get_or_insert((i, op));
            }
            if stop_on_error {
                break;
            }
        }
    }
    exec
}

fn run_op(
    units: &dyn UnitManager,
    effects: &[JEffect],
    i: usize,
    op: UnitOp,
    exec: &mut Exec,
) -> Result<(), Fail> {
    let (
        Some(JEffect::Unit {
            scope,
            unit,
            reversed,
            ..
        }),
        Some(done),
    ) = (effects.get(i), exec.done.get_mut(i))
    else {
        return Err(refused(Reason::InvalidTarget));
    };
    let (scope, unit) = (*scope, unit.as_str());
    let links = match (op, *reversed) {
        (UnitOp::Disable, false) => units.disable(scope, unit)?,
        (UnitOp::Disable, true) => units.enable(scope, unit)?,
        (UnitOp::Mask, false) => units.mask(scope, unit)?,
        (UnitOp::Mask, true) => units.unmask(scope, unit)?,
        (UnitOp::Stop, false) => {
            done.stopping = units.stop(scope, unit)? == Stopped::StillStopping;
            Vec::new()
        }
        (UnitOp::Stop, true) => {
            units.start(scope, unit)?;
            Vec::new()
        }
    };
    done.ops.push(op);
    if is_file(op) {
        done.links = links.into_iter().take(MAX_LINKS).collect();
    }
    Ok(())
}

/// The state words an effect has when only `ops` took place.
fn state_after(before: &UnitStateWire, after: &UnitStateWire, ops: &[UnitOp]) -> UnitStateWire {
    UnitStateWire {
        enabled: if ops.iter().any(|op| is_file(*op)) {
            after.enabled.clone()
        } else {
            before.enabled.clone()
        },
        active: if ops.contains(&UnitOp::Stop) {
            after.active.clone()
        } else {
            before.active.clone()
        },
    }
}

/// Did this op change what the unit was before the effect?
fn changed(op: UnitOp, live: &UnitStateWire, before: &UnitStateWire) -> bool {
    if is_file(op) {
        live.enabled != before.enabled
    } else {
        !same_active(&live.active, &before.active)
    }
}

/// The effect with only `ops`, which are what took place.
fn partial(effect: &JEffect, ops: Vec<UnitOp>, links: &[LinkChange]) -> JEffect {
    let JEffect::Unit {
        scope,
        unit,
        before,
        after,
        reversed,
        stop_rank,
        ..
    } = effect
    else {
        return effect.clone();
    };
    JEffect::Unit {
        scope: *scope,
        unit: unit.clone(),
        after: state_after(before, after, &ops),
        links: if ops.iter().any(|op| is_file(*op)) {
            links.to_vec()
        } else {
            Vec::new()
        },
        ops,
        before: before.clone(),
        reversed: *reversed,
        stop_rank: *stop_rank,
    }
}

/// The effects, cut to the ops that took place. The call that failed counts when the unit shows it
/// changed (a timeout can come after the change), or when the unit cannot be read.
fn took_effects(units: &dyn UnitManager, effects: &[JEffect], exec: &Exec) -> Vec<JEffect> {
    let mut out = Vec::new();
    for (i, effect) in effects.iter().enumerate() {
        let JEffect::Unit {
            scope,
            unit,
            ops,
            before,
            ..
        } = effect
        else {
            continue;
        };
        let maybe = exec.failed_at.filter(|(at, _)| *at == i).map(|(_, op)| op);
        let Some(had) = exec.done.get(i) else {
            continue;
        };
        let done: Vec<UnitOp> = ops
            .iter()
            .copied()
            .filter(|op| {
                had.ops.contains(op)
                    || (Some(*op) == maybe
                        && units
                            .state(*scope, unit)
                            .map_or(true, |live| changed(*op, &live, before)))
            })
            .collect();
        if !done.is_empty() {
            out.push(partial(effect, done, &had.links));
        }
    }
    out
}

/// What of `effects` the units still show: the ops whose change is still there, with the state read now.
fn still_held(units: &dyn UnitManager, effects: &[JEffect]) -> Vec<JEffect> {
    let mut out = Vec::new();
    for effect in effects {
        let JEffect::Unit {
            scope,
            unit,
            ops,
            before,
            links,
            ..
        } = effect
        else {
            continue;
        };
        let Ok(live) = units.state(*scope, unit) else {
            // Unreadable: the record keeps its claim, and an undo checks it again.
            out.push(effect.clone());
            continue;
        };
        let kept: Vec<UnitOp> = ops
            .iter()
            .copied()
            .filter(|op| changed(*op, &live, before))
            .collect();
        if kept.is_empty() {
            continue;
        }
        let mut held = partial(effect, kept.clone(), links);
        if let JEffect::Unit { after, .. } = &mut held {
            *after = state_after(before, &live, &kept);
        }
        out.push(held);
    }
    out
}

struct Outcome {
    error: Option<Fail>,
    /// What took place, as the units show it now; all of the effects when there was no error.
    effects: Vec<JEffect>,
    stopping: bool,
}

/// Makes the calls of `effects`. On an error the calls that took place are run the other way, and
/// the outcome holds what still holds afterwards.
fn drive(units: &dyn UnitManager, effects: &[JEffect]) -> Outcome {
    let exec = execute(units, effects, true);
    if exec.error.is_none() {
        let settled = effects
            .iter()
            .zip(&exec.done)
            .map(|(effect, had)| {
                let mut done = effect.clone();
                if let JEffect::Unit {
                    scope,
                    unit,
                    after,
                    links,
                    ..
                } = &mut done
                {
                    if let Ok(live) = units.state(*scope, unit) {
                        *after = live;
                    }
                    links.clone_from(&had.links);
                }
                done
            })
            .collect();
        return Outcome {
            error: None,
            effects: settled,
            stopping: exec.done.iter().any(|d| d.stopping),
        };
    }
    // A call that timed out or met a bus error may land later: it stays claimed in the record,
    // is not reverted, and an undo that finds the unit unchanged counts it as done.
    let may_land = exec
        .error
        .filter(|fail| *fail == failed(Reason::Bus))
        .and(exec.failed_at);
    let mut took = took_effects(units, effects, &exec);
    if let Some((i, op)) = may_land {
        took = without_op(took, effects.get(i), op);
    }
    let back: Vec<JEffect> = took.iter().rev().map(JEffect::swapped).collect();
    // Every inverse is tried, so as much as possible goes back.
    let _ = execute(units, &back, false);
    let mut held = still_held(units, &took);
    if let Some((i, op)) = may_land {
        claim_op(&mut held, effects, i, op);
    }
    Outcome {
        error: exec.error,
        effects: held,
        stopping: false,
    }
}

fn same_unit(a: &JEffect, b: &JEffect) -> bool {
    matches!((a, b), (
        JEffect::Unit { scope: sa, unit: ua, .. },
        JEffect::Unit { scope: sb, unit: ub, .. },
    ) if sa == sb && ua == ub)
}

/// `took` with `op` of `planned` taken out of it.
fn without_op(took: Vec<JEffect>, planned: Option<&JEffect>, op: UnitOp) -> Vec<JEffect> {
    let Some(planned) = planned else {
        return took;
    };
    took.into_iter()
        .filter_map(|effect| {
            if !same_unit(&effect, planned) {
                return Some(effect);
            }
            let JEffect::Unit { ops, links, .. } = &effect else {
                return Some(effect);
            };
            let rest: Vec<UnitOp> = ops.iter().copied().filter(|o| *o != op).collect();
            (!rest.is_empty()).then(|| partial(&effect, rest, links))
        })
        .collect()
}

/// Adds the planned `op` of `effects[i]` to the held effects, with the planned state for it, and
/// keeps them in the order of the plan.
fn claim_op(held: &mut Vec<JEffect>, effects: &[JEffect], i: usize, op: UnitOp) {
    let Some(planned) = effects.get(i) else {
        return;
    };
    let JEffect::Unit {
        ops: planned_ops,
        after: planned_after,
        ..
    } = planned
    else {
        return;
    };
    if let Some(JEffect::Unit { ops, after, .. }) = held.iter_mut().find(|e| same_unit(e, planned))
    {
        if !ops.contains(&op) {
            ops.push(op);
            ops.sort_by_key(|o| planned_ops.iter().position(|p| p == o));
        }
        if is_file(op) {
            after.enabled.clone_from(&planned_after.enabled);
        } else {
            after.active.clone_from(&planned_after.active);
        }
    } else {
        held.push(partial(planned, vec![op], &[]));
    }
    held.sort_by_key(|e| effects.iter().position(|p| same_unit(p, e)));
}

/// Runs the record's effects and settles the record: with what took place, or removed when nothing did.
fn carry_out(roots: &Roots, units: &dyn UnitManager, record: &mut Record) -> Outcome {
    let outcome = drive(units, &record.effects);
    record.effects.clone_from(&outcome.effects);
    if outcome.error.is_none() || !outcome.effects.is_empty() {
        // A record that cannot be rewritten keeps its first claim: the effects planned.
        let _ = journal::rewrite(roots, record);
    } else {
        journal::discard(roots, &record.id);
    }
    outcome
}

fn already(dry_run: bool) -> ActionResult {
    ActionResult {
        status: ResultStatus::Already,
        dry_run,
        undo_id: None,
        reason: None,
        warnings: Vec::new(),
        effects: Vec::new(),
        protected_by: Vec::new(),
        job: None,
    }
}

/// The result of a run or an undo that made calls. A failure that left effects holds, still names
/// the record so `calisto undo` can finish the job.
fn conclude(
    record: &Record,
    outcome: &Outcome,
    planned: &[Effect],
    mut warnings: Vec<Warning>,
) -> ActionResult {
    let effects = record.effects.iter().map(|e| wire_of(e, planned)).collect();
    match &outcome.error {
        None => {
            if outcome.stopping {
                warnings.push(Warning::Stopping);
            }
            ActionResult {
                status: ResultStatus::Applied,
                dry_run: false,
                undo_id: Some(record.id.clone()),
                reason: None,
                warnings,
                effects,
                protected_by: Vec::new(),
                job: None,
            }
        }
        Some((status, reason)) => ActionResult {
            status: *status,
            dry_run: false,
            undo_id: (!record.effects.is_empty()).then(|| record.id.clone()),
            reason: Some(*reason),
            warnings: Vec::new(),
            effects,
            protected_by: Vec::new(),
            job: None,
        },
    }
}

/// Validated unit actions: the dry run reports the plan; an apply takes the journal, plans again from
/// the live state, writes the record, makes the calls and settles the record with what happened.
pub(crate) fn run(
    actions: &[Action],
    dry_run: bool,
    roots: &Roots,
    portal: &dyn PortalStore,
    now: &str,
) -> ActionResult {
    let Some(units) = portal.units() else {
        return ActionResult::failure(ResultStatus::Refused, Reason::InvalidTarget, dry_run);
    };
    let first = match plan(actions, units) {
        Ok(plan) => plan,
        Err(refusal) => return refusal.into_result(dry_run),
    };
    if first.effects.is_empty() {
        return already(dry_run);
    }
    let probe = Record::new(now, None, actions.to_vec(), first.effects.clone());
    if let Err((status, reason)) = journal::check_size(&probe) {
        return ActionResult::failure(status, reason, dry_run);
    }
    if dry_run {
        return ActionResult {
            status: ResultStatus::Applied,
            dry_run: true,
            undo_id: None,
            reason: None,
            warnings: Vec::new(),
            effects: first.wire,
            protected_by: Vec::new(),
            job: None,
        };
    }
    // The batch is planned again under the lock: a unit may have changed since the dry run.
    let _held = match journal::lock(roots) {
        Ok(file) => file,
        Err((status, reason)) => return ActionResult::failure(status, reason, false),
    };
    let Plan { effects, wire } = match plan(actions, units) {
        Ok(plan) if plan.effects.is_empty() => return already(false),
        Ok(plan) => plan,
        Err(refusal) => return refusal.into_result(false),
    };
    let mut record = Record::new(now, None, actions.to_vec(), effects);
    if let Err((status, reason)) = journal::check_size(&record) {
        return ActionResult::failure(status, reason, false);
    }
    if let Err((status, reason)) = journal::begin(roots, &mut record) {
        return ActionResult::failure(status, reason, false);
    }
    let outcome = carry_out(roots, units, &mut record);
    journal::prune(roots);
    conclude(&record, &outcome, &wire, Vec::new())
}

// ---------------------------------------------------------------- undo

/// Did `enable` recreate other links than the ones the disable removed?
fn links_differ(removed: &[LinkChange], made: &[LinkChange]) -> bool {
    let by_path = |links: &[LinkChange], kind: &str| -> BTreeMap<String, String> {
        links
            .iter()
            .filter(|l| l.kind == kind)
            .map(|l| (l.path.clone(), l.dest.clone()))
            .collect()
    };
    let (removed, made) = (by_path(removed, "unlink"), by_path(made, "symlink"));
    // No recorded links (a disable claimed after a timeout): nothing to compare against.
    if removed.is_empty() {
        return false;
    }
    removed.len() != made.len()
        || removed.iter().any(|(path, dest)| {
            made.get(path)
                .is_none_or(|d| !dest.is_empty() && !d.is_empty() && d != dest)
        })
}

/// The links of the effects that disabled a unit (`reversed` false) or enabled it again (true), by
/// scope. An undo record's own effects run the other way and say nothing about the original side.
fn disable_links(effects: &[JEffect], scope: Scope, reversed: bool) -> Vec<LinkChange> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            JEffect::Unit {
                scope: s,
                ops,
                links,
                reversed: r,
                ..
            } if *s == scope && *r == reversed && ops.contains(&UnitOp::Disable) => {
                Some(links.iter().cloned())
            }
            _ => None,
        })
        .flatten()
        .collect()
}

/// Did the enables recreate other links than the disables removed? Judged over the whole record per
/// scope: `Also=` moves links from one unit's list to another's.
fn install_differs(originals: &[JEffect], redone: &[JEffect]) -> bool {
    [Scope::System, Scope::User].into_iter().any(|scope| {
        links_differ(
            &disable_links(originals, scope, false),
            &disable_links(redone, scope, true),
        )
    })
}

/// The effect cut to `ops`, or whole when all of them hold.
fn restrict(effect: &JEffect, ops: Vec<UnitOp>) -> JEffect {
    match effect {
        JEffect::Unit {
            ops: all, links, ..
        } if ops.len() < all.len() => partial(effect, ops, links),
        _ => effect.clone(),
    }
}

/// Refuses an undo that would run forward ops (the record is an undo itself) on a unit that is
/// protected now, as a new action would.
fn forward_protected(units: &dyn UnitManager, todo: &[JEffect]) -> Result<(), Refusal> {
    let mut graphs: BTreeMap<Scope, UnitGraph> = BTreeMap::new();
    let (extra, own) = (units.extra_protected(), units.own_units());
    let mut hits = BTreeSet::new();
    for effect in todo {
        let JEffect::Unit {
            scope,
            unit,
            ops,
            reversed: true,
            ..
        } = effect
        else {
            continue;
        };
        if !graphs.contains_key(scope) {
            let graph = units.graph(*scope).map_err(failed)?;
            graphs.insert(*scope, graph);
        }
        let Some(graph) = graphs.get(scope) else {
            continue;
        };
        for op in ops {
            match protected_by(graph, *scope, unit, to_kind(*op), &extra, &own) {
                Ok(by) => hits.extend(by),
                Err(_) => return Err(refused(Reason::TooLarge).into()),
            }
        }
    }
    if hits.is_empty() {
        Ok(())
    } else {
        Err(Refusal::Protected(hits.into_iter().collect()))
    }
}

/// Undoes a record of unit effects, as one new record. Every unit is checked first and nothing is
/// written on a refusal; an op already back where it was counts as done.
pub(crate) fn undo(
    original: &Record,
    roots: &Roots,
    portal: &dyn PortalStore,
    now: &str,
) -> ActionResult {
    let fail = |(status, reason): Fail| ActionResult::failure(status, reason, false);
    let Some(units) = portal.units() else {
        return fail(refused(Reason::InvalidTarget));
    };
    if !original
        .effects
        .iter()
        .all(|e| matches!(e, JEffect::Unit { .. }))
    {
        return fail(refused(Reason::InvalidTarget));
    }
    let mut todo: Vec<JEffect> = Vec::new();
    for effect in original.effects.iter().rev() {
        match standing(units, effect) {
            Ok(Standing::Held(ops)) => todo.push(restrict(effect, ops)),
            Ok(Standing::Done) => {}
            Ok(Standing::Changed) => return fail(refused(Reason::ChangedSince)),
            Err(reason) => return fail(failed(reason)),
        }
    }
    if todo.is_empty() {
        journal::mark_undone(roots, original);
        return already(false);
    }
    if let Err(refusal) = forward_protected(units, &todo) {
        return refusal.into_result(false);
    }
    let effects: Vec<JEffect> = todo.iter().map(JEffect::swapped).collect();
    let mut record = Record::new(
        now,
        Some(original.id.clone()),
        original.actions.clone(),
        effects,
    );
    if let Err(f) = journal::check_size(&record) {
        return fail(f);
    }
    if let Err(f) = journal::begin(roots, &mut record) {
        return fail(f);
    }
    let outcome = carry_out(roots, units, &mut record);
    let mut warnings = Vec::new();
    if outcome.error.is_none() {
        if install_differs(&todo, &record.effects) {
            warnings.push(Warning::InstallDiffers);
        }
        journal::mark_undone(roots, original);
    }
    journal::prune(roots);
    conclude(&record, &outcome, &[], warnings)
}

// ---------------------------------------------------------------- undo --print

/// Characters a journal path may hold in a line we print: nothing a shell would read.
fn printable(text: &str) -> bool {
    text.starts_with('/')
        && text.len() <= MAX_PATH_BYTES
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'/' | b'.' | b'_' | b'@' | b':' | b'+' | b',' | b'=' | b'%' | b'-'
                )
        })
}

/// A unit name for a command line: one that is not an option, quoted when it holds a backslash.
fn word(unit: &str) -> Option<String> {
    if !valid_unit_name(unit) || unit.starts_with('-') {
        return None;
    }
    Some(if unit.contains('\\') {
        format!("'{unit}'")
    } else {
        unit.to_owned()
    })
}

fn command(scope: Scope, rest: &str) -> String {
    match scope {
        Scope::System => format!("sudo systemctl {rest}"),
        Scope::User => format!("systemctl --user {rest}"),
    }
}

/// `systemctl` (with `sudo` for system units) running `verb` on `unit`; `None` for a name that
/// cannot be printed safely.
#[must_use]
pub fn systemctl_command(scope: Scope, verb: &str, unit: &str) -> Option<String> {
    word(unit).map(|name| command(scope, &format!("{verb} {name}")))
}

/// A retained record of sane unit effects; `applied_only` also requires that it is applied.
fn unit_record(record_id: &str, roots: &Roots, applied_only: bool) -> Result<Record, Reason> {
    let record = journal::find(roots, record_id).ok_or(Reason::InvalidTarget)?;
    if (applied_only && record.state != calisto_proto::JournalState::Applied)
        || !record.retained
        || record.effects.is_empty()
        || !record
            .effects
            .iter()
            .all(|e| matches!(e, JEffect::Unit { .. }) && e.is_sane())
    {
        return Err(Reason::InvalidTarget);
    }
    Ok(record)
}

/// `ln -s` lines for the links the effects' disables removed, newest effect first. A link whose
/// path cannot be printed safely is left out; the others still print.
fn ln_lines(effects: &[JEffect]) -> Vec<String> {
    let mut lines = Vec::new();
    for effect in effects.iter().rev() {
        let JEffect::Unit {
            scope,
            ops,
            links: removed,
            reversed: false,
            ..
        } = effect
        else {
            continue;
        };
        if !ops.contains(&UnitOp::Disable) {
            continue;
        }
        for link in removed
            .iter()
            .filter(|l| l.kind == "unlink" && !l.dest.is_empty())
        {
            if !printable(&link.path) || !printable(&link.dest) {
                continue;
            }
            let line = format!("ln -s {} {}", link.dest, link.path);
            lines.push(match scope {
                Scope::System => format!("sudo {line}"),
                Scope::User => line,
            });
        }
    }
    lines
}

/// The `ln -s` lines that recreate the links a record's disables removed, for a person to run when
/// `enable` made others. Any state of the record counts; reads only the journal.
///
/// # Errors
/// `invalid_target` when the record is not a retained record of unit effects.
pub fn link_lines(record_id: &str, roots: &Roots) -> Result<Vec<String>, Reason> {
    Ok(ln_lines(&unit_record(record_id, roots, false)?.effects))
}

/// Is this record the undo of another, so that undoing it runs the original's calls again?
#[must_use]
pub fn is_redo(record_id: &str, roots: &Roots) -> bool {
    let Some(record) = journal::find(roots, record_id) else {
        return false;
    };
    if record
        .effects
        .iter()
        .any(|e| matches!(e, JEffect::Unit { .. }))
    {
        // Unit effects say it themselves: undoing a reversed effect runs the original calls.
        return record
            .effects
            .iter()
            .any(|e| matches!(e, JEffect::Unit { reversed: true, .. }));
    }
    // Other records: an odd number of undo steps back to the original (64 at most).
    let mut steps = 0_u32;
    let mut next = record.undo_of;
    while let Some(id) = next {
        steps += 1;
        if steps > 64 {
            break;
        }
        next = journal::find(roots, &id).and_then(|r| r.undo_of);
    }
    steps % 2 == 1
}

/// The commands that undo a record, in the order `calisto undo` makes the calls, for a person to
/// run when Calisto cannot. Reads only the journal.
///
/// # Errors
/// `invalid_target` when the record is not an applied, retained record of unit effects, or holds a
/// unit name that cannot be printed safely.
pub fn undo_commands(record_id: &str, roots: &Roots) -> Result<Vec<String>, Reason> {
    let record = unit_record(record_id, roots, true)?;
    let back: Vec<JEffect> = record.effects.iter().rev().map(JEffect::swapped).collect();
    let mut files = Vec::new();
    let mut rest = Vec::new();
    for step in steps_for(&back) {
        match step {
            Step::Reload(scope) => rest.push(command(scope, "daemon-reload")),
            Step::Op(i, op) => {
                let Some(JEffect::Unit {
                    scope,
                    unit,
                    reversed,
                    ..
                }) = back.get(i)
                else {
                    continue;
                };
                let verb = match (op, *reversed) {
                    (UnitOp::Disable, false) => "disable",
                    (UnitOp::Disable, true) => "enable",
                    (UnitOp::Mask, false) => "mask",
                    (UnitOp::Mask, true) => "unmask",
                    (UnitOp::Stop, false) => "stop",
                    (UnitOp::Stop, true) => "start",
                };
                let line = systemctl_command(*scope, verb, unit).ok_or(Reason::InvalidTarget)?;
                if is_file(op) {
                    files.push(line);
                } else {
                    rest.push(line);
                }
            }
        }
    }
    // `enable` may not make again the links a disable removed: these do. Reloads follow the file
    // lines and the links; the stops and starts follow the reloads.
    let links = ln_lines(&record.effects);
    let (reloads, moves): (Vec<String>, Vec<String>) = rest
        .into_iter()
        .partition(|line| line.ends_with("daemon-reload"));
    Ok(files
        .into_iter()
        .chain(links)
        .chain(reloads)
        .chain(moves)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::support::{FakePortal, Fixture, NOW, env};
    use crate::units::scope_word;
    use calisto_proto::JournalState;
    use std::cell::{Cell, RefCell};

    const SYSTEM: &str = include_str!("../tests/fixtures/units/system.show");
    const USER: &str = include_str!("../tests/fixtures/units/user.show");
    const SERVICE: &str = "avahi-daemon.service";
    const SOCKET: &str = "avahi-daemon.socket";
    const WIRE: &str = "wireplumber.service";
    const SYS: Scope = Scope::System;

    /// A manager in memory: the units of the fixtures with state that the calls change, every call
    /// recorded, and failures injected by call text.
    struct Fake {
        graphs: BTreeMap<Scope, UnitGraph>,
        states: RefCell<BTreeMap<(Scope, String), UnitStateWire>>,
        saved: RefCell<BTreeMap<(Scope, String), String>>,
        calls: RefCell<Vec<String>>,
        /// Calls that fail before they change anything.
        fail_on: RefCell<Vec<String>>,
        /// Calls that change the unit and then fail, as a timeout can.
        fail_late: RefCell<Vec<String>>,
        slow_stop: RefCell<Vec<String>>,
        enable_links: RefCell<Option<Vec<LinkChange>>>,
        /// Links a disable of this unit reports, and the ones an enable of it makes.
        disable_links: RefCell<BTreeMap<String, Vec<LinkChange>>>,
        enable_links_of: RefCell<BTreeMap<String, Vec<LinkChange>>>,
        own: RefCell<Vec<String>>,
        extra: RefCell<Vec<String>>,
        bus_down: Cell<Option<Scope>>,
    }

    fn link(kind: &str, unit: &str) -> LinkChange {
        LinkChange {
            kind: kind.to_owned(),
            path: format!("/etc/systemd/system/multi-user.target.wants/{unit}"),
            dest: format!("/usr/lib/systemd/system/{unit}"),
        }
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                graphs: BTreeMap::from([
                    (Scope::System, UnitGraph::from_show(SYSTEM)),
                    (Scope::User, UnitGraph::from_show(USER)),
                ]),
                states: RefCell::default(),
                saved: RefCell::default(),
                calls: RefCell::default(),
                fail_on: RefCell::default(),
                fail_late: RefCell::default(),
                slow_stop: RefCell::default(),
                enable_links: RefCell::default(),
                disable_links: RefCell::default(),
                enable_links_of: RefCell::default(),
                own: RefCell::default(),
                extra: RefCell::default(),
                bus_down: Cell::new(None),
            }
        }

        fn key(&self, scope: Scope, unit: &str) -> (Scope, String) {
            (scope, canonical(&self.graphs[&scope], unit))
        }

        fn read(&self, scope: Scope, unit: &str) -> Option<UnitStateWire> {
            let key = self.key(scope, unit);
            if let Some(state) = self.states.borrow().get(&key) {
                return Some(state.clone());
            }
            self.graphs[&scope].get(unit).map(|n| UnitStateWire {
                enabled: n.enabled.clone(),
                active: n.active.clone(),
            })
        }

        fn edit(&self, scope: Scope, unit: &str, f: impl FnOnce(&mut UnitStateWire)) {
            let mut state = self.read(scope, unit).unwrap();
            f(&mut state);
            self.states
                .borrow_mut()
                .insert(self.key(scope, unit), state);
        }

        /// Somebody else changes a system unit.
        fn set(&self, unit: &str, enabled: Option<&str>, active: Option<&str>) {
            self.edit(SYS, unit, |s| {
                if let Some(e) = enabled {
                    e.clone_into(&mut s.enabled);
                }
                if let Some(a) = active {
                    a.clone_into(&mut s.active);
                }
            });
        }

        fn state_of(&self, unit: &str) -> (String, String) {
            let s = self.read(SYS, unit).unwrap();
            (s.enabled, s.active)
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        fn forget_calls(&self) {
            self.calls.borrow_mut().clear();
        }

        /// Records the call; `Ok(true)` when it must fail after its change.
        fn call(&self, line: &str) -> Result<bool, Fail> {
            self.calls.borrow_mut().push(line.to_owned());
            if self.fail_on.borrow().iter().any(|l| l == line) {
                return Err(failed(Reason::Bus));
            }
            Ok(self.fail_late.borrow().iter().any(|l| l == line))
        }

        fn after(late: bool) -> Result<(), Fail> {
            if late {
                Err(failed(Reason::Bus))
            } else {
                Ok(())
            }
        }
    }

    impl UnitManager for Fake {
        fn graph(&self, scope: Scope) -> Result<UnitGraph, Reason> {
            if self.bus_down.get() == Some(scope) {
                return Err(Reason::Bus);
            }
            let mut graph = self.graphs[&scope].clone();
            for ((s, name), state) in self.states.borrow().iter() {
                if *s != scope {
                    continue;
                }
                if let Some(mut node) = graph.get(name).cloned() {
                    node.enabled.clone_from(&state.enabled);
                    node.active.clone_from(&state.active);
                    graph.insert(&node);
                }
            }
            Ok(graph)
        }

        fn own_units(&self) -> Vec<String> {
            self.own.borrow().clone()
        }

        fn extra_protected(&self) -> Vec<String> {
            self.extra.borrow().clone()
        }

        fn disable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            let late = self.call(&format!("disable {} {unit}", scope_word(scope)))?;
            self.edit(scope, unit, |s| "disabled".clone_into(&mut s.enabled));
            Fake::after(late)?;
            Ok(self
                .disable_links
                .borrow()
                .get(unit)
                .cloned()
                .unwrap_or_else(|| vec![link("unlink", unit)]))
        }

        fn enable(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            let late = self.call(&format!("enable {} {unit}", scope_word(scope)))?;
            self.edit(scope, unit, |s| "enabled".clone_into(&mut s.enabled));
            Fake::after(late)?;
            if let Some(links) = self.enable_links_of.borrow().get(unit) {
                return Ok(links.clone());
            }
            Ok(self
                .enable_links
                .borrow()
                .clone()
                .unwrap_or_else(|| vec![link("symlink", unit)]))
        }

        fn mask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            let late = self.call(&format!("mask {} {unit}", scope_word(scope)))?;
            let was = self.read(scope, unit).unwrap().enabled;
            self.saved.borrow_mut().insert(self.key(scope, unit), was);
            self.edit(scope, unit, |s| "masked".clone_into(&mut s.enabled));
            Fake::after(late)?;
            Ok(vec![LinkChange {
                kind: "symlink".to_owned(),
                path: format!("/etc/systemd/system/{unit}"),
                dest: "/dev/null".to_owned(),
            }])
        }

        fn unmask(&self, scope: Scope, unit: &str) -> Result<Vec<LinkChange>, Fail> {
            let late = self.call(&format!("unmask {} {unit}", scope_word(scope)))?;
            let was = self
                .saved
                .borrow()
                .get(&self.key(scope, unit))
                .cloned()
                .unwrap_or_else(|| "disabled".to_owned());
            self.edit(scope, unit, |s| s.enabled = was);
            Fake::after(late)?;
            Ok(vec![LinkChange {
                kind: "unlink".to_owned(),
                path: format!("/etc/systemd/system/{unit}"),
                dest: String::new(),
            }])
        }

        fn reload(&self, scope: Scope) -> Result<(), Fail> {
            let late = self.call(&format!("reload {}", scope_word(scope)))?;
            Fake::after(late)
        }

        fn stop(&self, scope: Scope, unit: &str) -> Result<Stopped, Fail> {
            let late = self.call(&format!("stop {} {unit}", scope_word(scope)))?;
            let slow = self.slow_stop.borrow().iter().any(|u| u == unit);
            self.edit(scope, unit, |s| {
                if slow { "deactivating" } else { "inactive" }.clone_into(&mut s.active);
            });
            Fake::after(late)?;
            Ok(if slow {
                Stopped::StillStopping
            } else {
                Stopped::Done
            })
        }

        fn start(&self, scope: Scope, unit: &str) -> Result<(), Fail> {
            let late = self.call(&format!("start {} {unit}", scope_word(scope)))?;
            self.edit(scope, unit, |s| "active".clone_into(&mut s.active));
            Fake::after(late)
        }

        fn state(&self, scope: Scope, unit: &str) -> Result<UnitStateWire, Reason> {
            self.read(scope, unit).ok_or(Reason::InvalidTarget)
        }
    }

    /// The fixture's portal plus the manager.
    struct Store<'a> {
        portal: &'a FakePortal,
        mgr: &'a Fake,
    }

    impl PortalStore for Store<'_> {
        fn units(&self) -> Option<&dyn UnitManager> {
            Some(self.mgr)
        }

        fn lookup(&self, table: &str, id: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
            self.portal.lookup(table, id)
        }

        fn set(&self, table: &str, id: &str, app: &str, value: &[String]) -> Result<(), Reason> {
            self.portal.set(table, id, app, value)
        }

        fn delete(&self, table: &str, id: &str, app: &str) -> Result<(), Reason> {
            self.portal.delete(table, id, app)
        }
    }

    struct World {
        f: Fixture,
        mgr: Fake,
    }

    impl World {
        fn new() -> World {
            World {
                f: Fixture::new("unit-actions"),
                mgr: Fake::new(),
            }
        }

        fn act(&self, actions: &[Action], dry_run: bool) -> ActionResult {
            let store = Store {
                portal: &self.f.portal,
                mgr: &self.mgr,
            };
            crate::actions::run(actions, dry_run, &self.f.roots, &store, NOW)
        }

        fn undo(&self, id: &str) -> ActionResult {
            let store = Store {
                portal: &self.f.portal,
                mgr: &self.mgr,
            };
            journal::undo(id, &self.f.roots, &store, NOW)
        }

        fn record(&self, id: &str) -> Record {
            journal::find(&self.f.roots, id).unwrap()
        }

        fn listed(&self) -> Vec<(String, JournalState)> {
            journal::list(&self.f.roots)
                .into_iter()
                .map(|i| (i.key, i.state))
                .collect()
        }
    }

    fn dis(unit: &str) -> Action {
        Action::UnitDisable {
            scope: SYS,
            unit: unit.to_owned(),
        }
    }

    fn mask(unit: &str) -> Action {
        Action::UnitMask {
            scope: SYS,
            unit: unit.to_owned(),
        }
    }

    fn stop(unit: &str) -> Action {
        Action::UnitStop {
            scope: SYS,
            unit: unit.to_owned(),
        }
    }

    fn applied(result: &ActionResult) -> String {
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        result.undo_id.clone().unwrap()
    }

    fn refused_with(result: &ActionResult, reason: Reason) {
        assert_eq!(
            (result.status, result.reason),
            (ResultStatus::Refused, Some(reason)),
            "{result:?}"
        );
        assert!(result.effects.is_empty());
        assert_eq!(result.undo_id, None);
    }

    fn lines(list: &[&str]) -> Vec<String> {
        list.iter().map(|l| (*l).to_owned()).collect()
    }

    fn batch() -> Vec<Action> {
        vec![dis(SERVICE), dis(SOCKET), stop(SERVICE), stop(SOCKET)]
    }

    #[test]
    fn disable_with_its_socket_and_stop_runs_the_calls_in_order() {
        let w = World::new();
        let result = w.act(&batch(), false);
        assert_eq!(applied(&result), "j-000001");
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "disable system avahi-daemon.service",
                "disable system avahi-daemon.socket",
                "reload system",
                "stop system avahi-daemon.socket",
                "stop system avahi-daemon.service",
            ])
        );
        assert!(result.warnings.is_empty());
        let Effect::Unit { unit, ops, .. } = &result.effects[0] else {
            panic!("{result:?}");
        };
        assert_eq!(
            (unit.as_str(), ops.as_slice()),
            (SERVICE, &[UnitOp::Disable, UnitOp::Stop][..])
        );
        assert_eq!(result.effects.len(), 2);
        assert_eq!(
            w.mgr.state_of(SERVICE),
            ("disabled".into(), "inactive".into())
        );
        assert_eq!(
            w.mgr.state_of(SOCKET),
            ("disabled".into(), "inactive".into())
        );
        assert_eq!(w.listed(), [("j-000001".to_owned(), JournalState::Applied)]);
        let record = w.record("j-000001");
        let JEffect::Unit { links, after, .. } = &record.effects[0] else {
            panic!("{record:?}");
        };
        assert_eq!(links, &[link("unlink", SERVICE)]);
        assert_eq!(after.enabled, "disabled");

        // The undo runs the files in reverse, one reload, then the starts with the socket first.
        w.mgr.forget_calls();
        let undone = w.undo("j-000001");
        assert_eq!(applied(&undone), "j-000002");
        assert!(undone.warnings.is_empty(), "{undone:?}");
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "enable system avahi-daemon.socket",
                "enable system avahi-daemon.service",
                "reload system",
                "start system avahi-daemon.socket",
                "start system avahi-daemon.service",
            ])
        );
        assert_eq!(w.mgr.state_of(SERVICE), ("enabled".into(), "active".into()));
        assert_eq!(w.mgr.state_of(SOCKET), ("enabled".into(), "active".into()));
        assert_eq!(
            w.listed(),
            [
                ("j-000001".to_owned(), JournalState::Undone),
                ("j-000002".to_owned(), JournalState::Applied)
            ]
        );

        // Undoing the undo does the change again, with the stops in the first order.
        w.mgr.forget_calls();
        assert_eq!(applied(&w.undo("j-000002")), "j-000003");
        assert_eq!(w.mgr.calls().len(), 5);
        assert_eq!(w.mgr.calls()[3], "stop system avahi-daemon.socket");
        assert_eq!(
            w.mgr.state_of(SERVICE),
            ("disabled".into(), "inactive".into())
        );
    }

    #[test]
    fn mask_then_undo_restores_enabled_and_active() {
        let w = World::new();
        let id = applied(&w.act(&[mask(SERVICE), stop(SERVICE)], false));
        assert_eq!(
            w.mgr.state_of(SERVICE),
            ("masked".into(), "inactive".into())
        );
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "mask system avahi-daemon.service",
                "reload system",
                "stop system avahi-daemon.service"
            ])
        );
        w.mgr.forget_calls();
        applied(&w.undo(&id));
        // A masked unit cannot start, so the unmask comes first.
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "unmask system avahi-daemon.service",
                "reload system",
                "start system avahi-daemon.service"
            ])
        );
        assert_eq!(w.mgr.state_of(SERVICE), ("enabled".into(), "active".into()));
    }

    #[test]
    fn a_failed_second_call_reverts_the_first_and_stays_claimed() {
        let w = World::new();
        w.mgr
            .fail_on
            .borrow_mut()
            .push("disable system avahi-daemon.socket".to_owned());
        let result = w.act(&[dis(SERVICE), dis(SOCKET)], false);
        assert_eq!(
            (result.status, result.reason),
            (ResultStatus::Failed, Some(Reason::Bus))
        );
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "disable system avahi-daemon.service",
                "disable system avahi-daemon.socket",
                "enable system avahi-daemon.service",
                "reload system",
            ])
        );
        assert_eq!(w.mgr.state_of(SERVICE), ("enabled".into(), "active".into()));
        // The call that failed may land later: the record keeps it, and only it.
        let id = result.undo_id.clone().unwrap();
        assert_eq!(result.effects.len(), 1);
        let record = w.record(&id);
        let [
            JEffect::Unit {
                unit, ops, links, ..
            },
        ] = &record.effects[..]
        else {
            panic!("{record:?}");
        };
        assert_eq!(
            (unit.as_str(), ops.as_slice()),
            (SOCKET, &[UnitOp::Disable][..])
        );
        assert!(links.is_empty());
        // Nothing happened to the socket, so the undo finds it back where it was.
        w.mgr.forget_calls();
        let undone = w.undo(&id);
        assert_eq!(undone.status, ResultStatus::Already, "{undone:?}");
        assert!(w.mgr.calls().is_empty());
        assert_eq!(w.listed(), [(id, JournalState::Undone)]);
    }

    #[test]
    fn a_call_that_lands_after_its_timeout_is_undone_from_the_claim() {
        let w = World::new();
        w.mgr
            .fail_on
            .borrow_mut()
            .push("disable system avahi-daemon.socket".to_owned());
        let id = w
            .act(&[dis(SOCKET)], false)
            .undo_id
            .expect("the claim is kept");
        // The manager finished the job after the caller gave up.
        w.mgr.set(SOCKET, Some("disabled"), None);
        w.mgr.fail_on.borrow_mut().clear();
        w.mgr.forget_calls();
        let undone = w.undo(&id);
        // The claim holds no links, so the links enable makes are not a difference.
        assert!(!undone.warnings.contains(&Warning::InstallDiffers));
        applied(&undone);
        assert_eq!(
            w.mgr.calls(),
            lines(&["enable system avahi-daemon.socket", "reload system"])
        );
        assert_eq!(w.mgr.state_of(SOCKET).0, "enabled");
    }

    #[test]
    fn a_late_bus_failure_is_kept_in_the_record_and_not_reverted() {
        let w = World::new();
        w.mgr
            .fail_late
            .borrow_mut()
            .push("stop system avahi-daemon.service".to_owned());
        let result = w.act(&[dis(SERVICE), stop(SERVICE)], false);
        assert_eq!(result.status, ResultStatus::Failed);
        // The disable went back; the stop is not started again, it is kept in the record.
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "disable system avahi-daemon.service",
                "reload system",
                "stop system avahi-daemon.service",
                "enable system avahi-daemon.service",
                "reload system",
            ])
        );
        assert_eq!(
            w.mgr.state_of(SERVICE),
            ("enabled".into(), "inactive".into())
        );
        let id = result.undo_id.clone().unwrap();
        let record = w.record(&id);
        let [JEffect::Unit { ops, after, .. }] = &record.effects[..] else {
            panic!("{record:?}");
        };
        assert_eq!(ops, &[UnitOp::Stop]);
        assert_eq!(after.active, "inactive");
        w.mgr.forget_calls();
        applied(&w.undo(&id));
        assert_eq!(w.mgr.calls(), lines(&["start system avahi-daemon.service"]));
    }

    #[test]
    fn a_failed_revert_leaves_exactly_the_effect_that_happened() {
        let w = World::new();
        {
            let mut fail = w.mgr.fail_on.borrow_mut();
            fail.push("disable system avahi-daemon.socket".to_owned());
            fail.push("enable system avahi-daemon.service".to_owned());
        }
        let result = w.act(&[dis(SERVICE), dis(SOCKET)], false);
        assert_eq!(
            (result.status, result.reason),
            (ResultStatus::Failed, Some(Reason::Bus))
        );
        let id = result.undo_id.clone().unwrap();
        // The disable that stayed, and the claim of the one that failed, in the plan's order.
        assert_eq!(result.effects.len(), 2);
        let record = w.record(&id);
        assert_eq!(record.effects.len(), 2);
        let JEffect::Unit {
            unit,
            ops,
            after,
            links,
            ..
        } = &record.effects[0]
        else {
            panic!("{record:?}");
        };
        assert_eq!(unit, SERVICE);
        assert_eq!(ops, &[UnitOp::Disable]);
        assert_eq!(after.enabled, "disabled");
        assert_eq!(links, &[link("unlink", SERVICE)]);
        let JEffect::Unit { unit, ops, .. } = &record.effects[1] else {
            panic!("{record:?}");
        };
        assert_eq!(
            (unit.as_str(), ops.as_slice()),
            (SOCKET, &[UnitOp::Disable][..])
        );
        assert_eq!(w.mgr.state_of(SERVICE).0, "disabled");
        assert_eq!(w.mgr.state_of(SOCKET).0, "enabled");
        // The record finishes the job.
        w.mgr.fail_on.borrow_mut().clear();
        applied(&w.undo(&id));
        assert_eq!(w.mgr.state_of(SERVICE).0, "enabled");
    }

    #[test]
    fn a_failing_undo_restores_what_it_did_and_adds_no_record() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE), dis(SOCKET)], false));
        w.mgr
            .fail_on
            .borrow_mut()
            .push("enable system avahi-daemon.service".to_owned());
        w.mgr.forget_calls();
        let result = w.undo(&id);
        assert_eq!(result.status, ResultStatus::Failed);
        // The socket was enabled first and went back; the failed call stays claimed.
        assert_eq!(w.mgr.state_of(SOCKET).0, "disabled");
        assert_eq!(w.mgr.state_of(SERVICE).0, "disabled");
        let claim = result.undo_id.expect("the failed call is claimed");
        assert_eq!(
            w.listed(),
            [(id, JournalState::Applied), (claim, JournalState::Applied)]
        );
    }

    #[test]
    fn undo_refuses_when_someone_changed_the_unit() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE)], false));
        w.mgr.set(SERVICE, Some("masked"), None);
        w.mgr.forget_calls();
        refused_with(&w.undo(&id), Reason::ChangedSince);
        assert!(w.mgr.calls().is_empty());
        assert_eq!(w.listed().len(), 1);

        // A stop whose unit is neither stopped nor running as before.
        let stopped = applied(&w.act(&[stop(SOCKET)], false));
        w.mgr.set(SOCKET, None, Some("maintenance"));
        refused_with(&w.undo(&stopped), Reason::ChangedSince);
        assert_eq!(w.listed().len(), 2);

        // One unit of two changed: nothing is restored.
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE), dis(SOCKET)], false));
        w.mgr.set(SOCKET, Some("static"), None);
        w.mgr.forget_calls();
        refused_with(&w.undo(&id), Reason::ChangedSince);
        assert!(w.mgr.calls().is_empty());
        assert_eq!(w.mgr.state_of(SERVICE).0, "disabled");
    }

    #[test]
    fn a_unit_changed_between_dry_run_and_apply_is_planned_again() {
        let w = World::new();
        let dry = w.act(&[dis(SERVICE)], true);
        let Effect::Unit { before, .. } = &dry.effects[0] else {
            panic!("{dry:?}");
        };
        assert_eq!(before.enabled, "enabled");

        // Enabled for this boot only in the meantime: the record holds what it found.
        w.mgr.set(SERVICE, Some("enabled-runtime"), None);
        let id = applied(&w.act(&[dis(SERVICE)], false));
        let record = w.record(&id);
        let JEffect::Unit { before, .. } = &record.effects[0] else {
            panic!("{record:?}");
        };
        assert_eq!(before.enabled, "enabled-runtime");

        // Disabled by hand after a dry run: nothing left to do, nothing written.
        w.mgr.set(SOCKET, Some("disabled"), None);
        w.mgr.forget_calls();
        let again = w.act(&[dis(SOCKET)], false);
        assert_eq!(again.status, ResultStatus::Already, "{again:?}");
        assert!(w.mgr.calls().is_empty());
        assert_eq!(w.listed().len(), 1);

        // Turned static: no longer a thing to disable.
        w.mgr.set(SOCKET, Some("static"), None);
        refused_with(&w.act(&[dis(SOCKET)], false), Reason::InvalidTarget);
    }

    #[test]
    fn undo_of_a_stop_that_came_back_is_done() {
        let w = World::new();
        let id = applied(&w.act(&[stop(SERVICE)], false));
        // A trigger started it again.
        w.mgr.set(SERVICE, None, Some("active"));
        w.mgr.forget_calls();
        let result = w.undo(&id);
        assert_eq!(result.status, ResultStatus::Already, "{result:?}");
        assert!(w.mgr.calls().is_empty());
        assert_eq!(w.listed(), [(id, JournalState::Undone)]);
    }

    #[test]
    fn install_differs_is_reported() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE)], false));
        *w.mgr.enable_links.borrow_mut() = Some(vec![LinkChange {
            kind: "symlink".to_owned(),
            path: "/etc/systemd/system/graphical.target.wants/avahi-daemon.service".to_owned(),
            dest: "/usr/lib/systemd/system/avahi-daemon.service".to_owned(),
        }]);
        let result = w.undo(&id);
        applied(&result);
        assert_eq!(result.warnings, [Warning::InstallDiffers]);
        let undo = w.record("j-000002");
        let JEffect::Unit { links, .. } = &undo.effects[0] else {
            panic!("{undo:?}");
        };
        assert_eq!(links.len(), 1);
    }

    #[test]
    fn a_protected_trigger_refuses_the_batch() {
        let w = World::new();
        let result = w.act(&[dis(SERVICE), stop("dbus.socket")], false);
        refused_with(&result, Reason::Protected);
        assert!(
            result
                .protected_by
                .iter()
                .any(|n| n == "NetworkManager.service")
        );
        let mut sorted = result.protected_by.clone();
        sorted.sort();
        assert_eq!(result.protected_by, sorted);
        assert!(w.mgr.calls().is_empty());
        assert!(!w.f.roots.journal.exists());
        // The dry run says the same.
        assert_eq!(
            w.act(&[stop("dbus.socket")], true).reason,
            Some(Reason::Protected)
        );
    }

    #[test]
    fn an_own_unit_refuses() {
        let w = World::new();
        *w.mgr.own.borrow_mut() = vec!["system:avahi-daemon.service".to_owned()];
        let result = w.act(&[stop(SERVICE)], false);
        refused_with(&result, Reason::Protected);
        assert_eq!(result.protected_by, [SERVICE]);
        // The same name in the other scope is not it.
        assert_eq!(w.mgr.calls().len(), 0);
        *w.mgr.own.borrow_mut() = Vec::new();
        *w.mgr.extra.borrow_mut() = vec![SOCKET.to_owned()];
        let result = w.act(&[mask(SOCKET)], false);
        refused_with(&result, Reason::Protected);
        assert_eq!(result.protected_by, [SOCKET]);
    }

    #[test]
    fn dry_run_calls_nothing() {
        let w = World::new();
        let result = w.act(&batch(), true);
        assert_eq!(result.status, ResultStatus::Applied);
        assert!(result.dry_run);
        assert_eq!(result.undo_id, None);
        assert_eq!(result.effects.len(), 2);
        assert!(w.mgr.calls().is_empty());
        assert!(!w.f.roots.journal.exists());

        // The lists of an effect: what the unit takes down, what it blocks, what starts it.
        let result = w.act(&[mask(SOCKET), stop(SOCKET)], true);
        let Effect::Unit {
            stops_with,
            cannot_start,
            wanted_by,
            triggered_by,
            before,
            after,
            ..
        } = &result.effects[0]
        else {
            panic!("{result:?}");
        };
        assert_eq!(stops_with, &[SERVICE]);
        assert_eq!(cannot_start, &[SERVICE]);
        assert!(wanted_by.is_empty(), "targets are left out: {wanted_by:?}");
        assert!(triggered_by.is_empty());
        assert_eq!(before.enabled, "enabled");
        assert_eq!(
            (after.enabled.as_str(), after.active.as_str()),
            ("masked", "inactive")
        );
        let result = w.act(&[stop(SERVICE)], true);
        let Effect::Unit { triggered_by, .. } = &result.effects[0] else {
            panic!("{result:?}");
        };
        assert_eq!(triggered_by, &[SOCKET]);
        assert!(w.mgr.calls().is_empty());
        assert!(!w.f.roots.journal.exists());
    }

    #[test]
    fn undo_commands_for_a_system_and_a_user_record() {
        let w = World::new();
        let system = applied(&w.act(&batch(), false));
        let socket = |kind: &str| link(kind, SOCKET);
        let (s_path, s_dest) = (socket("x").path, socket("x").dest);
        let (v_path, v_dest) = (link("x", SERVICE).path, link("x", SERVICE).dest);
        assert_eq!(
            undo_commands(&system, &w.f.roots).unwrap(),
            vec![
                "sudo systemctl enable avahi-daemon.socket".to_owned(),
                "sudo systemctl enable avahi-daemon.service".to_owned(),
                format!("sudo ln -s {s_dest} {s_path}"),
                format!("sudo ln -s {v_dest} {v_path}"),
                "sudo systemctl daemon-reload".to_owned(),
                "sudo systemctl start avahi-daemon.socket".to_owned(),
                "sudo systemctl start avahi-daemon.service".to_owned(),
            ]
        );

        let masked = applied(&w.act(&[mask(SOCKET)], false));
        assert_eq!(
            undo_commands(&masked, &w.f.roots).unwrap(),
            lines(&[
                "sudo systemctl unmask avahi-daemon.socket",
                "sudo systemctl daemon-reload"
            ])
        );

        let user = applied(&w.act(
            &[
                Action::UnitDisable {
                    scope: Scope::User,
                    unit: WIRE.to_owned(),
                },
                Action::UnitStop {
                    scope: Scope::User,
                    unit: WIRE.to_owned(),
                },
            ],
            false,
        ));
        let path = link("x", WIRE);
        assert_eq!(
            undo_commands(&user, &w.f.roots).unwrap(),
            vec![
                "systemctl --user enable wireplumber.service".to_owned(),
                format!("ln -s {} {}", path.dest, path.path),
                "systemctl --user daemon-reload".to_owned(),
                "systemctl --user start wireplumber.service".to_owned(),
            ]
        );

        // An undo record prints the way back: disable, mask and stop.
        let undo = applied(&w.undo(&masked));
        assert_eq!(
            undo_commands(&undo, &w.f.roots).unwrap(),
            lines(&[
                "sudo systemctl mask avahi-daemon.socket",
                "sudo systemctl daemon-reload"
            ])
        );
        // An undone record has nothing left to print; an unknown one neither.
        assert_eq!(
            undo_commands(&masked, &w.f.roots),
            Err(Reason::InvalidTarget)
        );
        assert_eq!(
            undo_commands("j-000099", &w.f.roots),
            Err(Reason::InvalidTarget)
        );
        assert_eq!(
            undo_commands("../x", &w.f.roots),
            Err(Reason::InvalidTarget)
        );
    }

    #[test]
    fn a_hostile_journal_is_not_printed() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE)], false));
        let file = w.f.roots.journal.join(format!("{id}.json"));
        let text = std::fs::read_to_string(&file).unwrap();
        let path = link("x", SERVICE).path;
        assert!(text.contains(&path));
        for bad in [
            "/etc/x; rm -rf /",
            "/etc/x y",
            "/etc/x$(id)",
            "/etc/x`id`",
            "/etc/x|y",
            "/etc/x&y",
            "/etc/'x",
            "/etc/\\\"x",
            "/etc/x\\ny",
            "etc/relative",
        ] {
            // The line of that link is left out; nothing hostile reaches the output.
            std::fs::write(&file, text.replace(&path, bad)).unwrap();
            // (A path with a control character fails the record's sanity check instead.)
            for lines in [undo_commands(&id, &w.f.roots), link_lines(&id, &w.f.roots)] {
                match lines {
                    Ok(lines) => assert!(lines.iter().all(|l| !l.contains("ln -s")), "{bad}"),
                    Err(reason) => assert_eq!(reason, Reason::InvalidTarget, "{bad}"),
                }
            }
        }
        for bad in [
            "$(x).service",
            "a b.service",
            "-x.service",
            "x.mount",
            "x/y.service",
        ] {
            std::fs::write(&file, text.replace(SERVICE, bad)).unwrap();
            assert_eq!(
                undo_commands(&id, &w.f.roots),
                Err(Reason::InvalidTarget),
                "{bad}"
            );
            // Nor does the undo run it.
            assert_eq!(w.undo(&id).reason, Some(Reason::InvalidTarget), "{bad}");
        }
        std::fs::write(&file, &text).unwrap();
        assert!(undo_commands(&id, &w.f.roots).is_ok());
    }

    #[test]
    fn the_kill_switch_refuses_new_actions() {
        let mut w = World::new();
        w.f.roots.enabled = false;
        refused_with(&w.act(&[dis(SERVICE)], false), Reason::Disabled);
        refused_with(&w.act(&[dis(SERVICE)], true), Reason::Disabled);
        assert!(w.mgr.calls().is_empty());
    }

    #[test]
    fn a_mixed_batch_is_refused() {
        let w = World::new();
        refused_with(
            &w.act(
                &[dis(SERVICE), env("com.example.Chat", "A", Some("1"))],
                false,
            ),
            Reason::InvalidTarget,
        );
        refused_with(
            &w.act(
                &[env("com.example.Chat", "A", Some("1")), stop(SERVICE)],
                true,
            ),
            Reason::InvalidTarget,
        );
        assert!(w.mgr.calls().is_empty());
        assert!(!w.f.roots.journal.exists());
    }

    #[test]
    fn a_store_without_a_manager_refuses_unit_actions() {
        let f = Fixture::new("unit-actions");
        for dry in [true, false] {
            refused_with(&f.run(&[dis(SERVICE)], dry), Reason::InvalidTarget);
        }
        assert!(!f.roots.journal.exists());
    }

    #[test]
    fn an_undo_without_a_manager_writes_nothing() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE)], false));
        let tree = w.f.tree();
        // The portal alone, as a service without a manager has it.
        refused_with(&w.f.undo(&id), Reason::InvalidTarget);
        assert_eq!(w.f.tree(), tree);
        assert_eq!(w.listed().len(), 1);
    }

    #[test]
    fn nothing_to_change_is_already_and_bad_states_and_clashes_are_refused() {
        let w = World::new();
        w.mgr.set(SERVICE, Some("disabled"), Some("inactive"));
        let result = w.act(&[dis(SERVICE), stop(SERVICE)], false);
        assert_eq!(result.status, ResultStatus::Already, "{result:?}");
        assert!(w.mgr.calls().is_empty());
        assert!(!w.f.roots.journal.exists());

        // Part of a batch that is a no-op leaves the rest.
        let id = applied(&w.act(&[dis(SERVICE), mask(SOCKET)], false));
        let record = w.record(&id);
        assert_eq!(record.effects.len(), 1);

        w.mgr.set(SOCKET, Some("static"), None);
        refused_with(&w.act(&[dis(SOCKET)], false), Reason::InvalidTarget);
        w.mgr.set(SOCKET, Some("linked"), None);
        refused_with(&w.act(&[mask(SOCKET)], false), Reason::InvalidTarget);
        refused_with(
            &w.act(&[mask(SERVICE), dis(SERVICE)], false),
            Reason::InvalidTarget,
        );
        refused_with(
            &w.act(&[stop(SERVICE), stop(SERVICE)], false),
            Reason::InvalidTarget,
        );
        refused_with(
            &w.act(&[stop("nothing.service")], false),
            Reason::InvalidTarget,
        );
        refused_with(
            &w.act(&[stop("bad name.service")], false),
            Reason::InvalidTarget,
        );
        w.mgr.set(SERVICE, None, Some("maintenance"));
        refused_with(&w.act(&[stop(SERVICE)], false), Reason::InvalidTarget);
    }

    #[test]
    fn a_stop_still_going_is_applied_with_a_warning_and_its_undo_accepts_inactive() {
        let w = World::new();
        w.mgr.slow_stop.borrow_mut().push(SERVICE.to_owned());
        let result = w.act(&[stop(SERVICE)], false);
        let id = applied(&result);
        assert_eq!(result.warnings, [Warning::Stopping]);
        let Effect::Unit { after, .. } = &result.effects[0] else {
            panic!("{result:?}");
        };
        assert_eq!(after.active, "deactivating");
        let record = w.record(&id);
        let JEffect::Unit { after, .. } = &record.effects[0] else {
            panic!("{record:?}");
        };
        assert_eq!(after.active, "deactivating");

        // It ended in the meantime.
        w.mgr.set(SERVICE, None, Some("inactive"));
        w.mgr.forget_calls();
        let undone = w.undo(&id);
        applied(&undone);
        assert!(undone.warnings.is_empty());
        assert_eq!(w.mgr.calls(), lines(&["start system avahi-daemon.service"]));
        assert_eq!(w.mgr.state_of(SERVICE).1, "active");

        // Or it is still going when the person undoes it.
        let id = applied(&w.act(&[stop(SERVICE)], false));
        assert_eq!(w.mgr.state_of(SERVICE).1, "deactivating");
        applied(&w.undo(&id));
        assert_eq!(w.mgr.state_of(SERVICE).1, "active");
    }

    #[test]
    fn an_unreachable_user_manager_fails_with_bus_and_system_units_go_on() {
        let w = World::new();
        w.mgr.bus_down.set(Some(Scope::User));
        let user = Action::UnitStop {
            scope: Scope::User,
            unit: WIRE.to_owned(),
        };
        let result = w.act(std::slice::from_ref(&user), false);
        assert_eq!(
            (result.status, result.reason),
            (ResultStatus::Failed, Some(Reason::Bus))
        );
        applied(&w.act(&[stop(SERVICE)], false));
    }

    #[test]
    fn a_denied_call_is_the_result_and_leaves_nothing() {
        // A manager that refuses every call, as polkit does without an answer.
        struct Denying<'a>(&'a Fake);
        impl UnitManager for Denying<'_> {
            fn graph(&self, scope: Scope) -> Result<UnitGraph, Reason> {
                self.0.graph(scope)
            }
            fn own_units(&self) -> Vec<String> {
                Vec::new()
            }
            fn extra_protected(&self) -> Vec<String> {
                Vec::new()
            }
            fn disable(&self, _: Scope, _: &str) -> Result<Vec<LinkChange>, Fail> {
                Err((ResultStatus::Denied, Reason::Bus))
            }
            fn enable(&self, s: Scope, u: &str) -> Result<Vec<LinkChange>, Fail> {
                self.0.enable(s, u)
            }
            fn mask(&self, s: Scope, u: &str) -> Result<Vec<LinkChange>, Fail> {
                self.0.mask(s, u)
            }
            fn unmask(&self, s: Scope, u: &str) -> Result<Vec<LinkChange>, Fail> {
                self.0.unmask(s, u)
            }
            fn reload(&self, s: Scope) -> Result<(), Fail> {
                self.0.reload(s)
            }
            fn stop(&self, s: Scope, u: &str) -> Result<Stopped, Fail> {
                self.0.stop(s, u)
            }
            fn start(&self, s: Scope, u: &str) -> Result<(), Fail> {
                self.0.start(s, u)
            }
            fn state(&self, s: Scope, u: &str) -> Result<UnitStateWire, Reason> {
                self.0.state(s, u)
            }
        }
        struct DeniedStore<'a>(Denying<'a>, &'a FakePortal);
        impl PortalStore for DeniedStore<'_> {
            fn units(&self) -> Option<&dyn UnitManager> {
                Some(&self.0)
            }
            fn lookup(&self, t: &str, i: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
                self.1.lookup(t, i)
            }
            fn set(&self, t: &str, i: &str, a: &str, v: &[String]) -> Result<(), Reason> {
                self.1.set(t, i, a, v)
            }
            fn delete(&self, t: &str, i: &str, a: &str) -> Result<(), Reason> {
                self.1.delete(t, i, a)
            }
        }
        let w = World::new();
        let store = DeniedStore(Denying(&w.mgr), &w.f.portal);
        let result = crate::actions::run(&[dis(SERVICE)], false, &w.f.roots, &store, NOW);
        assert_eq!(result.status, ResultStatus::Denied, "{result:?}");
        assert!(w.listed().is_empty());
        assert_eq!(w.mgr.state_of(SERVICE).0, "enabled");
    }

    fn plain(path: &str, dest: &str, kind: &str) -> LinkChange {
        LinkChange {
            kind: kind.to_owned(),
            path: path.to_owned(),
            dest: dest.to_owned(),
        }
    }

    #[test]
    fn undoing_an_undo_refuses_a_unit_that_became_protected() {
        let w = World::new();
        let id = applied(&w.act(&[stop(SERVICE)], false));
        let undo = applied(&w.undo(&id));
        *w.mgr.extra.borrow_mut() = vec![SERVICE.to_owned()];
        w.mgr.forget_calls();
        let result = w.undo(&undo);
        refused_with(&result, Reason::Protected);
        assert_eq!(result.protected_by, [SERVICE]);
        assert!(w.mgr.calls().is_empty());
        assert_eq!(w.listed().len(), 2);
        assert_eq!(w.mgr.state_of(SERVICE).1, "active");
    }

    #[test]
    fn undo_of_a_socket_and_service_stop_starts_the_socket_first() {
        let w = World::new();
        let id = applied(&w.act(&[stop(SERVICE), stop(SOCKET)], false));
        w.mgr.forget_calls();
        applied(&w.undo(&id));
        assert_eq!(
            w.mgr.calls(),
            lines(&[
                "start system avahi-daemon.socket",
                "start system avahi-daemon.service",
            ])
        );
    }

    #[test]
    fn undo_runs_only_the_ops_that_still_hold() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE), stop(SERVICE)], false));
        // A trigger started it again; the disable is still there.
        w.mgr.set(SERVICE, None, Some("active"));
        w.mgr.forget_calls();
        let result = w.undo(&id);
        applied(&result);
        assert_eq!(
            w.mgr.calls(),
            lines(&["enable system avahi-daemon.service", "reload system"])
        );
        assert_eq!(w.mgr.state_of(SERVICE), ("enabled".into(), "active".into()));
        assert_eq!(
            w.listed(),
            [
                (id, JournalState::Undone),
                ("j-000002".to_owned(), JournalState::Applied)
            ]
        );
        let undo = w.record("j-000002");
        let JEffect::Unit { ops, .. } = &undo.effects[0] else {
            panic!("{undo:?}");
        };
        assert_eq!(ops, &[UnitOp::Disable]);

        // An op that is neither at its after nor at its before refuses the whole record.
        let id = applied(&w.act(&[mask(SOCKET), stop(SOCKET)], false));
        w.mgr.set(SOCKET, Some("static"), Some("active"));
        w.mgr.forget_calls();
        refused_with(&w.undo(&id), Reason::ChangedSince);
        assert!(w.mgr.calls().is_empty());
    }

    #[test]
    fn failed_and_inactive_are_the_same_stopped_state_for_an_undo() {
        let w = World::new();
        let id = applied(&w.act(&[stop(SOCKET)], false));
        let mut record = w.record(&id);
        let JEffect::Unit { after, .. } = &mut record.effects[0] else {
            panic!("{record:?}");
        };
        "failed".clone_into(&mut after.active);
        journal::rewrite(&w.f.roots, &record).unwrap();
        w.mgr.forget_calls();
        applied(&w.undo(&id));
        assert_eq!(w.mgr.calls(), lines(&["start system avahi-daemon.socket"]));

        // Recorded still going down, live already failed.
        w.mgr.slow_stop.borrow_mut().push(SERVICE.to_owned());
        let id = applied(&w.act(&[stop(SERVICE)], false));
        w.mgr.set(SERVICE, None, Some("failed"));
        w.mgr.forget_calls();
        applied(&w.undo(&id));
        assert_eq!(w.mgr.calls(), lines(&["start system avahi-daemon.service"]));
    }

    fn also_world() -> (World, String) {
        let w = World::new();
        let wants = "/etc/systemd/system/multi-user.target.wants/avahi-daemon.service";
        let sockets = "/etc/systemd/system/sockets.target.wants/avahi-daemon.socket";
        let alias = "/etc/systemd/system/dbus-org.freedesktop.Avahi.service";
        let dest = "/usr/lib/systemd/system/avahi-daemon.service";
        let sdest = "/usr/lib/systemd/system/avahi-daemon.socket";
        w.mgr.disable_links.borrow_mut().insert(
            SERVICE.to_owned(),
            vec![
                plain(wants, dest, "unlink"),
                plain(sockets, sdest, "unlink"),
                plain(alias, dest, "unlink"),
            ],
        );
        w.mgr
            .disable_links
            .borrow_mut()
            .insert(SOCKET.to_owned(), Vec::new());
        w.mgr
            .enable_links_of
            .borrow_mut()
            .insert(SOCKET.to_owned(), vec![plain(sockets, sdest, "symlink")]);
        w.mgr.enable_links_of.borrow_mut().insert(
            SERVICE.to_owned(),
            vec![plain(wants, dest, "symlink"), plain(alias, dest, "symlink")],
        );
        let id = applied(&w.act(&[dis(SERVICE), dis(SOCKET)], false));
        (w, id)
    }

    #[test]
    fn links_that_move_between_units_do_not_make_install_differ() {
        let (w, id) = also_world();
        let result = w.undo(&id);
        applied(&result);
        assert!(result.warnings.is_empty(), "{result:?}");

        // A link that is really different still warns.
        let (w, id) = also_world();
        w.mgr.enable_links_of.borrow_mut().insert(
            SERVICE.to_owned(),
            vec![
                plain(
                    "/etc/systemd/system/graphical.target.wants/avahi-daemon.service",
                    "/usr/lib/systemd/system/avahi-daemon.service",
                    "symlink",
                ),
                plain(
                    "/etc/systemd/system/dbus-org.freedesktop.Avahi.service",
                    "/usr/lib/systemd/system/avahi-daemon.service",
                    "symlink",
                ),
            ],
        );
        let result = w.undo(&id);
        applied(&result);
        assert_eq!(result.warnings, [Warning::InstallDiffers]);
    }

    #[test]
    fn link_lines_print_the_removed_links_of_any_record_state() {
        let w = World::new();
        let id = applied(&w.act(&batch(), false));
        let (service, socket) = (link("x", SERVICE), link("x", SOCKET));
        let want = vec![
            format!("sudo ln -s {} {}", socket.dest, socket.path),
            format!("sudo ln -s {} {}", service.dest, service.path),
        ];
        assert_eq!(link_lines(&id, &w.f.roots).unwrap(), want);
        // Undone, it still prints; the undo record, which removed nothing, prints nothing.
        let undo = applied(&w.undo(&id));
        assert_eq!(link_lines(&id, &w.f.roots).unwrap(), want);
        assert_eq!(link_lines(&undo, &w.f.roots).unwrap(), Vec::<String>::new());
        // A user record has no `sudo`; an unlink without a destination is left out.
        let user = applied(&w.act(
            &[Action::UnitDisable {
                scope: Scope::User,
                unit: WIRE.to_owned(),
            }],
            false,
        ));
        let path = link("x", WIRE);
        assert_eq!(
            link_lines(&user, &w.f.roots).unwrap(),
            [format!("ln -s {} {}", path.dest, path.path)]
        );
        let masked = applied(&w.act(&[mask(SOCKET)], false));
        assert!(link_lines(&masked, &w.f.roots).unwrap().is_empty());
        assert_eq!(
            link_lines("j-000099", &w.f.roots),
            Err(Reason::InvalidTarget)
        );
    }

    #[test]
    fn a_link_that_cannot_be_printed_does_not_hide_the_others() {
        let w = World::new();
        let id = applied(&w.act(&batch(), false));
        let file = w.f.roots.journal.join(format!("{id}.json"));
        let text = std::fs::read_to_string(&file).unwrap();
        let path = link("x", SERVICE).path;
        std::fs::write(&file, text.replace(&path, "/etc/x; rm -rf /")).unwrap();
        let socket = link("x", SOCKET);
        assert_eq!(
            link_lines(&id, &w.f.roots).unwrap(),
            [format!("sudo ln -s {} {}", socket.dest, socket.path)]
        );
        let by_hand = undo_commands(&id, &w.f.roots).unwrap();
        assert!(by_hand.contains(&format!("sudo ln -s {} {}", socket.dest, socket.path)));
        assert!(by_hand.iter().all(|l| !l.contains("rm -rf")));
    }

    #[test]
    fn a_unit_that_was_going_down_before_counts_as_stopped_on_the_before_side() {
        let w = World::new();
        w.mgr.slow_stop.borrow_mut().push(SERVICE.to_owned());
        let id = applied(&w.act(&[stop(SERVICE)], false));
        let undo = applied(&w.undo(&id));
        // The undo record's before is `deactivating`; the unit ended by itself since.
        w.mgr.set(SERVICE, None, Some("inactive"));
        w.mgr.forget_calls();
        let again = w.undo(&undo);
        assert_eq!(again.status, ResultStatus::Already, "{again:?}");
        assert!(w.mgr.calls().is_empty());
    }

    fn unit_effect(reversed: bool, kind: &str, path: &str) -> JEffect {
        JEffect::Unit {
            scope: SYS,
            unit: SERVICE.to_owned(),
            ops: vec![UnitOp::Disable],
            before: UnitStateWire {
                enabled: "enabled".to_owned(),
                active: "active".to_owned(),
            },
            after: UnitStateWire {
                enabled: "disabled".to_owned(),
                active: "active".to_owned(),
            },
            links: vec![plain(path, "/usr/lib/systemd/system/x.service", kind)],
            reversed,
            stop_rank: 0,
        }
    }

    #[test]
    fn only_the_original_side_of_a_disable_counts_for_the_links() {
        // An undo record on the original side runs the other way: its links are not removals.
        let original = [unit_effect(
            true,
            "unlink",
            "/etc/systemd/system/a.wants/x.service",
        )];
        let redone = [unit_effect(
            false,
            "symlink",
            "/etc/systemd/system/b.wants/x.service",
        )];
        assert!(!install_differs(&original, &redone));
        // A normal pair that differs still does.
        let original = [unit_effect(
            false,
            "unlink",
            "/etc/systemd/system/a.wants/x.service",
        )];
        let redone = [unit_effect(
            true,
            "symlink",
            "/etc/systemd/system/b.wants/x.service",
        )];
        assert!(install_differs(&original, &redone));
    }

    #[test]
    fn a_record_is_a_redo_when_it_undoes_another() {
        let w = World::new();
        let id = applied(&w.act(&[dis(SERVICE)], false));
        let undo = applied(&w.undo(&id));
        assert!(!is_redo(&id, &w.f.roots));
        assert!(is_redo(&undo, &w.f.roots));
        // Undoing the undo again is a plain undo, not a redo.
        let again = applied(&w.undo(&undo));
        assert!(!is_redo(&again, &w.f.roots));
        assert!(!is_redo("j-000099", &w.f.roots));
        assert!(!is_redo("../x", &w.f.roots));
    }
}
