//! The change journal: one record per applied batch or undo, with the whole values needed to undo it
//! (`AppImage` store switches included).

use std::path::PathBuf;

use calisto_proto::{
    Action, ActionResult, JournalItem, JournalState, JournalSummary, Reason, ResultStatus,
};
use serde::{Deserialize, Serialize};

use crate::actions::{Fail, JEffect, PortalStore, Roots, Side, execute, failed, matches, refused};
use crate::fsutil::{create_dir_mode, read_capped, write_atomic_mode};

const MAX_RECORD_BYTES: u64 = 1024 * 1024;
/// Records that keep their bytes, newest first; older ones can no longer be undone.
const KEEP_BYTES: usize = 256;
const MAX_RECORDS: usize = 2048;
const MAX_LISTED: usize = 256;
const MAX_DIR_ENTRIES: usize = 100_000;
const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Record {
    pub id: String,
    pub at: String,
    pub state: JournalState,
    pub undo_of: Option<String>,
    /// False once the bytes were dropped: the record is history only.
    pub retained: bool,
    pub actions: Vec<Action>,
    pub effects: Vec<JEffect>,
}

impl Record {
    /// A record not yet written: its id is set by `commit`.
    pub(crate) fn new(
        at: &str,
        undo_of: Option<String>,
        actions: Vec<Action>,
        effects: Vec<JEffect>,
    ) -> Record {
        Record {
            id: id_of(0),
            at: at.to_owned(),
            state: JournalState::Applied,
            undo_of,
            retained: true,
            actions,
            effects,
        }
    }

    /// Access taken away is not given back: the person hands the file over again.
    fn never_undoable(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, Action::HandedWithdraw { .. }))
    }

    fn strip(&mut self) {
        self.retained = false;
        self.effects.iter_mut().for_each(JEffect::strip);
    }
}

fn id_of(n: u64) -> String {
    format!("j-{n:06}")
}

fn digits(text: &str) -> Option<u64> {
    if (6..=18).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().ok()
    } else {
        None
    }
}

/// `j-000042` only: the id builds a path, so nothing else may pass.
fn parse_id(id: &str) -> Option<u64> {
    let n = digits(id.strip_prefix("j-")?)?;
    (id_of(n) == id).then_some(n)
}

fn parse_name(name: &str) -> Option<u64> {
    digits(name.strip_prefix("j-")?.strip_suffix(".json")?)
}

fn record_path(roots: &Roots, n: u64) -> PathBuf {
    roots.journal.join(format!("{}.json", id_of(n)))
}

/// Record numbers present, oldest first. A missing directory is none.
fn numbers(roots: &Roots) -> Result<Vec<u64>, Reason> {
    let entries = match std::fs::read_dir(&roots.journal) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(Reason::Io),
    };
    let mut found: Vec<u64> = entries
        .flatten()
        .take(MAX_DIR_ENTRIES)
        .filter_map(|e| parse_name(e.file_name().to_str()?))
        .collect();
    found.sort_unstable();
    Ok(found)
}

fn read_record(roots: &Roots, n: u64) -> Option<Record> {
    let bytes = read_capped(&record_path(roots, n), MAX_RECORD_BYTES).ok()?;
    let record: Record = serde_json::from_slice(&bytes).ok()?;
    (record.id == id_of(n)).then_some(record)
}

fn encode(record: &Record) -> Result<Vec<u8>, Fail> {
    let bytes = serde_json::to_vec(record).map_err(|_| failed(Reason::Io))?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(refused(Reason::TooLarge));
    }
    Ok(bytes)
}

/// A batch whose record would pass 1 MiB is refused before anything is written.
pub(crate) fn check_size(record: &Record) -> Result<(), Fail> {
    encode(record).map(|_| ())
}

/// Holds the journal for one change or undo: two writers (the service and `calisto undo`) would
/// otherwise pick the same record number. The lock goes with the file handle.
pub(crate) fn lock(roots: &Roots) -> Result<std::fs::File, Fail> {
    create_dir_mode(&roots.journal, DIR_MODE).map_err(|_| failed(Reason::Io))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(roots.journal.join(".lock"))
        .map_err(|_| failed(Reason::Io))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|_| failed(Reason::Io))?;
    Ok(file)
}

fn write_record(roots: &Roots, record: &Record, n: u64) -> Result<(), Fail> {
    let bytes = encode(record)?;
    create_dir_mode(&roots.journal, DIR_MODE).map_err(|_| failed(Reason::Io))?;
    write_atomic_mode(&record_path(roots, n), &bytes, FILE_MODE).map_err(|_| failed(Reason::Io))
}

/// Writes the record under the next id. The caller holds the lock.
pub(crate) fn begin(roots: &Roots, record: &mut Record) -> Result<(), Fail> {
    let next = numbers(roots).map_err(failed)?.last().map_or(1, |n| n + 1);
    record.id = id_of(next);
    write_record(roots, record, next)
}

/// Writes a record that already has its id again, with the effects it now holds.
pub(crate) fn rewrite(roots: &Roots, record: &Record) -> Result<(), Fail> {
    let n = parse_id(&record.id).ok_or(refused(Reason::InvalidTarget))?;
    write_record(roots, record, n)
}

/// Removes a record whose change did not happen.
pub(crate) fn discard(roots: &Roots, id: &str) {
    if let Some(n) = parse_id(id) {
        let _ = std::fs::remove_file(record_path(roots, n));
    }
}

/// The record of a canonical id, as written.
pub(crate) fn find(roots: &Roots, id: &str) -> Option<Record> {
    parse_id(id).and_then(|n| read_record(roots, n))
}

/// Writes the record under the next id, then runs its effects. Any failure puts back what was
/// written, removes the record and says why.
pub(crate) fn commit(
    roots: &Roots,
    portal: &dyn PortalStore,
    record: &mut Record,
) -> Result<(), Fail> {
    begin(roots, record)?;
    let next = parse_id(&record.id).ok_or(refused(Reason::InvalidTarget))?;
    if let Err(stopped) = execute(&record.effects, Side::After, roots, portal) {
        if stopped.complete {
            let _ = std::fs::remove_file(record_path(roots, next));
        }
        return Err(failed(stopped.reason));
    }
    Ok(())
}

/// Records a withdrawal of handed files before it happens, and says its id. It holds no effect:
/// no undo gives the access back.
///
/// # Errors
/// `io` or `too_large`: nothing is recorded, so nothing may be withdrawn.
pub fn record_withdrawal(roots: &Roots, action: &Action, now: &str) -> Result<String, Reason> {
    let _held = lock(roots).map_err(|(_, reason)| reason)?;
    let mut record = Record::new(now, None, vec![action.clone()], Vec::new());
    begin(roots, &mut record).map_err(|(_, reason)| reason)?;
    prune(roots);
    Ok(record.id)
}

/// Removes the record of a withdrawal that withdrew nothing.
pub fn discard_withdrawal(roots: &Roots, id: &str) {
    if let Ok(_held) = lock(roots) {
        discard(roots, id);
    }
}

/// Drops the oldest files past 2048 and the bytes of the records past the newest 256.
pub(crate) fn prune(roots: &Roots) {
    let Ok(mut all) = numbers(roots) else { return };
    if all.len() > MAX_RECORDS {
        let excess = all.len() - MAX_RECORDS;
        for n in all.drain(..excess) {
            let _ = std::fs::remove_file(record_path(roots, n));
        }
    }
    let Some(cut) = all.len().checked_sub(KEEP_BYTES) else {
        return;
    };
    // Walk down from the newest record past the cut; older ones were stripped by earlier runs.
    for &n in all[..cut].iter().rev() {
        match read_record(roots, n) {
            Some(mut record) if record.retained => {
                record.strip();
                let _ = write_record(roots, &record, n);
            }
            Some(_) => break,
            None => {}
        }
    }
}

fn summary(action: &Action) -> JournalSummary {
    let app = match action {
        Action::FlatpakEntry { app, .. }
        | Action::FlatpakBus { app, .. }
        | Action::FlatpakEnv { app, .. }
        | Action::FlatpakReset { app }
        | Action::ConnectionNotify { app, .. }
        | Action::DestinationAck { app, .. } => Some(app.clone()),
        Action::PortalSet { app, .. } | Action::PortalDelete { app, .. } => {
            (!app.is_empty()).then(|| app.clone())
        }
        Action::AurApprove { pkgbase, .. } | Action::AurReject { pkgbase, .. } => {
            Some(pkgbase.clone())
        }
        Action::ProfileSet { name, .. }
        | Action::ProfilePath { name, .. }
        | Action::ProfilePortal { name, .. }
        | Action::ProfileBus { name, .. }
        | Action::ProfileRemove { name }
        | Action::AppimageUpdate { name }
        | Action::AppimageRollback { name }
        | Action::AppimageRemove { name }
        | Action::AppimageKeyAccept { name, .. }
        | Action::AppimageKeyReject { name }
        | Action::AppimageCancel { name }
        | Action::AppimageDismiss { name }
        | Action::HandedWithdraw { name, .. } => Some(name.clone()),
        Action::ProfileCreate { entry } => Some(entry.clone()),
        Action::DriftAck { .. }
        | Action::Panic { .. }
        | Action::UnitDisable { .. }
        | Action::UnitMask { .. }
        | Action::UnitStop { .. }
        | Action::QuarantineRestore { .. }
        | Action::QuarantineMove { .. }
        | Action::ScanAllowRevoke { .. }
        | Action::ScanPathAdd { .. }
        | Action::ScanPathRemove { .. }
        | Action::AppimageInstall { .. } => None,
    };
    let unit = match action {
        Action::UnitDisable { scope, unit }
        | Action::UnitMask { scope, unit }
        | Action::UnitStop { scope, unit } => {
            Some(format!("{}:{unit}", crate::units::scope_word(*scope)))
        }
        _ => None,
    };
    JournalSummary {
        kind: action.kind(),
        app,
        unit,
    }
}

/// Every readable record, oldest first.
pub(crate) fn records(roots: &Roots) -> impl Iterator<Item = Record> + '_ {
    numbers(roots)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|n| read_record(roots, n))
}

/// The newest 256 records, oldest first. A broken file is skipped.
#[must_use]
pub fn list(roots: &Roots) -> Vec<JournalItem> {
    let all = numbers(roots).unwrap_or_default();
    let start = all.len().saturating_sub(MAX_LISTED);
    all[start..]
        .iter()
        .filter_map(|&n| read_record(roots, n))
        .map(|record| JournalItem {
            undoable: record.retained
                && record.state == JournalState::Applied
                && !record.never_undoable(),
            key: record.id,
            at: record.at,
            summary: record.actions.iter().map(summary).collect(),
            state: record.state,
        })
        .collect()
}

/// Ids `undo --all` walks: applied records that keep their bytes and are not themselves an undo,
/// newest first. Undoing an undo would put a change back. A record that moved a file into or out of
/// quarantine is left out: giving a virus back is one named file at a time (`quarantine restore`).
#[must_use]
pub fn undoable_originals(roots: &Roots) -> Vec<String> {
    let all = numbers(roots).unwrap_or_default();
    let start = all.len().saturating_sub(MAX_LISTED);
    all[start..]
        .iter()
        .rev()
        .filter_map(|&n| read_record(roots, n))
        .filter(|r| r.retained && r.state == JournalState::Applied && r.undo_of.is_none())
        .filter(|r| !r.never_undoable())
        .filter(|r| {
            !r.effects
                .iter()
                .any(|e| matches!(e, JEffect::Quarantine { .. }))
        })
        .map(|r| r.id)
        .collect()
}

pub(crate) fn set_state(roots: &Roots, id: &str, state: JournalState) {
    let Some(n) = parse_id(id) else { return };
    if let Some(mut record) = read_record(roots, n) {
        record.state = state;
        let _ = write_record(roots, &record, n);
    }
}

/// The original is undone; the record it undid, if it was an undo, is applied again.
pub(crate) fn mark_undone(roots: &Roots, original: &Record) {
    set_state(roots, &original.id, JournalState::Undone);
    if let Some(earlier) = original.undo_of.as_deref() {
        set_state(roots, earlier, JournalState::Applied);
    }
}

/// Restores what the record changed, as one new record that can itself be undone. It refuses with
/// `changed_since` unless every target still holds what the record wrote, and then writes nothing.
#[must_use]
pub fn undo(id: &str, roots: &Roots, portal: &dyn PortalStore, now: &str) -> ActionResult {
    let fail = |(status, reason): Fail| ActionResult::failure(status, reason, false);
    if !roots.enabled {
        return fail(refused(Reason::Disabled));
    }
    if !roots.journal.is_dir() {
        return fail(refused(Reason::InvalidTarget));
    }
    let _held = match lock(roots) {
        Ok(file) => file,
        Err(f) => return fail(f),
    };
    let Some(original) = parse_id(id).and_then(|n| read_record(roots, n)) else {
        return fail(refused(Reason::InvalidTarget));
    };
    if original.state != JournalState::Applied
        || !original.retained
        || original.never_undoable()
        || !original.effects.iter().all(JEffect::is_sane)
    {
        return fail(refused(Reason::InvalidTarget));
    }
    // Unit records restore through the manager, with their own checks and order.
    if original
        .effects
        .iter()
        .any(|e| matches!(e, JEffect::Unit { .. }))
    {
        return crate::unit_actions::undo(&original, roots, portal, now);
    }
    // Known-set changes need the session's store: without it nothing is written, not even a record.
    if portal.known().is_none()
        && original
            .effects
            .iter()
            .any(|e| matches!(e, JEffect::Known { .. }))
    {
        return fail(refused(Reason::InvalidTarget));
    }
    if portal.aur().is_none()
        && original
            .effects
            .iter()
            .any(|e| matches!(e, JEffect::AurApproval { .. } | JEffect::AurPending { .. }))
    {
        return fail(refused(Reason::InvalidTarget));
    }
    // An AppImage's links need its extractor: without one nothing is written.
    let moves_appimage = original
        .effects
        .iter()
        .any(|e| matches!(e, JEffect::AppimageSwitch { .. }));
    if moves_appimage && portal.appimages().is_none() {
        return fail(refused(Reason::InvalidTarget));
    }
    // A target already at `before` is fine: a batch that stopped half way and could not put
    // everything back leaves its record behind, and undoing it must finish the job.
    for effect in original.effects.iter().rev() {
        let at_after = matches(effect, Side::After, roots, portal);
        let held = match at_after {
            Ok(false) => matches(effect, Side::Before, roots, portal),
            other => other,
        };
        match held {
            Ok(true) => {}
            Ok(false) => return fail(refused(Reason::ChangedSince)),
            Err(reason) => return fail(failed(reason)),
        }
    }
    if !crate::appimage::plan::restorable(&original.effects) {
        return fail(refused(Reason::ChangedSince));
    }
    let effects: Vec<JEffect> = original
        .effects
        .iter()
        .rev()
        .map(|effect| effect.swapped().settled())
        .collect();
    let mut record = Record::new(
        now,
        Some(original.id.clone()),
        original.actions.clone(),
        effects,
    );
    if let Err(f) = check_size(&record) {
        return fail(f);
    }
    if let Err(f) = commit(roots, portal, &mut record) {
        return fail(f);
    }
    mark_undone(roots, &original);
    prune(roots);
    if let Some(trees) = portal.appimages() {
        crate::appimage::plan::tidy(&record.effects, trees);
    }
    ActionResult {
        status: ResultStatus::Applied,
        dry_run: false,
        undo_id: Some(record.id),
        reason: None,
        warnings: Vec::new(),
        effects: record.effects.iter().flat_map(JEffect::wire).collect(),
        protected_by: Vec::new(),
        job: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::support::*;
    use calisto_proto::{ActionKind, EntryState, Permission};
    use std::os::unix::fs::PermissionsExt;

    const CHAT: &str = "com.example.Chat";

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn ids_are_canonical_or_refused() {
        assert_eq!(parse_id("j-000042"), Some(42));
        for bad in [
            "j-42",
            "j-0000042",
            "../j-000042",
            "j-000042.json",
            "j-00004a",
            "",
            "j-",
        ] {
            assert_eq!(parse_id(bad), None, "{bad}");
        }
        assert_eq!(parse_name("j-000042.json"), Some(42));
        assert_eq!(parse_name("j-000042.json.tmp"), None);
    }

    #[test]
    fn records_are_private_and_listed_oldest_first_with_a_summary() {
        let f = Fixture::new("journal");
        f.write(CHAT, "[Context]\nsockets=x11;\n");
        f.portal.put("devices", "camera", CHAT, &["yes"]);
        let one = f.run(
            &[
                env(CHAT, "A", Some("1")),
                portal_delete("devices", "camera", CHAT),
            ],
            false,
        );
        let two = f.run(
            &[Action::DriftAck {
                key: "k".to_owned(),
            }],
            false,
        );
        assert_eq!(two.status, ResultStatus::Refused);
        let three = f.run(
            &[entry(CHAT, Permission::Devices, "dri", EntryState::Grant)],
            false,
        );
        assert_eq!(one.undo_id.as_deref(), Some("j-000001"));
        assert_eq!(three.undo_id.as_deref(), Some("j-000002"));
        let items = list(&f.roots);
        assert_eq!(
            items.iter().map(|i| i.key.as_str()).collect::<Vec<_>>(),
            ["j-000001", "j-000002"]
        );
        assert_eq!(items[0].at, NOW);
        assert_eq!(items[0].state, JournalState::Applied);
        assert!(items[0].undoable);
        assert_eq!(
            items[0].summary,
            vec![
                JournalSummary {
                    kind: ActionKind::FlatpakEnv,
                    app: Some(CHAT.to_owned()),
                    unit: None,
                },
                JournalSummary {
                    kind: ActionKind::PortalDelete,
                    app: Some(CHAT.to_owned()),
                    unit: None,
                },
            ]
        );
        assert_eq!(mode(&f.roots.journal), 0o700);
        assert_eq!(mode(&f.roots.journal.join("j-000001.json")), 0o600);
        std::fs::write(f.roots.journal.join("j-000003.json"), b"{broken").unwrap();
        std::fs::write(f.roots.journal.join("notes.txt"), b"x").unwrap();
        assert_eq!(list(&f.roots).len(), 2);
        let next = f.run(&[env(CHAT, "B", Some("1"))], false);
        assert_eq!(next.undo_id.as_deref(), Some("j-000004"));
    }

    #[test]
    fn an_ack_is_listed_without_an_app() {
        let f = Fixture::new("journal");
        crate::drift::write_state(&f.roots.drift_state, &vec![drift_item("k")]).unwrap();
        applied_id(&f.run(
            &[Action::DriftAck {
                key: "k".to_owned(),
            }],
            false,
        ));
        let items = list(&f.roots);
        assert_eq!(items[0].summary[0].kind, ActionKind::DriftAck);
        assert_eq!(items[0].summary[0].app, None);
    }

    fn applied_id(r: &ActionResult) -> String {
        assert_eq!(r.status, ResultStatus::Applied, "{r:?}");
        r.undo_id.clone().unwrap()
    }

    #[test]
    fn undo_refuses_when_the_target_changed() {
        let f = Fixture::new("journal");
        f.write(CHAT, "[Context]\nsockets=x11;\n");
        f.portal.put("devices", "camera", CHAT, &["yes"]);
        crate::drift::write_state(&f.roots.drift_state, &vec![drift_item("k")]).unwrap();

        // A file edited after the change.
        let id = applied_id(&f.run(&[env(CHAT, "A", Some("1"))], false));
        let edited = "[Context]\nsockets=x11;\n[Environment]\nA=1\nB=2\n";
        f.write(CHAT, edited);
        let tree = f.tree();
        let r = f.undo(&id);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::ChangedSince))
        );
        assert!(r.effects.is_empty());
        assert_eq!(f.tree(), tree);
        assert_eq!(list(&f.roots).len(), 1);

        // An override deleted by hand, and a link where it was.
        let id = applied_id(&f.run(&[env(CHAT, "C", Some("1"))], false));
        std::fs::remove_file(f.path(CHAT)).unwrap();
        let r = f.undo(&id);
        assert_eq!(r.reason, Some(Reason::ChangedSince));
        assert!(!f.path(CHAT).exists());
        std::os::unix::fs::symlink("/etc/hostname", f.path(CHAT)).unwrap();
        assert_eq!(f.undo(&id).reason, Some(Reason::ChangedSince));
        std::fs::remove_file(f.path(CHAT)).unwrap();

        // A portal value changed elsewhere: nothing is restored, not even the file that still matches.
        f.write("com.example.Other", "[Context]\nsockets=x11;\n");
        let id = applied_id(&f.run(
            &[
                env("com.example.Other", "A", Some("1")),
                portal_set("devices", "camera", CHAT, &["no"]),
            ],
            false,
        ));
        f.portal.put("devices", "camera", CHAT, &["maybe"]);
        let tree = f.tree();
        assert_eq!(f.undo(&id).reason, Some(Reason::ChangedSince));
        assert_eq!(f.tree(), tree);

        // A drift key whose ack was removed.
        let id = applied_id(&f.run(
            &[Action::DriftAck {
                key: "k".to_owned(),
            }],
            false,
        ));
        std::fs::remove_file(crate::drift::acks_path(&f.roots.drift_state)).unwrap();
        assert_eq!(f.undo(&id).reason, Some(Reason::ChangedSince));

        // Unknown and malformed ids.
        for bad in ["j-999999", "j-1", "../x", ""] {
            let r = f.undo(bad);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::InvalidTarget)),
                "{bad}"
            );
        }
    }

    #[test]
    fn undoing_an_undo_applies_the_change_again() {
        let f = Fixture::new("journal");
        f.write(CHAT, "[Context]\nsockets=x11;\n");
        let start = f.tree();
        let done = f.run(&[env(CHAT, "A", Some("1"))], false);
        let id = applied_id(&done);
        let changed = f.tree();
        let undo_id = applied_id(&f.undo(&id));
        assert_eq!(f.tree(), start);
        let items = list(&f.roots);
        assert_eq!(
            (items[0].state, items[0].undoable),
            (JournalState::Undone, false)
        );
        assert_eq!(
            (items[1].state, items[1].undoable),
            (JournalState::Applied, true)
        );
        // Already undone: not again.
        assert_eq!(f.undo(&id).reason, Some(Reason::InvalidTarget));
        let redo_id = applied_id(&f.undo(&undo_id));
        assert_eq!(f.tree(), changed);
        let items = list(&f.roots);
        assert_eq!(items.len(), 3);
        assert_eq!(
            items[0].state,
            JournalState::Applied,
            "the original is back to applied"
        );
        assert_eq!(items[1].state, JournalState::Undone);
        assert_eq!(items[2].state, JournalState::Applied);
        assert_eq!(redo_id, items[2].key);
        // And the original can be undone once more.
        applied_id(&f.undo(&id));
        assert_eq!(f.tree(), start);
    }

    #[test]
    fn record_257_leaves_the_oldest_unable_to_undo() {
        let f = Fixture::new("journal");
        f.write(CHAT, "[Context]\nsockets=x11;\n");
        let first = applied_id(&f.run(&[env(CHAT, "N", Some("0"))], false));
        for n in 1..256 {
            applied_id(&f.run(&[env(CHAT, "N", Some(&n.to_string()))], false));
        }
        let items = list(&f.roots);
        assert_eq!(items.len(), 256);
        assert!(items.iter().all(|i| i.undoable));
        applied_id(&f.run(&[env(CHAT, "N", Some("256"))], false));
        let items = list(&f.roots);
        assert_eq!(items.len(), 256, "the list shows the newest 256");
        assert_eq!(items[0].key, "j-000002");
        assert!(items.iter().all(|i| i.undoable));
        let oldest = read_record(&f.roots, 1).unwrap();
        assert!(!oldest.retained);
        assert_eq!(oldest.state, JournalState::Applied);
        assert!(oldest.effects.iter().all(|e| matches!(
            e,
            JEffect::Override {
                before: None,
                after: None,
                ..
            }
        )));
        let r = f.undo(&first);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
    }

    #[test]
    fn files_past_2048_are_deleted_oldest_first() {
        let f = Fixture::new("journal");
        std::fs::create_dir_all(&f.roots.journal).unwrap();
        for n in 1..=2050 {
            std::fs::write(f.roots.journal.join(format!("j-{n:06}.json")), b"{}").unwrap();
        }
        prune(&f.roots);
        let left = numbers(&f.roots).unwrap();
        assert_eq!((left.len(), left[0]), (2048, 3));
    }

    #[test]
    fn a_batch_whose_record_passes_1_mib_is_refused_before_anything_is_written() {
        let f = Fixture::new("journal");
        for n in 0..20 {
            f.write(
                &format!("com.example.A{n}"),
                &format!("[Context]\n#{}\n", "\"".repeat(60 * 1024)),
            );
        }
        let before = f.tree();
        let actions: Vec<Action> = (0..20)
            .map(|n| env(&format!("com.example.A{n}"), "X", Some("1")))
            .collect();
        for dry in [true, false] {
            let r = f.run(&actions, dry);
            assert_eq!(
                (r.status, r.reason),
                (ResultStatus::Refused, Some(Reason::TooLarge)),
                "{r:?}"
            );
        }
        assert_eq!(f.tree(), before);
        assert!(!f.roots.journal.exists());
    }

    #[test]
    fn a_record_with_a_hostile_name_is_not_run() {
        let f = Fixture::new("journal");
        f.write(CHAT, "[Context]\nsockets=x11;\n");
        let id = applied_id(&f.run(&[env(CHAT, "A", Some("1"))], false));
        let path = f.roots.journal.join(format!("{id}.json"));
        let text = std::fs::read_to_string(&path)
            .unwrap()
            .replace(CHAT, "../../evil");
        std::fs::write(&path, text).unwrap();
        let tree = f.tree();
        let r = f.undo(&id);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Refused, Some(Reason::InvalidTarget))
        );
        assert_eq!(f.tree(), tree);
    }

    #[test]
    fn a_failing_undo_restores_what_it_did_and_adds_no_record() {
        let f = Fixture::new("journal");
        f.write(CHAT, "[Context]\nsockets=x11;\n");
        f.portal.put("devices", "camera", CHAT, &["yes"]);
        let id = applied_id(&f.run(
            &[
                env(CHAT, "A", Some("1")),
                portal_set("devices", "camera", CHAT, &["no"]),
            ],
            false,
        ));
        let tree = f.tree();
        f.portal.fail_on_write.set(Some(f.portal.writes.get() + 1));
        let r = f.undo(&id);
        assert_eq!(
            (r.status, r.reason),
            (ResultStatus::Failed, Some(Reason::Bus)),
            "{r:?}"
        );
        assert_eq!(f.tree(), tree);
        let items = list(&f.roots);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].state, JournalState::Applied);
    }
}
