//! The `AppImage` jobs, one at a time: from the image to the journalled switch (install, update, rollback), the remove
//! and key actions, the update check, and the hub the service asks.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use calisto_appimage::updinfo::UpdateSource;
use calisto_appimage::version;
use calisto_core::appimage::AppimageTrees;
use calisto_core::appimage::plan::{self, Context, Image, Installed, Leftover, Plan, Stop};
use calisto_core::appimage::sig::SigFacts;
use calisto_core::appimage::store::{
    App, ICON_EXTS, MAX_IMAGE_BYTES, State, Version, read_state, trash_dir, write_state,
};
use calisto_core::fsutil::{create_dir_mode, read_capped, write_atomic_mode};
use calisto_core::{PortalStore, rfc3339};
use calisto_proto::{
    Action, ActionResult, AppimageVersions, CheckResult, Effect, Grants, Inspected, Job,
    JobFailure, JobKind, JobPhase, Reason, ResultStatus, Review, Scan, ScanState,
};

use super::gpg::{self, Checked};
use super::inspect::{self, Extracted};
use super::{Env, Failure, JobLock, cleanup, fetch, store_lock};
use crate::log::warn;
use crate::scan::jobs::{Jobs as Scans, TreeScan};

/// How long a new tree waits for the antivirus, its start-up included (7.3).
const SCAN_WAIT: Duration = Duration::from_secs(600);
const POLL: Duration = Duration::from_millis(100);
const MAX_ICON_BYTES: u64 = 1024 * 1024;
const COPY_CHUNK: usize = 1024 * 1024;
/// Inspections remembered, so an install knows its name without reading the image again.
const REMEMBERED: usize = 8;
const MAX_APPS: usize = 512;

/// Where a job is: `total` is `None` when unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub phase: JobPhase,
    pub done: u64,
    pub total: Option<u64>,
}

/// One job's surroundings.
pub struct Run<'a> {
    pub env: &'a Env,
    /// Stops the job anywhere before its switch.
    pub cancel: Arc<AtomicBool>,
    /// The antivirus queue; without it (the command line) a new tree is `not_scanned`.
    pub scans: Option<Scans>,
    /// Does an instance of the `AppImage` of this name run?
    pub running: &'a (dyn Fn(&str) -> bool + Sync),
    pub progress: &'a (dyn Fn(Progress) + Sync),
}

impl Run<'_> {
    fn phase(&self, phase: JobPhase, done: u64, total: Option<u64>) {
        (self.progress)(Progress { phase, done, total });
    }

    fn check_cancel(&self) -> Result<(), Failure> {
        if self.cancel.load(Ordering::Acquire) {
            Err(Failure::cancelled())
        } else {
            Ok(())
        }
    }

    /// The last point a job can be stopped at: a cancel is refused once the phase says `switch`.
    fn enter_switch(&self) -> Result<(), Failure> {
        self.phase(JobPhase::Switch, 0, None);
        self.check_cancel()
    }
}

fn now() -> String {
    rfc3339(SystemTime::now())
}

fn app_of(env: &Env, name: &str) -> Result<App, Failure> {
    env.places
        .layout()
        .app(name)
        .ok_or_else(|| Failure::new(Reason::InvalidTarget))
}

fn installed(env: &Env, name: &str) -> Result<Installed, Failure> {
    app_of(env, name)?;
    Installed::read(&env.places, name)?.ok_or_else(|| Failure::new(Reason::InvalidTarget))
}

fn current_of(installed: &Installed) -> Result<Version, Failure> {
    installed
        .links
        .current
        .ok_or_else(|| Failure::new(Reason::InvalidTarget))
}

fn applied(dry_run: bool, effects: Vec<Effect>) -> ActionResult {
    ActionResult {
        status: ResultStatus::Applied,
        dry_run,
        undo_id: None,
        reason: None,
        warnings: Vec::new(),
        effects,
        protected_by: Vec::new(),
        job: None,
    }
}

pub(crate) fn result_of(failure: &Failure, dry_run: bool) -> ActionResult {
    let status = match failure.reason {
        Reason::Io | Reason::DownloadFailed => ResultStatus::Failed,
        _ => ResultStatus::Refused,
    };
    ActionResult::failure(status, failure.reason, dry_run)
}

/// The effect a change would have on the versions, for a dry run that does not read the new image.
fn would_switch(installed: &Installed, after: AppimageVersions) -> Effect {
    let label = |v: Option<Version>| {
        v.map(|v| {
            installed
                .state
                .version(v)
                .and_then(|s| s.version.clone())
                .unwrap_or_else(|| v.dir_name())
        })
    };
    Effect::Appimage {
        name: installed.state.name.clone(),
        before: Some(AppimageVersions {
            current: label(installed.links.current),
            previous: label(installed.links.previous),
        }),
        after: Some(after),
    }
}

fn current_label(installed: &Installed) -> Option<String> {
    installed
        .links
        .current
        .and_then(|v| installed.state.version(v))
        .and_then(|v| v.version.clone())
}

/// The core's view of this system: how it extracts a tree it needs and whether an app runs. The command line
/// hands it to the portal store an undo goes through.
pub struct Trees<'a> {
    pub env: &'a Env,
    pub running: &'a (dyn Fn(&str) -> bool + Sync),
}

impl AppimageTrees for Trees<'_> {
    fn build(&self, version_dir: &Path) -> Result<(), Reason> {
        extract(self.env, version_dir, &AtomicBool::new(false))
            .map(drop)
            .map_err(|failure| failure.reason)
    }

    fn running(&self, name: &str) -> bool {
        (self.running)(name)
    }
}

impl PortalStore for Trees<'_> {
    fn appimages(&self) -> Option<&dyn AppimageTrees> {
        Some(self)
    }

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

/// Extracts `<version_dir>/file.AppImage` into `tree`, which appears whole or not at all, and writes the icon.
fn extract(env: &Env, version_dir: &Path, cancel: &AtomicBool) -> Result<Extracted, Failure> {
    let (image, _) = inspect::open_image(&version_dir.join("file.AppImage"))?;
    let temporary = version_dir.join("tree.tmp");
    let _ = std::fs::remove_dir_all(&temporary);
    let result = inspect::read_image(env, image, &temporary, cancel).and_then(|extracted| {
        write_icon(&temporary, version_dir, &extracted)?;
        let tree = version_dir.join("tree");
        if tree.exists() {
            std::fs::remove_dir_all(&temporary)?;
        } else {
            std::fs::rename(&temporary, tree)?;
        }
        Ok(extracted)
    });
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&temporary);
    }
    result
}

/// Copies the tree's icon beside it. The report's path is checked again: it comes from the reader.
fn write_icon(tree: &Path, version_dir: &Path, extracted: &Extracted) -> Result<(), Failure> {
    let (Some(icon), Some(ext)) = (&extracted.tree.icon, extracted.tree.icon_ext.as_deref()) else {
        return Ok(());
    };
    if !ICON_EXTS.contains(&ext) {
        return Ok(());
    }
    let root = std::fs::canonicalize(tree)?;
    let Ok(real) = std::fs::canonicalize(root.join(icon)) else {
        return Ok(());
    };
    if !real.starts_with(&root) {
        return Ok(());
    }
    match read_capped(&real, MAX_ICON_BYTES) {
        Ok(bytes) if bytes.len() as u64 <= MAX_ICON_BYTES => {
            write_atomic_mode(&version_dir.join(format!("icon.{ext}")), &bytes, 0o600)?;
        }
        _ => {}
    }
    Ok(())
}

/// Submits the new version (its file and its tree) to the antivirus and waits for it.
fn scan(run: &Run<'_>, version_dir: &Path) -> Result<Scan, Failure> {
    let scanned = |state| Scan {
        state,
        at: Some(now()),
        detail: None,
    };
    let Some(scans) = &run.scans else {
        return Ok(scanned(ScanState::NotScanned));
    };
    run.phase(JobPhase::Scan, 0, None);
    let (answer, abandoned) = scans.submit_tree(version_dir.to_owned());
    let started = Instant::now();
    let give_up = || abandoned.store(true, Ordering::Release);
    loop {
        match answer.recv_timeout(POLL) {
            Ok(TreeScan::Clean) => return Ok(scanned(ScanState::Clean)),
            Ok(TreeScan::Detected(signature)) => {
                return Err(Failure::with(Reason::Detected, signature));
            }
            Ok(TreeScan::NotScanned) | Err(RecvTimeoutError::Disconnected) => {
                return Ok(scanned(ScanState::NotScanned));
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
        if let Err(cancelled) = run.check_cancel() {
            give_up();
            return Err(cancelled);
        }
        if started.elapsed() >= SCAN_WAIT {
            give_up();
            return Ok(scanned(ScanState::NotScanned));
        }
    }
}

/// What the image in `v<slot>` must hash to, and the refusal when it does not.
type Expected<'a> = Option<(&'a str, Reason)>;

/// Verifies, extracts and scans `v<slot>/file.AppImage`, and says what it is.
fn prepare(
    run: &Run<'_>,
    app: &App,
    slot: Version,
    file_name: Option<&str>,
    expected: Expected<'_>,
) -> Result<Image, Failure> {
    let env = run.env;
    let version_dir = app.version_dir(slot);
    let file = app.file(slot);
    run.phase(JobPhase::Verify, 0, None);
    let (image, _) = inspect::open_image(&file)?;
    let probe = inspect::probe(&image)?;
    let signature = gpg::verify(env, &image, &probe, &run.cancel)?;
    let before = match expected {
        Some(_) => None,
        None => Some(inspect::sha256_of(&file)?.0),
    };
    run.check_cancel()?;
    run.phase(JobPhase::Extract, 0, None);
    let extracted = extract(env, &version_dir, &run.cancel)?;
    if extracted.tree.x11.is_some() && !env.takes_x11() {
        return Err(Failure::new(Reason::X11Required));
    }
    // Hashed again after the reader, which held the file: what is installed is what was verified.
    let (digest, file_bytes) = inspect::sha256_of(&file)?;
    if let Some((wanted, reason)) = expected
        && digest != wanted
    {
        return Err(Failure::new(reason));
    }
    if before.is_some_and(|before| before != digest) {
        return Err(Failure::new(Reason::Mismatch));
    }
    // The file too: a signature can match the whole image and nothing inside it.
    let scan = scan(run, &version_dir)?;
    let icon_ext = extracted
        .tree
        .icon_ext
        .clone()
        .filter(|ext| version_dir.join(format!("icon.{ext}")).is_file());
    Ok(image_of(
        slot, extracted, file_name, digest, file_bytes, signature, icon_ext, scan,
    ))
}

#[allow(clippy::too_many_arguments)] // the parts of one image
fn image_of(
    slot: Version,
    extracted: Extracted,
    file_name: Option<&str>,
    sha256: String,
    file_bytes: u64,
    signature: Checked,
    icon_ext: Option<String>,
    scan: Scan,
) -> Image {
    let version = inspect::version_of(&extracted.tree, file_name);
    let Extracted { report, tree } = extracted;
    let (signature, key) = match signature {
        Checked::Signed {
            fingerprint,
            uid,
            keyring,
        } => (SigFacts::Signed { fingerprint, uid }, Some(keyring)),
        Checked::Unsigned => (SigFacts::Unsigned, None),
    };
    Image {
        slot,
        entry_file: tree.entry_file,
        display: tree.entry.name,
        entry: tree.entry.text,
        version,
        sha256,
        file_bytes,
        tree_bytes: report.counts.bytes,
        signature,
        key,
        electron: tree.electron.is_some(),
        x11: tree.x11.is_some(),
        program: tree.program,
        args: tree.args,
        update_line: report.upd_info,
        proposals: tree.proposals,
        icon_ext,
        scan,
    }
}

fn context<'a>(run: &Run<'a>, name: &str) -> Context<'a> {
    Context {
        places: &run.env.places,
        offered: &run.env.offered,
        now: SystemTime::now(),
        running: (run.running)(name),
    }
}

fn commit(run: &Run<'_>, plan: &Plan, action: &Action) -> Result<ActionResult, Failure> {
    let trees = Trees {
        env: run.env,
        running: run.running,
    };
    let result = plan::commit(&run.env.live_roots(), &trees, plan, action.clone(), &now());
    match result.reason {
        Some(reason) => Err(Failure::new(reason)),
        None => Ok(result),
    }
}

/// Keeps the file that needs the person as `pending.AppImage`, and says so in the state.
fn park(app: &App, slot: Version, review: Review) -> Result<(), Failure> {
    let mut state = read_state(app)?.ok_or_else(|| Failure::new(Reason::InvalidTarget))?;
    std::fs::rename(app.file(slot), app.pending())?;
    state.review = Some(review);
    write_state(app, &state)?;
    Ok(())
}

/// Plans and commits the switch to the image in `v<slot>`; a review parks it instead.
fn switch(
    run: &Run<'_>,
    app: &App,
    action: &Action,
    slot: Version,
    plan: impl FnOnce(&Context<'_>, Option<&Installed>) -> Result<Plan, Stop>,
) -> Result<ActionResult, Failure> {
    run.enter_switch()?;
    let _held = store_lock();
    let existing = Installed::read(&run.env.places, app.name())?;
    let context = context(run, app.name());
    match plan(&context, existing.as_ref()) {
        Ok(plan) => commit(run, &plan, action),
        Err(stop) => {
            let reason = stop.reason();
            if let Stop::Review(review) = stop {
                park(app, slot, *review)?;
            }
            Err(Failure::new(reason))
        }
    }
}

/// Deletes the version directory a job filled and did not switch to.
fn discard(app: &App, slot: Version) {
    let _ = std::fs::remove_dir_all(app.version_dir(slot));
    // Only when empty: a first install that failed leaves nothing.
    let _ = std::fs::remove_dir(app.dir());
}

/// A new, empty `v<k>`.
fn new_slot(app: &App) -> Result<Version, Failure> {
    create_dir_mode(app.dir(), 0o700)?;
    let slot = app.next_version()?;
    create_dir_mode(&app.version_dir(slot), 0o700)?;
    Ok(slot)
}

fn copy_image(run: &Run<'_>, from: &Path, to: &Path) -> Result<(), Failure> {
    use std::os::unix::fs::OpenOptionsExt;
    let (mut source, total) = inspect::open_image(from)?;
    let mut target = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(to)?;
    let mut buffer = vec![0_u8; COPY_CHUNK];
    let mut done = 0_u64;
    loop {
        run.check_cancel()?;
        let read = source.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        done += read as u64;
        if done > MAX_IMAGE_BYTES {
            return Err(Failure::new(Reason::TooLarge));
        }
        target.write_all(&buffer[..read])?;
        run.phase(JobPhase::Verify, done, Some(total));
    }
}

struct Install<'a> {
    path: &'a str,
    sha256: &'a str,
    replace: bool,
    grants: Grants,
}

/// The first install, or with `replace` an image the person installs over the installed one.
fn install(
    run: &Run<'_>,
    action: &Action,
    request: &Install<'_>,
    name: Option<&str>,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    let env = run.env;
    let source = inspect::outside_calisto(env, request.path)?;
    let file_name = Path::new(request.path).file_name().and_then(|n| n.to_str());
    if dry_run {
        return dry_install(run, request, file_name);
    }
    let name = match name {
        Some(name) => name.to_owned(),
        None => {
            inspect::examine(env, request.path, &run.cancel)?
                .inspected
                .name
        }
    };
    let app = app_of(env, &name)?;
    if !request.replace && app.state_json().is_file() {
        return Err(Failure::new(Reason::Exists));
    }
    let slot = new_slot(&app)?;
    let result = copy_image(run, &source, &app.file(slot)).and_then(|()| {
        let expected = Some((request.sha256, Reason::ChangedSince));
        let image = prepare(run, &app, slot, file_name, expected)?;
        let leftover = Leftover::read(&env.places, &name);
        switch(run, &app, action, slot, |context, existing| {
            plan::install(
                context,
                &name,
                &image,
                request.grants,
                request.replace,
                existing,
                leftover,
            )
        })
    });
    if result.is_err() {
        discard(&app, slot);
    }
    result
}

fn dry_install(
    run: &Run<'_>,
    request: &Install<'_>,
    file_name: Option<&str>,
) -> Result<ActionResult, Failure> {
    let env = run.env;
    let found = inspect::examine(env, request.path, &run.cancel)?;
    if found.inspected.sha256 != request.sha256 {
        return Err(Failure::new(Reason::ChangedSince));
    }
    if found.extracted.tree.x11.is_some() && !env.takes_x11() {
        return Err(Failure::new(Reason::X11Required));
    }
    let name = found.inspected.name.clone();
    let app = app_of(env, &name)?;
    let icon_ext = found.extracted.tree.icon_ext.clone();
    let image = image_of(
        app.next_version()?,
        found.extracted,
        file_name,
        found.inspected.sha256,
        found.inspected.file_bytes,
        found.signature,
        icon_ext,
        Scan {
            state: ScanState::NotScanned,
            at: None,
            detail: None,
        },
    );
    let existing = Installed::read(&env.places, &name)?;
    let plan = plan::install(
        &context(run, &name),
        &name,
        &image,
        request.grants,
        request.replace,
        existing.as_ref(),
        Leftover::read(&env.places, &name),
    )
    .map_err(|stop| Failure::new(stop.reason()))?;
    Ok(applied(true, plan.effects))
}

fn source_of(installed: &Installed) -> UpdateSource {
    inspect::source(installed.state.update_line.as_deref())
}

/// Records the last check in the state, unless the app went away.
fn record_check(env: &Env, name: &str, available: Option<String>, error: Option<String>) {
    let _held = store_lock();
    let Ok(app) = app_of(env, name) else { return };
    let Ok(Some(mut state)) = read_state(&app) else {
        return;
    };
    state.last_check = Some(calisto_core::appimage::store::Check {
        at: now(),
        available,
        error,
    });
    if let Err(e) = write_state(&app, &state) {
        warn(&format!("{name}: state not written: {e}"));
    }
}

/// The version a server offers: `None` when its file is the one installed.
fn offered(
    env: &Env,
    installed: &Installed,
    cancel: &AtomicBool,
) -> Result<Option<(String, calisto_appimage::zsync::Control, String)>, Failure> {
    let (url, control) = fetch::control(env, &source_of(installed), cancel)?;
    let app = app_of(env, &installed.state.name)?;
    if fetch::sha1_of(&app.file(current_of(installed)?))? == control.sha1 {
        return Ok(None);
    }
    let label = version::from_file_name(&control.filename)
        .unwrap_or_else(|| control.filename.chars().take(128).collect());
    Ok(Some((url, control, label)))
}

fn update(
    run: &Run<'_>,
    action: &Action,
    name: &str,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    let env = run.env;
    let installed = installed(env, name)?;
    if matches!(source_of(&installed), UpdateSource::None { .. }) {
        return Err(Failure::new(Reason::NoUpdate));
    }
    if dry_run {
        let available = installed
            .state
            .last_check
            .as_ref()
            .and_then(|c| c.available.clone())
            .ok_or_else(|| Failure::new(Reason::NoUpdate))?;
        let after = AppimageVersions {
            current: Some(available),
            previous: current_label(&installed),
        };
        return Ok(applied(true, vec![would_switch(&installed, after)]));
    }
    run.phase(JobPhase::Download, 0, None);
    let Some((url, control, _)) = offered(env, &installed, &run.cancel)? else {
        record_check(env, name, None, None);
        return Err(Failure::new(Reason::NoUpdate));
    };
    if control.length > MAX_IMAGE_BYTES {
        return Err(Failure::new(Reason::TooLarge));
    }
    let app = app_of(env, name)?;
    let slot = new_slot(&app)?;
    let total = Some(control.length);
    let result = fetch::download(env, &url, &control, &app.file(slot), &run.cancel, &|done| {
        run.phase(JobPhase::Download, done, total);
    })
    .and_then(|()| {
        let image = prepare(run, &app, slot, Some(&control.filename), None)?;
        refuse_older(&installed, &image)?;
        switch(run, &app, action, slot, |context, existing| {
            let existing = existing.ok_or(Reason::InvalidTarget)?;
            plan::update(context, existing, &image)
        })
    });
    match &result {
        Ok(_) => record_check(env, name, None, None),
        // The parked file stays; its empty version directory goes.
        Err(_) => discard(&app, slot),
    }
    result
}

/// A server that offers an older version than the installed one, even signed by the pinned key, may be
/// serving a release with a known hole: the update stops (rollback is the person's way back).
fn refuse_older(installed: &Installed, image: &Image) -> Result<(), Failure> {
    let current = installed
        .links
        .current
        .and_then(|v| installed.state.version(v))
        .and_then(|v| v.version.as_deref());
    match (image.version.as_deref(), current) {
        (Some(new), Some(old)) if calisto_core::vercmp(new, old) == std::cmp::Ordering::Less => {
            Err(Failure::with(
                Reason::NoUpdate,
                format!("the server offers {new}, older than {old}"),
            ))
        }
        _ => Ok(()),
    }
}

fn rollback(
    run: &Run<'_>,
    action: &Action,
    name: &str,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    let env = run.env;
    let installed = installed(env, name)?;
    let back = installed
        .links
        .previous
        .ok_or_else(|| Failure::new(Reason::NoUpdate))?;
    let listed = installed
        .state
        .version(back)
        .ok_or_else(|| Failure::new(Reason::InvalidTarget))?;
    if dry_run {
        let after = AppimageVersions {
            current: listed.version.clone(),
            previous: current_label(&installed),
        };
        return Ok(applied(true, vec![would_switch(&installed, after)]));
    }
    let app = app_of(env, name)?;
    let had_tree = app.tree(back).is_dir();
    let expected = Some((listed.sha256.as_str(), Reason::Mismatch));
    let result = prepare(run, &app, back, None, expected).and_then(|mut image| {
        image.version.clone_from(&listed.version);
        switch(run, &app, action, back, |context, existing| {
            let existing = existing.ok_or(Reason::InvalidTarget)?;
            plan::rollback(context, existing, &image)
        })
    });
    if result.is_err() && !had_tree {
        let _ = std::fs::remove_dir_all(app.tree(back));
    }
    result
}

fn remove(
    run: &Run<'_>,
    action: &Action,
    name: &str,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    let env = run.env;
    let _held = store_lock();
    let installed = installed(env, name)?;
    let trash = trash_dir(&env.places.data_home);
    let taken = |candidate: &str| {
        trash
            .join("files")
            .join(candidate)
            .symlink_metadata()
            .is_ok()
            || trash
                .join("info")
                .join(format!("{candidate}.trashinfo"))
                .symlink_metadata()
                .is_ok()
    };
    let offset = crate::netrules::local_offset(&run.cancel);
    let plan = plan::remove(&context(run, name), &installed, offset, &taken)
        .map_err(|stop| Failure::new(stop.reason()))?;
    if dry_run {
        return Ok(applied(true, plan.effects));
    }
    commit(run, &plan, action)
}

fn key_accept(
    run: &Run<'_>,
    action: &Action,
    name: &str,
    fingerprint: Option<&str>,
    typed: &str,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    let env = run.env;
    let installed = installed(env, name)?;
    if typed != name {
        return Err(Failure::new(Reason::TypedMismatch));
    }
    let app = app_of(env, name)?;
    let review = installed
        .state
        .review
        .as_ref()
        .filter(|_| app.pending().is_file())
        .ok_or_else(|| Failure::new(Reason::NotPending))?;
    if dry_run {
        let after = AppimageVersions {
            current: review.version.clone(),
            previous: current_label(&installed),
        };
        return Ok(applied(true, vec![would_switch(&installed, after)]));
    }
    let version = review.version.clone();
    let slot = new_slot(&app)?;
    // A second name for the waiting file, so it stays until the plan commits.
    let result = std::fs::hard_link(app.pending(), app.file(slot))
        .map_err(Failure::from)
        .and_then(|()| {
            let mut image = prepare(run, &app, slot, None, None)?;
            // The name the file came with is gone; the review kept what it said.
            image.version = image.version.or(version);
            switch(run, &app, action, slot, |context, existing| {
                let existing = existing.ok_or(Reason::InvalidTarget)?;
                plan::key_accept(context, existing, &image, fingerprint, typed)
            })
        });
    if result.is_err() {
        discard(&app, slot);
    }
    result
}

fn key_reject(
    run: &Run<'_>,
    action: &Action,
    name: &str,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    let _held = store_lock();
    let installed = installed(run.env, name)?;
    let plan = plan::key_reject(&context(run, name), &installed)
        .map_err(|stop| Failure::new(stop.reason()))?;
    if dry_run {
        return Ok(applied(true, plan.effects));
    }
    commit(run, &plan, action)
}

fn dismiss(env: &Env, name: &str, dry_run: bool) -> Result<ActionResult, Failure> {
    let _held = store_lock();
    let app = app_of(env, name)?;
    let mut state = read_state(&app)?.ok_or_else(|| Failure::new(Reason::InvalidTarget))?;
    if state.last_failure.take().is_none() {
        let mut result = applied(dry_run, Vec::new());
        result.status = ResultStatus::Already;
        return Ok(result);
    }
    if !dry_run {
        write_state(&app, &state)?;
    }
    Ok(applied(dry_run, Vec::new()))
}

/// Writes or clears `last_failure`; `false` when the app is not installed.
fn set_failure(env: &Env, name: &str, failure: Option<JobFailure>) -> bool {
    let _held = store_lock();
    let Ok(app) = app_of(env, name) else {
        return false;
    };
    let Ok(Some(mut state)) = read_state(&app) else {
        return false;
    };
    if state.last_failure != failure {
        state.last_failure = failure;
        if let Err(e) = write_state(&app, &state) {
            warn(&format!("{name}: state not written: {e}"));
        }
    }
    true
}

/// The action itself, with the job lock already held; `name` is what an install is known to be.
fn execute(
    run: &Run<'_>,
    action: &Action,
    name: Option<&str>,
    dry_run: bool,
) -> Result<ActionResult, Failure> {
    if !dry_run && !run.env.live_roots().enabled {
        return Err(Failure::new(Reason::Disabled));
    }
    match action {
        Action::AppimageInstall {
            path,
            sha256,
            replace,
            grants,
        } => {
            let request = Install {
                path,
                sha256,
                replace: *replace,
                grants: *grants,
            };
            install(run, action, &request, name, dry_run)
        }
        Action::AppimageUpdate { name } => update(run, action, name, dry_run),
        Action::AppimageRollback { name } => rollback(run, action, name, dry_run),
        Action::AppimageRemove { name } => remove(run, action, name, dry_run),
        Action::AppimageKeyAccept {
            name,
            fingerprint,
            typed,
        } => key_accept(run, action, name, fingerprint.as_deref(), typed, dry_run),
        Action::AppimageKeyReject { name } => key_reject(run, action, name, dry_run),
        Action::AppimageDismiss { name } => dismiss(run.env, name, dry_run),
        _ => Err(Failure::new(Reason::InvalidTarget)),
    }
}

/// Does one `AppImage` action to its end in this process: the command line's path with the service stopped. A
/// running job elsewhere makes it `busy`; leftovers of one that was cut are deleted first.
///
/// # Errors
/// The refusal or failure of the action.
pub fn run(run: &Run<'_>, action: &Action, dry_run: bool) -> Result<ActionResult, Failure> {
    if dry_run {
        return execute(run, action, None, true);
    }
    let lock = JobLock::take(run.env)?;
    cleanup::sweep_locked(run.env, run.running, &lock);
    execute(run, action, None, false)
}

/// Asks the server of one `AppImage`, or of every one that names one, for its version.
///
/// # Errors
/// `disabled` with `[appimage] updates = false`, `invalid_target` for a name that is not installed.
pub fn check(env: &Env, name: Option<&str>) -> Result<Vec<CheckResult>, Failure> {
    if !env.updates {
        return Err(Failure::new(Reason::Disabled));
    }
    let one_asked = name.is_some();
    let names = match name {
        Some(name) => {
            installed(env, name)?;
            vec![name.to_owned()]
        }
        None => cleanup::store_names(env),
    };
    let mut results = Vec::new();
    for name in names.into_iter().take(MAX_APPS) {
        let Ok(Some(installed)) = Installed::read(&env.places, &name) else {
            continue;
        };
        if matches!(source_of(&installed), UpdateSource::None { .. }) {
            if one_asked {
                // Named and without update information: an answer, not a silence.
                results.push(CheckResult {
                    name,
                    available: None,
                    error: None,
                });
            }
            continue;
        }
        let (available, error) = match offered(env, &installed, &AtomicBool::new(false)) {
            Ok(offered) => (offered.map(|(_, _, label)| label), None),
            Err(failure) => (
                None,
                Some(
                    failure
                        .detail
                        .unwrap_or_else(|| "download_failed".to_owned()),
                ),
            ),
        };
        record_check(env, &name, available.clone(), error.clone());
        results.push(CheckResult {
            name,
            available,
            error,
        });
    }
    Ok(results)
}

/// The job that runs, as the area shows it.
#[derive(Debug, Clone)]
pub(crate) struct Active {
    pub(crate) name: String,
    pub(crate) display: String,
    pub(crate) file_bytes: u64,
    pub(crate) job: Job,
    cancel: Arc<AtomicBool>,
}

/// A first install that failed: there is no store to keep it in.
#[derive(Debug, Clone)]
pub(crate) struct FailedInstall {
    pub(crate) display: String,
    pub(crate) file_bytes: u64,
    pub(crate) failure: JobFailure,
}

#[derive(Debug, Clone)]
struct Named {
    name: String,
    display: String,
    file_bytes: u64,
    x11: bool,
}

#[derive(Debug, Default)]
struct Shared {
    job: Option<Active>,
    failed: BTreeMap<String, FailedInstall>,
    inspected: VecDeque<(String, Named)>,
}

type Instances = Box<dyn Fn(&str) -> u32 + Send + Sync>;

/// What the socket, the action worker and the area share: the one job and what was last inspected.
pub struct Hub {
    pub(crate) env: Env,
    scans: Option<Scans>,
    shared: Mutex<Shared>,
    /// Moves with every change the area shows that no file tells.
    changed: AtomicU64,
    instances: Instances,
    /// One inspection at a time: each extracts a whole tree.
    inspecting: Mutex<()>,
}

/// Clears the job when its thread ends, however it ends.
struct Slot<'a> {
    hub: &'a Hub,
    lock: Option<JobLock>,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        // The lock first: whoever sees no job can take the next one.
        drop(self.lock.take());
        self.hub.shared().job = None;
        self.hub.touch();
    }
}

impl Hub {
    #[must_use]
    pub(crate) fn new(env: Env, scans: Option<Scans>) -> Arc<Hub> {
        let instances = cleanup::Instances::default();
        let store = env.store();
        Hub::with_instances(
            env,
            scans,
            Box::new(move |name| instances.count(&store, name)),
        )
    }

    pub(crate) fn with_instances(env: Env, scans: Option<Scans>, instances: Instances) -> Arc<Hub> {
        Arc::new(Hub {
            env,
            scans,
            shared: Mutex::default(),
            changed: AtomicU64::new(0),
            instances,
            inspecting: Mutex::new(()),
        })
    }

    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn touch(&self) {
        self.changed.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn changes(&self) -> u64 {
        self.changed.load(Ordering::Acquire)
    }

    pub(crate) fn instances(&self, name: &str) -> u32 {
        (self.instances)(name)
    }

    pub(crate) fn running(&self, name: &str) -> bool {
        self.instances(name) > 0
    }

    pub(crate) fn view(&self) -> (Option<Active>, BTreeMap<String, FailedInstall>) {
        let shared = self.shared();
        (shared.job.clone(), shared.failed.clone())
    }

    /// `appimage_inspect`, remembered for the install that usually follows.
    pub(crate) fn inspect(&self, path: &str) -> Result<Inspected, Failure> {
        let _one = self
            .inspecting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let found = inspect::examine(&self.env, path, &AtomicBool::new(false))?;
        let inspected = found.inspected;
        let named = Named {
            name: inspected.name.clone(),
            display: inspected.display.clone(),
            file_bytes: inspected.file_bytes,
            x11: inspected.x11.is_some(),
        };
        let mut shared = self.shared();
        shared.inspected.retain(|(sha, _)| *sha != inspected.sha256);
        shared
            .inspected
            .push_front((inspected.sha256.clone(), named));
        shared.inspected.truncate(REMEMBERED);
        Ok(inspected)
    }

    /// Takes the one job slot, here and across processes. A [`Slot`] made with the lock gives it back.
    pub(super) fn reserve(
        &self,
        name: &str,
        display: &str,
        file_bytes: u64,
        kind: JobKind,
    ) -> Result<(JobLock, Arc<AtomicBool>), Failure> {
        let mut shared = self.shared();
        if shared.job.is_some() {
            return Err(Failure::new(Reason::Busy));
        }
        let lock = JobLock::take(&self.env)?;
        let cancel = Arc::new(AtomicBool::new(false));
        let phase = if kind == JobKind::Update {
            JobPhase::Download
        } else {
            JobPhase::Verify
        };
        shared.job = Some(Active {
            name: name.to_owned(),
            display: display.to_owned(),
            file_bytes,
            job: Job {
                kind,
                phase,
                done: 0,
                total: None,
            },
            cancel: Arc::clone(&cancel),
        });
        shared.failed.remove(name);
        drop(shared);
        self.touch();
        Ok((lock, cancel))
    }

    pub(super) fn progress(&self, progress: Progress) {
        if let Some(active) = &mut self.shared().job {
            active.job.phase = progress.phase;
            active.job.done = progress.done;
            active.job.total = progress.total;
        }
        self.touch();
    }

    /// Runs `action` in the reserved slot and records how it went where the area reads it.
    fn work(
        &self,
        lock: JobLock,
        cancel: Arc<AtomicBool>,
        action: &Action,
        name: &str,
    ) -> Result<ActionResult, Failure> {
        let running = |name: &str| self.running(name);
        cleanup::sweep_locked(&self.env, &running, &lock);
        let slot = Slot {
            hub: self,
            lock: Some(lock),
        };
        set_failure(&self.env, name, None);
        let progress = |progress| self.progress(progress);
        let run = Run {
            env: &self.env,
            cancel,
            scans: self.scans.clone(),
            running: &running,
            progress: &progress,
        };
        let result = execute(&run, action, Some(name), false);
        if let Err(failure) = &result
            && !failure.cancelled
            && failure.reason != Reason::ReviewNeeded
        {
            let recorded = JobFailure {
                at: now(),
                reason: failure.reason,
                detail: failure.detail.clone(),
            };
            if !set_failure(&self.env, name, Some(recorded.clone())) {
                let mut shared = self.shared();
                let (display, file_bytes) = shared.job.as_ref().map_or_else(
                    || (name.to_owned(), 0),
                    |a| (a.display.clone(), a.file_bytes),
                );
                shared.failed.insert(
                    name.to_owned(),
                    FailedInstall {
                        display,
                        file_bytes,
                        failure: recorded,
                    },
                );
            }
        }
        drop(slot);
        result
    }

    /// Stops the job of `name` before its switch.
    fn cancel(&self, name: &str, dry_run: bool) -> ActionResult {
        let shared = self.shared();
        match &shared.job {
            Some(active) if active.name == name && active.job.phase != JobPhase::Switch => {
                if !dry_run {
                    active.cancel.store(true, Ordering::Release);
                }
                applied(dry_run, Vec::new())
            }
            _ => ActionResult::failure(ResultStatus::Refused, Reason::InvalidTarget, dry_run),
        }
    }

    /// Checks what a long job can be refused for at once, then starts it and answers `accepted`.
    fn start(self: &Arc<Self>, action: &Action) -> Result<ActionResult, Failure> {
        let env = &self.env;
        let (name, display, file_bytes, kind) = match action {
            Action::AppimageInstall {
                path,
                sha256,
                replace,
                ..
            } => {
                if self.shared().job.is_some() {
                    return Err(Failure::new(Reason::Busy));
                }
                let source = inspect::outside_calisto(env, path)?;
                if inspect::sha256_of(&source)?.0 != *sha256 {
                    return Err(Failure::new(Reason::ChangedSince));
                }
                let known = || {
                    let shared = self.shared();
                    let found = shared.inspected.iter().find(|(sha, _)| sha == sha256);
                    found.map(|(_, named)| named.clone())
                };
                let named = if let Some(named) = known() {
                    named
                } else {
                    self.inspect(path)?;
                    known().ok_or_else(|| Failure::new(Reason::ChangedSince))?
                };
                if named.x11 && !env.takes_x11() {
                    return Err(Failure::new(Reason::X11Required));
                }
                let installed = app_of(env, &named.name)?.state_json().is_file();
                let leftover = Leftover::read(&env.places, &named.name);
                if installed && !replace || !installed && (leftover.profile || leftover.entry) {
                    return Err(Failure::new(Reason::Exists));
                }
                let kind = if installed {
                    JobKind::Update
                } else {
                    JobKind::Install
                };
                (named.name, named.display, named.file_bytes, kind)
            }
            Action::AppimageUpdate { name } => {
                let installed = installed(env, name)?;
                if matches!(source_of(&installed), UpdateSource::None { .. }) {
                    return Err(Failure::new(Reason::NoUpdate));
                }
                (name.clone(), installed.state.display, 0, JobKind::Update)
            }
            Action::AppimageRollback { name } => {
                let installed = installed(env, name)?;
                if installed.links.previous.is_none() {
                    return Err(Failure::new(Reason::NoUpdate));
                }
                (name.clone(), installed.state.display, 0, JobKind::Rollback)
            }
            _ => return Err(Failure::new(Reason::InvalidTarget)),
        };
        if !env.live_roots().enabled {
            return Err(Failure::new(Reason::Disabled));
        }
        let (lock, cancel) = self.reserve(&name, &display, file_bytes, kind)?;
        let (hub, action, job) = (Arc::clone(self), action.clone(), name.clone());
        let spawned = std::thread::Builder::new()
            .name("calisto-appimage".to_owned())
            .spawn(move || drop(hub.work(lock, cancel, &action, &name)));
        if let Err(e) = spawned {
            self.shared().job = None;
            return Err(Failure::from(e));
        }
        Ok(ActionResult {
            status: ResultStatus::Accepted,
            job: Some(job),
            ..applied(false, Vec::new())
        })
    }

    /// One `AppImage` action from the protocol: a long one is started, the others are done here.
    pub(crate) fn act(self: &Arc<Self>, action: &Action, dry_run: bool) -> ActionResult {
        let result = match action {
            Action::AppimageCancel { name } => return self.cancel(name, dry_run),
            Action::AppimageDismiss { name } => {
                let failed_install = if dry_run {
                    self.shared().failed.contains_key(name)
                } else {
                    self.shared().failed.remove(name).is_some()
                };
                if failed_install {
                    Ok(applied(dry_run, Vec::new()))
                } else {
                    dismiss(&self.env, name, dry_run)
                }
            }
            _ if dry_run => {
                let running = |name: &str| self.running(name);
                let run = Run {
                    env: &self.env,
                    cancel: Arc::default(),
                    scans: None,
                    running: &running,
                    progress: &|_| {},
                };
                execute(&run, action, None, true)
            }
            Action::AppimageInstall { .. }
            | Action::AppimageUpdate { .. }
            | Action::AppimageRollback { .. } => self.start(action),
            Action::AppimageRemove { name }
            | Action::AppimageKeyAccept { name, .. }
            | Action::AppimageKeyReject { name } => {
                let display =
                    installed(&self.env, name).map_or_else(|_| name.clone(), |i| i.state.display);
                self.reserve(name, &display, 0, JobKind::Update)
                    .and_then(|(lock, cancel)| self.work(lock, cancel, action, name))
            }
            _ => Err(Failure::new(Reason::InvalidTarget)),
        };
        self.touch();
        result.unwrap_or_else(|failure| result_of(&failure, dry_run))
    }
}

/// The state of every installed app, for the area.
pub(crate) fn states(env: &Env) -> Vec<(App, State)> {
    cleanup::store_names(env)
        .into_iter()
        .take(MAX_APPS)
        .filter_map(|name| {
            let app = env.places.layout().app(&name)?;
            let state = read_state(&app).ok().flatten()?;
            Some((app, state))
        })
        .collect()
}
