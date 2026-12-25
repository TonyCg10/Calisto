//! Area `aur_pending` and the store behind `aur_approve` and `aur_reject`: AUR reviews left for a window.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_aur::{
    content_hash, expire_pending, get_pending, git_commit, hash_files, list_pending, load_record,
    pending_dir, take_pending, update_record, write_pending,
};
use calisto_core::aur::{Approval, LogEntry, LogEvent};
use calisto_core::{AurStore, DirState, rfc3339};
use calisto_proto::{Area, PendingKind, PendingReview, Reason};

use super::advisories::modified;
use crate::{Context, Source};

const EVERY: Duration = Duration::from_secs(2);
const SLICE: Duration = Duration::from_millis(500);
/// Old reviews are dropped at most this often.
const EXPIRE_EVERY: Duration = Duration::from_secs(600);

/// `<state dir>/aur`: the directory of `approvals.json` and `pending/`.
#[must_use]
pub fn aur_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("aur")
}

/// The approval record and the pending reviews of one state directory.
pub struct SessionAur {
    dir: PathBuf,
}

impl SessionAur {
    #[must_use]
    pub fn new(state_dir: &Path) -> SessionAur {
        SessionAur {
            dir: aur_dir(state_dir),
        }
    }

    fn record(&self) -> PathBuf {
        self.dir.join("approvals.json")
    }

    /// What a client did, in `calisto aur log`, with its origin (`ventana`, `terminal`).
    pub fn log(
        &self,
        origin: &str,
        pkgbase: &str,
        version: &str,
        event: LogEvent,
        detail: &str,
        now: SystemTime,
    ) {
        let entry = LogEntry {
            at: rfc3339(now),
            pkgbase: pkgbase.to_owned(),
            version: version.to_owned(),
            event,
            detail: format!("origen: {origin}; {detail}"),
        };
        let _ = update_record(&self.record(), |record| record.push_log(entry));
    }
}

impl AurStore for SessionAur {
    fn pending(&self, pkgbase: &str) -> Option<PendingReview> {
        get_pending(&self.dir, pkgbase)
    }

    fn approval(&self, pkgbase: &str) -> Option<Approval> {
        load_record(&self.record()).packages.get(pkgbase).cloned()
    }

    fn read_dir(&self, dir: &str) -> Result<DirState, Reason> {
        let path = Path::new(dir);
        if !path.is_absolute() {
            return Err(Reason::Changed);
        }
        // Read as the user, bounded like the gate's own read; any failure means the package is not
        // what was reviewed.
        let stop = AtomicBool::new(false);
        let files = hash_files(path, &stop).map_err(|_| Reason::Changed)?;
        let content = content_hash(&files, &stop).map_err(|_| Reason::Changed)?;
        Ok(DirState {
            files,
            content,
            commit: git_commit(path, &stop),
        })
    }

    fn set_approval(&self, pkgbase: &str, approval: Option<&Approval>) -> Result<(), Reason> {
        update_record(&self.record(), |record| match approval {
            Some(approval) => {
                record.packages.insert(pkgbase.to_owned(), approval.clone());
            }
            None => {
                record.packages.remove(pkgbase);
            }
        })
        .map_err(|_| Reason::Io)
    }

    fn drop_pending(&self, pkgbase: &str) -> Result<(), Reason> {
        take_pending(&self.dir, pkgbase)
            .map(|_| ())
            .map_err(|_| Reason::Io)
    }

    fn restore_pending(&self, review: &PendingReview) -> Result<(), Reason> {
        if get_pending(&self.dir, &review.pkgbase).is_some() {
            return Ok(());
        }
        write_pending(&self.dir, review).map_err(|_| Reason::Io)
    }
}

/// The log event and detail an applied `aur_approve` leaves, from the review it answered.
#[must_use]
pub fn approve_log(review: &PendingReview) -> (LogEvent, String) {
    match review.kind {
        PendingKind::Gate => (
            LogEvent::Approved,
            review
                .warnings
                .iter()
                .map(|w| w.rule.as_str())
                .collect::<Vec<_>>()
                .join(","),
        ),
        PendingKind::Payload => (LogEvent::PayloadAccepted, review.payload_kinds.join(",")),
    }
}

pub struct AurPendingSource {
    dir: Option<PathBuf>,
}

impl AurPendingSource {
    /// `None`: no state directory, so the area is unavailable.
    #[must_use]
    pub fn new(state_dir: Option<&Path>) -> AurPendingSource {
        AurPendingSource {
            dir: state_dir.map(aur_dir),
        }
    }
}

impl Source for AurPendingSource {
    fn area(&self) -> Area {
        Area::AurPending
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx, self.dir.as_deref()))
    }
}

fn run(ctx: &Context, aur: Option<&Path>) {
    let Some(aur) = aur else {
        ctx.publisher
            .unavailable(Area::AurPending, "no XDG_STATE_HOME or HOME");
        return;
    };
    let dir = pending_dir(aur);
    let mut seen: Option<Option<SystemTime>> = None;
    let mut expired = Instant::now()
        .checked_sub(EXPIRE_EVERY)
        .unwrap_or_else(Instant::now);
    while !ctx.shutdown.load(Ordering::Acquire) {
        if expired.elapsed() >= EXPIRE_EVERY {
            let _ = expire_pending(aur, SystemTime::now());
            expired = Instant::now();
        }
        let now = Some(modified(&dir));
        if seen != now {
            match list_pending(aur) {
                Ok(items) => {
                    seen = now;
                    ctx.publisher.publish(&items);
                }
                Err(_) => ctx
                    .publisher
                    .unavailable(Area::AurPending, "the pending reviews cannot be read"),
            }
        }
        let mut waited = Duration::ZERO;
        while waited < EVERY && !ctx.shutdown.load(Ordering::Acquire) {
            thread::sleep(SLICE);
            waited += SLICE;
        }
    }
}
