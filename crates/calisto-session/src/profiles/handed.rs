//! The files the document portal has handed to an isolated application: list them and withdraw them.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use calisto_core::Roots;
use calisto_proto::{
    Action, ActionResult, Effect, ErrorCode, HandedItem, HandedKind, MAX_HANDED, MAX_MESSAGE_BYTES,
    Message, PathMode, ProtocolError, Reason, ResultStatus, is_valid_profile_name,
};
use serde::Serialize;
use zbus::blocking::{Connection, connection::Builder};

use super::ProfileEnv;

/// The longest a whole question to the portal may take (`List` and every `Info`).
pub(crate) const PORTAL_DEADLINE: Duration = Duration::from_secs(5);
/// Questions waiting for the one thread that talks to the portal; past it the portal is not answering.
const QUEUE: usize = 16;
/// Bytes of a message left for items or effects, past which the rest is only counted.
const LIST_BYTES: usize = MAX_MESSAGE_BYTES - 4096;

const DEST: &str = "org.freedesktop.portal.Documents";
const PATH: &str = "/org/freedesktop/portal/documents";
const PERMISSIONS: [&str; 4] = ["read", "write", "grant-permissions", "delete"];

/// The portal is absent, broken or too slow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unavailable;

/// The permissions each application holds on a document.
pub(crate) type Apps = HashMap<String, Vec<String>>;

/// The three calls of `org.freedesktop.portal.Documents` this needs. `Delete` is not one of them: it
/// would take the document from every application.
pub(crate) trait Portal: Send {
    /// Document ids and host paths (with their final NUL) of `app_id`.
    fn list(&mut self, app_id: &str) -> Result<Vec<(String, Vec<u8>)>, Unavailable>;
    /// `None` when the document is gone.
    fn info(&mut self, id: &str) -> Result<Option<Apps>, Unavailable>;
    fn revoke(&mut self, id: &str, app_id: &str) -> Result<(), Unavailable>;
}

/// The portal on the session bus; the connection is made on first use and dropped on error.
#[derive(Default)]
pub(crate) struct DocumentPortal {
    connection: Option<Connection>,
}

impl DocumentPortal {
    /// Over a given connection (a private one in tests).
    #[cfg(test)]
    pub(crate) fn with_connection(connection: Connection) -> DocumentPortal {
        DocumentPortal {
            connection: Some(connection),
        }
    }

    fn call<B: Serialize + zbus::zvariant::DynamicType>(
        &mut self,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, zbus::Error> {
        if self.connection.is_none() {
            self.connection = Some(
                Builder::session()?
                    .method_timeout(PORTAL_DEADLINE)
                    .build()?,
            );
        }
        let connection = self.connection.as_ref().ok_or(zbus::Error::InvalidReply)?;
        let reply = connection.call_method(Some(DEST), PATH, Some(DEST), method, body);
        if matches!(reply, Err(zbus::Error::InputOutput(_))) {
            self.connection = None;
        }
        reply
    }
}

impl Portal for DocumentPortal {
    fn list(&mut self, app_id: &str) -> Result<Vec<(String, Vec<u8>)>, Unavailable> {
        let found: HashMap<String, Vec<u8>> = self
            .call("List", &(app_id,))
            .and_then(|reply| reply.body().deserialize())
            .map_err(|_| Unavailable)?;
        Ok(found.into_iter().collect())
    }

    fn info(&mut self, id: &str) -> Result<Option<Apps>, Unavailable> {
        match self.call("Info", &(id,)) {
            Ok(reply) => {
                let (_, apps): (Vec<u8>, Apps) =
                    reply.body().deserialize().map_err(|_| Unavailable)?;
                Ok(Some(apps))
            }
            // Portal 1.22.2 answers a document that is gone with `InvalidArgument`, not `NotFound`.
            Err(zbus::Error::MethodError(name, ..))
                if name.ends_with(".NotFound") || name.ends_with(".InvalidArgument") =>
            {
                Ok(None)
            }
            Err(_) => Err(Unavailable),
        }
    }

    fn revoke(&mut self, id: &str, app_id: &str) -> Result<(), Unavailable> {
        self.call("RevokePermissions", &(id, app_id, &PERMISSIONS[..]))
            .map(drop)
            .map_err(|_| Unavailable)
    }
}

fn in_time(deadline: Instant) -> Result<(), Unavailable> {
    if Instant::now() < deadline {
        Ok(())
    } else {
        Err(Unavailable)
    }
}

/// Every document `app_id` may read, sorted by path.
fn collect(
    portal: &mut dyn Portal,
    app_id: &str,
    deadline: Instant,
) -> Result<Vec<HandedItem>, Unavailable> {
    in_time(deadline)?;
    let mut items = Vec::new();
    for (id, mut path) in portal.list(app_id)? {
        in_time(deadline)?;
        let Some(apps) = portal.info(&id)? else {
            continue;
        };
        let Some(held) = apps.get(app_id) else {
            continue;
        };
        if !held.iter().any(|p| p == "read") {
            continue;
        }
        let mode = if held.iter().any(|p| p == "write") {
            PathMode::Rw
        } else {
            PathMode::Ro
        };
        while path.last() == Some(&0) {
            path.pop();
        }
        let found = std::fs::metadata(Path::new(OsStr::from_bytes(&path)));
        items.push(HandedItem {
            id,
            path: String::from_utf8_lossy(&path).into_owned(),
            kind: if found.as_ref().is_ok_and(std::fs::Metadata::is_dir) {
                HandedKind::Folder
            } else {
                HandedKind::File
            },
            mode,
            missing: found.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        });
    }
    items.sort_by(|a, b| (&a.path, &a.id).cmp(&(&b.path, &b.id)));
    Ok(items)
}

/// How many of `list` fit in one message.
fn fitting<T: Serialize>(list: &[T]) -> usize {
    let mut used = 0;
    list.iter()
        .take_while(|one| {
            used += serde_json::to_vec(one).map_or(LIST_BYTES, |bytes| bytes.len() + 1);
            used <= LIST_BYTES
        })
        .count()
}

/// The items one answer lists and how many it leaves out.
fn cut(mut items: Vec<HandedItem>) -> (Vec<HandedItem>, u32) {
    let all = items.len();
    items.truncate(MAX_HANDED);
    items.truncate(fitting(&items));
    let more = u32::try_from(all - items.len()).unwrap_or(u32::MAX);
    (items, more)
}

type Job = Box<dyn FnOnce(&mut dyn Portal) + Send>;

/// The one thread that talks to the portal, so a silent one holds no more than this thread, its
/// connection and [`QUEUE`] questions, and every caller gets an answer within the deadline.
#[derive(Clone)]
pub(crate) struct Documents {
    jobs: SyncSender<Job>,
    wait: Duration,
}

impl Documents {
    /// `None` when the thread cannot start.
    pub(crate) fn start(mut portal: impl Portal + 'static, wait: Duration) -> Option<Documents> {
        let (jobs, queue) = mpsc::sync_channel::<Job>(QUEUE);
        thread::Builder::new()
            .name("calisto-documents".to_owned())
            .spawn(move || {
                for job in queue {
                    job(&mut portal);
                }
            })
            .ok()?;
        Some(Documents { jobs, wait })
    }

    fn ask<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut dyn Portal, Instant) -> Result<T, Unavailable> + Send + 'static,
    ) -> Result<T, Unavailable> {
        let deadline = Instant::now() + self.wait;
        let (reply, answer) = mpsc::channel();
        self.jobs
            .try_send(Box::new(move |portal| {
                // Nobody waits for a question that sat in the queue past its time.
                let _ = reply.send(in_time(deadline).and_then(|()| work(portal, deadline)));
            }))
            .map_err(|_| Unavailable)?;
        answer.recv_timeout(self.wait).map_err(|_| Unavailable)?
    }

    fn all(&self, app_id: &str) -> Result<Vec<HandedItem>, Unavailable> {
        let app_id = app_id.to_owned();
        self.ask(move |portal, deadline| collect(portal, &app_id, deadline))
    }

    /// What `app_id` may read: the listed items and the count of the rest.
    pub(crate) fn read(&self, app_id: &str) -> Result<(Vec<HandedItem>, u32), Unavailable> {
        self.all(app_id).map(cut)
    }

    /// Tries every id until the deadline; only reading again says what is gone.
    fn revoke(&self, app_id: &str, ids: Vec<String>) {
        let app_id = app_id.to_owned();
        let _ = self.ask(move |portal, deadline| {
            for id in ids {
                in_time(deadline)?;
                let _ = portal.revoke(&id, &app_id);
            }
            Ok(())
        });
    }
}

/// The application id of the profile `name`, when the profile exists.
fn app_of(env: &ProfileEnv, name: &str) -> Option<String> {
    (is_valid_profile_name(name) && env.profile_path(name).is_file())
        .then(|| calisto_core::profile::id_of(name))
}

fn silent() -> Message {
    Message::Error(ProtocolError::new(
        ErrorCode::Unavailable,
        "the document portal does not answer",
    ))
}

fn unknown_profile(dry_run: bool) -> Message {
    Message::Result(ActionResult::failure(
        ResultStatus::Refused,
        Reason::InvalidTarget,
        dry_run,
    ))
}

/// The answer to `handed`: a read, so it needs neither the kill switch nor a change.
pub(crate) fn answer(env: &ProfileEnv, documents: &Documents, name: &str) -> Message {
    let Some(app_id) = app_of(env, name) else {
        return unknown_profile(false);
    };
    match documents.read(&app_id) {
        Ok((items, more)) => Message::Handed { items, more },
        Err(Unavailable) => silent(),
    }
}

fn result(status: ResultStatus, dry_run: bool, mut effects: Vec<Effect>) -> ActionResult {
    effects.truncate(fitting(&effects));
    ActionResult {
        status,
        dry_run,
        undo_id: None,
        reason: None,
        warnings: Vec::new(),
        effects,
        protected_by: Vec::new(),
        job: None,
    }
}

/// `handed_withdraw`. `roots` already carries the kill switch. The record is written before the portal
/// is asked, and `undo_id` stays null: nothing gives access back.
pub(crate) fn withdraw(
    env: &ProfileEnv,
    documents: &Documents,
    roots: &Roots,
    action: &Action,
    dry_run: bool,
    now: &str,
) -> Message {
    let failure = |status, reason| Message::Result(ActionResult::failure(status, reason, dry_run));
    let Action::HandedWithdraw { name, ids } = action else {
        return failure(ResultStatus::Refused, Reason::InvalidTarget);
    };
    if !roots.enabled {
        return failure(ResultStatus::Refused, Reason::Disabled);
    }
    let Some(app_id) = app_of(env, name) else {
        return unknown_profile(dry_run);
    };
    let Ok(mut targets) = documents.all(&app_id) else {
        return silent();
    };
    if let Some(ids) = ids {
        let asked: HashSet<&String> = ids.iter().collect();
        targets.retain(|item| asked.contains(&item.id));
    }
    let effect = |item: &HandedItem| Effect::Handed {
        profile: name.clone(),
        path: item.path.clone(),
        mode: item.mode,
    };
    if targets.is_empty() || dry_run {
        let status = if targets.is_empty() {
            ResultStatus::Already
        } else {
            ResultStatus::Applied
        };
        return Message::Result(result(
            status,
            dry_run,
            targets.iter().map(effect).collect(),
        ));
    }
    let record = match calisto_core::record_withdrawal(roots, action, now) {
        Ok(id) => id,
        Err(reason) => return failure(ResultStatus::Failed, reason),
    };
    documents.revoke(
        &app_id,
        targets.iter().map(|item| item.id.clone()).collect(),
    );
    // Unread, nothing is claimed as withdrawn; the record stays, because something may be.
    let Ok(after) = documents.all(&app_id) else {
        return failure(ResultStatus::Failed, Reason::Bus);
    };
    let left: HashSet<String> = after.into_iter().map(|item| item.id).collect();
    let gone: Vec<Effect> = targets
        .iter()
        .filter(|item| !left.contains(&item.id))
        .map(effect)
        .collect();
    let complete = gone.len() == targets.len();
    if gone.is_empty() {
        calisto_core::discard_withdrawal(roots, &record);
    }
    let mut done = result(ResultStatus::Applied, false, gone);
    if !complete {
        done.status = ResultStatus::Failed;
        done.reason = Some(Reason::Bus);
    }
    Message::Result(done)
}

#[cfg(test)]
#[path = "handed_tests.rs"]
pub(crate) mod tests;
