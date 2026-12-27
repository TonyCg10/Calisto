//! `calisto appimage`: list, inspect, install, update, roll back, remove and key review, through the service or,
//! with it stopped, in this process.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;

use calisto_core::profile::boxspec::x11_ready;
use calisto_proto::{
    Action, ActionKind, ActionResult, AppimageItem, Area, CheckResult, Grants, Inspected, JobPhase,
    JournalItem, Message, PinRelation, ProfileKey, Reason, Request, ResultStatus, ReviewKind,
    ScanState, SignatureState, UpdateKind, VersionRelation,
};
use calisto_session::appimage::{self as local, Failure, Run};
use serde::Serialize;

use crate::args::AppimageCommand;
use crate::client::ClientError;
use crate::copy::{self, appimage as words, profiles};
use crate::profile_cmd::{Ask, Done, Env, Flags, Stop};
use crate::views::appimages::{self as view, one_line, size};
use crate::views::{self, RenderOptions};

/// Polls without sight of the job before giving up on its outcome.
const UNSEEN_POLLS: u32 = 100;

pub struct Cmd<'a> {
    pub ask: &'a mut Ask<'a>,
    /// The in-process surroundings, or why there are none. Only used with the service stopped.
    pub local: Result<&'a local::Env, &'a str>,
    pub journal: &'a dyn Fn() -> Vec<JournalItem>,
    /// The flag that stops an in-process job; asked for only when one starts.
    pub cancel: &'a dyn Fn() -> Arc<AtomicBool>,
    pub pause: Duration,
    pub input: &'a mut dyn BufRead,
    pub out: &'a mut dyn Write,
    pub env: &'a Env,
    pub flags: Flags,
    pub options: &'a RenderOptions,
}

/// How an action ended, wherever it ran.
struct Outcome {
    result: ActionResult,
    detail: Option<String>,
    cancelled: bool,
    /// The service's job ended and nothing says how.
    unknown: bool,
    /// The size of the download, when the service showed it.
    downloaded: bool,
}

impl Outcome {
    fn of(result: ActionResult) -> Outcome {
        Outcome {
            result,
            detail: None,
            cancelled: false,
            unknown: false,
            downloaded: false,
        }
    }

    fn done(&self) -> bool {
        !self.cancelled
            && !self.unknown
            && matches!(
                self.result.status,
                ResultStatus::Applied | ResultStatus::Already
            )
    }

    fn undo_id(&self) -> &str {
        self.result.undo_id.as_deref().unwrap_or("-")
    }
}

fn stopped(error: &ClientError) -> bool {
    matches!(error, ClientError::NotRunning | ClientError::NoSocket)
}

fn unexpected() -> Stop {
    ClientError::BadMessage("unexpected message".to_owned()).into()
}

fn refused_result(reason: Option<Reason>, dry_run: bool) -> ActionResult {
    ActionResult::failure(ResultStatus::Refused, reason.unwrap_or(Reason::Io), dry_run)
}

impl Cmd<'_> {
    pub fn run(&mut self, command: &AppimageCommand) -> Result<Done, Stop> {
        match command {
            AppimageCommand::List => self.list(),
            AppimageCommand::View(what) => self.view(what),
            AppimageCommand::Install(path) => self.install(path),
            AppimageCommand::Check(name) => self.check(name.as_deref()),
            AppimageCommand::Update(name) => self.update(name),
            AppimageCommand::Rollback(name) => self.rollback(name),
            AppimageCommand::Remove(name) => self.remove(name),
            AppimageCommand::Review(name) => self.review(name),
        }
    }

    fn say(&mut self, text: &str) -> Result<(), Stop> {
        writeln!(self.out, "{text}")?;
        Ok(())
    }

    /// A line made of words an image or a server chose: no control bytes reach the terminal.
    fn tell(&mut self, text: &str) -> Result<(), Stop> {
        self.say(&views::clean_text(text))
    }

    fn print_json(&mut self, value: &impl Serialize) -> Result<(), Stop> {
        let text = serde_json::to_string(value).map_err(|e| Stop::Say(e.to_string()))?;
        self.say(&text)
    }

    fn here(&self) -> Result<local::Env, Stop> {
        self.local.cloned().map_err(|why| Stop::Say(why.to_owned()))
    }

    /// The area, and whether the service answered.
    fn items(&mut self) -> Result<(Vec<AppimageItem>, bool), Stop> {
        let request = Request::Get {
            area: Area::Appimages,
            app: None,
        };
        match (self.ask)(&request) {
            Ok(Message::Snapshot { items, .. }) => Ok((views::decode(&items), true)),
            Ok(Message::Unavailable { reason, .. }) => {
                Err(Stop::Say(copy::unavailable_area(&reason)))
            }
            Ok(Message::Error(e)) => Err(ClientError::Protocol(e).into()),
            Ok(_) => Err(unexpected()),
            Err(e) if stopped(&e) => Ok((local::list(&self.here()?), false)),
            Err(e) => Err(e.into()),
        }
    }

    fn item(&mut self, name: &str) -> Result<Option<(AppimageItem, bool)>, Stop> {
        let (items, live) = self.items()?;
        let found = items.into_iter().find(|item| item.key == name);
        if found.is_none() {
            self.say(&words::no_such(name))?;
        }
        Ok(found.map(|item| (item, live)))
    }

    fn list(&mut self) -> Result<Done, Stop> {
        let (items, _) = self.items()?;
        if self.flags.json {
            self.print_json(&items)?;
        } else {
            let text = view::render_list(&items, self.options);
            self.say(&text)?;
        }
        Ok(Done::Ok)
    }

    /// A path shows what installing it would do; a name shows the installed one.
    fn view(&mut self, what: &str) -> Result<Done, Stop> {
        if !calisto_proto::is_valid_profile_name(what) {
            let (inspected, live) = match self.inspect(what)? {
                Ok(found) => found,
                Err(done) => return Ok(done),
            };
            if self.flags.json {
                self.print_json(&inspected)?;
            } else {
                let x11 = self.x11_ready(&inspected)?;
                self.sheet(&inspected, live, x11)?;
            }
            return Ok(Done::Ok);
        }
        let Some((item, _)) = self.item(what)? else {
            return Ok(Done::Refused);
        };
        if self.flags.json {
            self.print_json(&item)?;
        } else {
            let text = view::render_view(&item, self.options, self.env.utc_offset);
            self.say(&text)?;
        }
        Ok(Done::Ok)
    }

    fn refuse(&mut self, outcome: &Outcome) -> Result<Done, Stop> {
        if self.flags.json {
            self.print_json(&outcome.result)?;
        } else if outcome.cancelled {
            self.say(words::CANCELLED_JOB)?;
        } else if outcome.unknown {
            self.say(words::OUTCOME_UNKNOWN)?;
        } else {
            let why = words::refusal(outcome.result.reason);
            self.tell(&words::not_done(why, outcome.detail.as_deref()))?;
        }
        Ok(Done::Refused)
    }

    /// `Err` is how the command ends when the file is refused.
    fn inspect(&mut self, path: &str) -> Result<Result<(Inspected, bool), Done>, Stop> {
        let absolute = std::path::absolute(path)
            .unwrap_or_else(|_| PathBuf::from(path))
            .to_string_lossy()
            .into_owned();
        let request = Request::AppimageInspect {
            path: absolute.clone(),
        };
        let mut outcome = match (self.ask)(&request) {
            Ok(Message::Inspected(inspected)) => return Ok(Ok((*inspected, true))),
            Ok(Message::Result(result)) => Outcome::of(result),
            Ok(Message::Error(e)) => return Err(ClientError::Protocol(e).into()),
            Ok(_) => return Err(unexpected()),
            Err(e) if stopped(&e) => match local::inspect(&self.here()?, &absolute) {
                Ok(inspected) => return Ok(Ok((inspected, false))),
                Err(failure) => failed(&failure, false),
            },
            Err(e) => return Err(e.into()),
        };
        outcome.result.dry_run = self.flags.dry_run;
        self.refuse(&outcome).map(Err)
    }

    /// Whether `found` can be isolated here as to X11: it does not need it, or can get a server of its own.
    /// `None`: the service does not say.
    fn x11_ready(&mut self, found: &Inspected) -> Result<Option<bool>, Stop> {
        if found.x11.is_none() {
            return Ok(Some(true));
        }
        let request = Request::Get {
            area: Area::Overview,
            app: None,
        };
        match (self.ask)(&request) {
            Ok(Message::Snapshot { items, .. }) => Ok(crate::profile_cmd::x11_ready(&items)),
            Ok(_) => Ok(None),
            Err(e) if stopped(&e) => Ok(Some(x11_ready(&self.here()?.tools.x11))),
            Err(e) => Err(e.into()),
        }
    }

    /// What the file is: name, version, size, signature, where updates come from and Electron.
    fn sheet(&mut self, found: &Inspected, live: bool, x11: Option<bool>) -> Result<(), Stop> {
        let mut lines = vec![words::sheet_header(
            &one_line(&found.display),
            found.version.as_deref(),
            &size(found.file_bytes),
        )];
        let signature = &found.signature;
        if let (SignatureState::Signed, Some(value)) = (&signature.state, &signature.fingerprint) {
            lines.push(words::sheet_signed(
                &one_line(signature.uid.as_deref().unwrap_or("-")),
                &view::fingerprint(value),
            ));
            let pin = match signature.pin {
                PinRelation::New => Some(words::PIN_NEW),
                PinRelation::Same => Some(words::PIN_SAME),
                PinRelation::Changed => Some(words::PIN_CHANGED),
                PinRelation::None => None,
            };
            lines.extend(pin.map(str::to_owned));
        } else {
            lines.push(words::SHEET_UNSIGNED.to_owned());
            if signature.pin == PinRelation::Changed {
                lines.push(words::PIN_UNSIGNED_AFTER_SIGNED.to_owned());
            }
        }
        lines.push(match &found.update.line {
            Some(update) if found.update.kind != UpdateKind::None => {
                let host = found.update.r#where.as_deref();
                let host = host.filter(|host| !update.contains(host));
                words::sheet_updates(&one_line(update), host)
            }
            _ => words::SHEET_NO_UPDATES.to_owned(),
        });
        if found.electron {
            lines.push(words::SHEET_ELECTRON.to_owned());
        }
        lines.push(
            if live {
                words::SCAN_ON_INSTALL
            } else {
                words::SCAN_STOPPED
            }
            .to_owned(),
        );
        self.tell(&lines.join("\n"))?;
        if let Some(rule) = &found.x11 {
            let text = if x11 == Some(true) {
                profiles::x11_own(rule)
            } else {
                profiles::x11_refusal(&found.display, rule, x11)
            };
            self.tell(&text)?;
        }
        Ok(())
    }

    fn plan(&mut self, found: &Inspected) -> Result<(), Stop> {
        let name = &found.name;
        let id = calisto_core::profile::id_of(name);
        let data = &self.env.data_home;
        let tilde = |path: PathBuf| self.env.tilde(&path);
        let rows = [
            (
                format!(
                    "{}/",
                    tilde(data.join("calisto/appimages").join(name).join("current"))
                ),
                words::extracted(&size(found.tree_bytes_estimate)),
            ),
            (
                tilde(
                    self.env
                        .config_home
                        .join("calisto/profiles")
                        .join(format!("{name}.toml")),
                ),
                words::CREATE_PROFILE.to_owned(),
            ),
            (
                tilde(data.join("applications").join(format!("{id}.desktop"))),
                words::CREATE_MENU.to_owned(),
            ),
            (
                format!("{}/", tilde(data.join("calisto/homes").join(&id))),
                words::CREATE_HOME.to_owned(),
            ),
        ];
        let width = rows
            .iter()
            .map(|(p, _)| p.chars().count())
            .max()
            .unwrap_or(0);
        let mut lines = vec![String::new(), words::CREATE_TREE_HEADING.to_owned()];
        lines.extend(
            rows.iter()
                .map(|(path, what)| format!("  {path:<width$}  {what}")),
        );
        self.tell(&lines.join("\n"))
    }

    /// One `s/N` question; anything but `s` is no.
    fn answer(&mut self, question: &str) -> Result<bool, Stop> {
        write!(self.out, "{question}")?;
        self.out.flush()?;
        let mut answer = String::new();
        self.input.read_line(&mut answer)?;
        Ok(matches!(answer.trim(), "s" | "S"))
    }

    fn confirmed(&mut self) -> Result<bool, Stop> {
        if self.flags.yes || self.flags.dry_run {
            return Ok(true);
        }
        if self.answer(profiles::CONFIRM)? {
            return Ok(true);
        }
        self.say(profiles::CANCELLED)?;
        Ok(false)
    }

    /// Nothing is granted without its own yes; `--yes` and `--dry-run` grant nothing.
    fn grants(&mut self, found: &Inspected) -> Result<Grants, Stop> {
        let mut grants = Grants {
            network: false,
            dri: false,
            pulseaudio: false,
        };
        if found.proposals.is_empty() {
            return Ok(grants);
        }
        let proposals: Vec<(ProfileKey, &str)> = found
            .proposals
            .iter()
            .map(|p| (p.key, p.why.as_str()))
            .collect();
        if !self.flags.json {
            self.tell(&words::proposed(&proposals))?;
        }
        if self.flags.yes || self.flags.dry_run {
            return Ok(grants);
        }
        self.say("")?;
        for (key, why) in proposals {
            let slot = match key {
                ProfileKey::Network => &mut grants.network,
                ProfileKey::Dri => &mut grants.dri,
                ProfileKey::Pulseaudio => &mut grants.pulseaudio,
                ProfileKey::Look | ProfileKey::X11 => continue,
            };
            *slot = self.answer(&views::clean_text(&words::ask_grant(key, why)))?;
        }
        Ok(grants)
    }

    fn install(&mut self, path: &str) -> Result<Done, Stop> {
        let (found, live) = match self.inspect(path)? {
            Ok(found) => found,
            Err(done) => return Ok(done),
        };
        let x11 = self.x11_ready(&found)?;
        if !self.flags.json {
            self.sheet(&found, live, x11)?;
        }
        if x11 != Some(true) {
            if self.flags.json {
                return self.refuse(&Outcome::of(refused_result(
                    Some(Reason::X11Required),
                    self.flags.dry_run,
                )));
            }
            return Ok(Done::Refused);
        }
        let mut grants = Grants {
            network: false,
            dri: false,
            pulseaudio: false,
        };
        match &found.exists {
            Some(installed) if installed.relation == VersionRelation::Same => {
                if self.flags.json {
                    self.print_json(&found)?;
                } else {
                    self.say(words::SAME_INSTALLED)?;
                }
                return Ok(Done::Ok);
            }
            Some(installed) => {
                if !self.flags.json {
                    let older = installed.relation == VersionRelation::Older;
                    self.tell(&words::replaces(installed.version.as_deref(), older))?;
                }
            }
            None => {
                if !self.flags.json {
                    self.plan(&found)?;
                }
                grants = self.grants(&found)?;
            }
        }
        if !self.flags.json && !self.flags.yes && !self.flags.dry_run {
            self.say("")?;
        }
        if !self.confirmed()? {
            return Ok(Done::Ok);
        }
        let absolute = std::path::absolute(path)
            .unwrap_or_else(|_| PathBuf::from(path))
            .to_string_lossy()
            .into_owned();
        // Replacing is only what the person answered to; an unattended `--yes` never replaces.
        let action = Action::AppimageInstall {
            path: absolute,
            sha256: found.sha256.clone(),
            replace: found.exists.is_some() && !self.flags.yes,
            grants,
        };
        let outcome = self.act(action, &found.name, live)?;
        if !outcome.done() {
            return self.refuse(&outcome);
        }
        if self.flags.json {
            self.print_json(&outcome.result)?;
        } else if outcome.result.dry_run {
            self.say(profiles::DRY_RUN_DONE)?;
        } else {
            if live {
                let (items, _) = self.items()?;
                let scanned = items
                    .iter()
                    .any(|i| i.key == found.name && i.scan.state == ScanState::Clean);
                self.say(if scanned {
                    words::SCAN_CLEAN
                } else {
                    words::SCAN_NOT_DONE
                })?;
            }
            self.say(&words::installed_done(outcome.undo_id()))?;
        }
        Ok(Done::Ok)
    }

    /// Sends one action to the service, or does it here, and waits for its end.
    fn act(&mut self, action: Action, name: &str, live: bool) -> Result<Outcome, Stop> {
        if !live {
            return self.act_here(&action);
        }
        let dry_run = self.flags.dry_run;
        let kind = action.kind();
        let before = self.items()?.0.into_iter().find(|i| i.key == name);
        let seen: Vec<String> = (self.journal)().into_iter().map(|r| r.key).collect();
        let request = Request::Act {
            dry_run,
            actions: vec![action],
        };
        let result = match (self.ask)(&request)? {
            Message::Result(result) => result,
            Message::Error(e) => return Err(ClientError::Protocol(e).into()),
            _ => return Err(unexpected()),
        };
        if result.status != ResultStatus::Accepted {
            return Ok(Outcome::of(result));
        }
        self.follow(name, kind, before.as_ref(), &seen)
    }

    fn act_here(&mut self, action: &Action) -> Result<Outcome, Stop> {
        let env = self.here()?;
        let running = |name: &str| local::running_instances(&env, name) > 0;
        let run = Run {
            env: &env,
            cancel: (self.cancel)(),
            scans: None,
            running: &running,
            progress: &|_| {},
        };
        Ok(match local::run(&run, action, self.flags.dry_run) {
            Ok(result) => Outcome::of(result),
            Err(failure) => failed(&failure, self.flags.dry_run),
        })
    }

    /// Watches the area until the accepted job of `name` ends and says how.
    fn follow(
        &mut self,
        name: &str,
        kind: ActionKind,
        before: Option<&AppimageItem>,
        records: &[String],
    ) -> Result<Outcome, Stop> {
        let mut ran = false;
        let mut downloaded = false;
        let mut unseen = 0;
        loop {
            let item = self.items()?.0.into_iter().find(|i| i.key == name);
            let job = item.as_ref().and_then(|i| i.job.as_ref());
            if let (Some(item), Some(job)) = (&item, job) {
                ran = true;
                if !downloaded
                    && !self.flags.json
                    && job.phase == JobPhase::Download
                    && let Some(total) = job.total
                {
                    self.downloading(item, item.update.available.as_deref(), total)?;
                    downloaded = true;
                }
            } else {
                let record = (self.journal)().into_iter().rev().find(|r| {
                    !records.contains(&r.key) && r.summary.iter().any(|s| s.kind == kind)
                });
                let failure = item.as_ref().and_then(|i| i.last_failure.as_ref());
                let review = item.as_ref().and_then(|i| i.review.as_ref());
                let mut outcome = if let Some(record) = record {
                    let mut result = refused_result(None, false);
                    result.status = ResultStatus::Applied;
                    result.reason = None;
                    result.undo_id = Some(record.key);
                    Outcome::of(result)
                } else if let Some(failure) =
                    failure.filter(|&f| before.and_then(|b| b.last_failure.as_ref()) != Some(f))
                {
                    let mut outcome = Outcome::of(refused_result(Some(failure.reason), false));
                    outcome.detail.clone_from(&failure.detail);
                    outcome
                } else if review.is_some() && review != before.and_then(|b| b.review.as_ref()) {
                    Outcome::of(refused_result(Some(Reason::ReviewNeeded), false))
                } else if ran {
                    let mut outcome = Outcome::of(refused_result(None, false));
                    outcome.cancelled = true;
                    outcome
                } else if unseen < UNSEEN_POLLS {
                    unseen += 1;
                    thread::sleep(self.pause);
                    continue;
                } else {
                    let mut outcome = Outcome::of(refused_result(None, false));
                    outcome.unknown = true;
                    outcome
                };
                outcome.downloaded = downloaded;
                return Ok(outcome);
            }
            thread::sleep(self.pause);
        }
    }

    fn downloading(
        &mut self,
        item: &AppimageItem,
        version: Option<&str>,
        bytes: u64,
    ) -> Result<(), Stop> {
        let host = item.update.r#where.as_deref().unwrap_or("-");
        self.tell(&words::downloading(&item.name, version, host, &size(bytes)))
    }

    fn check(&mut self, name: Option<&str>) -> Result<Done, Stop> {
        let request = Request::AppimageCheck {
            name: name.map(str::to_owned),
        };
        let checked: Result<Vec<CheckResult>, Outcome> = match (self.ask)(&request) {
            Ok(Message::Checked { results }) => Ok(results),
            Ok(Message::Result(result)) => Err(Outcome::of(result)),
            Ok(Message::Error(e)) => return Err(ClientError::Protocol(e).into()),
            Ok(_) => return Err(unexpected()),
            Err(e) if stopped(&e) => {
                local::check(&self.here()?, name).map_err(|failure| failed(&failure, false))
            }
            Err(e) => return Err(e.into()),
        };
        let results = match checked {
            Ok(results) => results,
            Err(outcome) => return self.refuse(&outcome),
        };
        if self.flags.json {
            self.print_json(&results)?;
            return Ok(Done::Ok);
        }
        let (items, _) = self.items()?;
        let mut said = Vec::new();
        for item in items.iter().filter(|i| name.is_none_or(|n| i.key == n)) {
            let result = results.iter().find(|r| r.name == item.key);
            if let Some(review) = &item.review {
                said.push(words::check_review(
                    &item.name,
                    review.version.as_deref().unwrap_or("-"),
                    &item.key,
                    review.kind == ReviewKind::UnsignedAfterSigned,
                ));
            } else if let Some(version) = result.and_then(|r| r.available.as_deref()) {
                said.push(words::check_offered(&item.name, version));
            } else if let Some(why) = result.and_then(|r| r.error.as_deref()) {
                said.push(words::check_failed(&item.name, why));
            } else if name.is_some() {
                said.push(if item.update.kind == UpdateKind::None {
                    words::check_no_info(&item.name)
                } else {
                    words::check_current(&item.name)
                });
            }
        }
        let text = if said.is_empty() {
            if items.is_empty() {
                words::EMPTY.to_owned()
            } else {
                words::ALL_UP_TO_DATE.to_owned()
            }
        } else {
            one_line(&said.join(" "))
        };
        self.say(&text)?;
        Ok(Done::Ok)
    }

    fn update(&mut self, name: &str) -> Result<Done, Stop> {
        let Some((before, live)) = self.item(name)? else {
            return Ok(Done::Refused);
        };
        let action = Action::AppimageUpdate {
            name: name.to_owned(),
        };
        let outcome = self.act(action, name, live)?;
        if !outcome.done() {
            return self.refuse(&outcome);
        }
        if self.flags.json {
            self.print_json(&outcome.result)?;
        } else if outcome.result.dry_run {
            self.say(profiles::DRY_RUN_DONE)?;
        } else {
            let after = self.items()?.0.into_iter().find(|i| i.key == name);
            if let Some(after) = &after
                && !outcome.downloaded
            {
                self.downloading(after, after.version.as_deref(), after.file_bytes)?;
            }
            let signed = after.is_some_and(|after| after.signature.state == SignatureState::Signed);
            self.say(if signed {
                words::MATCHES_SIGNED
            } else {
                words::MATCHES_UNSIGNED
            })?;
            if !live {
                self.say(words::SCAN_STOPPED)?;
            }
            self.tell(&words::kept_previous(
                before.version.as_deref(),
                outcome.undo_id(),
            ))?;
        }
        Ok(Done::Ok)
    }

    fn rollback(&mut self, name: &str) -> Result<Done, Stop> {
        let Some((item, live)) = self.item(name)? else {
            return Ok(Done::Refused);
        };
        let Some(previous) = &item.previous else {
            let result = refused_result(Some(Reason::NoUpdate), self.flags.dry_run);
            if self.flags.json {
                self.print_json(&result)?;
            } else {
                self.say(&words::not_done(words::NO_PREVIOUS, None))?;
            }
            return Ok(Done::Refused);
        };
        if !self.flags.json {
            self.tell(&words::rolls_back(
                &item.name,
                previous.version.as_deref().unwrap_or("-"),
                item.version.as_deref().unwrap_or("-"),
            ))?;
        }
        if !self.confirmed()? {
            return Ok(Done::Ok);
        }
        let action = Action::AppimageRollback {
            name: name.to_owned(),
        };
        let outcome = self.act(action, name, live)?;
        if !outcome.done() {
            return self.refuse(&outcome);
        }
        if self.flags.json {
            self.print_json(&outcome.result)?;
        } else if outcome.result.dry_run {
            self.say(profiles::DRY_RUN_DONE)?;
        } else {
            if !live {
                self.say(words::SCAN_STOPPED)?;
            }
            self.say(words::DONE)?;
        }
        Ok(Done::Ok)
    }

    fn remove(&mut self, name: &str) -> Result<Done, Stop> {
        let Some((item, live)) = self.item(name)? else {
            return Ok(Done::Refused);
        };
        if !self.flags.json {
            let versions: Vec<&str> = item
                .version
                .iter()
                .chain(item.previous.iter().filter_map(|p| p.version.as_ref()))
                .map(String::as_str)
                .collect();
            let home = self
                .env
                .data_home
                .join("calisto/homes")
                .join(calisto_core::profile::id_of(name));
            let lines = [
                words::removes(&size(item.tree_bytes)),
                words::removes_files(&versions, 1 + usize::from(item.previous.is_some())),
                words::keeps_home(&format!("{}/", self.env.tilde(&home))),
            ];
            self.tell(&lines.join("\n"))?;
        }
        if !self.confirmed()? {
            return Ok(Done::Ok);
        }
        let action = Action::AppimageRemove {
            name: name.to_owned(),
        };
        let outcome = self.act(action, name, live)?;
        if !outcome.done() {
            return self.refuse(&outcome);
        }
        if self.flags.json {
            self.print_json(&outcome.result)?;
        } else if outcome.result.dry_run {
            self.say(profiles::DRY_RUN_DONE)?;
        } else {
            self.say(&words::installed_done(outcome.undo_id()))?;
        }
        Ok(Done::Ok)
    }

    fn review(&mut self, name: &str) -> Result<Done, Stop> {
        let Some((item, live)) = self.item(name)? else {
            return Ok(Done::Refused);
        };
        let Some(review) = item.review.clone() else {
            if self.flags.json {
                self.print_json(&item.review)?;
            } else {
                self.tell(&words::nothing_to_review(&item.name))?;
            }
            return Ok(Done::Ok);
        };
        if self.flags.json {
            self.print_json(&review)?;
            return Ok(Done::Ok);
        }
        let unsigned = review.kind == ReviewKind::UnsignedAfterSigned;
        let mut lines = vec![
            words::review_title(&item.name, review.version.as_deref(), unsigned),
            if unsigned {
                words::REVIEW_UNSIGNED
            } else {
                words::REVIEW_CHANGED
            }
            .to_owned(),
            String::new(),
        ];
        let indent = words::FINGERPRINT_INDENT;
        let pinned = view::fingerprint_lines(item.signature.fingerprint.as_deref().unwrap_or("-"));
        lines.push(format!("{}{}", words::FINGERPRINT_PINNED, pinned[0]));
        lines.push(format!("{indent}{}", pinned[1]));
        if let Some(uid) = &item.signature.uid {
            lines.push(format!("{indent}«{}»", one_line(uid)));
        }
        if let Some(since) = item
            .signature
            .pinned_at
            .as_deref()
            .and_then(calisto_core::parse_rfc3339)
            .and_then(|time| views::stamp(time, self.env.now, self.env.utc_offset))
        {
            lines.push(format!("{indent}{}", words::pinned_since(&since.text())));
        }
        match &review.fingerprint {
            Some(value) if !unsigned => {
                let new = view::fingerprint_lines(value);
                lines.push(format!("{}{}", words::FINGERPRINT_NEW, new[0]));
                lines.push(format!("{indent}{}", new[1]));
                if let Some(uid) = &review.uid {
                    lines.push(format!("{indent}«{}»", one_line(uid)));
                }
            }
            _ => lines.push(format!(
                "{}{}",
                words::FINGERPRINT_NEW,
                words::FINGERPRINT_NONE
            )),
        }
        lines.push(String::new());
        lines.push(words::REVIEW_CHECK.to_owned());
        lines.push(words::REVIEW_TYPING.to_owned());
        self.tell(&lines.join("\n"))?;
        write!(self.out, "{}", words::ask_typed(name))?;
        self.out.flush()?;
        let mut typed = String::new();
        self.input.read_line(&mut typed)?;
        let typed = typed.trim().to_owned();
        if typed.is_empty() {
            self.say(profiles::CANCELLED)?;
            return Ok(Done::Ok);
        }
        let action = Action::AppimageKeyAccept {
            name: name.to_owned(),
            fingerprint: review.fingerprint.clone().filter(|_| !unsigned),
            typed,
        };
        let outcome = self.act(action, name, live)?;
        if !outcome.done() {
            return self.refuse(&outcome);
        }
        if outcome.result.dry_run {
            self.say(profiles::DRY_RUN_DONE)?;
        } else {
            if !live {
                self.say(words::SCAN_STOPPED)?;
            }
            self.tell(&words::accepted(
                &item.name,
                review.version.as_deref(),
                unsigned,
                outcome.undo_id(),
            ))?;
        }
        Ok(Done::Ok)
    }
}

fn failed(failure: &Failure, dry_run: bool) -> Outcome {
    let status = match failure.reason {
        Reason::Io | Reason::DownloadFailed => ResultStatus::Failed,
        _ => ResultStatus::Refused,
    };
    let mut outcome = Outcome::of(ActionResult::failure(status, failure.reason, dry_run));
    outcome.detail.clone_from(&failure.detail);
    outcome.cancelled = failure.cancelled;
    outcome
}

#[cfg(test)]
#[path = "appimage_tests.rs"]
mod tests;
