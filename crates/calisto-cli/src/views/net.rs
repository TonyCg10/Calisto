//! `calisto net`: the rule list, `block` with its keep prompt, `unblock`, `revert`, `resume`, `protected`.

use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use calisto_core::parse_rfc3339;
use calisto_proto::{
    AddrDest, Area, AreaState, ErrorCode, Message, NameDest, NetRuleItem, NetRulesEntry,
    ProtocolError, Request, RuleDest,
};
use serde_json::Value;

use super::connections::{REASON_CALISTOD_DOWN, REASON_SESSION_DOWN, clean, resolve};
use super::{RenderOptions, decode, relative, truncate};
use crate::client::{ClientError, NetConn, request};
use crate::copy;

/// Window the service gives a change when the pending item cannot be read.
const WINDOW_SECS: u64 = 60;
/// `change_rule` of a pending resume (protocol v6).
const RESUME: &str = "resume";
const NAME_WIDTH: usize = 14;
const ID_WIDTH: usize = 4;

/// What the commands ask of the session: reads on their own connection, net requests on the one
/// that holds the change ids (B14).
pub trait Backend {
    fn get(&mut self, request: &Request) -> Result<Message, ClientError>;
    fn net(&mut self, request: &Request) -> Result<Message, ClientError>;
}

pub struct Live {
    socket: PathBuf,
    conn: Option<NetConn>,
}

impl Live {
    pub fn new(socket: PathBuf) -> Live {
        Live { socket, conn: None }
    }
}

impl Backend for Live {
    fn get(&mut self, req: &Request) -> Result<Message, ClientError> {
        request(&self.socket, req)
    }

    fn net(&mut self, req: &Request) -> Result<Message, ClientError> {
        if self.conn.is_none() {
            self.conn = Some(NetConn::open(&self.socket)?);
        }
        match self.conn.as_mut() {
            Some(conn) => conn.ask(req),
            None => Err(ClientError::Closed),
        }
    }
}

/// How the keep question ended. Only an explicit yes in time keeps the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Keep,
    /// The person answered anything else, or closed the input.
    Undo,
    /// Nobody answered and the window is over.
    Expired,
    /// There is no terminal to ask on.
    NoTerminal,
}

/// The keep question of `block` and `resume`.
pub trait Confirm {
    /// Asks for at most `secs`.
    fn confirm(&mut self, secs: u64) -> Answer;
}

/// `calistod`'s window may end up to two seconds after the countdown, which rounds down twice.
const WINDOW_SLACK: Duration = Duration::from_secs(2);

/// Asks on the terminal with a countdown; with no terminal the answer is no.
pub struct TerminalConfirm {
    pub tty: bool,
}

fn is_yes(line: &str) -> bool {
    matches!(
        line.trim().to_lowercase().as_str(),
        "s" | "si" | "sí" | "y" | "yes"
    )
}

impl Confirm for TerminalConfirm {
    fn confirm(&mut self, secs: u64) -> Answer {
        if !self.tty {
            return Answer::NoTerminal;
        }
        let (tx, rx) = mpsc::channel();
        // The reader may outlive the countdown; the process ends right after.
        thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            let _ = tx.send(line);
        });
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let shown = left.as_secs() + u64::from(left.subsec_nanos() > 0);
            print!("\r{}", copy::keep_prompt(shown));
            let _ = std::io::stdout().flush();
            if left.is_zero() {
                println!();
                // Let the window end by itself: a revert sent before that counts as the person's.
                thread::sleep(WINDOW_SLACK);
                return Answer::Expired;
            }
            match rx.recv_timeout(left.min(Duration::from_secs(1))) {
                Ok(line) if is_yes(&line) => return Answer::Keep,
                Ok(_) => return Answer::Undo,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    println!();
                    return Answer::Undo;
                }
            }
        }
    }
}

fn client_text(error: &ClientError) -> String {
    match error {
        ClientError::NotRunning | ClientError::NoSocket => copy::NET_NEEDS_SERVICE.to_owned(),
        other => other.to_string(),
    }
}

/// The Spanish text of an error the service sent for a net request.
pub fn net_error(error: &ProtocolError, name: &str, dest: &str) -> String {
    match error.code {
        ErrorCode::Refused => error
            .reason
            .as_deref()
            .and_then(|reason| copy::net_refusal(reason, name, dest))
            .unwrap_or_else(|| copy::net_failed(&error.message)),
        ErrorCode::Busy => copy::NET_BUSY.to_owned(),
        ErrorCode::Unauthorized => copy::NET_UNAUTHORIZED.to_owned(),
        ErrorCode::Unavailable if error.message == REASON_CALISTOD_DOWN => {
            copy::NET_CALISTOD_DOWN.to_owned()
        }
        _ => copy::net_failed(&error.message),
    }
}

fn snapshot(backend: &mut dyn Backend, area: Area) -> Result<Vec<Value>, String> {
    let reply = backend
        .get(&Request::Get { area, app: None })
        .map_err(|e| client_text(&e))?;
    match reply {
        Message::Snapshot { items, .. } => Ok(items),
        Message::Error(e) => Err(net_error(&e, "", "")),
        Message::Unavailable { reason, .. } => Err(copy::net_down_reason(&reason)),
        _ => Err(copy::net_failed("respuesta inesperada")),
    }
}

/// `n<digits>`: what the service accepts as a rule id.
fn is_rule_id(id: &str) -> bool {
    id.strip_prefix('n')
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn rule_number(id: &str) -> u64 {
    id.strip_prefix('n')
        .and_then(|n| n.parse().ok())
        .unwrap_or(u64::MAX)
}

/// A name, unless the word is an address or a CIDR.
fn dest_of(word: &str, subdomains: bool) -> RuleDest {
    if crate::args::is_address(word) {
        RuleDest::Addr(AddrDest {
            addr: word.to_owned(),
        })
    } else {
        RuleDest::Name(NameDest {
            name: word.to_owned(),
            subdomains,
        })
    }
}

/// The display name, or the application's key without its kind when the service knows none (it then
/// sends nothing or the key itself).
fn short_name(name: Option<&str>, key: &str) -> String {
    name.filter(|name| *name != key)
        .unwrap_or_else(|| key.rsplit(':').next().unwrap_or(key))
        .to_owned()
}

fn rule_name(item: &NetRuleItem) -> String {
    short_name(item.name.as_deref(), &item.app)
}

/// The rule list, undone changes after it, and the notes of the preview's lámina 8.
pub fn render_net(entries: &[NetRulesEntry], options: &RenderOptions) -> String {
    let mut rules: Vec<&NetRuleItem> = entries
        .iter()
        .filter_map(|e| match e {
            NetRulesEntry::Rule(r) => Some(r),
            _ => None,
        })
        .collect();
    rules.sort_by_key(|r| rule_number(&r.id));
    let pending: Vec<&str> = entries
        .iter()
        .filter_map(|e| match e {
            NetRulesEntry::Pending(p) => Some(p.change_rule.as_str()),
            _ => None,
        })
        .collect();
    let width = options.width;
    let side = copy::NET_HITS_HEADER;
    let head = copy::net_blocks_header(rules.len());
    let pad = width
        .saturating_sub(head.chars().count() + side.chars().count())
        .max(1);
    let mut out = vec![format!("{head}{}{side}", " ".repeat(pad))];
    if rules.is_empty() {
        out.push(format!("  {}", copy::NET_NONE));
    }
    for rule in rules {
        let mut left = format!(
            "  {:<ID_WIDTH$}{:<NAME_WIDTH$} {}",
            rule.id,
            truncate(&rule_name(rule), NAME_WIDTH),
            copy::net_dest(rule.dest.as_ref())
        );
        if rule.state == calisto_proto::RuleState::Pending || pending.contains(&rule.id.as_str()) {
            left = format!("{left}  ({})", copy::NET_PENDING_MARK);
        }
        let hits = rule.hits_today.unwrap_or(rule.hits).to_string();
        let left = truncate(&left, width.saturating_sub(hits.len() + 2).max(10));
        let pad = width
            .saturating_sub(left.chars().count() + hits.len())
            .max(1);
        out.push(format!("{left}{}{hits}", " ".repeat(pad)));
        // Its own line: beside a long destination it would be the part cut off.
        if rule.addresses == 0 && matches!(rule.dest, Some(RuleDest::Name(_))) {
            out.push(format!("{:ID_WIDTH$}  {}", "", copy::NET_IDLE_MARK));
        }
    }
    let undone: Vec<String> = entries
        .iter()
        .filter_map(|e| match e {
            NetRulesEntry::Reverted(r) => Some(
                copy::net_undone_row(
                    &short_name(r.name.as_deref(), &r.app),
                    &copy::net_dest(r.dest.as_ref()),
                    r.why,
                ) + &format!(" · {}", relative(&r.at, options.now)),
            ),
            _ => None,
        })
        .collect();
    if !undone.is_empty() {
        out.push(String::new());
        out.push(copy::NET_UNDONE_HEADER.to_owned());
        out.extend(undone);
    }
    out.push(copy::net_never());
    out.push(copy::NET_IF_WRONG.to_owned());
    clean(&out.join("\n"))
}

/// `calisto net`: what is blocked now, or why nothing is.
///
/// # Errors
/// The session cannot be reached or answers badly.
pub fn run_list(backend: &mut dyn Backend, options: &RenderOptions) -> Result<String, ClientError> {
    let Message::Hello(hello) = backend.get(&Request::Hello)? else {
        return Err(ClientError::BadMessage("expected a hello".to_owned()));
    };
    let Some(status) = hello.areas.get(&Area::NetRules) else {
        return Ok(copy::NET_OLD_SERVICE.to_owned());
    };
    if status.state != AreaState::Ready {
        let reason = status.reason.as_deref().unwrap_or_default();
        return Ok(match (status.state, reason) {
            (AreaState::Disabled, _) => {
                format!("{}\n\n  {}", copy::NET_DISABLED, copy::NET_REMOVE_DISABLED)
            }
            (_, REASON_CALISTOD_DOWN) => {
                format!("{}\n\n  {}", copy::NET_DOWN, copy::START_CALISTOD)
            }
            (_, REASON_SESSION_DOWN) => {
                format!("{}\n\n  {}", copy::NET_NEED_SESSION, copy::START_SESSION)
            }
            (state, reason) => copy::net_down_reason(&copy::area_state_reason(
                state,
                Some(reason).filter(|r| !r.is_empty()),
            )),
        });
    }
    if status.detail.as_deref() == Some("paused") {
        return Ok(copy::NET_PAUSED.to_owned());
    }
    // The bad file stays named until a restart, while rules added since then apply: list them too.
    let banner = (status.detail.as_deref() == Some("bad_file")).then_some(copy::NET_BAD_FILE);
    let items = match backend.get(&Request::Get {
        area: Area::NetRules,
        app: None,
    })? {
        Message::Snapshot { items, .. } => items,
        Message::Error(e) => return Ok(net_error(&e, "", "")),
        _ => return Err(ClientError::BadMessage("unexpected message".to_owned())),
    };
    let list = render_net(&decode(&items), options);
    Ok(match banner {
        Some(banner) => format!("{banner}\n\n{list}"),
        None => list,
    })
}

/// `block APP [DEST]`: add, wait for the answer, keep or revert, all on one connection (B14).
///
/// # Errors
/// The text to print on stderr: the app is unknown, the rule is refused or the service failed.
pub fn run_block(
    backend: &mut dyn Backend,
    confirm: &mut dyn Confirm,
    say: &mut dyn FnMut(&str),
    app: &str,
    dest: Option<&str>,
    subdomains: bool,
    clock: &dyn Fn() -> SystemTime,
) -> Result<(), String> {
    let items = snapshot(backend, Area::Connections)?;
    let connections: Vec<calisto_proto::ConnectionItem> = decode(&items);
    let item = resolve(&connections, app)?;
    let name = clean(&super::app_name(&item.app));
    if !item.blockable {
        return Err(copy::not_blockable(item.why, &name));
    }
    let rule_dest = dest.map(|word| dest_of(word, subdomains));
    let dest_text = copy::net_dest(rule_dest.as_ref());
    say(&copy::block_will_cut(&name, rule_dest.as_ref()));
    let add = Request::NetRuleAdd {
        app: item.key.clone(),
        dest: rule_dest.clone(),
    };
    let (change, rule) = match backend.net(&add).map_err(|e| client_text(&e))? {
        Message::NetResult {
            change: Some(change),
            rule: Some(rule),
        } => (change, rule),
        Message::Error(e) => return Err(net_error(&e, &name, &dest_text)),
        _ => return Err(copy::net_failed("respuesta inesperada")),
    };
    let rules: Vec<NetRulesEntry> = snapshot(backend, Area::NetRules)
        .map(|v| decode(&v))
        .unwrap_or_default();
    let secs = seconds_left(&rules, &rule, clock());
    if let Some(NetRulesEntry::Rule(found)) = rules
        .iter()
        .find(|e| matches!(e, NetRulesEntry::Rule(r) if r.id == rule))
        && matches!(rule_dest, Some(RuleDest::Name(_)))
    {
        say(&copy::block_resolved(found.addresses));
    }
    say(&copy::block_applied(secs));
    let mut answer = confirm.confirm(secs);
    if answer == Answer::Keep {
        return match backend
            .net(&Request::NetKeep { change })
            .map_err(|e| client_text(&e))?
        {
            Message::NetResult { .. } => {
                say(&copy::block_kept(&rule));
                Ok(())
            }
            Message::Error(e) if e.code == ErrorCode::InvalidRequest => {
                Err(copy::NET_WINDOW_ENDED.to_owned())
            }
            Message::Error(e) => Err(net_error(&e, &name, &dest_text)),
            _ => Err(copy::net_failed("respuesta inesperada")),
        };
    }
    match backend
        .net(&Request::NetRevert { change })
        .map_err(|e| client_text(&e))?
    {
        Message::NetResult { .. } => {}
        // The window ended by itself first, whatever the answer was.
        Message::Error(e) if e.code == ErrorCode::InvalidRequest => answer = Answer::Expired,
        Message::Error(e) => return Err(net_error(&e, &name, &dest_text)),
        _ => return Err(copy::net_failed("respuesta inesperada")),
    }
    say(&copy::block_undone(
        &name,
        rule_dest.as_ref(),
        answer,
        WINDOW_SECS,
    ));
    Ok(())
}

/// Seconds left in the window of `change_rule`, against `now` read after the add came back: the
/// password dialog before it may have taken any time.
fn seconds_left(rules: &[NetRulesEntry], change_rule: &str, now: SystemTime) -> u64 {
    rules
        .iter()
        .find_map(|e| match e {
            NetRulesEntry::Pending(p) if p.change_rule == change_rule => parse_rfc3339(&p.deadline),
            _ => None,
        })
        .and_then(|deadline| deadline.duration_since(now).ok())
        .map_or(WINDOW_SECS, |left| left.as_secs())
}

/// What a net request that answers `net_result` says, or the error text.
fn plain_result(
    reply: Message,
    then: impl FnOnce(Option<String>) -> String,
) -> Result<String, String> {
    match reply {
        Message::NetResult { change, .. } => Ok(then(change)),
        Message::Error(e) => Err(net_error(&e, "", "")),
        _ => Err(copy::net_failed("respuesta inesperada")),
    }
}

/// `unblock ID`: removes a rule at once (the service asks for the password).
///
/// # Errors
/// The text for stderr.
pub fn run_unblock(backend: &mut dyn Backend, id: &str) -> Result<String, String> {
    if !is_rule_id(id) {
        return Err(copy::NET_BAD_RULE_ID.to_owned());
    }
    let reply = backend
        .net(&Request::NetRuleRemove { id: id.to_owned() })
        .map_err(|e| client_text(&e))?;
    plain_result(reply, |_| copy::rule_removed(id))
}

/// `revert` from another process: the pending rule is removed, since only the connection that
/// made the change may revert it by change id (B14).
///
/// # Errors
/// The text for stderr.
pub fn run_revert(backend: &mut dyn Backend) -> Result<String, String> {
    let rules: Vec<NetRulesEntry> = decode(&snapshot(backend, Area::NetRules)?);
    let Some(id) = rules.iter().find_map(|e| match e {
        NetRulesEntry::Pending(p) => Some(p.change_rule.clone()),
        _ => None,
    }) else {
        return Ok(copy::NET_NOTHING_PENDING.to_owned());
    };
    if id == RESUME {
        return Ok(copy::NET_RESUME_PENDING.to_owned());
    }
    let reply = backend
        .net(&Request::NetRuleRemove { id: id.clone() })
        .map_err(|e| client_text(&e))?;
    plain_result(reply, |_| copy::pending_reverted(&id))
}

/// `resume`: lifts a pause. The service opens a window, kept or reverted on this connection as
/// `block` does (B14): nobody else can keep it.
///
/// # Errors
/// The text for stderr.
pub fn run_resume(
    backend: &mut dyn Backend,
    confirm: &mut dyn Confirm,
    say: &mut dyn FnMut(&str),
    clock: &dyn Fn() -> SystemTime,
) -> Result<String, String> {
    let change = match backend
        .net(&Request::NetResume)
        .map_err(|e| client_text(&e))?
    {
        Message::NetResult {
            change: Some(change),
            ..
        } => change,
        Message::NetResult { change: None, .. } => return Ok(copy::RESUMED.to_owned()),
        Message::Error(e) => return Err(net_error(&e, "", "")),
        _ => return Err(copy::net_failed("respuesta inesperada")),
    };
    let rules: Vec<NetRulesEntry> = snapshot(backend, Area::NetRules)
        .map(|v| decode(&v))
        .unwrap_or_default();
    let secs = seconds_left(&rules, RESUME, clock());
    say(&copy::resume_applied(secs));
    let keep = confirm.confirm(secs) == Answer::Keep;
    let request = if keep {
        Request::NetKeep { change }
    } else {
        Request::NetRevert { change }
    };
    match backend.net(&request).map_err(|e| client_text(&e))? {
        Message::NetResult { .. } if keep => Ok(copy::RESUMED.to_owned()),
        Message::Error(e) if keep && e.code == ErrorCode::InvalidRequest => {
            Err(copy::NET_WINDOW_ENDED.to_owned())
        }
        // Reverted, or the window ended by itself first: the same pause.
        Message::NetResult { .. } => Ok(copy::RESUME_UNDONE.to_owned()),
        Message::Error(e) if e.code == ErrorCode::InvalidRequest => {
            Ok(copy::RESUME_UNDONE.to_owned())
        }
        Message::Error(e) => Err(net_error(&e, "", "")),
        _ => Err(copy::net_failed("respuesta inesperada")),
    }
}

/// `protected`: what no rule ever touches.
pub fn protected_text() -> String {
    let mut out = vec![copy::NET_PROTECTED_HEAD.to_owned(), String::new()];
    for (unit, what) in copy::PROTECTED_UNITS {
        out.push(format!("  {unit:<28} {what}"));
    }
    out.push("  user@UID.service             sesión de cada usuario".to_owned());
    out.push(String::new());
    out.push(copy::NET_PROTECTED_TAIL.to_owned());
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use calisto_proto::{AreaStatus, Hello, Mode, REFUSAL_REASONS};

    use super::super::fixtures::{now, options};
    use super::*;

    /// Answers from a script and records what was asked.
    struct Fake {
        gets: VecDeque<Message>,
        nets: VecDeque<Message>,
        asked: Vec<Request>,
    }

    impl Backend for Fake {
        fn get(&mut self, req: &Request) -> Result<Message, ClientError> {
            self.asked.push(req.clone());
            self.gets.pop_front().ok_or(ClientError::Closed)
        }
        fn net(&mut self, req: &Request) -> Result<Message, ClientError> {
            self.asked.push(req.clone());
            self.nets.pop_front().ok_or(ClientError::Closed)
        }
    }

    struct Fixed(Answer);

    impl Confirm for Fixed {
        fn confirm(&mut self, _: u64) -> Answer {
            self.0
        }
    }

    fn snapshot_of(area: Area, items: &[&str]) -> Message {
        Message::Snapshot {
            area,
            revision: 1,
            truncated: false,
            items: items
                .iter()
                .map(|i| serde_json::from_str(i).unwrap())
                .collect(),
        }
    }

    const FIREFOX: &str = r#"{"key":"desktop:firefox","app":{"kind":"desktop","id":"firefox","name":"Floorp"},"destinations":3,"new":0,"loopback":0,"last_seen":"2026-12-24T11:00:00Z","notify":true,"notify_default":true,"learning_until":null,"programs":[]}"#;
    const PENDING: &str =
        r#"{"key":"pending","change_rule":"n3","deadline":"2026-12-24T12:00:51Z"}"#;
    const RULE: &str = r#"{"key":"n3","id":"n3","app":"desktop:firefox","dest":{"name":"mozilla.com","subdomains":true},"state":"pending","since":"2026-12-24T11:59:51Z","hits":0,"addresses":2,"cgroups":1,"name":"Floorp"}"#;
    const CHANGE: &str = "0123456789abcdef0123456789abcdef";

    fn block_fake() -> Fake {
        Fake {
            gets: VecDeque::from([
                snapshot_of(Area::Connections, &[FIREFOX]),
                snapshot_of(Area::NetRules, &[RULE, PENDING]),
            ]),
            nets: VecDeque::from([
                Message::NetResult {
                    change: Some(CHANGE.to_owned()),
                    rule: Some("n3".to_owned()),
                },
                Message::NetResult {
                    change: None,
                    rule: None,
                },
            ]),
            asked: Vec::new(),
        }
    }

    #[test]
    fn block_reverts_without_a_tty() {
        let mut fake = block_fake();
        let mut said = Vec::new();
        run_block(
            &mut fake,
            &mut TerminalConfirm { tty: false },
            &mut |l| said.push(l.to_owned()),
            "Floorp",
            Some("mozilla.com"),
            true,
            &now,
        )
        .unwrap();
        assert!(
            matches!(fake.asked[1], Request::NetRuleAdd { .. }),
            "{:?}",
            fake.asked
        );
        assert_eq!(
            fake.asked.last(),
            Some(&Request::NetRevert {
                change: CHANGE.to_owned()
            })
        );
        let last = said.last().unwrap();
        assert!(
            last.contains("no hay terminal") && !last.contains("60 s"),
            "{last}"
        );
        assert!(said.iter().any(|l| l.contains("51 s")), "{said:?}");
        assert!(said[0].contains("mozilla.com y subdominios"));
    }

    #[test]
    fn an_undone_block_says_who_undid_it() {
        let ended = || Message::Error(ProtocolError::new(ErrorCode::InvalidRequest, "no change"));
        let undone = || Message::NetResult {
            change: None,
            rule: None,
        };
        for (answer, reply, said_so, not_so) in [
            (Answer::Undo, undone(), "Lo has deshecho.", "60 s"),
            (
                Answer::Expired,
                ended(),
                "no lo mantuviste en 60 s",
                "Lo has",
            ),
            // The answer came after the window had ended by itself.
            (Answer::Undo, ended(), "no lo mantuviste en 60 s", "Lo has"),
        ] {
            let mut fake = block_fake();
            fake.nets.pop_back();
            fake.nets.push_back(reply);
            let mut said = Vec::new();
            run_block(
                &mut fake,
                &mut Fixed(answer),
                &mut |l| said.push(l.to_owned()),
                "Floorp",
                Some("mozilla.com"),
                false,
                &now,
            )
            .unwrap();
            let last = said.last().unwrap();
            assert!(last.contains(said_so) && !last.contains(not_so), "{last}");
            assert!(last.contains("Floorp vuelve a conectarse a mozilla.com."));
        }
    }

    #[test]
    fn an_undone_change_without_a_name_shows_no_raw_key() {
        assert_eq!(short_name(Some("Berilo"), "desktop:org.x.B"), "Berilo");
        assert_eq!(short_name(None, "desktop:org.x.B"), "org.x.B");
        assert_eq!(
            short_name(Some("desktop:org.x.B"), "desktop:org.x.B"),
            "org.x.B"
        );
        assert_eq!(short_name(None, "unit:system:a.service"), "a.service");
    }

    #[test]
    fn block_keeps_on_a_yes_on_the_same_connection() {
        let mut fake = block_fake();
        let mut said = Vec::new();
        run_block(
            &mut fake,
            &mut Fixed(Answer::Keep),
            &mut |l| said.push(l.to_owned()),
            "Floorp",
            None,
            false,
            &now,
        )
        .unwrap();
        assert_eq!(
            fake.asked.last(),
            Some(&Request::NetKeep {
                change: CHANGE.to_owned()
            })
        );
        assert_eq!(
            said.last().map(String::as_str),
            Some("Mantenido: regla n3.")
        );
        assert!(is_yes(" S\n") && is_yes("sí") && !is_yes("") && !is_yes("n"));
    }

    #[test]
    fn a_refusal_prints_its_reason_and_asks_nothing_more() {
        let mut fake = block_fake();
        fake.nets = VecDeque::from([Message::Error(ProtocolError::refused("duplicate", "x"))]);
        let err = run_block(
            &mut fake,
            &mut Fixed(Answer::Keep),
            &mut |_| {},
            "Floorp",
            None,
            false,
            &now,
        )
        .unwrap_err();
        assert!(err.contains("ya existe"), "{err}");
        assert_eq!(fake.asked.len(), 2);
    }

    #[test]
    fn each_refusal_has_spanish_text() {
        let mut seen = Vec::new();
        for reason in REFUSAL_REASONS {
            let text = copy::net_refusal(reason, "Floorp", "10.0.0.0/8").expect(reason);
            assert!(text.ends_with('.'), "{reason}: {text}");
            assert!(!seen.contains(&text), "{reason} repeats a text");
            seen.push(text);
            let error = ProtocolError::refused(reason, "refused: x");
            assert_eq!(
                net_error(&error, "Floorp", "10.0.0.0/8"),
                seen[seen.len() - 1]
            );
        }
        assert!(copy::net_refusal("something_new", "a", "b").is_none());
        let unknown = ProtocolError::refused("something_new", "no sé");
        assert!(net_error(&unknown, "a", "b").contains("no sé"));
        assert_eq!(
            net_error(&ProtocolError::new(ErrorCode::Busy, "b"), "", ""),
            copy::NET_BUSY
        );
        assert_eq!(
            net_error(&ProtocolError::new(ErrorCode::Unauthorized, "u"), "", ""),
            copy::NET_UNAUTHORIZED
        );
    }

    fn hello_with(net: Option<AreaStatus>) -> Message {
        let mut areas = std::collections::BTreeMap::new();
        if let Some(net) = net {
            areas.insert(Area::NetRules, net);
        }
        Message::Hello(Hello {
            service: "calisto-session".to_owned(),
            calisto_version: "0.7.0".to_owned(),
            supported_versions: vec![1, 2, 3, 4, 5, 6],
            mode: Mode::Observe,
            areas,
            actions: Vec::new(),
        })
    }

    #[test]
    fn net_with_calistod_down_says_no_block_is_active() {
        let mut fake = Fake {
            gets: VecDeque::from([hello_with(Some(AreaStatus {
                state: AreaState::Unavailable,
                reason: Some(REASON_CALISTOD_DOWN.to_owned()),
                detail: None,
            }))]),
            nets: VecDeque::new(),
            asked: Vec::new(),
        };
        let text = run_list(&mut fake, &options(80)).unwrap();
        assert!(text.contains("no hay ningún bloqueo activo"), "{text}");
        assert!(text.contains("sudo systemctl enable --now calistod"));
    }

    #[test]
    fn a_name_rule_without_addresses_says_it_cuts_nothing_yet() {
        let rule: NetRulesEntry =
            serde_json::from_str(&RULE.replace(r#""addresses":2"#, r#""addresses":0"#)).unwrap();
        let text = render_net(&[rule], &options(80));
        assert!(
            text.lines()
                .nth(2)
                .unwrap()
                .contains("todavía no corta nada")
        );
    }

    #[test]
    fn net_lists_rules_with_hits_and_the_notes() {
        let ready = AreaStatus {
            state: AreaState::Ready,
            reason: None,
            detail: None,
        };
        let kept = r#"{"key":"n1","id":"n1","app":"desktop:claude","dest":null,"state":"kept","since":"2026-12-24T10:00:00Z","hits":9,"addresses":0,"cgroups":1,"hits_today":2,"name":"Claude"}"#;
        let mut fake = Fake {
            gets: VecDeque::from([
                hello_with(Some(ready)),
                snapshot_of(Area::NetRules, &[RULE, kept, PENDING]),
            ]),
            nets: VecDeque::new(),
            asked: Vec::new(),
        };
        let text = run_list(&mut fake, &options(80)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("Bloqueos (2)") && lines[0].ends_with("intentos hoy"));
        assert!(
            lines[1].contains("n1") && lines[1].contains("toda su red") && lines[1].ends_with(" 2")
        );
        assert!(
            lines[2].contains("mozilla.com y subdominios") && lines[2].contains("sin confirmar")
        );
        assert!(!text.contains("todavía no corta nada"));
        assert!(text.contains("calisto net protected"));
        assert!(text.contains("sudo systemctl stop calistod"));
        assert!(lines[..3].iter().all(|l| l.chars().count() <= 80));
    }

    #[test]
    fn a_paused_area_says_how_to_resume() {
        let mut fake = Fake {
            gets: VecDeque::from([hello_with(Some(AreaStatus {
                state: AreaState::Ready,
                reason: None,
                detail: Some("paused".to_owned()),
            }))]),
            nets: VecDeque::new(),
            asked: Vec::new(),
        };
        assert!(
            run_list(&mut fake, &options(80))
                .unwrap()
                .contains("calisto net resume")
        );
    }

    #[test]
    fn revert_from_another_process_removes_the_pending_rule() {
        let mut fake = Fake {
            gets: VecDeque::from([snapshot_of(Area::NetRules, &[RULE, PENDING])]),
            nets: VecDeque::from([Message::NetResult {
                change: None,
                rule: None,
            }]),
            asked: Vec::new(),
        };
        assert_eq!(
            run_revert(&mut fake).unwrap(),
            "Deshecho: regla n3 quitada."
        );
        assert_eq!(
            fake.asked[1],
            Request::NetRuleRemove {
                id: "n3".to_owned()
            }
        );
        let mut none = Fake {
            gets: VecDeque::from([snapshot_of(Area::NetRules, &[])]),
            nets: VecDeque::new(),
            asked: Vec::new(),
        };
        assert_eq!(run_revert(&mut none).unwrap(), copy::NET_NOTHING_PENDING);
    }

    #[test]
    fn unblock_checks_the_id_and_dest_words_are_told_apart() {
        let mut fake = block_fake();
        assert!(run_unblock(&mut fake, "2; rm").is_err());
        assert!(fake.asked.is_empty());
        assert_eq!(
            dest_of("10.0.0.0/8", true),
            RuleDest::Addr(AddrDest {
                addr: "10.0.0.0/8".to_owned()
            })
        );
        assert_eq!(
            dest_of("::1", false),
            RuleDest::Addr(AddrDest {
                addr: "::1".to_owned()
            })
        );
        assert!(matches!(dest_of("a.example", true), RuleDest::Name(d) if d.subdomains));
    }

    #[test]
    fn the_protected_list_matches_the_core_list() {
        for (unit, _) in copy::PROTECTED_UNITS {
            assert!(calisto_core::is_network_protected(unit), "{unit}");
        }
        for unit in calisto_core::protected::network_protected_units() {
            assert!(
                copy::PROTECTED_UNITS.iter().any(|(u, _)| *u == unit),
                "{unit} has no text"
            );
        }
        assert!(protected_text().contains("NetworkManager.service"));
    }

    #[test]
    fn resume_asks_and_keeps_on_its_own_connection() {
        let pending =
            r#"{"key":"pending","change_rule":"resume","deadline":"2026-12-24T12:00:40Z"}"#;
        let result = |change: Option<&str>| Message::NetResult {
            change: change.map(str::to_owned),
            rule: None,
        };
        let mut fake = Fake {
            gets: VecDeque::from([snapshot_of(Area::NetRules, &[pending])]),
            nets: VecDeque::from([result(Some(CHANGE)), result(None)]),
            asked: Vec::new(),
        };
        let mut said = Vec::new();
        let out = run_resume(
            &mut fake,
            &mut Fixed(Answer::Keep),
            &mut |l| said.push(l.to_owned()),
            &now,
        )
        .unwrap();
        assert_eq!(out, copy::RESUMED.to_owned());
        assert_eq!(
            fake.asked.last(),
            Some(&Request::NetKeep {
                change: CHANGE.to_owned()
            })
        );
        assert!(said.iter().any(|l| l.contains("40 s")), "{said:?}");
        // Unanswered, it goes back to the pause; a standalone revert points to the prompt.
        let mut fake = Fake {
            gets: VecDeque::from([snapshot_of(Area::NetRules, &[pending])]),
            nets: VecDeque::from([result(Some(CHANGE)), result(None)]),
            asked: Vec::new(),
        };
        let out = run_resume(
            &mut fake,
            &mut TerminalConfirm { tty: false },
            &mut |_| {},
            &now,
        )
        .unwrap();
        assert_eq!(out, copy::RESUME_UNDONE);
        assert_eq!(
            fake.asked.last(),
            Some(&Request::NetRevert {
                change: CHANGE.to_owned()
            })
        );
        let mut fake = Fake {
            gets: VecDeque::from([snapshot_of(Area::NetRules, &[pending])]),
            nets: VecDeque::new(),
            asked: Vec::new(),
        };
        assert_eq!(run_revert(&mut fake).unwrap(), copy::NET_RESUME_PENDING);
    }
}
