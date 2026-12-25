//! `calisto aur gate` and `review`: read a package directory as text, judge it, ask, record.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

use calisto_aur::{
    RpcError, content_hash, expire_pending, git_commit, hash_files, load_record, take_pending,
    update_record, write_pending,
};
use calisto_core::aur::{
    Approval, LogEntry, LogEvent, MAX_PKGBUILD, MAX_SRCINFO, Record, RuleId, Severity, SrcInfo,
    changed_files, judge, parse_srcinfo,
};
use calisto_core::aur::{AurInfo, Facts, valid_pkgbase};
use calisto_core::{read_capped, rfc3339};
use calisto_proto::{
    PendingHost, PendingKind, PendingReview, PendingSeverity, PendingWarning, bound_list,
    bound_text,
};

use super::report::{self, Gathered};
use crate::copy;

pub const EXIT_APPROVED: u8 = 0;
pub const EXIT_DECLINED: u8 = 1;
pub const EXIT_ERROR: u8 = 2;
pub const EXIT_NO_TERMINAL: u8 = 3;

const MAX_INSTALLS: usize = 64;
const MAX_ANSWER: u64 = 1024;
const MAX_ATTEMPTS: usize = 3;

/// `(pkgbase, pkgnames)` to what the AUR says about that base.
pub type Fetch<'a> = &'a dyn Fn(&str, &[String]) -> Result<AurInfo, RpcError>;

/// What a review needs from outside the package directory.
pub struct Env<'a> {
    pub dir: &'a Path,
    /// `PKGBASE` from paru; must agree with `.SRCINFO` when set.
    pub expected: Option<&'a str>,
    pub record: &'a Path,
    pub fetch: Fetch<'a>,
    /// The sandboxed `--printsrcinfo`; tests inject one that runs nothing.
    pub sandbox: &'a dyn Fn(&Path) -> Option<SrcInfo>,
    pub shutdown: &'a AtomicBool,
    pub now: SystemTime,
}

/// The author's terminal: `/dev/tty`, never stdin.
pub struct Terminal {
    pub input: Box<dyn BufRead>,
    pub output: Box<dyn Write>,
    pub colour: bool,
}

impl Terminal {
    #[must_use]
    pub fn open() -> Option<Terminal> {
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        let reader = tty.try_clone().ok()?;
        Some(Terminal {
            input: Box::new(BufReader::new(reader)),
            output: Box::new(tty),
            colour: std::env::var_os("NO_COLOR").is_none(),
        })
    }
}

/// `--printsrcinfo` in the same offline sandbox the wrapper uses; never outside it.
pub fn sandboxed_srcinfo(dir: &Path) -> Option<SrcInfo> {
    calisto_aur::sandboxed_srcinfo_of(dir, &calisto_aur::Env::from_process())
}

fn read_text(path: &Path, cap: usize, missing: &str) -> Result<String, String> {
    let cap = u64::try_from(cap).unwrap_or(u64::MAX);
    match read_capped(path, cap) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(missing.to_owned()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Reads and hashes the package directory. No PKGBUILD is run: files are text.
///
/// # Errors
/// A missing or oversized file, an invalid `.SRCINFO` or package base, a failing hash.
pub fn read_package(env: &Env, record: &Record) -> Result<Gathered, String> {
    let pkgbuild = read_text(
        &env.dir.join("PKGBUILD"),
        MAX_PKGBUILD,
        copy::aur::MISSING_PKGBUILD,
    )?;
    let srcinfo_text = read_text(
        &env.dir.join(".SRCINFO"),
        MAX_SRCINFO,
        copy::aur::MISSING_SRCINFO,
    )?;
    let srcinfo = parse_srcinfo(&srcinfo_text).map_err(|e| e.to_string())?;
    if !valid_pkgbase(&srcinfo.pkgbase) || env.expected.is_some_and(|e| e != srcinfo.pkgbase) {
        return Err(copy::aur::BAD_NAME.to_owned());
    }
    let files = hash_files(env.dir, env.shutdown).map_err(|e| e.to_string())?;
    let content = content_hash(&files, env.shutdown).map_err(|e| e.to_string())?;

    let mut names: Vec<String> = srcinfo.install.clone();
    names.extend(files.keys().filter(|k| k.ends_with(".install")).cloned());
    let mut seen = BTreeSet::new();
    let mut installs = Vec::new();
    for name in names {
        if installs.len() >= MAX_INSTALLS
            || !files.contains_key(&name)
            || !seen.insert(name.clone())
        {
            continue;
        }
        let text = read_text(&env.dir.join(&name), MAX_PKGBUILD, &name)?;
        installs.push((name, text));
    }

    let previous = record.packages.get(&srcinfo.pkgbase).cloned();
    let changed = previous
        .as_ref()
        .map(|p| changed_files(&p.files, &files))
        .unwrap_or_default();
    Ok(Gathered {
        pkgbase: srcinfo.pkgbase.clone(),
        version: srcinfo.version.clone(),
        content,
        files,
        pkgbuild,
        installs,
        srcinfo,
        sandbox: None,
        aur: None,
        previous,
        changed,
        warnings: Vec::new(),
        now: env.now,
    })
}

/// Fills in what needs a child or the network: the sandboxed `.SRCINFO`, the AUR, the rules.
pub fn complete(g: &mut Gathered, env: &Env) {
    g.sandbox = (env.sandbox)(env.dir);
    g.aur = (env.fetch)(&g.pkgbase, &g.srcinfo.pkgnames).ok();
    g.warnings = judge(&Facts {
        srcinfo: &g.srcinfo,
        pkgbuild: &g.pkgbuild,
        installs: &g.installs,
        sandbox_srcinfo: g.sandbox.as_ref(),
        aur: g.aur.as_ref(),
        previous: g.previous.as_ref(),
        changed_files: &g.changed,
        now: g.now,
    });
}

/// The content hash ignores the `pkgver=` and `pkgrel=` values (a VCS build rewrites them), so a
/// silent pass also needs the version `.SRCINFO` names: an update that only bumps the version
/// can fetch a different source.
fn unchanged(g: &Gathered) -> bool {
    g.previous
        .as_ref()
        .is_some_and(|p| p.content == g.content && p.version == g.version)
}

pub(super) fn put(out: &mut dyn Write, text: &str) -> io::Result<()> {
    out.write_all(text.as_bytes())?;
    out.flush()
}

pub(super) fn answer(input: &mut dyn BufRead) -> Option<String> {
    let mut line = String::new();
    let read = input.take(MAX_ANSWER).read_line(&mut line).ok()?;
    (read > 0).then(|| line.trim().to_owned())
}

/// Shows the report where needed and asks. `Ok(true)`: the author accepts.
fn ask(g: &Gathered, t: &mut Terminal) -> io::Result<bool> {
    let name = report::clean(&g.pkgbase);
    let version = report::clean(&g.version);
    if g.only_first_review() {
        if g.aur.is_none() {
            put(&mut t.output, &format!("{}\n", copy::aur::NOT_CHECKED))?;
        }
        // No warning, but the first time is when to see where the package downloads from.
        let hosts: Vec<String> = source_hosts(g).iter().map(|h| report::clean(h)).collect();
        if !hosts.is_empty() {
            put(
                &mut t.output,
                &format!("{}\n", copy::aur::downloads_from(&hosts)),
            )?;
        }
        put(
            &mut t.output,
            &copy::aur::first_review_prompt(&name, &version),
        )?;
        return Ok(matches!(answer(&mut t.input).as_deref(), Some("s" | "S")));
    }
    put(
        &mut t.output,
        &format!("{}\n\n", report::render(g, t.colour)),
    )?;
    let serious = g.serious();
    if serious == 0 {
        put(&mut t.output, &copy::aur::mild_prompt(g.mild()))?;
        return Ok(matches!(answer(&mut t.input).as_deref(), Some("s" | "S")));
    }
    put(&mut t.output, &copy::aur::serious_prompt(serious, &name))?;
    for attempt in 0..MAX_ATTEMPTS {
        match answer(&mut t.input).as_deref() {
            None | Some("") => return Ok(false),
            Some(typed) if typed == g.pkgbase => return Ok(true),
            Some(_) if attempt + 1 < MAX_ATTEMPTS => {
                put(
                    &mut t.output,
                    &format!(
                        "{}\n{}",
                        copy::aur::WRONG_NAME,
                        copy::aur::retype_prompt(&name)
                    ),
                )?;
            }
            Some(_) => {}
        }
    }
    Ok(false)
}

fn log_detail(g: &Gathered) -> String {
    let mut rules: Vec<RuleId> = g.warnings.iter().map(|w| w.rule).collect();
    rules.dedup();
    rules
        .iter()
        .map(|r| r.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn source_hosts(g: &Gathered) -> BTreeSet<String> {
    g.srcinfo
        .sources
        .iter()
        .filter_map(|s| s.host.clone())
        .collect()
}

fn approval_of(g: &Gathered, dir: &Path, env: &Env) -> Approval {
    let hosts = source_hosts(g);
    let accepted: BTreeSet<RuleId> = g.warnings.iter().map(|w| w.rule).collect();
    Approval {
        pkgbase: g.pkgbase.clone(),
        content: g.content.clone(),
        commit: git_commit(dir, env.shutdown),
        version: g.version.clone(),
        approved_at: rfc3339(g.now),
        maintainer: match &g.aur {
            Some(aur) => aur.maintainer.clone(),
            None => g.previous.as_ref().and_then(|p| p.maintainer.clone()),
        },
        hosts: hosts.into_iter().collect(),
        accepted: accepted.into_iter().collect(),
        network_in_build: g
            .warnings
            .iter()
            .any(|w| w.rule == RuleId::NetworkAfterFetch),
        payload: g
            .previous
            .as_ref()
            .map(|p| p.payload.clone())
            .unwrap_or_default(),
        files: g.files.clone(),
        packagelist: Vec::new(),
    }
}

/// The review a window shows: the report the terminal would have printed, as wire types.
fn pending_of(g: &Gathered, dir: &Path) -> PendingReview {
    let known: BTreeSet<&String> = g.previous.iter().flat_map(|p| p.hosts.iter()).collect();
    let (warnings, warnings_more) = bound_list(
        g.warnings
            .iter()
            .map(|w| PendingWarning {
                rule: w.rule.as_str().to_owned(),
                severity: match w.severity {
                    Severity::Serious => PendingSeverity::Serious,
                    Severity::Mild => PendingSeverity::Mild,
                },
                file: w.file.as_deref().map(|f| bound_text(&report::clean(f))),
                line: w.line,
                text: bound_text(&report::clean(&w.evidence)),
            })
            .collect(),
    );
    let (hosts, hosts_more) = bound_list(
        source_hosts(g)
            .into_iter()
            .map(|name| PendingHost {
                new: !known.contains(&name),
                name: bound_text(&report::clean(&name)),
            })
            .collect(),
    );
    PendingReview {
        key: g.pkgbase.clone(),
        pkgbase: g.pkgbase.clone(),
        version: bound_text(&g.version),
        kind: PendingKind::Gate,
        dir: dir.to_string_lossy().into_owned(),
        content_hash: g.content.clone(),
        warnings,
        warnings_more,
        hosts,
        hosts_more,
        payload_kinds: Vec::new(),
        maintainer: match &g.aur {
            Some(aur) => aur.maintainer.clone(),
            None => g.previous.as_ref().and_then(|p| p.maintainer.clone()),
        }
        .map(|m| bound_text(&report::clean(&m))),
        created: rfc3339(g.now),
    }
}

/// Without a terminal: leaves the review for a window and drops the ones that went stale.
fn save_pending(g: &Gathered, env: &Env) -> io::Result<()> {
    let state = env.record.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "record path has no directory")
    })?;
    let dir = std::fs::canonicalize(env.dir)?;
    let _ = expire_pending(state, g.now);
    write_pending(state, &pending_of(g, &dir))
}

fn record_decision(g: &Gathered, env: &Env, approved: bool) -> io::Result<()> {
    let entry = LogEntry {
        at: rfc3339(g.now),
        pkgbase: g.pkgbase.clone(),
        version: g.version.clone(),
        event: if approved {
            LogEvent::Approved
        } else {
            LogEvent::Declined
        },
        detail: log_detail(g),
    };
    let approval = approved.then(|| approval_of(g, env.dir, env));
    update_record(env.record, |record| {
        if let Some(approval) = approval {
            record.packages.insert(g.pkgbase.clone(), approval);
        }
        record.push_log(entry);
    })?;
    // The terminal answered: a review left earlier for a window is answered too.
    if let Some(state) = env.record.parent() {
        let _ = take_pending(state, &g.pkgbase);
    }
    Ok(())
}

/// The gate paru runs before a build. Exit codes: 0 approved, 1 declined, 2 error, 3 no terminal.
pub fn run_gate(env: &Env, terminal: Option<Terminal>) -> u8 {
    let record = load_record(env.record);
    let mut g = match read_package(env, &record) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{}", copy::aur::gate_error(&e));
            return EXIT_ERROR;
        }
    };
    if unchanged(&g) {
        return EXIT_APPROVED;
    }
    let Some(mut terminal) = terminal else {
        complete(&mut g, env);
        match save_pending(&g, env) {
            Ok(()) => eprintln!("{}", copy::aur::pending_saved(&report::clean(&g.pkgbase))),
            Err(e) => {
                eprintln!("{}", copy::aur::gate_error(copy::aur::NO_TERMINAL));
                eprintln!(
                    "{}",
                    copy::aur::gate_error(&format!("revisión pendiente: {e}"))
                );
            }
        }
        return EXIT_NO_TERMINAL;
    };
    complete(&mut g, env);
    let approved = ask(&g, &mut terminal).unwrap_or(false);
    if !approved {
        let _ = put(&mut terminal.output, &format!("{}\n", copy::aur::DECLINED));
    }
    if let Err(e) = record_decision(&g, env, approved) {
        eprintln!("{}", copy::aur::gate_error(&format!("registro: {e}")));
        return EXIT_ERROR;
    }
    if approved {
        EXIT_APPROVED
    } else {
        EXIT_DECLINED
    }
}

pub const REVIEW_CLEAN: u8 = 0;
pub const REVIEW_MILD: u8 = 10;
pub const REVIEW_SERIOUS: u8 = 20;

/// Reads, judges and prints; never asks, never writes. Exit codes: 0 clean, 10 mild, 20 serious, 2 error.
pub fn run_review(env: &Env, json: bool, colour: bool) -> u8 {
    let record = load_record(env.record);
    let mut g = match read_package(env, &record) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{}", copy::aur::error(&e));
            return EXIT_ERROR;
        }
    };
    complete(&mut g, env);
    if json {
        println!("{}", report::to_json(&g));
    } else {
        println!("{}", report::render(&g, colour));
    }
    match report_worst(&g) {
        None => REVIEW_CLEAN,
        Some(Severity::Mild) => REVIEW_MILD,
        Some(Severity::Serious) => REVIEW_SERIOUS,
    }
}

fn report_worst(g: &Gathered) -> Option<Severity> {
    calisto_core::aur::worst(&g.warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::time::{Duration, UNIX_EPOCH};

    #[derive(Clone, Default)]
    struct Sink(Rc<RefCell<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct Fixture {
        root: PathBuf,
        dir: PathBuf,
        record: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    const SRCINFO: &str = "pkgbase = example-bin\n\tpkgver = 2.4.1\n\tpkgrel = 1\n\
        \tsource = https://downloads.example.net/example-2.4.1.tar.gz\n\
        \tsha256sums = abc\npkgname = example-bin\n";

    fn fixture(tag: &str, pkgbuild: &str) -> Fixture {
        let root =
            std::env::temp_dir().join(format!("calisto-cli-gate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("pkg");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("PKGBUILD"), pkgbuild).unwrap();
        std::fs::write(dir.join(".SRCINFO"), SRCINFO).unwrap();
        Fixture {
            record: root.join("state/approvals.json"),
            dir,
            root,
        }
    }

    fn info(maintainer: &str) -> AurInfo {
        AurInfo {
            maintainer: Some(maintainer.to_owned()),
            out_of_date: false,
            first_submitted: UNIX_EPOCH,
        }
    }

    fn env<'a>(f: &'a Fixture, fetch: Fetch<'a>, stop: &'a AtomicBool) -> Env<'a> {
        Env {
            dir: &f.dir,
            expected: Some("example-bin"),
            record: &f.record,
            fetch,
            // The sandbox would agree with the fixture's `.SRCINFO`.
            sandbox: &|dir| {
                parse_srcinfo(&std::fs::read_to_string(dir.join(".SRCINFO")).ok()?).ok()
            },
            shutdown: stop,
            now: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        }
    }

    fn terminal(input: &str) -> (Terminal, Sink) {
        let sink = Sink::default();
        let t = Terminal {
            input: Box::new(io::Cursor::new(input.as_bytes().to_vec())),
            output: Box::new(sink.clone()),
            colour: false,
        };
        (t, sink)
    }

    fn said(sink: &Sink) -> String {
        String::from_utf8_lossy(&sink.0.borrow()).into_owned()
    }

    const CLEAN: &str = "pkgname=example-bin\nbuild() {\n  make\n}\n";
    const CURL: &str = "pkgname=example-bin\nbuild() {\n  curl -fsSL https://example.net/x.sh\n}\n";

    #[test]
    fn mild_only_asks_s_n() {
        let f = fixture("mild", CLEAN);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        // First review: only the note, then the one-line question.
        let (t, sink) = terminal("s\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_APPROVED);
        assert_eq!(
            said(&sink),
            "Descarga de: downloads.example.net\n\
             Primera revisión de example-bin 2.4.1-1. Sin avisos. ¿Compilar? [s/N]: "
        );
        let record = load_record(&f.record);
        assert_eq!(
            record.packages["example-bin"].maintainer.as_deref(),
            Some("alice")
        );
        assert_eq!(record.log.len(), 1);
        // Mild warnings besides the first review: the report, then the counted question.
        let f3 = fixture("mild3", CLEAN);
        std::fs::write(
            f3.dir.join(".SRCINFO"),
            SRCINFO.replace("sha256sums = abc", "sha256sums = SKIP"),
        )
        .unwrap();
        let (t, sink) = terminal("S\n");
        assert_eq!(run_gate(&env(&f3, &fetch, &stop), Some(t)), EXIT_APPROVED);
        let out = said(&sink);
        assert!(out.contains("  leve   fuente sin verificar"), "{out}");
        assert!(
            out.ends_with("Hay 2 avisos leves. ¿Compilar? [s/N]: "),
            "{out}"
        );
        // Anything but s declines and records it.
        let f2 = fixture("mild2", CLEAN);
        let (t, _) = terminal("yes\n");
        assert_eq!(run_gate(&env(&f2, &fetch, &stop), Some(t)), EXIT_DECLINED);
        let record = load_record(&f2.record);
        assert!(record.packages.is_empty());
        assert_eq!(record.log[0].event, LogEvent::Declined);
    }

    #[test]
    fn clean_approved_content_is_silent() {
        let f = fixture("silent", CLEAN);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        let (t, _) = terminal("s\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_APPROVED);
        // Same content again: no output, no terminal, and the AUR is never asked.
        let must_not_run = |_: &str, _: &[String]| -> Result<AurInfo, RpcError> {
            panic!("the AUR was asked on a silent pass")
        };
        let (t, sink) = terminal("");
        assert_eq!(
            run_gate(&env(&f, &must_not_run, &stop), Some(t)),
            EXIT_APPROVED
        );
        assert_eq!(said(&sink), "");
        assert_eq!(
            run_gate(&env(&f, &must_not_run, &stop), None),
            EXIT_APPROVED
        );
    }

    #[test]
    fn serious_needs_the_exact_name() {
        let f = fixture("serious", CURL);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        let (t, sink) = terminal("example\nexample-bin\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_APPROVED);
        let out = said(&sink);
        assert!(out.contains("GRAVE  usa la red al compilar"), "{out}");
        assert!(out.contains("Hay 1 aviso grave. Escribe «example-bin» para compilar"));
        assert!(out.contains("No coincide."));
        let approval = &load_record(&f.record).packages["example-bin"];
        assert!(approval.network_in_build);
        assert!(approval.accepted.contains(&RuleId::NetworkAfterFetch));
        assert_eq!(approval.hosts, ["downloads.example.net"]);

        // Enter cancels; three wrong answers cancel.
        for (tag, input) in [
            ("serious-enter", "\n"),
            ("serious-wrong", "a\nb\nc\nexample-bin\n"),
        ] {
            let f = fixture(tag, CURL);
            let (t, _) = terminal(input);
            assert_eq!(
                run_gate(&env(&f, &fetch, &stop), Some(t)),
                EXIT_DECLINED,
                "{tag}"
            );
            assert!(load_record(&f.record).packages.is_empty());
        }
        // `s` is not enough for a serious warning.
        let f = fixture("serious-s", CURL);
        let (t, _) = terminal("s\n\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_DECLINED);
    }

    #[test]
    fn no_terminal_exits_3() {
        let f = fixture("noterm", CLEAN);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        assert_eq!(run_gate(&env(&f, &fetch, &stop), None), EXIT_NO_TERMINAL);
        assert!(!f.record.exists());
    }

    #[test]
    fn gate_without_tty_writes_pending_and_exits_3() {
        let f = fixture("pending", CURL);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        assert_eq!(run_gate(&env(&f, &fetch, &stop), None), EXIT_NO_TERMINAL);
        let state = f.record.parent().unwrap();
        let review = calisto_aur::get_pending(state, "example-bin").unwrap();
        assert_eq!(review.kind, PendingKind::Gate);
        assert_eq!(review.version, "2.4.1-1");
        assert_eq!(review.maintainer.as_deref(), Some("alice"));
        assert_eq!(
            review.dir,
            std::fs::canonicalize(&f.dir).unwrap().to_string_lossy()
        );
        assert_eq!(review.hosts.len(), 1);
        assert!(review.hosts[0].new);
        assert_eq!(review.hosts[0].name, "downloads.example.net");
        assert!(
            review
                .warnings
                .iter()
                .any(|w| w.rule == "network_after_fetch" && w.severity == PendingSeverity::Serious)
        );
        // The hash is the one a later approval recomputes.
        let files = hash_files(&f.dir, &stop).unwrap();
        assert_eq!(review.content_hash, content_hash(&files, &stop).unwrap());
        // Nothing is approved; a second run replaces the review.
        assert!(!f.record.exists());
        assert_eq!(run_gate(&env(&f, &fetch, &stop), None), EXIT_NO_TERMINAL);
        assert_eq!(calisto_aur::list_pending(state).unwrap().len(), 1);
    }

    #[test]
    fn a_terminal_answer_drops_the_pending_review() {
        let f = fixture("pending-answered", CURL);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        assert_eq!(run_gate(&env(&f, &fetch, &stop), None), EXIT_NO_TERMINAL);
        let (t, _) = terminal("example-bin\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_APPROVED);
        let state = f.record.parent().unwrap();
        assert!(calisto_aur::get_pending(state, "example-bin").is_none());
    }

    #[test]
    fn gate_with_tty_unchanged() {
        let f = fixture("tty-writes-no-pending", CURL);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        let (t, _) = terminal("\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_DECLINED);
        let state = f.record.parent().unwrap();
        assert!(calisto_aur::list_pending(state).unwrap().is_empty());
        assert!(!calisto_aur::pending_dir(state).exists());
    }

    #[test]
    fn offline_says_not_checked_and_still_asks() {
        let f = fixture("offline", CURL);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Err(RpcError::BadReply);
        let (t, sink) = terminal("example-bin\n");
        assert_eq!(run_gate(&env(&f, &fetch, &stop), Some(t)), EXIT_APPROVED);
        let out = said(&sink);
        assert!(out.contains(copy::aur::NOT_CHECKED), "{out}");
        assert!(out.contains("Escribe «example-bin»"));
    }

    #[test]
    fn a_pkgbase_that_disagrees_with_srcinfo_is_an_error() {
        let f = fixture("mismatch", CLEAN);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        let mut e = env(&f, &fetch, &stop);
        e.expected = Some("other");
        assert_eq!(run_gate(&e, None), EXIT_ERROR);
    }

    #[test]
    fn review_never_prompts_or_writes_and_grades_by_severity() {
        let f = fixture("review", CURL);
        let stop = AtomicBool::new(false);
        let fetch = |_: &str, _: &[String]| Ok(info("alice"));
        assert_eq!(
            run_review(&env(&f, &fetch, &stop), true, false),
            REVIEW_SERIOUS
        );
        assert!(!f.record.exists());
        let f = fixture("review-mild", CLEAN);
        assert_eq!(
            run_review(&env(&f, &fetch, &stop), true, false),
            REVIEW_MILD
        );
    }
}
