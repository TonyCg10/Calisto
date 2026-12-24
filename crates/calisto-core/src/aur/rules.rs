//! The AUR rules: text-only checks that turn facts about a package into explainable warnings.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use super::approval::Approval;
use super::pkgbuild::{Function, scan_pkgbuild};
use super::srcinfo::SrcInfo;
use super::{MAX_PKGBUILD, MAX_WARNINGS};

const MAX_INSTALLS: usize = 64;
const MAX_EVIDENCE: usize = 200;
const LONG_LITERAL: usize = 200;
const YOUNG: Duration = Duration::from_secs(14 * 24 * 3600);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Mild,
    Serious,
}

/// Declaration order is the order warnings are listed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleId {
    MaintainerChanged,
    SourceHostNew,
    InstallScriptChanged,
    Obfuscation,
    NetworkAfterFetch,
    WritesOutside,
    SrcinfoMismatch,
    UnverifiedSource,
    Stale,
    FirstReview,
}

impl RuleId {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MaintainerChanged => "maintainer_changed",
            Self::SourceHostNew => "source_host_new",
            Self::InstallScriptChanged => "install_script_changed",
            Self::Obfuscation => "obfuscation",
            Self::NetworkAfterFetch => "network_after_fetch",
            Self::WritesOutside => "writes_outside",
            Self::SrcinfoMismatch => "srcinfo_mismatch",
            Self::UnverifiedSource => "unverified_source",
            Self::Stale => "stale",
            Self::FirstReview => "first_review",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    pub rule: RuleId,
    pub severity: Severity,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// The matched text, trimmed to 200 characters without control characters.
    pub evidence: String,
}

/// What the AUR RPC said about the package base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AurInfo {
    pub maintainer: Option<String>,
    pub out_of_date: bool,
    pub first_submitted: SystemTime,
}

#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    pub srcinfo: &'a SrcInfo,
    pub pkgbuild: &'a str,
    /// `(file name, text)` of each `.install` file.
    pub installs: &'a [(String, String)],
    pub sandbox_srcinfo: Option<&'a SrcInfo>,
    pub aur: Option<&'a AurInfo>,
    pub previous: Option<&'a Approval>,
    pub changed_files: &'a [String],
    pub now: SystemTime,
}

/// Applies every rule. Serious first, then the spec's rule order, then file and line; at most 256.
#[must_use]
pub fn judge(facts: &Facts) -> Vec<Warning> {
    let mut out = Vec::new();
    out.extend(maintainer_changed(facts));
    out.extend(source_host_new(facts));
    out.extend(install_script_changed(facts));
    let scan = scan_pkgbuild(facts.pkgbuild);
    out.extend(obfuscation(facts));
    out.extend(network_after_fetch(&scan.functions));
    out.extend(writes_outside(&scan.functions));
    out.extend(srcinfo_mismatch(facts));
    out.extend(unverified_source(facts));
    out.extend(stale(facts));
    out.extend(first_review(facts));
    out.sort_by(|a, b| {
        (a.severity != Severity::Serious, a.rule, &a.file, a.line).cmp(&(
            b.severity != Severity::Serious,
            b.rule,
            &b.file,
            b.line,
        ))
    });
    out.truncate(MAX_WARNINGS);
    out
}

#[must_use]
pub fn worst(warnings: &[Warning]) -> Option<Severity> {
    warnings.iter().map(|w| w.severity).max()
}

fn warn(
    rule: RuleId,
    severity: Severity,
    file: Option<&str>,
    line: Option<u32>,
    evidence: &str,
) -> Warning {
    Warning {
        rule,
        severity,
        file: file.map(str::to_string),
        line,
        evidence: clip(evidence),
    }
}

fn clip(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_EVIDENCE)
        .collect()
}

fn cap(text: &str) -> &str {
    if text.len() <= MAX_PKGBUILD {
        return text;
    }
    let mut end = MAX_PKGBUILD;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn numbered(text: &str) -> impl Iterator<Item = (u32, &str)> {
    cap(text)
        .lines()
        .enumerate()
        .map(|(i, l)| (u32::try_from(i + 1).unwrap_or(u32::MAX), l))
}

fn maintainer_changed(facts: &Facts) -> Vec<Warning> {
    // An orphan adopted since the approval (`None` then `Some`) is a change of hands too.
    let (Some(aur), Some(previous)) = (facts.aur, facts.previous) else {
        return Vec::new();
    };
    if aur.maintainer == previous.maintainer {
        return Vec::new();
    }
    let old = previous.maintainer.as_deref().unwrap_or("(none)");
    let now = aur.maintainer.as_deref().unwrap_or("(none)");
    vec![warn(
        RuleId::MaintainerChanged,
        Severity::Serious,
        None,
        None,
        &format!("{old} -> {now}"),
    )]
}

fn unique_hosts(srcinfo: &SrcInfo) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut hosts = Vec::new();
    for host in srcinfo.sources.iter().filter_map(|s| s.host.as_ref()) {
        if seen.insert(host.clone()) {
            hosts.push(host.clone());
        }
    }
    hosts
}

fn find_line(pkgbuild: &str, needle: &str) -> Option<(u32, String)> {
    numbered(pkgbuild)
        .find(|(_, l)| !l.trim_start().starts_with('#') && l.to_ascii_lowercase().contains(needle))
        .map(|(n, l)| (n, l.to_string()))
}

fn source_host_new(facts: &Facts) -> Vec<Warning> {
    let Some(previous) = facts.previous else {
        return Vec::new();
    };
    let known: BTreeSet<String> = previous
        .hosts
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let mut out = Vec::new();
    for host in unique_hosts(facts.srcinfo) {
        if known.contains(&host) {
            continue;
        }
        let found = find_line(facts.pkgbuild, &host);
        let (file, line, evidence) = match &found {
            Some((n, text)) => (Some("PKGBUILD"), Some(*n), format!("{host}: {text}")),
            None => (Some(".SRCINFO"), None, host.clone()),
        };
        out.push(warn(
            RuleId::SourceHostNew,
            Severity::Serious,
            file,
            line,
            &evidence,
        ));
        if out.len() >= MAX_WARNINGS {
            break;
        }
    }
    out
}

fn install_script_changed(facts: &Facts) -> Vec<Warning> {
    if facts.previous.is_none() {
        return Vec::new();
    }
    facts
        .installs
        .iter()
        .take(MAX_INSTALLS)
        .filter(|(name, _)| facts.changed_files.contains(name))
        .map(|(name, _)| {
            warn(
                RuleId::InstallScriptChanged,
                Severity::Serious,
                Some(name),
                None,
                name,
            )
        })
        .collect()
}

fn obfuscation(facts: &Facts) -> Vec<Warning> {
    let mut out = Vec::new();
    let files = std::iter::once(("PKGBUILD", facts.pkgbuild)).chain(
        facts
            .installs
            .iter()
            .take(MAX_INSTALLS)
            .map(|(n, t)| (n.as_str(), t.as_str())),
    );
    for (name, text) in files {
        for (number, line) in numbered(text) {
            if out.len() >= MAX_WARNINGS {
                return out;
            }
            if line.trim_start().starts_with('#') {
                continue;
            }
            if obfuscated(line) {
                out.push(warn(
                    RuleId::Obfuscation,
                    Severity::Serious,
                    Some(name),
                    Some(number),
                    line,
                ));
            }
        }
    }
    out
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn contains_phrase(hay: &str, phrase: &str) -> bool {
    hay.match_indices(phrase).any(|(at, _)| {
        hay[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !is_word_char(c))
    })
}

fn obfuscated(line: &str) -> bool {
    let norm = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if pipes_to_shell(&norm) || long_literal(line) {
        return true;
    }
    if norm.split(|c: char| !is_word_char(c)).any(|w| w == "eval") {
        return true;
    }
    [
        "bash <(",
        "sh <(",
        "base64 -d",
        "base64 --decode",
        "xxd -r",
        "openssl enc -d",
    ]
    .iter()
    .any(|p| contains_phrase(&norm, p))
}

fn pipes_to_shell(norm: &str) -> bool {
    let chars: Vec<(usize, char)> = norm.char_indices().collect();
    chars.iter().enumerate().any(|(k, (at, c))| {
        if *c != '|'
            || (k > 0 && chars[k - 1].1 == '|')
            || chars.get(k + 1).is_some_and(|n| n.1 == '|')
        {
            return false;
        }
        let mut rest = norm[at + 1..].trim_start();
        rest = rest.strip_prefix("sudo ").unwrap_or(rest);
        let word = rest.split(|c: char| !is_word_char(c)).next().unwrap_or("");
        matches!(word, "sh" | "bash" | "zsh" | "dash")
    })
}

/// A quoted run of 200 or more base64 or hex characters.
fn long_literal(line: &str) -> bool {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let quote = chars[i];
        if quote == '\'' || quote == '"' {
            let mut j = i + 1;
            while chars
                .get(j)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            {
                j += 1;
            }
            if j - i > LONG_LITERAL && chars.get(j) == Some(&quote) {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
enum Tok {
    Word(String),
    Op(&'static str),
}

/// A small shell-like split of one line: quotes removed, comments dropped, operators kept.
fn tokenize(line: &str) -> Vec<Tok> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut word = String::new();
    let mut has_word = false;
    let mut quote: Option<char> = None;
    let mut i = 0;
    let flush = |out: &mut Vec<Tok>, word: &mut String, has_word: &mut bool| {
        if *has_word {
            out.push(Tok::Word(std::mem::take(word)));
        }
        *has_word = false;
    };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    word.push(c);
                }
            }
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' && next.is_some() {
                    i += 1;
                    word.push(chars[i]);
                } else {
                    word.push(c);
                }
            }
            None => match c {
                _ if c.is_whitespace() => flush(&mut out, &mut word, &mut has_word),
                '#' if !has_word => break,
                '\\' if next.is_some() => {
                    i += 1;
                    word.push(chars[i]);
                    has_word = true;
                }
                '\'' | '"' => {
                    quote = Some(c);
                    has_word = true;
                }
                ';' | '(' | ')' | '`' => {
                    flush(&mut out, &mut word, &mut has_word);
                    out.push(Tok::Op(if c == ';' { ";" } else { "(" }));
                }
                '&' | '|' => {
                    flush(&mut out, &mut word, &mut has_word);
                    if next == Some(c) {
                        i += 1;
                        out.push(Tok::Op(if c == '&' { "&&" } else { "||" }));
                    } else {
                        out.push(Tok::Op(if c == '&' { "&" } else { "|" }));
                    }
                }
                '>' => {
                    if has_word && word.chars().all(|d| d.is_ascii_digit()) {
                        word.clear();
                        has_word = false;
                    }
                    flush(&mut out, &mut word, &mut has_word);
                    if next == Some('>') {
                        i += 1;
                        out.push(Tok::Op(">>"));
                    } else if next == Some('&') {
                        i += 1;
                        out.push(Tok::Op(">&"));
                    } else {
                        out.push(Tok::Op(">"));
                    }
                }
                _ => {
                    word.push(c);
                    has_word = true;
                }
            },
        }
        i += 1;
    }
    flush(&mut out, &mut word, &mut has_word);
    out
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

const FETCH_ONE: [&str; 4] = ["curl", "wget", "aria2c", "rsync"];
const FETCH_TWO: [(&str, &str); 17] = [
    ("git", "clone"),
    ("git", "fetch"),
    ("git", "pull"),
    ("git", "submodule"),
    ("svn", "checkout"),
    ("hg", "clone"),
    ("pip", "install"),
    ("pip3", "install"),
    ("pip", "download"),
    ("npm", "install"),
    ("npm", "ci"),
    ("yarn", "install"),
    ("pnpm", "install"),
    ("gem", "install"),
    ("go", "get"),
    ("go", "mod"),
    ("cargo", "fetch"),
];

fn fetches(line: &str) -> bool {
    let toks = tokenize(line);
    toks.iter().enumerate().any(|(i, t)| {
        let Tok::Word(w) = t else { return false };
        let w = base(w);
        if FETCH_ONE.contains(&w) {
            return true;
        }
        let Some(Tok::Word(next)) = toks.get(i + 1) else {
            return false;
        };
        FETCH_TWO.iter().any(|(a, b)| *a == w && *b == next)
    })
}

fn network_after_fetch(functions: &[Function]) -> Vec<Warning> {
    let mut out = Vec::new();
    let relevant = functions
        .iter()
        .filter(|f| matches!(f.name.as_str(), "build" | "check") || f.name.starts_with("package"));
    for function in relevant {
        for (number, line) in &function.lines {
            if out.len() >= MAX_WARNINGS {
                return out;
            }
            if fetches(line) {
                out.push(warn(
                    RuleId::NetworkAfterFetch,
                    Severity::Serious,
                    Some("PKGBUILD"),
                    Some(*number),
                    line,
                ));
            }
        }
    }
    out
}

fn uses_home(word: &str) -> bool {
    ["$HOME", "${HOME}"].iter().any(|p| {
        word.match_indices(p).any(|(at, _)| {
            word[at + p.len()..]
                .chars()
                .next()
                .is_none_or(|c| *p == "${HOME}" || !is_word_char(c))
        })
    })
}

fn outside(path: &str) -> bool {
    path.starts_with('/')
        && !(path == "/dev/null"
            || path == "/dev/stdout"
            || path == "/dev/stderr"
            || path == "/tmp"
            || path.starts_with("/tmp/"))
}

fn segment_writes(segment: &[&str]) -> bool {
    let start = segment.iter().position(|w| {
        (!w.contains('=') || w.starts_with(['-', '/']))
            && !matches!(*w, "sudo" | "env" | "command" | "exec")
    });
    let Some(start) = start else { return false };
    let mut args = segment[start + 1..].iter().filter(|w| !w.starts_with('-'));
    match base(segment[start]) {
        "cp" | "mv" | "install" | "ln" => args.next_back().is_some_and(|w| outside(w)),
        "rm" | "mkdir" | "tee" => args.any(|w| outside(w)),
        _ => false,
    }
}

fn writes_outside_line(line: &str) -> bool {
    let toks = tokenize(line);
    let mut segment: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Tok::Word(w) => {
                if uses_home(w) || w == "sudo" || w == "~" || w.starts_with("~/") {
                    return true;
                }
                segment.push(w);
            }
            Tok::Op(op @ (">" | ">>" | ">&")) => {
                if *op != ">&" {
                    if let Some(Tok::Word(target)) = toks.get(i + 1) {
                        if outside(target) {
                            return true;
                        }
                    }
                }
                i += 1;
            }
            Tok::Op(_) => {
                if segment_writes(&segment) {
                    return true;
                }
                segment.clear();
            }
        }
        i += 1;
    }
    segment_writes(&segment)
}

fn writes_outside(functions: &[Function]) -> Vec<Warning> {
    let mut out = Vec::new();
    for function in functions {
        for (number, line) in &function.lines {
            if out.len() >= MAX_WARNINGS {
                return out;
            }
            if writes_outside_line(line) {
                out.push(warn(
                    RuleId::WritesOutside,
                    Severity::Serious,
                    Some("PKGBUILD"),
                    Some(*number),
                    line,
                ));
            }
        }
    }
    out
}

/// `.SRCINFO` is a file the PKGBUILD's author writes; the sandboxed `--printsrcinfo` is what
/// makepkg will use. Sources and install scripts must agree, and a PKGBUILD that makes the
/// sandboxed call fail hides both, so that is serious too.
fn srcinfo_mismatch(facts: &Facts) -> Vec<Warning> {
    let Some(sandbox) = facts.sandbox_srcinfo else {
        return vec![warn(
            RuleId::SrcinfoMismatch,
            Severity::Serious,
            Some(".SRCINFO"),
            None,
            "the sandboxed --printsrcinfo gave nothing to compare",
        )];
    };
    let entries = |info: &SrcInfo| -> BTreeSet<String> {
        info.sources
            .iter()
            .map(|s| s.raw.clone())
            .chain(info.install.iter().map(|i| format!("install={i}")))
            .collect()
    };
    let ours = entries(facts.srcinfo);
    let theirs = entries(sandbox);
    if ours == theirs {
        return Vec::new();
    }
    let list = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
        a.difference(b)
            .map(String::as_str)
            .take(3)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let evidence = format!(
        ".SRCINFO only: [{}]; sandbox only: [{}]",
        list(&ours, &theirs),
        list(&theirs, &ours)
    );
    vec![warn(
        RuleId::SrcinfoMismatch,
        Severity::Serious,
        Some(".SRCINFO"),
        None,
        &evidence,
    )]
}

fn unverified_source(facts: &Facts) -> Vec<Warning> {
    let mut out = Vec::new();
    for source in facts
        .srcinfo
        .sources
        .iter()
        .filter(|s| s.checksum_skip && !s.vcs)
    {
        if out.len() >= MAX_WARNINGS {
            break;
        }
        let needle = source
            .url
            .as_deref()
            .unwrap_or(&source.raw)
            .to_ascii_lowercase();
        let line = find_line(facts.pkgbuild, &needle).map(|(n, _)| n);
        let file = if line.is_some() {
            "PKGBUILD"
        } else {
            ".SRCINFO"
        };
        out.push(warn(
            RuleId::UnverifiedSource,
            Severity::Mild,
            Some(file),
            line,
            &format!("SKIP checksum for {}", source.raw),
        ));
    }
    out
}

fn stale(facts: &Facts) -> Vec<Warning> {
    let Some(aur) = facts.aur else {
        return Vec::new();
    };
    let mut reasons = Vec::new();
    if aur.out_of_date {
        reasons.push("flagged out of date");
    }
    if aur.maintainer.is_none() {
        reasons.push("no maintainer");
    }
    if facts
        .now
        .duration_since(aur.first_submitted)
        .is_ok_and(|age| age < YOUNG)
        || aur.first_submitted > facts.now
    {
        reasons.push("first submitted under 14 days ago");
    }
    if reasons.is_empty() {
        return Vec::new();
    }
    vec![warn(
        RuleId::Stale,
        Severity::Mild,
        None,
        None,
        &reasons.join(", "),
    )]
}

fn first_review(facts: &Facts) -> Vec<Warning> {
    if facts.previous.is_some() {
        return Vec::new();
    }
    let hosts = unique_hosts(facts.srcinfo);
    let evidence = if hosts.is_empty() {
        "no approval on record; no download hosts".to_string()
    } else {
        format!("no approval on record; hosts: {}", hosts.join(", "))
    };
    vec![warn(
        RuleId::FirstReview,
        Severity::Mild,
        None,
        None,
        &evidence,
    )]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aur::parse_srcinfo;

    const CLEAN: &str = "pkgname=x\nbuild() {\n  make\n}\npackage() {\n  install -Dm755 x \"$pkgdir/usr/bin/x\"\n}\n";

    struct Fx {
        srcinfo: SrcInfo,
        pkgbuild: String,
        installs: Vec<(String, String)>,
        sandbox: Option<SrcInfo>,
        aur: Option<AurInfo>,
        previous: Option<Approval>,
        changed: Vec<String>,
        now: SystemTime,
    }

    impl Fx {
        fn clean() -> Self {
            let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
            Self {
                srcinfo: srcinfo("source = https://example.net/x.tar.gz\n\tsha256sums = abc\n"),
                pkgbuild: CLEAN.to_string(),
                installs: Vec::new(),
                sandbox: None,
                aur: Some(AurInfo {
                    maintainer: Some("alice".into()),
                    out_of_date: false,
                    first_submitted: now - Duration::from_secs(100 * 24 * 3600),
                }),
                previous: Some(Approval {
                    maintainer: Some("alice".into()),
                    hosts: vec!["example.net".into()],
                    ..Approval::default()
                }),
                changed: Vec::new(),
                now,
            }
        }

        fn judge(&self) -> Vec<Warning> {
            judge(&Facts {
                srcinfo: &self.srcinfo,
                pkgbuild: &self.pkgbuild,
                installs: &self.installs,
                // Unset means the sandbox agreed with `.SRCINFO`.
                sandbox_srcinfo: Some(self.sandbox.as_ref().unwrap_or(&self.srcinfo)),
                aur: self.aur.as_ref(),
                previous: self.previous.as_ref(),
                changed_files: &self.changed,
                now: self.now,
            })
        }

        fn rules(&self) -> Vec<RuleId> {
            self.judge().iter().map(|w| w.rule).collect()
        }
    }

    fn srcinfo(body: &str) -> SrcInfo {
        parse_srcinfo(&format!(
            "pkgbase = x\n\tpkgver = 1\n\tpkgrel = 1\n\t{body}pkgname = x\n"
        ))
        .unwrap()
    }

    #[test]
    fn a_failed_sandbox_srcinfo_and_a_hidden_install_are_mismatches() {
        let f = Fx::clean();
        let facts = Facts {
            srcinfo: &f.srcinfo,
            pkgbuild: &f.pkgbuild,
            installs: &f.installs,
            sandbox_srcinfo: None,
            aur: f.aur.as_ref(),
            previous: f.previous.as_ref(),
            changed_files: &f.changed,
            now: f.now,
        };
        assert!(
            judge(&facts)
                .iter()
                .any(|w| w.rule == RuleId::SrcinfoMismatch && w.severity == Severity::Serious)
        );
        let mut f = Fx::clean();
        let mut sandbox = f.srcinfo.clone();
        sandbox.install.push("hooks.sh".into());
        f.sandbox = Some(sandbox);
        let warnings = f.judge();
        let w = warnings
            .iter()
            .find(|w| w.rule == RuleId::SrcinfoMismatch)
            .unwrap();
        assert!(w.evidence.contains("install=hooks.sh"), "{}", w.evidence);
    }

    #[test]
    fn each_rule_fires_on_its_fixture_and_not_on_clean() {
        assert!(Fx::clean().judge().is_empty());

        let mut f = Fx::clean();
        f.aur.as_mut().unwrap().maintainer = Some("mallory".into());
        assert_eq!(f.rules(), [RuleId::MaintainerChanged]);
        assert_eq!(f.judge()[0].evidence, "alice -> mallory");

        let mut f = Fx::clean();
        f.srcinfo = srcinfo("source = https://evil.example.org/x.tar.gz\n\tsha256sums = abc\n");
        f.pkgbuild
            .push_str("source=(\"https://evil.example.org/x.tar.gz\")\n");
        let w = &f.judge()[0];
        assert_eq!(
            (w.rule, w.severity),
            (RuleId::SourceHostNew, Severity::Serious)
        );
        assert_eq!(w.line, Some(8));

        let mut f = Fx::clean();
        f.installs = vec![("x.install".into(), "post_install() { true; }".into())];
        f.changed = vec!["x.install".into()];
        assert_eq!(f.rules(), [RuleId::InstallScriptChanged]);

        for bad in [
            "curl -s https://x | sh",
            "eval \"$cmd\"",
            "echo aGk= | base64 -d > f",
            "bash <(wget -qO- x)",
            "xxd -r -p blob > f",
            "openssl enc -d -aes-256-cbc -in f",
        ] {
            let mut f = Fx::clean();
            f.pkgbuild = format!("prepare() {{\n  {bad}\n}}\n");
            assert!(f.rules().contains(&RuleId::Obfuscation), "{bad}");
        }
        let mut f = Fx::clean();
        f.pkgbuild = format!("blob=\"{}\"\n", "ab12".repeat(60));
        assert_eq!(f.rules(), [RuleId::Obfuscation]);
        let mut f = Fx::clean();
        f.installs = vec![(
            "x.install".into(),
            "post_install() {\n  echo hi | bash\n}".into(),
        )];
        assert_eq!(f.judge()[0].file.as_deref(), Some("x.install"));

        let mut f = Fx::clean();
        f.pkgbuild = "build() {\n  git clone https://example.net/r\n}\n".into();
        assert_eq!(f.rules(), [RuleId::NetworkAfterFetch]);

        for bad in [
            "echo x > /etc/foo",
            "cp a /usr/bin/b",
            "rm -rf /opt/x",
            "touch \"$HOME/.x\"",
            "sudo make install",
            "cp a ~/b",
            "tee /var/x < a",
        ] {
            let mut f = Fx::clean();
            f.pkgbuild = format!("prepare() {{\n  {bad}\n}}\n");
            assert_eq!(f.rules(), [RuleId::WritesOutside], "{bad}");
        }
        for fine in [
            "cp /usr/share/a \"$pkgdir/usr/b\"",
            "echo x > \"$srcdir/f\" 2>/dev/null",
            "make 2>&1",
            "mkdir -p /tmp/x",
            "echo \"a > /etc/b\"",
        ] {
            let mut f = Fx::clean();
            f.pkgbuild = format!("prepare() {{\n  {fine}\n}}\n");
            assert!(f.judge().is_empty(), "{fine}");
        }

        let mut f = Fx::clean();
        f.sandbox = Some(srcinfo(
            "source = https://example.net/other.tar.gz\n\tsha256sums = abc\n",
        ));
        assert_eq!(f.rules(), [RuleId::SrcinfoMismatch]);
        f.sandbox = Some(f.srcinfo.clone());
        assert!(f.judge().is_empty());

        let mut f = Fx::clean();
        f.srcinfo = srcinfo("source = https://example.net/x.tar.gz\n\tsha256sums = SKIP\n");
        let w = &f.judge()[0];
        assert_eq!(
            (w.rule, w.severity),
            (RuleId::UnverifiedSource, Severity::Mild)
        );
        f.srcinfo = srcinfo("source = git+https://example.net/x.git\n\tsha256sums = SKIP\n");
        assert!(f.judge().is_empty());

        let mut f = Fx::clean();
        f.aur.as_mut().unwrap().out_of_date = true;
        assert_eq!(f.rules(), [RuleId::Stale]);
        let mut f = Fx::clean();
        f.aur.as_mut().unwrap().first_submitted = f.now - Duration::from_secs(3600);
        assert_eq!(f.rules(), [RuleId::Stale]);
        let mut f = Fx::clean();
        f.aur.as_mut().unwrap().maintainer = None;
        assert_eq!(f.rules(), [RuleId::MaintainerChanged, RuleId::Stale]);

        let mut f = Fx::clean();
        f.previous = None;
        assert_eq!(f.rules(), [RuleId::FirstReview]);
    }

    #[test]
    fn curl_in_prepare_is_not_network_after_fetch() {
        let mut f = Fx::clean();
        f.pkgbuild =
            "prepare() {\n  curl -O https://example.net/x\n}\npkgver() {\n  wget x\n}\n".into();
        assert!(f.judge().is_empty());
        f.pkgbuild = "package_x() {\n  curl -O https://example.net/x\n}\n".into();
        assert_eq!(f.rules(), [RuleId::NetworkAfterFetch]);
    }

    #[test]
    fn first_review_lists_hosts_as_mild() {
        let mut f = Fx::clean();
        f.previous = None;
        f.srcinfo = srcinfo(
            "source = https://a.example.net/x\n\tsha256sums = abc\n\tsource = https://B.example.net/y\n\tsha256sums = abc\n",
        );
        let warnings = f.judge();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].severity, Severity::Mild);
        assert!(
            warnings[0]
                .evidence
                .contains("a.example.net, b.example.net")
        );
        assert_eq!(worst(&warnings), Some(Severity::Mild));
    }

    #[test]
    fn offline_skips_maintainer_and_stale() {
        let mut f = Fx::clean();
        f.aur = None;
        f.previous.as_mut().unwrap().maintainer = Some("bob".into());
        assert!(f.judge().is_empty());
        assert_eq!(worst(&[]), None);
    }

    #[test]
    fn warnings_are_bounded_at_256() {
        let mut f = Fx::clean();
        f.pkgbuild = "eval x\n".repeat(5000);
        f.previous = None;
        let warnings = f.judge();
        assert_eq!(warnings.len(), MAX_WARNINGS);
        assert_eq!(warnings[0].severity, Severity::Serious);
        assert_eq!(RuleId::FirstReview.as_str(), "first_review");
    }

    #[test]
    fn serious_sorts_first_and_evidence_is_clean() {
        let mut f = Fx::clean();
        f.previous = None;
        f.pkgbuild = format!("prepare() {{\n  eval \"\x1b[31m{}\"\n}}\n", "x".repeat(400));
        let warnings = f.judge();
        assert_eq!(warnings[0].rule, RuleId::Obfuscation);
        assert_eq!(warnings[1].rule, RuleId::FirstReview);
        assert!(warnings[0].evidence.chars().count() <= MAX_EVIDENCE);
        assert!(!warnings[0].evidence.chars().any(char::is_control));
    }

    #[test]
    fn an_adopted_orphan_is_a_maintainer_change() {
        let mut f = Fx::clean();
        f.previous.as_mut().unwrap().maintainer = None;
        assert!(f.rules().contains(&RuleId::MaintainerChanged));
    }

    #[test]
    fn a_helper_function_is_scanned_for_writes() {
        let mut f = Fx::clean();
        f.pkgbuild = format!("{CLEAN}_helper() {{\n  cp x /usr/local/x\n}}\n");
        assert!(f.rules().contains(&RuleId::WritesOutside));
    }
}
