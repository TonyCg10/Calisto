//! Report of an AUR package review: Spanish text, `--json`, the status and log tables.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime};

use calisto_core::aur::{Approval, AurInfo, LogEntry, Record, RuleId, Severity, SrcInfo, Warning};
use serde_json::{Value, json};

use crate::copy;
use crate::views::{self, Cell, RenderOptions, Style};

/// First column of a row: two spaces, the five-wide label, two spaces.
const INDENT: &str = "         ";
const TITLE_WIDTH: usize = 30;
const YOUNG: Duration = Duration::from_secs(14 * 24 * 3600);

/// Everything one review knows about a package directory.
pub struct Gathered {
    pub pkgbase: String,
    pub version: String,
    pub content: String,
    pub files: BTreeMap<String, String>,
    pub pkgbuild: String,
    pub installs: Vec<(String, String)>,
    pub srcinfo: SrcInfo,
    pub sandbox: Option<SrcInfo>,
    /// `None`: the AUR was not reached.
    pub aur: Option<AurInfo>,
    pub previous: Option<Approval>,
    pub changed: Vec<String>,
    pub warnings: Vec<Warning>,
    pub now: SystemTime,
}

impl Gathered {
    #[must_use]
    pub fn serious(&self) -> usize {
        self.count(Severity::Serious)
    }

    #[must_use]
    pub fn mild(&self) -> usize {
        self.count(Severity::Mild)
    }

    fn count(&self, severity: Severity) -> usize {
        self.warnings
            .iter()
            .filter(|w| w.severity == severity)
            .count()
    }

    /// Only the `first_review` note, nothing else to show.
    #[must_use]
    pub fn only_first_review(&self) -> bool {
        !self.warnings.is_empty() && self.warnings.iter().all(|w| w.rule == RuleId::FirstReview)
    }
}

pub use calisto_core::aur::clean;

fn paint(text: &str, severity: Severity, colour: bool) -> String {
    match (colour, severity) {
        (true, Severity::Serious) => format!("\x1b[31m{text}\x1b[0m"),
        (true, Severity::Mild) => format!("\x1b[33m{text}\x1b[0m"),
        _ => text.to_owned(),
    }
}

fn line_text(g: &Gathered, file: &str, line: u32) -> Option<String> {
    let text = if file == "PKGBUILD" {
        &g.pkgbuild
    } else {
        &g.installs.iter().find(|(name, _)| name == file)?.1
    };
    let index = usize::try_from(line).ok()?.checked_sub(1)?;
    text.lines().nth(index).map(|l| clean(l.trim()))
}

/// `PKGBUILD:31  curl …`, or the rule's own evidence when the line is gone.
fn located(g: &Gathered, w: &Warning) -> String {
    match (&w.file, w.line) {
        (Some(file), Some(line)) => {
            let text = line_text(g, file, line).unwrap_or_else(|| clean(&w.evidence));
            format!("{}:{line}  {text}", clean(file))
        }
        _ => clean(&w.evidence),
    }
}

/// What `srcinfo_mismatch` compares: the sources and the install scripts.
fn source_set(info: &SrcInfo) -> BTreeSet<String> {
    info.sources
        .iter()
        .map(|s| s.raw.clone())
        .chain(info.install.iter().map(|i| format!("install={i}")))
        .collect()
}

fn difference(a: &BTreeSet<String>, b: &BTreeSet<String>) -> String {
    a.difference(b)
        .take(3)
        .map(|s| clean(s))
        .collect::<Vec<_>>()
        .join(", ")
}

fn stale_reasons(g: &Gathered) -> String {
    let Some(aur) = &g.aur else {
        return clean(&g.warnings_evidence(RuleId::Stale));
    };
    let mut reasons = Vec::new();
    if aur.out_of_date {
        reasons.push(copy::aur::STALE_OUT_OF_DATE);
    }
    if aur.maintainer.is_none() {
        reasons.push(copy::aur::STALE_ORPHAN);
    }
    let old_enough = g
        .now
        .duration_since(aur.first_submitted)
        .is_ok_and(|age| age >= YOUNG);
    if !old_enough {
        reasons.push(copy::aur::STALE_YOUNG);
    }
    reasons.join(", ")
}

impl Gathered {
    fn warnings_evidence(&self, rule: RuleId) -> String {
        self.warnings
            .iter()
            .find(|w| w.rule == rule)
            .map(|w| w.evidence.clone())
            .unwrap_or_default()
    }
}

/// The first-line detail and the extra lines of one warning, composed from the facts.
fn detail(g: &Gathered, w: &Warning) -> (String, Vec<String>) {
    match w.rule {
        RuleId::MaintainerChanged => match (&g.previous, &g.aur) {
            (Some(previous), Some(aur)) => (
                copy::aur::maintainer_change(
                    previous.maintainer.as_deref().map(clean).as_deref(),
                    aur.maintainer.as_deref().map(clean).as_deref(),
                ),
                Vec::new(),
            ),
            _ => (clean(&w.evidence), Vec::new()),
        },
        RuleId::SourceHostNew => {
            let host = w.evidence.split(": ").next().unwrap_or_default();
            let extra = if w.line.is_some() {
                vec![located(g, w)]
            } else {
                Vec::new()
            };
            (clean(host), extra)
        }
        RuleId::InstallScriptChanged => (clean(&w.evidence), Vec::new()),
        RuleId::NetworkAfterFetch => (located(g, w), vec![copy::aur::NETWORK_NOTE.to_owned()]),
        RuleId::Obfuscation | RuleId::WritesOutside => (located(g, w), Vec::new()),
        RuleId::UnverifiedSource => {
            if w.line.is_some() {
                (located(g, w), Vec::new())
            } else {
                let raw = w
                    .evidence
                    .strip_prefix("SKIP checksum for ")
                    .unwrap_or(&w.evidence);
                (format!(".SRCINFO  {}", clean(raw)), Vec::new())
            }
        }
        RuleId::SrcinfoMismatch => match &g.sandbox {
            Some(sandbox) => {
                let (ours, theirs) = (source_set(&g.srcinfo), source_set(sandbox));
                (
                    copy::aur::mismatch(&difference(&ours, &theirs), &difference(&theirs, &ours)),
                    Vec::new(),
                )
            }
            None => (copy::aur::NO_SANDBOX_SRCINFO.to_owned(), Vec::new()),
        },
        RuleId::Stale => (stale_reasons(g), Vec::new()),
        RuleId::FirstReview => (copy::aur::NO_PREVIOUS_APPROVAL.to_owned(), Vec::new()),
    }
}

fn row(g: &Gathered, w: &Warning, colour: bool, out: &mut Vec<String>) {
    let (first, extra) = detail(g, w);
    let label = paint(
        &format!("{:<5}", copy::aur::label(w.severity)),
        w.severity,
        colour,
    );
    let title = format!("{:<TITLE_WIDTH$} ", copy::aur::rule_title(w.rule));
    out.push(format!("  {label}  {title}{first}").trim_end().to_owned());
    out.extend(extra.into_iter().map(|line| format!("{INDENT}{line}")));
}

/// The review as the author reads it. No trailing newline.
#[must_use]
pub fn render(g: &Gathered, colour: bool) -> String {
    let mut lines = vec![copy::aur::header(&clean(&g.pkgbase), &clean(&g.version))];
    lines.push(String::new());
    if g.warnings.is_empty() {
        lines.push(copy::aur::NO_WARNINGS.to_owned());
    }
    for w in &g.warnings {
        row(g, w, colour, &mut lines);
    }
    lines.push(String::new());
    if let Some(previous) = &g.previous {
        let date =
            views::short_date(&previous.approved_at).unwrap_or_else(|| copy::NONE_CELL.to_owned());
        let mut text = copy::aur::previous_line(&clean(&previous.version), &date);
        if !g.changed.is_empty() {
            let names: Vec<String> = g.changed.iter().map(|f| clean(f)).collect();
            text.push(' ');
            text.push_str(&copy::aur::changed_files(&names));
        }
        lines.push(text);
    }
    if g.aur.is_none() {
        lines.push(copy::aur::NOT_CHECKED.to_owned());
    }
    lines.push(copy::aur::LIMIT.to_owned());
    lines.join("\n")
}

/// The review for `--json`: rule ids and evidence stay in English.
#[must_use]
pub fn to_json(g: &Gathered) -> Value {
    json!({
        "pkgbase": g.pkgbase,
        "version": g.version,
        "content": g.content,
        "aur_checked": g.aur.is_some(),
        "approved_version": g.previous.as_ref().map(|p| p.version.clone()),
        "changed_files": g.changed,
        "warnings": g.warnings,
    })
}

/// Rows of `calisto aur status` for the foreign packages in `installed` (name → version).
#[must_use]
pub fn render_status(
    installed: &BTreeMap<String, String>,
    record: &Record,
    options: &RenderOptions,
) -> String {
    if installed.is_empty() {
        return copy::aur::NO_FOREIGN.to_owned();
    }
    let rows: Vec<Vec<Cell>> = installed
        .iter()
        .map(|(name, version)| {
            let approval = record.packages.get(name);
            let approved = match approval {
                Some(a) => {
                    let date = views::short_date(&a.approved_at).unwrap_or_default();
                    // A VCS package is approved at the version its `pkgver()` then built.
                    let built = a.packagelist.iter().any(|p| {
                        calisto_aur::package_version(Path::new(p)).as_deref()
                            == Some(version.as_str())
                    });
                    let shown = if built { version } else { &a.version };
                    Cell::plain(&format!("{shown} ({date})"))
                }
                None => Cell::styled(copy::aur::NEVER_REVIEWED, Style::Yellow),
            };
            let accepted = match approval {
                Some(a) if !a.accepted.is_empty() => a
                    .accepted
                    .iter()
                    .map(|r| copy::aur::rule_title(*r))
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => copy::NONE_CELL.to_owned(),
            };
            let network = if approval.is_some_and(|a| a.network_in_build) {
                Cell::styled(copy::aur::BUILDS_WITH_NETWORK, Style::Red)
            } else {
                Cell::plain(copy::NONE_CELL)
            };
            vec![
                Cell::plain(name),
                Cell::plain(version),
                approved,
                Cell::plain(&accepted),
                network,
            ]
        })
        .collect();
    views::table(&copy::aur::HEAD_STATUS, &rows, options)
}

#[must_use]
pub fn status_json(installed: &BTreeMap<String, String>, record: &Record) -> Value {
    Value::Array(
        installed
            .iter()
            .map(|(name, version)| {
                let approval = record.packages.get(name);
                json!({
                    "name": name,
                    "installed": version,
                    "approved_version": approval.map(|a| a.version.clone()),
                    "approved_at": approval.map(|a| a.approved_at.clone()),
                    "accepted": approval.map(|a| a.accepted.clone()).unwrap_or_default(),
                    "network_in_build": approval.is_some_and(|a| a.network_in_build),
                })
            })
            .collect(),
    )
}

fn log_of<'a>(record: &'a Record, pkgbase: Option<&str>) -> Vec<&'a LogEntry> {
    record
        .log
        .iter()
        .filter(|e| pkgbase.is_none_or(|p| e.pkgbase == p))
        .collect()
}

#[must_use]
pub fn render_log(record: &Record, pkgbase: Option<&str>, options: &RenderOptions) -> String {
    let entries = log_of(record, pkgbase);
    if entries.is_empty() {
        return copy::aur::EMPTY_LOG.to_owned();
    }
    let rows: Vec<Vec<Cell>> = entries
        .iter()
        .map(|e| {
            let what = if e.detail.is_empty() {
                copy::aur::event(e.event).to_owned()
            } else {
                format!("{} ({})", copy::aur::event(e.event), e.detail)
            };
            vec![
                Cell::plain(&views::relative(&e.at, options.now)),
                Cell::plain(&e.pkgbase),
                Cell::plain(&e.version),
                Cell::plain(&what),
            ]
        })
        .collect();
    views::table(&copy::aur::HEAD_LOG, &rows, options)
}

#[must_use]
pub fn log_json(record: &Record, pkgbase: Option<&str>) -> Value {
    json!(log_of(record, pkgbase))
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_core::aur::{LogEvent, Warning};
    use std::time::UNIX_EPOCH;

    fn warning(rule: RuleId, severity: Severity, line: Option<u32>, evidence: &str) -> Warning {
        Warning {
            rule,
            severity,
            file: line.is_some().then(|| "PKGBUILD".to_owned()),
            line,
            evidence: evidence.to_owned(),
        }
    }

    /// The package of the plan's preview: line 14 names the host, 15 the checksum, 31 the fetch.
    pub(crate) fn preview_package() -> Gathered {
        let mut text: Vec<String> = (1..=40).map(|_| "# filler".to_owned()).collect();
        text[13] = "source=(\"https://downloads.example.net/example-2.4.1.tar.gz\")".to_owned();
        text[14] = "sha256sums=('SKIP')".to_owned();
        text[30] = "  curl -fsSL https://example.net/x.sh".to_owned();
        Gathered {
            pkgbase: "example-bin".to_owned(),
            version: "2.4.1-1".to_owned(),
            content: String::new(),
            files: BTreeMap::new(),
            pkgbuild: text.join("\n"),
            installs: Vec::new(),
            srcinfo: SrcInfo::default(),
            sandbox: None,
            aur: Some(AurInfo {
                maintainer: Some("mallory".to_owned()),
                out_of_date: false,
                first_submitted: UNIX_EPOCH,
            }),
            previous: Some(Approval {
                version: "2.4.0-1".to_owned(),
                approved_at: "2026-12-03T10:00:00Z".to_owned(),
                maintainer: Some("alice".to_owned()),
                ..Approval::default()
            }),
            changed: vec!["PKGBUILD".to_owned(), "example.install".to_owned()],
            warnings: vec![
                warning(
                    RuleId::MaintainerChanged,
                    Severity::Serious,
                    None,
                    "alice -> mallory",
                ),
                warning(
                    RuleId::SourceHostNew,
                    Severity::Serious,
                    Some(14),
                    "downloads.example.net: source=(...)",
                ),
                warning(
                    RuleId::NetworkAfterFetch,
                    Severity::Serious,
                    Some(31),
                    "curl -fsSL https://example.net/x.sh",
                ),
                warning(
                    RuleId::UnverifiedSource,
                    Severity::Mild,
                    Some(15),
                    "SKIP checksum for x",
                ),
            ],
            now: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        }
    }

    #[test]
    fn gate_output_matches_the_preview() {
        let expected = "\
Calisto · revisión de example-bin 2.4.1-1

  GRAVE  mantenedor distinto            antes «alice», ahora «mallory»
  GRAVE  servidor de descarga nuevo     downloads.example.net
         PKGBUILD:14  source=(\"https://downloads.example.net/example-2.4.1.tar.gz\")
  GRAVE  usa la red al compilar         PKGBUILD:31  curl -fsSL https://example.net/x.sh
         Si aceptas, este paquete compilará con red.
  leve   fuente sin verificar           PKGBUILD:15  sha256sums=('SKIP')

Aprobado antes: 2.4.0-1, el 3 dic. Cambian 2 archivos: PKGBUILD, example.install
Calisto revisa el empaquetado, no el programa.";
        assert_eq!(render(&preview_package(), false), expected);
    }

    #[test]
    fn colour_paints_only_the_label() {
        let text = render(&preview_package(), true);
        assert!(text.contains("\x1b[31mGRAVE\x1b[0m  mantenedor distinto"));
        assert!(text.contains("\x1b[33mleve \x1b[0m  fuente sin verificar"));
    }

    #[test]
    fn hostile_text_loses_control_and_bidi_characters() {
        let mut g = preview_package();
        g.pkgbase = "x\u{202E}y".to_owned();
        assert!(render(&g, false).starts_with("Calisto · revisión de xy 2.4.1-1"));
    }

    #[test]
    fn offline_review_says_so() {
        let mut g = preview_package();
        g.aur = None;
        assert!(render(&g, false).contains(copy::aur::NOT_CHECKED));
    }

    #[test]
    fn status_marks_never_reviewed() {
        let mut record = Record::default();
        record.packages.insert(
            "seen".to_owned(),
            Approval {
                pkgbase: "seen".to_owned(),
                version: "1-1".to_owned(),
                approved_at: "2026-12-03T10:00:00Z".to_owned(),
                accepted: vec![RuleId::NetworkAfterFetch],
                network_in_build: true,
                ..Approval::default()
            },
        );
        let installed: BTreeMap<String, String> = [("new", "2-1"), ("seen", "1-1")]
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect();
        let options = RenderOptions {
            width: 120,
            colour: false,
            now: UNIX_EPOCH,
            all: false,
        };
        let text = render_status(&installed, &record, &options);
        let new_row = text.lines().find(|l| l.starts_with("new")).unwrap_or("");
        assert!(new_row.contains("nunca revisado"), "{text}");
        let seen_row = text.lines().find(|l| l.starts_with("seen")).unwrap_or("");
        assert!(seen_row.contains("1-1 (3 dic)") && seen_row.contains("compila con red"));
        let json = status_json(&installed, &record);
        assert!(json[0]["approved_version"].is_null());
        assert_eq!(json[1]["accepted"][0], "network_after_fetch");
    }

    #[test]
    fn log_filters_by_package() {
        let mut record = Record::default();
        for (p, e) in [("a", LogEvent::Approved), ("b", LogEvent::Declined)] {
            record.push_log(LogEntry {
                at: "2026-12-03T10:00:00Z".to_owned(),
                pkgbase: p.to_owned(),
                version: "1-1".to_owned(),
                event: e,
                detail: String::new(),
            });
        }
        assert_eq!(
            log_json(&record, Some("b")).as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(log_json(&record, None).as_array().map(Vec::len), Some(2));
    }
}
