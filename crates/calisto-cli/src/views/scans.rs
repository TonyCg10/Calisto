//! `calisto scan` and `scans`: the antivirus engine, its folders, signatures and last scans.

use std::time::SystemTime;

use calisto_core::parse_rfc3339;
use calisto_proto::{
    EngineState, OverviewAntivirus, ScanEngineItem, ScanHistoryItem, ScanKind, WatchKind,
    WatchedPath,
};
use serde_json::Value;

use super::{RenderOptions, decode, relative, short_date};
use crate::copy::{self, av};

const INDENT: &str = "  ";

/// Whole days between an RFC 3339 time and now.
pub fn days_since(rfc3339: &str, now: SystemTime) -> Option<u64> {
    let then = parse_rfc3339(rfc3339)?;
    Some(now.duration_since(then).map_or(0, |d| d.as_secs()) / 86_400)
}

/// `~/Descargas` for a path under `home`.
pub fn tilde(path: &str, home: Option<&str>) -> String {
    match home.filter(|h| !h.is_empty()) {
        Some(home) if path == home => "~".to_owned(),
        Some(home) => path
            .strip_prefix(home)
            .filter(|rest| rest.starts_with('/'))
            .map_or_else(|| path.to_owned(), |rest| format!("~{rest}")),
        None => path.to_owned(),
    }
}

fn base_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
}

/// `A`, `A y B`, `A, B y C`.
fn spanish_list(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} y {last}", init.join(", ")),
    }
}

fn existing(engine: &ScanEngineItem) -> Vec<&WatchedPath> {
    engine.watched.iter().filter(|w| w.exists).collect()
}

fn signature_phrase(engine: &ScanEngineItem, now: SystemTime) -> String {
    let at = engine
        .signatures
        .fetched
        .as_deref()
        .or(engine.signatures.built.as_deref());
    av::signatures(at.and_then(|t| days_since(t, now)), engine.signatures.count)
}

fn header(engine: &ScanEngineItem, now: SystemTime) -> String {
    let lead = match engine.state {
        EngineState::Idle => {
            let names: Vec<String> = existing(engine)
                .iter()
                .map(|w| base_name(&w.path).to_owned())
                .collect();
            if names.is_empty() {
                av::NO_WATCHED.to_owned()
            } else {
                av::watching(&spanish_list(&names))
            }
        }
        EngineState::Running => "analizando".to_owned(),
        EngineState::Unavailable => av::FAILED_TITLE.to_owned(),
        EngineState::Missing => av::MISSING_TITLE.to_owned(),
        EngineState::Off => av::OFF_TITLE.to_owned(),
    };
    if matches!(engine.state, EngineState::Idle | EngineState::Running) {
        format!("{} · {lead} · {}", av::LABEL, signature_phrase(engine, now))
    } else {
        format!("{} · {lead}", av::LABEL)
    }
}

fn newest(history: &[ScanHistoryItem], kind: ScanKind) -> Option<&ScanHistoryItem> {
    history
        .iter()
        .filter(|h| h.kind == kind)
        .max_by(|a, b| a.key.cmp(&b.key))
}

fn last_scan(
    kind: ScanKind,
    history: &[ScanHistoryItem],
    last: Option<&str>,
    now: SystemTime,
) -> String {
    let name = av::kind_name(kind);
    match (newest(history, kind), last) {
        (Some(h), _) => av::history_line(name, &relative(&h.at, now), h.files, h.found, h.stopped),
        (None, Some(last)) => av::last_only(name, &relative(last, now)),
        (None, None) => av::never(name),
    }
}

/// What the engine says in detail, one indented line each (an empty entry is a blank line).
fn details(
    engine: &ScanEngineItem,
    history: &[ScanHistoryItem],
    options: &RenderOptions,
    home: Option<&str>,
) -> Vec<String> {
    let now = options.now;
    let mut out: Vec<String> = Vec::new();
    match engine.state {
        EngineState::Missing => {
            out.push(av::MISSING_BODY.to_owned());
            out.extend(av::MISSING_COMMANDS.iter().map(|c| format!("  {c}")));
            return out;
        }
        EngineState::Off => {
            out.push(av::OFF_BODY.to_owned());
            out.push(format!("  {}", av::OFF_FILE));
            out.push(format!("  {}", av::OFF_LINE));
            return out;
        }
        EngineState::Unavailable => {
            if let Some(reason) = engine.reason.as_deref() {
                out.push(av::calisto_says(reason));
            }
            return out;
        }
        EngineState::Idle | EngineState::Running => {}
    }
    for folder in engine.watched.iter().filter(|w| !w.exists) {
        if folder.kind == WatchKind::Default && folder.path.ends_with("/calisto/appimages") {
            out.push(av::APPIMAGE_LATER.to_owned());
        } else {
            out.push(av::missing_folder(&tilde(&folder.path, home)));
        }
    }
    if engine.unwatched > 0 {
        out.push(av::unwatched(engine.unwatched));
    }
    if engine.old {
        let at = engine
            .signatures
            .fetched
            .as_deref()
            .or(engine.signatures.built.as_deref());
        out.push(av::old_signatures(
            at.and_then(|t| days_since(t, now)),
            at.and_then(short_date).as_deref(),
        ));
    }
    if engine.daily.late {
        out.push(av::daily_late(
            engine
                .daily
                .last
                .as_deref()
                .and_then(|t| days_since(t, now)),
        ));
    }
    if let Some(job) = &engine.job {
        let current = job.current.as_deref().map(|c| tilde(c, home));
        out.push(av::running(
            av::kind_name(job.kind),
            job.done,
            job.total,
            current.as_deref(),
            job.paused,
        ));
    }
    out.push(last_scan(
        ScanKind::Daily,
        history,
        engine.daily.last.as_deref(),
        now,
    ));
    out.push(last_scan(ScanKind::Quick, history, None, now));
    out
}

/// The status of the engine, as `calisto scan` prints it.
pub fn render_with(
    engine: Option<&ScanEngineItem>,
    history: &[ScanHistoryItem],
    options: &RenderOptions,
    home: Option<&str>,
) -> String {
    let Some(engine) = engine else {
        return copy::unavailable_area(av::SCANS_NEED_SERVICE);
    };
    let mut lines = vec![header(engine, options.now)];
    lines.extend(
        details(engine, history, options, home)
            .into_iter()
            .map(|l| format!("{INDENT}{l}")),
    );
    lines
        .join("\n")
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

/// The raw items of area `scans`: the engine item and the history entries.
pub fn render(values: &[Value], options: &RenderOptions) -> String {
    let engine: Option<ScanEngineItem> = values
        .iter()
        .find(|v| v["key"] == ScanEngineItem::KEY)
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let history: Vec<ScanHistoryItem> = decode(
        &values
            .iter()
            .filter(|v| v["key"] != ScanEngineItem::KEY)
            .cloned()
            .collect::<Vec<_>>(),
    );
    let home = std::env::var("HOME").ok();
    render_with(engine.as_ref(), &history, options, home.as_deref())
}

/// The `Antivirus` line of `calisto status`.
pub fn status_line(
    overview: &OverviewAntivirus,
    engine: Option<&ScanEngineItem>,
    now: SystemTime,
) -> String {
    let signatures = match engine {
        Some(engine) => signature_phrase_short(engine, now),
        None if overview.old => av::SIGNATURES_OLD.to_owned(),
        None => av::SIGNATURES_FRESH.to_owned(),
    };
    let mut parts: Vec<String> = match overview.state {
        EngineState::Idle | EngineState::Running => {
            let lead = if overview.state == EngineState::Running {
                "analizando".to_owned()
            } else {
                match engine {
                    Some(engine) => match existing(engine).len() {
                        0 => av::NO_WATCHED.to_owned(),
                        1 => "vigilando 1 carpeta".to_owned(),
                        n => format!("vigilando {n} carpetas"),
                    },
                    None => "vigilando".to_owned(),
                }
            };
            vec![lead, signatures]
        }
        EngineState::Unavailable => vec![av::FAILED_TITLE.to_owned()],
        EngineState::Missing => vec![av::MISSING_TITLE.to_owned()],
        EngineState::Off => vec![av::OFF_TITLE.to_owned()],
    };
    if overview.quarantined > 0
        || matches!(overview.state, EngineState::Idle | EngineState::Running)
    {
        parts.push(av::in_quarantine(overview.quarantined));
    }
    if overview.late && matches!(overview.state, EngineState::Idle | EngineState::Running) {
        parts.push("repaso diario atrasado".to_owned());
    }
    parts.join(" · ")
}

/// `firmas de hoy`, without the count: the status line is short.
fn signature_phrase_short(engine: &ScanEngineItem, now: SystemTime) -> String {
    let at = engine
        .signatures
        .fetched
        .as_deref()
        .or(engine.signatures.built.as_deref());
    av::signatures(at.and_then(|t| days_since(t, now)), 0)
}

#[cfg(test)]
mod tests {
    use calisto_proto::{ScanDaily, ScanJob, Signatures};

    use super::super::fixtures::{now, options};
    use super::*;

    const HOME: Option<&str> = Some("/home/u");

    fn engine() -> ScanEngineItem {
        ScanEngineItem {
            key: "engine".to_owned(),
            state: EngineState::Idle,
            reason: None,
            clamav: Some("1.5.5".to_owned()),
            signatures: Signatures {
                built: Some("2026-12-24T06:26:00Z".to_owned()),
                fetched: Some("2026-12-24T12:01:00Z".to_owned()),
                count: 3_643_000,
                daily: Some(28_221),
            },
            old: false,
            unwatched: 0,
            dropped: 0,
            watched: vec![
                WatchedPath {
                    path: "/home/u/Descargas".to_owned(),
                    kind: WatchKind::Default,
                    exists: true,
                    files: 0,
                },
                WatchedPath {
                    path: "/home/u/Documentos".to_owned(),
                    kind: WatchKind::Default,
                    exists: true,
                    files: 30,
                },
                WatchedPath {
                    path: "/home/u/.local/share/calisto/appimages".to_owned(),
                    kind: WatchKind::Default,
                    exists: false,
                    files: 0,
                },
            ],
            job: None,
            daily: ScanDaily {
                last: Some("2026-12-24T11:20:00Z".to_owned()),
                late: false,
            },
        }
    }

    fn history() -> Vec<ScanHistoryItem> {
        let entry = |key: &str, at: &str, kind, files| ScanHistoryItem {
            key: key.to_owned(),
            at: at.to_owned(),
            kind,
            scope: "watched".to_owned(),
            files,
            found: 0,
            allowed: 0,
            errors: 0,
            seconds: 4,
            stopped: false,
        };
        vec![
            entry("s-000001", "2026-12-23T11:00:00Z", ScanKind::Daily, 12),
            entry("s-000002", "2026-12-24T11:20:00Z", ScanKind::Daily, 30),
            entry("s-000003", "2026-12-24T11:21:00Z", ScanKind::Quick, 10_137),
        ]
    }

    fn view(engine: &ScanEngineItem) -> String {
        render_with(Some(engine), &history(), &options(80), HOME)
    }

    #[test]
    fn idle_engine_matches_the_preview_shape() {
        assert_eq!(
            view(&engine()),
            "\
Antivirus · vigilando Descargas y Documentos · firmas de hoy (3,6 millones)
  La carpeta de AppImage llega con F5.
  Repaso diario: hace 40 min, 30 archivos, nada.
  Examen rápido: hace 39 min, 10 137 archivos, nada."
        );
    }

    #[test]
    fn running_job_old_signatures_and_late_daily_are_said() {
        let mut e = engine();
        e.state = EngineState::Running;
        e.old = true;
        e.signatures.fetched = Some("2026-12-15T12:00:00Z".to_owned());
        e.daily.late = true;
        e.daily.last = Some("2026-12-21T12:00:00Z".to_owned());
        e.job = Some(ScanJob {
            kind: ScanKind::Quick,
            done: 4210,
            total: Some(10_137),
            current: Some("/home/u/.local/bin/tool".to_owned()),
            paused: false,
        });
        let text = view(&e);
        assert!(
            text.starts_with("Antivirus · analizando · firmas de hace 9 días (3,6 millones)"),
            "{text}"
        );
        assert!(
            text.contains(
                "Las firmas tienen 9 días: freshclam no ha podido actualizarlas desde el 15 dic."
            ),
            "{text}"
        );
        assert!(
            text.contains("El repaso diario lleva 3 días sin hacerse"),
            "{text}"
        );
        assert!(
            text.contains("En marcha: Examen rápido, 4 210 de 10 137 archivos · ~/.local/bin/tool"),
            "{text}"
        );
    }

    #[test]
    fn missing_off_and_failed_engines_say_what_to_do() {
        let mut e = engine();
        e.state = EngineState::Missing;
        let text = view(&e);
        assert!(
            text.starts_with("Antivirus · ClamAV no está instalado\n"),
            "{text}"
        );
        assert!(text.contains("  sudo pacman -S clamav"), "{text}");
        e.state = EngineState::Off;
        assert!(view(&e).contains("[antivirus] enabled = false"));
        e.state = EngineState::Unavailable;
        e.reason = Some("clamd exited".to_owned());
        assert_eq!(
            view(&e),
            "Antivirus · el escáner no arranca\n  Calisto dice: clamd exited"
        );
    }

    #[test]
    fn a_scan_that_never_ran_says_so() {
        let text = render_with(Some(&engine()), &[], &options(80), HOME);
        assert!(
            text.contains("Examen rápido: todavía no se ha hecho."),
            "{text}"
        );
        assert!(text.contains("Repaso diario: hace 40 min."), "{text}");
    }

    #[test]
    fn no_engine_item_is_not_available() {
        assert_eq!(
            render(&[], &options(80)),
            copy::unavailable_area(av::SCANS_NEED_SERVICE)
        );
    }

    #[test]
    fn status_line_counts_folders_signatures_and_quarantine() {
        let overview = |state, quarantined, late| OverviewAntivirus {
            state,
            quarantined,
            old: false,
            late,
        };
        let e = engine();
        assert_eq!(
            status_line(&overview(EngineState::Idle, 0, false), Some(&e), now()),
            "vigilando 2 carpetas · firmas de hoy · nada en cuarentena"
        );
        assert_eq!(
            status_line(&overview(EngineState::Idle, 2, true), None, now()),
            "vigilando · firmas al día · 2 archivos en cuarentena · repaso diario atrasado"
        );
        assert_eq!(
            status_line(&overview(EngineState::Missing, 0, false), None, now()),
            "ClamAV no está instalado"
        );
    }

    #[test]
    fn tilde_shortens_only_whole_components() {
        assert_eq!(tilde("/home/u/Descargas", HOME), "~/Descargas");
        assert_eq!(tilde("/home/user/x", HOME), "/home/user/x");
        assert_eq!(tilde("/home/u", HOME), "~");
        assert_eq!(tilde("/tmp/x", None), "/tmp/x");
    }
}
