//! `calisto perfil` views: the list, the block of one profile and local clock stamps.

use std::time::{Duration, SystemTime};

use calisto_core::rfc3339;
use calisto_proto::{HandedItem, HandedKind, ProfileItem};

use super::{Cell, RenderOptions, short_date, table};
use crate::copy::profiles as words;

/// A moment on the local clock: `hoy, 22:10`, `ayer, 22:10` or `24 dic, 22:10`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub day: String,
    /// `hoy` and `ayer` read without «el» in front.
    pub relative: bool,
    pub clock: String,
}

impl Stamp {
    pub fn text(&self) -> String {
        format!("{}, {}", self.day, self.clock)
    }
}

fn shifted(time: SystemTime, offset_secs: i64) -> SystemTime {
    let by = Duration::from_secs(offset_secs.unsigned_abs());
    if offset_secs >= 0 {
        time + by
    } else {
        time.checked_sub(by).unwrap_or(time)
    }
}

/// `time` on the clock `offset_secs` east of UTC, named against `now` on the same clock.
pub fn stamp(time: SystemTime, now: SystemTime, offset_secs: i64) -> Option<Stamp> {
    let local = rfc3339(shifted(time, offset_secs));
    let date = local.get(..10)?;
    let clock = local.get(11..16)?.to_owned();
    let day_of = |t: SystemTime| {
        rfc3339(shifted(t, offset_secs))
            .get(..10)
            .map(str::to_owned)
    };
    let (day, relative) = if day_of(now)?.as_str() == date {
        ("hoy".to_owned(), true)
    } else if day_of(now.checked_sub(Duration::from_secs(86_400))?)?.as_str() == date {
        ("ayer".to_owned(), true)
    } else {
        (short_date(&local)?, false)
    };
    Some(Stamp {
        day,
        relative,
        clock,
    })
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn state(item: &ProfileItem) -> String {
    let mut parts = Vec::new();
    if let Some(error) = &item.error {
        parts.push(words::error_state(error.line));
    }
    if item.running > 0 {
        parts.push(words::running_state(item.running));
    }
    if item.hand_edited {
        parts.push(words::STATE_HAND_EDITED.to_owned());
    }
    if parts.is_empty() {
        words::STATE_OK.to_owned()
    } else {
        parts.join(words::SEGMENT_SEPARATOR)
    }
}

pub fn render_list(items: &[ProfileItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return words::EMPTY.to_owned();
    }
    let rows: Vec<Vec<Cell>> = items
        .iter()
        .map(|item| {
            let network = if item.values.network {
                words::NETWORK_YES
            } else {
                words::NETWORK_NONE
            };
            vec![
                Cell::plain(&item.name),
                Cell::plain(&item.entry),
                Cell::plain(network),
                Cell::plain(&state(item)),
            ]
        })
        .collect();
    table(&words::HEAD_LIST, &rows, options)
}

fn row(label: &str, value: &str) -> String {
    format!("  {label:<width$}{value}", width = words::VIEW_LABEL_WIDTH)
}

fn joined(parts: &[String], separator: &str) -> String {
    if parts.is_empty() {
        words::VIEW_NONE.to_owned()
    } else {
        parts.join(separator)
    }
}

/// What the box lets through, one line per door. `created` is the already formatted creation time.
pub fn render_view(item: &ProfileItem, created: Option<&str>) -> String {
    let network = if item.values.network {
        words::NETWORK_YES
    } else {
        words::VIEW_NETWORK_NO
    };
    let sound = if item.values.pulseaudio {
        words::VIEW_SOUND_YES
    } else {
        words::NETWORK_NONE
    };
    let gpu = if item.values.dri {
        format!("sí · {}", words::VIEW_GPU_DEVICE)
    } else {
        words::NETWORK_NONE.to_owned()
    };
    let windows = if item.values.x11 {
        words::VIEW_WINDOWS_X11
    } else {
        words::VIEW_WINDOWS_WAYLAND
    };
    let mut files = vec![words::VIEW_OWN_HOME.to_owned()];
    for path in &item.paths {
        let shown = words::xdg_dir(&path.path).unwrap_or(&path.path);
        files.push(format!("{shown} ({})", words::path_mode(path.mode)));
    }
    let portals = item.portals.iter().map(|&p| words::portal(p).to_owned());
    let bus = item.bus.iter().map(|b| words::bus(&b.name, b.policy));
    let mut lines = vec![
        words::view_header(&item.name, &item.id, &item.entry, created, item.hand_edited),
        row(words::VIEW_NETWORK, network),
        row(words::VIEW_WINDOWS, windows),
        row(words::VIEW_SOUND, sound),
        row(words::VIEW_GPU, &gpu),
        row(words::VIEW_FILES, &files.join(words::SEGMENT_SEPARATOR)),
        row(
            words::VIEW_PORTALS,
            &joined(&portals.collect::<Vec<_>>(), ", "),
        ),
        row(
            words::VIEW_BUS,
            &joined(&bus.collect::<Vec<_>>(), words::SEGMENT_SEPARATOR),
        ),
    ];
    if item.running > 0 {
        lines.push(words::view_running(item.running));
    }
    if let Some(failure) = &item.last_failure {
        lines.push(words::view_failure(&failure.at, &failure.reason));
    }
    if let Some(error) = &item.error {
        lines.push(words::view_error(error.line, &error.text, &item.name));
    }
    clean_lines(&lines)
}

/// One line per handed file, and how many were left out. `tilde` shortens a host path.
pub fn handed_rows(items: &[HandedItem], more: u32, tilde: &dyn Fn(&str) -> String) -> Vec<String> {
    let paths: Vec<String> = items.iter().map(|item| clean(&tilde(&item.path))).collect();
    let width = paths.iter().map(|p| p.chars().count()).max().unwrap_or(0);
    let mut lines: Vec<String> = items
        .iter()
        .zip(&paths)
        .map(|(item, path)| {
            let kind = match item.kind {
                HandedKind::File => words::HANDED_FILE,
                HandedKind::Folder => words::HANDED_FOLDER,
            };
            let mut line = format!("  {path:<width$}  {kind} · {}", words::path_mode(item.mode));
            if item.missing {
                line.push_str(words::SEGMENT_SEPARATOR);
                line.push_str(words::HANDED_MISSING);
            }
            line
        })
        .collect();
    if more > 0 {
        lines.push(words::handed_more(more));
    }
    lines
}

fn clean_lines(lines: &[String]) -> String {
    lines
        .iter()
        .flat_map(|line| line.split('\n'))
        .map(clean)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use calisto_proto::{
        PathMode, PortalKey, ProfileBusItem, ProfileBusPolicy, ProfilePathItem, ProfileValues,
    };

    use super::super::fixtures::{now, options};
    use super::*;

    pub(crate) fn item(name: &str) -> ProfileItem {
        let (menu, hides) = (
            format!("/home/u/.local/share/applications/org.calisto.run.{name}.desktop"),
            format!("/home/u/.local/share/applications/{name}.desktop"),
        );
        ProfileItem {
            key: name.to_owned(),
            id: format!("org.calisto.run.{name}"),
            name: name.to_owned(),
            entry: format!("{name}.desktop"),
            exec: vec![format!("/usr/bin/{name}")],
            values: ProfileValues {
                network: false,
                pulseaudio: true,
                dri: true,
                look: true,
                x11: false,
            },
            paths: vec![
                ProfilePathItem {
                    path: "xdg-videos".to_owned(),
                    mode: PathMode::Ro,
                },
                ProfilePathItem {
                    path: "xdg-music".to_owned(),
                    mode: PathMode::Ro,
                },
            ],
            portals: vec![PortalKey::FileChooser, PortalKey::Notifications],
            bus: vec![ProfileBusItem {
                name: "org.mpris.MediaPlayer2.mpv".to_owned(),
                policy: ProfileBusPolicy::Own,
            }],
            home: format!("/home/u/.local/share/calisto/homes/org.calisto.run.{name}"),
            hand_edited: false,
            error: None,
            running: 0,
            last_failure: None,
            launcher: calisto_proto::Launcher {
                menu,
                hides,
                prior: false,
            },
            mime: Vec::new(),
        }
    }

    #[test]
    fn the_block_matches_the_preview() {
        let text = render_view(&item("mpv"), Some("creado el 24 dic, 23:10"));
        assert_eq!(
            text,
            "mpv · org.calisto.run.mpv · tapa mpv.desktop · creado el 24 dic, 23:10
  Red             no (su propia red, vacía)
  Ventanas        Wayland restringida
  Sonido          sí · también puede usar el micrófono
  Gráfica (GPU)   sí · solo el nodo de render (/dev/dri/renderD*)
  Archivos        su casa propia · ~/Vídeos (solo lectura) · ~/Música (solo lectura)
  Portales        elegir archivos, notificaciones
  Bus             dueño de org.mpris.MediaPlayer2.mpv"
        );
    }

    #[test]
    fn a_closed_box_says_no_and_an_error_says_where() {
        let mut broken = item("gimp");
        broken.values.pulseaudio = false;
        broken.values.dri = false;
        broken.values.x11 = true;
        broken.paths.clear();
        broken.portals.clear();
        broken.bus.clear();
        broken.error = Some(calisto_proto::ProfileError {
            line: Some(14),
            key: Some("filesystem".to_owned()),
            text: "unknown key".to_owned(),
        });
        let text = render_view(&broken, None);
        assert!(text.starts_with("gimp · org.calisto.run.gimp · tapa gimp.desktop\n"));
        assert!(text.contains("  Sonido          no\n"));
        assert!(text.contains("  Ventanas        X11 propio · solo para ella\n"));
        assert!(text.contains("  Archivos        su casa propia\n"));
        assert!(text.contains("  Portales        ninguno\n"));
        assert!(text.ends_with(
            "Error en la línea 14: unknown key\nNo arranca hasta que lo corrijas: calisto perfil editar gimp"
        ));
    }

    #[test]
    fn the_list_names_each_state() {
        let mut busy = item("mpv");
        busy.running = 2;
        busy.hand_edited = true;
        let mut idle = item("gimp");
        idle.values.network = true;
        let text = render_list(&[busy, idle], &options(80));
        assert_eq!(
            text,
            "Perfil  Aplicación    Red  Estado
mpv     mpv.desktop   no   en marcha (2) · editado a mano
gimp    gimp.desktop  sí   -"
        );
        assert!(render_list(&[], &options(80)).starts_with("No hay perfiles."));
    }

    #[test]
    fn stamps_name_today_yesterday_and_the_date() {
        let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
        // now() is 2026-12-24T12:00:00Z; the offset is one hour east.
        let off = 3600;
        let today = stamp(at(1_798_113_600 - 3600), now(), off).unwrap();
        assert_eq!(today.text(), "hoy, 12:00");
        let yesterday = stamp(at(1_798_113_600 - 86_400), now(), off).unwrap();
        assert_eq!(yesterday.text(), "ayer, 13:00");
        let old = stamp(at(1_798_113_600 - 3 * 86_400), now(), off).unwrap();
        assert_eq!(old.text(), "21 dic, 13:00");
        assert!(!old.relative);
        let late = stamp(at(1_798_113_600 - 48_600), now(), off).unwrap();
        assert_eq!(late.text(), "ayer, 23:30");
    }
}
