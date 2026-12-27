//! Spanish views of each area: plain-text tables, relative times and optional colour.

pub mod appimages;
mod connections;
mod drift;
mod flatpak;
mod journal;
mod listeners;
pub mod net;
mod permissions;
mod profiles;
mod quarantine;
mod reviews;
mod scans;
mod sensors;
mod services;
mod status;
mod vulns;

use std::time::SystemTime;

use calisto_core::parse_rfc3339;
use calisto_proto::{AppKind, AppRef, Area};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::copy;

pub use status::{StatusParts, render_status};

pub use connections::{
    Query as ConnectionsQuery, REASON_SESSION_DOWN, RunError, down_text, run_connections,
};
pub use drift::render as render_drift;
pub use flatpak::render as render_flatpak;
pub use journal::render as render_journal;
pub use journal::summary_text;
pub use listeners::render as render_listeners;
pub use permissions::render as render_permissions;
pub use profiles::{
    handed_rows, render_list as render_profiles, render_view as render_profile, stamp,
};
pub use quarantine::render as render_quarantine;
pub use scans::{render as render_scans, tilde};
pub use sensors::render as render_sensors;
pub use services::{Marks, render as render_services, render_marked as render_services_marked};
pub use vulns::render as render_vulns;

#[derive(Debug, Clone, Copy)]
pub struct RenderOptions {
    pub width: usize,
    pub colour: bool,
    pub now: SystemTime,
    /// `--all`: every permission and every unit, not just the broad or at-boot ones.
    pub all: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Plain,
    Red,
    Yellow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub style: Style,
}

impl Cell {
    /// Control characters in a name an application chose never reach the terminal.
    pub fn plain(text: &str) -> Cell {
        Cell::styled(text, Style::Plain)
    }

    pub fn styled(text: &str, style: Style) -> Cell {
        Cell {
            text: text
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect(),
            style,
        }
    }
}

const MIN_COLUMN: usize = 3;
const MIN_READABLE: usize = 10;
const GAP: &str = "  ";

/// Cuts to `width` characters, the last one `…` when something was lost.
pub fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut cut: String = text.chars().take(width - 1).collect();
    cut.push('…');
    cut
}

fn paint(text: String, style: Style, colour: bool) -> String {
    match (colour, style) {
        (true, Style::Red) => format!("\x1b[31m{text}\x1b[0m"),
        (true, Style::Yellow) => format!("\x1b[33m{text}\x1b[0m"),
        _ => text,
    }
}

/// A table that fits `width`: the widest column shrinks first.
pub fn table(headers: &[&str], rows: &[Vec<Cell>], options: &RenderOptions) -> String {
    let columns = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.text.chars().count());
        }
    }
    let gaps = GAP.len() * columns.saturating_sub(1);
    // Headers survive the first pass; a very narrow terminal gets the second.
    let floors: Vec<usize> = headers
        .iter()
        .map(|h| h.chars().count().max(MIN_READABLE))
        .collect();
    for pass_floors in [floors, vec![MIN_COLUMN; columns]] {
        while widths.iter().sum::<usize>() + gaps > options.width {
            let Some((index, _)) = widths
                .iter()
                .copied()
                .enumerate()
                .filter(|&(index, width)| width > pass_floors[index])
                .max_by_key(|&(index, width)| (width, std::cmp::Reverse(index)))
            else {
                break;
            };
            widths[index] -= 1;
        }
    }
    let mut lines = Vec::with_capacity(rows.len() + 1);
    let header_cells: Vec<Cell> = headers.iter().map(|h| Cell::plain(h)).collect();
    for row in std::iter::once(&header_cells).chain(rows) {
        let mut line = String::new();
        for (index, (cell, width)) in row.iter().zip(&widths).enumerate() {
            let text = truncate(&cell.text, *width);
            let pad = width.saturating_sub(text.chars().count());
            if index > 0 {
                line.push_str(GAP);
            }
            line.push_str(&paint(text, cell.style, options.colour));
            if index + 1 < columns {
                line.push_str(&" ".repeat(pad));
            }
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Name an application is shown under.
pub fn app_name(app: &AppRef) -> String {
    let name = if app.name.is_empty() {
        &app.id
    } else {
        &app.name
    };
    if name.is_empty() {
        copy::UNKNOWN_APP.to_owned()
    } else if app.kind == AppKind::Unit {
        // A service is named by what it is; the suffix is in the Services view.
        name.strip_suffix(".service").unwrap_or(name).to_owned()
    } else {
        name.clone()
    }
}

/// `23 dic` for an RFC 3339 UTC time, or `None` when the text is not one.
pub fn short_date(rfc3339: &str) -> Option<String> {
    parse_rfc3339(rfc3339)?;
    let month: u32 = rfc3339.get(5..7)?.parse().ok()?;
    let day: u32 = rfc3339.get(8..10)?.parse().ok()?;
    Some(copy::date_short(day, copy::month_short(month)?))
}

/// `hace 12 min`, `hace 3 h`, `ayer`, then `23 dic`.
pub fn relative(rfc3339: &str, now: SystemTime) -> String {
    let Some(then) = parse_rfc3339(rfc3339) else {
        return copy::NONE_CELL.to_owned();
    };
    let secs = now.duration_since(then).map_or(0, |d| d.as_secs());
    match secs {
        0..=59 => copy::JUST_NOW.to_owned(),
        60..=3599 => copy::ago_minutes(secs / 60),
        3600..=86_399 => copy::ago_hours(secs / 3600),
        86_400..=172_799 => copy::YESTERDAY.to_owned(),
        _ => short_date(rfc3339).unwrap_or_else(|| copy::NONE_CELL.to_owned()),
    }
}

/// Control bytes become spaces: names and paths come from other programs' files.
pub fn clean_text(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect()
}

/// The items that parse as `T`; one that does not is skipped.
pub fn decode<T: DeserializeOwned>(values: &[Value]) -> Vec<T> {
    values
        .iter()
        .filter_map(|value| serde_json::from_value(value.clone()).ok())
        .collect()
}

/// The view of one non-overview area from its raw items.
pub fn render_area(area: Area, values: &[Value], options: &RenderOptions) -> Option<String> {
    Some(match area {
        Area::Overview
        | Area::Connections
        | Area::Destinations
        | Area::Profiles
        | Area::ProfileCandidates
        | Area::NetRules
        | Area::AurPending => return None,
        Area::Appimages => appimages::render_list(&decode(values), options),
        Area::Flatpak => render_flatpak(&decode(values), options),
        Area::Journal => render_journal(&decode(values), options),
        Area::Vulnerabilities => render_vulns(&decode(values), options),
        Area::Services => render_services(&decode(values), options),
        Area::Listeners => render_listeners(&decode(values), options),
        Area::Sensors => render_sensors(&decode(values), options),
        Area::Permissions => render_permissions(&decode(values), options),
        Area::Drift => render_drift(&decode(values), options),
        Area::Reviews => reviews::render(&decode(values), options),
        Area::Scans => render_scans(values, options),
        Area::Quarantine => render_quarantine(values, options),
    })
}

/// [`render_area`], with the units Calisto changed marked in the services table.
pub fn render_area_marked(
    area: Area,
    values: &[Value],
    options: &RenderOptions,
    marks: &Marks,
) -> Option<String> {
    if area == Area::Services {
        return Some(render_services_marked(&decode(values), options, marks));
    }
    render_area(area, values, options)
}

#[cfg(test)]
pub(crate) mod fixtures {
    use std::time::{Duration, UNIX_EPOCH};

    use super::RenderOptions;

    /// 2026-12-24T12:00:00Z.
    pub fn now() -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_798_113_600)
    }

    pub fn options(width: usize) -> RenderOptions {
        RenderOptions {
            width,
            colour: false,
            now: now(),
            all: false,
        }
    }
}
