//! `calisto appimage` views: the list, the block of one installed AppImage and the signature fingerprints.

use calisto_core::parse_rfc3339;
use calisto_proto::{AppimageItem, ReviewKind, ScanState, SignatureState, UpdateKind};

use super::{RenderOptions, stamp};
use crate::copy::appimage as words;

/// The preview's column widths; a longer cell widens its column.
const WIDTHS: [usize; 4] = [12, 10, 22, 18];
const GROUP: usize = 4;

pub fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `n` bytes in the preview's megabytes (2^20), never zero.
pub fn size(bytes: u64) -> String {
    format!("{} MB", ((bytes + (1 << 19)) >> 20).max(1))
}

fn groups(fingerprint: &str) -> Vec<String> {
    let hex: Vec<char> = one_line(fingerprint)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    hex.chunks(GROUP).map(|g| g.iter().collect()).collect()
}

/// The whole fingerprint in fours, with the double space `gpg` puts in the middle.
pub fn fingerprint(value: &str) -> String {
    let groups = groups(value);
    let (first, second) = groups.split_at(groups.len().div_ceil(2));
    if second.is_empty() {
        first.join(" ")
    } else {
        format!("{}  {}", first.join(" "), second.join(" "))
    }
}

/// The same in two lines, for a side by side reading.
pub fn fingerprint_lines(value: &str) -> [String; 2] {
    let groups = groups(value);
    let (first, second) = groups.split_at(groups.len().div_ceil(2));
    [first.join(" "), second.join(" ")]
}

fn short_key(value: &str) -> String {
    let groups = groups(value);
    let from = groups.len().saturating_sub(2);
    words::key_short(&groups[from..].join(" "))
}

fn signature(item: &AppimageItem) -> String {
    match (&item.signature.state, &item.signature.fingerprint) {
        (SignatureState::Signed, Some(value)) => short_key(value),
        _ => words::UNSIGNED.to_owned(),
    }
}

/// `download.kde.org`, or `GitHub · owner/repository`.
fn source(item: &AppimageItem) -> Option<String> {
    let line = item.update.line.as_deref().unwrap_or_default();
    let mut parts = line.split('|');
    if item.update.kind == UpdateKind::Github
        && let (Some(_), Some(owner), Some(repository)) = (parts.next(), parts.next(), parts.next())
    {
        return Some(words::github(&format!("{owner}/{repository}")));
    }
    item.update.r#where.clone()
}

/// The last column and, unless a review waits, where updates come from.
fn update(item: &AppimageItem) -> (String, Option<String>) {
    if let Some(review) = &item.review {
        let unsigned = review.kind == ReviewKind::UnsignedAfterSigned;
        let version = review.version.as_deref().unwrap_or("-");
        return (words::waits_review(version, unsigned), None);
    }
    if item.job.is_some() && item.version.is_none() {
        return (words::INSTALLING.to_owned(), None);
    }
    if let (None, Some(failure)) = (&item.installed_at, &item.last_failure) {
        let why = words::refusal(Some(failure.reason));
        return (words::not_installed(why), None);
    }
    let text = match (&item.update.kind, &item.update.available) {
        (UpdateKind::None, _) => words::NO_UPDATE_INFO.to_owned(),
        (_, Some(version)) => words::update_offered(version),
        _ if item.update.error.is_some() => words::CHECK_FAILED.to_owned(),
        _ if item.update.checked_at.is_none() => words::NOT_CHECKED.to_owned(),
        _ => words::UP_TO_DATE.to_owned(),
    };
    (text, source(item))
}

fn row(cells: &[String; 4], widths: &[usize; 4], tail: Option<&str>) -> String {
    let mut line = String::new();
    for (cell, width) in cells.iter().zip(widths) {
        let pad = width.saturating_sub(cell.chars().count());
        line.push_str(cell);
        line.extend(std::iter::repeat_n(' ', pad));
    }
    if let Some(tail) = tail {
        line.push('(');
        line.push_str(tail);
        line.push(')');
    }
    one_line(line.trim_end())
}

pub fn render_list(items: &[AppimageItem], _options: &RenderOptions) -> String {
    if items.is_empty() {
        return words::EMPTY.to_owned();
    }
    let rows: Vec<([String; 4], Option<String>)> = items
        .iter()
        .map(|item| {
            let (last, tail) = update(item);
            let version = item.version.clone().unwrap_or_else(|| "-".to_owned());
            (
                [item.name.clone(), version, signature(item), last],
                tail,
            )
        })
        .collect();
    let head = words::HEAD_LIST.map(str::to_owned);
    let mut widths = WIDTHS;
    for (cells, tail) in &rows {
        // The last column is padded only for the source after it; a review line runs on alone.
        let padded = if tail.is_some() { 4 } else { 3 };
        for (width, cell) in widths.iter_mut().zip(cells).take(padded) {
            *width = (*width).max(cell.chars().count() + 2);
        }
    }
    for (width, cell) in widths.iter_mut().zip(&head).take(3) {
        *width = (*width).max(cell.chars().count() + 2);
    }
    std::iter::once(row(&head, &widths, None))
        .chain(
            rows.iter()
                .map(|(cells, tail)| row(cells, &widths, tail.as_deref())),
        )
        .collect::<Vec<_>>()
        .join("\n")
}

fn line(label: &str, value: &str) -> String {
    format!(
        "  {label:<width$}{}",
        one_line(value),
        width = words::VIEW_LABEL_WIDTH
    )
}

/// One installed AppImage.
pub fn render_view(item: &AppimageItem, options: &RenderOptions, utc_offset: i64) -> String {
    let installed = item
        .installed_at
        .as_deref()
        .and_then(parse_rfc3339)
        .and_then(|time| stamp(time, options.now, utc_offset))
        .map(|s| s.text());
    let signed = match (&item.signature.state, &item.signature.fingerprint) {
        (SignatureState::Signed, Some(value)) => format!(
            "{} «{}»",
            short_key(value),
            item.signature.uid.as_deref().unwrap_or("-")
        ),
        _ => words::UNSIGNED.to_owned(),
    };
    let (mut updates, tail) = update(item);
    if let Some(tail) = tail {
        updates = format!("{updates} ({tail})");
    }
    let previous = item.previous.as_ref().map_or_else(
        || words::VIEW_NONE.to_owned(),
        |p| p.version.clone().unwrap_or_else(|| "-".to_owned()),
    );
    let scan = match item.scan.state {
        ScanState::Clean => words::SCAN_CLEAN,
        ScanState::Detected => words::refusal(Some(calisto_proto::Reason::Detected)),
        ScanState::NotScanned => words::SCAN_NOT_DONE,
    };
    let scan = scan.trim_start_matches("Antivirus: ").trim_end_matches('.');
    let mut lines = vec![
        one_line(&words::view_header(item, installed.as_deref())),
        line(words::VIEW_SIGNATURE, &signed),
        line(words::VIEW_UPDATES, &updates),
        line(words::VIEW_PREVIOUS, &previous),
        line(words::VIEW_SCAN, scan),
        line(
            words::VIEW_CONTENT,
            &words::view_content(&size(item.tree_bytes), &size(item.file_bytes)),
        ),
    ];
    if item.running > 0 {
        lines.push(line(words::VIEW_RUNNING, &item.running.to_string()));
    }
    lines.join("\n")
}
