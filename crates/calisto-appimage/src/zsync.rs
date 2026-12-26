//! The header of a `.zsync` control file (spec 6.3): the file it describes and where to get it. HTTPS only.

use crate::updinfo::https_authority;
use crate::{MAX_FILE, ReadError, too_large, unsupported};

/// Longest header.
pub const MAX_HEADER: usize = 64 << 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Control {
    pub filename: String,
    /// As written: relative to the control file's address. See [`resolve`].
    pub url: String,
    pub sha1: [u8; 20],
    pub length: u64,
}

/// Reads the `Key: value` lines up to the first blank line, which must come within 64 KiB. The block sums after it
/// are not looked at, so `bytes` may be only the start of the file.
///
/// # Errors
/// No blank line, a missing or malformed key, or a length over the `AppImage` bound.
pub fn parse_header(bytes: &[u8]) -> Result<Control, ReadError> {
    let bad = |detail: &str| unsupported(format!("zsync: {detail}"));
    let head = &bytes[..bytes.len().min(MAX_HEADER)];
    let end = head
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(|| bad("no end of header within 64 KiB"))?;
    let text = std::str::from_utf8(&head[..end]).map_err(|_| bad("header is not text"))?;
    let value = |key: &str| {
        text.lines()
            .find_map(|line| line.split_once(": ").filter(|(k, _)| *k == key))
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty() && !v.chars().any(char::is_control))
            .ok_or_else(|| bad(&format!("no {key}")))
    };
    let filename = value("Filename")?;
    if filename.contains('/') || matches!(filename, "." | "..") {
        return Err(bad("Filename is not a file name"));
    }
    let length: u64 = value("Length")?.parse().map_err(|_| bad("bad Length"))?;
    if length > MAX_FILE {
        return Err(too_large("zsync Length over 2 GiB"));
    }
    Ok(Control {
        filename: filename.to_owned(),
        url: value("URL")?.to_owned(),
        sha1: hex20(value("SHA-1")?).ok_or_else(|| bad("bad SHA-1"))?,
        length,
    })
}

fn hex20(text: &str) -> Option<[u8; 20]> {
    if text.len() != 40 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `url` as seen from the control file at `control_url`; `None` unless both are HTTPS.
#[must_use]
pub fn resolve(control_url: &str, url: &str) -> Option<String> {
    let authority = https_authority(control_url)?;
    // A colon before the first slash is a scheme.
    let scheme = url.split(['/', '?', '#']).next()?.contains(':');
    let absolute = if scheme {
        url.to_owned()
    } else if url.starts_with("//") {
        format!("https:{url}")
    } else if url.starts_with('/') {
        format!("https://{authority}{url}")
    } else if url.is_empty() {
        return None;
    } else {
        let path = control_url.split(['?', '#']).next()?;
        let after = path.strip_prefix("https://")?;
        match after.rsplit_once('/') {
            Some((base, _)) => format!("https://{base}/{url}"),
            None => format!("https://{after}/{url}"),
        }
    };
    https_authority(&absolute)?;
    Some(absolute)
}
