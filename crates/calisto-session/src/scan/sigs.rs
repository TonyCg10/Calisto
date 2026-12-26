//! What the signature database says about itself: build time, count and version from the `.cvd`/`.cld` headers, and the engine's version.

use std::io::Read;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};

use calisto_core::parse_rfc3339;
use calisto_core::{ChildSpec, run_child};

use super::engine::{newest_signatures, open_target};

const HEADER_BYTES: u64 = 512;
const DATABASE_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sigs {
    /// Build time of the daily database (the newest build among the files when there is none).
    pub built: Option<SystemTime>,
    /// When the files last changed on disk.
    pub fetched: Option<SystemTime>,
    pub count: u64,
    pub daily: Option<u32>,
}

/// `ClamAV-VDB:24 Dec 2026 06-26 +0000:28221:355842:…`: build time, version, signatures.
struct Header {
    built: Option<SystemTime>,
    version: Option<u32>,
    count: u64,
}

fn parse_header(line: &str) -> Option<Header> {
    let mut fields = line.split(':');
    if fields.next()? != "ClamAV-VDB" {
        return None;
    }
    let built = fields.next().and_then(parse_build_time);
    let version = fields.next().and_then(|v| v.trim().parse().ok());
    let count = fields
        .next()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    Some(Header {
        built,
        version,
        count,
    })
}

/// `24 Dec 2026 06-26 +0000`.
fn parse_build_time(text: &str) -> Option<SystemTime> {
    let mut words = text.split_whitespace();
    let day: u32 = words.next()?.parse().ok()?;
    let month = words.next()?;
    let year: u32 = words.next()?.parse().ok()?;
    let (hour, minute) = words.next()?.split_once('-')?;
    let zone = words.next().unwrap_or("+0000");
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == month)?
        + 1;
    let utc = parse_rfc3339(&format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:00Z",
        hour.parse::<u32>().ok()?,
        minute.parse::<u32>().ok()?
    ))?;
    let sign = zone.chars().next()?;
    let digits = zone.get(1..5)?;
    let offset = Duration::from_secs(
        u64::from(digits.get(..2)?.parse::<u32>().ok()?) * 3600
            + u64::from(digits.get(2..)?.parse::<u32>().ok()?) * 60,
    );
    match sign {
        '+' => utc.checked_sub(offset),
        '-' => utc.checked_add(offset),
        _ => None,
    }
}

/// `None` when the directory holds no signature file.
#[must_use]
pub fn read_signatures(database: &Path) -> Option<Sigs> {
    let fetched = newest_signatures(database)?;
    let mut sigs = Sigs {
        fetched: Some(fetched),
        ..Sigs::default()
    };
    let mut newest_build: Option<SystemTime> = None;
    for entry in std::fs::read_dir(database)
        .ok()?
        .filter_map(Result::ok)
        .take(DATABASE_ENTRIES)
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        // ClamAV writes these two names in lower case.
        #[allow(clippy::case_sensitive_file_extension_comparisons)]
        let other = !(name.ends_with(".cvd") || name.ends_with(".cld"));
        if other {
            continue;
        }
        let Ok(file) = open_target(&entry.path(), None) else {
            continue;
        };
        let mut head = Vec::new();
        if file.take(HEADER_BYTES).read_to_end(&mut head).is_err() {
            continue;
        }
        let head = String::from_utf8_lossy(&head);
        let Some(header) = head.lines().next().and_then(parse_header) else {
            continue;
        };
        sigs.count = sigs.count.saturating_add(header.count);
        newest_build = newest_build.max(header.built);
        if name.starts_with("daily.") {
            sigs.daily = header.version;
            sigs.built = header.built;
        }
    }
    sigs.built = sigs.built.or(newest_build);
    Some(sigs)
}

/// `clamd --version` prints `ClamAV 1.5.5/28221/Thu Dec 24 06:26:00 2026`; the first part after the name.
#[must_use]
pub fn clamav_version(clamd: &Path) -> Option<String> {
    let program = clamd.to_str()?;
    let output = run_child(
        &ChildSpec {
            argv: &[program, "--version"],
            stdout_cap: 4096,
            deadline: Duration::from_secs(5),
        },
        &AtomicBool::new(false),
    )
    .ok()?;
    let text = String::from_utf8_lossy(&output);
    let first = text.lines().next()?.strip_prefix("ClamAV ")?;
    let version = first.split('/').next()?.trim();
    (!version.is_empty() && version.len() <= 32 && version.chars().all(|c| c.is_ascii_graphic()))
        .then(|| version.to_owned())
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn the_header_gives_time_version_and_count() {
        let h =
            parse_header("ClamAV-VDB:24 Dec 2026 06-26 +0000:28221:355842:90:abc:sig:builder:1")
                .expect("header");
        assert_eq!(h.version, Some(28221));
        assert_eq!(h.count, 355_842);
        let built = h
            .built
            .expect("time")
            .duration_since(UNIX_EPOCH)
            .expect("after epoch");
        assert_eq!(built.as_secs(), 1_798_093_560);
        let zoned = parse_build_time("24 Dec 2026 08-26 +0200").expect("time");
        assert_eq!(zoned, h.built.expect("time"), "the offset is taken off");
        assert!(parse_header("not a cvd").is_none());
        assert!(parse_build_time("24 Foo 2026 06-26 +0000").is_none());
    }

    #[test]
    fn the_database_directory_is_summed() {
        let tmp = TempDir::new("sigs");
        std::fs::write(
            tmp.path().join("daily.cld"),
            "ClamAV-VDB:24 Dec 2026 06-26 +0000:28221:355842:90:x\0binary",
        )
        .expect("daily");
        std::fs::write(
            tmp.path().join("main.cvd"),
            "ClamAV-VDB:16 Sep 2025 10-00 +0000:63:3287027:90:x",
        )
        .expect("main");
        std::fs::write(tmp.path().join("junk.cvd"), "garbage").expect("junk");
        std::fs::write(tmp.path().join("freshclam.dat"), "x").expect("dat");
        let sigs = read_signatures(tmp.path()).expect("sigs");
        assert_eq!(sigs.count, 355_842 + 3_287_027);
        assert_eq!(sigs.daily, Some(28221));
        assert!(sigs.built.is_some() && sigs.fetched.is_some());
        assert!(read_signatures(&tmp.path().join("absent")).is_none());
    }
}
