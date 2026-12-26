//! The `quarantine` area (protocol v7): quarantined, held and gone files and the exemptions, re-read when they change.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::qstore::{items, sweep};
use calisto_core::{Roots, rfc3339};
use calisto_proto::{AllowItem, Area, Item, QuarantineItem};
use serde::Serialize;

use crate::actions::user_roots;
use crate::{Context, Source};

const POLL: Duration = Duration::from_millis(500);
/// A hand edit (a removed `data`) shows within this long; changes the service makes show at once.
const FULL: Duration = Duration::from_secs(20);

/// The area holds two item shapes; this carries either to the publisher.
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum QuarantineEntry {
    File(QuarantineItem),
    Allow(AllowItem),
}

impl Item for QuarantineEntry {
    const AREA: Area = Area::Quarantine;

    fn key(&self) -> &str {
        match self {
            QuarantineEntry::File(item) => &item.key,
            QuarantineEntry::Allow(item) => &item.key,
        }
    }
}

/// The whole area as it is on disk now.
pub(crate) fn area_items(roots: &Roots) -> Vec<QuarantineEntry> {
    let (files, allowed) = items(roots);
    files
        .into_iter()
        .map(QuarantineEntry::File)
        .chain(allowed.into_iter().map(QuarantineEntry::Allow))
        .collect()
}

/// What tells that something changed without reading every record.
#[derive(PartialEq, Eq)]
struct Stamp {
    root: Option<SystemTime>,
    allow: Option<SystemTime>,
    filed: u64,
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

pub struct QuarantineSource {
    /// Bumped by the detection seam after each file it handles.
    filed: Arc<AtomicU64>,
    /// Where to look; the user's directories when none is given.
    roots: Option<Roots>,
}

impl QuarantineSource {
    #[must_use]
    pub fn new(filed: Arc<AtomicU64>) -> QuarantineSource {
        QuarantineSource { filed, roots: None }
    }

    /// For tests: other directories than the user's.
    #[must_use]
    pub fn with_roots(filed: Arc<AtomicU64>, roots: Roots) -> QuarantineSource {
        QuarantineSource {
            filed,
            roots: Some(roots),
        }
    }
}

impl Source for QuarantineSource {
    fn area(&self) -> Area {
        Area::Quarantine
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || {
            let roots = self
                .roots
                .clone()
                .or_else(|| user_roots(&ctx.state_dir, true));
            let Some(roots) = roots.filter(|r| r.scan.ready()) else {
                ctx.publisher
                    .unavailable(Area::Quarantine, "no data directory");
                return;
            };
            let mut seen: Option<Stamp> = None;
            let mut last = Instant::now();
            while !ctx.shutdown.load(Ordering::Acquire) {
                let stamp = Stamp {
                    root: mtime(&roots.scan.quarantine),
                    allow: mtime(&roots.scan.allow),
                    filed: self.filed.load(Ordering::Acquire),
                };
                if seen.as_ref() != Some(&stamp) || last.elapsed() >= FULL {
                    sweep(&roots, &rfc3339(SystemTime::now()));
                    ctx.publisher.publish(&area_items(&roots));
                    seen = Some(stamp);
                    last = Instant::now();
                }
                thread::sleep(POLL);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use calisto_core::Config;
    use calisto_proto::{Change, Message, Request, ScanKind};

    use super::*;
    use crate::Service;
    use crate::testutil::{TempDir, connect, read_message, send_at};

    fn roots(tmp: &TempDir) -> Roots {
        Roots {
            overrides: std::path::PathBuf::new(),
            installations: Vec::new(),
            journal: tmp.path().join("state/journal"),
            drift_state: tmp.path().join("state/drift.json"),
            scan: calisto_core::ScanRoots {
                home: tmp.path().join("home"),
                quarantine: tmp.path().join("data/calisto/quarantine"),
                allow: tmp.path().join("state/scan/allow.json"),
                paths: tmp.path().join("state/scan/paths.json"),
            },
            enabled: true,
        }
    }

    fn file_in(roots: &Roots, name: &str) -> calisto_core::qstore::Intake {
        let dir = roots.scan.home.join("Descargas");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(name);
        std::fs::write(&path, format!("virus {name}")).expect("write");
        let file = std::fs::File::open(&path).expect("open");
        calisto_core::qstore::intake(
            roots,
            &calisto_core::qstore::Found {
                file: &file,
                path: &path,
                shown: &path,
                signature: "Test.Sig",
                how: ScanKind::Arrival,
                held: None,
                engine: None,
            },
            "2026-12-25T10:00:00Z",
        )
    }

    #[test]
    fn the_area_lists_what_is_filed_and_hears_the_next_detection() {
        let tmp = TempDir::new("quarantine-area");
        let roots = roots(&tmp);
        file_in(&roots, "one.exe");
        let filed = Arc::new(AtomicU64::new(0));
        let service = Service::start(
            &tmp.path().join("s.sock"),
            vec![Box::new(QuarantineSource::with_roots(
                Arc::clone(&filed),
                roots.clone(),
            ))],
            &Config::default(),
            &tmp.path().join("state"),
        )
        .expect("service");
        let mut stream = connect(&service);
        send_at(
            &mut stream,
            calisto_proto::LATEST_VERSION,
            Request::Subscribe {
                areas: vec![Area::Quarantine],
                app: None,
            },
        );
        let mut reader = BufReader::new(stream);
        // A subscriber that arrives before the source's first publish gets the empty area first.
        let items = (0..4)
            .find_map(|_| match read_message(&mut reader) {
                Some(Message::Snapshot { items, .. }) if !items.is_empty() => Some(items),
                _ => None,
            })
            .expect("snapshot");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["key"], "q-000001");
        assert_eq!(items[0]["state"], "quarantined");
        assert_eq!(items[0]["name"], "one.exe");

        file_in(&roots, "two.exe");
        filed.fetch_add(1, Ordering::Release);
        let Some(Message::Changes { area, changes, .. }) = read_message(&mut reader) else {
            panic!("changes")
        };
        assert_eq!(area, Area::Quarantine);
        assert!(matches!(&changes[0], Change::Upsert { key, .. } if key == "q-000002"));
    }
}
