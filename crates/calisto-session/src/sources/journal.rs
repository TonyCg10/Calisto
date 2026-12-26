//! The `journal` area (protocol v2): one item per recorded change, re-read when the directory changes.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use calisto_core::{Roots, ScanRoots, list_journal};
use calisto_proto::Area;

use crate::{Context, Source};

const POLL: Duration = Duration::from_secs(2);

pub struct JournalSource;

impl Source for JournalSource {
    fn area(&self) -> Area {
        Area::Journal
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx))
    }
}

/// `list_journal` reads only the journal directory; the other roots are not touched.
fn journal_roots(state_dir: &Path) -> Roots {
    Roots {
        overrides: PathBuf::default(),
        installations: Vec::new(),
        journal: state_dir.join("journal"),
        drift_state: state_dir.join("drift.json"),
        scan: ScanRoots::default(),
        enabled: true,
    }
}

fn stamp(dir: &Path) -> Option<SystemTime> {
    std::fs::metadata(dir).and_then(|m| m.modified()).ok()
}

fn run(ctx: &Context) {
    let roots = journal_roots(&ctx.state_dir);
    let publish = || ctx.publisher.publish(&list_journal(&roots));
    publish();
    let mut seen = stamp(&roots.journal);
    while !ctx.shutdown.load(Ordering::Acquire) {
        thread::sleep(POLL);
        let now = stamp(&roots.journal);
        if now != seen {
            seen = now;
            publish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_point_into_the_state_directory() {
        let roots = journal_roots(Path::new("/s"));
        assert_eq!(roots.journal, Path::new("/s/journal"));
    }
}
