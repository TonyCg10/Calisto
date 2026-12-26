//! The `scans` area (protocol v7): the antivirus engine's state, the watched folders, the job in flight and the scan history.

use std::path::PathBuf;
use std::thread::{self, JoinHandle};

use calisto_core::Config;
use calisto_proto::{Area, Item, ScanEngineItem, ScanHistoryItem};
use serde::Serialize;

use crate::notify::{Bus, Notice};
use crate::scan::engine::{Engine, EngineSpec, SandboxLaunch};
use crate::scan::jobs::{
    CountOnly, Jobs, LateNotice, OnFound, ScanEnv, Settings, Snapshot, Worker,
};
use crate::scan::places::{Places, RealFs};
use crate::scan::quiet::DbusQuiet;
use crate::{Context, Source, copy};

/// The area holds two item shapes; this carries either to the publisher.
#[derive(Serialize)]
#[serde(untagged)]
enum ScanItem {
    Engine(ScanEngineItem),
    History(ScanHistoryItem),
}

impl Item for ScanItem {
    const AREA: Area = Area::Scans;

    fn key(&self) -> &str {
        match self {
            ScanItem::Engine(item) => &item.key,
            ScanItem::History(item) => &item.key,
        }
    }
}

fn items(snapshot: Snapshot) -> Vec<ScanItem> {
    std::iter::once(ScanItem::Engine(snapshot.engine))
        .chain(snapshot.history.into_iter().map(ScanItem::History))
        .collect()
}

/// The late notice, through the session's notification bus.
struct BusLate(Bus);

impl LateNotice for BusLate {
    fn late(&mut self, days: u64) {
        self.0.send(&Notice {
            urgent: false,
            summary: copy::late_summary(days),
            body: copy::LATE_BODY.to_owned(),
            app: None,
            area: None,
            keep: None,
        });
    }
}

type Build = Box<dyn FnOnce(&Context) -> Result<ScanEnv, String> + Send>;

pub struct ScansSource {
    jobs: Jobs,
    build: Build,
}

impl ScansSource {
    /// The real service: logind and `UPower` for the quiet conditions, the sandboxed `clamd`, the
    /// notification bus. Detections are only counted; `sources()` files them with `with_found`.
    #[must_use]
    pub fn system(config: &Config) -> ScansSource {
        ScansSource::with_found(Jobs::new(config.antivirus.enabled), Box::new(CountOnly))
    }

    /// Like `system`, with what happens to a detection.
    #[must_use]
    pub fn with_found(jobs: Jobs, found: Box<dyn OnFound>) -> ScansSource {
        ScansSource {
            jobs,
            build: Box::new(move |ctx| system_env(ctx, found)),
        }
    }

    /// For tests: an environment made by hand.
    #[must_use]
    pub fn with_env(jobs: Jobs, env: ScanEnv) -> ScansSource {
        ScansSource {
            jobs,
            build: Box::new(move |_| Ok(env)),
        }
    }
}

fn system_env(ctx: &Context, found: Box<dyn OnFound>) -> Result<ScanEnv, String> {
    let places = Places::from_env(&ctx.state_dir).ok_or("no home directory")?;
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or("no XDG_RUNTIME_DIR")?;
    let config = ctx.config.antivirus.clone();
    let spec = EngineSpec::new(&runtime.join("calisto/clamd"), config.max_file_mib);
    Ok(ScanEnv {
        fs: Box::new(RealFs {
            home: places.home.clone(),
        }),
        engine: Engine::new(spec, Box::new(SandboxLaunch)),
        quiet: Box::new(DbusQuiet::new()),
        late: Box::new(BusLate(Bus::new())),
        settings: Settings::default(),
        probe_version: true,
        config,
        places,
        found,
    })
}

impl Source for ScansSource {
    fn area(&self) -> Area {
        Area::Scans
    }

    fn scan_jobs(&self) -> Option<Jobs> {
        Some(self.jobs.clone())
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        let ScansSource { jobs, build } = *self;
        thread::spawn(move || match build(&ctx) {
            Ok(env) => Worker::new(env, jobs.clone()).run(&ctx.shutdown, |snapshot| {
                ctx.publisher.publish(&items(snapshot));
            }),
            Err(why) => {
                jobs.refuse_trees(true);
                ctx.publisher.unavailable(Area::Scans, &why);
            }
        })
    }
}
