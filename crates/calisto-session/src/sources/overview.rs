//! Area `overview`: counts folded from every other area, published at most once a second.

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::overview;
use calisto_core::profile::boxspec::{x11_programs, x11_ready};
use calisto_proto::Area;

use super::advisories::cache_time;
use crate::follow::Follower;
use crate::{Context, Source};
use std::sync::atomic::Ordering;

const POLL: Duration = Duration::from_millis(250);
const AT_MOST_EVERY: Duration = Duration::from_secs(1);

pub struct OverviewSource;

impl Source for OverviewSource {
    fn area(&self) -> Area {
        Area::Overview
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        // The notice thread follows the same tap; it ends with the shutdown flag.
        drop(crate::notify::spawn(&ctx));
        thread::spawn(move || run(&ctx))
    }
}

fn run(ctx: &Context) {
    let mut follower = Follower::new(&ctx.publisher);
    let mut last: Option<Instant> = None;
    let mut dirty = true;
    let flag = calisto_core::panic::flag_in(&ctx.state_dir);
    let mut panic = calisto_core::panic::present(&flag);
    let programs = x11_programs();
    let mut ready = x11_ready(&programs);
    while !ctx.shutdown.load(Ordering::Acquire) {
        let changed = follower.poll(POLL);
        dirty |= changed.iter().any(|area| *area != Area::Overview);
        // The flag is a file, not an area: no change message tells that it moved.
        let now = calisto_core::panic::present(&flag);
        dirty |= now != panic;
        panic = now;
        let now = x11_ready(&programs);
        dirty |= now != ready;
        ready = now;
        // `drift.last_day` ages without any area changing.
        dirty |= last.is_some_and(|at| at.elapsed() >= Duration::from_secs(60));
        if dirty && last.is_none_or(|at| at.elapsed() >= AT_MOST_EVERY) {
            dirty = false;
            last = Some(Instant::now());
            let as_of = cache_time(&ctx.state_dir);
            let mut item = overview(&follower.states, SystemTime::now(), as_of.as_deref());
            if let Some(Some(profiles)) = item.profiles.as_mut() {
                profiles.panic = panic;
                profiles.x11_ready = Some(ready);
            }
            ctx.publisher.publish(&[item]);
        }
    }
}
