//! Follows the broker's tap: the latest list and state of every area, re-tapping when dropped.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use calisto_proto::{Area, AreaState};
use serde_json::Value;

use crate::Publisher;
use crate::broker::TapMessage;
use crate::log::warn;

pub(crate) struct Follower {
    publisher: Publisher,
    tap: Receiver<TapMessage>,
    pub(crate) states: BTreeMap<Area, (AreaState, Vec<Value>)>,
}

impl Follower {
    pub(crate) fn new(publisher: &Publisher) -> Self {
        Follower {
            tap: publisher.tap(),
            publisher: publisher.clone(),
            states: BTreeMap::new(),
        }
    }

    /// Waits up to `wait` for a message, takes every other one already queued, and returns the
    /// areas that changed. A dropped tap is replaced, which replays the current state.
    pub(crate) fn poll(&mut self, wait: Duration) -> Vec<Area> {
        let mut changed = Vec::new();
        let mut record = |states: &mut BTreeMap<Area, (AreaState, Vec<Value>)>,
                          message: TapMessage| {
            let (area, state, items) = message;
            states.insert(area, (state, items));
            if !changed.contains(&area) {
                changed.push(area);
            }
        };
        match self.tap.recv_timeout(wait) {
            Ok(message) => record(&mut self.states, message),
            Err(RecvTimeoutError::Timeout) => return changed,
            Err(RecvTimeoutError::Disconnected) => {
                warn("tap closed; tapping again");
                std::thread::sleep(wait);
                self.tap = self.publisher.tap();
                return changed;
            }
        }
        while let Ok(message) = self.tap.try_recv() {
            record(&mut self.states, message);
        }
        changed
    }
}
