//! What a launch leaves behind and removes on every exit path: runtime directories, the X server, the proxy,
//! the context.

use std::any::Any;
use std::fs;
use std::path::PathBuf;
use std::process::Child;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};

/// Dropped when the launch ends, refused or not. In order: the X server and the proxy stop, then the context
/// closes, then the directories go.
#[derive(Default)]
pub struct Cleanup {
    pub x_server: Option<Child>,
    pub proxy: Option<Child>,
    pub context: Option<Box<dyn Any>>,
    pub dirs: Vec<PathBuf>,
}

/// Ends a helper's bwrap and what runs in it, waiting for it at most 2 s before killing it.
pub fn stop(mut child: Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    // The helper and its bwrap run in their own group, whose id is the child's pid.
    if let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(pid, Signal::TERM);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for child in [self.x_server.take(), self.proxy.take()]
            .into_iter()
            .flatten()
        {
            stop(child);
        }
        self.context = None;
        for dir in &self.dirs {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
