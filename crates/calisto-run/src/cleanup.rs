//! What a launch leaves behind and removes on every exit path: runtime directories, the proxy, the context.

use std::any::Any;
use std::fs;
use std::path::PathBuf;
use std::process::Child;
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process_group};

/// Dropped when the launch ends, refused or not. Fields drop in order: the proxy stops, then the context
/// closes, then the directories go.
#[derive(Default)]
pub struct Cleanup {
    pub proxy: Option<Child>,
    pub context: Option<Box<dyn Any>>,
    pub dirs: Vec<PathBuf>,
}

impl Cleanup {
    fn stop_proxy(&mut self) {
        let Some(mut child) = self.proxy.take() else {
            return;
        };
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        // The proxy and its bwrap run in their own group, whose id is the child's pid.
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
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        self.stop_proxy();
        self.context = None;
        for dir in &self.dirs {
            let _ = fs::remove_dir_all(dir);
        }
    }
}
