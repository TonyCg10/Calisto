//! Executable cache: tgid to path from the task iterator, used only while the inode matches the event's.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::loader::Kernel;

const MIN_GAP: Duration = Duration::from_secs(1);
pub const PERIODIC: Duration = Duration::from_secs(30);
/// Entries kept from one run; a machine with more tasks than this is not one this service is for.
const MAX_ENTRIES: usize = 65_536;

#[derive(Default)]
pub struct ExeCache {
    by_tgid: HashMap<u32, (u64, String)>,
    last_run: Option<Instant>,
}

impl ExeCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lookup(&self, tgid: u32, ino: u64) -> Option<&str> {
        self.by_tgid
            .get(&tgid)
            .filter(|(known, _)| *known == ino)
            .map(|(_, path)| path.as_str())
    }

    /// The last path read for a task, whatever its inode (for display only).
    #[must_use]
    pub fn path_of(&self, tgid: u32) -> Option<&str> {
        self.by_tgid.get(&tgid).map(|(_, path)| path.as_str())
    }

    fn can_run(&self, now: Instant) -> bool {
        self.last_run
            .is_none_or(|at| now.saturating_duration_since(at) >= MIN_GAP)
    }

    /// Runs the iterator when `PERIODIC` has passed since the last run.
    pub fn refresh_if_due(&mut self, kernel: &mut dyn Kernel, now: Instant) {
        if self
            .last_run
            .is_none_or(|at| now.saturating_duration_since(at) >= PERIODIC)
        {
            self.run(kernel, now);
        }
    }

    fn run(&mut self, kernel: &mut dyn Kernel, now: Instant) {
        self.last_run = Some(now);
        if let Ok(tasks) = kernel.tasks() {
            self.by_tgid = tasks
                .into_iter()
                .take(MAX_ENTRIES)
                .map(|t| (t.tgid, (t.exe_ino, strip_deleted(t.path))))
                .collect();
        }
    }

    /// The executable of an event: the cached path when its inode matches (one refresh on a miss, at
    /// most once a second), else the event's own walked path with `exact` false.
    pub fn resolve(
        &mut self,
        kernel: &mut dyn Kernel,
        tgid: u32,
        ino: u64,
        walked: Option<String>,
        now: Instant,
    ) -> Option<(String, bool)> {
        if self.lookup(tgid, ino).is_none() && self.can_run(now) {
            self.run(kernel, now);
        }
        match self.lookup(tgid, ino) {
            Some(path) => Some((path.to_owned(), true)),
            None => walked.map(|path| (path, false)),
        }
    }
}

/// `bpf_d_path` marks a replaced binary; the identity is the path without it.
fn strip_deleted(path: String) -> String {
    match path.strip_suffix(" (deleted)") {
        Some(clean) => clean.to_owned(),
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use calisto_core::net::TaskRecord;

    use super::*;
    use crate::loader::FakeKernel;

    fn task(tgid: u32, ino: u64, path: &str) -> TaskRecord {
        TaskRecord {
            tgid,
            exe_ino: ino,
            path: path.to_owned(),
        }
    }

    #[test]
    fn a_matching_inode_gives_the_exact_path() {
        let mut kernel = FakeKernel::default();
        kernel.task_list = vec![task(7, 100, "/usr/bin/curl")];
        let mut cache = ExeCache::new();
        let got = cache.resolve(&mut kernel, 7, 100, Some("/@/x".into()), Instant::now());
        assert_eq!(got, Some(("/usr/bin/curl".to_owned(), true)));
    }

    #[test]
    fn an_entry_with_another_inode_is_ignored() {
        let mut kernel = FakeKernel::default();
        kernel.task_list = vec![task(7, 100, "/usr/bin/curl")];
        let mut cache = ExeCache::new();
        let got = cache.resolve(
            &mut kernel,
            7,
            999,
            Some("/usr/bin/other".into()),
            Instant::now(),
        );
        assert_eq!(got, Some(("/usr/bin/other".to_owned(), false)));
    }

    #[test]
    fn a_miss_refreshes_at_most_once_a_second() {
        let mut kernel = FakeKernel::default();
        let mut cache = ExeCache::new();
        let start = Instant::now();
        assert_eq!(cache.resolve(&mut kernel, 1, 1, None, start), None);
        assert_eq!(kernel.task_runs, 1);
        assert_eq!(cache.resolve(&mut kernel, 2, 2, None, start), None);
        assert_eq!(kernel.task_runs, 1);
        cache.resolve(&mut kernel, 2, 2, None, start + Duration::from_millis(1100));
        assert_eq!(kernel.task_runs, 2);
    }
}
