//! inotify on the watched folders: arrivals settle for 2 s, partial names wait for their rename, roots that stop being real folders are dropped.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use calisto_core::scan::is_partial;
use calisto_proto::WatchKind;
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

use super::places::{KeepOut, MAX_DEPTH, is_store_tree, valid_watch};

/// Watches the session holds at most (spec 5.1); past it, files wait for the daily pass.
pub const MAX_WATCHES: usize = 8192;
/// A file is an arrival this long after its last event.
pub const SETTLE: Duration = Duration::from_secs(2);
/// Files waiting to settle; a burst past this is dropped (the daily pass finds them).
const MAX_PENDING: usize = 16_384;
/// Files taken from a folder that appears inside a watched one.
const MAX_NEW_DIR_FILES: usize = 4096;
const CACHE_TAG: &str = "CACHEDIR.TAG";
const MAX_REFUSED: usize = 1024;

/// What the area reports about one root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootStatus {
    pub path: PathBuf,
    pub kind: WatchKind,
    pub exists: bool,
}

struct Root {
    path: PathBuf,
    kind: WatchKind,
    exists: bool,
}

pub struct Watcher {
    fd: OwnedFd,
    home: PathBuf,
    /// The quarantine: no root may hold it and no watch goes into it.
    quarantine: PathBuf,
    keep_out: KeepOut,
    roots: Vec<Root>,
    dirs: HashMap<i32, PathBuf>,
    wds: HashMap<PathBuf, i32>,
    pending: HashMap<PathBuf, Instant>,
    cap: usize,
    settle: Duration,
    /// Folders that did not get a watch because of `cap`.
    refused: HashSet<PathBuf>,
    lost_events: bool,
    /// Files that did not wait because `MAX_PENDING` were waiting already.
    dropped: u64,
}

fn flags() -> WatchFlags {
    WatchFlags::CLOSE_WRITE
        | WatchFlags::MOVED_TO
        | WatchFlags::CREATE
        | WatchFlags::DELETE_SELF
        | WatchFlags::MOVE_SELF
        | WatchFlags::ONLYDIR
        | WatchFlags::DONT_FOLLOW
}

impl Watcher {
    /// # Errors
    /// The inotify instance cannot be made (the per-user instance limit).
    pub fn new(
        home: &Path,
        quarantine: &Path,
        cap: usize,
        settle: Duration,
    ) -> io::Result<Watcher> {
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?;
        Ok(Watcher {
            fd,
            home: home.to_owned(),
            quarantine: quarantine.to_owned(),
            keep_out: KeepOut::new(quarantine),
            roots: Vec::new(),
            dirs: HashMap::new(),
            wds: HashMap::new(),
            pending: HashMap::new(),
            cap,
            settle,
            refused: HashSet::new(),
            lost_events: false,
            dropped: 0,
        })
    }

    /// Replaces the roots: a root no longer listed loses its watches, a new one gets them.
    pub fn set_roots(&mut self, wanted: &[(PathBuf, WatchKind)]) {
        let gone: Vec<PathBuf> = self
            .roots
            .iter()
            .filter(|r| !wanted.iter().any(|(p, _)| *p == r.path))
            .map(|r| r.path.clone())
            .collect();
        for path in gone {
            self.drop_under(&path);
            self.roots.retain(|r| r.path != path);
        }
        for (path, kind) in wanted {
            if let Some(root) = self.roots.iter_mut().find(|r| r.path == *path) {
                root.kind = *kind;
            } else {
                self.roots.push(Root {
                    path: path.clone(),
                    kind: *kind,
                    exists: false,
                });
            }
        }
        self.refresh();
    }

    /// Checks every root again: one that is no longer a real folder under the home (deleted,
    /// replaced by a symlink) loses its watches and is reported absent; one that came back gets watches.
    pub fn refresh(&mut self) {
        let paths: Vec<PathBuf> = self.roots.iter().map(|r| r.path.clone()).collect();
        for path in paths {
            let valid = valid_watch(&path, &self.home, &self.quarantine);
            if !valid {
                self.drop_under(&path);
            } else if !self.wds.contains_key(&path) {
                // A recreated folder is a new inode; whatever was watched below is stale.
                self.drop_under(&path);
                self.add_tree(&path, None);
            }
            let exists = valid && self.wds.contains_key(&path);
            if let Some(root) = self.roots.iter_mut().find(|r| r.path == path) {
                root.exists = exists;
            }
        }
    }

    #[must_use]
    pub fn roots(&self) -> Vec<RootStatus> {
        self.roots
            .iter()
            .map(|r| RootStatus {
                path: r.path.clone(),
                kind: r.kind,
                exists: r.exists,
            })
            .collect()
    }

    #[must_use]
    pub fn watch_count(&self) -> usize {
        self.dirs.len()
    }

    /// Folders left without a watch because the cap was reached.
    #[must_use]
    pub fn refused(&self) -> usize {
        self.refused.len()
    }

    /// Arrivals dropped because too many files were waiting to settle, since the start.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Whether the kernel dropped events (its queue overflowed) since the last call.
    pub fn take_lost_events(&mut self) -> bool {
        std::mem::take(&mut self.lost_events)
    }

    /// Reads the pending events and returns the files whose last event is older than the settle time.
    pub fn poll(&mut self, now: Instant) -> Vec<PathBuf> {
        self.read_events(now);
        let settle = self.settle;
        let mut ready: Vec<PathBuf> = self
            .pending
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(**at) >= settle)
            .map(|(path, _)| path.clone())
            .collect();
        ready.sort();
        for path in &ready {
            self.pending.remove(path);
        }
        ready
    }

    fn read_events(&mut self, now: Instant) {
        let mut buf = [MaybeUninit::<u8>::uninit(); 16 * 1024];
        let mut seen: Vec<(i32, ReadFlags, Option<Vec<u8>>)> = Vec::new();
        {
            let mut reader = inotify::Reader::new(&self.fd, &mut buf);
            // A pass over the queue is bounded: the rest waits for the next poll.
            for _ in 0..4096 {
                // `AGAIN`: the queue is empty.
                let Ok(event) = reader.next() else { break };
                seen.push((
                    event.wd(),
                    event.events(),
                    event.file_name().map(|n| n.to_bytes().to_vec()),
                ));
            }
        }
        let mut stale = false;
        for (wd, events, name) in seen {
            if events.contains(ReadFlags::QUEUE_OVERFLOW) {
                self.lost_events = true;
                continue;
            }
            let Some(dir) = self.dirs.get(&wd).cloned() else {
                continue;
            };
            if events.contains(ReadFlags::IGNORED) {
                self.forget(wd);
                stale = true;
                continue;
            }
            if events.intersects(ReadFlags::DELETE_SELF | ReadFlags::MOVE_SELF) {
                // A folder that moved keeps its watch and would report paths it no longer has.
                self.unwatch(wd);
                stale = true;
                continue;
            }
            let Some(name) = name else { continue };
            let path = dir.join(OsStr::from_bytes(&name));
            if events.contains(ReadFlags::ISDIR) {
                if events.intersects(ReadFlags::CREATE | ReadFlags::MOVED_TO) {
                    self.add_tree(&path, Some(now));
                }
            } else if events.intersects(ReadFlags::CLOSE_WRITE | ReadFlags::MOVED_TO) {
                self.note(path, now);
            }
        }
        if stale {
            self.refresh();
        }
    }

    fn note(&mut self, path: PathBuf, now: Instant) {
        if path.file_name().is_some_and(is_partial) {
            return;
        }
        if self.pending.len() >= MAX_PENDING && !self.pending.contains_key(&path) {
            self.dropped += 1;
            return;
        }
        self.pending.insert(path, now);
    }

    /// Watches `top` and every folder below it. With `queue_at`, the files already inside become
    /// arrivals too: they were written before the watch existed.
    fn add_tree(&mut self, top: &Path, queue_at: Option<Instant>) {
        let mut stack = vec![(top.to_path_buf(), 0_usize)];
        let mut queued = 0;
        while let Some((dir, depth)) = stack.pop() {
            if self.wds.contains_key(&dir) || self.keep_out.covers(&dir) || is_store_tree(&dir) {
                continue;
            }
            if self.dirs.len() >= self.cap {
                if self.refused.len() < MAX_REFUSED {
                    self.refused.insert(dir);
                }
                continue;
            }
            let Ok(wd) = inotify::add_watch(&self.fd, &dir, flags()) else {
                continue;
            };
            // A folder renamed under a watched one keeps its inode, so the kernel hands back its wd:
            // the name it had is stale.
            if let Some(old) = self.dirs.insert(wd, dir.clone()) {
                self.wds.remove(&old);
            }
            self.wds.insert(dir.clone(), wd);
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            let entries: Vec<_> = read.filter_map(Result::ok).take(100_000).collect();
            if entries.iter().any(|e| e.file_name() == CACHE_TAG) {
                self.unwatch(wd);
                continue;
            }
            for entry in entries {
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() && depth < MAX_DEPTH {
                    stack.push((entry.path(), depth + 1));
                } else if kind.is_file()
                    && let Some(at) = queue_at
                    && queued < MAX_NEW_DIR_FILES
                    && !is_partial(&entry.file_name())
                {
                    queued += 1;
                    self.note(entry.path(), at);
                }
            }
        }
    }

    /// Removes the watches of `root` and everything below it, and the files waiting under it.
    fn drop_under(&mut self, root: &Path) {
        let under: Vec<i32> = self
            .dirs
            .iter()
            .filter(|(_, dir)| dir.starts_with(root))
            .map(|(wd, _)| *wd)
            .collect();
        for wd in under {
            self.unwatch(wd);
        }
        self.pending.retain(|path, _| !path.starts_with(root));
        self.refused.retain(|path| !path.starts_with(root));
    }

    /// The kernel already ended this watch.
    fn forget(&mut self, wd: i32) {
        if let Some(dir) = self.dirs.remove(&wd) {
            self.wds.remove(&dir);
        }
    }

    fn unwatch(&mut self, wd: i32) {
        let _ = inotify::remove_watch(&self.fd, wd);
        self.forget(wd);
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;
    use crate::testutil::TempDir;

    const FAST: Duration = Duration::from_millis(60);

    #[allow(clippy::struct_field_names)]
    struct Home {
        tmp: TempDir,
        home: PathBuf,
        downloads: PathBuf,
    }

    fn home() -> Home {
        let tmp = TempDir::new("watch");
        let home = tmp.path().join("home");
        let downloads = home.join("Downloads");
        fs::create_dir_all(&downloads).expect("downloads");
        Home {
            tmp,
            home,
            downloads,
        }
    }

    fn watcher(h: &Home, cap: usize, settle: Duration) -> Watcher {
        let mut w = Watcher::new(
            &h.home,
            &h.home.join(".local/share/calisto/quarantine"),
            cap,
            settle,
        )
        .expect("inotify");
        w.set_roots(&[(h.downloads.clone(), WatchKind::Default)]);
        w
    }

    fn collect(w: &mut Watcher, within: Duration) -> Vec<PathBuf> {
        let until = Instant::now() + within;
        let mut out = Vec::new();
        while Instant::now() < until {
            out.extend(w.poll(Instant::now()));
            thread::sleep(Duration::from_millis(10));
        }
        out
    }

    #[test]
    fn a_part_file_then_its_rename_is_one_arrival_after_the_settle_time() {
        let h = home();
        let mut w = watcher(&h, MAX_WATCHES, SETTLE);
        let part = h.downloads.join("a.iso.part");
        fs::write(&part, b"x").expect("write");
        let renamed = h.downloads.join("a.iso");
        fs::rename(&part, &renamed).expect("rename");
        let started = Instant::now();
        assert!(
            collect(&mut w, Duration::from_millis(1200)).is_empty(),
            "not before 2 s"
        );
        let arrivals = collect(&mut w, Duration::from_millis(1500));
        assert_eq!(arrivals, [renamed]);
        assert!(started.elapsed() >= SETTLE);
        assert!(collect(&mut w, FAST * 3).is_empty(), "once");
    }

    #[test]
    fn a_file_still_being_written_restarts_its_wait() {
        let h = home();
        let mut w = watcher(&h, MAX_WATCHES, Duration::from_millis(300));
        let file = h.downloads.join("b.bin");
        for _ in 0..4 {
            fs::write(&file, b"more").expect("write");
            assert!(collect(&mut w, Duration::from_millis(150)).is_empty());
        }
        assert_eq!(collect(&mut w, Duration::from_millis(600)), [file]);
    }

    #[test]
    fn a_new_folder_is_watched_and_its_files_queued() {
        let h = home();
        let mut w = watcher(&h, MAX_WATCHES, FAST);
        let sub = h.downloads.join("pkg/inner");
        fs::create_dir_all(&sub).expect("dirs");
        fs::write(h.downloads.join("pkg/early"), b"x").expect("early");
        let _ = collect(&mut w, Duration::from_millis(300));
        fs::write(sub.join("late"), b"x").expect("late");
        let got = collect(&mut w, Duration::from_millis(400));
        assert!(got.contains(&sub.join("late")), "{got:?}");
        assert!(w.watch_count() >= 3);
    }

    #[test]
    fn the_watch_past_the_cap_is_reported() {
        let h = home();
        for n in 0..4 {
            fs::create_dir_all(h.downloads.join(format!("d{n}"))).expect("dir");
        }
        let w = watcher(&h, 3, FAST);
        assert_eq!(w.watch_count(), 3);
        assert_eq!(w.refused(), 2, "the root and two folders fit; two did not");
    }

    #[test]
    fn a_symlinked_watch_is_refused() {
        let h = home();
        let elsewhere = h.tmp.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).expect("dir");
        let mut w = watcher(&h, MAX_WATCHES, FAST);
        assert!(w.roots()[0].exists);

        // Deleted, then recreated as a link: nothing is followed.
        fs::remove_dir_all(&h.downloads).expect("rm");
        std::os::unix::fs::symlink(&elsewhere, &h.downloads).expect("link");
        let _ = collect(&mut w, Duration::from_millis(200));
        w.refresh();
        assert!(!w.roots()[0].exists);
        assert_eq!(w.watch_count(), 0);
        fs::write(elsewhere.join("secret"), b"x").expect("write");
        assert!(collect(&mut w, Duration::from_millis(300)).is_empty());

        // Back to a real folder: watched again.
        fs::remove_file(&h.downloads).expect("rm link");
        fs::create_dir_all(&h.downloads).expect("dir");
        w.refresh();
        assert!(w.roots()[0].exists);
        let file = h.downloads.join("fresh");
        fs::write(&file, b"x").expect("write");
        assert_eq!(collect(&mut w, Duration::from_millis(400)), [file]);
    }

    #[test]
    fn a_root_that_is_a_link_at_the_start_is_not_watched() {
        let h = home();
        fs::remove_dir_all(&h.downloads).expect("rm");
        let elsewhere = h.tmp.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).expect("dir");
        std::os::unix::fs::symlink(&elsewhere, &h.downloads).expect("link");
        let w = watcher(&h, MAX_WATCHES, FAST);
        assert!(!w.roots()[0].exists);
        assert_eq!(w.watch_count(), 0);
    }

    #[test]
    fn a_moved_subfolder_stops_reporting_under_its_old_name() {
        let h = home();
        let sub = h.downloads.join("sub");
        fs::create_dir_all(&sub).expect("dir");
        let mut w = watcher(&h, MAX_WATCHES, FAST);
        let away = h.tmp.path().join("away");
        fs::rename(&sub, &away).expect("move out");
        let _ = collect(&mut w, Duration::from_millis(200));
        fs::write(away.join("f"), b"x").expect("write");
        assert!(collect(&mut w, Duration::from_millis(300)).is_empty());
    }

    #[test]
    fn a_renamed_folder_leaves_no_stale_name_behind() {
        let h = home();
        let sub = h.downloads.join("sub");
        fs::create_dir_all(sub.join("inner")).expect("dirs");
        let mut w = watcher(&h, MAX_WATCHES, FAST);
        fs::rename(&sub, h.downloads.join("sub2")).expect("rename");
        let _ = collect(&mut w, Duration::from_millis(200));
        assert!(!w.wds.contains_key(&sub), "{:?}", w.wds.keys());
        assert!(!w.wds.contains_key(&sub.join("inner")));
        // A new folder under the old name is watched again.
        fs::create_dir_all(&sub).expect("again");
        let _ = collect(&mut w, Duration::from_millis(200));
        let file = sub.join("fresh");
        fs::write(&file, b"x").expect("write");
        assert!(collect(&mut w, Duration::from_millis(400)).contains(&file));
    }

    #[test]
    fn the_quarantine_is_never_watched() {
        let h = home();
        let q = h.home.join(".local/share/calisto/quarantine");
        fs::create_dir_all(q.join("q-000001")).expect("quarantine");
        let share = h.home.join(".local/share");
        let mut w = Watcher::new(&h.home, &q, MAX_WATCHES, FAST).expect("inotify");
        w.set_roots(&[
            (share.clone(), WatchKind::Added),
            (h.downloads.clone(), WatchKind::Default),
        ]);
        assert!(!w.roots()[0].exists, "a root holding the quarantine");
        assert!(w.wds.keys().all(|dir| !dir.starts_with(&share)));
        // A quarantine folder moved under a watched one is not watched either.
        let inside = h.downloads.join("calisto");
        let w2_q = inside.join("quarantine");
        let mut w2 = Watcher::new(&h.home, &w2_q, MAX_WATCHES, FAST).expect("inotify");
        w2.set_roots(&[(h.downloads.clone(), WatchKind::Default)]);
        fs::create_dir_all(w2_q.join("q-000002")).expect("made later");
        let _ = collect(&mut w2, Duration::from_millis(200));
        fs::write(w2_q.join("q-000002/data"), b"x").expect("data");
        assert!(collect(&mut w2, Duration::from_millis(300)).is_empty());
        assert!(w2.wds.keys().all(|dir| !dir.starts_with(&w2_q)));
    }

    #[test]
    fn arrivals_past_the_waiting_cap_are_counted() {
        let h = home();
        let mut w = watcher(&h, MAX_WATCHES, Duration::from_secs(60));
        let now = Instant::now();
        for n in 0..MAX_PENDING + 3 {
            w.note(h.downloads.join(format!("f{n}")), now);
        }
        w.note(h.downloads.join("f0"), now);
        w.note(h.downloads.join("x.part"), now);
        assert_eq!(w.dropped(), 3);
    }

    #[test]
    fn dropped_roots_lose_their_watches() {
        let h = home();
        let mut w = watcher(&h, MAX_WATCHES, FAST);
        assert_eq!(w.watch_count(), 1);
        w.set_roots(&[]);
        assert_eq!(w.watch_count(), 0);
        assert!(w.roots().is_empty());
    }
}
