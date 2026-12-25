//! Area `listeners`: bound TCP and UDP sockets from `/proc/net`, attributed to own processes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use calisto_core::{BoundSocket, listener_items, parse_tcp, parse_udp};
use calisto_proto::{AppKind, AppRef, Area, ListenerItem, bound_text};

use super::calistod::{Feed, Link, View};
use crate::{Context, Source, app_of_pid, default_data_dirs, display_name, fd_links, own_pids};

const EVERY: Duration = Duration::from_secs(10);
const SLICE: Duration = Duration::from_millis(250);
const MAX_TABLE_BYTES: u64 = 8 * 1024 * 1024;

fn read_table(path: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_TABLE_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Socket inode to the lowest own pid holding it, from `socket:[<inode>]` fd links.
#[must_use]
pub fn socket_owners(proc_root: &Path, uid: u32) -> BTreeMap<u64, u32> {
    let mut owners = BTreeMap::new();
    for pid in own_pids(proc_root, uid) {
        for link in fd_links(proc_root, pid) {
            let inode = link
                .strip_prefix("socket:[")
                .and_then(|rest| rest.strip_suffix(']'))
                .and_then(|text| text.parse::<u64>().ok());
            if let Some(inode) = inode {
                owners.entry(inode).or_insert(pid);
            }
        }
    }
    owners
}

/// Every listener of the four tables. Only the `uid`'s own processes are named.
#[must_use]
pub fn collect_listeners(proc_root: &Path, uid: u32) -> Vec<ListenerItem> {
    let mut sockets: Vec<BoundSocket> = Vec::new();
    for (name, v6) in [
        ("tcp", false),
        ("tcp6", true),
        ("udp", false),
        ("udp6", true),
    ] {
        let Some(text) = read_table(&proc_root.join("net").join(name)) else {
            continue;
        };
        sockets.extend(if name.starts_with("tcp") {
            parse_tcp(&text, v6)
        } else {
            parse_udp(&text, v6)
        });
    }
    let wanted: BTreeSet<u64> = sockets.iter().map(|socket| socket.inode).collect();
    let mut apps: BTreeMap<u32, AppRef> = BTreeMap::new();
    let mut owners = BTreeMap::new();
    for (inode, pid) in socket_owners(proc_root, uid) {
        if wanted.contains(&inode) {
            let app = apps
                .entry(pid)
                .or_insert_with(|| app_of_pid(proc_root, pid))
                .clone();
            owners.insert(inode, (pid, app));
        }
    }
    listener_items(&sockets, &owners)
}

/// One read of `/proc` as the current user, for the offline command line.
#[must_use]
pub fn collect_listeners_once() -> Vec<ListenerItem> {
    collect_listeners(Path::new("/proc"), rustix::process::getuid().as_raw())
}

/// Publishes calistod's listeners (full attribution) while it answers, else rescans `/proc/net`
/// every 10 s (own processes only).
#[derive(Default)]
pub struct ListenersSource {
    link: Option<Arc<Link>>,
}

impl ListenersSource {
    pub(crate) fn with_link(link: Arc<Link>) -> Self {
        ListenersSource { link: Some(link) }
    }
}

/// The names calistod could not know: display names come from desktop files of the home.
fn named(mut items: Vec<ListenerItem>) -> Vec<ListenerItem> {
    let dirs = default_data_dirs();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for item in &mut items {
        let Some(app) = item.app.as_mut() else {
            continue;
        };
        if matches!(app.kind, AppKind::Flatpak | AppKind::Desktop) {
            let name = names
                .entry(app.id.clone())
                .or_insert_with(|| display_name(&dirs, &app.id).unwrap_or_else(|| app.id.clone()));
            app.name = bound_text(name);
        }
    }
    items
}

impl Source for ListenersSource {
    fn area(&self) -> Area {
        Area::Listeners
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        let link = self.link;
        thread::spawn(move || {
            let uid = rustix::process::getuid().as_raw();
            let mut generation = u64::MAX;
            let mut own_at: Option<Instant> = None;
            // `None` until the first publish, then whether the last one was calistod's.
            let mut full: Option<bool> = None;
            while !ctx.shutdown.load(Ordering::Acquire) {
                let view = link.as_ref().map(|link| link.wait(generation, SLICE));
                if let Some(View {
                    generation: seen,
                    listeners: Feed::Ready(items),
                    ..
                }) = &view
                {
                    if full != Some(true) {
                        ctx.publisher.detail(Area::Listeners, None);
                    }
                    if full != Some(true) || *seen != generation {
                        ctx.publisher.publish(&named(items.clone()));
                    }
                    full = Some(true);
                    generation = *seen;
                    own_at = None;
                } else {
                    if let Some(view) = &view {
                        generation = view.generation;
                    }
                    if full != Some(false) {
                        ctx.publisher.detail(Area::Listeners, Some("own_only"));
                        full = Some(false);
                        own_at = None;
                    }
                    if own_at.is_none_or(|at| at.elapsed() >= EVERY) {
                        own_at = Some(Instant::now());
                        ctx.publisher
                            .publish(&collect_listeners(Path::new("/proc"), uid));
                    }
                }
                if link.is_none() {
                    thread::sleep(SLICE);
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};

    use calisto_proto::{AppKind, Attribution, Exposure};

    use super::*;
    use crate::testutil::TempDir;

    fn line(slot: u32, address: &str, inode: u32) -> String {
        format!(
            "  {slot}: {address} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000 100 0 0 10 0\n"
        )
    }

    #[test]
    fn own_sockets_get_their_application_and_others_stay_null() {
        let tmp = TempDir::new("listeners");
        let root = tmp.path();
        fs::create_dir_all(root.join("net")).unwrap();
        let table = format!(
            "header\n{}{}",
            line(0, "00000000:6978", 100),
            line(1, "0100007F:0277", 200)
        );
        fs::write(root.join("net/tcp"), table).unwrap();
        let process = root.join("10");
        fs::create_dir_all(process.join("fd")).unwrap();
        symlink("socket:[100]", process.join("fd/3")).unwrap();
        symlink("/dev/null", process.join("fd/4")).unwrap();
        fs::write(
            process.join("cgroup"),
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.example.Games-4211.scope\n",
        )
        .unwrap();
        symlink("/app/bin/games", process.join("exe")).unwrap();
        let uid = fs::metadata(root).unwrap().uid();

        let items = collect_listeners(root, uid);
        assert_eq!(items.len(), 2);
        let own = items.iter().find(|i| i.port == 27000).unwrap();
        assert_eq!(own.key, "tcp:0.0.0.0:27000");
        assert_eq!(own.exposure, Exposure::Any);
        assert_eq!(own.pid, Some(10));
        let app = own.app.as_ref().unwrap();
        assert_eq!(
            (app.kind, app.id.as_str()),
            (AppKind::Flatpak, "com.example.Games")
        );
        assert_eq!(own.attribution, Attribution::OwnOnly);
        let other = items.iter().find(|i| i.port == 631).unwrap();
        assert_eq!(other.exposure, Exposure::Loopback);
        assert!(other.app.is_none() && other.pid.is_none());
        assert_eq!(other.attribution, Attribution::OwnOnly);
    }

    #[test]
    fn socket_owners_parse_only_socket_links() {
        let tmp = TempDir::new("owners");
        let fds = tmp.path().join("5/fd");
        fs::create_dir_all(&fds).unwrap();
        symlink("socket:[42]", fds.join("1")).unwrap();
        symlink("socket:[x]", fds.join("2")).unwrap();
        symlink("pipe:[43]", fds.join("3")).unwrap();
        let uid = fs::metadata(tmp.path()).unwrap().uid();
        assert_eq!(socket_owners(tmp.path(), uid), BTreeMap::from([(42, 5)]));
    }
}
