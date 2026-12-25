//! `/proc` readers: own pids, fd links and application identity of a pid.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use calisto_core::identify;
use calisto_proto::{AppKind, AppRef, bound_text};

use crate::desktop::{default_data_dirs, display_name};
use crate::pacman::package_owners;

const MAX_FD_LINKS: usize = 4096;
const MAX_PIDS: usize = 1 << 18;
const MAX_CGROUP_BYTES: u64 = 16 * 1024;
const OWNER_CACHE_LIMIT: usize = 4096;

/// Pids under `proc_root` whose directory belongs to `uid`, ascending.
#[must_use]
pub fn own_pids(proc_root: &Path, uid: u32) -> Vec<u32> {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .filter_map(Result::ok)
        .take(MAX_PIDS)
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
            (entry.metadata().ok()?.uid() == uid).then_some(pid)
        })
        .collect();
    pids.sort_unstable();
    pids
}

/// Targets of `<pid>/fd/*`, at most 4096; empty when the process is gone or not ours.
#[must_use]
pub fn fd_links(proc_root: &Path, pid: u32) -> Vec<String> {
    let Ok(entries) = fs::read_dir(proc_root.join(pid.to_string()).join("fd")) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .take(MAX_FD_LINKS)
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .map(|target| target.to_string_lossy().into_owned())
        .collect()
}

fn cgroup_of(dir: &Path) -> Option<String> {
    let mut bytes = Vec::new();
    File::open(dir.join("cgroup"))
        .ok()?
        .take(MAX_CGROUP_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let text = String::from_utf8_lossy(&bytes);
    // cgroup v2 has one line `0::<path>`.
    let line = text
        .lines()
        .find(|line| line.starts_with("0::"))
        .or_else(|| text.lines().next())?;
    line.rsplit_once(':').map(|(_, path)| path.to_owned())
}

fn exe_of(dir: &Path) -> Option<String> {
    let target = fs::read_link(dir.join("exe")).ok()?;
    let target = target.to_string_lossy();
    let target = target.strip_suffix(" (deleted)").unwrap_or(&target);
    (!target.is_empty()).then(|| target.to_owned())
}

type OwnerCache = HashMap<String, (Option<SystemTime>, Option<String>)>;

static OWNERS: Mutex<Option<OwnerCache>> = Mutex::new(None);

/// Owning package of an executable, cached by path and modification time.
pub(crate) fn cached_owner(path: &str) -> Option<String> {
    let mtime = fs::metadata(path).and_then(|m| m.modified()).ok();
    {
        let guard = OWNERS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((cached_mtime, owner)) = guard.as_ref().and_then(|cache| cache.get(path))
            && *cached_mtime == mtime
        {
            return owner.clone();
        }
    }
    // Not under the lock: pacman can take a while and two lookups of one path only repeat work.
    let owner = package_owners(&[path.to_owned()]).remove(path);
    let mut guard = OWNERS.lock().unwrap_or_else(PoisonError::into_inner);
    let cache = guard.get_or_insert_with(HashMap::new);
    if cache.len() >= OWNER_CACHE_LIMIT {
        cache.clear();
    }
    cache.insert(path.to_owned(), (mtime, owner.clone()));
    owner
}

/// Identity of the application a pid belongs to; `unknown` when `/proc/<pid>` is unreadable.
#[must_use]
pub fn app_of_pid(proc_root: &Path, pid: u32) -> AppRef {
    app_of_pid_with(proc_root, pid, &default_data_dirs(), &mut |exe| {
        cached_owner(exe)
    })
}

fn app_of_pid_with(
    proc_root: &Path,
    pid: u32,
    data_dirs: &[PathBuf],
    owner_of: &mut dyn FnMut(&str) -> Option<String>,
) -> AppRef {
    let dir = proc_root.join(pid.to_string());
    let cgroup = cgroup_of(&dir);
    let exe = exe_of(&dir);
    if cgroup.is_none() && exe.is_none() {
        return AppRef::unknown();
    }
    let identity = identify(cgroup.as_deref().unwrap_or(""), exe.as_deref());
    let name = match identity.kind {
        AppKind::Flatpak | AppKind::Desktop => {
            display_name(data_dirs, &identity.id).unwrap_or_else(|| identity.id.clone())
        }
        AppKind::Unit | AppKind::Profile => identity.id.clone(),
        AppKind::Exe => Path::new(&identity.id)
            .file_name()
            .map_or_else(|| identity.id.clone(), |n| n.to_string_lossy().into_owned()),
        AppKind::Unknown => String::new(),
    };
    let package = match (identity.kind, exe.as_deref()) {
        (AppKind::Exe, Some(exe)) => owner_of(exe),
        _ => None,
    };
    AppRef {
        kind: identity.kind,
        id: bound_text(&identity.id),
        name: bound_text(&name),
        exe: exe.as_deref().map(bound_text),
        unit: identity.unit.as_deref().map(bound_text),
        package,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::testutil::TempDir;

    fn fake_process(root: &Path, pid: u32, cgroup: &str, exe: &str) {
        let dir = root.join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cgroup"), format!("0::{cgroup}\n")).unwrap();
        symlink(exe, dir.join("exe")).unwrap();
    }

    #[test]
    fn app_of_pid_reads_a_fake_proc_tree() {
        let tmp = TempDir::new("proc");
        let proc_root = tmp.path().join("proc");
        let apps = tmp.path().join("share/applications");
        fs::create_dir_all(&apps).unwrap();
        fs::write(
            apps.join("com.example.Chat.desktop"),
            "[Desktop Entry]\nName=Chat\n",
        )
        .unwrap();
        let slice = "/user.slice/user-1000.slice/user@1000.service";
        fake_process(
            &proc_root,
            10,
            &format!("{slice}/app.slice/app-flatpak-com.example.Chat-4211.scope"),
            "/app/bin/chat",
        );
        fake_process(
            &proc_root,
            11,
            "/system.slice/sshd.service",
            "/usr/bin/sshd",
        );
        fake_process(
            &proc_root,
            12,
            &format!("{slice}/session-2.scope"),
            "/usr/bin/foo (deleted)",
        );
        let dirs = vec![tmp.path().join("share")];
        let mut owner = |exe: &str| (exe == "/usr/bin/foo").then(|| "foo-pkg".to_owned());

        let flatpak = app_of_pid_with(&proc_root, 10, &dirs, &mut owner);
        assert_eq!(flatpak.kind, AppKind::Flatpak);
        assert_eq!(flatpak.id, "com.example.Chat");
        assert_eq!(flatpak.name, "Chat");
        assert_eq!(flatpak.package, None);

        let service = app_of_pid_with(&proc_root, 11, &dirs, &mut owner);
        assert_eq!(service.kind, AppKind::Unit);
        assert_eq!(service.name, "sshd.service");
        assert_eq!(service.unit.as_deref(), Some("sshd.service"));

        let bare = app_of_pid_with(&proc_root, 12, &dirs, &mut owner);
        assert_eq!(bare.kind, AppKind::Exe);
        assert_eq!(bare.name, "foo");
        assert_eq!(bare.exe.as_deref(), Some("/usr/bin/foo"));
        assert_eq!(bare.package.as_deref(), Some("foo-pkg"));

        assert_eq!(
            app_of_pid_with(&proc_root, 99, &dirs, &mut owner),
            AppRef::unknown()
        );
    }

    #[test]
    fn own_pids_lists_numeric_directories_of_the_uid() {
        let tmp = TempDir::new("pids");
        for name in ["300", "20", "self", "7x"] {
            fs::create_dir_all(tmp.path().join(name)).unwrap();
        }
        let uid = fs::metadata(tmp.path()).unwrap().uid();
        assert_eq!(own_pids(tmp.path(), uid), vec![20, 300]);
        assert!(own_pids(tmp.path(), uid.wrapping_add(1)).is_empty());
        assert!(own_pids(&tmp.path().join("absent"), uid).is_empty());
    }

    #[test]
    fn fd_links_stop_at_4096() {
        let tmp = TempDir::new("fds");
        let fds = tmp.path().join("5/fd");
        fs::create_dir_all(&fds).unwrap();
        for n in 0..4100 {
            symlink(format!("socket:[{n}]"), fds.join(n.to_string())).unwrap();
        }
        let links = fd_links(tmp.path(), 5);
        assert_eq!(links.len(), 4096);
        assert!(links[0].starts_with("socket:["));
        assert!(fd_links(tmp.path(), 6).is_empty());
    }
}
