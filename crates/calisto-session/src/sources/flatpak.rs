//! The `permissions` area: Flatpak metadata and overrides plus the portal store, one source.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use calisto_core::{
    KeyFile, effective, flatpak_app, flatpak_items, is_valid_app_id, orphan_item, parse_keyfile,
};
use calisto_proto::{Area, PermissionItem, bound_text};

use super::portal::{collect_portal, watch_changes};
use crate::log::warn;
use crate::{Context, Source, display_name};

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_DIR_ENTRIES: usize = 4096;
const POLL: Duration = Duration::from_secs(15);
const COALESCE: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_millis(250);

/// One text file, capped; a non-regular file, a read error or a file over the cap is skipped.
fn read_capped(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        warn(&format!("{} is over 256 KiB; skipped", path.display()));
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_keyfile(path: &Path) -> Option<KeyFile> {
    read_capped(path).map(|text| parse_keyfile(&text))
}

/// Names of the entries of `dir` that are valid application ids.
fn app_ids(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .take(MAX_DIR_ENTRIES)
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| {
            let valid = is_valid_app_id(name);
            if !valid {
                warn(&format!("skipped {name:?} in {}", dir.display()));
            }
            valid
        })
        .collect()
}

/// Items for every installed application and every orphan override. An application present in
/// several installations is read from the first.
#[must_use]
pub fn collect_flatpak(installations: &[PathBuf], overrides: &Path) -> Vec<PermissionItem> {
    let data_dirs: Vec<PathBuf> = installations
        .iter()
        .map(|inst| inst.join("exports/share"))
        .collect();
    let global = read_keyfile(&overrides.join("global"));
    let mut installed = BTreeSet::new();
    let mut items = Vec::new();
    for installation in installations {
        for id in app_ids(&installation.join("app")) {
            if !installed.insert(id.clone()) {
                continue;
            }
            let metadata_path = installation
                .join("app")
                .join(&id)
                .join("current/active/metadata");
            let Some(metadata) = read_keyfile(&metadata_path) else {
                continue;
            };
            let app_override = read_keyfile(&overrides.join(&id));
            let name = display_name(&data_dirs, &id);
            let app = flatpak_app(&id, name.as_deref());
            let permissions = effective(&metadata, global.as_ref(), app_override.as_ref());
            items.extend(flatpak_items(&app, &permissions));
        }
    }
    for id in app_ids(overrides) {
        if installed.contains(&id) {
            continue;
        }
        if let Some(file) = read_keyfile(&overrides.join(&id)) {
            items.push(orphan_item(&id, &file));
        }
    }
    items
}

struct Layout {
    installations: Vec<PathBuf>,
    overrides: PathBuf,
}

impl Layout {
    fn discover() -> Layout {
        let user = crate::xdg_dir("XDG_DATA_HOME", ".local/share").map(|dir| dir.join("flatpak"));
        let mut installations = vec![PathBuf::from("/var/lib/flatpak")];
        installations.extend(user.iter().cloned());
        installations.retain(|dir| dir.is_dir());
        Layout {
            installations,
            overrides: user.map(|dir| dir.join("overrides")).unwrap_or_default(),
        }
    }

    /// Modification times of what changes when an application or an override does.
    fn stamps(&self) -> Vec<(PathBuf, Option<SystemTime>)> {
        let mut dirs = vec![self.overrides.clone()];
        for installation in &self.installations {
            let apps = installation.join("app");
            dirs.extend(app_ids(&apps).into_iter().map(|id| apps.join(id)));
            dirs.push(apps);
        }
        dirs.into_iter()
            .map(|dir| {
                let stamp = std::fs::metadata(&dir).and_then(|m| m.modified()).ok();
                (dir, stamp)
            })
            .collect()
    }
}

/// Publishes the `permissions` area from both halves in one snapshot.
pub struct PermissionsSource;

impl Source for PermissionsSource {
    fn area(&self) -> Area {
        Area::Permissions
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx))
    }
}

/// One read of Flatpak metadata and the portal store, for the offline command line.
///
/// # Errors
/// No Flatpak installation and no session bus.
pub fn collect_permissions_once() -> Result<Vec<PermissionItem>, super::SourceError> {
    let layout = Layout::discover();
    let connection = zbus::blocking::Connection::session().ok();
    if layout.installations.is_empty() && connection.is_none() {
        return Err(super::SourceError(
            "no Flatpak installation and no session bus".to_owned(),
        ));
    }
    let installed_ids: BTreeSet<String> = layout
        .installations
        .iter()
        .flat_map(|inst| app_ids(&inst.join("app")))
        .collect();
    let mut items = collect_flatpak(&layout.installations, &layout.overrides);
    if let Some(connection) = &connection {
        if let Ok(portal) = collect_portal(connection, &|id| installed_ids.contains(id)) {
            items.extend(name_portal_apps(portal, &layout));
        }
    }
    Ok(items)
}

fn run(ctx: &Context) {
    let layout = Layout::discover();
    let connection = zbus::blocking::Connection::session().ok();
    if layout.installations.is_empty() && connection.is_none() {
        ctx.publisher.unavailable(
            Area::Permissions,
            "no Flatpak installation and no session bus",
        );
        return;
    }
    let (wake, woken) = mpsc::channel();
    if let Some(connection) = &connection {
        watch_changes(connection, wake.clone());
    }
    let mut portal_ok = connection.is_some();
    let collect = |portal_ok: &mut bool| {
        let installed_ids: BTreeSet<String> = layout
            .installations
            .iter()
            .flat_map(|inst| app_ids(&inst.join("app")))
            .collect();
        let mut items = collect_flatpak(&layout.installations, &layout.overrides);
        if let Some(connection) = &connection {
            match collect_portal(connection, &|id| installed_ids.contains(id)) {
                Ok(portal) => {
                    *portal_ok = true;
                    items.extend(name_portal_apps(portal, &layout));
                }
                Err(error) => {
                    if *portal_ok {
                        warn(&error.to_string());
                    }
                    *portal_ok = false;
                }
            }
        }
        let detail = if layout.installations.is_empty() {
            Some("no_flatpak")
        } else if !*portal_ok {
            Some("no_portal_store")
        } else {
            None
        };
        ctx.publisher.publish(&items);
        ctx.publisher.detail(Area::Permissions, detail);
    };
    collect(&mut portal_ok);
    let mut last_run = Instant::now();
    let mut next_poll = last_run + POLL;
    let mut stamps = layout.stamps();
    let mut dirty = false;
    while !ctx.shutdown.load(std::sync::atomic::Ordering::Acquire) {
        match woken.recv_timeout(TICK) {
            Ok(()) => dirty = true,
            Err(RecvTimeoutError::Timeout) => {}
            // `wake` lives in this frame, so the channel cannot close.
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if Instant::now() >= next_poll {
            next_poll = Instant::now() + POLL;
            let now = layout.stamps();
            if now != stamps {
                stamps = now;
                dirty = true;
            }
        }
        if dirty && last_run.elapsed() >= COALESCE {
            while woken.try_recv().is_ok() {}
            dirty = false;
            collect(&mut portal_ok);
            last_run = Instant::now();
        }
    }
}

/// Portal items name an application by its id; give installed ones their desktop name.
fn name_portal_apps(mut items: Vec<PermissionItem>, layout: &Layout) -> Vec<PermissionItem> {
    let data_dirs: Vec<PathBuf> = layout
        .installations
        .iter()
        .map(|inst| inst.join("exports/share"))
        .collect();
    for item in &mut items {
        if let Some(name) = display_name(&data_dirs, &item.app.id) {
            item.app.name = bound_text(&name);
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use calisto_proto::SetBy;

    fn write(path: &Path, text: &[u8]) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("write");
    }

    fn install(root: &Path, id: &str, metadata: &[u8]) {
        write(
            &root.join(format!("app/{id}/current/active/metadata")),
            metadata,
        );
    }

    #[test]
    fn items_come_from_metadata_and_overrides() {
        let tmp = TempDir::new("flatpak");
        let root = tmp.path().join("inst");
        let overrides = tmp.path().join("overrides");
        install(
            &root,
            "com.example.Chat",
            b"[Context]\ndevices=all;\nsockets=wayland;\n",
        );
        write(
            &root.join("exports/share/applications/com.example.Chat.desktop"),
            b"[Desktop Entry]\nName=Chat\n",
        );
        write(
            &overrides.join("com.example.Chat"),
            b"[Context]\nsockets=x11;\n",
        );
        write(
            &overrides.join("com.example.Gone"),
            b"[Context]\nfilesystems=home;\n",
        );
        let items = collect_flatpak(&[root], &overrides);
        let devices = items
            .iter()
            .find(|i| i.key == "flatpak:com.example.Chat:devices")
            .expect("devices");
        assert!(devices.broad && devices.installed);
        assert_eq!(devices.app.name, "Chat");
        assert_eq!(devices.set_by, SetBy::App);
        let sockets = items
            .iter()
            .find(|i| i.key == "flatpak:com.example.Chat:sockets")
            .expect("sockets");
        assert_eq!(sockets.set_by, SetBy::User);
        let orphan = items
            .iter()
            .find(|i| i.key == "flatpak:com.example.Gone:override")
            .expect("orphan");
        assert!(!orphan.installed && orphan.broad);
    }

    #[test]
    fn a_directory_named_dot_dot_is_skipped() {
        let tmp = TempDir::new("flatpak");
        let root = tmp.path().join("inst");
        install(&root, "..evil.app", b"[Context]\ndevices=all;\n");
        install(&root, "com.example.Ok", b"[Context]\ndevices=dri;\n");
        install(&root, "a b.c", b"[Context]\ndevices=all;\n");
        let items = collect_flatpak(&[root], &tmp.path().join("none"));
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].app.id, "com.example.Ok");
    }

    #[test]
    fn a_metadata_file_over_the_cap_is_skipped() {
        let tmp = TempDir::new("flatpak");
        let root = tmp.path().join("inst");
        let mut big = b"[Context]\ndevices=all;\n".to_vec();
        big.resize(300 * 1024, b'#');
        install(&root, "com.example.Big", &big);
        let items = collect_flatpak(&[root], &tmp.path().join("none"));
        assert!(items.is_empty());
    }

    #[test]
    fn invalid_utf8_in_a_file_is_read_lossily() {
        let tmp = TempDir::new("flatpak");
        let path = tmp.path().join("metadata");
        write(&path, b"[Context]\nsockets=x11;\xff;wayland\n");
        let file = read_keyfile(&path).expect("read");
        assert!(
            file.get("Context", "sockets")
                .is_some_and(|v| v.contains("wayland"))
        );
    }

    #[test]
    fn a_fifo_is_not_read() {
        let tmp = TempDir::new("flatpak");
        assert!(read_capped(tmp.path()).is_none());
    }
}
