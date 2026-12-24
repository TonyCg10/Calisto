//! The `flatpak` area (protocol v2): one item per application, leftover override and the global override.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use calisto_core::{flatpak_item, is_valid_app_id, parse_keyfile};
use calisto_proto::{Area, FlatpakItem, bound_text};

use super::flatpak::{Layout, app_ids, read_capped};
use crate::{Context, Source, display_name};

const POLL: Duration = Duration::from_secs(15);
const TICK: Duration = Duration::from_millis(250);

fn read_text(path: &Path) -> Option<String> {
    read_capped(path)
}

/// Every installed application, then every leftover override, then `global`. An application present in
/// several installations is read from the first.
#[must_use]
pub fn collect_flatpak_items(installations: &[PathBuf], overrides: &Path) -> Vec<FlatpakItem> {
    let data_dirs: Vec<PathBuf> = installations
        .iter()
        .map(|inst| inst.join("exports/share"))
        .collect();
    let global_text = read_text(&overrides.join("global"));
    let global = global_text.as_deref().map(parse_keyfile);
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
            let Some(metadata) = read_text(&metadata_path).map(|text| parse_keyfile(&text)) else {
                continue;
            };
            let own_text = read_text(&overrides.join(&id));
            let own = own_text.as_deref().map(parse_keyfile);
            let mut item = flatpak_item(
                &id,
                Some(&metadata),
                global.as_ref(),
                own.as_ref(),
                own_text.as_deref(),
            );
            if let Some(name) = display_name(&data_dirs, &id) {
                item.app.name = bound_text(&name);
            }
            items.push(item);
        }
    }
    for id in app_ids(overrides) {
        if installed.contains(&id) || id == "global" || !is_valid_app_id(&id) {
            continue;
        }
        if let Some(text) = read_text(&overrides.join(&id)) {
            let own = parse_keyfile(&text);
            items.push(flatpak_item(&id, None, None, Some(&own), Some(&text)));
        }
    }
    let global_item = flatpak_item(
        "global",
        None,
        None,
        global.as_ref(),
        global_text.as_deref(),
    );
    items.push(global_item);
    items
}

/// One read of the user's installations and overrides, for the command line.
#[must_use]
pub fn collect_flatpak_once() -> Vec<FlatpakItem> {
    let layout = Layout::discover();
    collect_flatpak_items(&layout.installations, &layout.overrides)
}

pub struct FlatpakAppsSource;

impl Source for FlatpakAppsSource {
    fn area(&self) -> Area {
        Area::Flatpak
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx))
    }
}

fn run(ctx: &Context) {
    let layout = Layout::discover();
    let publish = || {
        let items = collect_flatpak_items(&layout.installations, &layout.overrides);
        ctx.publisher.publish(&items);
        let detail = layout.installations.is_empty().then_some("no_flatpak");
        ctx.publisher.detail(Area::Flatpak, detail);
    };
    publish();
    let mut stamps = layout.stamps();
    let mut next_poll = Instant::now() + POLL;
    while !ctx.shutdown.load(Ordering::Acquire) {
        thread::sleep(TICK);
        if Instant::now() < next_poll {
            continue;
        }
        next_poll = Instant::now() + POLL;
        let now = layout.stamps();
        if now != stamps {
            stamps = now;
            publish();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(path, text).expect("write");
    }

    #[test]
    fn items_cover_apps_leftovers_and_global() {
        let tmp = TempDir::new("flatpak-apps");
        let inst = tmp.path().join("inst");
        let overrides = tmp.path().join("overrides");
        write(
            &inst.join("app/com.example.Chat/current/active/metadata"),
            "[Application]\nruntime=org.gnome.Platform/x86_64/50\n[Context]\nsockets=x11;\n",
        );
        write(
            &overrides.join("com.example.Chat"),
            "[Context]\nfilesystems=home;\n",
        );
        write(
            &overrides.join("com.example.Gone"),
            "[Context]\ndevices=all;\n",
        );
        let items = collect_flatpak_items(&[inst], &overrides);
        let keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
        assert_eq!(keys, ["com.example.Chat", "com.example.Gone", "global"]);
        assert!(items[0].installed && items[0].has_override);
        assert!(!items[1].installed && items[1].raw.is_some());
        assert!(!items[2].has_override);
    }
}
