//! Builds the `flatpak` area item (protocol v2) from an application's metadata and override layers.

use std::collections::BTreeMap;

use calisto_proto::{
    Bus, BusEntry, BusPolicy, ContextEntry, EntryMode, EnvEntry, FlatpakItem, MAX_FLATPAK_LIST,
    MAX_RAW_BYTES, Origin, Permission, bound_text,
};

use crate::flatpak::{
    EffectivePermission, KeyFile, effective, flatpak_app, is_broad, split_list, without_mode,
};

const PERMISSIONS: [Permission; 6] = [
    Permission::Shared,
    Permission::Sockets,
    Permission::Devices,
    Permission::Features,
    Permission::Filesystems,
    Permission::Persistent,
];
/// Bus, the override section and the permission name `effective` uses for it.
const BUSES: [(Bus, &str, &str); 2] = [
    (Bus::Session, "Session Bus Policy", "session_bus"),
    (Bus::System, "System Bus Policy", "system_bus"),
];
const ORIGINS: [Origin; 3] = [Origin::App, Origin::Global, Origin::User];

/// What one layer boundary leaves of a context entry: `None` = off, `Some(mode)` = on.
type EntryStage = BTreeMap<(Permission, String), Option<EntryMode>>;
type BusStage = BTreeMap<(usize, String), String>;

struct Seen {
    positive: bool,
    declared: bool,
    last: Origin,
}

fn parse_mode(entry: &str) -> Option<EntryMode> {
    [
        (":ro", EntryMode::Ro),
        (":rw", EntryMode::Rw),
        (":create", EntryMode::Create),
    ]
    .into_iter()
    .find_map(|(suffix, mode)| entry.ends_with(suffix).then_some(mode))
}

fn policy_from(text: &str) -> Option<BusPolicy> {
    match text {
        "talk" => Some(BusPolicy::Talk),
        "own" => Some(BusPolicy::Own),
        "see" => Some(BusPolicy::See),
        "none" => Some(BusPolicy::None),
        _ => None,
    }
}

fn policy_text(policy: BusPolicy) -> &'static str {
    match policy {
        BusPolicy::Talk => "talk",
        BusPolicy::Own => "own",
        BusPolicy::See => "see",
        BusPolicy::None | BusPolicy::Default => "none",
    }
}

fn entry_stage(effective: &[EffectivePermission]) -> EntryStage {
    let mut stage = EntryStage::new();
    for permission in PERMISSIONS {
        let Some(found) = effective.iter().find(|p| p.permission == permission.key()) else {
            continue;
        };
        for value in &found.value {
            stage.insert(
                (permission, without_mode(value).to_owned()),
                parse_mode(value),
            );
        }
    }
    stage
}

fn bus_stage(effective: &[EffectivePermission]) -> BusStage {
    let mut stage = BusStage::new();
    for (index, (_, _, permission)) in BUSES.iter().enumerate() {
        let Some(found) = effective.iter().find(|p| p.permission == *permission) else {
            continue;
        };
        for value in &found.value {
            if let Some((name, policy)) = value.split_once('=') {
                stage.insert((index, name.to_owned()), policy.to_owned());
            }
        }
    }
    stage
}

/// The last layer after which the state differs from the state before it; `None` if no layer
/// changed it from `none`.
fn last_change<T: PartialEq>(states: [T; 3], none: T) -> Option<Origin> {
    let mut previous = none;
    let mut origin = None;
    for (state, layer) in states.into_iter().zip(ORIGINS) {
        if state != previous {
            origin = Some(layer);
            previous = state;
        }
    }
    origin
}

fn context_entries(
    installed: bool,
    layers: &[(Origin, Option<&KeyFile>)],
    stages: &[EntryStage; 3],
) -> Vec<ContextEntry> {
    let mut seen: BTreeMap<(Permission, String), Seen> = BTreeMap::new();
    for (origin, file) in layers {
        let Some(file) = file else { continue };
        for permission in PERMISSIONS {
            for token in split_list(file.get("Context", permission.key())) {
                let negated = token.starts_with('!');
                let base = without_mode(token.strip_prefix('!').unwrap_or(&token));
                let entry = seen.entry((permission, base.to_owned())).or_insert(Seen {
                    positive: false,
                    declared: false,
                    last: *origin,
                });
                entry.last = *origin;
                if !negated {
                    entry.positive = true;
                    entry.declared |= *origin == Origin::App;
                }
            }
        }
    }
    seen.into_iter()
        .filter(|(_, seen)| !installed || seen.positive)
        .take(MAX_FLATPAK_LIST)
        .map(|((permission, base), seen)| {
            let per_stage = stages
                .each_ref()
                .map(|stage| stage.get(&(permission, base.clone())).copied());
            let final_state = per_stage[2];
            let on = final_state.is_some();
            let mode = per_stage.iter().rev().find_map(|state| *state).flatten();
            let origin = last_change(per_stage, None).unwrap_or(seen.last);
            let shown = match mode {
                Some(mode) => format!("{base}:{}", crate::flatpak_edit::mode_str(mode)),
                None => base.clone(),
            };
            ContextEntry {
                permission,
                entry: bound_text(&base),
                mode,
                on,
                declared: seen.declared,
                origin,
                broad: on && is_broad(permission.key(), &[shown]),
            }
        })
        .collect()
}

fn bus_entries(layers: &[(Origin, Option<&KeyFile>)], stages: &[BusStage; 3]) -> Vec<BusEntry> {
    let mut seen: BTreeMap<(usize, String), Origin> = BTreeMap::new();
    for (origin, file) in layers {
        let Some(file) = file else { continue };
        for (index, (_, section, _)) in BUSES.iter().enumerate() {
            for name in file.section(section).into_iter().flat_map(BTreeMap::keys) {
                seen.insert((index, name.clone()), *origin);
            }
        }
    }
    seen.into_iter()
        .filter_map(|((index, name), last)| {
            let per_stage = stages
                .each_ref()
                .map(|stage| stage.get(&(index, name.clone())).map(String::as_str));
            let policy = policy_from(per_stage[2].unwrap_or("none"))?;
            let bus = BUSES[index].0;
            let origin = last_change(per_stage, None).unwrap_or(last);
            let on = policy != BusPolicy::None;
            let broad = on
                && bus == Bus::Session
                && is_broad("session_bus", &[format!("{name}={}", policy_text(policy))]);
            Some(BusEntry {
                bus,
                name: bound_text(&name),
                policy,
                origin,
                broad,
            })
        })
        .take(MAX_FLATPAK_LIST)
        .collect()
}

fn env_entries(layers: &[(Origin, Option<&KeyFile>)]) -> Vec<EnvEntry> {
    let mut vars: BTreeMap<&str, (&str, Origin)> = BTreeMap::new();
    for (origin, file) in layers {
        let Some(section) = file.and_then(|file| file.section("Environment")) else {
            continue;
        };
        for (name, value) in section {
            vars.insert(name.as_str(), (value.as_str(), *origin));
        }
    }
    vars.into_iter()
        .take(MAX_FLATPAK_LIST)
        .map(|(name, (value, origin))| EnvEntry {
            name: bound_text(name),
            value: bound_text(value),
            origin,
        })
        .collect()
}

/// Cut at a character boundary so the text stays valid UTF-8.
fn cut_raw(raw: &str) -> (String, bool) {
    if raw.len() <= MAX_RAW_BYTES {
        return (raw.to_owned(), false);
    }
    let mut end = MAX_RAW_BYTES;
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    (raw[..end].to_owned(), true)
}

/// The item for an application (`metadata` is `Some` when it is installed), a leftover override
/// (`metadata` is `None`, the override is `own`) or `global` (the global override passed as `own`).
/// An item that is not installed lists only the entries of `own`.
#[must_use]
pub fn flatpak_item(
    id: &str,
    metadata: Option<&KeyFile>,
    global: Option<&KeyFile>,
    own: Option<&KeyFile>,
    raw: Option<&str>,
) -> FlatpakItem {
    let installed = metadata.is_some();
    let global = if installed { global } else { None };
    let empty = KeyFile::default();
    let base = metadata.unwrap_or(&empty);
    let layers = [
        (Origin::App, metadata),
        (Origin::Global, global),
        (Origin::User, own),
    ];
    let merged = [
        effective(base, None, None),
        effective(base, global, None),
        effective(base, global, own),
    ];
    let context = context_entries(
        installed,
        &layers,
        &merged.each_ref().map(|e| entry_stage(e)),
    );
    let bus = bus_entries(&layers, &merged.each_ref().map(|e| bus_stage(e)));
    let (raw, raw_truncated) = match raw.filter(|_| own.is_some()).map(cut_raw) {
        Some((text, truncated)) => (Some(text), truncated),
        None => (None, false),
    };
    FlatpakItem {
        key: id.to_owned(),
        app: flatpak_app(id, None),
        installed,
        version: None,
        runtime: metadata
            .and_then(|file| file.get("Application", "runtime"))
            .map(bound_text),
        has_override: own.is_some(),
        context,
        bus,
        env: env_entries(&layers),
        raw,
        raw_truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flatpak::parse_keyfile;

    fn kf(text: &str) -> KeyFile {
        parse_keyfile(text)
    }

    fn find<'a>(item: &'a FlatpakItem, permission: Permission, entry: &str) -> &'a ContextEntry {
        item.context
            .iter()
            .find(|e| e.permission == permission && e.entry == entry)
            .unwrap_or_else(|| panic!("{permission:?} {entry} in {:?}", item.context))
    }

    const METADATA: &str = "[Application]\nname=com.example.Chat\nruntime=org.gnome.Platform/x86_64/47\n\n[Context]\nsockets=wayland;x11;\ndevices=dri;\nfilesystems=xdg-download:ro;\n\n[Session Bus Policy]\norg.a.B=talk\norg.c.D=own\n\n[Environment]\nFOO=1\nONLY=app\n";
    const GLOBAL: &str =
        "[Context]\nsockets=!x11;\n\n[Session Bus Policy]\norg.c.D=see\n\n[Environment]\nFOO=2\n";
    const OWN: &str = "[Context]\ndevices=all;\nfilesystems=!xdg-download;home:rw;\nsockets=!pulseaudio;\n\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\norg.a.B=none\n\n[Environment]\nFOO=3\nMINE=yes\n";

    fn installed() -> FlatpakItem {
        flatpak_item(
            "com.example.Chat",
            Some(&kf(METADATA)),
            Some(&kf(GLOBAL)),
            Some(&kf(OWN)),
            Some(OWN),
        )
    }

    #[test]
    fn the_identity_fields_come_from_the_layers() {
        let item = installed();
        assert_eq!(item.key, "com.example.Chat");
        assert_eq!(item.app.id, "com.example.Chat");
        assert!(item.installed);
        assert!(item.has_override);
        assert_eq!(item.version, None);
        assert_eq!(
            item.runtime.as_deref(),
            Some("org.gnome.Platform/x86_64/47")
        );
        assert_eq!(item.raw.as_deref(), Some(OWN));
        assert!(!item.raw_truncated);
        let bare = flatpak_item(
            "com.example.Chat",
            Some(&kf("[Context]\n")),
            None,
            None,
            Some("x"),
        );
        assert_eq!(bare.runtime, None);
        assert!(!bare.has_override);
        assert_eq!(bare.raw, None);
    }

    #[test]
    fn origins_follow_the_last_layer_that_changed_the_state() {
        let item = installed();
        let wayland = find(&item, Permission::Sockets, "wayland");
        assert!(wayland.on && wayland.declared && !wayland.broad);
        assert_eq!(wayland.origin, Origin::App);
        let x11 = find(&item, Permission::Sockets, "x11");
        assert!(!x11.on && x11.declared && !x11.broad);
        assert_eq!(x11.origin, Origin::Global);
        let dri = find(&item, Permission::Devices, "dri");
        assert!(dri.on && dri.declared);
        assert_eq!(dri.origin, Origin::App);
    }

    #[test]
    fn a_declared_entry_the_user_removed_is_off_by_the_user() {
        let item = installed();
        let download = find(&item, Permission::Filesystems, "xdg-download");
        assert!(!download.on && download.declared && !download.broad);
        assert_eq!(download.origin, Origin::User);
        assert_eq!(download.mode, Some(EntryMode::Ro));
    }

    #[test]
    fn a_broad_grant_of_the_user_is_marked() {
        let item = installed();
        let all = find(&item, Permission::Devices, "all");
        assert!(all.on && all.broad && !all.declared);
        assert_eq!(all.origin, Origin::User);
        let home = find(&item, Permission::Filesystems, "home");
        assert!(home.on && home.broad);
        assert_eq!(home.mode, Some(EntryMode::Rw));
    }

    #[test]
    fn a_negation_with_nothing_below_is_not_listed_for_an_installed_app() {
        let item = installed();
        assert!(
            !item
                .context
                .iter()
                .any(|e| e.permission == Permission::Sockets && e.entry == "pulseaudio")
        );
    }

    #[test]
    fn entries_are_ordered_by_permission_then_name() {
        let item = installed();
        let order: Vec<(Permission, &str)> = item
            .context
            .iter()
            .map(|e| (e.permission, e.entry.as_str()))
            .collect();
        assert_eq!(
            order,
            vec![
                (Permission::Sockets, "wayland"),
                (Permission::Sockets, "x11"),
                (Permission::Devices, "all"),
                (Permission::Devices, "dri"),
                (Permission::Filesystems, "home"),
                (Permission::Filesystems, "xdg-download"),
            ]
        );
    }

    #[test]
    fn a_mode_the_user_changes_moves_the_origin_to_the_user() {
        let item = flatpak_item(
            "com.example.Chat",
            Some(&kf("[Context]\nfilesystems=home:ro;\n")),
            None,
            Some(&kf("[Context]\nfilesystems=home:rw;\n")),
            None,
        );
        let home = find(&item, Permission::Filesystems, "home");
        assert!(home.on && home.declared);
        assert_eq!(home.mode, Some(EntryMode::Rw));
        assert_eq!(home.origin, Origin::User);
    }

    #[test]
    fn bus_policies_merge_by_name_with_the_last_layer_as_origin() {
        let item = installed();
        let got: Vec<(Bus, &str, BusPolicy, Origin, bool)> = item
            .bus
            .iter()
            .map(|b| (b.bus, b.name.as_str(), b.policy, b.origin, b.broad))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    Bus::Session,
                    "org.a.B",
                    BusPolicy::None,
                    Origin::User,
                    false
                ),
                (
                    Bus::Session,
                    "org.c.D",
                    BusPolicy::See,
                    Origin::Global,
                    false
                ),
                (
                    Bus::Session,
                    "org.freedesktop.Flatpak",
                    BusPolicy::Talk,
                    Origin::User,
                    true
                ),
            ]
        );
    }

    #[test]
    fn the_system_bus_is_listed_after_the_session_bus_and_is_never_broad() {
        let own = kf(
            "[System Bus Policy]\norg.freedesktop.Flatpak=talk\n[Session Bus Policy]\norg.z.Z=see\n",
        );
        let item = flatpak_item(
            "com.example.Chat",
            Some(&kf("[Context]\n")),
            None,
            Some(&own),
            None,
        );
        assert_eq!(item.bus.len(), 2);
        assert_eq!(item.bus[0].bus, Bus::Session);
        assert_eq!(item.bus[1].bus, Bus::System);
        assert!(!item.bus[1].broad);
    }

    #[test]
    fn variables_take_the_last_layer_and_sort_by_name() {
        let item = installed();
        let got: Vec<(&str, &str, Origin)> = item
            .env
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str(), e.origin))
            .collect();
        assert_eq!(
            got,
            vec![
                ("FOO", "3", Origin::User),
                ("MINE", "yes", Origin::User),
                ("ONLY", "app", Origin::App),
            ]
        );
    }

    #[test]
    fn a_leftover_lists_only_its_own_entries_and_keeps_negations() {
        let own = kf("[Context]\nsockets=!x11;wayland;\n[Environment]\nA=1\n");
        let item = flatpak_item(
            "com.example.Gone",
            None,
            Some(&kf(GLOBAL)),
            Some(&own),
            Some("raw text"),
        );
        assert!(!item.installed);
        assert!(item.has_override);
        assert_eq!(item.runtime, None);
        assert_eq!(item.raw.as_deref(), Some("raw text"));
        let x11 = find(&item, Permission::Sockets, "x11");
        assert!(!x11.on && !x11.declared && !x11.broad);
        assert_eq!(x11.origin, Origin::User);
        let wayland = find(&item, Permission::Sockets, "wayland");
        assert!(wayland.on);
        assert_eq!(wayland.origin, Origin::User);
        assert_eq!(item.context.len(), 2);
        assert!(item.bus.is_empty());
        assert_eq!(item.env.len(), 1);
    }

    #[test]
    fn global_is_a_leftover_shaped_item_with_the_global_file_as_own() {
        let global = kf(GLOBAL);
        let item = flatpak_item("global", None, None, Some(&global), Some(GLOBAL));
        assert!(!item.installed);
        assert_eq!(item.key, "global");
        assert!(!find(&item, Permission::Sockets, "x11").on);
        assert_eq!(item.bus[0].name, "org.c.D");
        assert_eq!(item.env[0].name, "FOO");
    }

    #[test]
    fn raw_is_cut_at_a_character_boundary_at_8_kib() {
        let own = kf("[Context]\nsockets=x11;\n");
        let text = "é".repeat(9 * 1024 / 2);
        let item = flatpak_item(
            "com.example.Chat",
            Some(&kf("")),
            None,
            Some(&own),
            Some(&text),
        );
        let raw = item.raw.unwrap();
        assert!(item.raw_truncated);
        assert_eq!(raw.len(), MAX_RAW_BYTES);
        let odd = format!("a{}", "é".repeat(9 * 1024 / 2));
        let item = flatpak_item(
            "com.example.Chat",
            Some(&kf("")),
            None,
            Some(&own),
            Some(&odd),
        );
        assert_eq!(item.raw.unwrap().len(), MAX_RAW_BYTES - 1);
        let exact = "a".repeat(MAX_RAW_BYTES);
        let item = flatpak_item(
            "com.example.Chat",
            Some(&kf("")),
            None,
            Some(&own),
            Some(&exact),
        );
        assert!(!item.raw_truncated);
    }

    #[test]
    fn raw_without_an_override_is_ignored() {
        let item = flatpak_item("com.example.Chat", Some(&kf("")), None, None, Some("stray"));
        assert_eq!(item.raw, None);
        assert!(!item.raw_truncated);
    }

    #[test]
    fn the_lists_stop_at_256() {
        use std::fmt::Write;
        let mut text = String::from("[Context]\nfilesystems=");
        for n in 0..300 {
            let _ = write!(text, "/p{n:03};");
        }
        text.push_str("\n[Session Bus Policy]\n");
        for n in 0..300 {
            let _ = writeln!(text, "org.n{n:03}.X=talk");
        }
        text.push_str("[Environment]\n");
        for n in 0..300 {
            let _ = writeln!(text, "V{n:03}=1");
        }
        let own = kf(&text);
        let item = flatpak_item("com.example.Gone", None, None, Some(&own), None);
        assert_eq!(item.context.len(), 256);
        assert_eq!(item.bus.len(), 256);
        assert_eq!(item.env.len(), 256);
        assert_eq!(item.context[0].entry, "/p000");
    }
}
