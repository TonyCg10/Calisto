//! Flatpak key files: parse metadata and overrides, merge the layers, mark broad grants.

use std::collections::BTreeMap;

use calisto_proto::{AppKind, AppRef, PermSource, PermissionItem, SetBy, bound_list, bound_text};

const MAX_SECTIONS: usize = 64;
const MAX_KEYS: usize = 4096;
const MAX_LIST_ENTRIES: usize = 1024;

/// `[Context]` keys that hold `;`-separated lists; the permission name is the key.
const CONTEXT_LISTS: [&str; 6] = [
    "shared",
    "sockets",
    "devices",
    "features",
    "filesystems",
    "persistent",
];
/// Bus policies: permission name and the section that holds them.
const BUS_POLICIES: [(&str, &str); 2] = [
    ("session_bus", "Session Bus Policy"),
    ("system_bus", "System Bus Policy"),
];

/// Section -> key -> raw value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyFile {
    sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl KeyFile {
    #[must_use]
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.sections
            .get(section)
            .and_then(|keys| keys.get(key))
            .map(String::as_str)
    }

    #[must_use]
    pub fn section(&self, section: &str) -> Option<&BTreeMap<String, String>> {
        self.sections.get(section)
    }

    pub fn sections(&self) -> impl Iterator<Item = (&str, &BTreeMap<String, String>)> {
        self.sections
            .iter()
            .map(|(name, keys)| (name.as_str(), keys))
    }
}

/// Reads what it can: lines before any section, without `=`, or past the bounds are skipped.
#[must_use]
pub fn parse_keyfile(text: &str) -> KeyFile {
    let mut file = KeyFile::default();
    let mut current: Option<String> = None;
    let mut keys = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            if file.sections.len() >= MAX_SECTIONS && !file.sections.contains_key(name) {
                current = None;
            } else {
                file.sections.entry(name.to_owned()).or_default();
                current = Some(name.to_owned());
            }
        } else if let (Some(section), Some((key, value))) = (&current, line.split_once('=')) {
            if keys >= MAX_KEYS {
                break;
            }
            keys += 1;
            if let Some(map) = file.sections.get_mut(section) {
                map.insert(key.trim().to_owned(), value.trim().to_owned());
            }
        }
    }
    file
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePermission {
    pub permission: String,
    pub value: Vec<String>,
    pub set_by: SetBy,
}

pub(crate) fn split_list(raw: Option<&str>) -> Vec<String> {
    raw.map(|raw| {
        raw.split(';')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .take(MAX_LIST_ENTRIES)
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

/// `home:ro` -> `home`.
pub(crate) fn without_mode(entry: &str) -> &str {
    for suffix in [":ro", ":rw", ":create"] {
        if let Some(base) = entry.strip_suffix(suffix) {
            return base;
        }
    }
    entry
}

fn apply_list(value: &mut Vec<String>, layer: &[String]) {
    for entry in layer {
        if let Some(removed) = entry.strip_prefix('!') {
            let removed = without_mode(removed);
            value.retain(|have| without_mode(have) != removed);
        } else if !value.contains(entry) {
            value.push(entry.clone());
        }
    }
}

fn apply_bus(policies: &mut BTreeMap<String, String>, layer: Option<&BTreeMap<String, String>>) {
    for (name, policy) in layer.into_iter().flatten() {
        policies.insert(name.clone(), policy.clone());
    }
}

fn bus_entries(policies: &BTreeMap<String, String>) -> Vec<String> {
    policies
        .iter()
        .filter(|(_, policy)| policy.as_str() != "none")
        .map(|(name, policy)| format!("{name}={policy}"))
        .collect()
}

/// Metadata, then the global override, then the application's override. `set_by` is the last
/// layer that changed the value; a permission with no value left is left out.
#[must_use]
pub fn effective(
    metadata: &KeyFile,
    global: Option<&KeyFile>,
    app_override: Option<&KeyFile>,
) -> Vec<EffectivePermission> {
    let layers = [
        (Some(metadata), SetBy::App),
        (global, SetBy::Global),
        (app_override, SetBy::User),
    ];
    let mut out = Vec::new();
    for key in CONTEXT_LISTS {
        let mut value = Vec::new();
        let mut set_by = SetBy::App;
        for (layer, by) in layers {
            let Some(layer) = layer else { continue };
            let before = value.clone();
            apply_list(&mut value, &split_list(layer.get("Context", key)));
            if value != before {
                set_by = by;
            }
        }
        if !value.is_empty() {
            out.push(EffectivePermission {
                permission: key.to_owned(),
                value,
                set_by,
            });
        }
    }
    for (permission, section) in BUS_POLICIES {
        let mut policies = BTreeMap::new();
        let mut set_by = SetBy::App;
        for (layer, by) in layers {
            let Some(layer) = layer else { continue };
            let before = bus_entries(&policies);
            apply_bus(&mut policies, layer.section(section));
            if bus_entries(&policies) != before {
                set_by = by;
            }
        }
        let value = bus_entries(&policies);
        if !value.is_empty() {
            out.push(EffectivePermission {
                permission: permission.to_owned(),
                value,
                set_by,
            });
        }
    }
    out
}

/// The grants DESIGN.md section 6.4 calls broad.
#[must_use]
pub fn is_broad(permission: &str, value: &[String]) -> bool {
    match permission {
        "devices" => value.iter().any(|entry| entry == "all"),
        "filesystems" => value.iter().any(|entry| {
            matches!(
                without_mode(entry),
                "host" | "host-os" | "host-etc" | "home"
            )
        }),
        "sockets" => value
            .iter()
            .any(|entry| matches!(entry.as_str(), "x11" | "session-bus" | "system-bus")),
        "session_bus" => value.iter().any(|entry| {
            entry.split_once('=').is_some_and(|(name, policy)| {
                matches!(policy, "talk" | "own")
                    && (name == "org.freedesktop.Flatpak" || name.ends_with('*'))
            })
        }),
        _ => false,
    }
}

/// An application id as a directory name: `[A-Za-z0-9_.-]{1,255}`, a dot inside, none first.
#[must_use]
pub fn is_valid_app_id(id: &str) -> bool {
    (1..=255).contains(&id.len())
        && !id.starts_with('.')
        && id.contains('.')
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

pub(crate) fn last_segment(id: &str) -> &str {
    id.rsplit('.')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(id)
}

#[must_use]
pub fn flatpak_app(id: &str, name: Option<&str>) -> AppRef {
    AppRef {
        kind: AppKind::Flatpak,
        id: bound_text(id),
        name: bound_text(name.unwrap_or_else(|| last_segment(id))),
        exe: None,
        unit: None,
        package: None,
    }
}

fn bounded_values(value: Vec<String>) -> (Vec<String>, u32) {
    let (value, more) = bound_list(value);
    (value.iter().map(|entry| bound_text(entry)).collect(), more)
}

/// One item per permission the application ends up with.
#[must_use]
pub fn flatpak_items(app: &AppRef, permissions: &[EffectivePermission]) -> Vec<PermissionItem> {
    permissions
        .iter()
        .map(|permission| {
            let (value, value_more) = bounded_values(permission.value.clone());
            PermissionItem {
                key: format!("flatpak:{}:{}", app.id, permission.permission),
                app: app.clone(),
                source: PermSource::Flatpak,
                permission: permission.permission.clone(),
                value,
                value_more,
                set_by: permission.set_by,
                broad: is_broad(&permission.permission, &permission.value),
                installed: true,
            }
        })
        .collect()
}

/// An override file whose application is gone: one item that lists what it sets.
#[must_use]
pub fn orphan_item(id: &str, override_file: &KeyFile) -> PermissionItem {
    let mut names = Vec::new();
    let mut broad = false;
    for (section, keys) in override_file.sections() {
        for (key, raw) in keys {
            names.push(format!("{section}.{key}"));
            let permission = if section == "Context" {
                CONTEXT_LISTS.iter().find(|name| **name == key).copied()
            } else {
                BUS_POLICIES
                    .iter()
                    .find(|(_, bus)| *bus == section)
                    .map(|(name, _)| *name)
            };
            let Some(permission) = permission else {
                continue;
            };
            let values: Vec<String> = if section == "Context" {
                split_list(Some(raw))
                    .into_iter()
                    .filter(|entry| !entry.starts_with('!'))
                    .collect()
            } else {
                vec![format!("{key}={raw}")]
            };
            broad |= is_broad(permission, &values);
        }
    }
    let (value, value_more) = bounded_values(names);
    PermissionItem {
        key: format!("flatpak:{id}:override"),
        app: flatpak_app(id, None),
        source: PermSource::Flatpak,
        permission: "override".to_owned(),
        value,
        value_more,
        set_by: SetBy::User,
        broad,
        installed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kf(text: &str) -> KeyFile {
        parse_keyfile(text)
    }

    fn find<'a>(all: &'a [EffectivePermission], name: &str) -> &'a EffectivePermission {
        all.iter().find(|p| p.permission == name).expect(name)
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn an_override_adds_and_a_bang_removes() {
        let metadata = kf("[Context]\nfilesystems=xdg-download;\n");
        let over = kf("[Context]\nfilesystems=!xdg-download;/data\n");
        let all = effective(&metadata, None, Some(&over));
        let fs = find(&all, "filesystems");
        assert_eq!(fs.value, strings(&["/data"]));
        assert_eq!(fs.set_by, SetBy::User);
    }

    #[test]
    fn the_global_override_applies_before_the_application_one() {
        let metadata = kf("[Context]\nsockets=wayland;\n");
        let global = kf("[Context]\nsockets=!wayland;x11;\n");
        let app = kf("[Context]\nsockets=wayland;\n");
        let all = effective(&metadata, Some(&global), Some(&app));
        let sockets = find(&all, "sockets");
        assert_eq!(sockets.value, strings(&["x11", "wayland"]));
        assert_eq!(sockets.set_by, SetBy::User);
        let all = effective(&metadata, Some(&global), None);
        let sockets = find(&all, "sockets");
        assert_eq!(sockets.value, strings(&["x11"]));
        assert_eq!(sockets.set_by, SetBy::Global);
        assert_eq!(
            find(&effective(&metadata, None, None), "sockets").set_by,
            SetBy::App
        );
    }

    #[test]
    fn devices_all_is_broad() {
        assert!(is_broad("devices", &strings(&["dri", "all"])));
        assert!(!is_broad("devices", &strings(&["dri"])));
    }

    #[test]
    fn home_read_only_is_broad() {
        assert!(is_broad("filesystems", &strings(&["home:ro"])));
        assert!(is_broad("filesystems", &strings(&["host-etc:create"])));
        assert!(!is_broad(
            "filesystems",
            &strings(&["xdg-download", "/data"])
        ));
    }

    #[test]
    fn fallback_x11_is_not_broad() {
        assert!(!is_broad("sockets", &strings(&["fallback-x11", "wayland"])));
        assert!(is_broad("sockets", &strings(&["x11"])));
    }

    #[test]
    fn talk_to_the_flatpak_portal_is_broad() {
        assert!(is_broad(
            "session_bus",
            &strings(&["org.freedesktop.Flatpak=talk"])
        ));
        assert!(is_broad("session_bus", &strings(&["org.example.*=own"])));
        assert!(!is_broad(
            "session_bus",
            &strings(&["org.freedesktop.Flatpak=see", "org.example.Chat=talk"])
        ));
    }

    #[test]
    fn bus_policies_merge_by_name_and_none_removes() {
        let metadata = kf("[Session Bus Policy]\norg.a.B=talk\norg.c.D=own\n");
        let over = kf("[Session Bus Policy]\norg.c.D=none\n");
        let all = effective(&metadata, None, Some(&over));
        let bus = find(&all, "session_bus");
        assert_eq!(bus.value, strings(&["org.a.B=talk"]));
        assert_eq!(bus.set_by, SetBy::User);
    }

    #[test]
    fn an_override_without_an_application_is_an_orphan() {
        let over = kf("[Context]\nfilesystems=home;!xdg-music\n[Environment]\nFOO=1\n");
        let item = orphan_item("com.example.Gone", &over);
        assert_eq!(item.key, "flatpak:com.example.Gone:override");
        assert_eq!(item.permission, "override");
        assert_eq!(
            item.value,
            strings(&["Context.filesystems", "Environment.FOO"])
        );
        assert_eq!(item.set_by, SetBy::User);
        assert!(!item.installed);
        assert!(item.broad);
        let quiet = orphan_item("com.example.Gone", &kf("[Context]\nfilesystems=!home\n"));
        assert!(!quiet.broad);
    }

    #[test]
    fn a_keyfile_with_no_section_and_lines_without_equals_parses_to_what_it_can() {
        let file =
            kf("lost=1\n# note\n[Context]\nno equals here\nsockets = x11 ; wayland\n[Empty]\n");
        assert_eq!(file.get("Context", "sockets"), Some("x11 ; wayland"));
        assert_eq!(file.get("Context", "no equals here"), None);
        assert_eq!(file.get("", "lost"), None);
        assert!(file.section("Empty").is_some());
        assert_eq!(kf("").sections().count(), 0);
    }

    #[test]
    fn invalid_utf8_is_read_lossily() {
        let bytes = b"[Context]\nsockets=x11;\xff\xfe;wayland\n";
        let file = kf(&String::from_utf8_lossy(bytes));
        let all = effective(&file, None, None);
        let sockets = find(&all, "sockets");
        assert_eq!(sockets.value.len(), 3);
        assert_eq!(sockets.value[0], "x11");
    }

    #[test]
    fn application_ids_are_checked() {
        assert!(is_valid_app_id("com.example.Chat"));
        assert!(!is_valid_app_id(".."));
        assert!(!is_valid_app_id(".hidden.app"));
        assert!(!is_valid_app_id("nodot"));
        assert!(!is_valid_app_id("a/b.c"));
        assert!(!is_valid_app_id(&format!("a.{}", "b".repeat(255))));
    }

    #[test]
    fn items_carry_the_key_and_bounds() {
        let app = flatpak_app("com.example.Chat", Some("Chat"));
        let many: Vec<String> = (0..40).map(|n| format!("/dir{n}")).collect();
        let all = vec![EffectivePermission {
            permission: "filesystems".to_owned(),
            value: many,
            set_by: SetBy::App,
        }];
        let items = flatpak_items(&app, &all);
        assert_eq!(items[0].key, "flatpak:com.example.Chat:filesystems");
        assert_eq!(items[0].value.len(), 32);
        assert_eq!(items[0].value_more, 8);
        assert!(items[0].installed);
    }
}
