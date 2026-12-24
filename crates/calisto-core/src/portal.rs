//! Portal permission store grants turned into permission items.

use std::collections::BTreeMap;

use calisto_proto::{AppRef, PermSource, PermissionItem, SetBy, bound_list, bound_text};

use crate::flatpak::flatpak_app;

/// Store tables the area reads; `documents` holds file grants in another shape.
pub const PORTAL_TABLES: [&str; 5] = [
    "devices",
    "location",
    "notifications",
    "background",
    "screencast",
];

/// One item per application that holds a grant on `table`/`id`. An empty application id is the
/// host itself and counts as installed.
#[must_use]
pub fn portal_items(
    table: &str,
    id: &str,
    grants: &BTreeMap<String, Vec<String>>,
    installed: &dyn Fn(&str) -> bool,
) -> Vec<PermissionItem> {
    let permission = bound_text(if table == "devices" { id } else { table });
    grants
        .iter()
        .map(|(app, grant)| {
            let (value, value_more) = bound_list(grant.clone());
            PermissionItem {
                key: bound_text(&format!("portal:{table}:{id}:{app}")),
                app: if app.is_empty() {
                    AppRef::unknown()
                } else {
                    flatpak_app(app, None)
                },
                source: PermSource::Portal,
                permission: permission.clone(),
                value: value.iter().map(|entry| bound_text(entry)).collect(),
                value_more,
                set_by: SetBy::User,
                broad: false,
                installed: app.is_empty() || installed(app),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grants(entries: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        entries
            .iter()
            .map(|(app, list)| {
                (
                    (*app).to_owned(),
                    list.iter().map(|v| (*v).to_owned()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn portal_grants_become_one_item_per_application() {
        let g = grants(&[("com.example.Chat", &["yes"]), ("com.example.Cam", &["no"])]);
        let items = portal_items("devices", "camera", &g, &|_| true);
        assert_eq!(items.len(), 2);
        let chat = items
            .iter()
            .find(|i| i.app.id == "com.example.Chat")
            .expect("chat");
        assert_eq!(chat.key, "portal:devices:camera:com.example.Chat");
        assert_eq!(chat.permission, "camera");
        assert_eq!(chat.value, vec!["yes".to_owned()]);
        assert_eq!(chat.set_by, SetBy::User);
        assert!(!chat.broad && chat.installed);
        let other = portal_items("location", "location", &g, &|_| true);
        assert_eq!(other[0].permission, "location");
    }

    #[test]
    fn a_grant_for_a_missing_application_is_not_installed() {
        let g = grants(&[("com.example.Gone", &["yes"]), ("", &["yes"])]);
        let items = portal_items("notifications", "notification", &g, &|_| false);
        let gone = items
            .iter()
            .find(|i| i.app.id == "com.example.Gone")
            .expect("gone");
        assert!(!gone.installed);
        let host = items.iter().find(|i| i.app.id.is_empty()).expect("host");
        assert!(host.installed);
    }
}
