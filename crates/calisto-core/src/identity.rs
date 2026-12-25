//! Application identity from a cgroup path and an executable.

use calisto_proto::AppKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub kind: AppKind,
    pub id: String,
    pub unit: Option<String>,
}

/// Undoes systemd's `\xNN` escapes; a malformed escape stays as written.
fn unescape(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'x') {
            let hex = name
                .get(i + 2..i + 4)
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(byte) = hex {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `<id>-<digits>` of a scope name without its suffix.
fn id_before_digits(stem: &str) -> Option<&str> {
    let (id, digits) = stem.rsplit_once('-')?;
    (!id.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then_some(id)
}

/// Which manager owns a unit's cgroup: `"user"` when the path has a `/user@` manager or runs under
/// `user.slice`, `"system"` otherwise. A system unit never sits under `user.slice`, so the path decides.
#[must_use]
pub fn unit_scope(cgroup: &str) -> &'static str {
    if cgroup.contains("/user@") || cgroup.split('/').any(|c| c == "user.slice") {
        "user"
    } else {
        "system"
    }
}

/// The last component of a cgroup path as systemd wrote it (still escaped), e.g. the scope name;
/// `None` for the root or an empty path.
#[must_use]
pub fn scope_id(cgroup: &str) -> Option<&str> {
    cgroup
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|c| !c.is_empty())
}

impl Identity {
    /// `<kind>:<id>`, with `user:` or `system:` before the id of a unit (`unit:user:foo.service`).
    /// `cgroup` is the path the identity came from and decides the scope.
    #[must_use]
    pub fn key(&self, cgroup: &str) -> String {
        let kind = match self.kind {
            AppKind::Flatpak => "flatpak",
            AppKind::Profile => "profile",
            AppKind::Desktop => "desktop",
            AppKind::Unit => return format!("unit:{}:{}", unit_scope(cgroup), self.id),
            AppKind::Exe => "exe",
            AppKind::Unknown => "unknown",
        };
        format!("{kind}:{}", self.id)
    }
}

#[must_use]
pub fn identify(cgroup: &str, exe: Option<&str>) -> Identity {
    let component = unescape(
        cgroup
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(""),
    );
    let scoped = |kind: AppKind, id: &str| Identity {
        kind,
        id: id.to_owned(),
        unit: Some(component.clone()),
    };
    if let Some(stem) = component.strip_suffix(".scope") {
        if let Some(id) = stem.strip_prefix("app-flatpak-").and_then(id_before_digits) {
            return scoped(AppKind::Flatpak, id);
        }
        if let Some(id) = stem.strip_prefix("app-calisto-").and_then(id_before_digits) {
            return scoped(AppKind::Profile, id);
        }
        if let Some(id) = stem.strip_prefix("app-").and_then(id_before_digits) {
            return scoped(AppKind::Desktop, id);
        }
    }
    if let Some(id) = component
        .strip_prefix("app-")
        .and_then(|s| s.strip_suffix(".service"))
        .and_then(|s| s.split_once('@'))
        .map(|(id, _)| id)
        .filter(|id| !id.is_empty())
    {
        return scoped(AppKind::Desktop, id);
    }
    let is_unit = [".service", ".socket", ".timer", ".mount"]
        .iter()
        .any(|suffix| component.ends_with(suffix));
    if is_unit && !component.starts_with("app-") && !component.starts_with("user@") {
        return Identity {
            kind: AppKind::Unit,
            id: component.clone(),
            unit: Some(component),
        };
    }
    match exe {
        Some(exe) if !exe.is_empty() => Identity {
            kind: AppKind::Exe,
            id: exe.to_owned(),
            unit: None,
        },
        _ => Identity {
            kind: AppKind::Unknown,
            id: String::new(),
            unit: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(cgroup: &str, exe: Option<&str>) -> (AppKind, String) {
        let i = identify(cgroup, exe);
        (i.kind, i.id)
    }

    #[test]
    fn identify_table() {
        assert_eq!(
            id(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.example.Chat-4211.scope",
                None
            ),
            (AppKind::Flatpak, "com.example.Chat".into())
        );
        assert_eq!(
            id("/x/app.slice/app-org.example.Edit-9.scope", None),
            (AppKind::Desktop, "org.example.Edit".into())
        );
        assert_eq!(
            id("/x/app-foo\\x2dbar-3.scope", None),
            (AppKind::Desktop, "foo-bar".into())
        );
        assert_eq!(
            id("/x/app-calisto-game-77.scope", None),
            (AppKind::Profile, "game".into())
        );
        assert_eq!(
            id("/x/app-foo@1234.service", None),
            (AppKind::Desktop, "foo".into())
        );
        assert_eq!(
            id("/system.slice/sshd.service", None),
            (AppKind::Unit, "sshd.service".into())
        );
        assert_eq!(
            id(
                "/user.slice/user-1000.slice/session-2.scope",
                Some("/usr/bin/foo")
            ),
            (AppKind::Exe, "/usr/bin/foo".into())
        );
        assert_eq!(
            id("/user.slice/user-1000.slice/session-2.scope", None),
            (AppKind::Unknown, String::new())
        );
        assert_eq!(
            id("/user.slice/user-1000.slice/user@1000.service", None).0,
            AppKind::Unknown
        );
        assert_eq!(id("", None).0, AppKind::Unknown);
    }

    #[test]
    fn a_scope_without_digits_is_not_an_application() {
        assert_eq!(id("/x/app-foo.scope", None).0, AppKind::Unknown);
    }

    /// cgroup, executable, key, unit-or-scope and the second expectation of each case.
    type Case = (
        &'static str,
        Option<&'static str>,
        &'static str,
        &'static str,
        Option<&'static str>,
    );
    const SEVEN: [Case; 7] = [
        (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-one.ablaze.floorp-4074508135.scope",
            None,
            "flatpak:one.ablaze.floorp",
            "app-flatpak-one.ablaze.floorp-4074508135.scope",
            None,
        ),
        (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.kate-2201.scope",
            None,
            "desktop:org.kde.kate",
            "app-org.kde.kate-2201.scope",
            None,
        ),
        (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-niri@42.service",
            None,
            "desktop:niri",
            "app-niri@42.service",
            None,
        ),
        (
            "/user.slice/user-1000.slice/session-2.scope",
            Some("/usr/bin/adb"),
            "exe:/usr/bin/adb",
            "session-2.scope",
            None,
        ),
        (
            "/system.slice/sshd.service",
            None,
            "unit:system:sshd.service",
            "sshd.service",
            None,
        ),
        (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service",
            None,
            "unit:user:syncthing.service",
            "syncthing.service",
            None,
        ),
        ("/", None, "unknown:", "", None),
    ];

    #[test]
    fn seven_real_cgroup_paths() {
        for (cgroup, exe, key, scope, _) in SEVEN {
            let i = identify(cgroup, exe);
            assert_eq!(i.key(cgroup), key, "{cgroup}");
            assert_eq!(scope_id(cgroup).unwrap_or(""), scope, "{cgroup}");
        }
    }

    #[test]
    fn unit_scope_and_scope_id_edges() {
        assert_eq!(unit_scope("/system.slice/x.service"), "system");
        assert_eq!(
            unit_scope("/user.slice/user-1.slice/user@1.service/a.service"),
            "user"
        );
        assert_eq!(
            unit_scope("/system.slice/notuser.slice/x.service"),
            "system"
        );
        assert_eq!(scope_id(""), None);
        assert_eq!(scope_id("/"), None);
        assert_eq!(scope_id("/a/b/"), Some("b"));
    }
}
