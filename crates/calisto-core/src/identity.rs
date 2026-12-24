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
}
