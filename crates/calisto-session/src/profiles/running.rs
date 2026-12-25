//! Running instances of each profile, counted from the user manager's `app-calisto-<id>-<instance>.scope` units.

use std::sync::Mutex;

use calisto_core::profile::ID_PREFIX;
use zbus::blocking::Connection;
use zbus::zvariant::OwnedObjectPath;

use super::Running;

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";
const MAX_UNITS: usize = 4096;

type Unit = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

/// Counts per profile id of the scope names `app-calisto-<id>-<instance>.scope`; other names are ignored.
pub(super) fn count_scopes<'a>(names: impl IntoIterator<Item = &'a str>) -> Running {
    let mut running = Running::new();
    for name in names.into_iter().take(MAX_UNITS) {
        let Some(rest) = name
            .strip_prefix("app-calisto-")
            .and_then(|rest| rest.strip_suffix(".scope"))
        else {
            continue;
        };
        let Some((id, instance)) = rest.rsplit_once('-') else {
            continue;
        };
        if id.starts_with(ID_PREFIX)
            && !instance.is_empty()
            && instance.bytes().all(|b| b.is_ascii_digit())
        {
            *running.entry(id.to_owned()).or_default() += 1;
        }
    }
    running
}

/// The user manager over the session bus; the connection is made on first use and dropped on an error.
#[derive(Default)]
pub(super) struct Scopes {
    connection: Mutex<Option<Connection>>,
}

impl Scopes {
    /// Instances alive now. A failure counts none.
    pub(super) fn count(&self) -> Running {
        let Ok(mut guard) = self.connection.lock() else {
            return Running::new();
        };
        if guard.is_none() {
            *guard = crate::sources::portal::session_bus();
        }
        let Some(connection) = guard.as_ref() else {
            return Running::new();
        };
        match list(connection) {
            Some(units) => count_scopes(units.iter().map(|unit| unit.0.as_str())),
            None => {
                *guard = None;
                Running::new()
            }
        }
    }
}

fn list(connection: &Connection) -> Option<Vec<Unit>> {
    let states = ["active", "activating", "deactivating"];
    let patterns = ["app-calisto-*.scope"];
    let reply = connection
        .call_method(
            Some(SYSTEMD),
            MANAGER_PATH,
            Some(MANAGER),
            "ListUnitsByPatterns",
            &(states.as_slice(), patterns.as_slice()),
        )
        .ok()?;
    reply.body().deserialize().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_are_counted_per_profile() {
        let running = count_scopes([
            "app-calisto-org.calisto.run.mpv-1234567890.scope",
            "app-calisto-org.calisto.run.mpv-1234567891.scope",
            "app-calisto-org.calisto.run.foo-bar-42.scope",
            "app-calisto-com.other.app-1.scope",
            "app-calisto-org.calisto.run.mpv-x.scope",
            "app-gnome-foo-1.scope",
            "app-calisto-org.calisto.run.mpv-1.service",
        ]);
        assert_eq!(
            running.into_iter().collect::<Vec<_>>(),
            [
                ("org.calisto.run.foo-bar".to_owned(), 1),
                ("org.calisto.run.mpv".to_owned(), 2)
            ]
        );
    }
}
