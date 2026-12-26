//! Portal permission store over D-Bus: read the grant tables and wait for `Changed`.

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::Sender;
use std::thread;

use super::SourceError;
use calisto_core::{PORTAL_TABLES, portal_items};
use calisto_proto::PermissionItem;
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::OwnedValue;

const STORE: &str = "org.freedesktop.impl.portal.PermissionStore";
const PATH: &str = "/org/freedesktop/impl/portal/PermissionStore";
/// Ids read per table and applications kept per id; the store is not ours to trust.
const MAX_IDS: usize = 1024;
const MAX_APPS: usize = 256;

/// A session-bus connection whose calls give up after 5 s: a hung store must not hang a source.
pub(crate) fn session_bus() -> Option<Connection> {
    zbus::blocking::connection::Builder::session()
        .ok()?
        .method_timeout(std::time::Duration::from_secs(5))
        .build()
        .ok()
}

fn list(connection: &Connection, table: &str) -> Result<Vec<String>, zbus::Error> {
    let reply = connection.call_method(Some(STORE), PATH, Some(STORE), "List", &(table,))?;
    reply.body().deserialize::<Vec<String>>()
}

pub(crate) fn lookup(
    connection: &Connection,
    table: &str,
    id: &str,
) -> Result<HashMap<String, Vec<String>>, zbus::Error> {
    let reply = connection.call_method(Some(STORE), PATH, Some(STORE), "Lookup", &(table, id))?;
    let (permissions, _data) = reply
        .body()
        .deserialize::<(HashMap<String, Vec<String>>, OwnedValue)>()?;
    Ok(permissions)
}

/// A missing table is an empty one; a store that is not there at all is an error.
fn store_is_gone(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::MethodError(name, _, _) => {
            matches!(
                name.as_str(),
                "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.NameHasNoOwner"
                    | "org.freedesktop.DBus.Error.Disconnected"
            )
        }
        _ => true,
    }
}

/// Every grant in the tables this area reads. `installed` says whether an application id is
/// still installed.
///
/// # Errors
/// The permission store cannot be reached.
pub fn collect_portal(
    connection: &Connection,
    installed: &dyn Fn(&str) -> bool,
) -> Result<Vec<PermissionItem>, SourceError> {
    let mut items = Vec::new();
    for table in PORTAL_TABLES {
        let ids: Vec<String> = match list(connection, table) {
            Ok(ids) => ids,
            Err(error) if store_is_gone(&error) => {
                return Err(SourceError(format!("permission store: {error}")));
            }
            Err(_) => continue,
        };
        for id in ids.iter().take(MAX_IDS) {
            let Ok(permissions) = lookup(connection, table, id) else {
                continue;
            };
            let grants: BTreeMap<String, Vec<String>> =
                permissions.into_iter().take(MAX_APPS).collect();
            items.extend(portal_items(table, id, &grants, installed));
        }
    }
    Ok(items)
}

/// Sends `()` for every `Changed` signal until the connection ends; the thread ends with the
/// process, as a blocked iterator cannot be woken.
pub fn watch_changes(connection: &Connection, wake: Sender<()>) {
    let connection = connection.clone();
    let spawned = thread::Builder::new()
        .name("calisto-portal-watch".to_owned())
        .spawn(move || {
            let Ok(rule) = changed_rule() else { return };
            let Ok(iterator) = MessageIterator::for_match_rule(rule, &connection, Some(16)) else {
                return;
            };
            for message in iterator {
                if message.is_err() || wake.send(()).is_err() {
                    return;
                }
            }
        });
    if spawned.is_err() {
        crate::log::warn("cannot start the portal watcher");
    }
}

fn changed_rule() -> Result<zbus::MatchRule<'static>, zbus::Error> {
    Ok(zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(STORE)?
        .interface(STORE)?
        .member("Changed")?
        .build())
}

/// `SetPermission` with `create`: a grant for one application.
pub(crate) fn set_permission(
    connection: &Connection,
    table: &str,
    id: &str,
    app: &str,
    value: &[String],
) -> Result<(), zbus::Error> {
    connection
        .call_method(
            Some(STORE),
            PATH,
            Some(STORE),
            "SetPermission",
            &(table, true, id, app, value),
        )
        .map(|_| ())
}

/// `DeletePermission` for one application, or `Delete` of the whole id when `app` is empty.
pub(crate) fn delete_permission(
    connection: &Connection,
    table: &str,
    id: &str,
    app: &str,
) -> Result<(), zbus::Error> {
    if app.is_empty() {
        connection
            .call_method(Some(STORE), PATH, Some(STORE), "Delete", &(table, id))
            .map(|_| ())
    } else {
        connection
            .call_method(
                Some(STORE),
                PATH,
                Some(STORE),
                "DeletePermission",
                &(table, id, app),
            )
            .map(|_| ())
    }
}

fn wire_context() -> zbus::zvariant::serialized::Context {
    zbus::zvariant::serialized::Context::new_dbus(zbus::zvariant::LE, 0)
}

/// The grants of an id and its data value, the data as hex of its D-Bus encoding: text the
/// journal can keep and `set_whole` reads back.
pub(crate) fn lookup_whole(
    connection: &Connection,
    table: &str,
    id: &str,
) -> Result<(HashMap<String, Vec<String>>, String), zbus::Error> {
    use std::fmt::Write;
    let reply = connection.call_method(Some(STORE), PATH, Some(STORE), "Lookup", &(table, id))?;
    let (permissions, data) = reply
        .body()
        .deserialize::<(HashMap<String, Vec<String>>, OwnedValue)>()?;
    let bytes = zbus::zvariant::to_bytes(wire_context(), &data)?;
    let hex = bytes.bytes().iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    Ok((permissions, hex))
}

/// `Set` with `create`: the whole id, its grants and its data as `lookup_whole` gave it (empty:
/// the byte the store keeps for "no data").
pub(crate) fn set_whole(
    connection: &Connection,
    table: &str,
    id: &str,
    grants: &std::collections::BTreeMap<String, Vec<String>>,
    data: &str,
) -> Result<(), zbus::Error> {
    let bad = || zbus::Error::Failure("stored portal data is not readable".to_owned());
    let value = if data.is_empty() {
        OwnedValue::from(0u8)
    } else {
        if !data.is_ascii() || !data.len().is_multiple_of(2) {
            return Err(bad());
        }
        let bytes = (0..data.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&data[at..at + 2], 16))
            .collect::<Result<Vec<u8>, _>>()
            .map_err(|_| bad())?;
        let encoded = zbus::zvariant::serialized::Data::new(bytes, wire_context());
        encoded.deserialize::<OwnedValue>()?.0
    };
    connection
        .call_method(
            Some(STORE),
            PATH,
            Some(STORE),
            "Set",
            &(table, true, id, grants, &value),
        )
        .map(|_| ())
}

/// The store has no such table or id: for a write this is the state the caller wants.
pub(crate) fn is_not_found(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::MethodError(name, _, _) if name.as_str().ends_with(".NotFound"))
}
