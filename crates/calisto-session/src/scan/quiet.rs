//! The machine's quiet conditions for the daily pass: logind (idle, locked) and `UPower` (mains, battery), behind a trait.

use std::thread;
use std::time::Duration;

use zbus::blocking::{Connection, MessageIterator, connection::Builder};
use zbus::zvariant::OwnedValue;

use crate::log::warn;

const LOGIND: &str = "org.freedesktop.login1";
const SESSION_AUTO: &str = "/org/freedesktop/login1/session/auto";
const SESSION: &str = "org.freedesktop.login1.Session";
const UPOWER: &str = "org.freedesktop.UPower";
const UPOWER_PATH: &str = "/org/freedesktop/UPower";
const DISPLAY_DEVICE: &str = "/org/freedesktop/UPower/devices/DisplayDevice";
const DEVICE: &str = "org.freedesktop.UPower.Device";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// What the bus answers when `UPower` is not installed or not running: a machine with no battery.
const SERVICE_ABSENT: [&str; 2] = [
    "org.freedesktop.DBus.Error.ServiceUnknown",
    "org.freedesktop.DBus.Error.NameHasNoOwner",
];

/// What the bus said at one moment. Times are Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuietReading {
    pub on_battery: bool,
    /// `None`: the machine has no battery.
    pub battery_pct: Option<u8>,
    /// When logind's `IdleHint` turned true; `None` while it is false.
    pub idle_since: Option<u64>,
    pub locked: bool,
}

/// Where the readings come from. A failure means the answer is unknown, and then the pass does not run.
pub trait QuietSource: Send {
    /// # Errors
    /// The bus did not answer; the text is a diagnostic.
    fn read(&mut self) -> Result<QuietReading, String>;

    /// Asks the source to call `wake` when something that matters changed, so the pass need not wait for its next poll.
    fn watch(&mut self, _wake: Box<dyn Fn() + Send>) {}
}

/// logind and `UPower` on the system bus.
#[derive(Default)]
pub struct DbusQuiet {
    connection: Option<Connection>,
}

fn system_bus() -> Result<Connection, String> {
    Builder::system()
        .and_then(|b| b.method_timeout(CALL_TIMEOUT).build())
        .map_err(|e| format!("system bus: {e}"))
}

/// A property read that failed: `absent` when the service is not on the bus at all.
struct GetError {
    absent: bool,
    text: String,
}

impl From<GetError> for String {
    fn from(error: GetError) -> String {
        error.text
    }
}

fn service_absent(error_name: &str) -> bool {
    SERVICE_ABSENT.contains(&error_name)
}

fn property<T: TryFrom<OwnedValue>>(
    connection: &Connection,
    destination: &str,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<T, String> {
    get(connection, destination, path, interface, name).map_err(String::from)
}

fn get<T: TryFrom<OwnedValue>>(
    connection: &Connection,
    destination: &str,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<T, GetError> {
    let reply = connection
        .call_method(
            Some(destination),
            path,
            Some(PROPERTIES),
            "Get",
            &(interface, name),
        )
        .map_err(|e| GetError {
            absent: matches!(&e, zbus::Error::MethodError(error, _, _) if service_absent(error.as_str())),
            text: format!("{interface}.{name}: {e}"),
        })?;
    let failed = |text: String| GetError {
        absent: false,
        text,
    };
    let value: OwnedValue = reply
        .body()
        .deserialize()
        .map_err(|e| failed(format!("{interface}.{name}: {e}")))?;
    T::try_from(value).map_err(|_| failed(format!("{interface}.{name}: unexpected type")))
}

/// Mains and battery from `UPower`'s answer. No `UPower` on the bus is a machine without a battery,
/// on mains (spec 5.2); any other failure leaves the answer unknown.
fn power(
    on_battery: Result<bool, GetError>,
    battery: impl FnOnce() -> Result<Option<u8>, String>,
) -> Result<(bool, Option<u8>), String> {
    match on_battery {
        Ok(on_battery) => Ok((on_battery, battery()?)),
        Err(e) if e.absent => Ok((false, None)),
        Err(e) => Err(e.text),
    }
}

/// A percentage the bus sends as NaN or out of range counts as the lowest, not the highest.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // inside 0..=100 here
fn percent(value: f64) -> u8 {
    if (0.0..=100.0).contains(&value) {
        value.floor() as u8
    } else {
        0
    }
}

impl DbusQuiet {
    #[must_use]
    pub fn new() -> DbusQuiet {
        DbusQuiet::default()
    }

    fn connection(&mut self) -> Result<&Connection, String> {
        if self.connection.is_none() {
            self.connection = Some(system_bus()?);
        }
        self.connection
            .as_ref()
            .ok_or_else(|| "system bus: not connected".to_owned())
    }

    fn read_once(connection: &Connection) -> Result<QuietReading, String> {
        let get_session = |name: &str| -> Result<bool, String> {
            property(connection, LOGIND, SESSION_AUTO, SESSION, name)
        };
        let idle = get_session("IdleHint")?;
        let locked = get_session("LockedHint")?;
        // Microseconds since the Unix epoch (realtime clock); 0 when never set.
        let since: u64 = property(connection, LOGIND, SESSION_AUTO, SESSION, "IdleSinceHint")?;
        let (on_battery, battery_pct) = power(
            get(connection, UPOWER, UPOWER_PATH, UPOWER, "OnBattery"),
            || {
                let present: bool =
                    property(connection, UPOWER, DISPLAY_DEVICE, DEVICE, "IsPresent")?;
                if !present {
                    return Ok(None);
                }
                let pct: f64 = property(connection, UPOWER, DISPLAY_DEVICE, DEVICE, "Percentage")?;
                Ok(Some(percent(pct)))
            },
        )?;
        Ok(QuietReading {
            on_battery,
            battery_pct,
            idle_since: (idle && since > 0).then_some(since / 1_000_000),
            locked,
        })
    }
}

impl QuietSource for DbusQuiet {
    fn read(&mut self) -> Result<QuietReading, String> {
        let result = self.connection().and_then(DbusQuiet::read_once);
        if result.is_err() {
            // A broken connection is made again at the next read.
            self.connection = None;
        }
        result
    }

    /// `PropertiesChanged` of the session wakes `wake`; the thread ends with the process, as a
    /// blocked iterator cannot be woken.
    fn watch(&mut self, wake: Box<dyn Fn() + Send>) {
        let Ok(connection) = self.connection().cloned() else {
            return;
        };
        let spawned = thread::Builder::new()
            .name("calisto-logind-watch".to_owned())
            .spawn(move || {
                let Ok(rule) = changed_rule() else { return };
                let Ok(signals) = MessageIterator::for_match_rule(rule, &connection, Some(16))
                else {
                    return;
                };
                for message in signals {
                    if message.is_err() {
                        return;
                    }
                    wake();
                }
            });
        if spawned.is_err() {
            warn("cannot start the logind watcher");
        }
    }
}

fn changed_rule() -> Result<zbus::MatchRule<'static>, zbus::Error> {
    Ok(zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(LOGIND)?
        .interface(PROPERTIES)?
        .member("PropertiesChanged")?
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_upower_on_the_bus_is_mains_without_a_battery() {
        let absent = |name: &str| GetError {
            absent: service_absent(name),
            text: name.to_owned(),
        };
        let never =
            || -> Result<Option<u8>, String> { panic!("no battery is read without UPower") };
        assert_eq!(
            power(
                Err(absent("org.freedesktop.DBus.Error.ServiceUnknown")),
                never
            ),
            Ok((false, None))
        );
        assert_eq!(
            power(
                Err(absent("org.freedesktop.DBus.Error.NameHasNoOwner")),
                never
            ),
            Ok((false, None))
        );
        assert_eq!(
            power(Err(absent("org.freedesktop.DBus.Error.NoReply")), never),
            Err("org.freedesktop.DBus.Error.NoReply".to_owned()),
            "a bus that does not answer is unknown, not mains"
        );
        assert_eq!(power(Ok(true), || Ok(Some(40))), Ok((true, Some(40))));
        assert_eq!(
            power(Ok(false), || Err("Percentage: x".to_owned())),
            Err("Percentage: x".to_owned())
        );
    }
}

/// A source the tests drive: the reading is whatever it was last set to.
#[cfg(test)]
pub(crate) mod fake {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{QuietReading, QuietSource};

    #[derive(Clone)]
    pub(crate) struct FakeQuiet {
        pub(crate) reading: Arc<Mutex<Result<QuietReading, String>>>,
        pub(crate) reads: Arc<std::sync::atomic::AtomicU32>,
    }

    impl FakeQuiet {
        pub(crate) fn new(reading: Result<QuietReading, String>) -> FakeQuiet {
            FakeQuiet {
                reading: Arc::new(Mutex::new(reading)),
                reads: Arc::default(),
            }
        }

        pub(crate) fn set(&self, reading: Result<QuietReading, String>) {
            *self.reading.lock().unwrap_or_else(PoisonError::into_inner) = reading;
        }
    }

    impl QuietSource for FakeQuiet {
        fn read(&mut self) -> Result<QuietReading, String> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            self.reading
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }
}
