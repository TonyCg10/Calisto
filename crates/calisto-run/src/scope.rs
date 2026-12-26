//! Moves `calisto-run` into its own transient scope `app-calisto-<id>-<instance>.scope` (DESIGN 7), so
//! Calisto's identity rule and Hematita see the box as the app. Not fatal when systemd says no.

use std::time::{Duration, Instant};

use zbus::blocking::Connection;
use zbus::zvariant::Value;

const JOINED: Duration = Duration::from_secs(2);

#[must_use]
pub fn unit_name(app_id: &str, instance: &str) -> String {
    format!("app-calisto-{app_id}-{instance}.scope")
}

/// The scope of a launch that left its profile: named like an ordinary application's.
#[must_use]
pub fn plain_unit_name(name: &str, instance: &str) -> String {
    format!("app-{}-{instance}.scope", name.replace('-', "\\x2d"))
}

/// Whether `pid` runs in the scope of some profile.
#[must_use]
pub fn in_profile_scope(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .is_ok_and(|text| text.contains("/app-calisto-"))
}

/// Returns once this process is in the unit: a child started before the job ran would stay outside.
///
/// # Errors
/// The user manager is unreachable or refused the unit.
pub fn enter(connection: &Connection, unit: &str, pid: u32) -> Result<(), String> {
    let properties: Vec<(&str, Value<'_>)> = vec![
        ("PIDs", Value::from(vec![pid])),
        ("CollectMode", Value::from("inactive-or-failed")),
        (
            "Description",
            Value::from("Calisto: application in its profile"),
        ),
    ];
    let aux: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
    connection
        .call_method(
            Some("org.freedesktop.systemd1"),
            "/org/freedesktop/systemd1",
            Some("org.freedesktop.systemd1.Manager"),
            "StartTransientUnit",
            &(unit, "fail", properties, aux),
        )
        .map_err(|e| e.to_string())?;
    let deadline = Instant::now() + JOINED;
    while Instant::now() < deadline {
        let joined = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .is_ok_and(|text| text.lines().any(|l| l.ends_with(&format!("/{unit}"))));
        if joined {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err("the scope did not start in time".to_owned())
}
