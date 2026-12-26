//! `config.toml`: all keys optional, unknown keys refused.

use std::fmt;
use std::path::Path;

use serde::Deserialize;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VulnConfig {
    pub enabled: bool,
    pub fetch: bool,
    pub interval_hours: u32,
}

impl Default for VulnConfig {
    fn default() -> Self {
        VulnConfig {
            enabled: true,
            fetch: true,
            interval_hours: 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoticeConfig {
    pub advisories: bool,
    pub drift: bool,
    /// A notice when an application reaches new destinations.
    pub destinations: bool,
}

impl Default for NoticeConfig {
    fn default() -> Self {
        NoticeConfig {
            advisories: true,
            drift: true,
            destinations: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DriftConfig {
    pub setuid_scan: bool,
}

impl Default for DriftConfig {
    fn default() -> Self {
        DriftConfig { setuid_scan: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SensorConfig {
    pub v4l2_scan: bool,
}

impl Default for SensorConfig {
    fn default() -> Self {
        SensorConfig { v4l2_scan: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AurConfig {
    /// Ask the AUR who maintains a package at each review. Off: the gate says "not checked".
    pub lookup: bool,
}

impl Default for AurConfig {
    fn default() -> Self {
        AurConfig { lookup: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppimageConfig {
    /// Off: nothing asks a server about new versions; `appimage_check` answers `disabled`.
    pub updates: bool,
}

impl Default for AppimageConfig {
    fn default() -> Self {
        AppimageConfig { updates: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ActionsConfig {
    /// Off: `act` and `undo` over the protocol answer `refused`/`disabled`.
    pub enabled: bool,
}

impl Default for ActionsConfig {
    fn default() -> Self {
        ActionsConfig { enabled: true }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionsConfig {
    /// Days from an application's first destination during which every destination joins its known set.
    pub learning_days: u32,
}

impl Default for ConnectionsConfig {
    fn default() -> Self {
        ConnectionsConfig { learning_days: 7 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AvConfig {
    pub enabled: bool,
    /// Minutes of logind idle before the daily pass may start. 1: the shell suspends after 4 min idle.
    pub idle_minutes: u32,
    /// The daily pass runs only with the battery above this percentage.
    pub battery_floor: u32,
    /// Days without a complete pass before the notice.
    pub late_days: u32,
    pub old_signatures_days: u32,
    pub max_file_mib: u32,
    pub notify: bool,
}

impl Default for AvConfig {
    fn default() -> Self {
        AvConfig {
            enabled: true,
            idle_minutes: 1,
            battery_floor: 30,
            late_days: 3,
            old_signatures_days: 3,
            max_file_mib: 1024,
            notify: true,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectedConfig {
    /// Units added to the protected list; nothing here removes a named unit.
    pub units: Vec<String>,
}

const MAX_PROTECTED_UNITS: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub protected: ProtectedConfig,
    pub actions: ActionsConfig,
    pub aur: AurConfig,
    pub vulnerabilities: VulnConfig,
    pub notifications: NoticeConfig,
    pub drift: DriftConfig,
    pub sensors: SensorConfig,
    pub connections: ConnectionsConfig,
    pub antivirus: AvConfig,
    pub appimage: AppimageConfig,
}

#[derive(Debug)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// # Errors
/// A syntax error, an unknown key, a wrong type or an out-of-range value; the message names the key.
pub fn parse_config(text: &str) -> Result<Config, ConfigError> {
    let config: Config = toml::from_str(text).map_err(|e| ConfigError(e.message().to_owned()))?;
    if !(1..=168).contains(&config.vulnerabilities.interval_hours) {
        return Err(ConfigError(
            "vulnerabilities.interval_hours must be between 1 and 168".to_owned(),
        ));
    }
    if config.connections.learning_days > 30 {
        return Err(ConfigError(
            "connections.learning_days must be between 0 and 30".to_owned(),
        ));
    }
    if config.protected.units.len() > MAX_PROTECTED_UNITS {
        return Err(ConfigError(format!(
            "protected.units holds at most {MAX_PROTECTED_UNITS} entries"
        )));
    }
    if let Some(bad) = config
        .protected
        .units
        .iter()
        .find(|unit| !calisto_proto::valid_unit_name(unit))
    {
        return Err(ConfigError(format!(
            "protected.units: {bad:?} is not a valid unit name"
        )));
    }
    let av = &config.antivirus;
    for (key, value, max) in [
        ("idle_minutes", av.idle_minutes, 1440),
        ("battery_floor", av.battery_floor, 100),
        ("late_days", av.late_days, 365),
        ("old_signatures_days", av.old_signatures_days, 365),
        ("max_file_mib", av.max_file_mib, 4096),
    ] {
        let min = u32::from(key != "battery_floor");
        if !(min..=max).contains(&value) {
            return Err(ConfigError(format!(
                "antivirus.{key} must be between {min} and {max}"
            )));
        }
    }
    Ok(config)
}

/// Reads `path`; an absent file (or no path) is the default configuration.
///
/// # Errors
/// An unreadable or invalid file.
pub fn load_config(path: Option<&Path>) -> Result<Config, ConfigError> {
    let Some(path) = path else {
        return Ok(Config::default());
    };
    let bytes = match crate::fsutil::read_capped(path, MAX_CONFIG_BYTES) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(ConfigError(format!("{}: {e}", path.display()))),
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| ConfigError(format!("{}: not valid UTF-8", path.display())))?;
    parse_config(&text).map_err(|e| ConfigError(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_refuses_an_unknown_key() {
        let e = parse_config("[sensors]\nv4l2_scann = true\n").unwrap_err();
        assert!(e.to_string().contains("v4l2_scann"), "{e}");
        assert!(parse_config("[nonsense]\n").is_err());
    }

    #[test]
    fn config_refuses_interval_zero() {
        let e = parse_config("[vulnerabilities]\ninterval_hours = 0\n").unwrap_err();
        assert!(e.to_string().contains("interval_hours"));
        assert!(parse_config("[vulnerabilities]\ninterval_hours = 169\n").is_err());
        assert!(parse_config("[vulnerabilities]\ninterval_hours = 168\n").is_ok());
    }

    #[test]
    fn absent_file_is_the_default() {
        let dir = std::env::temp_dir().join("calisto-config-test-absent");
        assert_eq!(
            load_config(Some(&dir.join("nope.toml"))).unwrap(),
            Config::default()
        );
        assert_eq!(load_config(None).unwrap(), Config::default());
        assert_eq!(parse_config("").unwrap(), Config::default());
    }

    #[test]
    fn the_aur_lookup_is_on_unless_turned_off() {
        assert!(parse_config("").unwrap().aur.lookup);
        assert!(!parse_config("[aur]\nlookup = false\n").unwrap().aur.lookup);
    }

    #[test]
    fn actions_are_on_unless_turned_off() {
        assert!(parse_config("").unwrap().actions.enabled);
        assert!(
            !parse_config("[actions]\nenabled = false\n")
                .unwrap()
                .actions
                .enabled
        );
        assert!(parse_config("[actions]\nenable = false\n").is_err());
    }

    #[test]
    fn keys_override_defaults() {
        let c = parse_config("[notifications]\ndrift = false\n[vulnerabilities]\nfetch = false\n")
            .unwrap();
        assert!(!c.notifications.drift && c.notifications.advisories && !c.vulnerabilities.fetch);
    }

    #[test]
    fn connections_learning_days() {
        assert_eq!(parse_config("").unwrap().connections.learning_days, 7);
        assert_eq!(
            parse_config("[connections]\nlearning_days = 0\n")
                .unwrap()
                .connections
                .learning_days,
            0
        );
        assert!(parse_config("[connections]\nlearning_days = 30\n").is_ok());
        let e = parse_config("[connections]\nlearning_days = 31\n").unwrap_err();
        assert!(e.to_string().contains("learning_days"));
        assert!(parse_config("[connections]\nlearning_days = -1\n").is_err());
        assert!(parse_config("[connections]\nlearning = 3\n").is_err());
    }

    #[test]
    fn destination_notices_are_on_unless_turned_off() {
        assert!(parse_config("").unwrap().notifications.destinations);
        assert!(
            !parse_config("[notifications]\ndestinations = false\n")
                .unwrap()
                .notifications
                .destinations
        );
    }

    #[test]
    fn protected_units_extend_the_list() {
        assert!(parse_config("").unwrap().protected.units.is_empty());
        let c = parse_config("[protected]\nunits = [\"sshd.service\", \"a@b.socket\"]\n").unwrap();
        assert_eq!(c.protected.units, ["sshd.service", "a@b.socket"]);
        assert!(parse_config("[protected]\nunit = []\n").is_err());
    }

    #[test]
    fn protected_units_are_checked() {
        let many = (0..65)
            .map(|i| format!("\"u{i}.service\""))
            .collect::<Vec<_>>()
            .join(",");
        let e = parse_config(&format!("[protected]\nunits = [{many}]\n")).unwrap_err();
        assert!(e.to_string().contains("at most 64"), "{e}");
        let few = (0..64)
            .map(|i| format!("\"u{i}.service\""))
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_config(&format!("[protected]\nunits = [{few}]\n")).is_ok());
        for bad in [
            "sshd",
            "a b.service",
            "../x.service",
            "x@.service",
            ".service",
        ] {
            assert!(
                parse_config(&format!("[protected]\nunits = [\"{bad}\"]\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn antivirus_defaults_and_bounds() {
        let av = parse_config("").unwrap().antivirus;
        assert_eq!(
            (av.enabled, av.idle_minutes, av.battery_floor, av.late_days),
            (true, 1, 30, 3)
        );
        assert_eq!(
            (av.old_signatures_days, av.max_file_mib, av.notify),
            (3, 1024, true)
        );
        let c = parse_config("[antivirus]\nenabled = false\nbattery_floor = 0\n").unwrap();
        assert!(!c.antivirus.enabled && c.antivirus.battery_floor == 0);
        assert!(parse_config("[antivirus]\nidle = 5\n").is_err());
        for bad in [
            "idle_minutes = 0",
            "battery_floor = 101",
            "late_days = 0",
            "max_file_mib = 5000",
            "idle_minutes = -1",
        ] {
            assert!(
                parse_config(&format!("[antivirus]\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }
}
