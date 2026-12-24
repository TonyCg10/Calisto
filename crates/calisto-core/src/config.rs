//! `config.toml`: all keys optional, unknown keys refused.

use std::fmt;
use std::io::Read;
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
}

impl Default for NoticeConfig {
    fn default() -> Self {
        NoticeConfig {
            advisories: true,
            drift: true,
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub vulnerabilities: VulnConfig,
    pub notifications: NoticeConfig,
    pub drift: DriftConfig,
    pub sensors: SensorConfig,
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
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(ConfigError(format!("{}: {e}", path.display()))),
    };
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ConfigError(format!("{}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError(format!(
            "{}: larger than 64 KiB",
            path.display()
        )));
    }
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
    fn keys_override_defaults() {
        let c = parse_config("[notifications]\ndrift = false\n[vulnerabilities]\nfetch = false\n")
            .unwrap();
        assert!(!c.notifications.drift && c.notifications.advisories && !c.vulnerabilities.fetch);
    }
}
