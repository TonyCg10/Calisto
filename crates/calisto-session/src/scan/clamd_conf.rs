//! The `clamd.conf` Calisto writes for its sandboxed scanner (spec 4, "Configuration written").

use std::fmt::Write as _;

use super::engine::EngineSpec;

/// The whole file. Every key is fixed here; nothing comes from the system's `clamd.conf`.
#[must_use]
pub fn clamd_conf(spec: &EngineSpec) -> String {
    let mut conf = String::new();
    let mut line = |key: &str, value: &str| {
        let _ = writeln!(conf, "{key} {value}");
    };
    line("LocalSocket", &spec.socket().to_string_lossy());
    line("Foreground", "yes");
    line("DatabaseDirectory", &spec.database.to_string_lossy());
    // The sandbox's tmpfs: unpacked archives never reach a real disk.
    line("TemporaryDirectory", "/tmp");
    // A reload would hold two engines (about 2 GiB); a new database restarts the engine.
    line("ConcurrentDatabaseReload", "no");
    line("SelfCheck", "0");
    line("MaxThreads", "2");
    let max = format!("{}M", spec.max_file_mib);
    line("MaxFileSize", &max);
    line("MaxScanSize", &max);
    // Streams are not used: Calisto hands descriptors.
    line("StreamMaxLength", "1M");
    line("AlertExceedsMax", "yes");
    line("DetectPUA", "no");
    line("LogSyslog", "no");
    conf
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn the_configuration_has_exactly_the_spec_keys() {
        let spec = EngineSpec::new(Path::new("/run/user/1000/calisto/clamd"), 1024);
        let expected = "\
LocalSocket /run/user/1000/calisto/clamd/clamd.sock
Foreground yes
DatabaseDirectory /var/lib/clamav
TemporaryDirectory /tmp
ConcurrentDatabaseReload no
SelfCheck 0
MaxThreads 2
MaxFileSize 1024M
MaxScanSize 1024M
StreamMaxLength 1M
AlertExceedsMax yes
DetectPUA no
LogSyslog no
";
        assert_eq!(clamd_conf(&spec), expected);
        assert!(!expected.contains("User "));
    }
}
