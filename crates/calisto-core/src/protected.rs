//! The protected unit list (DESIGN.md section 8): no action ever targets these.

const PROTECTED: &[&str] = &[
    "greetd.service",
    "systemd-logind.service",
    "dbus.service",
    "dbus-broker.service",
    "polkit.service",
    "NetworkManager.service",
    "systemd-resolved.service",
    "systemd-journald.service",
    "niri.service",
    "celestina.service",
    "calistod.service",
    "calisto-session.service",
];

#[must_use]
pub fn is_protected(unit: &str) -> bool {
    PROTECTED.contains(&unit) || (unit.starts_with("user@") && unit.ends_with(".service"))
}

#[cfg(test)]
mod protected_tests {
    use super::*;

    #[test]
    fn every_protected_unit_is_protected() {
        for unit in PROTECTED {
            assert!(is_protected(unit), "{unit}");
        }
        assert!(is_protected("user@1000.service"));
    }

    #[test]
    fn sshd_is_not_protected() {
        assert!(!is_protected("sshd.service"));
        assert!(!is_protected("user@.socket"));
    }
}
