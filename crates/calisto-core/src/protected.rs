//! The protected unit list (DESIGN.md section 8): no action ever targets these.

/// DESIGN.md section 8 plus the six names of F6-1.
pub(crate) const NAMED: &[&str] = &[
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
    "systemd-udevd.service",
    "systemd-user-sessions.service",
    "getty@tty1.service",
    "wpa_supplicant.service",
    "iwd.service",
    "polkit-agent-helper.socket",
];

#[must_use]
pub fn is_protected(unit: &str) -> bool {
    NAMED.contains(&unit) || (unit.starts_with("user@") && unit.ends_with(".service"))
}

/// [`is_protected`] or an entry of `[protected] units` in the configuration; nothing shortens the list.
#[must_use]
pub fn is_protected_with(unit: &str, extra: &[String]) -> bool {
    is_protected(unit) || extra.iter().any(|e| e == unit)
}

const NETWORK_EXTRA: &[&str] = &[
    "systemd-networkd.service",
    "systemd-timesyncd.service",
    "chronyd.service",
    "dhcpcd.service",
    "ModemManager.service",
];

/// Units no network rule may target: the protected list plus link and clock daemons (F7 B4).
#[must_use]
pub fn is_network_protected(unit: &str) -> bool {
    is_protected(unit) || NETWORK_EXTRA.contains(&unit)
}

/// Every named unit of `is_network_protected`, for lists shown to people; `user@` units are a pattern.
pub fn network_protected_units() -> impl Iterator<Item = &'static str> {
    NAMED.iter().chain(NETWORK_EXTRA).copied()
}

#[cfg(test)]
mod protected_tests {
    use super::*;

    #[test]
    fn every_protected_unit_is_protected() {
        for unit in NAMED {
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
