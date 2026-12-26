//! The areas of protocols v1 to v9 and their wire names.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Overview,
    Vulnerabilities,
    Services,
    Listeners,
    Sensors,
    Permissions,
    Drift,
    Reviews,
    /// Protocol v2.
    Flatpak,
    /// Protocol v2.
    Journal,
    /// Protocol v3.
    Connections,
    /// Protocol v3.
    Destinations,
    /// Protocol v4.
    AurPending,
    /// Protocol v6.
    NetRules,
    /// Protocol v7.
    Scans,
    /// Protocol v7.
    Quarantine,
    /// Protocol v8.
    Profiles,
    /// Protocol v8.
    ProfileCandidates,
    /// Protocol v9.
    Appimages,
}

impl Area {
    pub const ALL: [Area; 19] = [
        Area::Overview,
        Area::Vulnerabilities,
        Area::Services,
        Area::Listeners,
        Area::Sensors,
        Area::Permissions,
        Area::Drift,
        Area::Reviews,
        Area::Flatpak,
        Area::Journal,
        Area::Connections,
        Area::Destinations,
        Area::AurPending,
        Area::NetRules,
        Area::Scans,
        Area::Quarantine,
        Area::Profiles,
        Area::ProfileCandidates,
        Area::Appimages,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Area::Overview => "overview",
            Area::Vulnerabilities => "vulnerabilities",
            Area::Services => "services",
            Area::Listeners => "listeners",
            Area::Sensors => "sensors",
            Area::Permissions => "permissions",
            Area::Drift => "drift",
            Area::Reviews => "reviews",
            Area::Flatpak => "flatpak",
            Area::Journal => "journal",
            Area::Connections => "connections",
            Area::Destinations => "destinations",
            Area::AurPending => "aur_pending",
            Area::NetRules => "net_rules",
            Area::Scans => "scans",
            Area::Quarantine => "quarantine",
            Area::Profiles => "profiles",
            Area::ProfileCandidates => "profile_candidates",
            Area::Appimages => "appimages",
        }
    }

    /// The first protocol version that serves the area.
    #[must_use]
    pub fn min_version(self) -> u32 {
        match self {
            Area::Scans | Area::Quarantine => 7,
            Area::AurPending => 4,
            Area::NetRules => 6,
            Area::Profiles | Area::ProfileCandidates => 8,
            Area::Appimages => 9,
            Area::Connections | Area::Destinations => 3,
            Area::Flatpak | Area::Journal => 2,
            _ => 1,
        }
    }

    /// The areas a peer at `version` may ask for.
    #[must_use]
    pub fn for_version(version: u32) -> Vec<Area> {
        Area::ALL
            .into_iter()
            .filter(|area| area.min_version() <= version)
            .collect()
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Area> {
        Area::ALL.into_iter().find(|area| area.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_match_serde() {
        for area in Area::ALL {
            assert_eq!(Area::from_name(area.name()), Some(area));
            assert_eq!(
                serde_json::to_string(&area).unwrap(),
                format!("\"{}\"", area.name())
            );
        }
        assert_eq!(Area::from_name("sensor"), None);
        assert_eq!(Area::Flatpak.min_version(), 2);
        assert_eq!(Area::Journal.min_version(), 2);
        assert_eq!(Area::Connections.min_version(), 3);
        assert_eq!(Area::Destinations.min_version(), 3);
        assert_eq!(Area::AurPending.min_version(), 4);
        assert_eq!(Area::NetRules.min_version(), 6);
        assert_eq!(Area::Scans.min_version(), 7);
        assert_eq!(Area::Quarantine.min_version(), 7);
        assert_eq!(Area::Profiles.min_version(), 8);
        assert_eq!(Area::ProfileCandidates.min_version(), 8);
        assert_eq!(Area::Appimages.min_version(), 9);
        assert_eq!(Area::Reviews.min_version(), 1);
    }
}
