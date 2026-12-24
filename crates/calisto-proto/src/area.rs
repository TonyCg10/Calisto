//! The eight areas of protocol v1 and their wire names.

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
}

impl Area {
    pub const ALL: [Area; 8] = [
        Area::Overview,
        Area::Vulnerabilities,
        Area::Services,
        Area::Listeners,
        Area::Sensors,
        Area::Permissions,
        Area::Drift,
        Area::Reviews,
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
        }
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
    }
}
