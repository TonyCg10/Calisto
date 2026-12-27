//! Item types of the eight areas (PROTOCOL.md section 7 plus amendment A3; `reviews` from F2).

use serde::{Deserialize, Serialize};

use crate::{AppRef, Area, EngineState};

/// An item of one area, keyed inside it.
pub trait Item: Serialize {
    const AREA: Area;
    fn key(&self) -> &str;
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_zero(n: &u32) -> bool {
    *n == 0
}

macro_rules! words {
    ($(#[$m:meta])* $name:ident { $($variant:ident),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
    };
}

words!(Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown
});
words!(VulnSource {
    ArchTracker,
    Aur,
    Flatpak
});
words!(Scope { System, User });
words!(Proto { Tcp, Udp });
words!(
    /// Where a destination lies (protocol v3).
    Reach {
        Internet,
        Lan,
        Multicast
    }
);
words!(Exposure { Loopback, Lan, Any });
words!(Attribution { Full, OwnOnly });
words!(SensorKind {
    Camera,
    Microphone,
    Screen
});
words!(SensorVia {
    Pipewire,
    V4l2,
    Portal
});
words!(PermSource { Flatpak, Portal });
words!(SetBy { App, User, Global });
words!(ReviewState {
    Approved,
    Stale,
    Never
});
words!(DriftKind {
    UnitAdded,
    UnitEnabled,
    ListenerAdded,
    AutostartAdded,
    ForeignPackageAdded,
    SetuidAdded,
    PermissionGranted,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewVulnerabilities {
    pub total: Option<u32>,
    pub fixable: Option<u32>,
    pub data_as_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewSensors {
    pub camera: Option<u32>,
    pub microphone: Option<u32>,
    pub screen: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewListeners {
    pub any: Option<u32>,
    pub lan: Option<u32>,
    pub loopback: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewPermissions {
    pub broad: Option<u32>,
    pub orphan: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewDrift {
    pub last_day: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewServices {
    pub system_at_boot: Option<u32>,
    pub user_at_boot: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewReviews {
    /// Foreign packages with no approval on record.
    pub never: Option<u32>,
}

/// One item, key `overview`. A count is `None` (`null`) when its area is not ready.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewItem {
    pub key: String,
    pub vulnerabilities: OverviewVulnerabilities,
    pub sensors: OverviewSensors,
    pub listeners: OverviewListeners,
    pub permissions: OverviewPermissions,
    pub drift: OverviewDrift,
    pub services: OverviewServices,
    /// Added while version 1 is a draft; a service from before it sends none (`never: null`).
    #[serde(default)]
    pub reviews: OverviewReviews,
    /// Protocol v3 only: absent below it, `Some(None)` (`null`) while not ready.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_or_null"
    )]
    #[allow(clippy::option_option)] // absent, null and present are three wire states
    pub connections: Option<Option<OverviewConnections>>,
    /// Protocol v7 only: absent below it, `Some(None)` (`null`) while not ready.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_or_null"
    )]
    #[allow(clippy::option_option)] // absent, null and present are three wire states
    pub antivirus: Option<Option<OverviewAntivirus>>,
    /// Protocol v8 only: absent below it, `Some(None)` (`null`) while not ready.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_or_null"
    )]
    pub profiles: Option<Option<OverviewProfiles>>,
    /// Protocol v9 only: absent below it, `Some(None)` (`null`) while not ready.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_or_null"
    )]
    #[allow(clippy::option_option)] // absent, null and present are three wire states
    pub appimages: Option<Option<OverviewAppimages>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewAppimages {
    pub count: u32,
    pub updates: u32,
    pub reviews: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewAntivirus {
    pub state: EngineState,
    pub quarantined: u32,
    /// Signatures older than the configured days.
    pub old: bool,
    /// No complete daily pass for the configured days.
    pub late: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewProfiles {
    pub count: u32,
    pub running: u32,
    pub panic: bool,
    pub errors: u32,
    /// Protocol v11: the programs of a profile's own X server are installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x11_ready: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewConnections {
    pub apps: u32,
    pub destinations: u32,
    pub new: u32,
    pub learning: bool,
}

#[allow(clippy::option_option)] // absent, null and present are three wire states
fn present_or_null<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

impl OverviewItem {
    pub const KEY: &'static str = "overview";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityItem {
    pub key: String,
    pub package: String,
    pub installed: String,
    pub fixed: Option<String>,
    pub severity: Severity,
    pub kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub kinds_more: u32,
    pub advisories: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub advisories_more: u32,
    pub source: VulnSource,
    pub data_as_of: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceItem {
    pub key: String,
    pub unit: String,
    pub scope: Scope,
    pub description: String,
    pub package: Option<String>,
    pub enabled: String,
    pub active: String,
    pub at_boot: bool,
    pub required_by: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub required_by_more: u32,
    pub listens: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub listens_more: u32,
    pub protected: bool,
    /// Protocol v5 only (absent below it): the units the protected rule reaches, at most 32.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_by: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub protected_by_more: u32,
    /// Protocol v5 only (absent below it): at most 32.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_by: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub triggered_by_more: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerItem {
    pub key: String,
    pub proto: Proto,
    pub address: String,
    pub port: u16,
    pub exposure: Exposure,
    pub app: Option<AppRef>,
    pub pid: Option<u32>,
    pub attribution: Attribution,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorItem {
    pub key: String,
    pub kind: SensorKind,
    pub app: AppRef,
    pub pid: Option<u32>,
    pub since: String,
    pub via: SensorVia,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionItem {
    pub key: String,
    pub app: AppRef,
    pub source: PermSource,
    pub permission: String,
    pub value: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub value_more: u32,
    pub set_by: SetBy,
    pub broad: bool,
    pub installed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftItem {
    pub key: String,
    pub kind: DriftKind,
    pub subject: String,
    pub detail: String,
    pub first_seen: String,
}

/// One foreign package and its AUR approval, key = package base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewItem {
    pub key: String,
    pub pkgbase: String,
    pub installed: Option<String>,
    pub approved: Option<String>,
    pub approved_at: Option<String>,
    /// `stale`: the installed version is not the approved one.
    pub state: ReviewState,
    /// Rule ids; at most ten, so the 32-entry list bound never cuts it.
    pub accepted: Vec<String>,
    pub network_in_build: bool,
    /// Payload kinds; at most twelve.
    pub payload: Vec<String>,
}

macro_rules! item {
    ($ty:ty, $area:expr) => {
        impl Item for $ty {
            const AREA: Area = $area;
            fn key(&self) -> &str {
                &self.key
            }
        }
    };
}

item!(OverviewItem, Area::Overview);
item!(VulnerabilityItem, Area::Vulnerabilities);
item!(ServiceItem, Area::Services);
item!(ListenerItem, Area::Listeners);
item!(SensorItem, Area::Sensors);
item!(PermissionItem, Area::Permissions);
item!(DriftItem, Area::Drift);
item!(ReviewItem, Area::Reviews);
