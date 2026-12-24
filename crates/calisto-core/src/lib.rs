//! Calisto core: pure rules shared by the service and the command line.

pub mod config;
pub mod identity;
pub mod pipewire;
pub mod protected;
pub mod store;
pub mod time;

pub use config::{
    Config, ConfigError, DriftConfig, NoticeConfig, SensorConfig, VulnConfig, load_config,
    parse_config,
};
pub use identity::{Identity, identify};
pub use pipewire::{Graph, SensorUse, parse_stream};
pub use protected::is_protected;
pub use store::{AreaStore, Replaced, to_entries};
pub use time::{parse_rfc3339, rfc3339};
