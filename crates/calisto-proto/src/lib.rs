//! Calisto local protocol v1: wire types, bounds and codecs (see PROTOCOL.md).

mod app;
mod area;
mod envelope;
mod hello;
mod items;
mod message;
mod text;

pub use app::{AppKind, AppRef};
pub use area::Area;
pub use envelope::{Request, RequestEnvelope, decode_request, encode_request};
pub use hello::{AreaState, AreaStatus, Hello, Mode};
pub use items::{
    Attribution, DriftItem, DriftKind, Exposure, Item, ListenerItem, OverviewItem, PermSource,
    PermissionItem, Proto, ReviewItem, ReviewState, Scope, SensorItem, SensorKind, SensorVia,
    ServiceItem, SetBy, Severity, VulnSource, VulnerabilityItem,
};
pub use items::{
    OverviewDrift, OverviewListeners, OverviewPermissions, OverviewReviews, OverviewSensors,
    OverviewServices, OverviewVulnerabilities,
};
pub use message::{Change, ErrorCode, Message, ProtocolError, decode_message, encode_message};
pub use text::{bound_list, bound_text};

pub const PROTOCOL_VERSION: u32 = 1;
pub const SUPPORTED_VERSIONS: &[u32] = &[1];
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_ITEMS: usize = 2048;
pub const MAX_LIST: usize = 32;
pub const MAX_TEXT_UNITS: usize = 512;
pub const MAX_SUBSCRIBE_AREAS: usize = 8;

#[cfg(test)]
mod fixture_tests {
    use std::path::PathBuf;

    use serde_json::Value;

    use super::*;

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v1")
    }

    fn typed_round_trip(area: Area, item: &Value) {
        fn go<T: Item + serde::de::DeserializeOwned>(item: &Value) {
            let typed: T = serde_json::from_value(item.clone()).expect("typed item");
            assert_eq!(&serde_json::to_value(&typed).unwrap(), item);
        }
        match area {
            Area::Overview => go::<OverviewItem>(item),
            Area::Vulnerabilities => go::<VulnerabilityItem>(item),
            Area::Services => go::<ServiceItem>(item),
            Area::Listeners => go::<ListenerItem>(item),
            Area::Sensors => go::<SensorItem>(item),
            Area::Permissions => go::<PermissionItem>(item),
            Area::Drift => go::<DriftItem>(item),
            Area::Reviews => go::<ReviewItem>(item),
        }
    }

    #[test]
    fn fixtures_round_trip() {
        let mut files = 0;
        for entry in std::fs::read_dir(fixture_dir()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            files += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let original: Value = serde_json::from_str(line).unwrap();
                if original.get("request").is_some() {
                    let request = decode_request(line.as_bytes()).unwrap();
                    let again: Value = serde_json::from_slice(&encode_request(&request)).unwrap();
                    assert_eq!(again, original, "{}: {line}", path.display());
                } else {
                    let (version, message) = decode_message(line.as_bytes()).unwrap();
                    let again: Value =
                        serde_json::from_slice(&encode_message(version, &message)).unwrap();
                    assert_eq!(again, original, "{}: {line}", path.display());
                    if let Message::Snapshot { area, items, .. } = &message {
                        for item in items {
                            typed_round_trip(*area, item);
                        }
                    }
                    if let Message::Changes { area, changes, .. } = &message {
                        for change in changes {
                            if let Change::Upsert { item, .. } = change {
                                typed_round_trip(*area, item);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(files, 10);
    }

    #[test]
    fn errors_fixture_has_one_line_per_code() {
        let text = std::fs::read_to_string(fixture_dir().join("errors.jsonl")).unwrap();
        let codes: Vec<ErrorCode> = text
            .lines()
            .map(|l| match decode_message(l.as_bytes()).unwrap().1 {
                Message::Error(e) => e.code,
                other => panic!("not an error: {other:?}"),
            })
            .collect();
        assert_eq!(codes.len(), 6);
    }
}
