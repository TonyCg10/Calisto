//! Calisto local protocol v1: wire types, bounds and codecs (see PROTOCOL.md).

mod action;
mod app;
mod area;
mod envelope;
mod flatpak_item;
mod hello;
mod items;
mod journal_item;
mod message;
mod text;

pub use action::{
    Action, ActionKind, ActionResult, Effect, EntryState, Reason, ResultStatus, Warning,
};
pub use app::{AppKind, AppRef};
pub use area::Area;
pub use envelope::{Request, RequestEnvelope, decode_request, encode_request};
pub use flatpak_item::{
    Bus, BusEntry, BusPolicy, ContextEntry, EntryMode, EnvEntry, FlatpakItem, Origin, Permission,
};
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
pub use journal_item::{JournalItem, JournalState, JournalSummary};
pub use message::{Change, ErrorCode, Message, ProtocolError, decode_message, encode_message};
pub use text::{bound_list, bound_text};

pub const PROTOCOL_VERSION: u32 = 1;
/// The version a v1-only client speaks; `LATEST_VERSION` adds actions.
pub const SUPPORTED_VERSIONS: &[u32] = &[1, 2];
pub const LATEST_VERSION: u32 = 2;
pub const MAX_ACTIONS: usize = 64;
/// Bounds of the `flatpak` area (PROTOCOL-V2.md): list entries and `raw` bytes.
pub const MAX_FLATPAK_LIST: usize = 256;
pub const MAX_RAW_BYTES: usize = 8 * 1024;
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

    fn fixture_dir_v2() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v2")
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
            Area::Flatpak => go::<FlatpakItem>(item),
            Area::Journal => go::<JournalItem>(item),
        }
    }

    #[test]
    fn fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir()), 10);
    }

    #[test]
    fn v2_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v2()), 6);
    }

    #[test]
    fn v2_v1_hello_serialises_byte_identical() {
        let text = std::fs::read_to_string(fixture_dir().join("hello.jsonl")).unwrap();
        let line = text.lines().last().unwrap();
        let (version, message) = decode_message(line.as_bytes()).unwrap();
        assert_eq!(version, 1);
        assert_eq!(
            String::from_utf8(encode_message(1, &message)).unwrap(),
            format!("{line}\n")
        );
    }

    #[test]
    fn v2_act_with_none_or_65_actions_is_invalid() {
        let one = r#"{"kind":"drift_ack","key":"k"}"#;
        let line = |n: usize| {
            format!(
                r#"{{"version":2,"request":{{"type":"act","dry_run":false,"actions":[{}]}}}}"#,
                vec![one; n].join(",")
            )
        };
        for n in [0, 65] {
            let e = decode_request(line(n).as_bytes()).unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidRequest, "{n} actions");
        }
        assert!(decode_request(line(1).as_bytes()).is_ok());
        assert!(decode_request(line(64).as_bytes()).is_ok());
    }

    #[test]
    fn v2_unknown_kind_or_field_is_invalid() {
        for body in [
            r#"{"kind":"format_disk"}"#,
            r#"{"kind":"drift_ack","key":"k","extra":1}"#,
            r#"{"kind":"flatpak_reset"}"#,
        ] {
            let line = format!(
                r#"{{"version":2,"request":{{"type":"act","dry_run":false,"actions":[{body}]}}}}"#
            );
            assert_eq!(
                decode_request(line.as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{body}"
            );
        }
    }

    #[test]
    fn v2_v1_peers_cannot_use_v2_areas_or_requests() {
        for line in [
            r#"{"version":1,"request":{"type":"get","area":"flatpak"}}"#,
            r#"{"version":1,"request":{"type":"subscribe","areas":["sensors","journal"]}}"#,
            r#"{"version":1,"request":{"type":"undo","id":"j-000001"}}"#,
            r#"{"version":1,"request":{"type":"act","dry_run":true,"actions":[{"kind":"drift_ack","key":"k"}]}}"#,
        ] {
            assert_eq!(
                decode_request(line.as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{line}"
            );
        }
        assert!(
            decode_request(br#"{"version":2,"request":{"type":"get","area":"flatpak"}}"#).is_ok()
        );
    }

    fn round_trip_dir(dir: &std::path::Path) -> usize {
        let mut files = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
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
        files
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
