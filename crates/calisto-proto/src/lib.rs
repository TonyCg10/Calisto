//! Calisto local protocol v1 to v8: wire types, bounds and codecs (see PROTOCOL.md).

mod action;
mod app;
mod area;
mod envelope;
mod flatpak_item;
mod hello;
mod items;
mod journal_item;
mod message;
mod net_item;
mod profile_item;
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
pub use hello::{AreaState, AreaStatus, Hello, Mode, NetDetail};
pub use items::{
    Attribution, DriftItem, DriftKind, Exposure, Item, ListenerItem, OverviewItem, PermSource,
    PermissionItem, Proto, Reach, ReviewItem, ReviewState, Scope, SensorItem, SensorKind,
    SensorVia, ServiceItem, SetBy, Severity, VulnSource, VulnerabilityItem,
};
pub use items::{
    OverviewConnections, OverviewDrift, OverviewListeners, OverviewPermissions, OverviewProfiles,
    OverviewReviews, OverviewSensors, OverviewServices, OverviewVulnerabilities,
};
pub use journal_item::{JournalItem, JournalState, JournalSummary};
pub use message::{Change, ErrorCode, Message, ProtocolError, decode_message, encode_message};
pub use net_item::{ConnectionItem, DestinationItem, ProgramRef};
pub use profile_item::{
    CandidateItem, FoundFolder, LastFailure, Launcher, PathMode, PortalKey, ProfileBusItem,
    ProfileBusPolicy, ProfileError, ProfileItem, ProfileKey, ProfilePathItem, ProfileValues,
    X11Rule, is_valid_profile_name,
};
pub use text::{bound_list, bound_text};

pub const PROTOCOL_VERSION: u32 = 1;
/// The version a v1-only client speaks; `LATEST_VERSION` adds actions.
pub const SUPPORTED_VERSIONS: &[u32] = &[1, 2, 3, 4, 5, 6, 7, 8];
pub const LATEST_VERSION: u32 = 8;
/// Addresses listed per `destinations` item; the rest is `addresses_more`.
pub const MAX_DEST_ADDRESSES: usize = 8;
/// Keys in one `destination_ack`.
pub const MAX_ACK_KEYS: usize = 64;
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

    fn fixture_dir_v3() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v3")
    }

    fn fixture_dir_v4() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v8")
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
            Area::Connections => go::<ConnectionItem>(item),
            Area::Destinations => go::<DestinationItem>(item),
            Area::Profiles => go::<ProfileItem>(item),
            Area::ProfileCandidates => go::<CandidateItem>(item),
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
    fn v3_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v3()), 7);
    }

    #[test]
    fn v4_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v4()), 8);
    }

    #[test]
    fn v1_and_v2_hellos_list_no_v3_area() {
        for (dir, version) in [
            (fixture_dir(), 1),
            (fixture_dir_v2(), 2),
            (fixture_dir_v3(), 3),
        ] {
            let text = std::fs::read_to_string(dir.join("hello.jsonl")).unwrap();
            for line in text.lines().filter(|l| l.contains(r#""type":"hello""#)) {
                if line.contains("request") {
                    continue;
                }
                let Message::Hello(hello) = decode_message(line.as_bytes()).unwrap().1 else {
                    panic!("not a hello: {line}");
                };
                assert!(hello.areas.keys().all(|a| a.min_version() <= version));
                assert!(hello.actions.iter().all(|k| k.min_version() <= version));
            }
        }
        assert!(!Area::for_version(2).contains(&Area::Destinations));
        assert!(Area::for_version(3).contains(&Area::Connections));
        assert!(!Area::for_version(3).contains(&Area::Profiles));
        assert!(!Area::for_version(3).contains(&Area::ProfileCandidates));
        assert!(Area::for_version(8).contains(&Area::ProfileCandidates));
        assert_eq!(
            ActionKind::ALL
                .iter()
                .filter(|k| k.min_version() == 8)
                .count(),
            7
        );
    }

    fn v4_line(request: &str) -> String {
        format!(r#"{{"version":8,"request":{request}}}"#)
    }

    fn act_line(version: u32, action: &str) -> String {
        format!(
            r#"{{"version":{version},"request":{{"type":"act","dry_run":false,"actions":[{action}]}}}}"#
        )
    }

    #[test]
    fn v4_actions_and_requests_are_refused_below_v4() {
        for action in [
            r#"{"kind":"profile_create","entry":"mpv.desktop"}"#,
            r#"{"kind":"profile_set","name":"mpv","key":"dri","value":true}"#,
            r#"{"kind":"profile_path","name":"mpv","path":"xdg-videos","mode":"ro"}"#,
            r#"{"kind":"profile_portal","name":"mpv","portal":"camera","on":true}"#,
            r#"{"kind":"profile_bus","name":"mpv","bus_name":"org.x.Y","policy":"talk"}"#,
            r#"{"kind":"profile_remove","name":"mpv"}"#,
            r#"{"kind":"panic","on":true}"#,
        ] {
            assert_eq!(
                decode_request(act_line(3, action).as_bytes())
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidRequest,
                "{action}"
            );
            assert!(
                decode_request(act_line(8, action).as_bytes()).is_ok(),
                "{action}"
            );
        }
        for line in [
            r#"{"version":3,"request":{"type":"profile_find","name":"mpv"}}"#,
            r#"{"version":3,"request":{"type":"get","area":"profiles"}}"#,
            r#"{"version":3,"request":{"type":"subscribe","areas":["profile_candidates"]}}"#,
        ] {
            assert_eq!(
                decode_request(line.as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{line}"
            );
        }
        assert!(
            decode_request(v4_line(r#"{"type":"profile_find","name":"mpv"}"#).as_bytes()).is_ok()
        );
    }

    #[test]
    fn v4_bad_profile_names_are_invalid_request() {
        let long = "a".repeat(64);
        for name in [
            "",
            "-a",
            "A",
            "a_b",
            "a b",
            "a/b",
            "../x",
            "é",
            long.as_str(),
        ] {
            for action in [
                format!(r#"{{"kind":"profile_set","name":"{name}","key":"network","value":true}}"#),
                format!(r#"{{"kind":"profile_path","name":"{name}","path":"/x","mode":null}}"#),
                format!(
                    r#"{{"kind":"profile_portal","name":"{name}","portal":"camera","on":true}}"#
                ),
                format!(
                    r#"{{"kind":"profile_bus","name":"{name}","bus_name":"a.b","policy":null}}"#
                ),
                format!(r#"{{"kind":"profile_remove","name":"{name}"}}"#),
            ] {
                assert_eq!(
                    decode_request(act_line(8, &action).as_bytes())
                        .unwrap_err()
                        .code,
                    ErrorCode::InvalidRequest,
                    "{action}"
                );
            }
            let find = format!(r#"{{"type":"profile_find","name":"{name}"}}"#);
            assert_eq!(
                decode_request(v4_line(&find).as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{find}"
            );
        }
    }

    #[test]
    fn v4_unknown_words_are_invalid_request() {
        for action in [
            r#"{"kind":"profile_portal","name":"mpv","portal":"location","on":true}"#,
            r#"{"kind":"profile_portal","name":"mpv","portal":"file_chooser","on":true}"#,
            r#"{"kind":"profile_set","name":"mpv","key":"x11","value":true}"#,
            r#"{"kind":"profile_path","name":"mpv","path":"/x","mode":"rwx"}"#,
            r#"{"kind":"profile_bus","name":"mpv","bus_name":"a.b","policy":"see"}"#,
            r#"{"kind":"panic","on":true,"extra":1}"#,
        ] {
            assert_eq!(
                decode_request(act_line(8, action).as_bytes())
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidRequest,
                "{action}"
            );
        }
    }

    #[test]
    fn v4_overview_profiles_is_absent_below_v4() {
        let text = std::fs::read_to_string(fixture_dir_v3().join("overview.jsonl")).unwrap();
        for line in text.lines() {
            let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap()
            else {
                panic!("not a snapshot");
            };
            let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
            assert_eq!(item.profiles, None);
            assert!(
                serde_json::to_value(&item)
                    .unwrap()
                    .get("profiles")
                    .is_none()
            );
        }
        let text = std::fs::read_to_string(fixture_dir_v4().join("overview.jsonl")).unwrap();
        let last = text.lines().last().unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(last.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.profiles, Some(None));
    }

    #[test]
    fn v3_overview_connections_is_absent_below_v3_and_null_when_not_ready() {
        let text = std::fs::read_to_string(fixture_dir().join("overview.jsonl")).unwrap();
        let line = text.lines().next().unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.connections, None);
        assert!(
            serde_json::to_value(&item)
                .unwrap()
                .get("connections")
                .is_none()
        );
        let null: OverviewItem = {
            let mut v = items[0].clone();
            v["connections"] = Value::Null;
            serde_json::from_value(v).unwrap()
        };
        assert_eq!(null.connections, Some(None));
        assert_eq!(
            serde_json::to_value(&null).unwrap()["connections"],
            Value::Null
        );
    }

    #[test]
    fn v3_calistod_detail_is_an_object() {
        let text = std::fs::read_to_string(fixture_dir_v3().join("hello.jsonl")).unwrap();
        let line = text
            .lines()
            .find(|l| l.contains(r#""service":"calistod""#))
            .unwrap();
        let Message::Hello(hello) = decode_message(line.as_bytes()).unwrap().1 else {
            panic!("not a hello");
        };
        let detail = hello.areas[&Area::Destinations].net_detail().unwrap();
        assert_eq!(detail.dropped, 0);
        assert_eq!(detail.programs[0], "tcp_connect");
    }

    fn v3_line(request: &str) -> String {
        format!(r#"{{"version":3,"request":{request}}}"#)
    }

    #[test]
    fn v3_app_needs_the_single_destinations_area_at_v3() {
        for request in [
            r#"{"type":"get","area":"connections","app":"flatpak:x"}"#,
            r#"{"type":"get","area":"listeners","app":"flatpak:x"}"#,
            r#"{"type":"subscribe","areas":["destinations","listeners"],"app":"flatpak:x"}"#,
            r#"{"type":"subscribe","areas":["destinations","destinations"],"app":"flatpak:x"}"#,
        ] {
            assert_eq!(
                decode_request(v3_line(request).as_bytes())
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidRequest,
                "{request}"
            );
        }
        let v2 =
            r#"{"version":2,"request":{"type":"get","area":"destinations","app":"flatpak:x"}}"#;
        assert_eq!(
            decode_request(v2.as_bytes()).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
        for request in [
            r#"{"type":"get","area":"destinations","app":"flatpak:x"}"#,
            r#"{"type":"subscribe","areas":["destinations"],"app":"flatpak:x"}"#,
        ] {
            assert!(
                decode_request(v3_line(request).as_bytes()).is_ok(),
                "{request}"
            );
        }
    }

    #[test]
    fn v3_destination_ack_takes_one_to_64_keys() {
        let line = |n: usize| {
            let keys = serde_json::to_string(&vec!["k"; n]).unwrap();
            v3_line(&format!(
                r#"{{"type":"act","dry_run":false,"actions":[{{"kind":"destination_ack","app":"a","keys":{keys}}}]}}"#
            ))
        };
        for n in [0, 65] {
            assert_eq!(
                decode_request(line(n).as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{n} keys"
            );
        }
        for n in [1, 64] {
            assert!(decode_request(line(n).as_bytes()).is_ok(), "{n} keys");
        }
    }

    #[test]
    fn v3_actions_are_refused_at_v2() {
        let line = r#"{"version":2,"request":{"type":"act","dry_run":false,"actions":[{"kind":"connection_notify","app":"a","on":true}]}}"#;
        assert_eq!(
            decode_request(line.as_bytes()).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn v1_hello_serialises_byte_identical() {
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
