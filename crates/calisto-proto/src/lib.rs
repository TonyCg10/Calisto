//! Calisto local protocol v1 to v11: wire types, bounds and codecs (see PROTOCOL.md).

mod action;
mod app;
mod appimage_item;
mod area;
mod envelope;
mod flatpak_item;
mod handed_item;
mod hello;
mod items;
mod journal_item;
mod message;
mod net_item;
mod pending_item;
mod profile_item;
mod rule_item;
mod scan_item;
mod text;

pub use action::{
    Action, ActionKind, ActionResult, AppimageVersions, Effect, EntryState, Grants, Reason,
    ResultStatus, UnitOp, UnitStateWire, Warning, valid_unit_name,
};
pub use app::{AppKind, AppRef};
pub use appimage_item::{
    AppimageItem, CheckResult, InspectSignature, InspectUpdate, Inspected, Installed, Job,
    JobFailure, JobKind, JobPhase, PinRelation, Previous, Proposal, Review, ReviewKind, Scan,
    ScanState, Signature, SignatureState, Update, UpdateKind, VersionRelation,
};
pub use area::Area;
pub use envelope::{
    Request, RequestEnvelope, decode_request, encode_request, is_quarantine_id, is_sha256_hex,
};
pub use flatpak_item::{
    Bus, BusEntry, BusPolicy, ContextEntry, EntryMode, EnvEntry, FlatpakItem, Origin, Permission,
};
pub use handed_item::{HandedItem, HandedKind};
pub use hello::{AreaState, AreaStatus, Hello, Mode, NetDetail};
pub use items::{
    Attribution, DriftItem, DriftKind, Exposure, Item, ListenerItem, OverviewItem, PermSource,
    PermissionItem, Proto, Reach, ReviewItem, ReviewState, Scope, SensorItem, SensorKind,
    SensorVia, ServiceItem, SetBy, Severity, VulnSource, VulnerabilityItem,
};
pub use items::{
    OverviewAntivirus, OverviewAppimages, OverviewConnections, OverviewDrift, OverviewListeners,
    OverviewPermissions, OverviewProfiles, OverviewReviews, OverviewSensors, OverviewServices,
    OverviewVulnerabilities,
};
pub use journal_item::{JournalItem, JournalState, JournalSummary};
pub use message::{
    Change, ErrorCode, Message, ProtocolError, REFUSAL_REASONS, decode_message, encode_message,
};
pub use net_item::{ConnectionItem, DestinationItem, ProgramRef};
pub use pending_item::{PendingHost, PendingKind, PendingReview, PendingSeverity, PendingWarning};
pub use profile_item::{
    CandidateItem, FoundFolder, LastFailure, Launcher, PathMode, PortalKey, ProfileBusItem,
    ProfileBusPolicy, ProfileError, ProfileItem, ProfileKey, ProfilePathItem, ProfileValues,
    X11Rule, is_valid_profile_name,
};
pub use rule_item::{
    AddrDest, BlockWhy, NameDest, NetRuleItem, NetRulesEntry, PendingItem, RevertWhy, RevertedItem,
    RuleDest, RuleState,
};
pub use scan_item::{
    AllowEntry, AllowItem, EngineState, QuarantineItem, QuarantineState, ScanDaily, ScanEngineItem,
    ScanHistoryItem, ScanJob, ScanKind, ScanWhat, Signatures, WatchKind, WatchedPath,
};
pub use text::{bound_list, bound_text};

pub const PROTOCOL_VERSION: u32 = 1;
/// The version a v1-only client speaks; `LATEST_VERSION` adds actions.
pub const SUPPORTED_VERSIONS: &[u32] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
pub const LATEST_VERSION: u32 = 11;
/// Addresses listed per `destinations` item; the rest is `addresses_more`.
pub const MAX_DEST_ADDRESSES: usize = 8;
/// Net rule ids and change ids are short; these bound what a request may carry (protocol v6).
pub const MAX_RULE_NAME: usize = 253;
pub const MAX_RULE_ADDR: usize = 64;
/// Keys in one `destination_ack`.
pub const MAX_ACK_KEYS: usize = 64;
pub const MAX_ACTIONS: usize = 64;
/// Documents in one `handed` answer and ids in one `handed_withdraw`, and bytes of one id (protocol v10).
pub const MAX_HANDED: usize = 256;
pub const MAX_HANDED_ID: usize = 64;
/// Bytes of a path in a `scan` request or a scan-path action (protocol v7).
pub const MAX_PATH_BYTES: usize = 4096;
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
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v4")
    }

    fn fixture_dir_v5() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v5")
    }

    fn fixture_dir_v6() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v6")
    }

    fn fixture_dir_v7() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v7")
    }

    fn fixture_dir_v8() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v8")
    }

    fn fixture_dir_v9() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v9")
    }

    fn fixture_dir_v10() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v10")
    }

    fn fixture_dir_v11() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto/fixtures/v11")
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
            Area::Scans if item["key"] == ScanEngineItem::KEY => go::<ScanEngineItem>(item),
            Area::Scans => go::<ScanHistoryItem>(item),
            Area::Quarantine
                if item["key"]
                    .as_str()
                    .is_some_and(|k| k.starts_with("allow:")) =>
            {
                go::<AllowItem>(item);
            }
            Area::Quarantine => go::<QuarantineItem>(item),
            Area::AurPending => go::<PendingReview>(item),
            Area::NetRules => go::<NetRulesEntry>(item),
            Area::Profiles => go::<ProfileItem>(item),
            Area::ProfileCandidates => go::<CandidateItem>(item),
            Area::Appimages => go::<AppimageItem>(item),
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
        assert_eq!(round_trip_dir(&fixture_dir_v4()), 5);
    }

    #[test]
    fn v5_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v5()), 6);
    }

    #[test]
    fn v6_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v6()), 6);
    }

    #[test]
    fn v7_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v7()), 7);
    }

    #[test]
    fn v8_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v8()), 8);
    }

    #[test]
    fn v9_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v9()), 8);
    }

    #[test]
    fn v10_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v10()), 6);
    }

    #[test]
    fn v11_fixtures_round_trip() {
        assert_eq!(round_trip_dir(&fixture_dir_v11()), 6);
    }

    #[test]
    fn v1_to_v9_hellos_list_no_handed_kind() {
        for dir in [
            fixture_dir(),
            fixture_dir_v2(),
            fixture_dir_v3(),
            fixture_dir_v4(),
            fixture_dir_v5(),
            fixture_dir_v6(),
            fixture_dir_v7(),
            fixture_dir_v8(),
            fixture_dir_v9(),
        ] {
            let text = std::fs::read_to_string(dir.join("hello.jsonl")).unwrap();
            assert!(!text.contains("handed"), "{}", dir.display());
        }
        assert_eq!(ActionKind::HandedWithdraw.min_version(), 10);
    }

    fn withdraw(version: u32, ids: &str) -> String {
        v9_line(
            version,
            &v9_act(&format!(
                r#"{{"kind":"handed_withdraw","name":"obsidian",{ids}}}"#
            )),
        )
    }

    #[test]
    fn handed_needs_version_10() {
        for version in 1..10 {
            assert_invalid(&v9_line(version, r#"{"type":"handed","name":"obsidian"}"#));
            assert_invalid(&withdraw(version, r#""ids":null"#));
        }
        decode_request(v9_line(10, r#"{"type":"handed","name":"obsidian"}"#).as_bytes()).unwrap();
        decode_request(withdraw(10, r#""ids":null"#).as_bytes()).unwrap();
    }

    #[test]
    fn handed_names_and_ids_are_bounded() {
        assert_invalid(&v9_line(10, r#"{"type":"handed","name":"../x"}"#));
        let ids = |n: usize, id: &str| {
            format!(r#""ids":{}"#, serde_json::to_string(&vec![id; n]).unwrap())
        };
        let long = "a".repeat(64);
        decode_request(withdraw(10, &ids(256, &long)).as_bytes()).unwrap();
        for bad in [
            ids(0, "a"),
            ids(257, "a"),
            ids(1, "a/b"),
            ids(1, ""),
            ids(1, &"a".repeat(65)),
        ] {
            assert_invalid(&withdraw(10, &bad));
        }
    }

    // `null` means everything, so a forgotten field must not mean it too.
    #[test]
    fn a_withdrawal_without_ids_is_refused() {
        assert_invalid(&v9_line(
            10,
            &v9_act(r#"{"kind":"handed_withdraw","name":"obsidian"}"#),
        ));
    }

    #[test]
    fn v1_to_v8_hellos_list_no_v9_area_or_kind() {
        for dir in [
            fixture_dir(),
            fixture_dir_v2(),
            fixture_dir_v3(),
            fixture_dir_v4(),
            fixture_dir_v5(),
            fixture_dir_v6(),
            fixture_dir_v7(),
            fixture_dir_v8(),
        ] {
            let text = std::fs::read_to_string(dir.join("hello.jsonl")).unwrap();
            assert!(!text.contains("appimage"), "{}", dir.display());
        }
        for version in 1..9 {
            assert!(!Area::for_version(version).contains(&Area::Appimages));
            assert!(
                ActionKind::ALL
                    .iter()
                    .filter(|kind| kind.min_version() <= version)
                    .all(|kind| !serde_json::to_string(kind).unwrap().contains("appimage"))
            );
        }
    }

    fn v9_line(version: u32, request: &str) -> String {
        format!(r#"{{"version":{version},"request":{request}}}"#)
    }

    fn v9_act(action: &str) -> String {
        format!(r#"{{"type":"act","dry_run":false,"actions":[{action}]}}"#)
    }

    fn v9_install(path: &str, sha256: &str) -> String {
        v9_act(&format!(
            r#"{{"kind":"appimage_install","path":"{path}","sha256":"{sha256}","replace":false,"grants":{{"network":false,"dri":false,"pulseaudio":false}}}}"#
        ))
    }

    fn assert_invalid(line: &str) {
        assert_eq!(
            decode_request(line.as_bytes()).unwrap_err().code,
            ErrorCode::InvalidRequest,
            "{line}"
        );
    }

    #[test]
    fn v9_requests_and_actions_are_refused_below_v9() {
        for request in [
            r#"{"type":"get","area":"appimages"}"#.to_owned(),
            r#"{"type":"subscribe","areas":["appimages"]}"#.to_owned(),
            r#"{"type":"appimage_inspect","path":"/a"}"#.to_owned(),
            r#"{"type":"appimage_check","name":null}"#.to_owned(),
            v9_act(r#"{"kind":"appimage_remove","name":"krita"}"#),
            v9_install("/a", &"a".repeat(64)),
        ] {
            for version in 1..9 {
                assert_invalid(&v9_line(version, &request));
            }
            assert!(decode_request(v9_line(9, &request).as_bytes()).is_ok());
        }
    }

    #[test]
    fn v9_bad_names_paths_and_digests_are_invalid_request() {
        let long = "a".repeat(64);
        for name in ["", "-a", "Krita", "a_b", "a.b", "a/b", "..", &long] {
            assert_invalid(&v9_line(
                9,
                &format!(r#"{{"type":"appimage_check","name":"{name}"}}"#),
            ));
            for kind in [
                "update",
                "rollback",
                "remove",
                "key_reject",
                "cancel",
                "dismiss",
            ] {
                assert_invalid(&v9_line(
                    9,
                    &v9_act(&format!(r#"{{"kind":"appimage_{kind}","name":"{name}"}}"#)),
                ));
            }
            assert_invalid(&v9_line(
                9,
                &v9_act(&format!(
                    r#"{{"kind":"appimage_key_accept","name":"{name}","fingerprint":null,"typed":"a"}}"#
                )),
            ));
        }
        let sha = "a".repeat(64);
        for path in ["", "a", "./a", "~/a", r"/a "] {
            assert_invalid(&v9_line(
                9,
                &format!(r#"{{"type":"appimage_inspect","path":"{path}"}}"#),
            ));
            assert_invalid(&v9_line(9, &v9_install(path, &sha)));
        }
        for digest in ["a".repeat(63), "A".repeat(64)] {
            assert_invalid(&v9_line(9, &v9_install("/a", &digest)));
        }
    }

    #[test]
    fn v9_overview_appimages_is_absent_below_v9() {
        let text = std::fs::read_to_string(fixture_dir_v8().join("overview.jsonl")).unwrap();
        let line = text.lines().next().unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.appimages, None);
        assert!(
            serde_json::to_value(&item)
                .unwrap()
                .get("appimages")
                .is_none()
        );
    }

    /// A peer below v6 sees no `net_rules` area, no net request, no `blocked`, `cut`, `blockable`
    /// or `why`: the encoder's v6 items carry them, and the service strips them for older peers
    /// (the session's `strip_overview`); here the protocol side of that rule.
    #[test]
    fn older_versions_see_no_f7_field() {
        for version in [1, 2, 3, 4, 5] {
            assert!(
                !Area::for_version(version).contains(&Area::NetRules),
                "{version}"
            );
            for request in [
                r#"{"type":"get","area":"net_rules"}"#,
                r#"{"type":"subscribe","areas":["net_rules"]}"#,
                r#"{"type":"net_rule_add","app":"desktop:a","dest":null}"#,
                r#"{"type":"net_rule_remove","id":"n1"}"#,
                r#"{"type":"net_keep","change":"0123456789abcdef0123456789abcdef"}"#,
                r#"{"type":"net_revert","change":"0123456789abcdef0123456789abcdef"}"#,
                r#"{"type":"net_resume"}"#,
            ] {
                let line = format!(r#"{{"version":{version},"request":{request}}}"#);
                assert_eq!(
                    decode_request(line.as_bytes()).unwrap_err().code,
                    ErrorCode::InvalidRequest,
                    "{line}"
                );
            }
        }
        // Unchanged items serialise without any new field.
        let text = std::fs::read_to_string(fixture_dir_v3().join("destinations.jsonl")).unwrap();
        let line = text.lines().nth(1).unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: DestinationItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.blocked, None);
        assert!(
            serde_json::to_value(&item)
                .unwrap()
                .get("blocked")
                .is_none()
        );
        let text = std::fs::read_to_string(fixture_dir_v3().join("connections.jsonl")).unwrap();
        let line = text.lines().nth(1).unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: ConnectionItem = serde_json::from_value(items[0].clone()).unwrap();
        assert!(item.blockable && item.cut.is_none() && item.why.is_none());
        let value = serde_json::to_value(&item).unwrap();
        for field in ["cut", "blockable", "why"] {
            assert!(value.get(field).is_none(), "{field}");
        }
        let text = std::fs::read_to_string(fixture_dir_v3().join("hello.jsonl")).unwrap();
        assert!(!text.contains("net_rules") && !text.contains("enforce"));
    }

    #[test]
    fn valid_unit_name_table() {
        for ok in [
            "avahi-daemon.service",
            "getty@tty1.service",
            "dbus-org.freedesktop.login1.service",
            "avahi-daemon.socket",
            "fstrim.timer",
        ] {
            assert!(valid_unit_name(ok), "{ok}");
        }
        let long = format!("{}.service", "a".repeat(249));
        assert_eq!(long.len(), 257);
        let max = format!("{}.service", "a".repeat(248));
        assert!(valid_unit_name(&max));
        for bad in [
            "",
            "a/b.service",
            "../x.service",
            "x.mount",
            "foo@.service",
            "a\u{0}.service",
            "a b.service",
            ".service",
            "x.service.d",
            &long,
        ] {
            assert!(!valid_unit_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn v5_unit_actions_need_v5_and_a_valid_name() {
        let line = |version: u32, unit: &str| {
            format!(
                r#"{{"version":{version},"request":{{"type":"act","dry_run":true,"actions":[{{"kind":"unit_stop","scope":"system","unit":"{unit}"}}]}}}}"#
            )
        };
        assert!(decode_request(line(5, "a.service").as_bytes()).is_ok());
        for (version, unit) in [
            (4, "a.service"),
            (3, "a.service"),
            (5, "a/b.service"),
            (5, "x.mount"),
        ] {
            assert_eq!(
                decode_request(line(version, unit).as_bytes())
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidRequest,
                "{version} {unit}"
            );
        }
    }

    #[test]
    fn v5_service_fields_are_absent_below_v5() {
        let text = std::fs::read_to_string(fixture_dir().join("services.jsonl")).unwrap();
        let line = text.lines().find(|l| l.contains("snapshot")).unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: ServiceItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.protected_by, None);
        assert_eq!(item.triggered_by, None);
        let wire = serde_json::to_value(&item).unwrap();
        for field in [
            "protected_by",
            "protected_by_more",
            "triggered_by",
            "triggered_by_more",
        ] {
            assert!(wire.get(field).is_none(), "{field}");
        }
    }

    #[test]
    fn v3_hello_lists_no_unit_action() {
        assert!(
            ActionKind::ALL
                .iter()
                .filter(|k| k.min_version() <= 3)
                .all(|k| !matches!(
                    k,
                    ActionKind::UnitDisable | ActionKind::UnitMask | ActionKind::UnitStop
                ))
        );
        assert_eq!(round_trip_dir(&fixture_dir_v7()), 7);
    }

    #[test]
    fn v1_to_v3_hellos_list_no_later_area_or_action() {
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
        assert!(!Area::for_version(7).contains(&Area::Profiles));
        assert!(!Area::for_version(7).contains(&Area::ProfileCandidates));
        assert!(Area::for_version(8).contains(&Area::ProfileCandidates));
        assert_eq!(
            ActionKind::ALL
                .iter()
                .filter(|k| k.min_version() == 8)
                .count(),
            7
        );
    }

    fn v8_line(request: &str) -> String {
        format!(r#"{{"version":8,"request":{request}}}"#)
    }

    fn act_line(version: u32, action: &str) -> String {
        format!(
            r#"{{"version":{version},"request":{{"type":"act","dry_run":false,"actions":[{action}]}}}}"#
        )
    }

    #[test]
    fn v8_actions_and_requests_are_refused_below_v8() {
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
                decode_request(act_line(7, action).as_bytes())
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
            decode_request(v8_line(r#"{"type":"profile_find","name":"mpv"}"#).as_bytes()).is_ok()
        );
    }

    #[test]
    fn v8_bad_profile_names_are_invalid_request() {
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
                decode_request(v8_line(&find).as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{find}"
            );
        }
    }

    #[test]
    fn v8_unknown_words_are_invalid_request() {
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
    fn v8_overview_profiles_is_absent_below_v8() {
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
        let text = std::fs::read_to_string(fixture_dir_v8().join("overview.jsonl")).unwrap();
        let last = text.lines().last().unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(last.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.profiles, Some(None));
    }

    #[test]
    fn v1_to_v6_hellos_list_no_v7_area_or_kind() {
        for (dir, version) in [
            (fixture_dir(), 1),
            (fixture_dir_v2(), 2),
            (fixture_dir_v3(), 3),
            (fixture_dir_v4(), 4),
            (fixture_dir_v5(), 5),
            (fixture_dir_v6(), 6),
        ] {
            let text = std::fs::read_to_string(dir.join("hello.jsonl")).unwrap();
            for line in text.lines().filter(|l| !l.contains("request")) {
                let Message::Hello(hello) = decode_message(line.as_bytes()).unwrap().1 else {
                    panic!("not a hello: {line}");
                };
                assert!(hello.areas.keys().all(|a| a.min_version() <= version));
                assert!(hello.actions.iter().all(|k| k.min_version() <= version));
            }
        }
        assert!(!Area::for_version(6).contains(&Area::Scans));
        assert!(Area::for_version(7).contains(&Area::Quarantine));
    }

    #[test]
    fn v7_overview_antivirus_is_absent_below_v7_and_null_when_not_ready() {
        let text = std::fs::read_to_string(fixture_dir_v3().join("overview.jsonl")).unwrap();
        let line = text.lines().next().unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.antivirus, None);
        assert!(
            serde_json::to_value(&item)
                .unwrap()
                .get("antivirus")
                .is_none()
        );
        let text = std::fs::read_to_string(fixture_dir_v7().join("overview.jsonl")).unwrap();
        let line = text.lines().last().unwrap();
        let (_, Message::Snapshot { items, .. }) = decode_message(line.as_bytes()).unwrap() else {
            panic!("not a snapshot");
        };
        let item: OverviewItem = serde_json::from_value(items[0].clone()).unwrap();
        assert_eq!(item.antivirus, Some(None));
    }

    fn v7_line(request: &str) -> String {
        format!(r#"{{"version":7,"request":{request}}}"#)
    }

    fn invalid_at_v7(request: &str) {
        assert_eq!(
            decode_request(v7_line(request).as_bytes())
                .unwrap_err()
                .code,
            ErrorCode::InvalidRequest,
            "{request}"
        );
    }

    #[test]
    fn v7_scan_path_rules() {
        invalid_at_v7(r#"{"type":"scan","what":"quick","path":"/home/u"}"#);
        invalid_at_v7(r#"{"type":"scan","what":"daily","path":"/home/u"}"#);
        invalid_at_v7(r#"{"type":"scan","what":"path"}"#);
        invalid_at_v7(r#"{"type":"scan","what":"path","path":""}"#);
        invalid_at_v7(r#"{"type":"scan","what":"path","path":"/a\u0000b"}"#);
        invalid_at_v7(r#"{"type":"scan","what":"other"}"#);
        invalid_at_v7(r#"{"type":"scan_stop","x":1}"#);
        let long = format!(
            r#"{{"type":"scan","what":"path","path":"/{}"}}"#,
            "a".repeat(4096)
        );
        invalid_at_v7(&long);
        let edge = format!(
            r#"{{"type":"scan","what":"path","path":"/{}"}}"#,
            "a".repeat(4095)
        );
        assert!(decode_request(v7_line(&edge).as_bytes()).is_ok());
        assert!(decode_request(v7_line(r#"{"type":"scan_stop"}"#).as_bytes()).is_ok());
    }

    #[test]
    fn v7_requests_and_actions_are_refused_below_v7() {
        for request in [
            r#"{"type":"scan","what":"quick"}"#,
            r#"{"type":"scan_stop"}"#,
            r#"{"type":"get","area":"scans"}"#,
            r#"{"type":"subscribe","areas":["quarantine"]}"#,
            r#"{"type":"act","dry_run":false,"actions":[{"kind":"scan_path_add","path":"/home/u/x"}]}"#,
        ] {
            for version in 1..7 {
                let line = format!(r#"{{"version":{version},"request":{request}}}"#);
                assert_eq!(
                    decode_request(line.as_bytes()).unwrap_err().code,
                    ErrorCode::InvalidRequest,
                    "{line}"
                );
            }
        }
    }

    #[test]
    fn v7_quarantine_ids_must_be_q_and_six_digits() {
        for id in [
            "q-1",
            "q-0000001",
            "q-00000a",
            "Q-000001",
            "j-000001",
            "q-000001/..",
            "",
        ] {
            for kind in [
                format!(r#"{{"kind":"quarantine_restore","id":"{id}","allow":false}}"#),
                format!(r#"{{"kind":"quarantine_move","id":"{id}"}}"#),
            ] {
                invalid_at_v7(&format!(
                    r#"{{"type":"act","dry_run":false,"actions":[{kind}]}}"#
                ));
            }
        }
        let ok = r#"{"type":"act","dry_run":false,"actions":[{"kind":"quarantine_move","id":"q-000123"}]}"#;
        assert!(decode_request(v7_line(ok).as_bytes()).is_ok());
    }

    #[test]
    fn v7_allow_revoke_and_path_actions_are_checked() {
        let sha = "a".repeat(64);
        for action in [
            format!(
                r#"{{"kind":"scan_allow_revoke","sha256":"{}","signature":"X"}}"#,
                "a".repeat(63)
            ),
            format!(
                r#"{{"kind":"scan_allow_revoke","sha256":"{}","signature":"X"}}"#,
                "A".repeat(64)
            ),
            format!(r#"{{"kind":"scan_allow_revoke","sha256":"{sha}","signature":""}}"#),
            r#"{"kind":"scan_path_add","path":""}"#.to_string(),
            r#"{"kind":"scan_path_remove","path":"/a\u0000"}"#.to_string(),
        ] {
            invalid_at_v7(&format!(
                r#"{{"type":"act","dry_run":false,"actions":[{action}]}}"#
            ));
        }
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
    fn v4_actions_and_area_are_refused_below_v4() {
        for line in [
            r#"{"version":3,"request":{"type":"act","dry_run":false,"actions":[{"kind":"aur_approve","pkgbase":"a","content_hash":"h","typed":null}]}}"#,
            r#"{"version":3,"request":{"type":"act","dry_run":false,"actions":[{"kind":"aur_reject","pkgbase":"a","content_hash":"h"}]}}"#,
            r#"{"version":3,"request":{"type":"get","area":"aur_pending"}}"#,
            r#"{"version":2,"request":{"type":"subscribe","areas":["aur_pending"]}}"#,
        ] {
            assert_eq!(
                decode_request(line.as_bytes()).unwrap_err().code,
                ErrorCode::InvalidRequest,
                "{line}"
            );
        }
        let ok = r#"{"version":4,"request":{"type":"act","dry_run":false,"actions":[{"kind":"aur_reject","pkgbase":"a","content_hash":"h"}]}}"#;
        assert!(decode_request(ok.as_bytes()).is_ok());
        let extra = r#"{"version":4,"request":{"type":"act","dry_run":false,"actions":[{"kind":"aur_reject","pkgbase":"a","content_hash":"h","typed":"a"}]}}"#;
        assert_eq!(
            decode_request(extra.as_bytes()).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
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
