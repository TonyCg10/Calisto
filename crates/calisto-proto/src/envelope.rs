//! Requests and their decoding: version probe first, then strict fields.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    Action, Area, ErrorCode, MAX_ACK_KEYS, MAX_ACTIONS, MAX_HANDED, MAX_HANDED_ID, MAX_PATH_BYTES,
    MAX_REQUEST_BYTES, MAX_RULE_ADDR, MAX_RULE_NAME, MAX_SUBSCRIBE_AREAS, ProfileKey,
    ProtocolError, RuleDest, SUPPORTED_VERSIONS, ScanWhat, bound_text, is_valid_profile_name,
    valid_unit_name,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Hello,
    Get {
        area: Area,
        /// Protocol v3: only with the area `destinations`.
        #[serde(skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
    Subscribe {
        areas: Vec<Area>,
        /// Protocol v3: only with the single area `destinations`.
        #[serde(skip_serializing_if = "Option::is_none")]
        app: Option<String>,
    },
    /// Protocol v2: 1 to 64 actions applied as one change.
    Act {
        dry_run: bool,
        actions: Vec<Action>,
    },
    /// Protocol v2: undo one journal record.
    Undo {
        id: String,
    },
    /// Protocol v6: block `app` (an identity key) wholly (`dest` null) or one destination.
    NetRuleAdd {
        app: String,
        dest: Option<RuleDest>,
    },
    /// Protocol v6: remove rule `id` (`n<k>`) at once.
    NetRuleRemove {
        id: String,
    },
    /// Protocol v6: keep the pending change (32 hex digits).
    NetKeep {
        change: String,
    },
    /// Protocol v6: undo the pending change.
    NetRevert {
        change: String,
    },
    /// Protocol v6: lift a pause of enforcement; opens a window.
    NetResume,
    /// Protocol v7: queue a scan; `path` only with `what: path`.
    Scan {
        what: ScanWhat,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    /// Protocol v7: stop the running job.
    ScanStop,
    /// Protocol v8: folders an application of that name keeps; changes nothing.
    ProfileFind {
        name: String,
    },
    /// Protocol v9: what installing the file at `path` would do; changes nothing.
    AppimageInspect {
        path: String,
    },
    /// Protocol v9: fetch update information for one `AppImage`, or all (`name` null).
    AppimageCheck {
        name: Option<String>,
    },
    /// Protocol v10: the files handed to the isolated application of a profile; changes nothing.
    Handed {
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RequestEnvelope {
    pub version: u32,
    pub request: Request,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvelope {
    // Already checked by the probe.
    #[allow(dead_code)]
    version: u32,
    request: RawRequest,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawRequest {
    // A struct variant: serde ignores deny_unknown_fields on unit variants.
    Hello {},
    Get {
        area: String,
        app: Option<String>,
    },
    Subscribe {
        areas: Vec<String>,
        app: Option<String>,
    },
    Act {
        dry_run: bool,
        actions: Vec<Action>,
    },
    Undo {
        id: String,
    },
    NetRuleAdd {
        app: String,
        dest: Option<RuleDest>,
    },
    NetRuleRemove {
        id: String,
    },
    NetKeep {
        change: String,
    },
    NetRevert {
        change: String,
    },
    NetResume {},
    Scan {
        what: ScanWhat,
        path: Option<String>,
    },
    ScanStop {},
    ProfileFind {
        name: String,
    },
    AppimageInspect {
        path: String,
    },
    AppimageCheck {
        name: Option<String>,
    },
    Handed {
        name: String,
    },
}

fn invalid(message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::InvalidRequest, message)
}

fn area_of(name: &str, version: u32) -> Result<Area, ProtocolError> {
    let area = Area::from_name(name).ok_or_else(|| {
        ProtocolError::new(
            ErrorCode::UnknownArea,
            format!("no area named {}", crate::bound_text(name)),
        )
    })?;
    if area.min_version() > version {
        return Err(invalid(format!(
            "area {name} needs protocol version {}",
            area.min_version()
        )));
    }
    Ok(area)
}

/// `app` is a v3 filter and means something only for the single area `destinations`.
fn check_app(app: Option<&str>, areas: &[Area], version: u32) -> Result<(), ProtocolError> {
    if app.is_none() {
        return Ok(());
    }
    if version < 3 {
        return Err(invalid("app needs protocol version 3"));
    }
    if areas != [Area::Destinations] {
        return Err(invalid(
            "app is valid only with the single area destinations",
        ));
    }
    Ok(())
}

/// A SHA-256 as the protocol carries it: 64 lowercase hex digits.
#[must_use]
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `q-` and six digits.
#[must_use]
pub fn is_quarantine_id(id: &str) -> bool {
    id.strip_prefix("q-")
        .is_some_and(|n| n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()))
}

fn check_path(path: &str) -> Result<(), ProtocolError> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES || path.contains('\0') {
        return Err(invalid(
            "path is empty, longer than 4096 bytes or holds NUL",
        ));
    }
    Ok(())
}

fn check_v7_action(action: &Action) -> Result<(), ProtocolError> {
    match action {
        Action::QuarantineRestore { id, .. } | Action::QuarantineMove { id } => {
            if !is_quarantine_id(id) {
                return Err(invalid("id is not a quarantine id (q-NNNNNN)"));
            }
        }
        Action::ScanAllowRevoke { sha256, signature } => {
            if !is_sha256_hex(sha256) {
                return Err(invalid("sha256 is 64 lowercase hex digits"));
            }
            if signature.is_empty() || signature.len() > crate::MAX_TEXT_UNITS {
                return Err(invalid("signature is empty or too long"));
            }
        }
        Action::ScanPathAdd { path } | Action::ScanPathRemove { path } => check_path(path)?,
        _ => {}
    }
    Ok(())
}

const BAD_APPIMAGE_NAME: &str = "appimage name must match [a-z0-9][a-z0-9-]{0,62}";

/// An `AppImage` name has the pattern of a profile name.
fn check_appimage_name(name: &str) -> Result<(), ProtocolError> {
    if !is_valid_profile_name(name) {
        return Err(invalid(BAD_APPIMAGE_NAME));
    }
    Ok(())
}

fn check_absolute_path(path: &str) -> Result<(), ProtocolError> {
    check_path(path)?;
    if !path.starts_with('/') {
        return Err(invalid("path must be absolute"));
    }
    Ok(())
}

fn check_v9_action(action: &Action) -> Result<(), ProtocolError> {
    if let Some(name) = action.appimage_name() {
        check_appimage_name(name)?;
    }
    match action {
        Action::AppimageInstall { path, sha256, .. } => {
            check_absolute_path(path)?;
            if !is_sha256_hex(sha256) {
                return Err(invalid("sha256 is 64 lowercase hex digits"));
            }
        }
        Action::AppimageKeyAccept {
            fingerprint, typed, ..
        } if (fingerprint
            .as_ref()
            .is_some_and(|f| f.is_empty() || f.len() > crate::MAX_TEXT_UNITS)
            || typed.len() > crate::MAX_TEXT_UNITS) =>
        {
            return Err(invalid("fingerprint or typed name is empty or too long"));
        }
        _ => {}
    }
    Ok(())
}

fn check_handed_ids(ids: &[String]) -> Result<(), ProtocolError> {
    if ids.is_empty() || ids.len() > MAX_HANDED {
        return Err(invalid("handed_withdraw takes one to 256 ids"));
    }
    let plain = |id: &String| {
        (1..=MAX_HANDED_ID).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    if !ids.iter().all(plain) {
        return Err(invalid("a handed id is 1 to 64 of A-Z, a-z, 0-9, _ and -"));
    }
    Ok(())
}

fn check_actions(actions: &[Action], version: u32) -> Result<(), ProtocolError> {
    for action in actions {
        if action.kind().min_version() > version {
            return Err(invalid(format!(
                "action needs protocol version {}",
                action.kind().min_version()
            )));
        }
        if version < 11
            && let Action::ProfileSet {
                key: ProfileKey::X11,
                ..
            } = action
        {
            return Err(invalid("profile_set x11 needs protocol version 11"));
        }
        if let Action::DestinationAck {
            keys: Some(keys), ..
        } = action
            && (keys.is_empty() || keys.len() > MAX_ACK_KEYS)
        {
            return Err(invalid("destination_ack takes one to 64 keys"));
        }
        if let Action::UnitDisable { unit, .. }
        | Action::UnitMask { unit, .. }
        | Action::UnitStop { unit, .. } = action
            && !valid_unit_name(unit)
        {
            return Err(invalid("not a valid unit name"));
        }
        check_v7_action(action)?;
        check_v9_action(action)?;
        if let Action::HandedWithdraw { ids: Some(ids), .. } = action {
            check_handed_ids(ids)?;
        }
        if let Some(name) = action.profile_name()
            && !is_valid_profile_name(name)
        {
            return Err(invalid("profile name must match [a-z0-9][a-z0-9-]{0,62}"));
        }
    }
    Ok(())
}

fn check_net_id(id: &str) -> Result<(), ProtocolError> {
    let digits = id.strip_prefix('n').unwrap_or_default();
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("a rule id is n and digits"));
    }
    Ok(())
}

fn check_net_change(change: &str) -> Result<(), ProtocolError> {
    if change.len() != 32 || !change.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("a change id is 32 hex digits"));
    }
    Ok(())
}

fn check_net_add(app: &str, dest: Option<&RuleDest>) -> Result<(), ProtocolError> {
    if app.is_empty() || bound_text(app) != app || app.bytes().any(|b| b.is_ascii_control()) {
        return Err(invalid("app is an identity key of 1 to 512 units"));
    }
    match dest {
        Some(RuleDest::Name(n)) if n.name.is_empty() || n.name.len() > MAX_RULE_NAME => {
            Err(invalid("dest name is 1 to 253 bytes"))
        }
        Some(RuleDest::Addr(a)) if a.addr.is_empty() || a.addr.len() > MAX_RULE_ADDR => {
            Err(invalid("dest addr is 1 to 64 bytes"))
        }
        _ => Ok(()),
    }
}

fn check_scan(what: ScanWhat, path: Option<&str>) -> Result<(), ProtocolError> {
    match (what, path) {
        (ScanWhat::Path, Some(p)) => check_path(p),
        (ScanWhat::Path, None) => Err(invalid("scan path needs a path")),
        (_, Some(_)) => Err(invalid("path is valid only with what path")),
        (_, None) => Ok(()),
    }
}

fn check_profile_find(version: u32, name: &str) -> Result<(), ProtocolError> {
    if version < 8 {
        return Err(invalid("profile_find needs protocol version 8"));
    }
    if !is_valid_profile_name(name) {
        return Err(invalid("profile name must match [a-z0-9][a-z0-9-]{0,62}"));
    }
    Ok(())
}

/// Decodes one request line.
///
/// # Errors
/// `invalid_request`, `incompatible_version` or `unknown_area`.
#[allow(clippy::too_many_lines)] // one arm per request type
pub fn decode_request(line: &[u8]) -> Result<RequestEnvelope, ProtocolError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    if line.len() > MAX_REQUEST_BYTES {
        return Err(invalid("request is larger than 64 KiB"));
    }
    let probe: Value =
        serde_json::from_slice(line).map_err(|e| invalid(format!("bad JSON: {e}")))?;
    let version = probe
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("missing or non-numeric version"))?;
    let supported = u32::try_from(version)
        .ok()
        .filter(|v| SUPPORTED_VERSIONS.contains(v));
    let Some(version) = supported else {
        return Err(ProtocolError::incompatible(version));
    };
    let raw: RawEnvelope =
        serde_json::from_slice(line).map_err(|e| invalid(format!("bad request: {e}")))?;
    let request = match raw.request {
        RawRequest::Hello {} => Request::Hello,
        RawRequest::Get { area, app } => {
            let area = area_of(&area, version)?;
            check_app(app.as_deref(), &[area], version)?;
            Request::Get { area, app }
        }
        RawRequest::Subscribe { areas, app } => {
            if areas.is_empty() || areas.len() > MAX_SUBSCRIBE_AREAS {
                return Err(invalid("subscribe takes one to eight areas"));
            }
            let mut parsed: Vec<Area> = Vec::with_capacity(areas.len());
            for name in &areas {
                let area = area_of(name, version)?;
                if parsed.contains(&area) {
                    return Err(invalid("subscribe areas must be distinct"));
                }
                parsed.push(area);
            }
            check_app(app.as_deref(), &parsed, version)?;
            Request::Subscribe { areas: parsed, app }
        }
        RawRequest::Act { dry_run, actions } => {
            if version < 2 {
                return Err(invalid("act needs protocol version 2"));
            }
            if actions.is_empty() || actions.len() > MAX_ACTIONS {
                return Err(invalid("act takes one to 64 actions"));
            }
            check_actions(&actions, version)?;
            Request::Act { dry_run, actions }
        }
        RawRequest::Undo { id } => {
            if version < 2 {
                return Err(invalid("undo needs protocol version 2"));
            }
            Request::Undo { id }
        }
        RawRequest::ProfileFind { name } => {
            check_profile_find(version, &name)?;
            Request::ProfileFind { name }
        }
        RawRequest::Scan { what, path } => {
            if version < 7 {
                return Err(invalid("scan needs protocol version 7"));
            }
            check_scan(what, path.as_deref())?;
            Request::Scan { what, path }
        }
        RawRequest::ScanStop {} => {
            if version < 7 {
                return Err(invalid("scan_stop needs protocol version 7"));
            }
            Request::ScanStop
        }
        RawRequest::AppimageInspect { path } => {
            if version < 9 {
                return Err(invalid("appimage_inspect needs protocol version 9"));
            }
            check_absolute_path(&path)?;
            Request::AppimageInspect { path }
        }
        RawRequest::AppimageCheck { name } => {
            if version < 9 {
                return Err(invalid("appimage_check needs protocol version 9"));
            }
            if let Some(name) = &name {
                check_appimage_name(name)?;
            }
            Request::AppimageCheck { name }
        }
        RawRequest::Handed { name } => {
            if version < 10 {
                return Err(invalid("handed needs protocol version 10"));
            }
            if !is_valid_profile_name(&name) {
                return Err(invalid("profile name must match [a-z0-9][a-z0-9-]{0,62}"));
            }
            Request::Handed { name }
        }
        net => {
            if version < 6 {
                return Err(invalid("network requests need protocol version 6"));
            }
            match net {
                RawRequest::NetRuleAdd { app, dest } => {
                    check_net_add(&app, dest.as_ref())?;
                    Request::NetRuleAdd { app, dest }
                }
                RawRequest::NetRuleRemove { id } => {
                    check_net_id(&id)?;
                    Request::NetRuleRemove { id }
                }
                RawRequest::NetKeep { change } => {
                    check_net_change(&change)?;
                    Request::NetKeep { change }
                }
                RawRequest::NetRevert { change } => {
                    check_net_change(&change)?;
                    Request::NetRevert { change }
                }
                _ => Request::NetResume,
            }
        }
    };
    Ok(RequestEnvelope { version, request })
}

/// One line, ending in `\n`.
#[must_use]
pub fn encode_request(envelope: &RequestEnvelope) -> Vec<u8> {
    let mut line = serde_json::to_vec(envelope).unwrap_or_default();
    line.push(b'\n');
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(line: &str) -> ProtocolError {
        decode_request(line.as_bytes()).unwrap_err()
    }

    #[test]
    fn version_is_probed_before_the_request() {
        let e = code(r#"{"version":99,"request":{"type":"nonsense"}}"#);
        assert_eq!(e.code, ErrorCode::IncompatibleVersion);
        assert_eq!(e.supported_versions, SUPPORTED_VERSIONS);
    }

    #[test]
    fn valid_requests_decode() {
        let r =
            decode_request(br#"{"version":1,"request":{"type":"get","area":"sensors"}}"#).unwrap();
        assert_eq!(
            r.request,
            Request::Get {
                area: Area::Sensors,
                app: None
            }
        );
        let r = decode_request(br#"{"version":1,"request":{"type":"hello"}}"#).unwrap();
        assert_eq!(r.request, Request::Hello);
    }

    #[test]
    fn the_x11_key_needs_v11() {
        let line = |version| {
            format!(
                r#"{{"version":{version},"request":{{"type":"act","dry_run":false,"actions":[{{"kind":"profile_set","name":"a","key":"x11","value":true}}]}}}}"#
            )
        };
        let error = code(&line(10));
        assert_eq!(error.code, ErrorCode::InvalidRequest);
        assert_eq!(error.message, "profile_set x11 needs protocol version 11");
        assert!(decode_request(line(11).as_bytes()).is_ok());
    }

    #[test]
    fn unknown_field_is_refused() {
        assert_eq!(
            code(r#"{"version":1,"request":{"type":"hello","x":1}}"#).code,
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            code(r#"{"version":1,"extra":1,"request":{"type":"hello"}}"#).code,
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            code(r#"{"version":1,"request":{"type":"nonsense"}}"#).code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn unknown_area_has_its_own_code() {
        assert_eq!(
            code(r#"{"version":1,"request":{"type":"get","area":"sensor"}}"#).code,
            ErrorCode::UnknownArea
        );
    }

    #[test]
    fn subscribe_refuses_none_nine_and_repeated_areas() {
        assert_eq!(
            code(r#"{"version":1,"request":{"type":"subscribe","areas":[]}}"#).code,
            ErrorCode::InvalidRequest
        );
        let nine = vec!["sensors"; 9];
        let line = format!(
            r#"{{"version":1,"request":{{"type":"subscribe","areas":{}}}}}"#,
            serde_json::to_string(&nine).unwrap()
        );
        assert_eq!(code(&line).code, ErrorCode::InvalidRequest);
        assert_eq!(
            code(r#"{"version":1,"request":{"type":"subscribe","areas":["sensors","sensors"]}}"#)
                .code,
            ErrorCode::InvalidRequest
        );
        let ok = decode_request(
            br#"{"version":1,"request":{"type":"subscribe","areas":["sensors","drift"]}}"#,
        )
        .unwrap();
        assert_eq!(
            ok.request,
            Request::Subscribe {
                areas: vec![Area::Sensors, Area::Drift],
                app: None
            }
        );
    }

    #[test]
    fn oversized_request_is_refused() {
        let mut line = br#"{"version":1,"request":{"type":"hello"}}"#.to_vec();
        line.resize(MAX_REQUEST_BYTES + 1, b' ');
        assert_eq!(
            decode_request(&line).unwrap_err().code,
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn malformed_json_is_invalid() {
        assert_eq!(code("{").code, ErrorCode::InvalidRequest);
        assert_eq!(
            code(r#"{"request":{"type":"hello"}}"#).code,
            ErrorCode::InvalidRequest
        );
    }
}
