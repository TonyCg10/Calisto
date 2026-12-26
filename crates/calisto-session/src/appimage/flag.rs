//! `detected.json` (Q1): written when the antivirus holds a detection in an app's current tree, so the launcher
//! stops and asks; removed when that file is exempted. Update, rollback and remove delete it in their own record.

use std::path::{Component, Path};
use std::time::SystemTime;

use calisto_core::appimage::store::{App, Version, read_state, write_state};
use calisto_core::fsutil::{open_regular, read_capped, write_atomic_mode};
use calisto_core::scan::allow::Allow;
use calisto_core::{Roots, qstore, rfc3339, sha256};
use calisto_proto::{QuarantineState, Scan, ScanState};
use serde::{Deserialize, Serialize};

use super::{Env, cleanup, store_lock};
use crate::log::warn;

const MAX_FLAG_BYTES: u64 = 64 * 1024;
/// A tree's largest file.
const MAX_HASHED: u64 = 8 << 30;

#[derive(Debug, Serialize, Deserialize)]
struct Flag {
    at: String,
    signature: String,
    path: String,
}

fn write_flag(app: &App, flag: &Flag) {
    let written = serde_json::to_vec(flag)
        .map_err(std::io::Error::other)
        .and_then(|bytes| write_atomic_mode(&app.detected_json(), &bytes, 0o600));
    if let Err(e) = written {
        warn(&format!("{}: detected.json not written: {e}", app.name()));
    }
}

fn set_scan(app: &App, scan: Scan) {
    let Ok(Some(mut state)) = read_state(app) else {
        return;
    };
    state.last_scan = scan;
    if let Err(e) = write_state(app, &state) {
        warn(&format!("{}: state not written: {e}", app.name()));
    }
}

/// The app, version and first component below it of a path in `store`.
fn place(store: &Path, path: &Path) -> Option<(App, Version, String)> {
    let canonical = std::fs::canonicalize(store).ok();
    let rest = path
        .strip_prefix(store)
        .ok()
        .or_else(|| path.strip_prefix(canonical.as_deref()?).ok())?;
    let mut parts = rest.components().map(|c| match c {
        Component::Normal(part) => part.to_str(),
        _ => None,
    });
    let app = App::from_dir(&store.join(parts.next()??))?;
    let version = Version::parse(parts.next()??)?;
    Some((app, version, parts.next()??.to_owned()))
}

/// A detection in the tree or in the image file of the current version stops its launch.
fn stops_launch(part: &str) -> bool {
    part == "tree" || part == "file.AppImage"
}

/// The antivirus holds `path`, somewhere under `store`: nothing to say unless it is in a current version.
pub(crate) fn detected(store: &Path, path: &Path, signature: &str) {
    let Some((app, version, part)) = place(store, path) else {
        return;
    };
    let _held = store_lock();
    if app.links().ok().and_then(|l| l.current) != Some(version) {
        return;
    }
    let at = rfc3339(SystemTime::now());
    let Some(path) = path.to_str() else { return };
    if stops_launch(&part) {
        write_flag(
            &app,
            &Flag {
                at: at.clone(),
                signature: signature.to_owned(),
                path: path.to_owned(),
            },
        );
    }
    set_scan(
        &app,
        Scan {
            state: ScanState::Detected,
            at: Some(at),
            detail: Some(signature.to_owned()),
        },
    );
}

/// Removes the flags whose file the person exempted («No volver a avisar»); another detection still held in the
/// same tree takes its place.
pub(crate) fn recheck(env: &Env, roots: &Roots) {
    let allow = match Allow::load(&roots.scan.allow) {
        Ok(allow) if !allow.entries().is_empty() => allow,
        _ => return,
    };
    for name in cleanup::store_names(env) {
        let Some(app) = env.places.layout().app(&name) else {
            continue;
        };
        let _held = store_lock();
        let Some(flag) = read_capped(&app.detected_json(), MAX_FLAG_BYTES)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Flag>(&bytes).ok())
        else {
            continue;
        };
        // A file that is not there (moved to quarantine) keeps the flag.
        let exempted = open_regular(Path::new(&flag.path))
            .and_then(|file| sha256::hash_file(&file, MAX_HASHED))
            .is_ok_and(|(sha, _)| allow.matches(&sha, &flag.signature));
        if !exempted {
            continue;
        }
        let current = app.links().ok().and_then(|l| l.current);
        let another = qstore::items(roots).0.into_iter().find(|item| {
            item.state == QuarantineState::Held
                && !allow.matches(&item.sha256, &item.signature)
                && place(env.places.layout().store(), Path::new(&item.from)).is_some_and(
                    |(held, version, part)| {
                        held == app && Some(version) == current && stops_launch(&part)
                    },
                )
        });
        if let Some(item) = another {
            write_flag(
                &app,
                &Flag {
                    at: item.at,
                    signature: item.signature,
                    path: item.from,
                },
            );
        } else {
            let _ = std::fs::remove_file(app.detected_json());
            set_scan(
                &app,
                Scan {
                    state: ScanState::Clean,
                    at: Some(rfc3339(SystemTime::now())),
                    detail: None,
                },
            );
        }
    }
}
