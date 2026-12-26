//! What one image is: its ELF end in process, its signature, and the tree the boxed reader extracts from it.
//! `appimage_inspect` answers from these, into a directory it deletes.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_appimage::elf::{self, Probe};
use calisto_appimage::report::{Refusal, Report};
use calisto_appimage::updinfo::{self, UpdateSource};
use calisto_appimage::{MAX_REPORT, ReadError, TreeFacts, version};
use calisto_core::appimage::plan::{self, Installed};
use calisto_core::appimage::store::MAX_IMAGE_BYTES;
use calisto_core::fsutil::{create_dir_mode, open_regular};
use calisto_core::{ChildError, sha256, vercmp};
use calisto_proto::{
    InspectSignature, InspectUpdate, Inspected, PinRelation, Reason, SignatureState, UpdateKind,
    VersionRelation,
};

use super::boxed::{self, Sandbox};
use super::gpg::{self, Checked};
use super::{Env, Failure, Scratch};

/// A 1.1 GB tree takes about a second; a slow disk under load gets room.
const READ_DEADLINE: Duration = Duration::from_secs(600);
const READER_INSIDE: &str = "/calisto-appimage-read";

impl From<ReadError> for Failure {
    fn from(error: ReadError) -> Failure {
        refused(error.reason(), error.detail().map(str::to_owned))
    }
}

/// The protocol's reason for the reader's word.
fn refused(word: &str, detail: Option<String>) -> Failure {
    let reason =
        serde_json::from_value(serde_json::Value::from(word)).unwrap_or(Reason::PayloadUnsupported);
    match detail {
        Some(detail) => Failure::with(reason, detail),
        None => Failure::new(reason),
    }
}

/// Opens an image as it is: a regular file, no link followed at its last step, at most 2 GiB.
pub(crate) fn open_image(path: &Path) -> Result<(File, u64), Failure> {
    let file = open_regular(path)?;
    let length = file.metadata()?.len();
    if length > MAX_IMAGE_BYTES {
        return Err(Failure::new(Reason::TooLarge));
    }
    Ok((file, length))
}

/// The path a person named: absolute, a file, and in none of Calisto's own directories.
pub(crate) fn outside_calisto(env: &Env, path: &str) -> Result<PathBuf, Failure> {
    let given = Path::new(path);
    if !given.is_absolute() {
        return Err(Failure::new(Reason::InvalidTarget));
    }
    let real = std::fs::canonicalize(given)
        .map_err(|e| Failure::with(Reason::InvalidTarget, e.to_string()))?;
    let own = [
        &env.places.data_home,
        &env.places.config_home,
        &env.places.state_home,
        &env.cache_home,
    ]
    .map(|home| std::fs::canonicalize(home).unwrap_or_else(|_| home.clone()));
    if own
        .iter()
        .any(|home| real.starts_with(home.join("calisto")))
    {
        return Err(Failure::new(Reason::InvalidTarget));
    }
    Ok(real)
}

pub(crate) fn sha256_of(path: &Path) -> Result<(String, u64), Failure> {
    let (file, _) = open_image(path)?;
    Ok(sha256::hash_file(&file, MAX_IMAGE_BYTES)?)
}

/// What the reader found.
#[derive(Debug, Clone)]
pub(crate) struct Extracted {
    pub(crate) report: Report,
    pub(crate) tree: TreeFacts,
}

/// Runs the reader, boxed, with the image on its stdin, extracting into `out` (created, empty).
pub(crate) fn read_image(
    env: &Env,
    image: File,
    out: &Path,
    cancel: &AtomicBool,
) -> Result<Extracted, Failure> {
    create_dir_mode(out, 0o700)?;
    let sandbox = Sandbox {
        binds: vec![
            (true, out.to_owned(), "/out"),
            (false, env.tools.reader.clone(), READER_INSIDE),
        ],
        proc: false,
        program: [READER_INSIDE, "--report", "--stdin"]
            .map(OsString::from)
            .to_vec(),
    };
    let output = boxed::run(
        &env.tools,
        &sandbox,
        Some(image),
        MAX_REPORT + 1,
        READ_DEADLINE,
        cancel,
    )
    .map_err(|error| match error {
        ChildError::Interrupted => Failure::cancelled(),
        other => Failure::with(Reason::PayloadUnsupported, format!("reader: {other}")),
    })?;
    let broken = || {
        Failure::with(
            Reason::PayloadUnsupported,
            format!("the reader gave no report (exit {:?})", output.code),
        )
    };
    if output.code == Some(1) {
        let refusal: Refusal = serde_json::from_slice(&output.stdout).map_err(|_| broken())?;
        return Err(refused(&refusal.reason, refusal.detail));
    }
    if output.code != Some(0) {
        return Err(broken());
    }
    let mut report: Report = serde_json::from_slice(&output.stdout).map_err(|_| broken())?;
    let tree = report
        .tree
        .take()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or_else(broken)?;
    Ok(Extracted { report, tree })
}

pub(crate) fn probe(file: &File) -> Result<Probe, Failure> {
    Ok(elf::probe(file)?)
}

/// Where updates of an image with this `.upd_info` come from.
pub(crate) fn source(line: Option<&str>) -> UpdateSource {
    updinfo::parse(line.unwrap_or_default())
}

pub(crate) fn update_kind(source: &UpdateSource) -> UpdateKind {
    match source {
        UpdateSource::Zsync { .. } => UpdateKind::Zsync,
        UpdateSource::Github { .. } => UpdateKind::Github,
        UpdateSource::None { .. } => UpdateKind::None,
    }
}

/// The version the image states, else the one in its file name.
pub(crate) fn version_of(tree: &TreeFacts, file_name: Option<&str>) -> Option<String> {
    tree.version
        .clone()
        .or_else(|| file_name.and_then(version::from_file_name))
}

pub(crate) fn flatpak_ids(env: &Env) -> BTreeSet<String> {
    env.installations
        .iter()
        .flat_map(|dir| crate::sources::flatpak::app_ids(&dir.join("app")))
        .collect()
}

/// Everything an install would be decided on.
#[derive(Debug)]
pub(crate) struct Findings {
    pub(crate) inspected: Inspected,
    pub(crate) extracted: Extracted,
    pub(crate) signature: Checked,
}

/// Inspects an image a person named; the extracted tree is gone when this returns.
pub(crate) fn examine(env: &Env, path: &str, cancel: &AtomicBool) -> Result<Findings, Failure> {
    let real = outside_calisto(env, path)?;
    let (file, file_bytes) = open_image(&real)?;
    let probe = probe(&file)?;
    // Both before the reader runs: it holds the descriptor, and an install compares this digest again.
    let (digest, _) = sha256::hash_file(&file, MAX_IMAGE_BYTES)?;
    let signature = gpg::verify(env, &file, &probe, cancel)?;
    let scratch = Scratch::new(env)?;
    let extracted = read_image(env, file, &scratch.path().join("tree"), cancel)?;
    drop(scratch);

    let name = plan::name_for(
        &extracted.tree.entry_file,
        |name| plan::taken(&env.places, name),
        &flatpak_ids(env),
    )
    .map_err(|stop| Failure::new(stop.reason()))?;
    let installed = Installed::read(&env.places, &name)?;
    let version = version_of(
        &extracted.tree,
        Path::new(path).file_name().and_then(|n| n.to_str()),
    );
    let pin = installed.as_ref().and_then(|i| i.pin.as_ref());
    let (state, fingerprint, uid, relation) = match &signature {
        Checked::Signed {
            fingerprint, uid, ..
        } => (
            SignatureState::Signed,
            Some(fingerprint.clone()),
            Some(uid.clone()),
            match pin {
                None => PinRelation::New,
                Some(pin) if pin.fingerprint.eq_ignore_ascii_case(fingerprint) => PinRelation::Same,
                Some(_) => PinRelation::Changed,
            },
        ),
        Checked::Unsigned => (
            SignatureState::Unsigned,
            None,
            None,
            if pin.is_some() {
                PinRelation::Changed
            } else {
                PinRelation::None
            },
        ),
    };
    let update = source(extracted.report.upd_info.as_deref());
    let exists = installed.as_ref().map(|installed| {
        let current = installed
            .links
            .current
            .and_then(|v| installed.state.version(v));
        let relation = match current {
            Some(current) if current.sha256 == digest => VersionRelation::Same,
            Some(current) => match (&version, &current.version) {
                (Some(new), Some(old)) if vercmp(new, old) == Ordering::Less => {
                    VersionRelation::Older
                }
                _ => VersionRelation::Newer,
            },
            None => VersionRelation::Newer,
        };
        calisto_proto::Installed {
            version: current.and_then(|v| v.version.clone()),
            relation,
        }
    });
    let inspected = Inspected {
        name,
        display: extracted.tree.entry.name.clone(),
        sha256: digest,
        version,
        file_bytes,
        tree_bytes_estimate: extracted.report.counts.bytes,
        signature: InspectSignature {
            state,
            fingerprint,
            uid,
            pin: relation,
        },
        update: InspectUpdate {
            kind: update_kind(&update),
            line: extracted.report.upd_info.clone(),
            r#where: update.host().map(str::to_owned),
        },
        electron: extracted.tree.electron.is_some(),
        x11: extracted.tree.x11.clone(),
        proposals: extracted.tree.proposals.clone(),
        exists,
    };
    Ok(Findings {
        inspected,
        extracted,
        signature,
    })
}

/// `appimage_inspect`: what an install of `path` would do. Nothing is changed.
///
/// # Errors
/// The refusals of 5.1-5.6 and `bad_signature`.
pub fn inspect(env: &Env, path: &str) -> Result<Inspected, Failure> {
    examine(env, path, &AtomicBool::new(false)).map(|found| found.inspected)
}
