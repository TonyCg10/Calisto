//! The root `*.desktop` of a tree (spec 5.3): its values, and the program and arguments its `Exec` names.

use std::path::{Component, Path};

use calisto_core::profile::exec::{ExecArg, ExecError, parse_exec};
use serde::{Deserialize, Serialize};

use crate::tree::{Tree, no_entry};
use crate::{ReadError, unsupported};

/// Largest desktop entry.
const MAX_ENTRY: u64 = 64 << 10;
const MAX_VALUE: usize = 4096;
const MAX_VERSION: usize = 64;
/// What the runtime of an `AppImage` starts.
const APP_RUN: &str = "AppRun";
/// Switches that turn Chromium's sandbox off; a host launch keeps it (N12).
const SANDBOX_SWITCHES: [&str; 2] = ["--no-sandbox", "--disable-gpu-sandbox"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopFacts {
    pub name: String,
    pub comment: Option<String>,
    pub icon: Option<String>,
    pub mime: Vec<String>,
    pub categories: Vec<String>,
    /// The entry as the image has it.
    pub text: String,
}

pub(crate) struct Entry {
    pub(crate) file: String,
    pub(crate) facts: DesktopFacts,
    pub(crate) exec: Vec<ExecArg>,
    pub(crate) app_image_version: Option<String>,
}

pub(crate) struct Program {
    /// As the profile will name it.
    pub(crate) name: String,
    /// The regular file it is, links followed.
    pub(crate) path: std::path::PathBuf,
    pub(crate) args: Vec<String>,
    pub(crate) field: Option<String>,
}

pub(crate) fn read(tree: &Tree) -> Result<Entry, ReadError> {
    let names: Vec<_> = tree
        .list(Path::new(""))
        .into_iter()
        .filter(|name| Path::new(name).extension().is_some_and(|e| e == "desktop"))
        .filter(|name| {
            !tree
                .path(Path::new(name))
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir())
        })
        .collect();
    let [name] = names.as_slice() else {
        return Err(no_entry(&format!("{} at the root, not one", names.len())));
    };
    let file = name.to_str().ok_or_else(|| no_entry("name is not UTF-8"))?;
    let real = tree
        .file(file)
        .ok_or_else(|| no_entry("not a file inside the image"))?;
    let bytes = tree
        .head(&real, MAX_ENTRY + 1)
        .ok_or_else(|| no_entry("unreadable"))?;
    if bytes.len() as u64 > MAX_ENTRY {
        return Err(no_entry("over 64 KiB"));
    }
    let text = String::from_utf8(bytes).map_err(|_| no_entry("not UTF-8"))?;

    let value = |key: &str| {
        main_value(&text, key)
            .filter(|v| !v.is_empty() && v.len() <= MAX_VALUE && !v.chars().any(char::is_control))
            .map(str::to_owned)
    };
    let list = |key: &str| {
        value(key).map_or_else(Vec::new, |v| {
            v.split(';')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
    };
    let line = main_value(&text, "Exec").ok_or_else(|| no_entry("no Exec"))?;
    let exec = parse_exec(line).map_err(|error| match error {
        ExecError::ShellExec => ReadError::ShellExec,
        other => no_entry(&other.to_string()),
    })?;
    Ok(Entry {
        file: file.to_owned(),
        exec,
        app_image_version: value("X-AppImage-Version").filter(|v| v.len() <= MAX_VERSION),
        facts: DesktopFacts {
            name: value("Name").ok_or_else(|| no_entry("no Name"))?,
            comment: value("Comment"),
            icon: value("Icon"),
            mime: list("MimeType"),
            categories: list("Categories"),
            text,
        },
    })
}

/// The first value of `key` in `[Desktop Entry]`.
fn main_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[Desktop Entry]";
        } else if inside
            && !line.starts_with('#')
            && let Some((found, value)) = line.split_once('=')
            && found.trim() == key
        {
            return Some(value.trim());
        }
    }
    None
}

/// The program and arguments of `exec`. A bare name is `AppRun`, which is what the runtime starts.
pub(crate) fn program(tree: &Tree, exec: &[ExecArg]) -> Result<Program, ReadError> {
    let app_run = tree
        .file(APP_RUN)
        .ok_or_else(|| unsupported("no AppRun in the image"))?;
    let mut lits = exec.iter().filter_map(|a| match a {
        ExecArg::Lit(text) => Some(text.as_str()),
        _ => None,
    });
    let word = lits.next().ok_or_else(|| no_entry("no program"))?;
    let (name, path) = if word.contains('/') {
        let relative = word.trim_start_matches("./");
        let plain = Path::new(relative)
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
        let path = plain
            .then(|| tree.file(relative))
            .flatten()
            .ok_or_else(|| no_entry("its program is not a file inside the image"))?;
        (relative.to_owned(), path)
    } else {
        (APP_RUN.to_owned(), app_run)
    };
    Ok(Program {
        name,
        path,
        args: lits
            .filter(|a| !SANDBOX_SWITCHES.contains(a))
            .map(str::to_owned)
            .collect(),
        field: exec.iter().find_map(|a| match a {
            ExecArg::Field(code) => Some(code.word().to_owned()),
            _ => None,
        }),
    })
}
