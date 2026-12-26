//! The `profile_candidates` area: visible system entries that have no profile, with the X11 and shell verdicts.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::thread::{self, JoinHandle};

use calisto_core::profile::exec::fields_are_last;
use calisto_core::profile::x11::resolve_on_path;
use calisto_core::profile::{
    ExecArg, ExecError, chromium_sign, parse, parse_exec, verdict_of_binary,
};
use calisto_proto::{Area, CandidateItem, MAX_ITEMS, X11Rule, bound_text};

use super::{
    MAX_SCANNED, MAX_TEXT, ProfileEnv, common_wanted, name_of_entry, read_text, scan_hiders,
    watch_loop,
};
use crate::desktop::main_group;
use crate::{Context, Source};

/// Verdicts kept between collections: probing a binary reads megabytes.
const MAX_CACHED: usize = 4096;

pub(crate) struct CandidatesSource {
    env: Option<ProfileEnv>,
}

impl CandidatesSource {
    pub(crate) fn new() -> CandidatesSource {
        CandidatesSource {
            env: ProfileEnv::discover(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with(env: ProfileEnv) -> CandidatesSource {
        CandidatesSource { env: Some(env) }
    }
}

impl Source for CandidatesSource {
    fn area(&self) -> Area {
        Area::ProfileCandidates
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || {
            let Some(env) = &self.env else {
                ctx.publisher.unavailable(
                    Area::ProfileCandidates,
                    "neither XDG_DATA_HOME nor HOME is set",
                );
                return;
            };
            let mut cache = VerdictCache::default();
            watch_loop(
                &ctx,
                common_wanted(env),
                || ctx.publisher.publish(&collect(env, &mut cache)),
                || false,
            );
        })
    }
}

type CacheKey = (String, u64, u64, String);

/// What was read from a program's files.
#[derive(Clone)]
pub(super) struct Verdict {
    x11: Option<X11Rule>,
    chromium: Option<String>,
}

/// The verdict of a binary, kept while the binary and the entry's words stay the same.
#[derive(Default)]
pub(super) struct VerdictCache(BTreeMap<CacheKey, Verdict>);

impl VerdictCache {
    pub(super) fn verdict(&mut self, args: &[ExecArg], search_path: &str) -> Verdict {
        let program = program_of(args);
        let resolved = program.and_then(|p| resolve_on_path(p, search_path));
        let stamp = resolved
            .as_deref()
            .and_then(|path| std::fs::metadata(path).ok())
            .map_or((0, 0), |meta| {
                let seconds = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs());
                (seconds, meta.len())
            });
        let key = (
            resolved
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            stamp.0,
            stamp.1,
            format!("{args:?}"),
        );
        if let Some(found) = self.0.get(&key) {
            return found.clone();
        }
        let found = Verdict {
            x11: verdict_of_binary(args, search_path),
            chromium: program
                .and_then(|p| chromium_sign(p, search_path))
                .map(|sign| bound_text(&sign)),
        };
        if self.0.len() >= MAX_CACHED {
            self.0.clear();
        }
        self.0.insert(key, found.clone());
        found
    }
}

fn program_of(args: &[ExecArg]) -> Option<&str> {
    args.iter().find_map(|a| match a {
        ExecArg::Lit(text) => Some(text.as_str()),
        _ => None,
    })
}

/// The entry's command as the profile keeps it: the program resolved on `PATH`, then the literal arguments.
/// Field codes and `env` items are left out.
pub(super) fn exec_words(args: &[ExecArg], search_path: &str) -> Vec<String> {
    let mut words = Vec::new();
    for arg in args {
        if let ExecArg::Lit(text) = arg {
            if words.is_empty() {
                let resolved = resolve_on_path(text, search_path);
                words.push(
                    resolved.map_or_else(|| text.clone(), |p| p.to_string_lossy().into_owned()),
                );
            } else {
                words.push(text.clone());
            }
        }
    }
    words
}

/// Is this entry one an application window comes from: an application, with a command, not hidden.
pub(super) fn is_visible_app(pairs: &BTreeMap<String, String>) -> bool {
    let truthy = |key: &str| pairs.get(key).is_some_and(|v| v == "true");
    pairs.get("Type").is_some_and(|t| t == "Application")
        && pairs.contains_key("Exec")
        && !truthy("NoDisplay")
        && !truthy("Hidden")
        // `calisto-run` gives the box no terminal.
        && !truthy("Terminal")
        // A Flatpak export launches `flatpak run`: it has no profile of Calisto's.
        && !pairs.contains_key("X-Flatpak")
}

/// File names of the entries that already have a profile or are hidden by one.
fn used_entries(env: &ProfileEnv) -> BTreeSet<String> {
    let mut used: BTreeSet<String> = scan_hiders(env).into_values().collect();
    if let Ok(entries) = std::fs::read_dir(env.profiles_dir()) {
        for entry in entries.take(MAX_SCANNED).flatten() {
            if let Some(profile) = read_text(&entry.path(), MAX_TEXT).and_then(|t| parse(&t).ok()) {
                used.insert(profile.entry);
            }
        }
    }
    used
}

/// Every system `.desktop` file name and its text, the first directory winning; bounded per directory.
pub(super) fn system_entries(env: &ProfileEnv) -> Vec<(String, String)> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for dir in &env.system_data_dirs {
        let Ok(entries) = std::fs::read_dir(dir.join("applications")) else {
            continue;
        };
        for entry in entries.take(MAX_SCANNED).flatten() {
            let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !file.ends_with(".desktop") || !seen.insert(file.clone()) {
                continue;
            }
            if let Some(text) = read_text(&entry.path(), MAX_TEXT) {
                out.push((file, text));
            }
        }
    }
    out
}

/// The first system directory's entry of that file name, read whole.
pub(super) fn system_entry(env: &ProfileEnv, file: &str) -> Option<String> {
    env.system_data_dirs.iter().find_map(|dir| {
        let path = dir.join("applications").join(file);
        std::fs::symlink_metadata(&path).ok()?;
        read_text(&path, MAX_TEXT)
    })
}

/// The visible entries without a profile, by file name.
pub(super) fn collect(env: &ProfileEnv, cache: &mut VerdictCache) -> Vec<CandidateItem> {
    let used = used_entries(env);
    let own = env.user_apps();
    let mut items: Vec<CandidateItem> = system_entries(env)
        .into_iter()
        .filter(|(file, _)| !used.contains(file))
        .filter_map(|(file, text)| candidate(env, cache, &own, file, &text))
        .collect();
    items.sort_by(|a, b| a.key.cmp(&b.key));
    items.truncate(MAX_ITEMS);
    items
}

fn candidate(
    env: &ProfileEnv,
    cache: &mut VerdictCache,
    own: &Path,
    file: String,
    text: &str,
) -> Option<CandidateItem> {
    let pairs = main_group(text);
    if !is_visible_app(&pairs) || name_of_entry(&file).is_none() {
        return None;
    }
    let name = pairs.get("Name").filter(|n| !n.is_empty())?;
    let (exec, verdict, shell_exec) = match parse_exec(pairs.get("Exec")?) {
        Ok(args) if !fields_are_last(&args) => return None,
        Ok(args) => (
            exec_words(&args, &env.search_path),
            Some(cache.verdict(&args, &env.search_path)),
            false,
        ),
        Err(ExecError::ShellExec) => (Vec::new(), None, true),
        Err(_) => return None,
    };
    let (x11, chromium) = verdict.map_or((None, None), |v| (v.x11, v.chromium));
    Some(CandidateItem {
        key: file.clone(),
        name: bound_text(name),
        icon: pairs
            .get("Icon")
            .filter(|i| !i.is_empty())
            .map(|i| bound_text(i)),
        exec,
        x11,
        shell_exec,
        own_entry: std::fs::symlink_metadata(own.join(&file)).is_ok(),
        chromium,
        entry: file,
    })
}
