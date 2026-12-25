//! Profiles in the session service: the `profiles` and `profile_candidates` areas, the planner of their
//! actions, `profile_find` and the directories they read, watched with inotify.

mod actions;
mod area;
mod candidates;
mod mime;
mod running;

use std::collections::{BTreeMap, BTreeSet};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use calisto_core::profile::{Env, Offered, parse_user_dirs};
use calisto_core::read_capped;
use calisto_proto::is_valid_profile_name;
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};

pub(crate) use actions::{SessionPlanner, find_folders};
pub(crate) use area::ProfilesSource;
pub(crate) use candidates::CandidatesSource;

use crate::Context;
use crate::sources::flatpak::app_ids;

/// Profiles read from the directory; a profile past this is ignored.
pub(crate) const MAX_PROFILES: usize = 512;
/// Directory entries a scan reads.
pub(crate) const MAX_SCANNED: usize = 2048;
/// A profile file, a desktop entry or a kept copy.
pub(crate) const MAX_TEXT: u64 = 64 * 1024;
const MAX_USER_DIRS: u64 = 64 * 1024;
const TICK: Duration = Duration::from_millis(250);
const SLOW: Duration = Duration::from_secs(5);

/// Where everything lives, for the sources, the planner and `profile_find`.
#[derive(Debug, Clone)]
pub(crate) struct ProfileEnv {
    pub(crate) home: PathBuf,
    pub(crate) config_home: PathBuf,
    pub(crate) data_home: PathBuf,
    pub(crate) state_home: PathBuf,
    pub(crate) cache_home: PathBuf,
    pub(crate) runtime_dir: PathBuf,
    /// `$XDG_DATA_DIRS`: the system entries. The person's own `data_home` is not among them.
    pub(crate) system_data_dirs: Vec<PathBuf>,
    /// `$PATH`, to find a program an entry names without a directory.
    pub(crate) search_path: String,
    /// Flatpak installations, for the ids a profile may not take.
    pub(crate) installations: Vec<PathBuf>,
    pub(crate) offered: Offered,
}

fn absolute(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

impl ProfileEnv {
    /// The user's directories from the environment. `None` without an absolute `HOME`.
    pub(crate) fn discover() -> Option<ProfileEnv> {
        let home = absolute("HOME")?;
        let system = std::env::var("XDG_DATA_DIRS")
            .ok()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned());
        let runtime_dir = absolute("XDG_RUNTIME_DIR").unwrap_or_else(|| {
            PathBuf::from(format!("/run/user/{}", rustix::process::getuid().as_raw()))
        });
        Some(ProfileEnv {
            config_home: crate::xdg_dir("XDG_CONFIG_HOME", ".config")?,
            data_home: crate::xdg_dir("XDG_DATA_HOME", ".local/share")?,
            state_home: crate::xdg_dir("XDG_STATE_HOME", ".local/state")?,
            cache_home: crate::xdg_dir("XDG_CACHE_HOME", ".cache")?,
            home,
            runtime_dir,
            system_data_dirs: system
                .split(':')
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .collect(),
            search_path: std::env::var("PATH").unwrap_or_default(),
            installations: crate::sources::flatpak::Layout::discover().installations,
            offered: Offered::default(),
        })
    }

    pub(crate) fn profiles_dir(&self) -> PathBuf {
        self.config_home.join("calisto/profiles")
    }

    pub(crate) fn profile_path(&self, name: &str) -> PathBuf {
        self.profiles_dir().join(format!("{name}.toml"))
    }

    pub(crate) fn user_apps(&self) -> PathBuf {
        self.data_home.join("applications")
    }

    pub(crate) fn menu_path(&self, id: &str) -> PathBuf {
        self.user_apps().join(format!("{id}.desktop"))
    }

    pub(crate) fn state_dir(&self) -> PathBuf {
        self.state_home.join("calisto")
    }

    pub(crate) fn record_path(&self) -> PathBuf {
        self.state_dir().join("profiles.json")
    }

    pub(crate) fn prior_path(&self, id: &str) -> PathBuf {
        self.state_dir().join("prior").join(format!("{id}.desktop"))
    }

    pub(crate) fn run_dir(&self) -> PathBuf {
        self.state_dir().join("run")
    }

    pub(crate) fn home_path(&self, id: &str) -> PathBuf {
        self.data_home.join("calisto/homes").join(id)
    }

    pub(crate) fn panic_path(&self) -> PathBuf {
        calisto_core::panic::panic_flag(&self.state_home)
    }

    /// What `calisto_core::profile::validate_with` needs, read now.
    pub(crate) fn core_env(&self) -> Env {
        let mut env = Env::new(&self.home, &self.runtime_dir);
        env.config_home.clone_from(&self.config_home);
        env.data_home.clone_from(&self.data_home);
        env.state_home.clone_from(&self.state_home);
        if let Some(text) = read_text(&self.config_home.join("user-dirs.dirs"), MAX_USER_DIRS) {
            env.user_dirs = parse_user_dirs(&text, &self.home);
        }
        env.flatpak_ids = self
            .installations
            .iter()
            .flat_map(|inst| app_ids(&inst.join("app")))
            .collect::<BTreeSet<String>>();
        env
    }
}

/// A UTF-8 file under `cap` bytes; anything else is `None`.
pub(crate) fn read_text(path: &Path, cap: u64) -> Option<String> {
    String::from_utf8(read_capped(path, cap).ok()?).ok()
}

/// The profile name an entry file gets: its stem, lowercase, every other character a dash.
pub(crate) fn name_of_entry(entry: &str) -> Option<String> {
    let stem = entry.strip_suffix(".desktop")?;
    let mut name = String::new();
    for c in stem.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name: String = name.trim_matches('-').chars().take(63).collect();
    let name = name.trim_end_matches('-').to_owned();
    is_valid_profile_name(&name).then_some(name)
}

/// For each `.desktop` file of the person's applications directory that hides a profile's application:
/// the id it names, to its file name.
pub(crate) fn scan_hiders(env: &ProfileEnv) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(env.user_apps()) else {
        return found;
    };
    for entry in entries.take(MAX_SCANNED).flatten() {
        let Some(file) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        // A hiding entry is a few lines; a bigger file is somebody's own.
        if !file.ends_with(".desktop") || entry.metadata().is_ok_and(|m| m.len() > 4096) {
            continue;
        }
        if let Some(id) =
            read_text(&entry.path(), 4096).and_then(|t| calisto_core::profile::is_hider(&t))
        {
            found.insert(id, file);
        }
    }
    found
}

/// What to watch: a directory and which of its file names count.
pub(crate) struct Wanted {
    pub(crate) dir: PathBuf,
    pub(crate) filter: Filter,
}

pub(crate) enum Filter {
    Suffix(&'static str),
    Names(&'static [&'static str]),
}

impl Filter {
    fn keeps(&self, name: &str) -> bool {
        match self {
            Filter::Suffix(suffix) => name.ends_with(suffix),
            Filter::Names(names) => names.contains(&name),
        }
    }
}

/// inotify over a few directories. A directory that does not exist yet is watched once it does (`arm`).
pub(crate) struct Watcher {
    fd: OwnedFd,
    wanted: Vec<Wanted>,
    /// Watch descriptor of `wanted[i]`, when armed.
    armed: Vec<Option<i32>>,
}

impl Watcher {
    pub(crate) fn new(wanted: Vec<Wanted>) -> Option<Watcher> {
        let fd = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).ok()?;
        let armed = vec![None; wanted.len()];
        let mut watcher = Watcher { fd, wanted, armed };
        watcher.arm();
        Some(watcher)
    }

    /// Watches every directory that is not watched yet. True when one was added.
    pub(crate) fn arm(&mut self) -> bool {
        let flags = WatchFlags::CLOSE_WRITE
            | WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::MOVED_FROM
            | WatchFlags::MOVED_TO
            | WatchFlags::ONLYDIR;
        let mut added = false;
        for (wanted, armed) in self.wanted.iter().zip(&mut self.armed) {
            if armed.is_none()
                && let Ok(wd) = inotify::add_watch(&self.fd, &wanted.dir, flags)
            {
                *armed = Some(wd);
                added = true;
            }
        }
        added
    }

    /// Drains what is queued. True when a watched name changed or events were lost.
    pub(crate) fn changed(&mut self) -> bool {
        let mut buffer = [MaybeUninit::<u8>::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.fd, &mut buffer);
        let mut changed = false;
        while let Ok(event) = reader.next() {
            let flags = event.events();
            if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
                changed = true;
            } else if flags.contains(ReadFlags::IGNORED) {
                // The directory went away: watch it again when it is back.
                if let Some(slot) = self.armed.iter_mut().find(|wd| **wd == Some(event.wd())) {
                    *slot = None;
                }
                changed = true;
            } else if let Some(index) = self.armed.iter().position(|wd| *wd == Some(event.wd())) {
                let name = event.file_name().and_then(|n| n.to_str().ok());
                changed |= name.is_some_and(|name| self.wanted[index].filter.keeps(name));
            }
        }
        changed
    }
}

/// Publishes now, then again after each change of a watched name; `slow` runs every few seconds
/// (what no file tells, such as the running scopes) and returns whether it changed.
pub(crate) fn watch_loop(
    ctx: &Context,
    wanted: Vec<Wanted>,
    mut publish: impl FnMut(),
    mut slow: impl FnMut() -> bool,
) {
    publish();
    let mut watcher = Watcher::new(wanted);
    let mut next_slow = Instant::now() + SLOW;
    while !ctx.shutdown.load(Ordering::Acquire) {
        std::thread::sleep(TICK);
        let mut dirty = watcher.as_mut().is_some_and(Watcher::changed);
        // A directory that is not there yet is a few failing calls a second until it is.
        dirty |= watcher.as_mut().is_some_and(Watcher::arm);
        if Instant::now() >= next_slow {
            next_slow = Instant::now() + SLOW;
            dirty |= slow();
        }
        if dirty {
            // A save is several events; let them land and publish once.
            std::thread::sleep(TICK);
            if let Some(watcher) = watcher.as_mut() {
                watcher.changed();
            }
            publish();
        }
    }
}

/// The watches both areas share: profiles, the person's entries and the system entries.
pub(crate) fn common_wanted(env: &ProfileEnv) -> Vec<Wanted> {
    let mut wanted = vec![
        Wanted {
            dir: env.profiles_dir(),
            filter: Filter::Suffix(".toml"),
        },
        Wanted {
            dir: env.user_apps(),
            filter: Filter::Suffix(".desktop"),
        },
    ];
    wanted.extend(env.system_data_dirs.iter().map(|dir| Wanted {
        dir: dir.join("applications"),
        filter: Filter::Suffix(".desktop"),
    }));
    wanted
}

/// Instances alive now, by profile id.
pub(crate) type Running = BTreeMap<String, u32>;
