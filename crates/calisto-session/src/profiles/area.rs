//! The `profiles` area: one item per profile file, with its errors, running count and launcher files.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use calisto_core::profile::{self, Profile};
use calisto_core::recorded_hashes;
use calisto_core::sha256;
use calisto_proto::{
    Area, LastFailure, Launcher, ProfileBusItem, ProfileBusPolicy, ProfileError, ProfileItem,
    ProfilePathItem, ProfileValues, bound_text, is_valid_profile_name,
};

use super::mime::bound_types;
use super::running::Scopes;
use super::{
    MAX_PROFILES, MAX_SCANNED, MAX_TEXT, ProfileEnv, Running, common_wanted, read_text,
    scan_hiders, watch_loop,
};
use crate::{Context, Source};

const MAX_MIMEAPPS: u64 = 256 * 1024;
const MAX_FAILURE: u64 = 4096;

/// Where the running counts come from; the tests give their own.
pub(crate) type RunningFn = Arc<dyn Fn() -> Running + Send + Sync>;

pub(crate) struct ProfilesSource {
    env: Option<ProfileEnv>,
    running: RunningFn,
}

impl ProfilesSource {
    pub(crate) fn new() -> ProfilesSource {
        let scopes = Scopes::default();
        ProfilesSource {
            env: ProfileEnv::discover(),
            running: Arc::new(move || scopes.count()),
        }
    }

    #[cfg(test)]
    pub(crate) fn with(env: ProfileEnv, running: RunningFn) -> ProfilesSource {
        ProfilesSource {
            env: Some(env),
            running,
        }
    }
}

impl Source for ProfilesSource {
    fn area(&self) -> Area {
        Area::Profiles
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&self, &ctx))
    }
}

fn run(source: &ProfilesSource, ctx: &Context) {
    let Some(env) = &source.env else {
        ctx.publisher
            .unavailable(Area::Profiles, "neither XDG_CONFIG_HOME nor HOME is set");
        return;
    };
    let mut wanted = common_wanted(env);
    wanted.push(super::Wanted {
        dir: env.state_dir(),
        filter: super::Filter::Names(&["profiles.json", "panic"]),
    });
    wanted.push(super::Wanted {
        dir: env.run_dir(),
        filter: super::Filter::Suffix(".json"),
    });
    wanted.push(super::Wanted {
        dir: env.config_home.clone(),
        filter: super::Filter::Names(&["mimeapps.list", "user-dirs.dirs"]),
    });
    let current = RefCell::new((source.running)());
    watch_loop(
        ctx,
        wanted,
        || match collect(env, &current.borrow()) {
            Ok(items) => ctx.publisher.publish(&items),
            Err(reason) => ctx.publisher.unavailable(Area::Profiles, &reason),
        },
        || {
            let now = (source.running)();
            let changed = *current.borrow() != now;
            *current.borrow_mut() = now;
            changed
        },
    );
}

/// One read of the profiles directory; `Err` is the reason it cannot be read.
pub(crate) fn collect(env: &ProfileEnv, running: &Running) -> Result<Vec<ProfileItem>, String> {
    let dir = env.profiles_dir();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    };
    let mut names: Vec<String> = entries
        .take(MAX_SCANNED)
        .flatten()
        .filter_map(|entry| {
            let file = entry.file_name().into_string().ok()?;
            let name = file.strip_suffix(".toml")?;
            is_valid_profile_name(name).then(|| name.to_owned())
        })
        .collect();
    names.sort();
    names.truncate(MAX_PROFILES);
    let core_env = env.core_env();
    let hashes = recorded_hashes(&env.record_path());
    let hiders = scan_hiders(env);
    let mimeapps = read_text(&env.config_home.join("mimeapps.list"), MAX_MIMEAPPS);
    Ok(names
        .iter()
        .map(|name| {
            let ctx = Facts {
                env,
                core_env: &core_env,
                hashes: &hashes,
                hiders: &hiders,
                mimeapps: mimeapps.as_deref(),
                running,
            };
            item_of(&ctx, name)
        })
        .collect())
}

struct Facts<'a> {
    env: &'a ProfileEnv,
    core_env: &'a profile::Env,
    hashes: &'a BTreeMap<String, String>,
    hiders: &'a BTreeMap<String, String>,
    mimeapps: Option<&'a str>,
    running: &'a Running,
}

fn error_of(error: &profile::ProfileError) -> ProfileError {
    ProfileError {
        line: error.line,
        key: error.key.as_deref().map(bound_text),
        text: bound_text(&error.text),
    }
}

fn last_failure(env: &ProfileEnv, name: &str) -> Option<LastFailure> {
    let bytes =
        calisto_core::read_capped(&env.run_dir().join(format!("{name}.json")), MAX_FAILURE).ok()?;
    let failure: LastFailure = serde_json::from_slice(&bytes).ok()?;
    Some(LastFailure {
        at: bound_text(&failure.at),
        reason: bound_text(&failure.reason),
    })
}

fn item_of(facts: &Facts<'_>, name: &str) -> ProfileItem {
    let env = facts.env;
    let id = profile::id_of(name);
    let path = env.profile_path(name);
    let mut hand_edited = true;
    let mut error = None;
    let profile = match calisto_core::read_capped(&path, MAX_TEXT) {
        Err(e) => {
            error = Some(ProfileError {
                line: None,
                key: None,
                text: format!("cannot read the profile: {e}"),
            });
            None
        }
        Ok(bytes) => {
            hand_edited =
                facts.hashes.get(name).map(String::as_str) != Some(sha256::hex(&bytes).as_str());
            match String::from_utf8(bytes) {
                Err(_) => {
                    error = Some(ProfileError {
                        line: None,
                        key: None,
                        text: "profile is not UTF-8".to_owned(),
                    });
                    None
                }
                Ok(text) => parse_and_check(facts, &text, &path, &mut error),
            }
        }
    };
    let (entry, exec, values, paths, portals, bus) = match &profile {
        Some(p) => (
            p.entry.clone(),
            p.exec.clone(),
            p.values.clone(),
            p.paths
                .iter()
                .map(|(path, mode)| ProfilePathItem {
                    path: path.clone(),
                    mode: *mode,
                })
                .collect(),
            p.portals.clone(),
            p.own
                .iter()
                .map(|n| (n, ProfileBusPolicy::Own))
                .chain(p.talk.iter().map(|n| (n, ProfileBusPolicy::Talk)))
                .map(|(n, policy)| ProfileBusItem {
                    name: n.clone(),
                    policy,
                })
                .collect(),
        ),
        None => (
            String::new(),
            Vec::new(),
            ProfileValues {
                network: false,
                pulseaudio: false,
                dri: false,
                look: false,
                x11: false,
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    };
    let hides = facts
        .hiders
        .get(&id)
        .cloned()
        .or_else(|| (!entry.is_empty()).then(|| entry.clone()));
    ProfileItem {
        key: name.to_owned(),
        id: id.clone(),
        name: name.to_owned(),
        mime: facts
            .mimeapps
            .filter(|_| !entry.is_empty())
            .map(|text| bound_types(text, &entry))
            .unwrap_or_default(),
        entry,
        exec,
        values,
        paths,
        portals,
        bus,
        home: env.home_path(&id).to_string_lossy().into_owned(),
        hand_edited,
        error,
        running: facts.running.get(&id).copied().unwrap_or(0),
        last_failure: last_failure(env, name),
        launcher: Launcher {
            menu: env.menu_path(&id).to_string_lossy().into_owned(),
            hides: hides
                .map(|file| env.user_apps().join(file).to_string_lossy().into_owned())
                .unwrap_or_default(),
            prior: std::fs::symlink_metadata(env.prior_path(&id)).is_ok(),
        },
    }
}

/// Parses and validates; the profile is returned even when validation found an error, so its values show.
fn parse_and_check(
    facts: &Facts<'_>,
    text: &str,
    path: &Path,
    error: &mut Option<ProfileError>,
) -> Option<Profile> {
    let profile = match profile::parse(text) {
        Ok(profile) => profile,
        Err(e) => {
            *error = Some(error_of(&e));
            return None;
        }
    };
    let checked = profile::matches_file_name(&profile, path).and_then(|()| {
        profile::validate_with(&profile, facts.core_env, &facts.env.offered).map(|_| ())
    });
    if let Err(e) = checked {
        *error = Some(error_of(&e));
    }
    Some(profile)
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;
    use std::os::unix::fs::PermissionsExt;

    use calisto_core::Config;
    use calisto_core::profile::Offered;
    use calisto_proto::{Action, Message, Request, ResultStatus};

    use super::*;
    use crate::profiles::candidates::CandidatesSource;
    use crate::profiles::{Filter, Wanted, Watcher};
    use crate::testutil::{TempDir, ask_at, connect, read_message, send_at};
    use crate::{ActionsBackend, Service};

    fn env_in(root: &Path) -> ProfileEnv {
        let home = root.join("home");
        ProfileEnv {
            config_home: home.join(".config"),
            data_home: home.join(".local/share"),
            state_home: home.join(".local/state"),
            cache_home: home.join(".cache"),
            runtime_dir: root.join("run"),
            system_data_dirs: vec![root.join("usr/share")],
            search_path: root.join("bin").to_string_lossy().into_owned(),
            installations: Vec::new(),
            offered: Offered::default(),
            x11_programs: calisto_core::profile::boxspec::x11_programs(),
            home,
        }
    }

    #[test]
    fn the_watcher_reports_only_the_names_it_keeps() {
        let tmp = TempDir::new("profiles-watch");
        let dir = tmp.path().join("watched");
        let mut watcher = Watcher::new(vec![
            Wanted {
                dir: dir.clone(),
                filter: Filter::Suffix(".toml"),
            },
            Wanted {
                dir: tmp.path().join("watched"),
                filter: Filter::Names(&["panic"]),
            },
        ])
        .expect("inotify");
        assert!(!watcher.changed());
        // A directory that is missing is watched once it exists.
        std::fs::create_dir_all(&dir).unwrap();
        assert!(watcher.arm());
        std::fs::write(dir.join("x.txt"), "").unwrap();
        assert!(!watcher.changed());
        std::fs::write(dir.join("x.toml"), "").unwrap();
        assert!(watcher.changed());
        assert!(!watcher.changed());
    }

    #[allow(clippy::too_many_lines)] // one end-to-end walk through the service
    #[test]
    fn the_service_serves_the_areas_acts_and_finds() {
        let tmp = TempDir::new("profiles-service");
        let env = env_in(tmp.path());
        std::fs::create_dir_all(tmp.path().join("usr/share/applications")).unwrap();
        std::fs::create_dir_all(tmp.path().join("bin")).unwrap();
        std::fs::create_dir_all(env.home.join(".config/mpv")).unwrap();
        std::fs::write(
            tmp.path().join("usr/share/applications/mpv.desktop"),
            "[Desktop Entry]\nType=Application\nName=mpv\nExec=mpv %U\n",
        )
        .unwrap();
        let program = tmp.path().join("bin/mpv");
        std::fs::write(&program, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = env.state_dir();
        let roots = calisto_core::Roots {
            overrides: tmp.path().join("overrides"),
            installations: Vec::new(),
            journal: state.join("journal"),
            drift_state: state.join("drift.json"),
            enabled: true,
            scan: calisto_core::ScanRoots::default(),
        };
        let backend = ActionsBackend::new(roots, Arc::new(Portal), tmp.path().join("no-kill"))
            .with_profiles(env.clone());
        let running: RunningFn =
            Arc::new(|| Running::from([("org.calisto.run.mpv".to_owned(), 2)]));
        let service = Service::start_with(
            &tmp.path().join("s.sock"),
            vec![
                Box::new(ProfilesSource::with(env.clone(), running)),
                Box::new(CandidatesSource::with(env.clone())),
            ],
            &Config::default(),
            &state,
            Some(backend),
        )
        .expect("service");

        let Message::Hello(v8) = ask_at(&service, 8, Request::Hello) else {
            panic!("hello")
        };
        assert!(
            v8.areas.contains_key(&Area::Profiles)
                && v8.areas.contains_key(&Area::ProfileCandidates)
        );
        let Message::Hello(v3) = ask_at(&service, 3, Request::Hello) else {
            panic!("hello")
        };
        assert!(!v3.areas.contains_key(&Area::Profiles));

        let mut watcher = connect(&service);
        send_at(
            &mut watcher,
            8,
            Request::Subscribe {
                areas: vec![Area::Profiles, Area::ProfileCandidates],
                app: None,
            },
        );
        let mut reader = BufReader::new(watcher);
        let mut snapshots = BTreeMap::new();
        while snapshots.len() < 2 {
            if let Message::Snapshot { area, items, .. } =
                read_message(&mut reader).expect("a snapshot")
            {
                snapshots.insert(area, items.len());
            }
        }
        assert_eq!(snapshots[&Area::ProfileCandidates], 1);
        assert_eq!(snapshots[&Area::Profiles], 0);

        let Message::FoundFolders { folders } = ask_at(
            &service,
            8,
            Request::ProfileFind {
                name: "mpv".to_owned(),
            },
        ) else {
            panic!("folders")
        };
        assert_eq!(folders.len(), 1);
        let Message::Error(error) = ask_at(
            &service,
            8,
            Request::ProfileFind {
                name: "nobody".to_owned(),
            },
        ) else {
            panic!("error")
        };
        assert_eq!(error.code, calisto_proto::ErrorCode::InvalidRequest);

        let Message::Result(result) = ask_at(
            &service,
            8,
            Request::Act {
                dry_run: false,
                actions: vec![Action::ProfileCreate {
                    entry: "mpv.desktop".to_owned(),
                }],
            },
        ) else {
            panic!("result")
        };
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        let mut changed = BTreeMap::new();
        while changed.len() < 2 {
            if let Message::Changes { area, changes, .. } =
                read_message(&mut reader).expect("a change")
            {
                changed.insert(area, changes);
            }
        }
        assert_eq!(changed[&Area::Profiles].len(), 1);
        assert!(matches!(
            changed[&Area::ProfileCandidates][0],
            calisto_proto::Change::Remove { .. }
        ));
    }

    struct Portal;

    impl calisto_core::PortalStore for Portal {
        fn lookup(
            &self,
            _: &str,
            _: &str,
        ) -> Result<BTreeMap<String, Vec<String>>, calisto_proto::Reason> {
            Ok(BTreeMap::new())
        }
        fn set(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &[String],
        ) -> Result<(), calisto_proto::Reason> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), calisto_proto::Reason> {
            Ok(())
        }
    }
}
