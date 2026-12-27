//! The planner of the profile and panic actions, and `profile_find`: what each action writes, refuses and names.

use std::path::{Path, PathBuf};

use calisto_core::profile::boxspec::x11_ready;
use calisto_core::profile::{
    self, EntryError, ExecError, Profile, ProfileError, Why, default_profile, hider, menu_entry,
    parse_exec, render, validate_with, verdict_of_binary,
};
use calisto_core::{FileKind, Overlay, PlanFail, ProfilePlanner};
use calisto_proto::{
    Action, Effect, FoundFolder, ProfileBusPolicy, ProfileKey, Reason, ResultStatus,
};

use super::candidates::{exec_words, is_visible_app, system_entries, system_entry};
use super::{MAX_PROFILES, MAX_SCANNED, ProfileEnv, name_of_entry, read_text, scan_hiders};
use crate::desktop::main_group;

/// Plans the v8 actions against the session's directories.
pub(crate) struct SessionPlanner<'a> {
    pub(crate) env: &'a ProfileEnv,
}

fn refused(reason: Reason) -> PlanFail {
    PlanFail::refused(reason)
}

/// The refusal a validation error becomes. A bus name of the system is `not_offered`, a malformed one invalid.
fn reason_of(error: &ProfileError) -> Reason {
    match error.why {
        Why::Invalid if error.text.contains("belongs to the system") => Reason::NotOffered,
        Why::Invalid => Reason::InvalidTarget,
        Why::ForbiddenPath => Reason::ForbiddenPath,
        Why::FlatpakId => Reason::FlatpakId,
        Why::NotOffered => Reason::NotOffered,
        Why::ShellExec => Reason::ShellExec,
        Why::X11Required => Reason::X11Required,
    }
}

fn exec_reason(error: ExecError) -> Reason {
    if error == ExecError::ShellExec {
        Reason::ShellExec
    } else {
        Reason::InvalidTarget
    }
}

/// A refusal that names the launcher file that no longer holds what Calisto wrote.
fn changed_since(path: &Path, now: Option<String>, wrote: Option<String>) -> PlanFail {
    PlanFail {
        status: ResultStatus::Refused,
        reason: Reason::ChangedSince,
        naming: vec![Effect::DesktopEntry {
            path: path.to_string_lossy().into_owned(),
            before: now,
            after: wrote,
        }],
    }
}

fn profile_kind(env: &ProfileEnv, name: &str) -> FileKind {
    FileKind::Profile {
        name: name.to_owned(),
        record: env.record_path(),
    }
}

fn count_profiles(env: &ProfileEnv) -> usize {
    std::fs::read_dir(env.profiles_dir()).map_or(0, |entries| {
        entries
            .take(MAX_SCANNED)
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".toml"))
            .count()
    })
}

impl ProfilePlanner for SessionPlanner<'_> {
    fn plan(&self, action: &Action, files: &mut Overlay) -> Result<(), PlanFail> {
        let env = self.env;
        match action {
            Action::ProfileCreate { entry } => create(env, entry, files),
            Action::ProfileRemove { name } => remove(env, name, files),
            Action::ProfileSet {
                key: ProfileKey::X11,
                value: true,
                ..
            } if !x11_ready(&env.x11_programs) => Err(refused(Reason::X11Required)),
            Action::ProfileSet { name, key, value } => edit(env, name, files, |p| {
                let slot = match key {
                    ProfileKey::Network => &mut p.values.network,
                    ProfileKey::Pulseaudio => &mut p.values.pulseaudio,
                    ProfileKey::Dri => &mut p.values.dri,
                    ProfileKey::Look => &mut p.values.look,
                    ProfileKey::X11 => &mut p.values.x11,
                };
                *slot = *value;
            }),
            Action::ProfilePath { name, path, mode } => edit(env, name, files, |p| match mode {
                Some(mode) => {
                    p.paths.insert(path.clone(), *mode);
                }
                None => {
                    p.paths.remove(path);
                }
            }),
            Action::ProfilePortal { name, portal, on } => edit(env, name, files, |p| {
                p.portals.retain(|have| have != portal);
                if *on {
                    p.portals.push(*portal);
                }
            }),
            Action::ProfileBus {
                name,
                bus_name,
                policy,
            } => edit(env, name, files, |p| {
                p.own.retain(|n| n != bus_name);
                p.talk.retain(|n| n != bus_name);
                match policy {
                    Some(ProfileBusPolicy::Own) => p.own.push(bus_name.clone()),
                    Some(ProfileBusPolicy::Talk) => p.talk.push(bus_name.clone()),
                    None => {}
                }
            }),
            Action::Panic { on } => {
                files.panic(&env.panic_path(), *on);
                Ok(())
            }
            _ => Err(refused(Reason::InvalidTarget)),
        }
    }
}

fn create(env: &ProfileEnv, entry: &str, files: &mut Overlay) -> Result<(), PlanFail> {
    let name = name_of_entry(entry).ok_or(refused(Reason::InvalidTarget))?;
    let id = profile::id_of(&name);
    let system = system_entry(env, entry).ok_or(refused(Reason::InvalidTarget))?;
    let pairs = main_group(&system);
    if !is_visible_app(&pairs) {
        return Err(refused(Reason::InvalidTarget));
    }
    let exec_line = pairs.get("Exec").ok_or(refused(Reason::InvalidTarget))?;
    let args = parse_exec(exec_line).map_err(|e| refused(exec_reason(e)))?;
    if !profile::exec::fields_are_last(&args) {
        return Err(refused(Reason::InvalidTarget));
    }
    let x11 = verdict_of_binary(&args, &env.search_path).is_some();
    if x11 && !x11_ready(&env.x11_programs) {
        return Err(refused(Reason::X11Required));
    }
    let exec = exec_words(&args, &env.search_path);
    let mut profile = default_profile(entry, &name, exec, &env.offered);
    entry.clone_into(&mut profile.entry);
    profile.values.x11 = x11;
    let core_env = env.core_env();
    validate_with(&profile, &core_env, &env.offered).map_err(|e| refused(reason_of(&e)))?;

    let profile_path = env.profile_path(&name);
    let menu_path = env.menu_path(&id);
    if files.read(&profile_path)?.is_some() || files.read(&menu_path)?.is_some() {
        return Err(refused(Reason::Exists));
    }
    if count_profiles(env) >= MAX_PROFILES {
        return Err(refused(Reason::TooLarge));
    }
    let own_path = env.user_apps().join(entry);
    let prior = files.read(&own_path)?;
    if prior
        .as_deref()
        .is_some_and(|t| profile::is_hider(t).is_some())
    {
        return Err(refused(Reason::Exists));
    }
    let no_display = prior
        .as_deref()
        .is_some_and(|t| main_group(t).get("NoDisplay").is_some_and(|v| v == "true"));
    let menu = menu_entry(&system, &name, &id, &profile.exec, no_display).map_err(|e| {
        refused(match e {
            EntryError::Exec(e) => exec_reason(e),
            _ => Reason::InvalidTarget,
        })
    })?;
    files.home(&env.home_path(&id), true);
    files.write(
        profile_kind(env, &name),
        &profile_path,
        Some(render(&profile)),
    )?;
    files.write(FileKind::Entry, &menu_path, Some(menu))?;
    files.write(FileKind::Prior, &env.prior_path(&id), prior)?;
    files.write(FileKind::Entry, &own_path, Some(hider(&id)))?;
    Ok(())
}

fn edit(
    env: &ProfileEnv,
    name: &str,
    files: &mut Overlay,
    change: impl FnOnce(&mut Profile),
) -> Result<(), PlanFail> {
    let path = env.profile_path(name);
    let text = files.read(&path)?.ok_or(refused(Reason::InvalidTarget))?;
    let before = profile::parse(&text).map_err(|_| refused(Reason::InvalidTarget))?;
    profile::matches_file_name(&before, &path).map_err(|_| refused(Reason::InvalidTarget))?;
    let mut after = before.clone();
    change(&mut after);
    if after == before {
        return Ok(());
    }
    validate_with(&after, &env.core_env(), &env.offered).map_err(|e| refused(reason_of(&e)))?;
    files.write(profile_kind(env, name), &path, Some(render(&after)))?;
    Ok(())
}

fn remove(env: &ProfileEnv, name: &str, files: &mut Overlay) -> Result<(), PlanFail> {
    let id = profile::id_of(name);
    let profile_path = env.profile_path(name);
    let profile_text = files.read(&profile_path)?;
    // An AppImage's profile goes with its store and its image: `appimage_remove` (N15).
    if profile_text
        .as_deref()
        .and_then(|t| profile::parse(t).ok())
        .is_some_and(|p| p.appimage.is_some())
    {
        return Err(refused(Reason::Appimage));
    }
    let menu_path = env.menu_path(&id);
    let menu_text = files.read(&menu_path)?;
    let entry = profile_text
        .as_deref()
        .and_then(|t| profile::parse(t).ok())
        .map(|p| p.entry)
        .or_else(|| scan_hiders(env).remove(&id));
    if profile_text.is_none() && menu_text.is_none() && entry.is_none() {
        return Err(refused(Reason::InvalidTarget));
    }
    // The menu entry is Calisto's own file: a file that is no longer that is not ours to delete.
    if let Some(text) = &menu_text
        && main_group(text)
            .get("X-Calisto-Profile")
            .map(String::as_str)
            != Some(name)
    {
        return Err(changed_since(&menu_path, menu_text.clone(), None));
    }
    let prior_path = env.prior_path(&id);
    let prior = files.read(&prior_path)?;
    if let Some(entry) = entry {
        let own_path = env.user_apps().join(entry);
        let wrote = hider(&id);
        let now = files.read(&own_path)?;
        if now.as_ref().is_some_and(|t| *t != wrote) {
            return Err(changed_since(&own_path, now, Some(wrote)));
        }
        files.write(FileKind::Entry, &own_path, prior)?;
    }
    if profile_text.is_some() {
        files.write(profile_kind(env, name), &profile_path, None)?;
    }
    if menu_text.is_some() {
        files.write(FileKind::Entry, &menu_path, None)?;
    }
    files.write(FileKind::Prior, &prior_path, None)?;
    Ok(())
}

/// The names `profile_find` looks for, from a profile or a candidate called `name`.
fn find_names(env: &ProfileEnv, name: &str) -> Option<(String, Option<String>)> {
    let entry_and_exec = if let Some(profile) =
        read_text(&env.profile_path(name), super::MAX_TEXT).and_then(|t| profile::parse(&t).ok())
    {
        (profile.entry, profile.exec)
    } else {
        let (file, text) = system_entries(env)
            .into_iter()
            .find(|(file, _)| name_of_entry(file).as_deref() == Some(name))?;
        let args = main_group(&text)
            .get("Exec")
            .and_then(|line| parse_exec(line).ok())
            .unwrap_or_default();
        (file, exec_words(&args, &env.search_path))
    };
    let (entry, exec) = entry_and_exec;
    let stem = entry.strip_suffix(".desktop").unwrap_or(&entry).to_owned();
    let binary = exec
        .first()
        .and_then(|p| Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .map(str::to_owned);
    Some((stem, binary))
}

/// The folders under the person's config, data, state and cache directories named like the entry, the
/// binary or the profile. `None` when `name` is neither a profile nor a candidate.
pub(crate) fn find_folders(env: &ProfileEnv, name: &str) -> Option<Vec<FoundFolder>> {
    let (stem, binary) = find_names(env, name)?;
    let roles = [
        (stem.as_str(), "the entry name"),
        (binary.as_deref().unwrap_or(""), "the binary name"),
        (name, "the id's last segment"),
    ];
    let names: Vec<&str> = roles.iter().map(|(text, _)| *text).collect();
    let roots: Vec<(PathBuf, String)> = [
        &env.config_home,
        &env.data_home,
        &env.state_home,
        &env.cache_home,
    ]
    .into_iter()
    .map(|root| {
        let label = root.strip_prefix(&env.home).map_or_else(
            |_| root.to_string_lossy().into_owned(),
            |rel| format!("~/{}", rel.display()),
        );
        (root.clone(), label)
    })
    .collect();
    let only: Vec<PathBuf> = roots.iter().map(|(root, _)| root.clone()).collect();
    let found = profile::folders(&only, &names)
        .into_iter()
        .map(|folder| {
            let role = roles
                .iter()
                .find(|(text, _)| !text.is_empty() && *text == folder.why)
                .map_or("the entry name", |(_, role)| role);
            let label = roots
                .iter()
                .find(|(root, _)| Path::new(&folder.path).starts_with(root))
                .map_or("", |(_, label)| label.as_str());
            FoundFolder {
                path: folder.path,
                why: format!("name matches {role} in {label}"),
            }
        })
        .collect();
    Some(found)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    use calisto_core::profile::{Offered, hider};
    use calisto_core::{PortalStore, Roots, run_actions, undo_journal};
    use calisto_proto::{
        ActionResult, PathMode, PortalKey, ProfileBusPolicy, ProfileKey, ResultStatus,
    };

    use super::*;
    use crate::profiles::area::collect;
    use crate::profiles::candidates::{self, VerdictCache};
    use crate::testutil::TempDir;

    const NOW: &str = "2026-12-25T10:00:00Z";
    const MPV: &str = "[Desktop Entry]\nType=Application\nName=mpv Media Player\nIcon=mpv\n\
Exec=mpv --player-operation-mode=pseudo-gui -- %U\nMimeType=video/mp4;\n";
    const OWN_MPV: &str = "[Desktop Entry]\nName=My mpv\nExec=/opt/mine %U\n# keep me\n";

    struct Stub<'a>(SessionPlanner<'a>);

    impl PortalStore for Stub<'_> {
        fn profiles(&self) -> Option<&dyn ProfilePlanner> {
            Some(&self.0)
        }
        fn lookup(&self, _: &str, _: &str) -> Result<BTreeMap<String, Vec<String>>, Reason> {
            Ok(BTreeMap::new())
        }
        fn set(&self, _: &str, _: &str, _: &str, _: &[String]) -> Result<(), Reason> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<(), Reason> {
            Ok(())
        }
    }

    struct Fx {
        tmp: TempDir,
        env: ProfileEnv,
    }

    impl Fx {
        fn new() -> Fx {
            let tmp = TempDir::new("profiles");
            let root = tmp.path().to_owned();
            let home = root.join("home");
            let env = ProfileEnv {
                config_home: home.join(".config"),
                data_home: home.join(".local/share"),
                state_home: home.join(".local/state"),
                cache_home: home.join(".cache"),
                runtime_dir: root.join("run"),
                system_data_dirs: vec![root.join("usr/share")],
                search_path: root.join("bin").to_string_lossy().into_owned(),
                installations: Vec::new(),
                offered: Offered::default(),
                x11_programs: [root.join("satellite"), root.join("xwayland")],
                home,
            };
            for dir in [
                root.join("usr/share/applications"),
                root.join("bin"),
                env.home.clone(),
            ] {
                std::fs::create_dir_all(dir).unwrap();
            }
            Fx { tmp, env }
        }

        fn system(&self, file: &str, text: &str) {
            let path = self.tmp.path().join("usr/share/applications").join(file);
            std::fs::write(path, text).unwrap();
        }

        fn own(&self, file: &str, text: &str) {
            std::fs::create_dir_all(self.env.user_apps()).unwrap();
            std::fs::write(self.env.user_apps().join(file), text).unwrap();
        }

        fn bin(&self, name: &str) {
            let path = self.tmp.path().join("bin").join(name);
            std::fs::write(&path, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        /// Both programs of a profile's own X server.
        fn bridge(&self) {
            for program in &self.env.x11_programs {
                std::fs::write(program, "").unwrap();
            }
        }

        fn with_mpv() -> Fx {
            let fx = Fx::new();
            fx.system("mpv.desktop", MPV);
            fx.bin("mpv");
            fx
        }

        fn roots(&self) -> Roots {
            let state = self.env.state_dir();
            Roots {
                overrides: self.tmp.path().join("overrides"),
                installations: Vec::new(),
                journal: state.join("journal"),
                drift_state: state.join("drift.json"),
                enabled: true,
                scan: calisto_core::ScanRoots::default(),
            }
        }

        fn run(&self, actions: &[Action], dry_run: bool) -> ActionResult {
            let store = Stub(SessionPlanner { env: &self.env });
            run_actions(actions, dry_run, &self.roots(), &store, NOW)
        }

        fn undo(&self, id: &str) -> ActionResult {
            let store = Stub(SessionPlanner { env: &self.env });
            undo_journal(id, &self.roots(), &store, NOW)
        }

        fn create(&self) -> String {
            let result = self.run(&[create_mpv()], false);
            assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
            result.undo_id.unwrap()
        }

        /// Every file under the temporary root except the journal: path to mode and bytes.
        fn tree(&self) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
            fn walk(dir: &Path, skip: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>)>) {
                for entry in std::fs::read_dir(dir).unwrap().flatten() {
                    let path = entry.path();
                    if path == skip {
                        continue;
                    }
                    let meta = std::fs::symlink_metadata(&path).unwrap();
                    let mode = meta.permissions().mode();
                    if meta.is_dir() {
                        out.insert(path.clone(), (mode, Vec::new()));
                        walk(&path, skip, out);
                    } else {
                        out.insert(path.clone(), (mode, std::fs::read(&path).unwrap()));
                    }
                }
            }
            let mut out = BTreeMap::new();
            walk(self.tmp.path(), &self.roots().journal, &mut out);
            out
        }
    }

    fn create_mpv() -> Action {
        Action::ProfileCreate {
            entry: "mpv.desktop".to_owned(),
        }
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    const ID: &str = "org.calisto.run.mpv";

    #[test]
    fn create_writes_the_files_and_undo_restores_the_own_entry_byte_for_byte() {
        let fx = Fx::with_mpv();
        fx.own("mpv.desktop", OWN_MPV);
        let own = fx.env.user_apps().join("mpv.desktop");
        std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o640)).unwrap();
        let result = fx.run(&[create_mpv()], false);
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        let id = result.undo_id.clone().unwrap();
        let profile_path = fx.env.profile_path("mpv");
        assert_eq!(mode(&profile_path), 0o600);
        let profile = profile::parse(&std::fs::read_to_string(&profile_path).unwrap()).unwrap();
        assert_eq!(profile.id, ID);
        assert_eq!(
            profile.exec[0],
            fx.tmp.path().join("bin/mpv").to_string_lossy()
        );
        let menu = std::fs::read_to_string(fx.env.menu_path(ID)).unwrap();
        assert!(
            menu.contains("X-Calisto-Profile=mpv\n") && !menu.contains("NoDisplay"),
            "{menu}"
        );
        assert_eq!(std::fs::read_to_string(&own).unwrap(), hider(ID));
        assert_eq!(
            std::fs::read_to_string(fx.env.prior_path(ID)).unwrap(),
            OWN_MPV
        );
        assert_eq!(mode(&fx.env.home_path(ID)), 0o700);
        let kinds: Vec<&str> = result
            .effects
            .iter()
            .map(|e| match e {
                Effect::Profile { .. } => "profile",
                Effect::DesktopEntry { .. } => "entry",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, ["profile", "entry", "entry"]);
        let own_effect = result.effects.iter().find_map(|e| match e {
            Effect::DesktopEntry { path, before, .. } if path.ends_with("/mpv.desktop") => {
                Some(before.clone())
            }
            _ => None,
        });
        assert_eq!(own_effect, Some(Some(OWN_MPV.to_owned())));

        let items = collect(&fx.env, &BTreeMap::new()).unwrap();
        assert_eq!(items.len(), 1);
        assert!(
            !items[0].hand_edited && items[0].error.is_none(),
            "{:?}",
            items[0]
        );
        assert!(items[0].launcher.prior);
        assert!(items[0].launcher.hides.ends_with("/mpv.desktop"));

        let undone = fx.undo(&id);
        assert_eq!(undone.status, ResultStatus::Applied, "{undone:?}");
        assert_eq!(std::fs::read_to_string(&own).unwrap(), OWN_MPV);
        assert_eq!(mode(&own), 0o640);
        assert!(!profile_path.exists() && !fx.env.menu_path(ID).exists());
        assert!(!fx.env.home_path(ID).exists() && !fx.env.prior_path(ID).exists());
        assert!(collect(&fx.env, &BTreeMap::new()).unwrap().is_empty());
    }

    #[test]
    fn an_own_hidden_entry_gives_a_hidden_menu_entry() {
        let fx = Fx::with_mpv();
        fx.own("mpv.desktop", "[Desktop Entry]\nName=mpv\nNoDisplay=true\n");
        fx.create();
        let menu = std::fs::read_to_string(fx.env.menu_path(ID)).unwrap();
        assert!(menu.ends_with("NoDisplay=true\n"), "{menu}");
    }

    #[test]
    fn create_without_an_own_entry_and_undo_leaves_nothing() {
        let fx = Fx::with_mpv();
        let id = fx.create();
        assert_eq!(
            std::fs::read_to_string(fx.env.user_apps().join("mpv.desktop")).unwrap(),
            hider(ID)
        );
        assert!(!fx.env.prior_path(ID).exists());
        fx.undo(&id);
        assert!(!fx.env.user_apps().join("mpv.desktop").exists());
        assert!(!fx.env.profile_path("mpv").exists());
    }

    #[test]
    fn remove_keeps_the_home_and_restores_the_own_entry() {
        let fx = Fx::with_mpv();
        fx.own("mpv.desktop", OWN_MPV);
        fx.create();
        let kept = fx.env.home_path(ID).join("saved.conf");
        std::fs::write(&kept, "x").unwrap();
        let result = fx.run(
            &[Action::ProfileRemove {
                name: "mpv".to_owned(),
            }],
            false,
        );
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        assert!(kept.exists());
        assert_eq!(
            std::fs::read_to_string(fx.env.user_apps().join("mpv.desktop")).unwrap(),
            OWN_MPV
        );
        assert!(!fx.env.profile_path("mpv").exists());
        assert!(!fx.env.menu_path(ID).exists() && !fx.env.prior_path(ID).exists());
        assert!(collect(&fx.env, &BTreeMap::new()).unwrap().is_empty());
        // Undoing the removal puts the profile back and hides the entry again.
        let back = fx.undo(&result.undo_id.unwrap());
        assert_eq!(back.status, ResultStatus::Applied, "{back:?}");
        assert!(fx.env.profile_path("mpv").exists());
        assert_eq!(
            std::fs::read_to_string(fx.env.user_apps().join("mpv.desktop")).unwrap(),
            hider(ID)
        );
        assert!(kept.exists());
    }

    #[test]
    fn a_hand_edited_own_entry_stops_the_removal_and_is_named() {
        let fx = Fx::with_mpv();
        fx.own("mpv.desktop", OWN_MPV);
        fx.create();
        let own = fx.env.user_apps().join("mpv.desktop");
        std::fs::write(&own, format!("{}# mine now\n", hider(ID))).unwrap();
        let before = fx.tree();
        let result = fx.run(
            &[Action::ProfileRemove {
                name: "mpv".to_owned(),
            }],
            false,
        );
        assert_eq!(result.status, ResultStatus::Refused);
        assert_eq!(result.reason, Some(Reason::ChangedSince));
        assert!(
            matches!(&result.effects[..], [Effect::DesktopEntry { path, .. }] if path == &own.to_string_lossy()),
            "{:?}",
            result.effects
        );
        assert_eq!(fx.tree(), before);
    }

    #[test]
    fn an_x11_entry_without_the_bridge_and_a_shell_line_get_no_profile() {
        let fx = Fx::new();
        fx.system(
            "audacity.desktop",
            "[Desktop Entry]\nType=Application\nName=Audacity\nExec=env GDK_BACKEND=x11 audacity %F\n",
        );
        fx.system(
            "scrcpy.desktop",
            "[Desktop Entry]\nType=Application\nName=scrcpy\nExec=/bin/sh -c \"scrcpy\"\n",
        );
        fx.bin("audacity");
        let before = fx.tree();
        for (entry, reason) in [
            ("audacity.desktop", Reason::X11Required),
            ("scrcpy.desktop", Reason::ShellExec),
            ("missing.desktop", Reason::InvalidTarget),
        ] {
            let result = fx.run(
                &[Action::ProfileCreate {
                    entry: entry.to_owned(),
                }],
                false,
            );
            assert_eq!(result.status, ResultStatus::Refused, "{entry}");
            assert_eq!(result.reason, Some(reason), "{entry}");
        }
        assert_eq!(fx.tree(), before);
        let items = candidates::collect(&fx.env, &mut VerdictCache::default());
        let by_key: BTreeMap<_, _> = items.iter().map(|i| (i.key.as_str(), i)).collect();
        assert!(by_key["audacity.desktop"].x11.is_some());
        assert!(by_key["scrcpy.desktop"].shell_exec);
    }

    fn with_audacity() -> Fx {
        let fx = Fx::new();
        fx.system(
            "audacity.desktop",
            "[Desktop Entry]\nType=Application\nName=Audacity\nExec=env GDK_BACKEND=x11 audacity %F\n",
        );
        fx.bin("audacity");
        fx.bridge();
        fx
    }

    #[test]
    fn an_x11_entry_gets_its_own_server() {
        let fx = with_audacity();
        let made = fx.run(
            &[Action::ProfileCreate {
                entry: "audacity.desktop".to_owned(),
            }],
            false,
        );
        assert_eq!(made.status, ResultStatus::Applied, "{made:?}");
        let text = std::fs::read_to_string(fx.env.profile_path("audacity")).unwrap();
        assert!(text.contains("\nx11 = true\n"), "{text}");
        let item = &collect(&fx.env, &BTreeMap::new()).unwrap()[0];
        assert!(item.values.x11 && item.error.is_none());
        fx.undo(&made.undo_id.unwrap());
        assert!(!fx.env.profile_path("audacity").exists());
    }

    #[test]
    fn x11_goes_off_always_and_on_only_with_the_bridge() {
        let fx = with_audacity();
        fx.run(
            &[Action::ProfileCreate {
                entry: "audacity.desktop".to_owned(),
            }],
            false,
        );
        let path = fx.env.profile_path("audacity");
        let original = std::fs::read_to_string(&path).unwrap();
        let set = |value| {
            fx.run(
                &[Action::ProfileSet {
                    name: "audacity".to_owned(),
                    key: ProfileKey::X11,
                    value,
                }],
                false,
            )
        };
        std::fs::remove_file(&fx.env.x11_programs[1]).unwrap();
        assert_eq!(set(false).status, ResultStatus::Applied);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("x11"));
        assert_eq!(set(true).reason, Some(Reason::X11Required));
        fx.bridge();
        assert_eq!(set(true).status, ResultStatus::Applied);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn a_second_create_is_refused_as_existing() {
        let fx = Fx::with_mpv();
        fx.create();
        let again = fx.run(&[create_mpv()], false);
        assert_eq!(again.reason, Some(Reason::Exists));
    }

    #[test]
    fn a_hand_edited_profile_shows_it_and_its_undo_is_changed_since() {
        let fx = Fx::with_mpv();
        let id = fx.create();
        let path = fx.env.profile_path("mpv");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("network = false", "network = true")).unwrap();
        let items = collect(&fx.env, &BTreeMap::new()).unwrap();
        assert!(items[0].hand_edited && items[0].values.network);
        let before = fx.tree();
        let undone = fx.undo(&id);
        assert_eq!(undone.status, ResultStatus::Refused);
        assert_eq!(undone.reason, Some(Reason::ChangedSince));
        assert_eq!(fx.tree(), before);
    }

    #[test]
    fn a_broken_profile_is_an_item_with_its_error() {
        let fx = Fx::with_mpv();
        fx.create();
        let path = fx.env.profile_path("mpv");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, format!("{text}\n[colour]\nred = true\n")).unwrap();
        let items = collect(&fx.env, &BTreeMap::new()).unwrap();
        let error = items[0].error.as_ref().unwrap();
        assert!(error.line.is_some(), "{error:?}");
        assert_eq!(items[0].id, ID);
        std::fs::write(&path, "format = 1\n").unwrap();
        let items = collect(&fx.env, &BTreeMap::new()).unwrap();
        assert!(items[0].error.is_some() && items[0].exec.is_empty());
    }

    #[test]
    fn a_dry_run_writes_nothing() {
        let fx = Fx::with_mpv();
        fx.own("mpv.desktop", OWN_MPV);
        let before = fx.tree();
        let result = fx.run(&[create_mpv()], true);
        assert_eq!(result.status, ResultStatus::Applied);
        assert!(result.dry_run && result.undo_id.is_none() && result.effects.len() == 3);
        assert_eq!(fx.tree(), before);
        assert!(!fx.roots().journal.exists());
    }

    #[test]
    fn panic_on_and_off_are_journalled_and_undone() {
        let fx = Fx::new();
        let flag = fx.env.panic_path();
        let on = fx.run(&[Action::Panic { on: true }], false);
        assert_eq!(on.status, ResultStatus::Applied);
        assert!(flag.exists() && mode(&flag) == 0o600);
        assert!(matches!(
            on.effects[..],
            [Effect::Panic {
                before: false,
                after: true
            }]
        ));
        assert_eq!(
            fx.run(&[Action::Panic { on: true }], false).status,
            ResultStatus::Already
        );
        let off = fx.run(&[Action::Panic { on: false }], false);
        assert!(!flag.exists());
        assert_eq!(fx.undo(&off.undo_id.unwrap()).status, ResultStatus::Applied);
        assert!(flag.exists());
        assert_eq!(fx.undo(&on.undo_id.unwrap()).status, ResultStatus::Applied);
        assert!(!flag.exists());
    }

    #[test]
    fn edits_change_one_key_and_undo_returns_the_text() {
        let fx = Fx::with_mpv();
        fx.create();
        let path = fx.env.profile_path("mpv");
        let original = std::fs::read_to_string(&path).unwrap();
        let name = || "mpv".to_owned();
        let steps = [
            Action::ProfileSet {
                name: name(),
                key: ProfileKey::Network,
                value: true,
            },
            Action::ProfilePath {
                name: name(),
                path: "~/Music".to_owned(),
                mode: Some(PathMode::Ro),
            },
            Action::ProfilePortal {
                name: name(),
                portal: PortalKey::Camera,
                on: true,
            },
            Action::ProfileBus {
                name: name(),
                bus_name: "org.mpris.MediaPlayer2.mpv".to_owned(),
                policy: Some(ProfileBusPolicy::Own),
            },
        ];
        let mut ids = Vec::new();
        for step in &steps {
            let result = fx.run(std::slice::from_ref(step), false);
            assert_eq!(result.status, ResultStatus::Applied, "{step:?} {result:?}");
            ids.push(result.undo_id.unwrap());
        }
        let item = &collect(&fx.env, &BTreeMap::new()).unwrap()[0];
        assert!(item.values.network && item.error.is_none() && !item.hand_edited);
        assert_eq!(item.paths.len(), 1);
        assert!(item.portals.contains(&PortalKey::Camera));
        assert_eq!(item.bus[0].policy, ProfileBusPolicy::Own);
        assert_eq!(fx.run(&steps[..1], false).status, ResultStatus::Already);
        for id in ids.iter().rev() {
            assert_eq!(fx.undo(id).status, ResultStatus::Applied);
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn a_batch_sees_its_own_changes() {
        let fx = Fx::with_mpv();
        let result = fx.run(
            &[
                create_mpv(),
                Action::ProfileSet {
                    name: "mpv".to_owned(),
                    key: ProfileKey::Dri,
                    value: true,
                },
            ],
            false,
        );
        assert_eq!(result.status, ResultStatus::Applied, "{result:?}");
        let profile =
            profile::parse(&std::fs::read_to_string(fx.env.profile_path("mpv")).unwrap()).unwrap();
        assert!(profile.values.dri);
        assert_eq!(
            fx.undo(&result.undo_id.unwrap()).status,
            ResultStatus::Applied
        );
        assert!(!fx.env.profile_path("mpv").exists());
    }

    #[test]
    fn edits_refuse_what_the_profile_may_not_have() {
        let mut fx = Fx::with_mpv();
        fx.create();
        let name = || "mpv".to_owned();
        let refusal = |fx: &Fx, action: Action| fx.run(&[action], false).reason;
        assert_eq!(
            refusal(
                &fx,
                Action::ProfilePath {
                    name: name(),
                    path: "~/.ssh".to_owned(),
                    mode: Some(PathMode::Rw)
                }
            ),
            Some(Reason::ForbiddenPath)
        );
        assert_eq!(
            refusal(
                &fx,
                Action::ProfileBus {
                    name: name(),
                    bus_name: "org.freedesktop.portal.Desktop".to_owned(),
                    policy: Some(ProfileBusPolicy::Talk)
                }
            ),
            Some(Reason::NotOffered)
        );
        assert_eq!(
            refusal(
                &fx,
                Action::ProfileBus {
                    name: name(),
                    bus_name: "nodots".to_owned(),
                    policy: Some(ProfileBusPolicy::Talk)
                }
            ),
            Some(Reason::InvalidTarget)
        );
        assert_eq!(
            refusal(
                &fx,
                Action::ProfileSet {
                    name: "nobody".to_owned(),
                    key: ProfileKey::Dri,
                    value: true
                }
            ),
            Some(Reason::InvalidTarget)
        );
        fx.env.offered.portals.retain(|p| *p != PortalKey::Camera);
        assert_eq!(
            refusal(
                &fx,
                Action::ProfilePortal {
                    name: name(),
                    portal: PortalKey::Camera,
                    on: true
                }
            ),
            Some(Reason::NotOffered)
        );
    }

    #[test]
    fn a_flatpak_id_is_never_taken() {
        let mut fx = Fx::with_mpv();
        let install = fx.tmp.path().join("flatpak");
        std::fs::create_dir_all(install.join("app").join(ID)).unwrap();
        fx.env.installations = vec![install];
        assert_eq!(
            fx.run(&[create_mpv()], false).reason,
            Some(Reason::FlatpakId)
        );
    }

    #[test]
    fn candidates_list_visible_entries_without_a_profile() {
        let fx = Fx::with_mpv();
        fx.system(
            "hidden.desktop",
            "[Desktop Entry]\nType=Application\nName=H\nExec=h\nNoDisplay=true\n",
        );
        // No terminal in the box, and words after the files would change places: neither is offered.
        for (file, extra) in [
            ("htop.desktop", "Exec=htop\nTerminal=true\n"),
            ("late.desktop", "Exec=late --open %f --verbose\n"),
        ] {
            fx.system(
                file,
                &format!("[Desktop Entry]\nType=Application\nName=N\n{extra}"),
            );
            let create = Action::ProfileCreate { entry: file.into() };
            assert_eq!(
                fx.run(&[create], false).reason,
                Some(Reason::InvalidTarget),
                "{file}"
            );
        }
        fx.system(
            "term.desktop",
            "[Desktop Entry]\nType=Application\nName=Term\nExec=term\nIcon=term\n",
        );
        fx.own(
            "term.desktop",
            "[Desktop Entry]\nName=Term\nNoDisplay=true\n",
        );
        let mut cache = VerdictCache::default();
        let keys = |items: &[calisto_proto::CandidateItem]| {
            items.iter().map(|i| i.key.clone()).collect::<Vec<_>>()
        };
        let items = candidates::collect(&fx.env, &mut cache);
        assert_eq!(keys(&items), ["mpv.desktop", "term.desktop"]);
        assert!(!items[0].own_entry && items[1].own_entry);
        assert_eq!(
            items[0].exec[0],
            fx.tmp.path().join("bin/mpv").to_string_lossy()
        );
        assert_eq!(items[0].exec.len(), 3);
        fx.create();
        assert_eq!(
            keys(&candidates::collect(&fx.env, &mut cache)),
            ["term.desktop"]
        );
    }

    #[test]
    fn find_lists_folders_by_entry_binary_and_name() {
        let fx = Fx::with_mpv();
        for dir in [".config/mpv", ".local/share/MPV", ".cache/other"] {
            std::fs::create_dir_all(fx.env.home.join(dir)).unwrap();
        }
        let found = find_folders(&fx.env, "mpv").unwrap();
        let shown: Vec<(String, String)> = found
            .iter()
            .map(|f| {
                (
                    f.path
                        .strip_prefix(&*fx.env.home.to_string_lossy())
                        .unwrap()
                        .to_owned(),
                    f.why.clone(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                (
                    "/.config/mpv".to_owned(),
                    "name matches the entry name in ~/.config".to_owned()
                ),
                (
                    "/.local/share/MPV".to_owned(),
                    "name matches the entry name in ~/.local/share".to_owned()
                ),
            ]
        );
        assert!(find_folders(&fx.env, "nothing").is_none());
    }
}
