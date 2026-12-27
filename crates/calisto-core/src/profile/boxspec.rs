//! The box a profile resolves to: bwrap and xdg-dbus-proxy argument vectors, environment and identity text (data only).

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use calisto_proto::{PathMode, PortalKey};

use super::Profile;
use super::validate::{Env, ResolvedPath, ResolvedPaths};

pub const BWRAP: &str = "/usr/bin/bwrap";
pub const XDG_DBUS_PROXY: &str = "/usr/bin/xdg-dbus-proxy";
/// The X server of a profile with `x11`: a bridge to Wayland and the server it starts (optional packages).
pub const XWAYLAND_SATELLITE: &str = "/usr/bin/xwayland-satellite";
pub const XWAYLAND: &str = "/usr/bin/Xwayland";
/// The programs a profile's own X server needs, where the launcher looks for them.
#[must_use]
pub fn x11_programs() -> [PathBuf; 2] {
    [XWAYLAND_SATELLITE.into(), XWAYLAND.into()]
}

/// Both are installed.
#[must_use]
pub fn x11_ready(programs: &[PathBuf; 2]) -> bool {
    programs.iter().all(|program| program.is_file())
}

/// Where X clients look for a display's socket.
pub const X11_SOCKETS: &str = "/tmp/.X11-unix";
/// The first display number offered to a box: with network, libxcb tries the host's abstract socket of that
/// number first, Landlock answers `EPERM` and libxcb does not go on to the file.
pub const FIRST_DISPLAY: u32 = 99;

/// «Tu apariencia» (M1): read-only, each bound only if present. Relative to `$HOME`.
pub const APPEARANCE: [&str; 8] = [
    ".config/fontconfig",
    ".local/share/fonts",
    ".icons",
    ".local/share/icons",
    ".themes",
    ".config/gtk-3.0/settings.ini",
    ".config/gtk-4.0/settings.ini",
    ".config/qt6ct",
];

/// Host variables the box may see, besides `LC_*`. Never `DISPLAY`, `SSH_AUTH_SOCK`, `GNUPGHOME`, `XAUTHORITY`.
const COPIED_FIRST: [&str; 2] = ["USER", "LANG"];
const COPIED_LAST: [&str; 5] = [
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_CURRENT_DESKTOP",
];

/// The X server only this box talks to; it runs in a box of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XServer {
    pub display: u32,
    /// Its listening socket (host path), in a 0700 directory: the server asks for no cookie.
    pub socket: PathBuf,
    /// Descriptor of that socket inside the server's bwrap.
    pub listen_fd: u32,
}

/// The box, as plain data. `box_spec` fills every field with the defaults below; `calisto-run` creates the
/// files and sockets the fields name, may overwrite a field it decides itself (the fd numbers, the source
/// sockets, `command`, `documents`) and then runs `bwrap_argv` and `proxy_argv` as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // plain on/off grants of the box
pub struct BoxSpec {
    pub id: String,
    /// Only `[A-Za-z0-9_-]`; anything else became `_`.
    pub instance: String,
    pub network: bool,
    pub pulseaudio: bool,
    pub dri: bool,
    /// Windows through this X server; the box then gets no Wayland socket.
    pub x11: Option<XServer>,
    /// `file-chooser` is allowed: the document portal's directory is mounted.
    pub file_chooser: bool,
    /// Mount `documents_dir` at `$XDG_RUNTIME_DIR/doc`: `file_chooser` or `screenshot`, or set by the caller when it forwards
    /// file arguments (4.6).
    pub documents: bool,
    /// `.flatpak-info` text; the caller puts it in a memfd and gives bwrap that fd (`flatpak_info_fd`).
    pub flatpak_info: String,
    /// Descriptor numbers inside the bwrap process: the identity file, and the `--info-fd` pipe/file.
    pub flatpak_info_fd: u32,
    pub info_fd: u32,
    /// `--json-status-fd`: bwrap writes `exit-code` there only when the command did start.
    pub status_fd: u32,
    /// Descriptor number of the identity file inside the proxy's own bwrap.
    pub proxy_flatpak_info_fd: u32,
    /// Where `--info-fd` output is kept: `$XDG_RUNTIME_DIR/.flatpak/<instance>/bwrapinfo.json`.
    pub info_file: PathBuf,
    pub runtime_dir: PathBuf,
    /// `$XDG_RUNTIME_DIR/calisto/<instance>`: removed on exit.
    pub instance_dir: PathBuf,
    /// The security-context listening socket (host path), bound at `wayland-0`.
    pub wayland_socket: PathBuf,
    /// Directory holding the proxy socket; it is the only thing of the host the proxy's box can write.
    pub proxy_dir: PathBuf,
    /// The proxy's listening socket (host path), bound at `bus`.
    pub proxy_socket: PathBuf,
    /// The host session bus socket the proxy connects to.
    pub session_bus: PathBuf,
    /// Host `pulse/native`, bound only with `pulseaudio` and when it exists.
    pub pulse_socket: PathBuf,
    /// Host `doc/by-app/<id>`.
    pub documents_dir: PathBuf,
    /// The profile's own home on the host, bound at `home`.
    pub home_host: PathBuf,
    /// The real `$HOME` path, where the box sees its own home.
    pub home: PathBuf,
    /// Granted paths, canonical, bound at their host path after the home.
    pub granted: Vec<ResolvedPath>,
    /// One open descriptor per `granted` path, set by the caller: bwrap then mounts what was checked, not
    /// what the path names by then. Empty: bound by path.
    pub granted_fds: Vec<u32>,
    /// «Tu apariencia» sources; empty when `look` is off.
    pub appearance: Vec<PathBuf>,
    pub render_nodes: Vec<PathBuf>,
    pub pci_roots: Vec<PathBuf>,
    /// The program and its arguments after `--`; starts as the profile's `exec`, the caller appends the arguments.
    pub command: Vec<OsString>,
    /// The host variables `env` may copy.
    pub host_env: Vec<(String, String)>,
    /// `proxy_rules` of the profile.
    pub proxy_rules: Vec<String>,
    /// An `[appimage]` profile's host tree (`<store>/<name>/current/tree`), bound read-only at `/app`.
    pub app_tree: Option<PathBuf>,
    /// The tree opened by the caller at launch: the version cannot change under a running box.
    pub app_tree_fd: Option<u32>,
    /// `ARGV0` for an `AppImage`: the profile's name.
    pub argv0: Option<String>,
}

/// Where an `AppImage`'s tree is inside the box.
pub const APP_DIR: &str = "/app";
/// Chromium's own sandbox cannot start in the box, and the box has Wayland or X11, never both: newer Electrons
/// dropped `--ozone-platform-hint` and guess X11 without the flag (F5-B B3, found in validation, Electron 45).
fn electron_args(x11: bool) -> [&'static str; 2] {
    let platform = if x11 {
        "--ozone-platform=x11"
    } else {
        "--ozone-platform=wayland"
    };
    ["--no-sandbox", platform]
}

/// The box's command for an `[appimage]` profile: the tree prefix of the program becomes `/app`, and an
/// Electron gets [`electron_args`] right after it, before the profile's own arguments. Other profiles keep
/// `exec` as it is.
fn box_command(profile: &Profile, env: &Env) -> (Vec<OsString>, Option<PathBuf>) {
    let plain = || profile.exec.iter().map(OsString::from).collect();
    let Some(table) = &profile.appimage else {
        return (plain(), None);
    };
    let tree = super::appimage_tree(&env.data_home, &table.name);
    let Some((program, args)) = profile.exec.split_first() else {
        return (plain(), Some(tree));
    };
    let Ok(inside) = Path::new(program).strip_prefix(&tree) else {
        // The validator refuses this; keep the host words rather than guess.
        return (plain(), Some(tree));
    };
    let mut command = vec![Path::new(APP_DIR).join(inside).into_os_string()];
    if table.electron {
        command.extend(electron_args(profile.values.x11).iter().map(OsString::from));
    }
    command.extend(args.iter().map(OsString::from));
    (command, Some(tree))
}

fn clean_instance(instance: &str) -> String {
    instance
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// `/.flatpak-info` for the box and for its proxy: the identity portals read.
#[must_use]
pub fn flatpak_info(profile: &Profile, instance: &str) -> String {
    let mut text = format!(
        "[Application]\nname={}\n\n[Instance]\ninstance-id={}\n",
        profile.id,
        clean_instance(instance)
    );
    if profile.values.network {
        text.push_str("\n[Context]\nshared=network;\n");
    }
    text
}

fn portal_interface(key: PortalKey) -> &'static str {
    match key {
        PortalKey::FileChooser => "FileChooser",
        PortalKey::Camera => "Camera",
        PortalKey::Screenshot => "Screenshot",
        PortalKey::Screencast => "ScreenCast",
        PortalKey::Notifications => "Notification",
        PortalKey::OpenUri => "OpenURI",
    }
}

/// The `xdg-dbus-proxy` rules of a profile (4.3), all in one place. Always: the Settings portal (its
/// methods only read; the proxy matches whole interfaces, `Read*` matches nothing, C0) and
/// the replies to requests. Per allowed portal: its interface; the file chooser also talks to Documents and
/// the screen cast also its session paths. Per `[bus]` name: `--own` or `--talk`.
#[must_use]
pub fn proxy_rules(profile: &Profile) -> Vec<String> {
    const DESKTOP: &str = "org.freedesktop.portal.Desktop";
    const PATH: &str = "/org/freedesktop/portal/desktop";
    let mut rules = vec![
        format!("--call={DESKTOP}=org.freedesktop.portal.Settings.*@{PATH}"),
        format!("--call={DESKTOP}=org.freedesktop.DBus.Properties.Get@{PATH}"),
        format!("--broadcast={DESKTOP}=org.freedesktop.portal.Settings.SettingChanged@{PATH}"),
        format!("--broadcast={DESKTOP}=org.freedesktop.portal.Request.Response@{PATH}/request/*"),
    ];
    for portal in &profile.portals {
        rules.push(format!(
            "--call={DESKTOP}=org.freedesktop.portal.{}.*@{PATH}",
            portal_interface(*portal)
        ));
        match portal {
            PortalKey::FileChooser => {
                rules.push("--talk=org.freedesktop.portal.Documents".to_owned());
            }
            PortalKey::Screencast => {
                rules.push(format!(
                    "--call={DESKTOP}=org.freedesktop.portal.Session.*@{PATH}/session/*"
                ));
                rules.push(format!(
                    "--broadcast={DESKTOP}=org.freedesktop.portal.Session.Closed@{PATH}/session/*"
                ));
            }
            PortalKey::Notifications => rules.push(format!(
                "--broadcast={DESKTOP}=org.freedesktop.portal.Notification.ActionInvoked@{PATH}"
            )),
            _ => {}
        }
    }
    rules.extend(profile.own.iter().map(|name| format!("--own={name}")));
    rules.extend(profile.talk.iter().map(|name| format!("--talk={name}")));
    rules
}

/// The box for one launch of `profile`; `resolved` comes from `validate`.
#[must_use]
pub fn box_spec(profile: &Profile, resolved: &ResolvedPaths, env: &Env, instance: &str) -> BoxSpec {
    let instance = clean_instance(instance);
    let runtime_dir = env.runtime_dir.clone();
    let instance_dir = runtime_dir.join("calisto").join(&instance);
    let proxy_dir = instance_dir.join("proxy");
    let file_chooser = profile.portals.contains(&PortalKey::FileChooser);
    let (command, app_tree) = box_command(profile, env);
    BoxSpec {
        id: profile.id.clone(),
        network: profile.values.network,
        pulseaudio: profile.values.pulseaudio,
        dri: profile.values.dri,
        x11: profile.values.x11.then(|| XServer {
            display: FIRST_DISPLAY,
            socket: instance_dir.join("x11/socket"),
            listen_fd: 3,
        }),
        file_chooser,
        // The screenshot portal also answers with a file under `doc`.
        documents: file_chooser || profile.portals.contains(&PortalKey::Screenshot),
        flatpak_info: flatpak_info(profile, &instance),
        flatpak_info_fd: 3,
        info_fd: 4,
        status_fd: 5,
        proxy_flatpak_info_fd: 3,
        info_file: runtime_dir
            .join(".flatpak")
            .join(&instance)
            .join("bwrapinfo.json"),
        wayland_socket: instance_dir.join("wayland"),
        proxy_socket: proxy_dir.join("bus"),
        proxy_dir,
        instance_dir,
        session_bus: env.session_bus.clone(),
        pulse_socket: runtime_dir.join("pulse/native"),
        documents_dir: runtime_dir.join("doc/by-app").join(&profile.id),
        home_host: resolved.home.clone(),
        home: env.home.clone(),
        granted: resolved.paths.clone(),
        granted_fds: Vec::new(),
        appearance: if profile.values.look {
            APPEARANCE.iter().map(|rel| env.home.join(rel)).collect()
        } else {
            Vec::new()
        },
        render_nodes: env.render_nodes.clone(),
        pci_roots: env.pci_roots.clone(),
        command,
        argv0: app_tree.as_ref().map(|_| profile.name.clone()),
        app_tree,
        app_tree_fd: None,
        host_env: env.host_env.clone(),
        proxy_rules: proxy_rules(profile),
        runtime_dir,
        instance,
    }
}

fn flag(argv: &mut Vec<OsString>, name: &str, values: &[&OsStr]) {
    argv.push(name.into());
    argv.extend(values.iter().map(|a| (*a).to_owned()));
}

fn bind(argv: &mut Vec<OsString>, name: &str, src: &Path, dst: &Path) {
    flag(argv, name, &[src.as_os_str(), dst.as_os_str()]);
}

fn words(argv: &mut Vec<OsString>, items: &[&str]) {
    argv.extend(items.iter().map(OsString::from));
}

/// The start of a helper's box (the bus filter, the X server): no network, no home, `/usr` read-only.
fn helper_box() -> Vec<OsString> {
    let mut v: Vec<OsString> = vec![BWRAP.into()];
    words(
        &mut v,
        &[
            "--unshare-user",
            "--disable-userns",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup",
            "--unshare-net",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--ro-bind-try",
            "/etc/ld.so.cache",
            "/etc/ld.so.cache",
        ],
    );
    v
}

impl BoxSpec {
    /// Variables of the box (4.2), in a fixed order.
    #[must_use]
    pub fn env(&self) -> Vec<(OsString, OsString)> {
        let host = |name: &str| {
            self.host_env
                .iter()
                .find(|(n, v)| n == name && !v.contains('\0'))
                .map(|(_, v)| v.clone())
        };
        let mut out: Vec<(String, String)> = vec![("HOME".into(), self.home.display().to_string())];
        out.extend(
            COPIED_FIRST
                .iter()
                .filter_map(|n| host(n).map(|v| ((*n).to_owned(), v))),
        );
        let mut locale: Vec<&(String, String)> = self
            .host_env
            .iter()
            .filter(|(n, v)| n.starts_with("LC_") && !v.contains('\0') && is_plain_name(n))
            .collect();
        locale.sort();
        locale.dedup_by(|a, b| a.0 == b.0);
        out.extend(locale.into_iter().cloned());
        out.extend(host("TERM").map(|v| ("TERM".to_owned(), v)));
        let rt = self.runtime_dir.display();
        out.push(("PATH".into(), "/usr/local/bin:/usr/bin".into()));
        out.push(("XDG_RUNTIME_DIR".into(), rt.to_string()));
        // One or the other: with both, a GTK that needs X11 (Audacity) picks Wayland and shows no window.
        // Toolkits that ask the session type get the same answer.
        if let Some(x11) = &self.x11 {
            out.push(("DISPLAY".into(), format!(":{}", x11.display)));
            out.push(("XDG_SESSION_TYPE".into(), "x11".into()));
        } else {
            out.push(("WAYLAND_DISPLAY".into(), "wayland-0".into()));
            out.push(("XDG_SESSION_TYPE".into(), "wayland".into()));
        }
        // glycin (every GTK icon) sees `/.flatpak-info`, calls `flatpak-spawn`, which a host has no use
        // for, and GTK aborts. Its loaders run in this box instead; a nested one is not possible here.
        out.push(("GLYCIN_DISABLE_SANDBOX".into(), "i-know-the-risks".into()));
        out.push((
            "DBUS_SESSION_BUS_ADDRESS".into(),
            format!("unix:path={rt}/bus"),
        ));
        out.extend(
            COPIED_LAST
                .iter()
                .filter_map(|n| host(n).map(|v| ((*n).to_owned(), v))),
        );
        // GTK 3 opens the desktop's chooser only when told to; its own dialog sees the box's home alone.
        if self.file_chooser {
            out.push(("GTK_USE_PORTAL".into(), "1".into()));
        }
        if self.pulseaudio {
            out.push(("PULSE_SERVER".into(), format!("unix:{rt}/pulse/native")));
        }
        if self.app_tree.is_some() {
            out.push(("APPDIR".into(), APP_DIR.into()));
            out.extend(self.argv0.clone().map(|a| ("ARGV0".to_owned(), a)));
        }
        out.into_iter()
            .map(|(n, v)| (OsString::from(n), OsString::from(v)))
            .collect()
    }

    /// The whole `bwrap` command: program first, then the options, `--` and `command`.
    #[must_use]
    pub fn bwrap_argv(&self) -> Vec<OsString> {
        let mut v: Vec<OsString> = vec![BWRAP.into()];
        self.bwrap_isolation(&mut v);
        self.bwrap_devices(&mut v);
        self.bwrap_binds(&mut v);
        flag(&mut v, "--chdir", &[self.home.as_os_str()]);
        for (name, value) in self.env() {
            v.extend([OsString::from("--setenv"), name, value]);
        }
        v.push("--".into());
        v.extend(self.command.iter().cloned());
        v
    }

    /// Namespaces, session options and `--info-fd`.
    fn bwrap_isolation(&self, v: &mut Vec<OsString>) {
        words(
            v,
            &[
                "--unshare-user",
                "--disable-userns",
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
            ],
        );
        if !self.network {
            words(v, &["--unshare-net"]);
        }
        words(v, &["--die-with-parent", "--new-session", "--clearenv"]);
        words(v, &["--info-fd", &self.info_fd.to_string()]);
        words(v, &["--json-status-fd", &self.status_fd.to_string()]);
    }

    /// System read-only mounts, `/proc`, `/dev` and the GPU nodes.
    fn bwrap_devices(&self, v: &mut Vec<OsString>) {
        words(
            v,
            &[
                "--ro-bind",
                "/usr",
                "/usr",
                "--ro-bind-try",
                "/opt",
                "/opt",
                "--ro-bind",
                "/etc",
                "/etc",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/sbin",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
            ],
        );
        // Read-only: without it every start builds the font cache again, and Ryujinx crashes.
        words(
            v,
            &[
                "--ro-bind-try",
                "/var/cache/fontconfig",
                "/var/cache/fontconfig",
            ],
        );
        if self.dri {
            self.bind_gpu(v);
        }
    }

    fn bind_gpu(&self, v: &mut Vec<OsString>) {
        for node in &self.render_nodes {
            bind(v, "--dev-bind-try", node, node);
        }
        words(v, &["--ro-bind-try", "/sys/dev/char", "/sys/dev/char"]);
        for root in &self.pci_roots {
            bind(v, "--ro-bind-try", root, root);
        }
    }

    /// Tmpfs, home, granted paths, runtime dir sockets and the identity file.
    fn bwrap_binds(&self, v: &mut Vec<OsString>) {
        words(
            v,
            &["--tmpfs", "/tmp", "--tmpfs", "/var/tmp", "--tmpfs", "/run"],
        );
        bind(v, "--bind", &self.home_host, &self.home);
        for (i, granted) in self.granted.iter().enumerate() {
            let (by_fd, by_path) = match granted.mode {
                PathMode::Ro => ("--ro-bind-fd", "--ro-bind-try"),
                PathMode::Rw => ("--bind-fd", "--bind-try"),
            };
            if let Some(fd) = self.granted_fds.get(i) {
                let fd = OsString::from(fd.to_string());
                flag(v, by_fd, &[&fd, granted.path.as_os_str()]);
            } else {
                bind(v, by_path, &granted.path, &granted.path);
            }
        }
        for path in &self.appearance {
            bind(v, "--ro-bind-try", path, path);
        }
        if let Some(tree) = &self.app_tree {
            let app = OsStr::new(APP_DIR);
            match self.app_tree_fd {
                Some(fd) => flag(
                    v,
                    "--ro-bind-fd",
                    &[OsString::from(fd.to_string()).as_os_str(), app],
                ),
                None => flag(v, "--ro-bind", &[tree.as_os_str(), app]),
            }
        }
        let rt = self.runtime_dir.as_path();
        flag(v, "--dir", &[rt.as_os_str()]);
        flag(v, "--chmod", &[OsStr::new("0700"), rt.as_os_str()]);
        if let Some(x11) = &self.x11 {
            words(v, &["--dir", X11_SOCKETS]);
            let inside = Path::new(X11_SOCKETS).join(format!("X{}", x11.display));
            bind(v, "--ro-bind", &x11.socket, &inside);
        } else {
            bind(v, "--bind", &self.wayland_socket, &rt.join("wayland-0"));
        }
        bind(v, "--bind", &self.proxy_socket, &rt.join("bus"));
        if self.pulseaudio {
            bind(
                v,
                "--bind-try",
                &self.pulse_socket,
                &rt.join("pulse/native"),
            );
        }
        if self.documents {
            bind(v, "--bind-try", &self.documents_dir, &rt.join("doc"));
        }
        if self.network {
            words(
                v,
                &[
                    "--ro-bind-try",
                    "/run/systemd/resolve",
                    "/run/systemd/resolve",
                ],
            );
        }
        words(
            v,
            &[
                "--ro-bind-data",
                &self.flatpak_info_fd.to_string(),
                "/.flatpak-info",
            ],
        );
    }

    /// The proxy: its own `bwrap` (no network, only the proxy directory and the host bus writable, the same
    /// `/.flatpak-info`), then `xdg-dbus-proxy` with `--filter` and `proxy_rules`.
    #[must_use]
    pub fn proxy_argv(&self) -> Vec<OsString> {
        let mut v = helper_box();
        words(
            &mut v,
            &[
                "--ro-bind-data",
                &self.proxy_flatpak_info_fd.to_string(),
                "/.flatpak-info",
            ],
        );
        bind(&mut v, "--bind", &self.proxy_dir, &self.proxy_dir);
        bind(&mut v, "--bind", &self.session_bus, &self.session_bus);
        v.push("--".into());
        v.push(XDG_DBUS_PROXY.into());
        v.push(format!("unix:path={}", self.session_bus.display()).into());
        v.push(self.proxy_socket.clone().into_os_string());
        v.push("--filter".into());
        v.extend(self.proxy_rules.iter().map(OsString::from));
        v
    }

    /// The X server of a box with `x11`, in its own `bwrap`: of the host it gets the restricted Wayland socket,
    /// the listening descriptor and, with `dri`, the GPU. `-ac` because X cannot tell the user across user
    /// namespaces; the socket's directory is the gate.
    #[must_use]
    pub fn x_server_argv(&self) -> Option<Vec<OsString>> {
        const RUNTIME: &str = "/run/w";
        let x11 = self.x11.as_ref()?;
        let mut v = helper_box();
        words(
            &mut v,
            &[
                "--ro-bind-try",
                "/etc/X11",
                "/etc/X11",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
                "--dir",
                X11_SOCKETS,
                "--dir",
                RUNTIME,
            ],
        );
        if self.dri {
            self.bind_gpu(&mut v);
        }
        let inside = Path::new(RUNTIME).join("wayland-0");
        bind(&mut v, "--bind", &self.wayland_socket, &inside);
        for (name, value) in [
            ("XDG_RUNTIME_DIR", RUNTIME),
            ("WAYLAND_DISPLAY", "wayland-0"),
            ("PATH", "/usr/bin"),
        ] {
            words(&mut v, &["--setenv", name, value]);
        }
        words(
            &mut v,
            &[
                "--",
                XWAYLAND_SATELLITE,
                &format!(":{}", x11.display),
                "-ac",
                "-listenfd",
                &x11.listen_fd.to_string(),
            ],
        );
        Some(v)
    }
}

fn is_plain_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::file::{EXAMPLE, parse};

    fn env() -> Env {
        let mut env = Env::new(Path::new("/home/me"), Path::new("/run/user/1000"));
        env.render_nodes = vec![PathBuf::from("/dev/dri/renderD128")];
        env.pci_roots = vec![PathBuf::from("/sys/devices/pci0000:00")];
        env.host_env = [
            ("LANG", "es_ES.UTF-8"),
            ("LC_TIME", "C"),
            ("TERM", "xterm"),
            ("USER", "me"),
            ("DISPLAY", ":0"),
            ("SSH_AUTH_SOCK", "/x"),
            ("GNUPGHOME", "/g"),
            ("XAUTHORITY", "/xa"),
            ("XDG_CONFIG_HOME", "/home/me/.config"),
            ("XDG_CURRENT_DESKTOP", "niri"),
            ("SECRET", "no"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .to_vec();
        env
    }

    fn resolved(paths: &[(&str, PathMode)]) -> ResolvedPaths {
        ResolvedPaths {
            home: PathBuf::from("/home/me/.local/share/calisto/homes/org.calisto.run.x"),
            paths: paths
                .iter()
                .map(|(p, m)| ResolvedPath {
                    key: (*p).to_owned(),
                    path: PathBuf::from(p),
                    mode: *m,
                })
                .collect(),
            skipped: Vec::new(),
        }
    }

    fn quiet() -> Profile {
        let mut profile = parse(EXAMPLE).expect("example");
        profile.id = "org.calisto.run.x".into();
        profile.name = "x".into();
        profile.exec = vec!["/usr/bin/x".into(), "--".into()];
        profile.values.network = false;
        profile.values.pulseaudio = false;
        profile.values.dri = false;
        profile.values.look = false;
        profile.paths.clear();
        profile.portals.clear();
        profile.own.clear();
        profile
    }

    fn line(argv: &[OsString]) -> String {
        argv.iter()
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn bwrap_argv_for_a_closed_profile() {
        let spec = box_spec(
            &quiet(),
            &resolved(&[("/data/in", PathMode::Ro)]),
            &env(),
            "1234567890",
        );
        let text = line(&spec.bwrap_argv());
        let want = "/usr/bin/bwrap --unshare-user --disable-userns --unshare-pid --unshare-ipc \
--unshare-uts --unshare-cgroup --unshare-net --die-with-parent --new-session --clearenv --info-fd 4 --json-status-fd 5 \
--ro-bind /usr /usr --ro-bind-try /opt /opt --ro-bind /etc /etc --symlink usr/bin /bin \
--symlink usr/lib /lib --symlink usr/lib /lib64 --symlink usr/bin /sbin --proc /proc --dev /dev \
--ro-bind-try /var/cache/fontconfig /var/cache/fontconfig --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
--bind /home/me/.local/share/calisto/homes/org.calisto.run.x /home/me \
--ro-bind-try /data/in /data/in \
--dir /run/user/1000 --chmod 0700 /run/user/1000 \
--bind /run/user/1000/calisto/1234567890/wayland /run/user/1000/wayland-0 \
--bind /run/user/1000/calisto/1234567890/proxy/bus /run/user/1000/bus \
--ro-bind-data 3 /.flatpak-info --chdir /home/me \
--setenv HOME /home/me --setenv USER me --setenv LANG es_ES.UTF-8 --setenv LC_TIME C \
--setenv TERM xterm --setenv PATH /usr/local/bin:/usr/bin --setenv XDG_RUNTIME_DIR /run/user/1000 \
--setenv WAYLAND_DISPLAY wayland-0 --setenv XDG_SESSION_TYPE wayland --setenv GLYCIN_DISABLE_SANDBOX i-know-the-risks --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/run/user/1000/bus \
--setenv XDG_CONFIG_HOME /home/me/.config --setenv XDG_CURRENT_DESKTOP niri -- /usr/bin/x --";
        assert_eq!(text, want);
        assert!(
            !text.contains("/dev/dri")
                && !text.contains("DISPLAY :0")
                && !text.contains("SSH_AUTH")
        );
        assert!(!text.contains("pulse") && !text.contains("/doc") && !text.contains("resolve"));
    }

    fn appimage(electron: bool) -> Profile {
        let mut profile = quiet();
        let tree = "/home/me/.local/share/calisto/appimages/x/current/tree";
        profile.exec = vec![format!("{tree}/AppRun"), "--flag".into()];
        profile.appimage = Some(crate::profile::AppimageTable {
            name: "x".into(),
            electron,
        });
        profile
    }

    #[test]
    fn box_binds_tree_read_only_at_app() {
        let mut spec = box_spec(&appimage(false), &resolved(&[]), &env(), "1234567890");
        let text = line(&spec.bwrap_argv());
        let tree = "/home/me/.local/share/calisto/appimages/x/current/tree";
        assert!(
            text.contains(&format!(
                "--bind /home/me/.local/share/calisto/homes/org.calisto.run.x /home/me --ro-bind {tree} /app --dir /run/user/1000"
            )),
            "{text}"
        );
        assert!(
            text.ends_with(
                "--setenv XDG_CURRENT_DESKTOP niri --setenv APPDIR /app --setenv ARGV0 x -- /app/AppRun --flag"
            ),
            "{text}"
        );
        assert!(!text.contains("APPIMAGE") && !text.contains(&format!("{tree} /home")));
        spec.app_tree_fd = Some(9);
        assert!(line(&spec.bwrap_argv()).contains(" --ro-bind-fd 9 /app "));
        // A plain profile gets neither the mount nor the variables.
        let plain = line(&box_spec(&quiet(), &resolved(&[]), &env(), "1").bwrap_argv());
        assert!(!plain.contains("/app") && !plain.contains("APPDIR"));
    }

    #[test]
    fn electron_args_only_inside_the_box() {
        let profile = appimage(true);
        let spec = box_spec(&profile, &resolved(&[]), &env(), "1234567890");
        assert_eq!(
            line(&spec.command),
            "/app/AppRun --no-sandbox --ozone-platform=wayland --flag"
        );
        // The profile, and so the menu entry and every host launch, keep the words without them.
        assert!(!profile.exec.iter().any(|a| a.contains("sandbox")));
        let spec = box_spec(&appimage(false), &resolved(&[]), &env(), "1");
        assert_eq!(line(&spec.command), "/app/AppRun --flag");
    }

    #[test]
    fn bwrap_argv_with_network_dri_sound_and_files() {
        let mut profile = quiet();
        profile.values.network = true;
        profile.values.pulseaudio = true;
        profile.values.dri = true;
        profile.values.look = true;
        profile.portals = vec![PortalKey::FileChooser];
        let granted = resolved(&[("/data/rw", PathMode::Rw), ("/data/ro", PathMode::Ro)]);
        let spec = box_spec(&profile, &granted, &env(), "42");
        let argv = spec.bwrap_argv();
        let text = line(&argv);
        assert!(!text.contains("--unshare-net"));
        assert!(text.contains("--dev-bind-try /dev/dri/renderD128 /dev/dri/renderD128"));
        assert!(!text.contains("/dev/dri/card"));
        assert!(text.contains("--ro-bind-try /sys/dev/char /sys/dev/char"));
        assert!(text.contains("--ro-bind-try /sys/devices/pci0000:00 /sys/devices/pci0000:00"));
        assert!(
            text.contains("--ro-bind-try /home/me/.config/fontconfig /home/me/.config/fontconfig")
        );
        assert!(text.contains("--ro-bind-try /home/me/.config/qt6ct /home/me/.config/qt6ct"));
        assert!(
            text.contains("--bind-try /run/user/1000/pulse/native /run/user/1000/pulse/native")
        );
        assert!(
            text.contains(
                "--bind-try /run/user/1000/doc/by-app/org.calisto.run.x /run/user/1000/doc"
            )
        );
        assert!(text.contains("--ro-bind-try /run/systemd/resolve /run/systemd/resolve"));
        assert!(text.contains("--setenv PULSE_SERVER unix:/run/user/1000/pulse/native"));
        let at = |needle: &str| text.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let home = at("--bind /home/me/.local/share/calisto/homes/org.calisto.run.x /home/me");
        let rw = at("--bind-try /data/rw /data/rw");
        let ro = at("--ro-bind-try /data/ro /data/ro");
        let look = at("--ro-bind-try /home/me/.icons");
        let runtime = at("--dir /run/user/1000");
        assert!(home < rw && rw < ro && ro < look && look < runtime);
        assert!(at("--tmpfs /run") < at("--ro-bind-try /run/systemd/resolve"));
        assert!(at("--tmpfs /run") < runtime);
        assert_eq!(argv.last(), Some(&OsString::from("--")));
    }

    #[test]
    fn env_never_leaks_the_host() {
        let spec = box_spec(&quiet(), &resolved(&[]), &env(), "1");
        let names: Vec<String> = spec
            .env()
            .iter()
            .map(|(n, _)| n.to_string_lossy().into_owned())
            .collect();
        for banned in [
            "DISPLAY",
            "SSH_AUTH_SOCK",
            "GNUPGHOME",
            "XAUTHORITY",
            "SECRET",
        ] {
            assert!(!names.iter().any(|n| n == banned), "{banned}");
        }
        assert_eq!(names[0], "HOME");
        assert!(names.contains(&"WAYLAND_DISPLAY".to_owned()));
    }

    fn x11_box(network: bool, dri: bool) -> BoxSpec {
        let mut profile = quiet();
        profile.values.x11 = true;
        profile.values.network = network;
        profile.values.dri = dri;
        box_spec(
            &profile,
            &resolved(&[("/data/rw", PathMode::Rw)]),
            &env(),
            "42",
        )
    }

    #[test]
    fn an_x11_box_has_no_wayland() {
        let mut spec = x11_box(true, true);
        spec.x11.as_mut().expect("x11").display = 101;
        let text = line(&spec.bwrap_argv());
        assert!(!text.to_lowercase().contains("wayland"), "{text}");
        let socket = "/run/user/1000/calisto/42/x11/socket";
        let bound = format!("--dir /tmp/.X11-unix --ro-bind {socket} /tmp/.X11-unix/X101");
        assert!(text.find(&bound) > text.find("--tmpfs /tmp "), "{text}");
        assert!(text.contains("--setenv DISPLAY :101 --setenv XDG_SESSION_TYPE x11 "));
        assert!(!text.contains("DISPLAY :0"));
    }

    #[test]
    fn a_wayland_box_has_no_display() {
        let spec = box_spec(&quiet(), &resolved(&[]), &env(), "42");
        let text = line(&spec.bwrap_argv());
        assert!(!text.contains(" DISPLAY ") && !text.contains("X11"));
        assert_eq!(spec.x_server_argv(), None);
    }

    /// The whole of it: whatever this server's box gets, a flaw in Xwayland gets.
    #[test]
    fn x_server_argv_golden() {
        let want = "/usr/bin/bwrap --unshare-user --disable-userns --unshare-pid --unshare-ipc \
--unshare-uts --unshare-cgroup --unshare-net --die-with-parent --new-session --clearenv \
--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
--ro-bind-try /etc/ld.so.cache /etc/ld.so.cache --ro-bind-try /etc/X11 /etc/X11 --proc /proc --dev /dev \
--tmpfs /tmp --dir /tmp/.X11-unix --dir /run/w \
--bind /run/user/1000/calisto/42/wayland /run/w/wayland-0 \
--setenv XDG_RUNTIME_DIR /run/w --setenv WAYLAND_DISPLAY wayland-0 --setenv PATH /usr/bin \
-- /usr/bin/xwayland-satellite :99 -ac -listenfd 3";
        let argv = |network, dri| line(&x11_box(network, dri).x_server_argv().expect("x11"));
        assert_eq!(argv(false, false), want);
        // The application's network is not the server's.
        assert_eq!(argv(true, false), want);
        let gpu = argv(false, true);
        assert!(gpu.contains(
            "--dir /run/w --dev-bind-try /dev/dri/renderD128 /dev/dri/renderD128 --ro-bind-try /sys/dev/char"
        ));
    }

    #[test]
    fn an_electron_with_x11_asks_for_x11() {
        let mut profile = appimage(true);
        profile.values.x11 = true;
        let spec = box_spec(&profile, &resolved(&[]), &env(), "1");
        assert_eq!(
            line(&spec.command),
            "/app/AppRun --no-sandbox --ozone-platform=x11 --flag"
        );
    }

    #[test]
    fn proxy_argv_golden() {
        let mut profile = quiet();
        profile.portals = vec![PortalKey::FileChooser, PortalKey::Screencast];
        profile.own = vec!["org.mpris.MediaPlayer2.x".into()];
        profile.talk = vec!["org.kde.*".into()];
        let spec = box_spec(&profile, &resolved(&[]), &env(), "1234567890");
        let want = "/usr/bin/bwrap --unshare-user --disable-userns --unshare-pid --unshare-ipc \
--unshare-uts --unshare-cgroup --unshare-net --die-with-parent --new-session --clearenv \
--ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
--ro-bind-try /etc/ld.so.cache /etc/ld.so.cache --ro-bind-data 3 /.flatpak-info \
--bind /run/user/1000/calisto/1234567890/proxy /run/user/1000/calisto/1234567890/proxy \
--bind /run/user/1000/bus /run/user/1000/bus -- /usr/bin/xdg-dbus-proxy \
unix:path=/run/user/1000/bus /run/user/1000/calisto/1234567890/proxy/bus --filter \
--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop \
--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get@/org/freedesktop/portal/desktop \
--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.SettingChanged@/org/freedesktop/portal/desktop \
--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.Response@/org/freedesktop/portal/desktop/request/* \
--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.FileChooser.*@/org/freedesktop/portal/desktop \
--talk=org.freedesktop.portal.Documents \
--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.ScreenCast.*@/org/freedesktop/portal/desktop \
--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Session.*@/org/freedesktop/portal/desktop/session/* \
--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Session.Closed@/org/freedesktop/portal/desktop/session/* \
--own=org.mpris.MediaPlayer2.x --talk=org.kde.*";
        assert_eq!(line(&spec.proxy_argv()), want);
    }

    #[test]
    fn proxy_rules_golden() {
        let mut profile = quiet();
        assert_eq!(proxy_rules(&profile).len(), 4);
        profile.portals = vec![
            PortalKey::Camera,
            PortalKey::Screenshot,
            PortalKey::Notifications,
            PortalKey::OpenUri,
        ];
        let rules = proxy_rules(&profile);
        let desktop = "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal";
        assert_eq!(
            rules[4..],
            [
                format!("{desktop}.Camera.*@/org/freedesktop/portal/desktop"),
                format!("{desktop}.Screenshot.*@/org/freedesktop/portal/desktop"),
                format!("{desktop}.Notification.*@/org/freedesktop/portal/desktop"),
                "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Notification.ActionInvoked@/org/freedesktop/portal/desktop".to_owned(),
                format!("{desktop}.OpenURI.*@/org/freedesktop/portal/desktop"),
            ]
        );
    }

    #[test]
    fn identity_text() {
        let mut profile = quiet();
        assert_eq!(
            flatpak_info(&profile, "42"),
            "[Application]\nname=org.calisto.run.x\n\n[Instance]\ninstance-id=42\n"
        );
        profile.values.network = true;
        assert!(flatpak_info(&profile, "42").ends_with("\n[Context]\nshared=network;\n"));
        let spec = box_spec(&profile, &resolved(&[]), &env(), "4\n2/..");
        assert_eq!(spec.instance, "4_2___");
        assert!(!spec.flatpak_info.contains("2/"));
        assert_eq!(
            spec.info_file,
            Path::new("/run/user/1000/.flatpak/4_2___/bwrapinfo.json")
        );
    }

    #[test]
    fn no_card_node_ever() {
        let mut env = env();
        env.render_nodes.push(PathBuf::from("/dev/dri/renderD129"));
        let mut profile = quiet();
        profile.values.dri = true;
        let text = line(&box_spec(&profile, &resolved(&[]), &env, "1").bwrap_argv());
        assert!(text.contains("renderD129") && !text.contains("card"));
    }

    #[test]
    fn documents_follow_the_file_chooser() {
        let mut profile = quiet();
        assert!(!box_spec(&profile, &resolved(&[]), &env(), "1").documents);
        profile.portals = vec![PortalKey::FileChooser];
        let mut spec = box_spec(&profile, &resolved(&[]), &env(), "1");
        assert!(spec.documents && spec.file_chooser);
        spec.documents = false;
        assert!(!line(&spec.bwrap_argv()).contains("/doc"));
    }
}
