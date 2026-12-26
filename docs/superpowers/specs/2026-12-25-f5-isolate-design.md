# F5 design, delivery A: run isolated (Calisto 0.5) and Barita's profile editor

> Landed as Calisto 0.9 and protocol v8 (F6, F7 and F8 merged first); 0.5 and v4 below are the numbers planned.

Status: approved by the author, 2026-12-25 (preview approved the same day with P1–P4 as recommended; M1–M6 accepted with the document). Implements ROADMAP F5 minus the AppImage half, DESIGN.md 6.3, 7, 8, 9.
Spike: `CODIGO/docs/estudios/2026-12-24-calisto-f5-portales-spike.md` (D7, option B). Look:
`CODIGO/docs/planes/2026-12-25-calisto-f5-preview-artefactos/index.html` (server `calisto-f5-preview`, port 8819).

## 1. Decisions

Fixed before F5 (DESIGN 6.3, D7 report): profile = TOML per application under `$XDG_CONFIG_HOME/calisto/profiles/`,
Flatpak's categories; bubblewrap + xdg-dbus-proxy + `wp_security_context_v1`; Flatpak-compatible identity (option B);
`--disable-userns`; ids never equal a Flatpak id; Bubblejail is reference, not dependency.

Taken with the author on 2026-12-25:

| Id | Question | Chosen | Rejected |
|---|---|---|---|
| I1 | One delivery or two | Two: A isolate (0.5, this document), B AppImage (designed later, on top of A) | One: the AppImage half has no real file on this machine to try (section 2) and doubles the review surface of the launcher |
| I2 | A new profile | Own empty home (M6) bound at `$HOME`; no network, GPU, sound, devices; restricted Wayland; portals file chooser and notifications. «Buscar sus carpetas de siempre» proposes, ticks nothing | Own home plus guessed folders ticked; templates per kind |
| I3 | Launcher | Two files in `$XDG_DATA_HOME/applications/`: `<id>.desktop` (menu entry, `Exec=calisto-run`, `X-Calisto-Profile=`) and `<entry>.desktop` with `Hidden=true`, `X-Calisto-Hides=<id>`. A person's own `<entry>.desktop` is kept in the journal and restored | One same-name file: the portal's access dialog finds no `<id>.desktop` and shows a generic title |
| I4 | The box cannot start | Refuse; notice «Abrir sin perfil esta vez», one click, one launch, waits 60 s. `calisto panic` flag makes every launcher start unprofiled; never a partial profile | Fall back unprofiled on its own; refuse with a command to copy |
| I5 | GPU and sound | GPU = `/dev/dri/renderD*` and the `/sys` entries Mesa reads, never `card*`. Sound = the `pulse` socket only, never `pipewire-0`. The sound label depends on chunk C0's microphone test | Whole `/dev/dri`; native PipeWire socket |
| I6 | X11 | Not offered. An app that needs X11 cannot get a profile; the editor and the command line say why | Offered as a broad grant in red |
| I7 | Portals | Filtered per interface in xdg-dbus-proxy: the profile's list is enforced | The whole `org.freedesktop.portal.Desktop` name, as Flatpak |

Approved with the preview (its section 10): P1 profiles live in Permisos, group «Con perfil de Calisto» (rejected: own
sidebar entry «Aislar»); P2 removing a profile keeps its home; P3 X11 apps listed last and grey in the create dialog;
P4 id = `org.calisto.run.<name>`, name from the entry file.

My calls (shown in the preview or added after the builder read; the author may still reject them):

| Id | Call | Why |
|---|---|---|
| M1 | «Tu apariencia»: fonts, icons, cursor and GTK/Qt theme files, read-only, on by default | Without it every isolated app looks unthemed; the files hold no secrets |
| M2 | The Settings portal (read) is always allowed | Colour scheme and accent; read-only, reveals nothing else |
| M3 | File arguments go through the document portal, read-write for that file (4.6) | Opening a file from another app must work; the app gets that file only, as with `flatpak run --file-forwarding` |
| M4 | The profile's `exec` wins over the entry's; a mismatch refuses | The entry is the fallback command for an unprofiled launch only |
| M5 | No seccomp filter in F5 | It needs a BPF builder dependency; `--disable-userns` blocks forged identities (D7 item 10) and `--new-session` blocks `TIOCSTI`. Left as a residual risk for the security review |
| M6 | Home directory `$XDG_DATA_HOME/calisto/homes/<id>/` | Repository paths are English; Barita says «Su casa propia» |

## 2. Measured on the reference machine (2026-12-25, read only)

| Fact | Value |
|---|---|
| Foreign packages | 4: `decent-sampler-bin` (the only desktop app; X11 only: `dlopen` of `libX11`, no Wayland library; sound through ALSA), `xdg-ninja`, `it87-dkms-git`, `lib32-libxslt` |
| "AppImage" files | 4 under `~/.config/Ryujinx/`: none is an AppImage (no `AI\x02` magic, no squashfs; a `pydata` section: PyInstaller one-file executables). Two are the same file; one is aarch64 |
| Desktop entries | 59 visible system entries with a window; 7 need X11 by the rule of 4.7 (audacity and qtractor force it in `Exec`; Decent Sampler, Dexed, dosbox, lstopo, Ryujinx load `libX11` and no Wayland library) |
| Own entries | 80 in `~/.local/share/applications`, 26 shadow a system entry (mostly `NoDisplay=true`) |
| mimeapps | `~/.config/mimeapps.list` names `zen.desktop` for 2 types |
| GPU, sound | `card1`, `renderD128` (AMD); sockets `pipewire-0`, `pulse/native`; WirePlumber gives clients with `/.flatpak-info` its `flatpak` access (default permissions `RX`) |
| Celestina | `celestina-core::desktop_entry` honours `Hidden` and `NoDisplay` |
| `calisto panic` | Does not exist yet; F5 adds it, F7 extends it to the nftables table |

## 3. Components

```text
calisto-core::profile   model, strict TOML, validation, resolution to a BoxSpec, X11 rule, entry rewrite (pure)
calisto-run (new crate) the launcher: panic flag, scope, security-context socket, proxy, bwrap, notice, cleanup
calisto-session         areas `profiles` and `profile_candidates`, actions, launcher files, journal
calisto                 `calisto perfil …`, `calisto panic [--off]`, status line
Barita (Celestina)      Permisos: group «Con perfil de Calisto», editor, dialogs, panic strip
```

`calisto-run` links `calisto-core` only. It never talks to `calisto-session`, so it works with both services
stopped, as `calisto panic` and `calisto undo` do.

## 4. The profile

### 4.1 File

`$XDG_CONFIG_HOME/calisto/profiles/<name>.toml`, mode 0600. `<name>` matches `[a-z0-9][a-z0-9-]{0,62}`.

```toml
format = 1
id = "org.calisto.run.mpv"
name = "mpv"
entry = "mpv.desktop"
exec = ["/usr/bin/mpv", "--player-operation-mode=pseudo-gui", "--"]

[shared]
network = false
[sockets]
wayland = true
pulseaudio = true
[devices]
dri = true
[filesystems]
"xdg-videos" = "ro"
"~/Música" = "rw"
[appearance]
look = true            # «Tu apariencia» (M1)
[portals]
allow = ["file-chooser", "notifications"]
[bus]
own = ["org.mpris.MediaPlayer2.mpv"]
talk = []
```

- Strict schema: an unknown key, a wrong type, `format` other than 1 or `wayland = false` refuse the profile.
- `id` = `org.calisto.run.<name>`; must match the file name and never equal an installed Flatpak id.
- `exec`: absolute path first, from the entry's `Exec` with field codes removed; `%f %F %u %U` become the arguments
  `calisto-run` receives. Never a shell: an entry whose `Exec` is a shell line (`sh -c`) cannot get a profile.
- `[filesystems]` keys: `xdg-*` names (resolved from `user-dirs.dirs`), `~/…` or absolute paths; values `ro` or `rw`.
  Refused: `/`, `~`, any ancestor of `$HOME`, `/proc`, `/sys`, `/dev`, `/run`, `/etc`, `$XDG_RUNTIME_DIR`, `~/.ssh`,
  `~/.gnupg`, `~/.local/share/keyrings`, `~/.config/calisto`, `~/.local/state/calisto`,
  `~/.local/share/applications`, `~/.config/autostart`, `~/.config/systemd`, the shell's rc files, and any path
  holding one of them. A missing path is skipped at launch, not created.
- A new profile allows `file-chooser`, plus `notifications` when C0 offers it.
- `[portals] allow` ⊆ the offered list (4.4). `[bus]` names: D-Bus names, `*` only as the last segment, never a
  name under `org.freedesktop.portal.`, `org.freedesktop.Flatpak`, `org.freedesktop.systemd1` or `org.freedesktop.DBus`.
- Hand edits are allowed. `calisto-session` keeps the SHA-256 of what it last wrote; a different file is «editado
  a mano». A change is never applied to a running instance.

### 4.2 Box shape (`calisto-core` resolves, `calisto-run` executes)

bwrap: `--unshare-user --disable-userns --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup`,
`--unshare-net` unless `network`, `--die-with-parent --new-session --clearenv`, `--info-fd` (bwrapinfo).
No seccomp filter (M5). Binds, in order:

| What | How |
|---|---|
| `/usr`, `/opt`, `/etc` | read-only; `/bin /lib /lib64 /sbin` as symlinks into `/usr` |
| `/proc`, `/dev` | `--proc`, `--dev`; `/dev/dri/renderD*` and `/sys/dev/char`, `/sys/devices/pci*` read-only when `dri` |
| `/tmp`, `/var/tmp`, `/run` | tmpfs |
| `$HOME` | the profile's home, read-write, bound at the real `$HOME` path |
| granted paths | by descriptor (`--bind-fd`, bubblewrap 0.10 or later), at their host path, after the home (the document portal needs host paths: D7 item 8) |
| «Tu apariencia» | read-only: `~/.config/fontconfig`, `~/.local/share/fonts`, `~/.icons`, `~/.local/share/icons`, `~/.themes`, `~/.config/gtk-3.0/settings.ini`, `~/.config/gtk-4.0/settings.ini`, `~/.config/qt6ct`, each only if present |
| `$XDG_RUNTIME_DIR` | tmpfs, then: `wayland-0` ← the security-context socket; `bus` ← the proxy socket; `pulse/native` when `pulseaudio`; `doc` ← `doc/by-app/<id>` when `file-chooser`, `screenshot` or a file argument (4.6); the launch is refused if the portal does not answer |
| DNS | `/run/systemd/resolve` read-only when `network` (`/etc/resolv.conf` points there) |
| `/.flatpak-info` | from an fd (4.3) |

Environment: `HOME`, `USER`, `LANG`, `LC_*`, `TERM`, `PATH=/usr/local/bin:/usr/bin`, `XDG_RUNTIME_DIR`,
`WAYLAND_DISPLAY=wayland-0`, `DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus`, `XDG_*_HOME` and
`XDG_CURRENT_DESKTOP` copied, `PULSE_SERVER` when sound. Never `DISPLAY`, `SSH_AUTH_SOCK`, `GNUPGHOME`, `XAUTHORITY`.

### 4.3 Identity and bus

As D7 recommends: `.flatpak-info` (`[Application] name=<id>`, `[Instance] instance-id=<random 10 digits>`,
`[Context] shared=network` only with network) in a memfd; `bwrapinfo.json` under
`$XDG_RUNTIME_DIR/.flatpak/<instance>/` from `--info-fd`, removed on exit. `xdg-dbus-proxy` runs in its own bwrap
with the same `/.flatpak-info`, `--filter`, and:

- always: `--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop`
  (the proxy takes a whole member or `<interface>.*`, no prefix; the interface has only `Read`, `ReadAll`, `ReadOne`),
  `…=org.freedesktop.DBus.Properties.Get@/org/freedesktop/portal/desktop`, `--broadcast` of `Settings.SettingChanged`
  and of `org.freedesktop.portal.Request.Response@/org/freedesktop/portal/desktop/request/*`;
- per allowed portal: `--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.<Iface>.*@/org/freedesktop/portal/desktop`
  plus the `Session.*` paths and a `--broadcast` of `Session.Closed@…/session/*` for screen cast, and a
  `--broadcast` of `Notification.ActionInvoked@/org/freedesktop/portal/desktop` for notifications; `file-chooser` adds `--talk=org.freedesktop.portal.Documents`;
- per `[bus]` name: `--own` or `--talk`.

Chunk C0 confirmed each rule against the real portals (`docs/evidence/2026-12-f5a.md`).

### 4.4 Portals offered in F5

| Key | Interface | State |
|---|---|---|
| `file-chooser` | FileChooser (+ Documents) | tested in D7 |
| `camera` | Camera | tested in D7 |
| `screenshot` | Screenshot | tested in D7 |
| `screencast` | ScreenCast | tested in D7 |
| `notifications` | Notification | tested in C0 |
| `open-uri` | OpenURI | tested in C0 |

Not offered, shown grey with the reason: Background (writes `flatpak run <id>`), Location, every other interface.

### 4.5 Wayland

`calisto-run` connects to the compositor (`wayland-client`, pure Rust backend), binds
`wp_security_context_manager_v1`, creates a listening socket `$XDG_RUNTIME_DIR/calisto/<instance>/wayland`,
`create_listener(listen_fd, close_fd)`, `set_sandbox_engine("org.calisto")`, `set_app_id(<id>)`,
`set_instance_id(<instance>)`, `commit`. It keeps `close_fd` until the box exits. No global → refuse (I4).

With `network`, bwrap starts inside a Landlock domain (crate `landlock`, scope `AbstractUnixSocket`, all or nothing):
the host's abstract sockets, Xwayland's among them, refuse the box. A kernel without that scope (before 6.12, or with
Landlock off) refuses the launch and the notice says to turn the profile's network off. Without `network` the box has
its own namespace and needs none of this. The domain goes on a thread of its own: an unprofiled launch never inherits it.

### 4.6 File arguments (M3)

Each argument that is an existing local file or a `file://` URI is added to the document portal for `<id>`
(`Documents.AddFull`, flags reuse-existing, permissions read, write) and replaced by its path under
`$XDG_RUNTIME_DIR/doc/<doc-id>/<name>`. What the box already sees (granted, or under `/usr`, `/etc`, `/opt`) passes as its own path, without a document; any other
folder refuses the launch. So does a link that sits where the profile writes, or that leads into a forbidden path.
Other arguments pass unchanged. A path that cannot be added refuses the
launch with the notice, never widens the box. Documents stay until the person removes them (as Flatpak); the profile
item counts them.

### 4.7 X11 rule (explainable, read only)

An entry needs X11 when its `Exec` sets `GDK_BACKEND=x11`, `QT_QPA_PLATFORM=xcb` or `-platform xcb`, or when its
binary (ELF, resolved on `PATH`) neither links nor names `libwayland-client`, `libgtk-3/4`, `libQt5Gui`/`libQt6Gui`,
`libSDL2/3` or `libxul`, yet names `libX11.so`. The verdict names the rule that matched. Scripts and unreadable files
get no verdict: they may get a profile, and a box with no window says so through the notice.

## 5. Launch (`calisto-run <name> -- <exec…> [args]`)

1. Panic flag `$XDG_STATE_HOME/calisto/panic` present → exec the entry's command unprofiled. Nothing else.
2. Read and validate the profile; refuse on error (notice names the line and key). The command after `--` must
   start with the profile's `exec` (M4); otherwise refuse («la entrada y el perfil no coinciden»).
3. Security-context socket (4.5), proxy (4.3), file arguments (4.6).
4. Move itself into a transient scope `app-calisto-<id>-<instance>.scope` (systemd user manager,
   `StartTransientUnit` with its own pid; failure is not fatal: identity then falls back, DESIGN 7), then bwrap (4.2).
   Last, so a refused launch never counts as the isolated application; a box that fails leaves the scope. Each child: fixed argv, own process group,
   stdin `/dev/null`, deadline for start-up (proxy socket ready within 5 s).
5. Wait for the box; on exit remove `$XDG_RUNTIME_DIR/calisto/<instance>/` and `.flatpak/<instance>/`, close the
   context, stop the proxy. The box did start only if bwrap reports `exit-code` on `--json-status-fd`; a non-zero
   exit without it is a refusal.
6. Any refusal: notice through `org.freedesktop.Notifications` with actions `unprofiled-<random>` («Abrir sin perfil esta
   vez») and `barita` («Ver en Barita»), hint `x-calisto-app=<id>`; wait 60 s; `unprofiled` execs the command
   unprofiled. Without a notification server, the reason goes to stderr and the journal of the user manager. The last
   failure goes to `$XDG_STATE_HOME/calisto/run/<name>.json` (`at`, `reason`) for Barita.

`calisto-run --sin-perfil <name> -- …` runs unprofiled on purpose (the command the terminal message gives).

## 6. Launcher files and undo

- Create: profile file, `<id>.desktop` (a copy of the system entry: `Name`, `Icon`, `MimeType`, `Categories`,
  `Actions` dropped; `Exec=calisto-run <name> -- <exec> <the entry's field code>`; `X-Calisto-Profile=<name>`; `NoDisplay` copied from a
  hiding own entry), `<entry>.desktop` (`Hidden=true`, `X-Calisto-Hides=<id>`), the home directory (0700). One journal
  record holds each file's previous content (`null` = absent), including the person's own `<entry>.desktop`.
- Edit: one key per action, journalled like a Flatpak override (whole before/after text).
- Remove: deletes the three files, restores the person's own entry; the home stays (P2).
- `calisto undo` refuses with `changed_since` when a file no longer holds what Calisto wrote (hand edit).
- mimeapps: `calisto-session` reads `~/.config/mimeapps.list` and the profile item lists the types bound to the
  hidden entry; Barita shows the `xdg-mime default` line to copy. Calisto never writes that file.
- Manual removal (DESIGN 8):
  `rm ~/.local/share/applications/org.calisto.run.*.desktop` and
  `grep -l '^X-Calisto-Hides=' ~/.local/share/applications/*.desktop | xargs -r rm`
  (the second also drops an own entry Calisto replaced; `calisto undo --all` restores it).

## 7. Panic

`calisto panic` writes the flag (0600) and prints what it did; `calisto panic --off` removes it; both work with
the services stopped. `calisto status` prints the panic line first. `calisto-session` watches the flag (inotify)
and reports it in `overview`; Barita shows the strip on every page and an action lifts it. F7 adds the nftables
table deletion to the same command.

## 8. Protocol

One new version `PROTOCOL-V<N>.md`, N fixed when F5 lands (F6 and F8 add versions first); fixtures
`proto/fixtures/v<N>/`.

| Addition | Shape |
|---|---|
| Area `profiles` | Item per profile, key = name: `{id, name, entry, exec, values, paths, portals, bus, home, hand_edited, error: null or {line, key, text}, running: n, last_failure, launcher: {menu, hides, prior}, mime: [types]}` |
| Area `profile_candidates` | Item per visible system entry without a profile: `{entry, name, icon, exec, x11: null or rule, shell_exec: bool, own_entry: bool}` |
| Actions | `profile_create {entry}`, `profile_set {name, key, value}` (key ∈ `network`, `pulseaudio`, `dri`, `look`), `profile_path {name, path, mode: ro/rw/null}`, `profile_portal {name, portal, on}`, `profile_bus {name, bus_name, policy: own/talk/null}`, `profile_remove {name}`, `panic {on}`; each journalled, `dry_run` honoured |
| Request `profile_find {name}` | Answers the folders of 4.1's search (`~/.config`, `~/.local/share`, `~/.local/state`, `~/.cache`, case-insensitive match of the entry name, the binary name or the id's last segment) without changing anything |
| `overview` | `profiles`: `{"count":n,"running":n,"panic":bool,"errors":n}` |
| Effects | `target` `profile` and `desktop_entry` (`path`, `before`, `after`), `panic` (`before`, `after`) |
| Refusals | `x11_required`, `shell_exec`, `flatpak_id`, `forbidden_path`, `not_offered`, `exists` |

## 9. Command line

`calisto perfil` (list), `calisto perfil crear|ver|quitar <name>`, `calisto perfil editar <name>` (opens `$EDITOR`,
validates on save, offers to edit again), `calisto perfil buscar <name>`, `calisto panic [--off]`. Confirmation by
typing «s», `--yes`, `--dry-run`, `--json` English. Texts as the preview's section 8.

## 10. Barita (Celestina)

As the preview: Permisos gains the group «Con perfil de Calisto» and the row «Aislar una aplicación…»; the profile
editor (Compartir, Sockets, Dispositivos, Archivos with own home and «Tu apariencia», Portales, Bus de sesión,
Lanzador) with its banners (open, hand-edited, error, panic); dialogs create, X11 refusal, confirm, find folders,
remove; the panic strip on every page; the summary hint. Barita's client gains the version-N types. The notice's
`barita` action opens Barita on the profile (`x-calisto-app`).

## 11. Documents to change

DESIGN 6.3 (sections 4–6 in short), 7 (scope created by `calisto-run`), 8 (manual removal lines, panic), 9
(`homes/`, `run/`, `panic`), 12 (I1–I7 as D16+ or the next free numbers after F6 and F8). THREAT_MODEL 6: the box
rows (identity forgeable by unsandboxed code, X11 refused, sound may record, granted paths are the app's, hand
edits and `calisto-run --sin-perfil`, no seccomp filter (M5), forwarded files stay in the document store). PROTOCOL.md 10 row F5 split into A and B. ROADMAP F5 split in two. README.
AGENTS.md: seven crates. Workspace dependencies: `wayland-client` 0.31 and `wayland-protocols` 0.32 (feature
`staging`), pure Rust backend, for the security context only.

## 12. Exit and validation

ROADMAP exit, as tests:
- A fixture app (a small test binary in `calisto-run`'s tests) inside a profile cannot open a file outside its
  paths (home and one granted directory readable; a sibling of the granted directory and the real home absent),
  cannot connect (TCP to 127.0.0.1 and to a routable address fail) with `network = false`, and over the
  security-context socket sees none of `zwlr_screencopy_manager_v1`, `ext_image_copy_capture_manager_v1`,
  `zwlr_data_control_manager_v1`, `ext_data_control_manager_v1`, `zwlr_virtual_pointer_manager_v1`,
  `zwp_virtual_keyboard_manager_v1`, `zwlr_layer_shell_v1`. The Wayland part needs a compositor and runs only with
  `CALISTO_WAYLAND_TEST=1` (opens no window); the rest runs in `cargo test`.
- `calisto panic` makes every launcher start its application unprofiled: argv test of `calisto-run` with the flag,
  and an integration test that the exec is the entry's own command.
- Nested user namespaces fail inside the box (D7 item 10).

Security review: three rounds (launcher, sandbox). VAL rows for the author: profile a Wayland app from the menu and
use it; file chooser and camera from it; the access dialog shows the app's name; panic and back; a hand edit with an
error and the notice; remove and undo.

Not checked while designing: the `--call` rules for each portal and the delivery of `Request.Response` through them;
whether a box on the `pulse` socket can record (C0); the access dialog with `<id>.desktop` present; `wayland-client`'s
pure backend against niri's security-context global from Rust in a long-lived process (the spike's binary did it once);
the X11 rule on Ryujinx and lstopo; how Celestina's launcher handles `Exec` arguments with `%U`;
`Documents.AddFull` called from outside the box for another app id (flatpak-run does it; not tried here).
