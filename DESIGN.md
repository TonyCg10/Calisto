# Calisto design

Date 2026-12-24. Status: approved by the author on 2026-12-24 with the
recommended answer to D1–D11 (section 12). D12–D15 were added with F4 on
2026-12-24 (section 12); F4 builds `calistod` as sections 4 to 6.6 and 7 now say.

## 1. Purpose

Calisto gives one person control over the security of their own desktop:

1. **Control where there is none.** Software from the AUR and AppImage files
   arrives with no review, no isolation and no permission model. Calisto
   reviews it before it installs, builds it without access to the home
   directory and can run it with a permission profile, as Flatpak does for
   its own applications.
2. **See what happens.** Which application uses the camera, the microphone or
   the screen, which permissions it holds, which services start at boot, which
   ports listen and which process connects where.
3. **Act after seeing.** Revoke, disable, mask, block and quarantine, each
   reversible.

The reference machine runs CachyOS (Arch base), niri and greetd, with systemd
262, polkit 128, bubblewrap 0.13, xdg-desktop-portal 1.22, PipeWire 1.6 and
ufw as the inbound firewall. The kernel has Landlock, the BPF LSM, BTF and
unprivileged user namespaces.

## 2. Principles

- **Read-only first.** An area can change the system only in a phase after
  the one that made it visible.
- **Least privilege, split by process.** Work that the user can do runs as the
  user. Root holds the smallest set of capabilities that the remaining work
  needs.
- **Fail open.** When Calisto crashes, hangs or is removed, the network, the
  login and every application keep working as if it had never been installed.
- **Reversible from a terminal.** Each change records its inverse first. One exception: withdrawing handed files
  (D61).
- **Reuse.** Calisto composes bubblewrap, xdg-dbus-proxy, the portals,
  systemd, nftables, eBPF, ClamAV, curl, pacman and paru. It writes the glue,
  the rules and the views.
- **Explainable rules.** A warning names the rule that fired and the evidence.
  No learned scoring.
- **Local.** No telemetry, no account, no cloud lookup of what the machine
  runs.
- **Honest limits.** THREAT_MODEL.md states what each area leaves exposed, and
  the views repeat it where a person decides.

## 3. Non-goals

- A package manager. paru resolves, updates and installs; Calisto gates and
  isolates the build.
- A second service manager. Celestina's Hematita starts, stops and restarts
  units; Calisto owns the security view and the disable and mask actions.
- Network configuration (Celestina's Cuprita) or an inbound firewall (ufw).
- Kernel, boot chain, firmware or disk-encryption hardening.
- Multi-user administration. Calisto serves the one person at the seat.
- An interactive prompt on every new connection. Section 6.6 says when the
  project revisits that.

## 4. Components

```text
 Barita (Celestina)        calisto (CLI)          other clients
        \                      |                      /
         +---------- $XDG_RUNTIME_DIR/calisto.sock ---+     protocol, 0600
                               |
                 calisto-session        user service, no privilege
                 permissions, sensors, services, vulnerabilities,
                 AUR review and build, AppImage, launcher, antivirus
                               |  reads only
                 /run/calisto/calistod.sock                 protocol, polkit
                               |
                 calistod               system service, CAP_BPF + CAP_PERFMON (F4)
                 listeners of every process, connections (eBPF);
                 network rules (nftables) arrive with F7 and CAP_NET_ADMIN
```

| Component | Runs as | Owns |
|---|---|---|
| `calisto-proto` | library | The wire: envelope, areas, bounds, fixtures. No IO |
| `calisto-core` | library | Pure domain: models, drift, review rules, the undo journal's rules, profile resolution. No IO beyond what tests can fake |
| `calisto-session` | the user, `systemd --user` service | Every area that needs no privilege, and the relay of `calistod`'s read-only areas |
| `calistod` | root with a bounded capability set, system service | Attribution of sockets and connections across users, the nftables table |
| `bpf/` (C sources) | kernel, loaded by `calistod` | Tracing programs and two iterators; observation only until F7 |
| `calisto-run` | the user | The launcher that starts one application inside its profile |
| `calisto` | the user | The command line. It links `calisto-core`, so `status`, `undo` and `panic` work with both services stopped |
| Barita | the user, in Celestina | The window. It consumes the protocol through a client crate written in Celestina's repository, as `melibea-client` does for Melibea |

A client connects to the session socket for everything it reads.
`calisto-session` relays `calistod`'s read-only areas, so a client needs one
connection. A request that changes network rules goes from the client straight
to `calistod`, so polkit judges the process that asked.

Without Calisto installed the session socket does not exist; Barita shows
"not installed" and the rest of the suite is unaffected.

## 5. Privilege boundaries

| Work | Runs as | Why there |
|---|---|---|
| Portal permission store, Flatpak overrides | user | Session bus and files under the home directory |
| Camera, microphone, screen in use | user | PipeWire belongs to the session |
| Unit inventory, enabled state, dependencies | user | systemd answers these on both buses without authorisation |
| Disable, mask, stop a unit | user process, authorised by systemd's own polkit actions | No Calisto privilege involved; the same path as Hematita |
| Vulnerability check | user | Compares public advisories with the local package list |
| AUR review and build | user, inside bubblewrap | The build must not reach the home directory; unprivileged user namespaces suffice |
| AppImage reading, launcher | user | bubblewrap needs no privilege |
| ClamAV scans, quarantine | user, scanner isolated | The scanner parses hostile files; it runs read-only with no network |
| Socket and connection attribution for other users' processes | `calistod` | Needs kernel tracing |
| Network rules (F7) | `calistod` | Needs `CAP_NET_ADMIN` |

`calistod`'s unit grants `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN` in both
`CapabilityBoundingSet=` and `AmbientCapabilities=` (F4 the first two, F7 the
third, D13), with `NoNewPrivileges=`,
`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=`, a system-call filter,
`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, and write access to `/run/calisto`
(its `RuntimeDirectory=`) and `/var/lib/calisto` (its `StateDirectory=`, F7)
only. It opens no internet socket and starts no child process, reads no file
from a home directory and parses nothing an application controls beyond kernel
events, resolved's monitor and the bounded protocol line. It writes network
rules over its own `NETLINK_NETFILTER` socket (D21): no `nft` child.

Resolving another user's executable path needed either `CAP_SYS_PTRACE` or an
eBPF task iterator. The F4 spike (2026-12-24, `spikes/calisto-f4/`) showed the
iterator names every process's executable with `CAP_BPF` and `CAP_PERFMON`
alone. A further capability is a decision for the author, not for a plan.

**Authorisation.** `calistod` reads the peer's credentials and pidfd from the
socket and asks polkit with a `unix-process` subject built from that pidfd.

| polkit action | Default | Covers |
|---|---|---|
| `org.calisto.read` | yes for an active local session, no otherwise | Every read-only request |
| `org.calisto.network.modify` | `auth_admin`, not kept | Adding, changing or removing a network rule |

The session socket has mode `0600`. A process with the user's uid can use it;
THREAT_MODEL.md states what that means.

## 6. Areas

### 6.1 Installing from the AUR

A PKGBUILD is a bash script. Reading it with `makepkg` already runs its
top-level code, so Calisto never sources one outside the sandbox. The static
review reads files as text. Built in F2; the spike of 2026-12-24 (paru 2.2.1,
bubblewrap 0.13.1) fixed the facts below.

paru keeps its clone, its diff view and the installation. Calisto hooks in
through two `[bin]` keys of `paru.conf` that `calisto aur setup` prints and,
with `--write`, adds: `PreBuildCommand = calisto aur gate` and
`Makepkg = <prefix>/bin/calisto-makepkg`. A non-zero exit of the gate stops
paru before any build call. Removing the two keys returns paru to what it was.

**The gate.** `calisto aur gate` runs once per package base, in the package
directory, and applies the rules:

| Rule | Severity | Evidence |
|---|---|---|
| `maintainer_changed` | serious | AUR RPC maintainer against the recorded one, an adopted orphan included |
| `source_host_new` | serious | Hosts in `.SRCINFO` against the approved set |
| `install_script_changed` | serious | A `*.install` file added or changed since the approval |
| `obfuscation` | serious | Content piped to a shell, `eval`, `base64 -d`, `xxd -r`, `openssl enc -d`, long hex or base64 literals |
| `network_after_fetch` | serious | `curl`, `wget`, `git clone`, `pip install`, `npm install` and kin in `build()`, `check()`, `package*()` |
| `writes_outside` | serious | In any function: an absolute path written outside `$srcdir`, `$pkgdir`, `/tmp`; any `$HOME`, `~`, `sudo` |
| `srcinfo_mismatch` | serious | `.SRCINFO` sources and install scripts against the sandboxed `--printsrcinfo`, or that call gave nothing |
| `unverified_source` | mild | A non-VCS source with checksum `SKIP` |
| `stale` | mild | Out-of-date flag, no maintainer, first submitted under 14 days ago |
| `first_review` | mild | No approval on record |

Each warning names the rule, the file, the line and the matched text. A
serious warning needs the package base typed; mild ones need `s`; no terminal
refuses and leaves the review for a window (below). Unchanged approved content passes silently, without the RPC call.
Offline, the maintainer and stale rules say "no comprobado".

**The approval** is for exact content: SHA-256 over the sorted
`<sha256>  <path>` lines of the package's files. In a git work tree those are
the tracked files; without git, every regular file but `src/`, `pkg/`, built
packages, logs and the names `makepkg` downloads remote sources to (`SRCDEST`
defaults to the package directory). When the PKGBUILD defines a `pkgver`
function, a line of `PKGBUILD` or `.SRCINFO` that is exactly `pkgver=<value>`
or `pkgrel=<number>` (the form makepkg writes when a VCS package's `pkgver()`
updates it) counts without its value; any other form counts as written. The gate passes silently only when the content and the
`.SRCINFO` version both match. It also records the git commit, version,
time, maintainer, source hosts, the rules accepted, `network_in_build` (true
when `network_after_fetch` was accepted, or set by `calisto aur allow-network
<pkgbase>`, which needs an approval, the name typed on the terminal, and logs
it; `--revoke` clears it) and the payload kinds accepted. A build stage that
fails without network prints a line naming that command. The
record is `$XDG_STATE_HOME/calisto/aur/approvals.json`, mode 0600, written
under a lock through a private temporary file and a rename.

**The wrapper.** `calisto-makepkg` maps each call paru makes onto a stage and
refuses any other argument:

| paru's call | Stage | Network | Approval |
|---|---|---|---|
| `--printsrcinfo` | read-only | no | no |
| `--verifysource -Af -Cc` | fetch | yes | yes |
| `-ofA -C` | fetch (extract, `prepare()`, `pkgver()`) | yes | yes |
| `--packagelist --ignorearch` | read-only | no | no |
| `-feA --noconfirm --noprepare --holdver -c` | build (`build()`, `check()`, `package()`) | only with `network_in_build` | yes |

Before a fetch or build call it recomputes the content hash; an edit since
the gate refuses with the two ways on (`calisto aur review <dir>`, or
`paru --makepkg /usr/bin/makepkg` for one run). `/etc/calisto/disabled` makes
it exec `/usr/bin/makepkg` unsandboxed with one warning line; nothing else
does.

**The sandbox.** bubblewrap as the user: new user, pid, ipc, uts and cgroup
namespaces, a new network namespace when the stage has no network,
`--die-with-parent`, `--new-session`. Read-only `/usr`, `/etc`,
`/var/lib/pacman` and `/opt` when it exists; tmpfs `/tmp`, `/var/tmp` and `/home` with an empty
`/home/<user>`. Writable: the package directory and `PKGDEST`, `SRCDEST`,
`BUILDDIR`, `SRCPKGDEST`, `LOGDEST` from the environment, each at its own
canonical path (one the environment lacks is set to the package directory,
so the same keys in `makepkg.conf` are ignored), refused
when it is or contains the home, sits inside a hidden directory of the home
other than `~/.cache` (`~/.ssh`, `~/.gnupg`, `~/.config`, `~/.local` with the
keyring, user units and `bin`), or is, contains or sits inside `/tmp`,
`/var/tmp`, `XDG_RUNTIME_DIR` or a system directory. Stdin is `/dev/null`. The package's `.git` is read-only, so a build cannot plant a hook
or `core.fsmonitor` for the next unsandboxed `git`. Read-only extras: the
author's `makepkg.conf` files and the public GnuPG keyring and trust database,
never the private keys or an agent socket. The environment is rebuilt from an
allowlist; no session bus, display, runtime directory or agent reaches it.

**After the build.** The wrapper lists each built package with `bsdtar -tvf
--numeric-owner` (more than 200 000 entries exits 2) and names its privileged payload: setuid or setgid bits, systemd units, pacman
hooks, udev rules, polkit, sudoers, PAM, D-Bus system services, kernel
modules, DKMS sources, files under `/etc` and the `.INSTALL` scriptlet. A kind
not accepted before for this package needs `s` on the terminal; without one
the wrapper exits 2 and paru does not install.

paru installs the paths its own earlier `--packagelist` call gave, not a list
the wrapper asks for after the build, and a PKGBUILD can answer the two calls
differently. So the wrapper checks every path of that call before it reaches
paru: an absolute file name with `.pkg.tar` in it, whose parent is written in
canonical form and is the package directory or `PKGDEST`, at most 64 of them;
otherwise the call exits 2. paru gets the checked paths. A listed package that
already exists, from a declined build or a `prepare()`, is reviewed in that
same call, because paru installs it without building. The list is kept in the
approval for that content. After the build the wrapper reviews the union of the
kept paths and a fresh list. A kept path that is missing, or is not a regular
file, exits 2, except a `<pkgbase>-debug` package makepkg did not make. A kept
path that exists is reviewed whoever created it.

**Without a terminal.** A gate that would ask and has no terminal (paru run by
a window, not by a person at a shell) judges the package as usual, writes a
pending review and exits `3`. The review is
`$XDG_STATE_HOME/calisto/aur/pending/<pkgbase>.json`, mode 0600, written like
`approvals.json` (lock, private temporary file, rename): package base,
version, package directory, content hash, the report (rules, file, line,
matched text, severity), source hosts with the new ones marked, maintainer and
time. There is one per package base, a newer run replaces it, at most 64 are
kept and those older than 7 days are dropped. The same happens after the
build when a privileged payload kind is new and there is no terminal: a
pending review of kind `payload` records the kinds, and the wrapper exits `2`
as before. A client reads them in the area `aur_pending` and answers with
the actions `aur_approve` and `aur_reject` (PROTOCOL-V4.md). Calisto
recomputes the content hash of the package directory and refuses with
`changed` when it differs; a report with a serious warning needs the package
base typed, as on the terminal. The approval written is the one the terminal
writes (`network_in_build` stays as it was: only `calisto aur allow-network`
sets it); a `payload` review adds its kinds to the approval of the same
content. Both actions are journaled, the approval log names the origin
(`ventana`, or `terminal` for `calisto aur approve`), and undo removes the
approval and puts the review back. Paru then runs again and passes silently.

`calisto aur pending` lists the pending reviews (`--json` for the items of
the area); `calisto aur approve <pkgbase>` shows one, asks with the prompts
above and approves through the same action, so the terminal path works
without paru running.

`calisto aur review <dir>` prints the same report and changes nothing;
`calisto aur status` and the area `reviews` list foreign packages by package
base with their approval; `calisto aur log` shows the record's log. Packages
installed through another front end stay outside Calisto.

### 6.2 AppImage

Built in F5-B (0.10, protocol v9). Design: `docs/superpowers/specs/2026-12-26-calisto-f5b-appimage-design.md`.

- **Read without running.** Type 2 images only (ELF runtime, squashfs payload at the end of the section header
  table), the machine's architecture, at most 2 GiB. `calisto-appimage-read` (crate `calisto-appimage`, backhand)
  reads the image from a duplicate of its read-only stdin (no `/proc` in the box) and extracts it in bubblewrap with every namespace unshared and only
  the target bound: tree at most 8 GiB, 200 000 inodes, depth 64; device nodes skipped, setuid bits cleared, hard
  links copied, no write through a link. Calisto never runs the file, never makes it executable and never calls
  `--appimage-extract`. In the service the box is a transient user unit, as the antivirus engine.
- **Facts from the tree.** One root desktop entry, its `Exec` (no shell line; a bare name means `AppRun`), icon,
  version, Electron (the Chromium signs of 6.3 or `app.asar` with a binary naming `libnode.so`/`Electron/`), the X11
  rule of 6.3, and proposals for network, GPU and sound from the libraries the tree names. Proposals are never
  ticked by Calisto.
- **Signature.** `.sha256_sig` and `.sig_key`: SHA-256 of the file with both sections zeroed, signed as its
  lowercase hex; `gpg --show-keys` and `gpgv` check it in bubblewrap. The first signed version pins the key; a
  version signed by another key, or unsigned after a signed one, waits as `pending.AppImage` until the person types
  the app's name. Unsigned images install, said «Sin firma». The pin stays after a remove, with the home it
  answers for: installing over that home with another key, or unsigned, is refused (`review_needed`). An update
  the server offers older than the installed version is refused.
- **Scan.** The new version, file and tree, is one F8 job before the switch; a file the engine cannot read whole
  leaves it «sin analizar»; a detection refuses and deletes it; no engine means
  «sin analizar». A later detection in the current file or tree writes `detected.json`, and `calisto-run` then refuses the
  profiled launch with the notice («Abrir sin perfil esta vez» still opens it).
- **Integrate.** An F5-A profile with an `[appimage]` table and `exec` in `current/tree/`; its menu entry
  `org.calisto.run.<name>.desktop` with the icon's absolute path, without `x-scheme-handler/http(s)`. The profile
  owns no bus name: the entry's name comes from the image, and `profile_bus` adds it when the app needs it. The box binds the current tree read-only at
  `/app` by descriptor, sets `APPDIR=/app`, and adds `--no-sandbox --ozone-platform=wayland` after an Electron's
  program inside the box only; every box sets `XDG_SESSION_TYPE=wayland`. An AppImage that exits on its own within
  10 s gives the notice. Panic and «Abrir sin perfil esta vez» run the host tree with `APPDIR`.
- **Update and rollback.** Only on request (`calisto appimage buscar`, Malaquita): `zsync|…` and
  `gh-releases-zsync|…` lines, the `.zsync` header (first 64 KiB), the whole file by curl, checked against its
  length and SHA-1, then read like a new file and against the pin. The current version is kept extracted with its
  file, the previous one as its file only; rollback re-extracts it. A tree in use is deleted once no instance runs.
- **Remove.** Tree, profile and menu entry go; both files go to the freedesktop trash; the home and the pin stay. Every step
  is journalled and `calisto undo` reverses it.

### 6.3 Running isolated

A profile is a TOML file per application under
`$XDG_CONFIG_HOME/calisto/profiles/`. Its categories mirror Flatpak's, so one
screen edits both kinds:

| Key | Meaning |
|---|---|
| `network` | Own network namespace or the host's |
| `filesystems` | Paths and XDG directories, each read-only or read-write; nothing else of the home exists |
| `devices` | `dri` for the GPU, named devices, or none |
| `sockets` | Wayland, PulseAudio/PipeWire, X11 through a server of its own. `wayland = true` is mandatory with `x11` too: that server is the restricted client |
| `portals` | Camera, microphone, screen cast, file chooser, notifications |
| `bus` | Session bus names the application may talk to |

A profile file is `<name>.toml` with `[shared]`, `[sockets]`, `[devices]`,
`[filesystems]`, `[appearance]`, `[portals]` and `[bus]`; the name matches
`[a-z0-9][a-z0-9-]{0,62}` and the id is `org.calisto.run.<name>`, never a
Flatpak id. The schema is strict: an unknown key, a wrong type or
`wayland = false` refuses the profile. `exec` is an absolute path with its
fixed arguments, taken from the entry's `Exec`; an entry whose `Exec` is a
shell line gets no profile. Filesystem keys are `xdg-*` names, `~/…` or
absolute paths, each `ro` or `rw`; the home, its ancestors, `/proc`, `/sys`,
`/dev`, `/run`, `/etc`, the runtime directory, `~/.ssh`, `~/.gnupg`, the
keyring, Calisto's own directories, the autostart, systemd and applications
directories and the shell's rc files are refused, and a symlink is resolved
once and judged by its target. A person may edit the file by hand; the session
keeps the SHA-256 of what it wrote and calls any other file hand-edited. A
change never reaches a running instance.

`calisto-run <name> -- <exec> [args]` builds the box:

- **Shape.** bubblewrap with new user, pid, ipc, uts and cgroup namespaces,
  a new network namespace unless `network` is on, `--disable-userns`,
  `--die-with-parent`, `--new-session` and a cleared environment. No seccomp
  filter (THREAT_MODEL.md 6). `/usr`, `/opt`, `/etc` and the font cache
  `/var/cache/fontconfig` are read-only; `/tmp`,
  `/var/tmp` and `/run` are tmpfs. `$HOME` is the profile's own home
  (`$XDG_DATA_HOME/calisto/homes/<id>/`), bound at the real path; granted paths
  sit at their host paths on top of it. «Tu apariencia» adds fonts, icons,
  cursor and GTK/Qt theme files read-only. The GPU is `/dev/dri/renderD*`,
  never `card*`; sound is the `pulse` socket, never the PipeWire socket, and
  it includes the microphone.
- **Identity and bus.** A `/.flatpak-info` naming the profile's id and a
  `bwrapinfo.json` under `$XDG_RUNTIME_DIR/.flatpak/<instance>/` make the
  portals accept the box as an application (D7, option B). GTK's image loader
  (glycin) takes that file for a real Flatpak and calls `flatpak-spawn`, which
  a host rarely has and which needs a portal the box does not get, so every box sets
  `GLYCIN_DISABLE_SANDBOX=i-know-the-risks` and the loaders run in the box
  itself (0.10.4; THREAT_MODEL.md 6). The box sees only
  an xdg-dbus-proxy socket, which filters per portal interface; the profile's
  `portals` list is what the proxy lets through.
- **Portals offered:** file chooser, camera, screenshot, screen cast,
  notifications, open URI. Background, location and the rest are shown grey
  with the reason.
- **Wayland.** `calisto-run` binds `wp_security_context_manager_v1` and
  listens on its own socket, so niri marks the client restricted and withholds
  the privileged protocols. The context lives until the box exits. A
  compositor without the global refuses the launch.
- **Files.** An argument that is an existing local file or a `file://` URI
  goes into the document portal for the profile's id and is replaced by its
  path under `$XDG_RUNTIME_DIR/doc/`. The box gets that file only.
- **What was handed over.** The document portal keeps what a person chose in its file chooser until somebody
  takes it back, and what the person opened with the application for the session (0.11.0; `calisto perfil ver`
  and `perfil retirar`, protocol v10). The list is read on request, in every mode: the portal announces no change. Withdrawing follows the kill switch,
  revokes the profile's application only and reads again to say what is gone; its journal record is not undoable
  (D61). One thread asks the portal, with a 5 s deadline per question: a listing holds no action lane, a
  withdrawal holds it for at most three questions. Another looks at the paths, so one on a dead network mount
  cannot stop a withdrawal. A file
  the application already holds open stays readable until it closes it. Removing a profile withdraws nothing: the
  grants show again if a profile gets the same name.
- **X11** (0.12.0, protocol v11). An entry that forces X11 in `Exec`, or whose
  binary links `libX11` and no Wayland or toolkit library (for an AppImage: its
  binary and libraries, or every file when `AppRun` is a script, name `libX11` and no Wayland), gets a profile with
  `x11 = true`, and the person can switch it. Switched off for such a program, its launch shows a notice
  and goes on. The box then has an X server of
  its own and no Wayland socket. The session's X11 is never bound or fallen back to (D62).
  - `calisto-run` takes the first display from 99 up that the host does not use, binds its socket in the
    instance's 0700 directory, and starts `xwayland-satellite`, which starts Xwayland on that descriptor
    (`-ac -listenfd`), in a bubblewrap box of its own.
  - The server's box gets the restricted Wayland socket and, with `dri`, the GPU. It has no home, no granted
    path, no bus, no sound and no network, whatever the profile grants.
  - The launcher lets the application start once the server accepts a client, within 5 s, and stops the server when the
    application ends. A server that fails refuses the launch.
  - `xwayland-satellite` and `xorg-xwayland` are optional packages. Without them the application gets no profile
    (`x11_required`).
  - An AppImage's update, rollback or accepted key changes `x11` when one of the two versions needs X11. Otherwise
    the person's choice stays.
- **Chromium.** Electron, CEF and Chromium browsers build their own sandbox,
  which the box forbids, and exit at once (measured with one Electron).
  Calisto warns before it creates the profile (`chromium` in
  `profile_candidates`) and goes on; it adds no `--no-sandbox`. When such an
  application aborts (`SIGILL`, `SIGTRAP`, `SIGABRT`) within 10 seconds,
  `calisto-run` shows the refusal with that cause. The signs are files beside
  the program, in `lib/NAME` for a `bin/NAME`, or beside what its launcher
  script names (`chrome-sandbox`,
  `chrome_crashpad_handler`, a V8 snapshot, `libcef.so`,
  `resources/app.asar`), a link to `libcef.so`, or an `electronNN` in the
  script. Missed: a script that builds its paths from variables, a script that
  calls another script, a compiled launcher of a differently named folder, an Electron the application downloads, QtWebEngine
  (not looked for), and an application that fails with another code. Warned
  without need: a program that ships Chromium for a part it seldom uses or
  starts it without its sandbox, and a script that names Electron in passing.
- **Refusal.** A launch that cannot start the box shows a notice with
  «Abrir sin perfil esta vez» and «Ver en Barita» and starts nothing else.
  `calisto-run --sin-perfil` starts the command unprofiled on purpose.

Calisto writes two launcher files per profile under
`$XDG_DATA_HOME/applications/`: `org.calisto.run.<name>.desktop`, the menu
entry whose `Exec` is `calisto-run`, and a hiding `<entry>.desktop` with
`Hidden=true` that shadows the system entry. A person's own `<entry>.desktop`
is copied to the state directory first and restored on undo. Calisto never
writes `mimeapps.list`; the profile item shows the `xdg-mime default` line.
Removing a profile keeps its home.

Integrate bubblewrap, xdg-dbus-proxy, the document portal and the portals.
Write the launcher and the profile model. Bubblejail is the design
reference, not a dependency.

### 6.4 Permissions

- **Portal permissions.** Read the permission store on the session bus
  (camera, microphone, location, notifications, background, screen cast).
  Follow its change signal to keep a history of grants. Revoke by deleting or
  setting the entry.
- **Flatpak permissions.** Read each application's metadata and the override
  files under `$XDG_DATA_HOME/flatpak/overrides/`, the format Flatseal
  edits. Show the effective value of each permission and whether the
  application or the person set it. Flag broad grants (`devices=all`,
  `filesystems=host` or `home`, the X11 socket, wide bus access) and
  overrides for applications that are no longer installed. Edit, reset and
  the global override arrive with Barita. System-wide overrides need root
  and stay out.
- **In use now.** Follow the PipeWire graph through `pw-dump --monitor` as a
  bounded child: an input stream linked to an audio source is a microphone in
  use, one linked to a video source is a camera, and a video source created
  by the screen-cast portal with a consumer is a screen share. For cameras
  opened through V4L2 directly, Calisto checks which of the user's processes
  hold a video device open.
- **Portal tables read.** `devices`, `location`, `notifications`,
  `background` and `screencast`. The `documents` table holds file grants in
  another shape and waits for F5.
- **Unsandboxed applications** hold every permission the user has. The view
  says so instead of showing an empty list.

Integrate the permission store, Flatpak's files and PipeWire. Write the
projection.

### 6.5 Services

For each system and user unit Calisto shows: what it does (description,
documentation and the package that owns its unit file), whether it starts at
boot, what requires or wants it, and what it listens on (socket units and
live sockets).

Actions, from F6 (0.6, protocol v5): disable, mask and stop of service,
socket and timer units, sent to systemd's manager over D-Bus with
`AllowInteractiveAuth`; systemd asks polkit with its own actions
(`manage-unit-files`, `manage-units`, `reload-daemon`), so Calisto gains no
privilege. `calisto-session` makes the calls for Barita and `calisto` makes
them in its own process, with `pkttyagent` on a terminal. The dry run lists
what stops with the unit, what can no longer start, what wants it and what
starts it again (its socket, timer or path, which join the same change).
Every batch is one journal record with its inverse; `calisto undo` restores
the enabled and active state, and `calisto undo ID --print` prints the
`systemctl` commands for when Calisto cannot run. The protected rule
(section 8) refuses a batch before any call.

Starting, stopping and restarting during normal use stay in Hematita. Barita
links there.

### 6.6 Network

**Seeing (F4).** eBPF tracing programs report each new TCP connection and
each new UDP destination with the cgroup, the pid and the executable's
dentries; no command name travels. `calistod` maps
the cgroup to an application identity (section 7) and the address to the name
systemd-resolved last returned for it, through resolved's monitor interface.
`calistod` keeps a bounded recent history in memory and writes nothing to
disk (D14). `calisto-session` keeps, per application, the set of destinations
seen, the learning period and the notices, so a new destination raises one
notice. Nothing stores a payload. The loopback is counted, not listed.

"What for" is a best effort: the name, the port's registered service, the
unit's description and the owning package. Calisto shows a destination; it
cannot show intent.

**Blocking (F7).** Rules live in the nftables table `inet calisto`, beside
ufw's tables and independent of them. Its base chain keeps policy `accept`
and holds explicit rejections, matched by the application's cgroup and
optionally by destination. A new rule reverts by itself unless the person
confirms within 60 seconds. `calistod` creates the table with `flags owner`:
the kernel deletes it when `calistod`'s netlink socket closes, so a crash, a
`kill -9` or a stop ends in an open network, and while `calistod` runs no other
process can change the table (D21). There is no `ExecStopPost=`.

The table holds a base chain `out` (hook output, policy `accept`) that accepts
loopback and the never-blocked ports first, then one verdict map per cgroup
level from the socket's cgroup to the chain of one blocked application (D31).
Each application chain holds its rules, each with a named counter; a match
jumps to `rej`, which answers TCP with a reset and everything else with
`icmpx admin-prohibited` (D20). A rule names the whole network, an address or
prefix, or a host name with or without its subdomains (D18). A name rule owns
two address sets with timeouts, fed from resolved's monitor answers for that
name; an answer carries no TTL, so an element lives 3600 s from its last
answer (D17). At start `calistod` also reads resolved's cache, and it asks
resolved for a name rule's own name when the rule is made, after a restart and
ten minutes before its addresses expire: an application that already knows the
address, or has a DNS of its own, would never make resolved answer. An ask
without an answer repeats after 1, 2, 4 and 8 minutes and then every 10. A new cgroup of a blocked application joins its map from a
`tp_btf/cgroup_mkdir` program before its first connection in the usual case;
a 30 s walk of the cgroup tree catches what the ring missed. Kept rules live in
`/var/lib/calisto/rules.json` and return at start, before the socket opens
(D16).

**Asking on each new connection** (the OpenSnitch model) holds a connection
until a person answers. It is the feature most able to break the network, so
it waits until blocking has seen daily use. The project then compares an
in-kernel cgroup hook with embedding `opensnitchd`.

Load the tracing and the attribution with aya, from kernel programs written in
C with CO-RE (D12). Reuse nftables and systemd-resolved.

### 6.7 Vulnerabilities

Calisto fetches the tracker's public JSON (`issues/all.json`) with a `curl`
child, reads the installed packages with `pacman -Q` and compares versions
with its own port of alpm's `vercmp`. It does not depend on `arch-audit`. It
adds what the tracker does not cover: AUR packages flagged out of date or
orphaned, and Flatpak applications on an end-of-life runtime.

A finding is *fixable* when a fixed version exists and the installed one is
older; otherwise it is *unfixed*. Notices fire only for fixable findings: on
the reference machine most groups that apply have no fix and are old.

The Arch security tracker receives updates irregularly. The view shows the
age of its data.

### 6.8 Antivirus

F8 design: `docs/superpowers/specs/2026-12-24-f8-antivirus-design.md`.

- **Engine.** A `clamd` of the user's own, started on the first queued file and stopped after 60 s without one. It runs
  under `nice 19`, `ionice -c 3` and bubblewrap with every namespace unshared
  (no network), nested user namespaces disabled, no home, no `/proc`, no
  session bus and no display socket; it sees `/usr`, the signature database
  `/var/lib/clamav`, `/etc/clamav/certs` and its runtime directory
  `$XDG_RUNTIME_DIR/calisto/clamd/` only. Calisto opens each file
  itself (`O_NOFOLLOW`, regular files) and hands the descriptor over
  `SCM_RIGHTS` with `zFILDES`; `clamd` never receives a path. Reply 4 KiB,
  120 s per file. A dead engine restarts once per job; one that misses a
  deadline is stopped, that file counts as an error and the restart is free.
  Three files in a row without an answer, or three failed starts, make the
  area `unavailable`. `calisto-session` starts it with `systemd-run --user` as
  the transient unit `calisto-clamd-<pid>.service`: the service's own
  `RestrictNamespaces=yes` stops bubblewrap, and its `MemoryHigh=64M` would
  cover the engine's 1 GB. The unit stops when the service stops,
  restarts or crashes (`StopPropagatedFrom=`). Outside its service (a terminal,
  a test) a killed `calisto-session` leaves the engine running until
  `systemctl --user stop 'calisto-clamd-*'`. New signatures from the system's `freshclam` restart
  it at the next job. A resident system `clamd` would hold about 1 GB, and
  on-access scanning with fanotify can block file opens; Calisto uses neither.
- **On arrival.** inotify on the downloads, documents and AppImage directories
  and the folders the person adds (at most 8192 watches). Partial downloads
  (`.part`, `.crdownload`, `.download`, `.partial`, `.tmp`, `.!qB`) wait for
  the rename; a file is queued 2 s after its last event.
- **Daily pass.** Once a day, the first time the machine is on mains, above
  30 % battery and idle for 1 minute (logind `IdleHint`, or `LockedHint`); it
  stops when that ends and resumes from its cursor. It covers the watched
  folders and the quick scan's places, 200 000 files and depth 32 at most,
  `CACHEDIR.TAG` honoured, no symlink followed. Three days without a complete
  pass give one notice.
- **Quick scan and path scan.** The person starts them. The quick scan covers
  the executables of their running processes outside `/usr`, what starts with
  the session, `~/.local/bin`, AppImage files under the home and own
  executables in `/tmp`, `/var/tmp` and `/dev/shm`. Not covered: memory and
  `/usr`.
- **Quarantine.** A detection moves the file to
  `$XDG_DATA_HOME/calisto/quarantine/q-NNNNNN/` (`data` 0400, `record.json`
  0600) after the journal records the move. The move refuses when the path no
  longer names the scanned inode; across filesystems Calisto copies from the
  scanned descriptor, verifies the SHA-256 and only then removes the source.
  A detection in a running program or one that starts with the session is
  reported, not moved (`held`); «Mover a cuarentena» moves it. One job moves at
  most 20 files on its own, and a resumed pass goes on with its count; the rest
  are `held` until the person moves them. A file whose path is not UTF-8 or is
  over 4096 bytes is `held` too, and neither Calisto nor «Mover a cuarentena»
  can move it: the person deletes it by hand. If another file takes the path
  during a move and cannot go back, it stays as `stray` in the quarantine
  folder, never as `data`. Restore checks
  the hash, recreates a missing directory and never overwrites: an occupied
  path gets `name (devuelto).ext`. «No volver a avisar» adds an exemption keyed
  by SHA-256 and signature. Calisto deletes nothing.
- **AppImage store (F5-B).** `$XDG_DATA_HOME/calisto/appimages` is report-only: a detection there is `held` and
  never moved; its trees join the daily pass. A new tree is scanned before it is switched in (6.2).

ClamAV detects by signature and its signatures lean toward Windows malware.

### 6.9 Drift

Drift is a change to the machine's standing state since Calisto first
recorded it: a new unit file or one that starts at boot, a new listener, an
autostart entry, a foreign package, a setuid file, a portal grant. Listener
drift ignores loopback addresses and ports inside `ip_local_port_range`:
development tools open random loopback ports all day.

## 7. Application identity

Every area names applications the same way. Calisto resolves an identity in
this order and reports which rule matched:

1. Flatpak: the scope `app-flatpak-<id>-<n>.scope`.
2. Calisto profile: the scope `app-calisto-<id>-<instance>.scope` that
   `calisto-run` creates.
3. Desktop application: the scope `app-<id>-<n>.scope`.
4. Service: the system or user unit that owns the cgroup.
5. Fallback: the executable path and the package that owns it.

Rule 3 needs a launcher that starts each application in its own scope.
Celestina's launcher does (`setsid -f systemd-run --user --scope`, since F3);
an application started some other way may share a cgroup and fall to rule 5.

Celestina starts every entry in `app-<id>-<n>.scope`, so a profiled
launch begins in `app-org.calisto.run.<name>-<n>.scope`. `calisto-run` asks the
user manager for a transient scope and moves itself, and with it the box, into
`app-calisto-<id>-<instance>.scope`. If that call fails the launch goes on in
the launcher's scope and the application is named by rule 3: a missing scope
costs attribution, never the launch.

`calistod` (F4) applies the same order to the cgroup path of each event and to
the executable it resolves itself, but it cannot read desktop files of a home
directory. It reports the scope's id as a `desktop` identity and
`calisto-session` demotes it to `exe` when no desktop file carries that id (for
example `app-niri-sh-<n>.scope`).

## 8. Fail-safe rules

- No unit requires, binds to or orders itself after a Calisto unit. Calisto
  ships no PAM module, no initramfs hook, no bootloader entry and no pacman
  hook that can abort a transaction.
- `/etc/calisto/disabled`, when present, makes `calistod` start inert: it
  serves `hello` with mode `disabled`, attaches no program and loads no rule.
- eBPF programs only observe. Their links belong to the `calistod` process
  and are not pinned: when it exits, the kernel detaches them.
- The network table's policy is `accept`, loopback, DNS (53, 853) and DHCP
  (67, 68, 546, 547) are never matched, a new rule needs confirmation, and the
  table dies with `calistod` (6.6). Three failed starts in a row start it with
  no rule until the person resumes (D27).
- **Protected list.** No action stops, disables, masks, isolates or blocks:
  `greetd`, `systemd-logind`, `dbus` and `dbus-broker`, `polkit`,
  `NetworkManager`, `systemd-resolved`, `systemd-journald`, `user@`, the
  compositor, the session's shell, Calisto's own units, and the processes of
  the terminal that runs the command. F6 adds `systemd-udevd`,
  `systemd-user-sessions`, `getty@tty1`, `wpa_supplicant`, `iwd` and
  `polkit-agent-helper.socket`. The list is code with tests; `[protected]
  units` in `config.toml` can extend it and nothing shortens it. Network rules
  also never name `systemd-networkd`, `systemd-timesyncd`, `chronyd`,
  `dhcpcd`, `ModemManager` or an identity of kind `exe` (D19, D23); `calistod`
  reads no configuration, so the extension covers unit actions only.
- **Protected rule (F6).** A unit action is refused when its reach, computed
  from systemd's graph just before planning, holds a protected unit by any of
  its names (aliases included) or a unit that owns the requester or one of
  its ancestors. Stop reaches the active units that require, bind to, are
  requisite of or consist of the unit, transitively; mask reaches the same
  edges in any state plus the units it triggers; disable reaches the unit and
  what it triggers. A walk past 4096 units refuses the action.
- A sandboxed launch that fails says why and offers the unsandboxed command;
  it never fails silently.
- Quarantine is the only automatic change, and it is a move with restore.
  `calisto quarantine restore` works with the service stopped, also with the
  actions off or the kill switch set; `scan watch` and `scan allow --revoke`
  then refuse, as the service does.

**Undo.** Each service keeps an append-only journal: the action, its inverse
and its state. `calisto undo <id>` and `calisto undo --all` replay inverses.
`calisto panic` does two things in one order. It writes the flag
`$XDG_STATE_HOME/calisto/panic`, which makes `calisto-run` start every
application without its profile, and it ends the network blocks: it writes
`/etc/calisto/disabled` and stops `calistod`, which takes its table with it.
Run by the person, it raises the flag and asks for the password through `sudo`
on a terminal, or prints the two commands. Run with `sudo`, it first runs itself as
the user in `SUDO_UID`, so root never writes in a home, and then does the
network; without a clear user it does the network only. Prefer it without
`sudo`: root then runs `install` and `systemctl` alone, not a program in the
person's home. `--json` as the person asks for nothing and answers `needs_root`.
`/etc/calisto/disabled` also stops every change through `calisto-session`,
profiles included, and `calisto aur approve`, until it is removed; the messages say so. It says what it
did and what it did not, and exits with 1 when a half is missing. Before stopping `calistod`, panic
writes `/etc/calisto/panic-left-off` if it was not running (a panic already in force keeps what the first
one found; a stale mark goes when `calistod` runs). `--off` is the mirror: it removes the
flag, then removes `/etc/calisto/disabled` and that file and restarts `calistod` (it reads the switch only
as it starts, and a reboot during the panic brings it up idle) unless panic found it stopped and it still is,
asking for the password the same way; a cancelled password leaves the applications back
and says the two commands left. `--off --dry-run` shows it. `calisto-run` reads the flag and nothing else, so
panic and undo work with the services stopped. The manual equivalents (`nft
delete table inet calisto` is refused while its owner lives):

```sh
sudo systemctl stop calistod
sudo systemctl disable --now calistod
systemctl --user disable --now calisto-session
systemctl unmask <unit>
systemctl enable <unit>
systemctl start <unit>
rm ~/.local/share/applications/org.calisto.run.*.desktop
grep -l '^X-Calisto-Hides=' ~/.local/share/applications/*.desktop | xargs -r rm
rm $XDG_STATE_HOME/calisto/panic   # lifts panic by hand
mv ~/.local/share/calisto/quarantine/q-000001/data <original path>
rm -r ~/.local/share/calisto/quarantine/q-000001
```

The second `rm` line also drops an own entry Calisto replaced;
`calisto undo --all` restores it. The last two lines restore a quarantined file by hand and remove it for good;
`record.json` beside `data` names the original path.

## 9. Storage

| Path | Content |
|---|---|
| `$XDG_CONFIG_HOME/calisto/config.toml` | The user's settings; never created by Calisto |
| `$XDG_CONFIG_HOME/calisto/profiles/<name>.toml` | Application profiles, mode 0600 |
| `$XDG_STATE_HOME/calisto/` | Drift baselines, the AUR approval record (`aur/approvals.json`), acknowledged drift keys (`drift-acks.json`) |
| `$XDG_STATE_HOME/calisto/journal/` | The action journal: one `j-NNNNNN.json` per change, mode 0600 in a 0700 directory, with the previous and written contents of what the change touched |
| `$XDG_DATA_HOME/flatpak/overrides/` | Flatpak overrides: the only files outside Calisto's directories that F3 writes, one change at a time and only on request |
| `$XDG_DATA_HOME/applications/org.calisto.run.<name>.desktop` and the hiding `<entry>.desktop` | The launcher files of a profile; the second shadows the system entry |
| `$XDG_DATA_HOME/calisto/homes/<id>/` | A profile's own home, mode 0700; removing the profile keeps it |
| `$XDG_STATE_HOME/calisto/panic` | The panic flag |
| `$XDG_STATE_HOME/calisto/profiles.json` | SHA-256 of each profile file the session last wrote |
| `$XDG_STATE_HOME/calisto/run/<name>.json` | The last failed launch of a profile (`at`, `reason`) |
| `$XDG_STATE_HOME/calisto/prior/<id>.desktop` | Copy of the person's own entry that a hiding file replaced, for undo |
| `$XDG_RUNTIME_DIR/calisto/<instance>/` | A running box's sockets; removed on exit |
| `$XDG_RUNTIME_DIR/.flatpak/<instance>/bwrapinfo.json` | The box's identity record; removed on exit |
| `$XDG_STATE_HOME/calisto/scan/` | Antivirus state: added folders (`paths.json`), exemptions (`allow.json`, at most 1024), the daily pass cursor (`pass.json`), scan history |
| `$XDG_DATA_HOME/calisto/quarantine/q-NNNNNN/` | A quarantined file: `data` (0400) and `record.json` (0600) in a 0700 directory |
| `$XDG_RUNTIME_DIR/calisto/clamd/` | The engine's configuration and socket while it runs (0700) |
| `$XDG_DATA_HOME/calisto/appimages/<name>/` | AppImage store: `v<k>/file.AppImage` (0600), `v<k>/tree/` (current only), `v<k>/icon.<ext>`, links `current`, `previous` and `icon.<ext>`, `pending.AppImage` (a version waiting for review), `key.json` and `key.gpg` (the pin), `state.json` (0600, at most 64 KiB), `detected.json`; `.job.lock` beside them |
| `$XDG_DATA_HOME/Trash/` | Only `calisto appimage quitar` writes there: the two `.AppImage` files and their `.trashinfo`, so undo takes them back |
| `$XDG_CONFIG_HOME/paru/paru.conf` | Two `[bin]` keys and `MinimumReleaseAge`, only on `calisto aur setup --write`, with a `.calisto-backup` copy; paru keeps its own clones |
| `$XDG_RUNTIME_DIR/calisto.sock` | Session socket |
| `/etc/calisto/calistod.toml`, `/etc/calisto/disabled` | System settings, the kill switch |
| `/var/lib/calisto/` | `rules.json` (kept network rules, 0600, at most 64 KiB, 256 rules, 64 per application; an unreadable one is renamed `rules.json.bad-<unix time>`) and `starts` (the failed-start counter); `calistod` writes nothing else |
| `/run/calisto/calistod.sock` | System socket |

Network rules sit under root's directory because root enforces them. Profiles
sit in the user's directory: a process with the user's uid could start the
application without its profile anyway.

## 10. Outbound requests

Calisto makes five kinds of request. The first four have a switch in the configuration; removing the rule is
the switch of the last:

| Request | To | Sends |
|---|---|---|
| Advisory list | `security.archlinux.org` | Nothing about the machine; it downloads the whole list |
| AUR metadata | `aur.archlinux.org/rpc/v5/info` | The package base being reviewed, once per gate; paru does the git fetch |
| AppImage update check | The image's own `zsync` host, `api.github.com` for `gh-releases-zsync`, and GitHub's asset hosts | The control file request, the release query (no token) and the download, only when asked; `[appimage] updates = false` turns it off |
| Sources of an AUR build | The hosts in the approved `.SRCINFO` | What makepkg sends today |
| The name of a network rule | The system's DNS server, through systemd-resolved, when its cache does not hold it; `calistod` opens no internet socket | The rule's own name: when the rule is made, at each start, about every 50 minutes while the rule stays, and at most every minute while there is no answer. DNS only, never the local network's LLMNR or mDNS |

ClamAV's signatures come from the system's `freshclam`, which Calisto does
not start or configure.

## 11. Neighbours

| Project | Relation |
|---|---|
| Celestina shell | Shows polkit prompts as the session's agent. Its update action runs paru and inherits the AUR gate. F3 asks it to start applications in scopes. A bar indicator for camera and microphone would be a shell feature that reads Calisto |
| Barita (Celestina) | The window. Lives in Celestina, follows its preview-before-build rule and its Spanish product copy |
| Hematita | Keeps start, stop and restart of units |
| Cuprita | Keeps network configuration |
| Melibea and the niri fork | F9: the fork exposes whether a window's client is restricted and offers a window rule for it. The Melibea daemon is not involved unless a shell needs the flag through its protocol |

## 12. Decisions

Approved by the author on 2026-12-24.

| Id | Decision | Chosen | Rejected and why |
|---|---|---|---|
| D1 | One root service or two processes | `calistod` minimal, `calisto-session` unprivileged | One root service with a module per area: every parser and child would run as root |
| D2 | Transport | Unix socket, newline-delimited JSON, as Melibea | D-Bus: closer to polkit, but a second convention and a dependency for recovery |
| D3 | Services against Hematita | Calisto owns the security view and disable, mask | Moving everything to Calisto: two start and stop paths |
| D4 | Network engine | Own eBPF tracing, nftables for blocking; no per-connection prompt yet | OpenSnitch: mature, but a Go daemon and a Python/Qt interface beside Calisto's own |
| D5 | ClamAV mode | User-level `clamd` on demand, isolated; no on-access scanning | Resident `clamd`: over 1 GB of memory. fanotify: can block file opens |
| D6 | AUR front end | Hook into paru | Own installer: repeats paru |
| D7 | Portal identity of isolated applications | Spike at the start of F5 | Isolation without portals: no file chooser, no camera prompt |
| D8 | Name of the Celestina window | Barita (barite, the shielding mineral) | Galena, Obsidiana |
| D9 | ufw | Stays for inbound; Calisto shows its state | Replacing it |
| D10 | Language of the command line | Spanish for people, English for `--json`, the protocol and diagnostics | English throughout |
| D11 | Outbound requests | The first four of section 10, each switchable; the fifth, a rule's name, was approved on 2026-12-26 with 0.10.3 | None proposed |
| D12 | Language of the kernel programs | C with CO-RE (`clang -target bpf`, a minimal `vmlinux_min.h`), loaded by aya from Rust | Rust eBPF: it cannot emit field relocations (the language side is a pre-RFC), so bindings fit one kernel and this machine's changes weekly. Checked 2026-12-24 |
| D13 | `calistod` capabilities in F4 | `CAP_BPF` and `CAP_PERFMON`; `CAP_NET_ADMIN` arrives with F7 | Granting the third now: nothing uses it |
| D14 | Who persists the known destinations | `calisto-session`, under `$XDG_STATE_HOME/calisto/net/`; `calistod` writes nothing | `calistod` persisting: more root code and state parsing as root |
| D15 | What the session relays | `listeners` unchanged except display names; `connections` and `destinations` are built in the session from `calistod`'s raw area | Naming applications in `calistod`: it would read desktop files of the home and run `pacman` |
| F6-1 | Protected list | Named list (section 8) plus a rule over systemd's graph, plus six names | Named additions only: stale with every package |
| F6-2 | Verbs in Barita | «Desactivar» and «Enmascarar», each with «Pararla también ahora» on; link «Detener hasta reiniciar»; «Abrir en Hematita» | Not recorded; F6 design, section 3 |
| F6-3 | What starts the unit again | Its sockets, timers and paths join the same change, each with its own switch, on by default | Not recorded; F6 design, section 3 |
| F6-4 | Where to undo | The notice right after, then the unit's card while the record is applied | Not recorded; F6 design, section 3 |
| F6-5 | Static units | Disable off with the reason; mask allowed | Not recorded; F6 design, section 3 |
| F6-6 | Masked outside Calisto | No unmask offered; the card points to Hematita or `systemctl unmask` | Not recorded; F6 design, section 3 |
| F6-7 | Terminal confirmation | The plan is printed, the author types `s`; `--yes` skips; `--dry-run` prints only | Not recorded; F6 design, section 3 |
| F6-8 | Mark in the table | Second line «desactivada con Calisto», undo icon in the lock column | Not recorded; F6 design, section 3 |
| D16 | Rules at reboot (F7, B1) | Kept rules persist in `/var/lib/calisto/rules.json`, reapplied at start without a window; an unreadable file starts with no rule | Rules end at reboot: a password after every boot |
| D17 | Destination whose address changes (B2) | By name, live: resolved's monitor answers feed the rule's address sets with a timeout; cached addresses join at creation | Addresses seen at creation only |
| D18 | Subdomains (B3) | Exact name by default; subdomains on request. No domain list ships | Always subdomains |
| D19 | Never blocked (B4) | Section 8's list plus the network services there; loopback, DNS and DHCP ports for every application. LAN destinations can be blocked | A shorter list; LAN never blocked |
| D20 | What a blocked connection gets (B5) | Rejected at once: TCP reset, `icmpx admin-prohibited` for the rest | Silent drop: applications hang 20 to 120 s |
| D21 | How `calistod` writes rules (B6) | In-process netlink, table with `flags owner`; the way out is `systemctl stop calistod` | Running `/usr/bin/nft`: a root child, and a table that outlives a `calistod` killed outside systemd |
| D22 | Look of the rule editor (B7) | Barita: a block button per destination, «Cortar su red», a 60 s bar and a shell notice with «Mantener», a «Bloqueos» page; removing acts at once | A switch; a covering dialog |
| D23 | `exe` identities (B8) | Cannot be blocked: their cgroup holds unrelated processes | A cgroup rule that cuts a whole terminal |
| D24 | The requester's own application (B9) | Refused | Letting the shell cut itself off |
| D25 | Removing a rule (B10) | Password, no window | A window on opening |
| D26 | Pending changes (B11) | One at a time; a second is `busy` | Several windows at once |
| D27 | A rule set that crashes `calistod` (B12) | Three failed starts in a row pause enforcement until the person resumes | Retrying forever |
| D28 | Path of a change (B13) | Clients reach `calistod` through `calisto-session`, as D15; polkit asks with the shell's agent | Clients on the system socket directly |
| D29 | The change id (B14) | Proof of intent, not a boundary: returned only to the connection that asked; the password on every add and remove is the defence | Treating the id as a secret |
| D30 | Who decides blockability (B15) | The session sends only blockable keys; `calistod` refuses `exe:`, the protected list and loopback itself | `calistod` reading desktop entries |
| D31 | Chain layout (B16) | One chain per blocked application, reached by cgroup through a verdict map per level | Shared sets: counters per set only |
| D32 | A restart of `calistod` (B17) | Blocks drop until the new instance reapplies them, before its socket opens; the gap fails open | `flags persist`: breaks «a killed `calistod` leaves no table» |
| D33 | Removing the pending rule (B18) | Allowed; it is the same as «Deshacer ya» | Making the person wait for the window |
| D34 | What the daily pass covers | Downloads, documents and the AppImage directory, extendable, plus the quick scan's places | The whole home: gigabytes of build trees; downloads only |
| D35 | Scans the person starts | A quick scan and a scan of a chosen path | None |
| D36 | Quiet hours | Once a day, the first time on mains and idle for 1 min (amended 2026-12-26: the shell suspends at 4 min, 10 never came); stop when that ends, resume from the cursor. With caffeine on, idle never comes: the pass runs only while the session is locked | A time window; manual only |
| D37 | False positives | Restore offers «No volver a avisar», on by default: an exemption by SHA-256 and signature | No exemption; exemption by path |
| D38 | Where the work runs | Inside `calisto-session`; `clamd` in bubblewrap with no home, in a transient user unit that stops with the service, scanning descriptors Calisto passes | Namespaces allowed in the service's unit: loosens the whole service for one child; systemd timer and user unit: no idle condition; `clamscan` per batch |
| D39 | Sidebar in Barita | One entry «Antivirus», tabs Análisis and Cuarentena, the quarantine count on the entry | Two entries |
| D40 | Notices | On a detection (`urgency` 2: on screen until closed, also in do-not-disturb), and once, with normal urgency, when the daily pass is 3 days late | One per scan |
| D41 | Restore from a notice | Never; the notice opens Barita | A button on the notice |
| D42 | Restore onto an occupied path | `name (devuelto).ext`; the other file is untouched | Refuse |
| D43 | Adding folders | From Barita or the command line, undoable, in Calisto's state | `config.toml` only |
| D44 | Deleting from quarantine | Calisto does not; the person removes the directory | A delete button |
| D45 | Idle | The Celestina shell sets logind `IdleHint`; Calisto reads logind and falls back to `LockedHint` | `LockedHint` only |
| D46 | Programs that start with the session | A detection there is reported, not moved; «Mover a cuarentena» moves it | Moving everything on its own |
| D47 | Deliveries of F5 | Two: A runs isolated (0.9), B is AppImage on top of it | One: the AppImage half has no real file to try and doubles the review surface |
| D48 | A new profile | Own empty home; no network, GPU, sound or devices; restricted Wayland; file chooser and notifications | Own home plus guessed folders ticked; templates per kind |
| D49 | Launcher files | Menu entry `<id>.desktop` plus a hiding `<entry>.desktop`; the person's own entry is kept for undo | One same-name file: the portal's access dialog finds no `<id>.desktop` |
| D50 | A box that cannot start | Refuse with a one-click «Abrir sin perfil esta vez»; `calisto panic` makes every launcher start unprofiled | Fall back unprofiled on its own; a partial profile |
| D51 | GPU and sound | `renderD*` only; the `pulse` socket only, labelled as including the microphone | Whole `/dev/dri`; the native PipeWire socket |
| D52 | X11 | The session's X11 is not offered. Superseded in part by D62: an app that needs X11 gets a server of its own | Offered as a broad grant |
| D53 | Portals | Filtered per interface in xdg-dbus-proxy; the profile's list is enforced | The whole `org.freedesktop.portal.Desktop` name, as Flatpak |
| D54 | Who does AppImage (F5-B B1) | Calisto reads, checks, installs, updates, rolls back and removes over protocol v9; Malaquita is the door; Barita shows the profile and the key review | Everything in Barita; both install |
| D55 | Permissions at install (B2) | The closed F5-A profile; proposals from the tree, never ticked | Proposals ticked; no proposals |
| D56 | Electron (B3) | Detected; `--no-sandbox --ozone-platform=wayland` inside the box only, said out loud (0.10.1: the Ozone hint was gone from Electron 45); an AppImage that exits at once gives the notice | Refusing Electron; dropping `--disable-userns` for it |
| D57 | Versions on disk (B4) | Current extracted with its file, previous as its file only | Both extracted |
| D58 | Squashfs reader (N1) | `backhand`, pure Rust, bundled C for xz and zstd; 25 new crates (C0) | An own reader |
| D59 | Signatures (N2) | `gpg --show-keys` and `gpgv` as boxed children, keys pinned on first use | An OpenPGP crate |
| D60 | Downloads (N3) | The whole file by curl; no zsync delta | Delta: a large parser surface |
| D61 | Withdrawing handed files (0.11.0) | `handed` lists them on request; `handed_withdraw` revokes the profile's own permissions and is journalled with no inverse, an exception to «each change records its inverse first»: it only takes access away, and the person hands a file over again from the application | An undo that grants again: Calisto would give a box a file the person did not just choose. `Delete` on the portal: takes the document from every application |
| D62 | X11 for an isolated application (0.12.0) | `xwayland-satellite` and Xwayland per launch, in a box of their own that holds the restricted Wayland connection; the application gets the X socket only | The session's X11: every client reads the others' windows and keys. The server in the application's box: with the Wayland socket in sight Audacity shows no window, and a flaw in Xwayland gets everything the profile grants |
