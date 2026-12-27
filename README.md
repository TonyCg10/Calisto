# Calisto

Calisto is a security centre for a Linux desktop: it shows what the machine's
software can do and is doing, puts control on the software you install from
outside the distribution's repositories, and lets you block what you saw,
reversibly.

It targets one setup: an Arch-based system (CachyOS) with the
[niri](https://github.com/niri-wm/niri) compositor and a greetd login. It is a
sibling of [Celestina](https://github.com/TonyCg10/Celestina), a desktop suite
that shows Calisto's state in a window, and of
[Melibea](https://github.com/TonyCg10/Melibea), a niri controller. Calisto
works without either.

**Status: 0.12.2.** 0.12.2 tells GTK 3 apps with the file chooser to open the desktop's one, and edits profiles with `nano` where there is no `vi`. 0.12.1 sees that an AppImage started by a script needs X11. 0.12.0: An application that needs X11 can run isolated: Calisto starts an X server for it alone, which shows it no other window; it needs the optional package `xwayland-satellite`; protocol v11 ([PROTOCOL-V11.md](PROTOCOL-V11.md)). Before it, 0.11: `calisto perfil ver NAME` lists the files the document portal has handed to an isolated application, and `calisto perfil retirar NAME PATH` (or `--todo`) takes them back; protocol v10 ([PROTOCOL-V10.md](PROTOCOL-V10.md)). Before it, 0.10: F5-B installs AppImages without running them: `calisto appimage instalar RUTA` reads the image in a box, checks its signature against a pinned key, extracts it and gives it an F5-A profile; `actualizar`, `atras` and `quitar` update, roll back and remove it, and `calisto undo` reverses each step; protocol v9 ([PROTOCOL-V9.md](PROTOCOL-V9.md)). Before it, 0.9: F5-A runs an application isolated: `calisto perfil crear NAME` gives it its own home, no network and no files beyond the ones you grant, inside bubblewrap; protocol v8 ([PROTOCOL-V8.md](PROTOCOL-V8.md)). Before it, 0.8: F8 adds the antivirus: `calisto scan` and `calisto quarantine` run ClamAV on demand inside bubblewrap, move what it recognises to a quarantine and give it back; protocol v7 ([PROTOCOL-V7.md](PROTOCOL-V7.md)). Before it, 0.7: F7 blocks what you saw: `calisto net block APP [DESTINATION]` cuts an application, or one destination of it, through rules `calistod` keeps in its own nftables table; each new rule asks to be kept within 60 seconds and undoes itself otherwise, each change asks for the password, and `calisto panic` removes every block; protocol v6 ([PROTOCOL-V6.md](PROTOCOL-V6.md)). Before it, 0.6: F6 adds actions on systemd units: `calisto services disable|mask|stop UNIT` shows what stops with the unit and what starts it again, refuses anything that keeps login, network, the bus, the journal or password prompts alive, and `calisto undo` (or `calisto undo ID --print`, with Calisto stopped) puts it back; protocol v5 ([PROTOCOL-V5.md](PROTOCOL-V5.md)). systemd and polkit authorise each change; Calisto gains no privilege. Before it, 0.4: F4 adds `calistod`, a small root service that watches which application connects where (eBPF), protocol v3 ([PROTOCOL-V3.md](PROTOCOL-V3.md)) and `calisto connections`; it is installed by `sudo scripts/install-system.sh` and never starts on its own. Before it, 0.3: F1 (read-only areas, `calisto` and `calisto-session`), F2
(the AUR gate and the build sandbox) and the first actions are built: Flatpak
overrides and portal grants can be changed over protocol v2
([PROTOCOL-V2.md](PROTOCOL-V2.md)), every change goes into a journal, and
`calisto undo` reverses it; [ROADMAP.md](ROADMAP.md) has
the phases.

## Installing from the AUR through Calisto

`scripts/install.sh` installs `calisto`, `calisto-session`,
`calisto-makepkg` and `calisto-run` into `~/.local/bin`. It does not touch `paru.conf`.
`calisto aur setup` prints the lines that route paru through Calisto, and
`calisto aur setup --write` adds them to `~/.config/paru/paru.conf`:

```ini
[options]
MinimumReleaseAge = 3d
[bin]
Makepkg = /home/<user>/.local/bin/calisto-makepkg
PreBuildCommand = calisto aur gate
```

From then on `paru` asks Calisto before each build and every `makepkg` call
runs in bubblewrap. `calisto aur review <dir>` reports on a package directory
without changing anything, `calisto aur status` lists your AUR packages and
their approvals, `calisto aur pending` lists reviews a window left (paru run
without a terminal) and `calisto aur approve <pkgbase>` answers one from a
terminal, `calisto aur allow-network <pkgbase>` lets one package's build
use the network, and `calisto aur setup --remove` takes the two `[bin]` lines
out again.

## Running an application isolated

`calisto perfil crear <name>` gives an application a profile: its own empty
home, no network, no GPU, no sound, and only the portals you allow.
`scripts/install.sh` installs `calisto-run`; the menu entry Calisto writes runs
it. `calisto perfil` lists, shows, edits and removes profiles through
`calisto-session`. `calisto perfil ver <name>` ends with what was handed to the
application through the document portal, and `calisto perfil retirar <name> <path>`
(or `--todo`) takes it back; that cannot be undone. `calisto panic` removes the network blocks and makes every launcher start its application
without a profile until `calisto panic --off`, and works with the services
stopped.

An application that needs X11 gets an X server of its own when
`xwayland-satellite` is installed (`sudo pacman -S xwayland-satellite`, which
brings Xwayland). Without it Calisto gives it no profile. Your session's X11 is
never used. A Calisto older than 0.12 refuses the profiles with `x11 = true`,
and no others: before you go back to one, set it to `false` or remove them. It
cannot read the record of an installed AppImage that needs X11 either, whatever
its profile says: remove that AppImage first.

## What it covers

| Area | What you get |
|---|---|
| Installing from the AUR | A review of the PKGBUILD and install scripts with the changes since the last version, warnings about a new maintainer or new download hosts, and a build inside bubblewrap with no access to your home and no network after the sources are fetched |
| AppImage | Signature check when the file carries one, extraction without running the file, desktop integration, updates |
| Running isolated | A permission profile per application (network, files, camera, microphone, GPU) on bubblewrap and the XDG portals |
| Permissions | What each application was granted, what it uses now (camera, microphone, screen), revoking, and the Flatpak overrides that Flatseal edits |
| Services | What starts at boot, what listens on which port, what depends on a unit, and disabling or masking it with a warning |
| Network | Which process connects where, a notice on a new destination, and blocking per application |
| Vulnerabilities | A notice when an installed package has a known advisory |
| Antivirus | ClamAV run for you inside bubblewrap: new downloads when they arrive, a daily pass when the machine is idle on mains, a quick scan of the places a program would hide, quarantine that moves and never deletes, restore with «No volver a avisar» (`calisto scan`, `calisto quarantine`) |

Calisto reuses bubblewrap, the XDG portals, systemd, nftables, eBPF, ClamAV,
curl, pacman and paru. [DESIGN.md](DESIGN.md) says, per area, what it integrates
and what it writes.

## What it promises

- **See first, block later.** Every area ships read-only before it can change
  anything.
- **A failure of Calisto never costs you the network, the login or your
  applications.** Nothing in the boot or login path depends on it.
- **Every block is undone from a terminal**, with `calisto undo`, with
  `calisto panic`, or with the plain system commands the documents list. Both
  commands work with the services stopped.
- **Nothing leaves the machine.** No telemetry. The five outbound requests it
  can make are listed in [DESIGN.md](DESIGN.md) and each has a switch.
- **It states its limits.** [THREAT_MODEL.md](THREAT_MODEL.md) lists what
  Calisto does not protect against.

## Parts

| Part | Runs as | Role |
|---|---|---|
| `calisto-session` | your user | Most areas: permissions, sensors, services, vulnerabilities, AUR approvals, AppImage, isolation, antivirus |
| `calisto-run` | your user, the application inside bubblewrap | The launcher of a profile: box, filtered bus, restricted Wayland socket |
| `calisto-makepkg` | your user, builds inside bubblewrap | paru's `makepkg`: checks the approval and runs each call in the build sandbox |
| `calistod` | root, three capabilities | Socket and connection attribution for every process, network rules |
| `calisto` | your user | The command line and the AUR gate; works without the suite |
| Barita | your user | The window inside Celestina; lives in Celestina's repository |

They speak the versioned local protocol in [PROTOCOL.md](PROTOCOL.md).

## Documents

- [DESIGN.md](DESIGN.md): components, privilege boundaries, decisions.
- [THREAT_MODEL.md](THREAT_MODEL.md): what Calisto defends and what it does not.
- [PROTOCOL.md](PROTOCOL.md): the local socket protocol, draft of version 1.
- [ROADMAP.md](ROADMAP.md): phases and their exits.
- [AGENTS.md](AGENTS.md): rules for agents that work on this repository.

## License

MIT. See [LICENSE](LICENSE).
