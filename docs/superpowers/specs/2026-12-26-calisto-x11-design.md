# An X server of its own for each isolated application (design)

Status: approved by the author on 2026-12-26, with variant A of the preview. Plan: `2026-12-26-calisto-x11-plan.md`.
Spike and proof: `docs/evidence/2026-12-x11.md`. Celestina's part starts once its Malaquita AppImage unit is on `main`;
Calisto's does not depend on it.

## Intent

Calisto refused what needs X11 (D52): 7 of the 59 menu entries with a window on the author's machine, and such
AppImages. They stayed unisolated. An X server per application isolates them without the session's X11.

## Scope

- In: menu profiles and AppImages, Barita, the command line, a line in Malaquita's sheet, the font cache in the box.
- Out: the session's X11 (never, not as a broad grant either); Flatpak (keeps its `x11` permission); games with a
  controller or pointer grabs (untested).
- When the own server fails, the launch is refused with the usual notice. It never falls back to the session's X11.

## Decisions

| # | Subject | Decision | Alternative |
|---|---|---|---|
| X1 | Where the server runs | A box of its own per instance, as `xdg-dbus-proxy`: no network, no home, none of the application's files | The application's box: works, but needs a helper inside, and the application reaches the Wayland socket |
| X2 | What the application gets | The X11 socket only. No Wayland socket, no `WAYLAND_DISPLAY`; `XDG_SESSION_TYPE=x11` | Both: Audacity chose Wayland and opened no window |
| X3 | Bridge | `xwayland-satellite` (the one niri uses) and `Xwayland`, optional dependency | A single-window server (Xephyr): a window inside another |
| X4 | Who turns it on | Calisto, by its X11 rule, when it creates the profile or installs the AppImage; Barita changes it | Asking: there is no risk to decide |
| X5 | Editor | A: one row «Ventanas» with `Wayland` / `X11 propio` | B, two rows: they read as permissions that add up |
| X6 | AppImage whose new version needs X11 | It updates and the profile moves to its own X11 in the same journal record; rolling back or undoing returns it | Refuse it, as before |
| X7 | Fonts | `/var/cache/fontconfig` read-only in every box | Only with X11. Without it Ryujinx crashes and the first font lookup takes 606 ms instead of 8 |

## Launch (`calisto-run`)

1. With `[sockets] x11 = true`, `/usr/bin/xwayland-satellite` and `/usr/bin/Xwayland` must exist; else a refusal.
2. Display: the first free one from 99, by `/tmp/.X11-unix` and `/proc/net/unix`. With network, libxcb tries the host's
   abstract socket first, Landlock answers `EPERM`, and libxcb does not go on to the file.
3. It listens in the instance's directory (0700). No abstract socket.
4. The server's box: the proxy's `--unshare-*`, `/usr`, `/etc/ld.so.cache` and `/etc/X11` read-only, its own `/tmp`, the
   restricted Wayland socket and, only with `dri`, the render node. Command: `xwayland-satellite :<n> -ac -listenfd <fd>`.
   `-ac` because X11 does not recognise the user across boxes; the 0700 directory is the gate.
5. Ready when it answers the X11 setup, 5 s at most; else a refusal.
6. The application's box: the socket read-only at `/tmp/.X11-unix/X<n>`, `DISPLAY=:<n>`, no Wayland. Electron gets
   `--ozone-platform=x11`.
7. The server stops when the application exits, as the proxy. If the server dies, the application loses its window.

## Profile, protocol and commands

- File: `[sockets] x11`, off by default; today's profiles do not change. An older Calisto refuses a profile with the
  key: the README says so.
- Protocol 11: `values.x11`, key `x11` in `profile_set`, `overview.profiles.x11_ready` (both programs are there).
  Clients at v10 or below do not get the new fields.
- `x11_required` stays with another meaning: it needs X11 and the bridge is missing.
- `profile_create`, `appimage_install` and `appimage_update` no longer refuse X11 when `x11_ready`.
- `calisto perfil ver` shows it; `calisto perfil crear` and `calisto appimage instalar` say it before they ask.

## What it protects and what it does not

- Protects: the application sees no X11 window of others, reads none of their keys and types into none.
- Does not: it reads the clipboard while its window has the focus, as in Wayland. Other unisolated programs of the
  same user can reach the private socket, as everything of that user. A flaw in Xwayland stays in its box, with the
  restricted Wayland connection.

## Deliveries

One per repository: Calisto (0.12, protocol 11), then Celestina (Barita and Malaquita together).
