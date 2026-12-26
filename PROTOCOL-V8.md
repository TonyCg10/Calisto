# Calisto local protocol v8

**Status: draft.** Version 8 extends [PROTOCOL-V7.md](PROTOCOL-V7.md) and repeats none of it: transport,
envelope, state messages, errors, actions and the v1 to v7 areas are as there. `calisto-session` speaks 1 to 8;
`calistod` is unchanged (`[6]`). The earlier documents and `proto/fixtures/v1/` to `v7/` do not change a byte.
This file freezes when the author freezes it.

## 1. Negotiation

- A client sends `"version":8` on every request. `hello.supported_versions` of `calisto-session` is `[1,2,3,4,5,6,7,8]`.
  A service answers each request at the version the request used.
- A peer at 1 to 7 never sees a v8 addition: its `hello` lists no v8 area and no v8 action kind, and `get` or
  `subscribe` on `profiles` or `profile_candidates`, the request `profile_find` and every v8 action kind are
  `invalid_request`. Its `overview` has no `profiles` field.

| Addition | Shape |
|---|---|
| Area `profiles` | One item per profile (section 3) |
| Area `profile_candidates` | One item per visible system entry without a profile (section 3) |
| Request `profile_find` | Folders an application keeps; changes nothing (section 4) |
| Actions | `profile_create`, `profile_set`, `profile_path`, `profile_portal`, `profile_bus`, `profile_remove`, `panic` |
| Refusals | `x11_required`, `shell_exec`, `flatpak_id`, `forbidden_path`, `not_offered`, `exists` |
| Effects | `target` `profile`, `desktop_entry`, `panic` |
| `overview` | `profiles`: `{"count":n,"running":n,"panic":bool,"errors":n}`, `null` when not ready |

## 2. Hello

```json
{"version":8,"message":{"type":"hello","service":"calisto-session","calisto_version":"0.9.0","supported_versions":[1,2,3,4,5,6,7,8],
 "mode":"manage","areas":{"profiles":{"state":"ready"},"profile_candidates":{"state":"ready"}},
 "actions":["profile_create","profile_set","profile_path","profile_portal","profile_bus","profile_remove","panic"]}}
```

(Other areas and kinds as at v7, elided.) The two areas are `disabled` while the mode is `disabled`. A service
that cannot read the profile directory lists `profiles` as `unavailable` with a `reason`.

## 3. Areas

### `profiles`

One item per profile file; key = profile name (`[a-z0-9][a-z0-9-]{0,62}`).

```json
{"key":"mpv","id":"org.calisto.run.mpv","name":"mpv","entry":"mpv.desktop",
 "exec":["/usr/bin/mpv","--player-operation-mode=pseudo-gui","--"],
 "values":{"network":false,"pulseaudio":true,"dri":true,"look":true},
 "paths":[{"path":"xdg-videos","mode":"ro"},{"path":"~/Música","mode":"rw"}],
 "portals":["file-chooser","notifications"],
 "bus":[{"name":"org.mpris.MediaPlayer2.mpv","policy":"own"}],
 "home":"/home/u/.local/share/calisto/homes/org.calisto.run.mpv","hand_edited":false,"error":null,
 "running":1,"last_failure":null,
 "launcher":{"menu":"/home/u/.local/share/applications/org.calisto.run.mpv.desktop","hides":"/home/u/.local/share/applications/mpv.desktop","prior":false},
 "mime":["video/mp4"]}
```

- `id` is `org.calisto.run.<name>`. `exec` is the profile's command, the first element an absolute path.
- `values` holds the four switches `profile_set` changes. `paths[].path` is as written in the file (`xdg-*`
  name, `~/…` or absolute); `mode` is `ro` or `rw`. `portals` holds keys of the offered list (section 5).
  `bus[].policy` is `own` or `talk`.
- `home` is the profile's own home directory. Removing a profile keeps it.
- `hand_edited` is true when the file differs from what Calisto last wrote.
- `error` is `null` or `{"line":n|null,"key":"…"|null,"text":"…"}`. With an error the profile does not start and
  `values`, `paths`, `portals` and `bus` hold what could be read, possibly nothing.
- `running` counts instances alive now. `last_failure` is `null` or `{"at":"<UTC>","reason":"…"}`: the last
  launch the launcher refused.
- `launcher.menu` and `launcher.hides` are the two files in `$XDG_DATA_HOME/applications/`; `prior` is true when
  the hiding file replaced an entry of the person's own, which `profile_remove` and `undo` restore.
- `mime` lists the types `mimeapps.list` binds to the hidden entry. Calisto never writes that file.

### `profile_candidates`

One item per visible system entry that has no profile; key = the entry's file name.

```json
{"key":"audacity.desktop","entry":"audacity.desktop","name":"Audacity","icon":"audacity",
 "exec":["/usr/bin/audacity"],"x11":{"exec_forces":"GDK_BACKEND=x11"},"shell_exec":false,"own_entry":true}
```

- `exec` is the entry's `Exec` split, field codes removed.
- `x11` is `null` or the rule that matched: `{"exec_forces":"<word>"}` (the `Exec` sets `GDK_BACKEND=x11`,
  `QT_QPA_PLATFORM=xcb` or `-platform xcb`) or `"loads_x11_only"` (the binary names `libX11` and no
  Wayland-capable toolkit). An entry with a verdict gets no profile (`x11_required`).
- `shell_exec` is true when `Exec` is a shell line; such an entry gets no profile (`shell_exec`).
- `own_entry` is true when the person has an entry of that name in `~/.local/share/applications`.
- `chromium` is absent, or a string with what shows that the application carries Chromium (Electron, CEF, a browser): a
  path such as `/usr/lib/app/chrome-sandbox`, or `libcef.so`. Such an application will probably exit in the box. It is a
  warning to show before creating the profile, never a refusal: `profile_create` accepts the entry.
- `icon` is `null` when the entry names none.

### `overview`

```json
{"key":"overview", "...":"v1 to v7 fields", "profiles":{"count":2,"running":1,"panic":false,"errors":1}}
```

`profiles` exists at v8 only and is `null` while its areas are not ready. `panic` is the state of the panic flag.
`errors` counts profiles with an `error`.

## 4. Requests

```json
{"version":8,"request":{"type":"profile_find","name":"mpv"}}
{"version":8,"message":{"type":"found_folders","folders":[{"path":"/home/u/.config/mpv","why":"name matches the entry name in ~/.config"}]}}
```

`profile_find` lists, without changing anything, the folders under `~/.config`, `~/.local/share`,
`~/.local/state` and `~/.cache` whose name matches the entry name, the binary name or the id's last segment,
case-insensitively. `why` names the match. `name` is a profile name or a candidate's name; anything else is
`invalid_request`. At version 1 to 7 the request is `invalid_request`.

Profile names outside `[a-z0-9][a-z0-9-]{0,62}` are `invalid_request` in every action that carries `name`.

| `kind` | Fields | Effect |
|---|---|---|
| `profile_create` | `entry`: a candidate's file name | Writes the profile file, the home directory and the two launcher files |
| `profile_set` | `name`; `key`: `network`, `pulseaudio`, `dri` or `look`; `value`: bool | Sets one switch |
| `profile_path` | `name`; `path`; `mode`: `ro`, `rw` or `null` | Adds or changes a path; `null` removes it |
| `profile_portal` | `name`; `portal`; `on`: bool | Allows or forbids one portal |
| `profile_bus` | `name`; `bus_name`; `policy`: `own`, `talk` or `null` | Sets a session-bus name; `null` removes it |
| `profile_remove` | `name` | Deletes the profile file and the launcher files, restores the person's own entry, keeps the home |
| `panic` | `on`: bool | Writes or removes the panic flag |

Each action is journalled and honours `dry_run`, as at v2. An unknown `portal`, `key` or `mode` is
`invalid_request`.

## 5. Values

`portal` is one of, kebab-case on the wire: `file-chooser`, `camera`, `screenshot`, `screencast`,
`notifications`, `open-uri`. A portal outside the list is `invalid_request` in `profile_portal`; one that is
valid on the wire but not offered by the service is refused with `not_offered`.

Refusal reasons added to `result.reason`:

| `reason` | When |
|---|---|
| `x11_required` | The entry needs X11 (`x11` is not `null`) |
| `shell_exec` | The entry's `Exec` is a shell line |
| `flatpak_id` | The profile's id would equal an installed Flatpak id |
| `forbidden_path` | A `profile_path` path is on the forbidden list (the home, `/`, `/etc`, `~/.ssh`, …), holds or is reached through a folder the profile writes, or would make an appearance folder writable; also a new write grant that would hold the profile's program |
| `not_offered` | The portal, or a bus name such as `org.freedesktop.portal.*`, is not offered |
| `exists` | The profile, or a launcher file Calisto did not write, already exists |

New effects, with whole before and after values (`null` = absent):

```json
{"target":"profile","name":"mpv","path":"/home/u/.config/calisto/profiles/mpv.toml","before":null,"after":"format = 1\n…"}
{"target":"desktop_entry","path":"/home/u/.local/share/applications/mpv.desktop","before":"[Desktop Entry]\n…","after":"[Desktop Entry]\nHidden=true\n…"}
{"target":"panic","before":false,"after":true}
```

`undo` refuses with `changed_since` when a file no longer holds what Calisto wrote. So does `profile_remove` when a
launcher file was edited by hand: its result's `effects` then name that file (`desktop_entry` with `before` = what is
there now, `after` = what Calisto wrote), and nothing is touched.

## 6. Fixtures

`proto/fixtures/v8/` holds `hello`, `profiles`, `profile_candidates`, `profile_find`, `act`, `result`,
`overview` and `errors`, one JSON message or request per line, in the same format as the earlier fixtures.
Tests parse every line and serialise it back to the same value.
