# F3 design (Calisto part): protocol v2, actions, journal and undo

Status: approved by the author, 2026-12-24. Implements ROADMAP F3 and DESIGN.md sections 6.4, 8 (undo) and 9.
The window that uses these actions is a client of the protocol and is designed elsewhere.

## 5. protocol v2 (Calisto)

`PROTOCOL-V2.md` extends v1 and repeats none of it. Both services keep answering v1 unchanged; `SUPPORTED_VERSIONS`
becomes `[1, 2]`. `PROTOCOL.md` stays a draft; freezing it is the author's call when the F1 trial ends.

### 5.1 What v2 adds

| Addition | Shape |
|---|---|
| `hello` at v2 | `mode` gains `manage` (actions are served). `observe` now means actions are switched off in `config.toml` (`actions = false`). New field `actions`: the action kinds this service accepts |
| Area `flatpak` | One item per Flatpak application, per leftover override and for the global override (5.2) |
| Area `journal` | One item per recorded change (5.4) |
| Request `act` | `{"type":"act","dry_run":bool,"actions":[…]}`: 1 to 64 actions, applied as one change with one `undo_id` |
| Request `undo` | `{"type":"undo","id":"…"}` |
| Message `result` | Answer to `act` and `undo` (5.3) |
| Bounds | In `flatpak` items a list holds at most 256 entries and `raw` at most 8 KiB, with `raw_truncated`. Everything else keeps v1's bounds |

### 5.2 Area `flatpak`

```json
{"key":"com.example.Chat","app":{"kind":"flatpak","id":"com.example.Chat","name":"Chat","exe":null,"unit":null,"package":null},
 "installed":true,"version":"1.2","runtime":"org.gnome.Platform/x86_64/50","has_override":true,
 "context":[{"permission":"sockets","entry":"x11","mode":null,"on":true,"declared":true,"origin":"app","broad":true},
            {"permission":"filesystems","entry":"host","mode":null,"on":false,"declared":true,"origin":"user","broad":false}],
 "bus":[{"bus":"session","name":"org.freedesktop.Flatpak","policy":"talk","origin":"user","broad":true}],
 "env":[{"name":"GTK_THEME","value":"","origin":"user"}],
 "raw":"[Context]\nfilesystems=!host;\n","raw_truncated":false}
```

- `key` is the application id, or `global`. `installed` is `false` for a leftover; then `context`, `bus` and `env`
  hold the override's own entries and `raw` its text.
- `permission` is `shared`, `sockets`, `devices`, `features`, `filesystems` or `persistent`. `mode` is `ro`, `rw`,
  `create` or `null`. `on` is the effective state after metadata, global override and application override.
  `declared` says the application's own metadata holds the entry. `origin` is the last layer that set it: `app`,
  `global` or `user`. An entry the person removed is present with `on:false`, `origin:"user"`.
- `broad` follows DESIGN §6.4 and is `false` while `on` is `false`.
- `raw` is given for every item that has an override, for the dialogs that show what a reset deletes.
- Which entries a window lists while they are off (for example `devices=kvm`) is the client's vocabulary, not policy.
- `permissions` keeps serving the portal grants; a client joins both areas by application id.

### 5.3 Actions

| `kind` | Fields | Effect |
|---|---|---|
| `flatpak_entry` | `app`, `permission`, `entry`, `mode`, `state`: `grant`, `deny`, `default` | Edits one entry of `[Context]` in the override of `app` (or `global`) |
| `flatpak_bus` | `app`, `bus`: `session`, `system`; `name`; `policy`: `talk`, `own`, `see`, `none`, `default` | Edits one name of a bus policy section |
| `flatpak_env` | `app`, `name`, `value`: text, or `null` for default | Edits one key of `[Environment]` |
| `flatpak_reset` | `app` | Removes the override file: installed application, leftover or `global` |
| `portal_set` | `table`, `id`, `app`, `value` | `SetPermission` on the permission store |
| `portal_delete` | `table`, `id`, `app` (may be empty) | `DeletePermission`, or `Delete` of the id when `app` is empty |
| `drift_ack` | `key` | The drift item leaves the area and does not return |

Rules of an entry edit:

- `grant` writes the entry in the override; `deny` writes `!entry` when a lower layer holds it and otherwise only
  removes it; `default` removes both forms. A key left empty is removed, then its section, then the file.
- The writer changes only the line it must: comments, order, unknown keys and unknown sections survive. Today's
  `KeyFile` is an ordered map for reading and cannot do this; the writer is new and has one owner in
  `calisto-core`. Whether an empty override is a missing file or an empty one is settled against Flatseal 2.4.1
  in the plan's first chunk, with a fixture Flatseal wrote.
- Inputs are hostile: `app` passes `is_valid_app_id` or is `global`; the path is built by Calisto, never taken
  from the request; `entry`, `name` and `value` hold no `;`, newline or control character and at most 256 bytes;
  a target that is not a regular file, or is over 64 KiB, is refused.
- Writes are atomic (`fsutil::write_atomic`), keep the file's mode and create the directory with the mode Flatpak
  uses.

```json
{"version":2,"message":{"type":"result","status":"applied","dry_run":false,"undo_id":"j-000042","warnings":["broad"],
 "effects":[{"target":"flatpak_override","app":"com.example.Chat","path":"/home/u/.local/share/flatpak/overrides/com.example.Chat",
             "before":"[Context]\nsockets=x11;\n","after":"[Context]\nsockets=x11;\nfilesystems=home;\n"}]}}
```

- `status` is `applied`, `already`, `refused`, `denied`, `no_agent` or `failed`, as PROTOCOL.md §10 promised;
  `refused` and `failed` carry a `reason` code (`disabled`, `invalid_target`, `too_large`, `changed_since`,
  `io`, `bus`). A request of several actions applies all or none.
- `dry_run:true` computes `effects` and `warnings` and writes nothing. `warnings` holds `broad` when an action
  would turn on a broad grant. A portal effect gives `table`, `id`, `app`, `before` and `after` values; a drift
  effect the item.
- `before` and `after` are whole texts (`null` for a missing file), bounded by the 64 KiB cap; the client shows the
  difference.

### 5.4 Journal and undo

- `$XDG_STATE_HOME/calisto/journal/`, mode 0600, append-only records written before the change: id, time, the
  actions, and for each effect the exact previous bytes (or "absent") and the SHA-256 of what was written.
- Area `journal`: `{"key":"j-000042","at":"…","summary":[{"kind":"flatpak_entry","app":"…"}],"state":"applied"|"undone","undoable":true}`.
  The newest 256 records are kept; older ones lose their bytes and become `undoable:false`.
- `undo` restores the previous bytes, or removes the file that did not exist. It refuses with `changed_since` when
  the target no longer hashes to what the action wrote: someone edited it after. An undo is itself a record, so it
  can be undone.
- A portal effect undoes by setting the previous value or deleting the entry; `drift_ack` by returning the item.
- `calisto undo ID`, `calisto undo --all` and `calisto journal` link `calisto-core` and work with the service
  stopped (DESIGN §8), except portal effects, which need the session bus and say so.
- The kill switch and `actions = false` make `act` and `undo` answer `refused` with `disabled`; `calisto undo`
  on the command line still works.

### 5.5 Documents and tests

- `PROTOCOL-V2.md`, fixtures under `proto/fixtures/v2/`, ROADMAP F3 status and the added `drift_ack` (PROTOCOL.md
  §10 lists it, the ROADMAP did not), DESIGN §9 (journal path), THREAT_MODEL: a process with the user's uid could
  already write these files and call the store; actions add no privilege, the journal adds a file of past
  override contents (mode 0600).
- Tests: the writer against fixtures (comments, order, negations, empty results, a Flatseal-written file); every
  action applied then undone compares bytes; `changed_since`; hostile inputs; the store calls against a private
  D-Bus peer; v1 fixtures unchanged byte for byte.

## 6. what stays for the author

`scripts/install.sh` and the service restart happen when the author asks. The Flatseal round trip on the real
machine is a manual check: change a permission with a client, read it in Flatseal, change another there, read it in
the client.

