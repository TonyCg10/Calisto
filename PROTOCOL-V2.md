# Calisto local protocol v2

**Status: draft.** Version 2 extends [PROTOCOL.md](PROTOCOL.md) and repeats none of it: transport,
envelope, state messages, errors and the v1 areas are as there. A service that speaks 2 also answers 1
unchanged; `PROTOCOL.md` and `proto/fixtures/v1/` do not change a byte. This file freezes when the author
freezes it.

## 1. Negotiation

- A client sends `"version":2` on every request. A service that only knows 1 answers `incompatible_version`
  with `supported_versions:[1]`; the client then speaks 1 and treats the service as read-only.
- `hello.supported_versions` is `[1,2]`. The service answers each request at the version the request used.
- A version-1 peer never sees a version-2 addition: its `hello` has no `actions` field and lists only v1
  areas, `get` or `subscribe` on `flatpak` or `journal` is `invalid_request`, and so are `act` and `undo`.

## 2. Hello

```json
{"version":2,"message":{"type":"hello","service":"calisto-session","calisto_version":"0.3.0",
 "supported_versions":[1,2],"mode":"manage","areas":{"flatpak":{"state":"ready"},"journal":{"state":"ready"}},
 "actions":["flatpak_entry","flatpak_bus","flatpak_env","flatpak_reset","portal_set","portal_delete","drift_ack"]}}
```

| `mode` | Meaning |
|---|---|
| `manage` | Actions are served |
| `observe` | Actions are switched off (`[actions] enabled = false` in `config.toml`); `actions` is empty |
| `disabled` | The kill switch is set (the service checks it at each `hello`) |

`actions` lists the action kinds the service accepts, so a client can offer only those.

## 3. Areas

### `flatpak`

One item per Flatpak application, per leftover override (an override whose application is not installed) and
for the global override. Key = application id, or `global`.

```json
{"key":"com.example.Chat","app":{"kind":"flatpak","id":"com.example.Chat","name":"Chat","exe":null,"unit":null,"package":null},
 "installed":true,"version":null,"runtime":"org.gnome.Platform/x86_64/50","has_override":true,
 "context":[{"permission":"sockets","entry":"x11","mode":null,"on":true,"declared":true,"origin":"app","broad":true}],
 "bus":[{"bus":"session","name":"org.freedesktop.Flatpak","policy":"talk","origin":"user","broad":true}],
 "env":[{"name":"GTK_THEME","value":"","origin":"user"}],
 "raw":"[Context]\nfilesystems=!host;\n","raw_truncated":false}
```

- `permission` is `shared`, `sockets`, `devices`, `features`, `filesystems` or `persistent`; `mode` is `ro`,
  `rw`, `create` or `null`. `on` is the effective state after the application's metadata, the global override
  and the application's override. `declared` says the metadata holds the entry. `origin` is the last layer
  that set it: `app`, `global` or `user`. An entry the person removed stays in the list with `on:false` and
  `origin:"user"`.
- `broad` follows DESIGN.md section 6.4 and is `false` while `on` is `false`.
- `bus` policies are `talk`, `own`, `see` or `none`. `env` lists the keys of `[Environment]` in effect.
- `installed:false` (a leftover or `global`): the lists hold the override's own entries only.
- `version` is `null` when the service does not know it. `raw` is the override file's text for every item
  that has one (at most 8 KiB, then `raw_truncated:true`); each list holds at most 256 entries. Other bounds are
  v1's.
- A client lists entries the person may turn on while they are off from its own vocabulary; the service does not.
- `permissions` keeps serving the portal grants; a client joins both areas by application id.

### `journal`

One item per recorded change; key = record id (`j-000042`).

```json
{"key":"j-000042","at":"2026-12-24T10:05:40Z","summary":[{"kind":"flatpak_entry","app":"com.example.Chat"}],
 "state":"applied","undoable":true}
```

`state` is `applied` or `undone`. `undoable` is true for an applied record whose previous contents are still
kept: the newest 256 records keep them, older ones become `undoable:false`.

## 4. Requests

```json
{"version":2,"request":{"type":"act","dry_run":true,"actions":[
 {"kind":"flatpak_entry","app":"com.example.Chat","permission":"filesystems","entry":"home","mode":null,"state":"grant"}]}}
{"version":2,"request":{"type":"undo","id":"j-000042"}}
```

`act` takes 1 to 64 actions, applied as one change with one `undo_id`: all or none. Unknown kinds and unknown
fields are `invalid_request`. Each connection carries one request, as in v1.

| `kind` | Fields | Effect |
|---|---|---|
| `flatpak_entry` | `app`, `permission`, `entry`, `mode`, `state`: `grant`, `deny`, `default` | Edits one entry of `[Context]` in the override of `app` (or `global`) |
| `flatpak_bus` | `app`, `bus`: `session`, `system`; `name`; `policy`: `talk`, `own`, `see`, `none`, `default` | Edits one name of a bus policy section |
| `flatpak_env` | `app`, `name`, `value`: text, or `null` for default | Edits one key of `[Environment]` |
| `flatpak_reset` | `app` | Removes the override file: installed application, leftover or `global` |
| `portal_set` | `table`, `id`, `app`, `value` | Sets one application's grant in the permission store |
| `portal_delete` | `table`, `id`, `app` | Deletes that application's grant, or the whole id when `app` is empty: one effect per application it held; the journal keeps the id's data and `undo` puts it back |
| `drift_ack` | `key` | The drift item leaves the area and does not return |

Entry rules: `grant` writes the entry; `deny` writes `!entry` when a lower layer holds it and otherwise only
removes it; in `global` a `deny` always writes `!entry`, since the layer below is every application's own
metadata. `default` removes both forms. A `deny` on `persistent` is refused: Flatpak only adds persistent paths. The service changes only the lines it must: comments, order,
unknown keys and sections survive. An override left with no key is removed, as `flatpak override --reset` does.

Inputs: `app` is an application id or `global`; `entry` and `name` are at most 256 bytes and hold no `;`,
backslash, newline or control character; an environment `value` is one string of at most 1024 bytes and may
hold `;` (no backslash, newline or control character); an override over 64 KiB, a symlink, a directory or any file that is not
regular is refused. The service builds every path itself.

## 5. Result

`act` and `undo` answer one `result` message.

```json
{"version":2,"message":{"type":"result","status":"applied","dry_run":false,"undo_id":"j-000042","warnings":["broad"],
 "effects":[{"target":"flatpak_override","app":"com.example.Chat","path":"/home/u/.local/share/flatpak/overrides/com.example.Chat",
 "before":"[Context]\nsockets=x11;\n","after":"[Context]\nsockets=x11;\nfilesystems=home;\n"}]}}
```

| Field | Meaning |
|---|---|
| `status` | `applied`; `already` (nothing to change, no record); `refused` (Calisto did not try); `denied`; `no_agent`; `failed` |
| `reason` | With `refused` and `failed`: `disabled`, `invalid_target`, `too_large`, `changed_since`, `io`, `bus`. Clients act on it and never parse text |
| `dry_run` | Echo of the request; a dry run computes `effects` and `warnings` and writes nothing, so `undo_id` is `null` |
| `undo_id` | The journal record to undo, when something changed |
| `warnings` | `broad`: an action turns on a broad grant |
| `effects` | `target` `flatpak_override` (`app`, `path`, whole `before` and `after` texts, `null` = no file), `portal` (`table`, `id`, `app`, `before`, `after` as value lists or `null`), `drift` (`key`) |

`act` computes from the files as they are when it runs, not as an earlier `dry_run` saw them; `before` shows
the file the action changed.

## 6. Undo

`undo` restores the previous contents of every effect of one record, or removes a file that did not exist.
It refuses with `changed_since` when a target no longer holds what the action wrote (someone edited it, or
the override was deleted by hand), and then writes nothing. A target that already holds the previous contents
counts as done, so an undo can finish a batch that stopped half way. Uninstalling the application does not block
an undo: the override comes back as a leftover. An undo is a record, so
it can be undone. A portal effect undoes by setting the previous value or deleting the grant; `drift_ack` by
returning the item.

`[actions] enabled = false` and the kill switch make `act` and `undo` answer `refused` with `disabled`.

## 7. Fixtures

`proto/fixtures/v2/` holds `hello`, `flatpak`, `journal`, `act`, `result` and `errors`, one JSON message or
request per line, in the same format as the v1 fixtures. Tests parse every line and serialise it back to the same
value.
