# Calisto local protocol v9

**Status: draft.** Version 9 extends [PROTOCOL-V8.md](PROTOCOL-V8.md) and repeats none of it: transport,
envelope, state messages, errors, actions and the v1 to v8 areas are as there. `calisto-session` speaks 1 to 9;
`calistod` is unchanged (`[6]`). The earlier documents and `proto/fixtures/v1/` to `v8/` do not change a byte.
This file freezes when the author freezes it.

## 1. Negotiation

- A client sends `"version":9` on every request. `hello.supported_versions` of `calisto-session` is
  `[1,2,3,4,5,6,7,8,9]`. A service answers each request at the version the request used.
- A peer at 1 to 8 never sees a v9 addition: its `hello` lists no v9 area and no v9 action kind, and `get` or
  `subscribe` on `appimages`, the requests `appimage_inspect` and `appimage_check` and every v9 action kind are
  `invalid_request`. Its `overview` has no `appimages` field and its `journal` shows no v9 kind.

| Addition | Shape |
|---|---|
| Area `appimages` | One item per installed AppImage (section 3) |
| Request `appimage_inspect` | What an install would do; changes nothing (section 4) |
| Request `appimage_check` | Fetches update information for one AppImage or all (section 4) |
| Actions | `appimage_install`, `appimage_update`, `appimage_rollback`, `appimage_remove`, `appimage_key_accept`, `appimage_key_reject`, `appimage_cancel`, `appimage_dismiss` |
| Result | Status `accepted` with `job` (section 4) |
| Refusals | Section 5 |
| Effects | `target` `appimage`, `trash`; `profile` and `desktop_entry` as at v8 |
| `overview` | `appimages`: `{"count":n,"updates":n,"reviews":n}`, `null` when not ready |

## 2. Hello

```json
{"version":9,"message":{"type":"hello","service":"calisto-session","calisto_version":"0.10.0","supported_versions":[1,2,3,4,5,6,7,8,9],
 "mode":"manage","areas":{"appimages":{"state":"ready"}},
 "actions":["appimage_install","appimage_update","appimage_rollback","appimage_remove","appimage_key_accept","appimage_key_reject","appimage_cancel","appimage_dismiss"]}}
```

(Other areas and kinds as at v8, elided.) The area is `disabled` while the mode is `disabled`. A service that
cannot read the store lists it as `unavailable` with a `reason`.

## 3. Areas

### `appimages`

One item per installed AppImage; key = name (`[a-z0-9][a-z0-9-]{0,62}`).

```json
{"key":"krita","name":"Krita","profile":"krita","entry":"org.kde.krita.desktop","icon":"/home/u/.local/share/calisto/appimages/krita/icon.png",
 "version":"5.2.9","installed_at":"<UTC>","file_bytes":205520896,"tree_bytes":432013312,
 "signature":{"state":"signed","fingerprint":"7A1D…A9B4","uid":"Krita (AppImage signing key)","pinned_at":"<UTC>","since_version":"5.2.9"},
 "update":{"kind":"zsync","line":"zsync|https://…","where":"download.kde.org","checked_at":"<UTC>","available":"5.2.10","error":null},
 "previous":{"version":"5.2.8","file_bytes":203423744},"review":null,
 "scan":{"state":"clean","at":"<UTC>","detail":null},"electron":false,
 "proposals":[{"key":"dri","why":"usr/lib/libGL.so.1"}],"running":0,"cleanup_pending":false,
 "job":null,"last_failure":null}
```

- `version` is `null` when the image names none, and during a first install, when `installed_at` is `null` too.
  `icon` is `null` when there is none.
- `signature.state` is `signed` or `unsigned`; the other four fields are `null` when unsigned. `fingerprint` is the
  pinned key.
- `update.kind` is `zsync`, `github` or `none`. `line` is the image's update information, `where` the host a
  download would come from, `available` a newer version, `error` why the last check failed (`download_failed`).
- `previous` is `null` or the version `appimage_rollback` would return to.
- `review` is `null` or `{"version","kind","fingerprint","uid","since"}`: a download waiting for the person.
  `kind` is `key_changed` or `unsigned_after_signed`; `fingerprint` and `uid` are `null` when unsigned.
- `scan.state` is `clean`, `not_scanned` or `detected`; `detail` names a detection's signature.
- `proposals[].key` is `network`, `dri` or `pulseaudio`; `why` names what suggested it. Never applied by itself.
- `running` counts instances alive now. `cleanup_pending` is true while an old tree waits for them to exit.
- `job` is `null` or `{"kind":"install"|"update"|"rollback","phase":"download"|"verify"|"extract"|"scan"|"switch",
  "done":n,"total":n|null}`, published at most twice a second.
- `last_failure` is `null` or `{"at","reason","detail"}`: why the last job failed, `reason` as in section 5. It
  stays until `appimage_dismiss` or the next try.

### `overview`

```json
{"key":"overview", "...":"v1 to v8 fields", "appimages":{"count":2,"updates":1,"reviews":0}}
```

`appimages` exists at v9 only and is `null` while the area is not ready. `updates` counts items with
`update.available`, `reviews` items with a `review`.

## 4. Requests

```json
{"version":9,"request":{"type":"appimage_inspect","path":"/home/u/Descargas/krita-5.2.10-x86_64.AppImage"}}
{"version":9,"message":{"type":"inspected","name":"krita","display":"Krita","sha256":"<64 hex>","version":"5.2.10",
 "file_bytes":206000000,"tree_bytes_estimate":433000000,
 "signature":{"state":"signed","fingerprint":"7A1D…A9B4","uid":"Krita (AppImage signing key)","pin":"same"},
 "update":{"kind":"zsync","line":"zsync|https://…","where":"download.kde.org"},"electron":false,"x11":null,
 "proposals":[{"key":"dri","why":"usr/lib/libGL.so.1"}],"exists":{"version":"5.2.9","relation":"newer"}}}
```

`path` is absolute, a regular file the user can read, outside Calisto's directories. Nothing is changed.
`signature.pin` is `new`, `same`, `changed` or `none`, against the pin of the installed one. `x11` is as in
`profile_candidates`. `exists` is `null` or the installed AppImage of that name; `relation` (`newer`, `older`,
`same`) is that of the inspected file to it. A refused file is answered with a `result` of status `refused`.

```json
{"version":9,"request":{"type":"appimage_check","name":null}}
{"version":9,"message":{"type":"checked","results":[{"name":"krita","available":"5.2.10","error":null}]}}
```

`name` `null` checks all. The `appimages` area updates too. With update checks turned off the answer is a `result`
of status `refused` and reason `disabled`.

Names outside `[a-z0-9][a-z0-9-]{0,62}`, a relative or empty `path` and a `sha256` that is not 64 lowercase hex
digits are `invalid_request`.

| `kind` | Fields | Effect |
|---|---|---|
| `appimage_install` | `path`; `sha256`: from `inspected`; `replace`: bool; `grants`: `{"network","dri","pulseaudio"}` bools | Installs the file, its profile and its launcher entry |
| `appimage_update` | `name` | Downloads and switches to the available version |
| `appimage_rollback` | `name` | Switches back to the previous version |
| `appimage_remove` | `name` | Moves the files to the trash, removes profile and entry, keeps the home |
| `appimage_key_accept` | `name`; `fingerprint`: string or `null`; `typed`: the name | Pins the new key (`null` clears the pin) and installs the pending file |
| `appimage_key_reject` | `name` | Drops the pending file |
| `appimage_cancel` | `name` | Stops the job before its switch |
| `appimage_dismiss` | `name` | Forgets `last_failure` |

Each action is journalled and honours `dry_run`, as at v2. `appimage_install`, `appimage_update` and
`appimage_rollback` are long: after validation they answer

```json
{"version":9,"message":{"type":"result","status":"accepted","dry_run":false,"undo_id":null,"warnings":[],"effects":[],"job":"krita"}}
```

and run apart from other actions, one AppImage job at a time (`busy` otherwise). `job` is the item's name; the
outcome shows in the area, and the journal record is written at the switch.

## 5. Values

Refusal reasons in `result.reason` and `last_failure.reason`:

| `reason` | When |
|---|---|
| `not_appimage` | The file is not an AppImage |
| `type1` | A type 1 AppImage |
| `wrong_arch` | Built for another machine |
| `payload_unsupported` | The payload cannot be read safely |
| `too_large` | A size or count bound is passed |
| `bad_signature` | The signature does not verify |
| `review_needed` | The signing key changed or the signature vanished |
| `detected` | The antivirus found something |
| `no_update` | There is nothing to update to |
| `disabled` | Update checks are turned off (`appimage_check`), or actions are |
| `download_failed` | The download failed |
| `mismatch` | The download or the new image is not what was announced |
| `x11_required`, `shell_exec`, `flatpak_id` | As at v8 |
| `exists` | The name exists and `replace` is false |
| `typed_mismatch` | `typed` is not the name |
| `busy` | Another AppImage job runs |
| `changed_since` | The file no longer has the given `sha256`, or an undone file changed |
| `appimage` | `profile_remove` on an AppImage profile: remove it as an AppImage |

New effects, with `null` = absent:

```json
{"target":"appimage","name":"krita","before":{"current":"5.2.9","previous":"5.2.8"},"after":{"current":"5.2.10","previous":"5.2.9"}}
{"target":"trash","path":"/home/u/.local/share/calisto/appimages/krita/v1/file.AppImage","trashed_as":"/home/u/.local/share/Trash/files/file.AppImage"}
```

## 6. Fixtures

`proto/fixtures/v9/` holds `hello`, `appimages`, `appimage_inspect`, `appimage_check`, `act`, `result`, `overview`
and `errors`, one JSON message or request per line, in the same format as the earlier fixtures. Tests parse every
line and serialise it back to the same value.
