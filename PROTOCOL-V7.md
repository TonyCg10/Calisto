# Calisto local protocol v5

**Status: draft.** Version 5 extends [PROTOCOL-V4.md](PROTOCOL-V4.md) (the AUR window approval: area `aur_pending`,
actions `aur_approve` and `aur_reject`) and repeats none of it, nor of [PROTOCOL-V3.md](PROTOCOL-V3.md): transport,
envelope, state messages, errors, actions and the v1 to v4 areas are as there. A service that speaks 5 also
answers 1 to 4 unchanged; `PROTOCOL.md`, `PROTOCOL-V2.md`, `PROTOCOL-V3.md`, `PROTOCOL-V4.md` and
`proto/fixtures/v1/` to `v4/` do not change a byte. This file freezes when the author freezes it.

Added by v5 (F8, antivirus): areas `scans` and `quarantine`; requests `scan` and `scan_stop`; actions
`quarantine_restore`, `quarantine_move`, `scan_allow_revoke`, `scan_path_add`, `scan_path_remove`; reason `busy`;
effect targets `quarantine`, `scan_allow`, `scan_path`; `overview.antivirus`; `unwatched` and `dropped` on the engine item.

## 1. Negotiation

- A client sends `"version":5` on every request. `hello.supported_versions` of `calisto-session` is `[1,2,3,4,5]`.
  `calistod` is unchanged (`[3]`).
- A peer at 1 to 4 never sees a v5 addition: its `hello` lists no v5 area and no v5 action kind; `get` or
  `subscribe` on `scans` or `quarantine`, `scan`, `scan_stop` and the five v5 kinds are `invalid_request`. Its
  `overview` has no `antivirus` field. One exception, as with v4's kinds before it: the `journal` area is not
  filtered, so a v2 to v4 peer can see a record whose `summary` kind is a v5 kind (an automatic quarantine writes
  one) and an `undo` of it returns `quarantine` effects. Clients ignore unknown kinds and effects.

| Addition | Shape |
|---|---|
| Area `scans` | The engine item and the scan history (section 2) |
| Area `quarantine` | Quarantined files and exemptions (section 3) |
| Requests | `scan`, `scan_stop` (section 4) |
| Actions | `quarantine_restore`, `quarantine_move`, `scan_allow_revoke`, `scan_path_add`, `scan_path_remove` (section 5) |
| `result` | Reason `busy`; effect targets `quarantine`, `scan_allow`, `scan_path` (section 5) |
| `overview` | `antivirus`: `{"state":"idle","quarantined":n,"old":bool,"late":bool}`, `null` when not ready |

`hello` at v5 lists the areas and action kinds of v4 (`aur_pending`, `aur_approve`, `aur_reject`) and the two areas and five kinds above.

## 2. Area `scans`

Two item shapes. Key `engine` is the single engine item; keys `s-NNNNNN` are history entries, the newest 64.

```json
{"key":"engine","state":"idle","clamav":"1.4.3",
 "signatures":{"built":"2026-12-24T06:26:00Z","fetched":"2026-12-24T18:01:12Z","count":3643000,"daily":28221},
 "old":false,
 "watched":[{"path":"/home/u/Downloads","kind":"default","exists":true,"files":412}],
 "job":{"kind":"quick","done":120,"total":812,"current":"/home/u/.local/bin/tool","paused":false},
 "daily":{"last":"2026-12-24T22:10:03Z","late":false}}
{"key":"s-000412","at":"2026-12-24T22:10:03Z","kind":"daily","scope":"watched","files":3620,"found":1,
 "allowed":0,"errors":0,"seconds":214,"stopped":false}
```

- `state`: `idle`, `running`, `unavailable`, `missing` (`clamd` or signatures not installed) or `off`.
- `reason` (optional, absent when none): with `unavailable`, the last stderr line of `clamd`, at most 512 bytes.
- `clamav`: engine version, `null` when unknown. `signatures.built`, `fetched` and `daily` are `null` when no
  database is present; `count` is then 0. `old`: signatures older than the configured days.
- `watched[].kind`: `default` or `added`. `files` counts regular files under the folder; `exists` false means the
  folder is not there (files 0).
- `job` is `null` when idle. `job.kind`: `arrival`, `daily`, `quick` or `path`. `total` is `null` while files are
  still being counted; `current` is `null` between files.
- `daily.late`: no complete pass for the configured days.
- `unwatched`: folders left without a watch past the 8192-watch cap; the daily pass still covers them. Absent when 0.
- `dropped`: arrivals dropped from a full queue since the service started; the daily pass still covers them.
  Absent when 0.
- History `kind`: as `job.kind`. `scope` is a path or a word (`watched`, `quick`). `stopped`: a person or a
  condition ended the job; what was scanned counts.

## 3. Area `quarantine`

```json
{"key":"q-000007","name":"invoice.exe","from":"/home/u/Downloads/invoice.exe","size":183296,
 "sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
 "signature":"Win.Trojan.Agent-123","how":"arrival","at":"2026-12-24T20:15:00Z","state":"quarantined"}
{"key":"allow:<sha256>:Win.Trojan.Agent-123","name":"tool.exe","from":"/home/u/src/tools/tool.exe","at":"2026-12-23T18:00:00Z"}
```

- `how`: `arrival`, `daily`, `quick` or `path`.
- `state`: `quarantined`; `held` (detected in a running program's file, not moved; `quarantine_move` moves it);
  `gone` (`data` was removed by hand, or a held file is no longer where it was detected).
- `reason` (optional, absent when none): a short English diagnostic: why a detection was not moved, or, on a
  `quarantined` item, a fact about the move (other hard links still name the file).
- Items `allow:<sha256>:<signature>` are the exemptions: a detection with that hash and signature is recorded
  as allowed and not moved.

## 4. Requests

```json
{"version":5,"request":{"type":"scan","what":"quick"}}
{"version":5,"request":{"type":"scan","what":"path","path":"/home/u/Downloads/archive.zip"}}
{"version":5,"request":{"type":"scan_stop"}}
```

- `scan` answers `result`: `applied` (queued) or `refused` with `busy` (a job runs or is queued), `disabled` or
  `invalid_target`.
- `what` is `quick`, `daily` or `path`. `path` is required with `path` and refused with the others; it is 1 to
  4096 bytes with no NUL. Any other combination is `invalid_request`.
- `scan_stop` stops the running job; it answers `result` `applied` (also when none runs) and has no fields.
- Both are `invalid_request` below v5.

## 5. Actions and results

| `kind` | Fields | Effect |
|---|---|---|
| `quarantine_restore` | `id`: `q-NNNNNN`; `allow`: bool | Moves the file back; with `allow`, adds the exemption in the same record |
| `quarantine_move` | `id`: `q-NNNNNN` of a `held` item | Moves the file into quarantine |
| `scan_allow_revoke` | `sha256`: 64 lowercase hex; `signature`: 1 to 512 bytes | Removes the exemption |
| `scan_path_add` | `path`: 1 to 4096 bytes, no NUL | Adds a watched folder |
| `scan_path_remove` | `path`: as above | Removes an added folder |

An `id` that is not `q-` and six digits, or any bound broken, is `invalid_request`. The service checks the rest
(`invalid_target`, `changed_since`, `disabled`). Each action is journalled and undoable.

`result.reason` gains `busy`. `effects` gain three targets; `before` and `after` are whole values, `null` = absent:

```json
{"target":"quarantine","id":"q-000007","from":"<quarantine>/q-000007/data","to":"/home/u/Downloads/invoice (devuelto).exe"}
{"target":"scan_allow","sha256":"…","signature":"…","before":null,"after":{"name":"…","from":"…","at":"…"}}
{"target":"scan_path","path":"/home/u/src/tools","before":false,"after":true}
```

## 6. Fixtures

`proto/fixtures/v5/` holds `hello`, `scans`, `quarantine`, `scan`, `act`, `overview` and `errors`, one JSON
message or request per line, in the same format as earlier fixtures. Tests parse every line and serialise it
back to the same value.
