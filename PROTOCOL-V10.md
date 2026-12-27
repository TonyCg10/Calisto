# Calisto local protocol v10

**Status: draft.** Version 10 extends [PROTOCOL-V9.md](PROTOCOL-V9.md) and repeats none of it: transport,
envelope, state messages, errors, actions and the v1 to v9 areas are as there. `calisto-session` speaks 1 to 10;
`calistod` is unchanged (`[6]`). The earlier documents and `proto/fixtures/v1/` to `v9/` do not change a byte.
This file freezes when the author freezes it.

## 1. Negotiation

- A client sends `"version":10` on every request. `hello.supported_versions` of `calisto-session` is
  `[1,2,3,4,5,6,7,8,9,10]`. A service answers each request at the version the request used.
- A peer at 1 to 9 never sees a v10 addition: its `hello` lists no v10 action kind, the request `handed` and the
  action `handed_withdraw` are `invalid_request`, and its `journal` shows no `handed_withdraw`.

| Addition | Shape |
|---|---|
| Request `handed` | What the document portal lets a profile's application read; changes nothing (section 3) |
| Action | `handed_withdraw` (section 4) |
| Result effect | `handed` (section 4) |

There is no new area: nothing announces a change, so a client asks again when it wants to know.

## 2. Hello

```json
{"version":10,"message":{"type":"hello","service":"calisto-session","calisto_version":"0.11.0","supported_versions":[1,2,3,4,5,6,7,8,9,10],
 "mode":"manage","areas":{"profiles":{"state":"ready"}},"actions":["handed_withdraw"]}}
```

(Other areas and kinds as at v9, elided.)

## 3. Request `handed`

```json
{"version":10,"request":{"type":"handed","name":"obsidian"}}
{"version":10,"message":{"type":"handed","items":[{"id":"Qm_7-bZ2","path":"/home/u/Notas","kind":"folder","mode":"rw","missing":false}],"more":0}}
```

`name` is a profile name (`[a-z0-9][a-z0-9-]{0,62}`). Only documents the application `org.calisto.run.<name>`
may `read` are listed.

- `id`: the portal's document id. `path`: the host path, lossy UTF-8.
- `kind`: `file` or `folder`. `mode`: `rw` when the application may `write`, else `ro`.
- `missing`: nothing is at `path` any more; `kind` is then `file`. The service looks at the paths for at most 1 s: one
  that hangs (a dead network mount), and those after it, are said to be a `file` that is there. While it hangs, so is
  every path of later listings.
- `items` are sorted by path, at most 256 and no more than fit in one message; `more` counts the rest.

The list is read in every mode, `disabled` included. An unknown profile is answered with a `result` of status
`refused` and reason `invalid_target`. A portal that is absent or has not answered the whole question within 5 s
is an `error` with code `unavailable`.

## 4. Action `handed_withdraw`

```json
{"version":10,"request":{"type":"act","dry_run":false,"actions":[{"kind":"handed_withdraw","name":"obsidian","ids":["Qm_7-bZ2"]}]}}
{"version":10,"message":{"type":"result","status":"applied","dry_run":false,"undo_id":null,"warnings":[],"effects":[{"target":"handed","profile":"obsidian","path":"/home/u/Notas","mode":"rw"}]}}
```

- `ids` is required: `null` is every document the application may `read`, listed or counted in `more`, read by the service at that moment; else 1 to
  256 ids of 1 to 64 bytes `[A-Za-z0-9_-]`. It is the only action of its batch.
- Only the profile's own documents are withdrawn: the application loses `read`, `write`, `grant-permissions` and
  `delete`, and other applications keep theirs. The document itself is not deleted. An id the application does
  not hold is skipped; when none is left the status is `already`.
- One `handed` effect per document withdrawn, as many as fit in one message. `dry_run` names them and withdraws nothing.
- `undo_id` is `null`: the journal keeps a record that cannot be undone. The person hands the file over again
  from the application.
- `failed` with reason `bus`: the portal refused or stopped answering; `effects` names only what was seen to be
  gone afterwards, and none does not say that nothing was withdrawn. `failed` with reason `io`: the journal could not be written, and nothing was withdrawn.
- A kill switch or `actions.enabled = false` refuses it with `disabled`. A portal that is absent or silent before
  anything was withdrawn is an `error` with code `unavailable`. An unknown profile is `invalid_target`.
- A file the application already holds open stays readable through that descriptor until it closes it.

## 5. Fixtures

`proto/fixtures/v10/` holds `hello`, `handed`, `act`, `result`, `journal` and `errors`, one JSON message or
request per line, in the same format as the earlier fixtures. Tests parse every line and serialise it back to the
same value.
