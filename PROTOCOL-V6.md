# Calisto local protocol v6

**Status: draft.** Version 6 extends [PROTOCOL-V5.md](PROTOCOL-V5.md) and repeats none of it: transport,
envelope, state messages, errors, actions and the v1 to v5 areas are as there. A service that speaks 6 also
answers 1 to 5 unchanged; `calisto-session` lists `[1,2,3,4,5,6]`, `calistod` lists `[6]` and speaks no earlier
version, so it is installed together with `calisto-session`. The earlier documents
and `proto/fixtures/v1` to `v5` do not change a byte. This file freezes when the author freezes it.

## 1. Negotiation

A client sends `"version":6` on every request below. A peer at 1 to 5 never sees a v6 addition: its `hello` lists
no `net_rules`, and `get`/`subscribe` on it, every net request, and the fields `blocked`, `cut`, `blockable` and
`why` are absent or `invalid_request`.

| Addition | Shape |
|---|---|
| Area `net_rules` (`calistod`; relayed by `calisto-session`, which adds `name` and `hits_today`) | Section 2 |
| `hello` of `calistod` | `mode` adds `enforce`, said while rules apply (paused, it is `observe`); area `net_rules` may be `unavailable` (`reason` `no CAP_NET_ADMIN`) or `ready` with `detail` `paused` or `bad_file` |
| `hello` of `calisto-session` | area `net_rules` carries the same `detail`, read from `calistod`'s `hello`. No item carries it: it changes only when `calistod` starts and when the `pending` item comes or goes, so a client of `calistod` asks `hello` again at those moments. The session updates the detail before it sends the items of that change |
| Requests | `net_rule_add`, `net_rule_remove`, `net_keep`, `net_revert`, `net_resume` (section 3) |
| Reply | `net_result` |
| Error | `refused` with `reason`; `busy`, `unauthorized`, `unavailable` as before |
| `destinations` items | optional `blocked` |
| `connections` items | optional `cut`, `blockable`, `why` |

## 2. The `net_rules` area

Times are RFC 3339 UTC, as in v3.

```json
{"key":"n3","id":"n3","app":"desktop:firefox","dest":{"name":"www.youtube.com","subdomains":true},"state":"pending","since":"2026-12-25T10:15:00Z","hits":0,"addresses":3,"cgroups":2,"hits_today":0,"name":"Firefox"}
{"key":"pending","change_rule":"n3","deadline":"2026-12-25T10:16:00Z"}
{"key":"reverted:0123456789abcdef0123456789abcdef","rule":"n2","app":"unit:system:foo.service","dest":{"addr":"10.0.0.0/8"},"why":"timeout","at":"2026-12-25T10:00:00Z","name":"foo.service"}
```

- **Rule item**: key = `id` = `n<k>`. `app` is an identity key (`flatpak:<id>`, `desktop:<id>`, `profile:<id>`,
  `unit:system:<unit>`, `unit:user:<unit>`). `dest` is `null` (the whole network), `{"name":..,"subdomains":bool}`
  or `{"addr":".."}` (address or CIDR). `state` is `kept` or `pending`. `since` is when the rule was made. `hits`
  is the rule's counter, `addresses` the addresses in its sets now, `cgroups` the cgroups it covers.
  `calisto-session` alone adds `hits_today` (`hits` minus its value at the session's first sighting after local
  midnight; a counter below that baseline restarts it at 0; memory only, so a session that starts mid-day
  undercounts that day) and `name` (display name of the application).
- **`pending`**: present only while a change window runs; `change_rule` is the rule it concerns, or `resume`
  for the window of a `net_resume` (every kept rule applies again; it ends in the pause unless kept), `deadline`
  the absolute end, fixed when the window opens. The change id is not here: only the connection that asked gets it.
- **`reverted:<change hex>`** (`calisto-session` only): the last 16 changes that ended without a keep. `why` is
  `timeout` (the deadline passed, or `calistod` stopped) or `reverted` (the session relayed a `net_revert` or
  `net_rule_remove` for it). `at` is when the session saw it end; `name` the display name. When the session never
  relayed the change the key is `reverted:<rule>-<unix seconds>`. A window ends while the session cannot reach
  `calistod` is told after reconnecting, from what the session knew before.

## 3. Requests

Sent on the session socket (relayed to `calistod`'s socket, which decides and asks polkit) or directly to
`calistod`.

```json
{"version":6,"request":{"type":"net_rule_add","app":"desktop:firefox","dest":null}}
{"version":6,"request":{"type":"net_rule_add","app":"desktop:firefox","dest":{"name":"www.youtube.com","subdomains":true}}}
{"version":6,"request":{"type":"net_rule_add","app":"unit:system:foo.service","dest":{"addr":"10.0.0.0/8"}}}
{"version":6,"request":{"type":"net_rule_remove","id":"n3"}}
{"version":6,"request":{"type":"net_keep","change":"0123456789abcdef0123456789abcdef"}}
{"version":6,"request":{"type":"net_revert","change":"0123456789abcdef0123456789abcdef"}}
{"version":6,"request":{"type":"net_resume"}}
```

| `type` | Fields | Reply |
|---|---|---|
| `net_rule_add` | `app` (1 to 512 UTF-16 units, no control characters); `dest` `null`, `{"name"(1..253 bytes),"subdomains"}` or `{"addr"(1..64 bytes)}` | `{"type":"net_result","change":"<32 hex>","rule":"n<k>"}`: the rule is enforced and `pending` |
| `net_rule_remove` | `id` `n<digits>` | `{"type":"net_result"}`; acts at once, no window |
| `net_keep` | `change`: 32 hex digits | `{"type":"net_result"}` |
| `net_revert` | `change` | `{"type":"net_result"}` |
| `net_resume` | none | `{"type":"net_result","change":"<32 hex>"}` |

Unknown fields, wrong types, bad ids and out-of-bound strings are `invalid_request`; below version 6 every net
request is `invalid_request`.

### Errors

```json
{"version":6,"message":{"type":"error","code":"refused","message":"...","reason":"protected"}}
```

`refused` carries `reason`, one of `protected`, `self`, `unblockable_kind`, `never_destination`, `bad_name`,
`limit`, `duplicate` (the strings of `Refusal::code` in `calisto-core`). `busy`: a window is open (one change at
a time). `unauthorized`: polkit refused, there is no agent, or (session) the connection did not make that
change. `unavailable` with message `calistod is not running`: the session cannot reach `calistod`.

### The session's relay

- A connection of the session socket that sends a net request stays open for further net requests (90 s idle
  limit); any other request on it is `invalid_request`. The session records each `change` id it returns for the
  connection that asked, for 120 s, at most 16. `net_keep` and `net_revert` for a change are forwarded only
  from that connection, or from the action of the unconfirmed-block notice; otherwise `unauthorized`.
- Before forwarding `net_rule_add` the session refuses `exe:` and `unknown` keys (`unblockable_kind`), and a
  rule for the requester's own application (`self`, from the peer's pid). `calistod` checks everything again.

## 4. `destinations` and `connections`

- `destinations` item: optional `"blocked":"n2"`, the id of a kept or pending rule of the application whose name
  or address matches the destination.
- `connections` item: optional `"cut":"n1"` (a kept or pending whole-network rule of the application);
  `"blockable":false` with `"why":"protected"` (a unit of the protected list, DESIGN section 8 and B4) or
  `"why":"exe"` (an application known only by its executable). `blockable` and `why` are absent when blockable.

## 5. Fixtures

`proto/fixtures/v6/` holds `hello`, `requests` (requests and `net_result` replies), `errors`, `net_rules`,
`destinations` and `connections`, one JSON message or request per line. Tests parse every line and serialise it
back to the same value.
