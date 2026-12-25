# Calisto local protocol v3

**Status: draft.** Version 3 extends [PROTOCOL-V2.md](PROTOCOL-V2.md) and repeats none of it: transport,
envelope, state messages, errors, actions and the v1 and v2 areas are as there. A service that speaks 3 also
answers 1 and 2 unchanged (`calistod` speaks 3 only); `PROTOCOL.md`, `PROTOCOL-V2.md`, `proto/fixtures/v1/` and
`proto/fixtures/v2/` do not change a byte. This file freezes when the author freezes it.

## 1. Negotiation

- A client sends `"version":3` on every request. `hello.supported_versions` of `calisto-session` is `[1,2,3]`;
  of `calistod`, `[3]`. A service answers each request at the version the request used.
- A peer at 1 or 2 never sees a v3 addition: its `hello` lists no v3 area and no v3 action kind, and
  `get` or `subscribe` on `connections` or `destinations`, the `app` field, `connection_notify` and
  `destination_ack` are `invalid_request`. Its `overview` has no `connections` field.

| Addition | Shape |
|---|---|
| Area `connections` (`calisto-session` only) | One item per application with a destination in memory (section 3) |
| Area `destinations` (both services) | One item per application and destination (section 3) |
| `get` and `subscribe` | Optional `"app":"<key of a connections item>"`, valid only with the single area `destinations`: only that application's items are sent |
| `listeners` at v3 | `attribution` is `full` when `calistod` answers; the item is unchanged |
| `hello` of `calistod` | `service:"calistod"`, `mode`: `observe` or `disabled`, areas `destinations` and `listeners` |
| Actions (`calisto-session`) | `connection_notify`, `destination_ack` |
| `overview` | `connections`: `{"apps":n,"destinations":n,"new":n,"learning":bool}`, `null` when not ready |

## 2. Hello

```json
{"version":3,"message":{"type":"hello","service":"calistod","calisto_version":"0.4.0","supported_versions":[3],
 "mode":"observe","areas":{"destinations":{"state":"ready","detail":{"dropped":0,"programs":["tcp_connect","tcp_close"]}},
 "listeners":{"state":"ready"}}}}
```

- `destinations.detail` of `calistod` is an object: `dropped` (events the kernel side lost since start) and
  `programs` (the kernel programs that loaded). Any other `detail` is a word, as at v1.
- `calistod` modes: `observe` (collecting) and `disabled` (the kill switch is set). Areas are `starting`,
  `ready`, `unavailable` or `disabled`, as in v1.
- While `calistod` is down, `calisto-session` lists `connections` and `destinations` as `unavailable` with
  `reason`: `calistod is not running`, `calistod refused this session`, or the reason `calistod` gave.
- `calisto-session` lists `connection_notify` and `destination_ack` in `actions` at v3 only.

## 3. Areas

### `connections`

One item per application; key = `<kind>:<id>`, with `user:` or `system:` before a unit name.

```json
{"key":"flatpak:one.ablaze.floorp","app":{"kind":"flatpak","id":"one.ablaze.floorp","name":"Floorp","exe":"/app/lib/floorp/floorp","unit":"app-flatpak-one.ablaze.floorp-4074508135.scope","package":null},
 "destinations":53,"new":0,"loopback":4,"last_seen":"2026-12-25T01:32:46Z",
 "notify":true,"notify_default":false,"learning_until":"2026-12-31T01:24:00Z",
 "programs":[{"exe":"/app/lib/floorp/floorp","package":null,"exact":true}]}
```

- `notify` is the effective switch; `notify_default` is what it would be without the person's choice.
- `learning_until` is `null` once the learning period ended.
- `programs` lists the executables seen in that cgroup, at most 32; `programs_more` (absent when 0) counts the rest.
  `exact` says the path is the executable's own and not a guess.

### `destinations`

One item per application and destination; key = `<app key>|<name or address>:<port>/<proto>`.

```json
{"key":"flatpak:one.ablaze.floorp|www.youtube.com:443/tcp","app":"flatpak:one.ablaze.floorp",
 "name":"www.youtube.com","addresses":["142.250.1.93","2607:f8b0::200e"],"addresses_more":1,
 "port":443,"proto":"tcp","reach":"internet","count":51,
 "first_seen":"2026-12-25T01:25:11Z","last_seen":"2026-12-25T01:32:46Z","new":false}
```

- `reach` is `internet`, `lan` (private or link-local) or `multicast`. Loopback has no item.
- `name` is `null` when no answer of the resolver held the address.
- `addresses` holds at most 8 entries; `addresses_more` (absent when 0) counts the rest.
- `proto` is `tcp` or `udp`.
- `new` is always `false` from `calistod`; `calisto-session` sets it.
- `calistod` alone adds three optional fields: `unit` (the application's scope or service name), `exe` (the executable
  of the application's newest connection) and `exe_exact` (absent when true; false when `exe` was walked from
  dentry names). `calisto-session` reads them to build `connections` and does not forward them.
- Without `app` a snapshot keeps the 2048 most recently seen and sets `truncated`.

### `overview`

```json
{"key":"overview", "...":"v1 and v2 fields", "connections":{"apps":12,"destinations":341,"new":3,"learning":false}}
```

`connections` exists at v3 only and is `null` while the areas it counts are not ready.

## 4. Requests

```json
{"version":3,"request":{"type":"get","area":"destinations","app":"flatpak:one.ablaze.floorp"}}
{"version":3,"request":{"type":"subscribe","areas":["destinations"],"app":"flatpak:one.ablaze.floorp"}}
```

`app` with any other area, with two or more areas, or at version 1 or 2 is `invalid_request`.

| `kind` | Fields | Effect |
|---|---|---|
| `connection_notify` | `app`: a `connections` key; `on`: `true`, `false` or `null` (clear the person's choice) | Sets the person's notice switch for that application |
| `destination_ack` | `app`; `keys`: 1 to 64 destination keys, or `null` for every new destination of `app` | The destinations stop being `new` and join the known set |

`destination_ack` with an empty `keys` list or more than 64 keys is `invalid_request`. At version 2 both kinds
are `invalid_request`.

## 5. Fixtures

`proto/fixtures/v3/` holds `hello`, `connections`, `destinations`, `listeners`, `act`, `overview` and `errors`,
one JSON message or request per line, in the same format as the v1 and v2 fixtures. Tests parse every line and
serialise it back to the same value.
