# Calisto local protocol v1

**Status: draft.** Version 1 is read-only and freezes when phase F1 exits.
After that this file never changes a byte of meaning; a later version gets its
own document (`PROTOCOL-V2.md`) and extends this one. Section 10 sketches what
later versions add and binds nobody.

Calisto's services stay authoritative for what they report. A client renders
state and sends requests; it holds no policy.

## 1. Transport

Two Unix stream sockets carry the same protocol.

| Socket | Served by | Path | Mode |
|---|---|---|---|
| Session | `calisto-session` | `$CALISTO_SOCKET` when set, otherwise `$XDG_RUNTIME_DIR/calisto.sock` | `0600` |
| System | `calistod` | `/run/calisto/calistod.sock` | `0666`, every request authorised |

- A service refuses to replace a regular file or a socket that still accepts
  connections.
- A client sends one newline-terminated JSON request per connection, at most
  64 KiB. `subscribe` keeps its connection open; every other request receives
  one message and the service closes.
- A service sends newline-terminated JSON messages of at most 1 MiB each.
- All text is UTF-8. A free-text field holds at most 512 UTF-16 code units; a
  service cuts longer text at a character boundary.
- Times are RFC 3339 strings in UTC.

`calisto-session` serves every v1 area. It relays the areas `calistod` owns,
so a client needs the session socket only. The system socket exists for
clients that run without a session service and, from the version that adds
them, for requests that change network rules.

**Authorisation on the system socket.** `calistod` takes the peer's uid and
pidfd from the socket and asks polkit for `org.calisto.read`. Without it the
request receives `unauthorized`. The session socket authorises by its file
mode.

## 2. Envelope

```json
{"version":1,"request":{"type":"..."}}
{"version":1,"message":{"type":"..."}}
```

Every request and message carries `version`. A service answers at the
version of the request. An unsupported version receives, at version 1:

```json
{"version":1,"message":{"type":"error","code":"incompatible_version","message":"unsupported Calisto protocol version 7; supported version is 1","supported_versions":[1]}}
```

A request with an unknown field or an unknown `type` receives
`invalid_request`. Clients ignore unknown fields in messages, so a later
version can add one where its document says so.

## 3. Requests

```json
{"version":1,"request":{"type":"hello"}}
{"version":1,"request":{"type":"get","area":"sensors"}}
{"version":1,"request":{"type":"subscribe","areas":["sensors","listeners"]}}
```

- `hello` describes the service.
- `get` returns one snapshot of one area.
- `subscribe` takes one to eight distinct areas. For each, the service sends
  a snapshot and then that area's changes, until the client closes.

## 4. Hello

```json
{"version":1,"message":{"type":"hello","service":"calisto-session","calisto_version":"0.1.0",
  "supported_versions":[1],"mode":"observe",
  "areas":{
    "overview":{"state":"ready"},
    "sensors":{"state":"ready"},
    "vulnerabilities":{"state":"unavailable","reason":"advisory list not fetched"},
    "listeners":{"state":"ready","detail":"own_only"}}}}
```

`mode` is `observe` (reports, changes nothing) or `disabled` (the kill switch
is set; every area is `disabled`). Later versions add modes.

An area's `state`:

| State | Meaning |
|---|---|
| `ready` | Snapshots and changes are served |
| `starting` | The first snapshot is being built; `get` waits up to two seconds, then answers `unavailable` |
| `unavailable` | A tool, a bus or `calistod` is missing; `reason` says which |
| `disabled` | Switched off in the configuration or by the kill switch |

Clients decide by `state` and never parse `reason`.

## 5. State messages

```json
{"version":1,"message":{"type":"snapshot","area":"sensors","revision":12,"truncated":false,"items":[
  {"key":"pw:83","kind":"microphone","app":{"kind":"flatpak","id":"com.example.Chat","name":"Chat"},"pid":4211,"since":"2026-12-24T10:02:11Z","via":"pipewire"}]}}

{"version":1,"message":{"type":"changes","area":"sensors","revision":13,"changes":[
  {"type":"remove","key":"pw:83"}]}}
```

- Every item has a `key`, a string unique inside its area and stable while
  the thing it names exists.
- A change is `{"type":"upsert","key":…,"item":{…}}` or
  `{"type":"remove","key":…}`. Applying a message's changes in array order to
  the previous revision yields the new state. Areas are sets: the protocol
  carries no order, and a client sorts as it likes.
- Each area has its own `revision`, monotonic for the life of the service. It
  advances on a material change or a fresh resynchronisation.
- A snapshot holds at most 2048 items and fits the message bound. When the
  service had to cut, `truncated` is `true`.
- A list inside an item holds at most 32 entries; a sibling field
  `<name>_more` gives the number left out when it is above zero.

When an area's source is lost, subscribers stay connected and receive:

```json
{"version":1,"message":{"type":"unavailable","area":"sensors","revision":13,"reason":"PipeWire connection lost"}}
```

No change follows `unavailable`. The next message for that area is a fresh
snapshot.

**Ordering.** Snapshot publication, subscription registration and change
broadcast for an area run through one queue. A subscriber sees the state
before a concurrent update followed by that update, or the state after it,
and cannot miss an update between its snapshot and its first change.

## 6. Application identity

Every area names an application with the same object:

```json
{"kind":"flatpak","id":"com.example.Chat","name":"Chat","exe":"/app/bin/chat","unit":"app-flatpak-com.example.Chat-4211.scope","package":null}
```

| `kind` | Resolved from | `id` |
|---|---|---|
| `flatpak` | A Flatpak application scope | The Flatpak application id |
| `profile` | A scope created by `calisto-run` | The profile id |
| `desktop` | An `app-<id>-<n>.scope` | The desktop file id |
| `unit` | The system or user unit that owns the cgroup | The unit name |
| `exe` | The executable path | The path |
| `unknown` | Nothing above | Empty |

`name` is for display. `exe`, `unit` and `package` are optional and `null`
when unknown. `kind` tells a client how much to trust the attribution: `exe`
cannot tell apart two applications that share an interpreter.

## 7. Areas of version 1

### `overview`

One item with key `overview`:

```json
{"key":"overview","vulnerabilities":{"total":3,"fixable":2,"data_as_of":"2026-12-23T00:00:00Z"},
 "sensors":{"camera":0,"microphone":1,"screen":0},"listeners":{"any":2,"lan":0,"loopback":14},
 "permissions":{"broad":12,"orphan":7},"drift":{"last_day":4},"services":{"system_at_boot":12,"user_at_boot":4},
 "reviews":{"never":2}}
```

A count is `null` when its area is not `ready`. `listeners` counts distinct
port numbers per exposure, not sockets: a port open on IPv4, IPv6, TCP and UDP
counts once. `permissions.broad` counts
applications with at least one broad permission. `vulnerabilities.data_as_of`
is the newest `data_as_of` among the findings, or the cache's time when there
are none. `reviews.never` counts foreign packages with no AUR approval on
record.

### `vulnerabilities`

```json
{"key":"AVG-0000:examplepkg","package":"examplepkg","installed":"1.2.3-1","fixed":"1.2.4-1","severity":"high",
 "kinds":["arbitrary code execution"],"advisories":["CVE-2026-00000"],"source":"arch_tracker","data_as_of":"2026-12-23T00:00:00Z"}
```

`fixed` is `null` while no fixed version exists. `severity` is `critical`,
`high`, `medium`, `low` or `unknown`. `source` is `arch_tracker`, `aur`
(flagged out of date or orphaned) or `flatpak` (end-of-life runtime).

### `services`

```json
{"key":"system:sshd.service","unit":"sshd.service","scope":"system","description":"OpenSSH Daemon","package":"openssh",
 "enabled":"enabled","active":"active","at_boot":true,"required_by":["multi-user.target"],"listens":["tcp:22"],"protected":false}
```

`scope` is `system` or `user`. `enabled` and `active` carry systemd's own
words. `at_boot` says whether the unit starts without a person asking, by
any path. `protected` marks the units Calisto will never act on.

### `listeners`

```json
{"key":"tcp:0.0.0.0:27036","proto":"tcp","address":"0.0.0.0","port":27036,"exposure":"any",
 "app":{"kind":"flatpak","id":"com.example.Games","name":"Games","exe":null,"unit":null,"package":null},"pid":15350,"attribution":"full"}
```

`exposure` is `loopback`, `lan` (bound to a private address) or `any`.
`attribution` is `full` or `own_only`; with `own_only` the service could
resolve only the user's own processes, and `app` and `pid` are `null` for the
rest. `calisto-session` alone reports `own_only`; with `calistod` running it
relays `full`.

### `sensors`

`kind` is `camera`, `microphone` or `screen`. `via` is `pipewire`, `v4l2` or
`portal`. `since` is the time the use started, or the time Calisto first saw
it. The example is in section 5.

### `permissions`

```json
{"key":"flatpak:com.example.Chat:devices","app":{"kind":"flatpak","id":"com.example.Chat","name":"Chat","exe":null,"unit":null,"package":null},
 "source":"flatpak","permission":"devices","value":["all"],"set_by":"app","broad":true,"installed":true}
```

`source` is `flatpak` (static permissions and overrides) or `portal` (the
permission store; tables `devices`, `location`, `notifications`,
`background` and `screencast`). `set_by` is `app` (the application's own metadata),
`user` (an override or a grant) or `global` (the global override).
`installed` is `false` for an override or a grant whose application is gone.
`broad` marks the grants DESIGN.md section 6.4 lists.

### `drift`

```json
{"key":"unit_enabled:system:example.service","kind":"unit_enabled","subject":"example.service","detail":"enabled, starts at boot","first_seen":"2026-12-24T09:15:00Z"}
```

One item per change to the machine's standing state since Calisto first
recorded it. `kind` is `unit_added`, `unit_enabled`, `listener_added`,
`autostart_added`, `foreign_package_added`, `setuid_added` or
`permission_granted`. Items older than 30 days leave the area.

### `reviews`

Added in F2 while version 1 is a draft.

```json
{"key":"example-bin","pkgbase":"example-bin","installed":"2.4.1-1","approved":"2.4.1-1","approved_at":"2026-12-03T10:00:00Z",
 "state":"approved","accepted":["network_after_fetch"],"network_in_build":true,"payload":["systemd_unit","setuid"]}
```

One item per package base of a foreign package (`pacman -Qm`), with the AUR
approval `calisto aur gate` recorded for it. `state` is `approved`, `stale`
(the installed version is not the approved one) or `never` (no approval on
record); `approved` and `approved_at` are `null` with `never`. `accepted`
lists the rule ids the person accepted, `payload` the privileged payload
kinds (`setuid`, `systemd_unit`, `pacman_hook`, `udev_rule`, `polkit`,
`sudoers`, `pam`, `dbus_system_service`, `kernel_module`, `dkms`,
`etc_file`, `install_scriptlet`). `network_in_build` is `true` when the
build stage of that package keeps the network.

## 8. Errors

```json
{"version":1,"message":{"type":"error","code":"unknown_area","message":"no area named sensor"}}
```

| Code | When |
|---|---|
| `incompatible_version` | Unsupported `version`; carries `supported_versions` |
| `invalid_request` | Malformed JSON, an unknown field or type, a bound exceeded |
| `unknown_area` | The area does not exist at this version |
| `unavailable` | The area is not `ready` |
| `unauthorized` | polkit refused the peer (system socket only) |
| `busy` | The peer's uid holds too many connections |

Clients act on `code` and never parse `message`.

## 9. Fixtures

`proto/fixtures/v1/` holds one file of example lines per request and area.
The services' tests produce them and every client's tests read them. A
client written outside this repository copies the directory at the commit it
targets.

## 10. Later versions (not binding)

Each phase that changes the wire adds one version. The services accept every
version they ever supported, and a client downgrades when a service does not
speak its newest. `calistod` is the exception: it speaks only the version of
its release and is installed together with `calisto-session`.

| Phase | Adds |
|---|---|
| F2 | Area `reviews`, added to version 1 while it is a draft (section 7) |
| F3 | Actions: `act` with `dry_run`, `undo`, area `journal`. First action kinds: edit and reset a Flatpak override, set or delete a portal permission, acknowledge a drift item |
| F4 | Version 3 ([PROTOCOL-V3.md](PROTOCOL-V3.md)): areas `connections` and `destinations`, an `app` filter on `get` and `subscribe`, actions `connection_notify` and `destination_ack`, `listeners` with `full` attribution while `calistod` answers |
| F6 | Version 5 ([PROTOCOL-V5.md](PROTOCOL-V5.md)): actions `unit_disable`, `unit_mask`, `unit_stop` with the dependent units in the dry run, reason `protected`, `services` items with `protected_by` and `triggered_by` |
| F7 | Version 6 ([PROTOCOL-V6.md](PROTOCOL-V6.md)): area `net_rules`, requests `net_rule_add`, `net_rule_remove`, `net_keep`, `net_revert`, `net_resume`, reply `net_result`, error `refused` with a reason; mode `enforce` |
| F8 | Version 7 ([PROTOCOL-V7.md](PROTOCOL-V7.md)): areas `scans` and `quarantine`, requests `scan` and `scan_stop`, actions `quarantine_restore`, `quarantine_move`, `scan_allow_revoke`, `scan_path_add`, `scan_path_remove`, `overview.antivirus` |
| F5-A | Version 8 ([PROTOCOL-V8.md](PROTOCOL-V8.md)): areas `profiles` and `profile_candidates`; actions to create, edit and remove a profile and to set the panic flag |
| F5-B | Version 9 ([PROTOCOL-V9.md](PROTOCOL-V9.md)): area `appimages`; requests `appimage_inspect` and `appimage_check`; actions to install, update, roll back, remove, review a key, cancel and dismiss |
| F5-C | Version 10 ([PROTOCOL-V10.md](PROTOCOL-V10.md)): request `handed` and action `handed_withdraw`: the files the document portal handed to a profile's application |
| F5-C | Version 11 ([PROTOCOL-V11.md](PROTOCOL-V11.md)): `x11` in a profile's values and in `profile_set`, `overview.profiles.x11_ready` |

An action's result will carry one status, in the vocabulary Celestina and
Melibea already use: `applied`, `already`, `refused` (Calisto did not try),
`denied` (the person or polkit said no), `no_agent` (no authentication agent
answered) and `failed`, plus an `undo_id` when something changed.
