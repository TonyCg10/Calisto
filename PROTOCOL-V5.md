# Calisto local protocol v5

**Status: draft.** Version 5 extends [PROTOCOL-V4.md](PROTOCOL-V4.md) and repeats none of it: transport,
envelope, errors, areas, the `aur_pending` area and earlier actions are as there. A service that speaks 5 also answers 1 to 4
unchanged; `PROTOCOL-V2.md` to `PROTOCOL-V4.md` and `proto/fixtures/v1` to `v4` do not change a
byte, and `PROTOCOL.md` changes only in its roadmap row F6, which points here. The number is 5 because the AUR
window approval of Calisto 0.4.1 took version 4 first. This file freezes when the author freezes it.

## 1. Negotiation

- A client sends `"version":5`. `hello.supported_versions` of `calisto-session` is `[1,2,3,4,5]`.
- A peer at 1 to 4 never sees a v5 addition: its `hello` lists no unit action, its `services` items have no
  `protected_by*` or `triggered_by*` field, its `journal` summaries no `unit`, and a `unit_*` action from it is
  `invalid_request`.

| Addition | Shape |
|---|---|
| `hello.actions` | `unit_disable`, `unit_mask`, `unit_stop` |
| `services` item | `protected_by`, `protected_by_more`, `triggered_by`, `triggered_by_more` (section 3) |
| `result` | reason `protected`; field `protected_by`; warnings `stopping`, `install_differs`; effect `unit` (section 4) |
| `journal` summary | `unit` (section 5) |

## 2. Actions

```json
{"kind":"unit_disable","scope":"system","unit":"avahi-daemon.service"}
```

| `kind` | Fields | Effect |
|---|---|---|
| `unit_disable` | `scope`, `unit` | Removes the unit's enablement links |
| `unit_mask` | `scope`, `unit` | Masks the unit |
| `unit_stop` | `scope`, `unit` | Stops the unit if it is active |

- `scope` is `system` or `user`.
- `unit` is at most 256 bytes of `[A-Za-z0-9:_.\@-]` (the backslash is allowed for escaped names), ends in
  `.service`, `.socket` or `.timer`, holds no `/` and is not a template (`@.`). Anything else is
  `invalid_request`, at decoding, before the service sees it.
- There is no "now" flag: stopping a unit as well is one more action in the same `act`, so one batch is one
  journal record and one `undo_id`.

## 3. `services` items

At v5 only, in addition to the v1 fields:

```json
{"protected":false,"protected_by":[],"triggered_by":["avahi-daemon.socket"],"triggered_by_more":1}
```

- `protected_by` lists the units the protected rule reaches through this one (`[]` when none), at most 32;
  `triggered_by` lists the sockets, timers and paths that start it, at most 32.
  `protected_by_more` and `triggered_by_more` count the rest and are absent when 0.
- `protected` keeps its v1 meaning: the unit is itself on the protected list.

## 4. Results

```json
{"target":"unit","scope":"system","unit":"avahi-daemon.service","ops":["disable","stop"],
 "before":{"enabled":"enabled","active":"active"},"after":{"enabled":"disabled","active":"inactive"},
 "stops_with":["avahi-daemon.socket"],"cannot_start":[],"wanted_by":["multi-user.target"],
 "triggered_by":["avahi-daemon.socket"]}
```

- One `unit` effect per unit that changes, in the dry run and in the applied result. `ops` (`disable`, `mask`,
  `stop`) lists what the batch does to that unit in execution order.
- `stops_with`, `cannot_start`, `wanted_by` and `triggered_by` hold units outside the batch, at most 32 each;
  `stops_with_more`, `cannot_start_more`, `wanted_by_more` and `triggered_by_more` count the rest and are
  absent when 0.
- `reason: "protected"` (status `refused`) comes with `protected_by`: the protected entries the rule reaches
  (absent otherwise).
- Warning `stopping`: the batch stops a running unit. Warning `install_differs`: an undo re-enabled a unit with
  links different from those removed.

## 5. `journal` items

A summary of a unit kind carries `unit` as `<scope>:<unit>`; other kinds have no `unit`.

```json
{"kind":"unit_disable","unit":"system:avahi-daemon.service"}
```

## 6. Fixtures

`proto/fixtures/v5/` holds `hello`, `services`, `act`, `result`, `journal` and `errors`, in the format of the
earlier fixtures. Tests parse every line and serialise it back to the same value.
