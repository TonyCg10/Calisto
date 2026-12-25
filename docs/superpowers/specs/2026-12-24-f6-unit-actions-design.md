# F6 design: disable, mask and stop a unit, with its dependents first and an undo

Status: approved by the author, 2026-12-25, with the designer's calls listed in section 3. Implements ROADMAP F6 and DESIGN.md sections 5, 6.5 and 8.
Preview approved by the author on 2026-12-24: `CODIGO/docs/planes/2026-12-24-calisto-f6-preview-artefactos/index.html`,
summary `CODIGO/docs/planes/2026-12-24-calisto-f6-preview-resumen.md`. The preview is the reference for Barita's
page, its copy and its states; this document does not repeat them.

## 1. Intent

From Barita's Inicio page or from `calisto`, the author disables, masks or stops a systemd unit. Before
anything changes, the author sees what depends on it. Afterwards the author can undo it, from Barita or from a
terminal, and the undo also works with Calisto's services stopped. The use is removing what starts unasked
(avahi, ModemManager, unused timers) without fear of losing the login, the network or the desktop.

- Goals: three action kinds in a new protocol version; a protected-unit rule computed from systemd's own graph;
  journal records that restore the previous enabled and active state; `calisto services disable|mask|stop`;
  actions and undo in Barita's Inicio page; descriptions for every unit in `services`.
- Non-goals: start, restart, enable or unmask of a unit Calisto did not change (Hematita keeps those); editing
  unit files or drop-ins; runtime-only masks; units other than service, socket and timer; drift acknowledgement
  (shipped in F3 as `drift_ack`; F6 removes it from the ROADMAP's "In").
- Anti-goals: any action that leaves the author without login, network, input devices, the bus, the journal or
  password prompts; any new privilege for Calisto; an undo that needs Calisto to be running.

## 2. Approaches

| | Approach | Trade-off |
|---|---|---|
| A, chosen | `calisto-session` (Barita) and the `calisto` process itself (terminal) call systemd's manager over D-Bus with `AllowInteractiveAuth`; systemd asks polkit with its own actions (`manage-unit-files`, `manage-units`, `reload-daemon`) | No Calisto privilege, the path Hematita already uses (ADR 0010 there). Two callers, one code path in `calisto-core` plus one D-Bus client |
| B | Barita calls systemd itself and only tells Calisto afterwards | The journal and the protected rule would live in a client; an action could run without its inverse recorded first |
| C | `calistod` makes the calls as root | Grows root's privilege and attack surface for something polkit already authorises; refused by AGENTS.md |

Protected-list approaches (the author chose the first): a rule over systemd's dependency graph plus named
additions, against named additions only (goes stale with every package).

## 3. Decisions taken with the author

| # | Matter | Decided |
|---|---|---|
| F6-1 | Protected list | Named list (DESIGN §8) plus a rule over the graph (section 5), plus six names: `systemd-udevd.service`, `systemd-user-sessions.service`, `getty@tty1.service`, `wpa_supplicant.service`, `iwd.service`, `polkit-agent-helper.socket` |
| F6-2 | Verbs in Barita | Buttons «Desactivar» and «Enmascarar», each with «Pararla también ahora» on by default; link «Detener hasta reiniciar»; «Abrir en Hematita» stays |
| F6-3 | What starts the unit again | Its `TriggeredBy` units (socket, timer, path) join the same change, each with its own switch, on by default; a trigger the rule refuses is shown off with its reason and the rest goes on |
| F6-4 | Where to undo | The notice right after, then the unit's card for as long as the record is applied and undoable |
| F6-5 | Static units | «Desactivar» off with the reason; mask allowed |
| F6-6 | Masked outside Calisto | No unmask offered; the card points to Hematita or `systemctl unmask` |
| F6-7 | Terminal confirmation | The plan is printed, then the author types `s`; `--yes` skips the question; `--dry-run` prints the plan only |
| F6-8 | Mark in the table | Second line «desactivada con Calisto», undo icon in the lock column |

Designer's calls, for the author to check (not discussed): one batch per change, with no `now` flag (§6); the
table of enabled states (§6); the time bounds and the read-only dry-run path (§4); peer pid on the session socket
(§5); no `sudo` route (§4); undo of a stop that came back (§7); descriptions read from the fragment file (§9);
`[protected] units` in `config.toml` (§5); `pkttyagent` in the terminal (§4).

## 4. Calls Calisto makes

All on `org.freedesktop.systemd1.Manager`, system bus for `system` units and the user's session bus for `user`
units, with the `AllowInteractiveAuth` flag on every call that changes state. User units need no polkit.

| Action | Calls | Inverse |
|---|---|---|
| `unit_disable` | `DisableUnitFilesWithFlags([unit], 0)` → changes `a(sss)` | `EnableUnitFilesWithFlags([unit], 0)` |
| `unit_mask` | `MaskUnitFiles([unit], runtime=false, force=false)` | `UnmaskUnitFiles([unit], false)` |
| `unit_stop` | `StopUnit(unit, "replace")`, then wait for its `JobRemoved` | `StartUnit(unit, "replace")` when it was active before |

- After the file calls of a batch, one `Reload()`, as `systemctl` does without `--no-reload`.
- Order in a batch: file calls, `Reload`, then stops with triggers before the units they trigger (a socket first,
  so it cannot restart the service in between). An undo runs the inverses in reverse order.
- Mask refuses when a real file holds the unit's name in `/etc/systemd/system` (systemd answers `UnitMasked` or
  `File exists`): status `failed`, reason `bus`. `force` is never set.
- A stop waits at most 30 s for its job. Past that, the result is `applied` with warning `stopping`; the record
  holds the inverse and, as `after`, the state read at the end of the wait (for example `deactivating`).
- Time bounds: a call that can prompt has a 5-minute D-Bus timeout (the person may take a while); every other call
  5 s. After a timeout or any error part way, Calisto reads the units' state again and the record keeps only the
  effects that took place, so the journal never claims more or less than happened. «Cancelar» in Barita's wait
  closes the dialog; the change is decided by what polkit answers.
- Dry runs never wait behind an applying batch: the session serves `act` with `dry_run:true` on its own
  read-only path (graph read and planning, no journal lock), so Barita's dialog stays live during a prompt.
- No other route: Calisto never runs `sudo` and never asks `calistod`. Without an agent the answer is
  `no_agent`, and the terminal prints the `--print` commands.
- Error names map as Hematita maps them: `InteractiveAuthorizationRequired` → `no_agent`; `AccessDenied` and
  `PolicyKit1.Error.NotAuthorized` → `denied`; anything else → `failed` with reason `bus`.
- polkit: `manage-unit-files`, `manage-units` and `reload-daemon` default to `auth_admin_keep` for an active
  session, so one prompt covers a batch. The F4 spike showed polkit 128 treats a `systemd --user` service as the
  active session. Whether Celestina's agent answers for a subject inside `calisto-session.service` is checked in
  the plan's first chunk, before any other code (section 11).
- The terminal: when `calisto` acts on a system unit and stdin is a terminal, it starts `pkttyagent --process
  <own pid> --notify-fd <fd> --fallback` as a bounded child, as `systemctl` does, and waits for the fd before
  calling. With a graphical agent registered, `--fallback` leaves that one in charge.

## 5. The protected rule

Computed in `calisto-core` from a graph snapshot that the caller reads from systemd just before planning. It
never comes from the `services` area's cached copy. Pure functions, tested on fixtures taken from the author's
machine (the preview's `data/deps-*.txt`).

- **Named**: DESIGN §8 plus F6-1, and `user@*.service`. `[protected] units = [...]` in `config.toml` extends it;
  nothing shortens it.
- **Own units**: the unit that owns the requesting process and each of its ancestors (at most 64 steps up
  `/proc/<pid>/stat`), and Calisto's own units. For `calisto-session` the requester is the socket peer
  (`SO_PEERCRED`); for `calisto` it is the process itself. A terminal started from `niri.service` is therefore
  protected twice. The session socket does not read peer credentials today: the accept loop gains it (with `nix`,
  already in the workspace for `calistod`) and passes the pid to the action worker. Only `act` uses it; the
  transport does not change. Barita connects directly, so the peer is Barita's process.
- **Reach** of an action on unit `u`, over the graph's reverse edges:
  - stop: `u` and, transitively, the active units in its `RequiredBy`, `BoundBy`, `RequisiteOf` and
    `ConsistsOf`;
  - mask: `u`, transitively its `RequiredBy`, `BoundBy` and `RequisiteOf` (active or not), plus `u`'s `Triggers`;
  - disable: `u` and its `Triggers`.
- An action is refused (`refused`, new reason `protected`) when its reach holds a named or own unit. The
  result's new field `protected_by` lists those units, sorted. The batch is all or none: one refused action
  refuses the batch, and the client leaves that trigger out (F6-3).
- Walks stop at 4096 units, like `boot_closure`. A graph cut short refuses the action with `too_large`.
- On the author's machine of 2026-12-24 the rule catches `dbus.socket` (system and user), the sockets of
  journald, logind, resolved and udevd, and two bus aliases (`dbus-org.freedesktop.login1.service`,
  `dbus-org.freedesktop.resolve1.service`). Those become test fixtures.

## 6. Protocol v<N>

One new version, `PROTOCOL-V<N>.md`, where N is the number after the newest version on `main` when F6 lands (F5
and F8 also add one). It extends the previous version and repeats nothing; older documents and fixtures do not
change a byte. A peer below N sees none of what follows.

| Addition | Shape |
|---|---|
| `hello.actions` | `unit_disable`, `unit_mask`, `unit_stop` |
| Action fields | `{"kind":"unit_disable","scope":"system","unit":"avahi-daemon.service"}`; `scope` is `system` or `user`; `unit` passes the unit-name check (below). There is no `now` flag: «Pararla también ahora» and each trigger are more actions in the same `act` (disabling avahi with its socket and stopping both is four actions), so one batch is one journal record and one `undo_id`, as in F3 |
| `services` item | `protected_by`: `[]`, `["name"]` or the units the rule reaches (union over the three actions, at most 32); `triggered_by`: list, at most 32; `description` filled for every unit (section 9). `protected` keeps its meaning: named only |
| `result` | Reason `protected` with field `protected_by`; warnings `stopping`, `install_differs`; effect `unit` (below) |
| `journal` summary | Unit kinds carry `{"kind":"unit_disable","unit":"system:avahi-daemon.service"}` |

The `unit` effect, one per unit that changes, in the dry run and in the applied result:

```json
{"target":"unit","scope":"system","unit":"avahi-daemon.service","ops":["disable","stop"],
 "before":{"enabled":"enabled","active":"active"},"after":{"enabled":"disabled","active":"inactive"},
 "stops_with":["avahi-daemon.service"],"cannot_start":[],"wanted_by":["multi-user.target"],
 "triggered_by":["avahi-daemon.socket"]}
```

The planner merges the actions on one unit into one effect (`ops` lists them in execution order). `stops_with`
is the stop reach of section 5 when the batch stops the unit, else empty. `cannot_start` is the mask reach
without `u` itself when the batch masks it, else empty. `wanted_by` is the unit's `WantedBy` when the batch
disables or masks it. `triggered_by` is always given, so the client can see a trigger it left out. All four hold
units outside the batch, of the kinds service, socket, timer and path, at most 32 each, with `*_more` counts.
Targets, slices and mounts are left out. The client builds its dialog from these effects (the preview's groups
map one to one) and computes nothing itself.

Which enabled states allow each action (the service refuses the rest with `invalid_target`; Barita shows the
button off with the reason):

| `enabled` | disable | mask | stop |
|---|---|---|---|
| `enabled`, `enabled-runtime`, `indirect` | yes | yes | if active |
| `static`, `disabled` | no (nothing to disable) | yes | if active |
| `masked`, `masked-runtime` | no | no (already) | if active |
| `linked`, `alias`, `generated`, `transient`, other | no | no | if active |

Unit-name check: at most 256 bytes; `[A-Za-z0-9:_.\\@-]`; ends in `.service`, `.socket` or `.timer`; not a
template (`@.`); no `/`. Anything else is `invalid_request`.

## 7. Journal and undo

The F3 journal, new effect `Unit`, written before the first call:

- `scope`, `unit`, `ops`; `before` and `after` as `{enabled, active}`; for a disable, the symlink changes systemd
  reported (`[type, path, destination]`, at most 64); for a mask, the mask link.
- A batch that fails part way runs the inverses of what it already did, in reverse, and answers `failed`. If an
  inverse fails too, the record stays applied with only the effects that took place, so `calisto undo` can
  finish the job.
- Undo checks every unit first: its current `enabled` and `active` must equal the record's `after` (for `stop`,
  only `active` counts), or a unit already at `before` counts as done (F3's rule). Anything else refuses with
  `changed_since` and writes nothing. A stopped unit that came back by itself (`Restart=`, a trigger left out) is
  at `before` and counts as done; an `after` of `deactivating` also accepts `inactive`.
- After the inverse, Calisto reads the state again. A disable undone by `EnableUnitFilesWithFlags` may recreate
  different links than the ones removed (an `[Install]` section edited since, links made by hand). Then the
  result carries warning `install_differs`, and `calisto undo` prints the missing links.
- `calisto undo ID --print` prints, without running anything, the `systemctl` commands that undo the record
  (`sudo` for system units, `--user` for user units) and the `ln -s` lines for any symlink `enable` would not
  recreate. It reads only the journal, so it works when Calisto itself cannot run.
- `calisto undo` and `calisto undo --all` act in-process (no service needed), with `pkttyagent` as in section 4.
- The kill switch and `[actions] enabled = false` refuse new actions with `disabled`; `calisto undo` on the
  command line still works (F3's rule).

## 8. The command line

```
calisto services disable UNIT [--user] [--now] [--dry-run] [--yes]
calisto services mask    UNIT [--user] [--now] [--dry-run] [--yes]
calisto services stop    UNIT [--user]         [--dry-run] [--yes]
```

- Triggers join by default (F6-3); `--only` leaves them out. The text follows the preview's terminal board,
  in Spanish, and `--json` prints the `result` message.
- The command acts in-process through the same core planner and journal lock as the session, so the
  polkit subject is the terminal's own process.
- Exit codes: 0 applied or already; 1 refused, denied or failed; 2 usage. `no_agent` prints the `--print`
  commands of what it would have done.

## 9. Services area fixes

- `description` is empty for 304 of 517 units on the author's machine: units not loaded have no `Description`
  over `ListUnits`. The session reads `Description=` from the unit's fragment file (bounded: 64 KiB, first
  `[Unit]` section, the same text cleaning as now), never `LoadUnit`.
- The collection also reads `BoundBy`, `RequisiteOf`, `ConsistsOf`, `TriggeredBy` and `Triggers`, to fill
  `protected_by` and `triggered_by`.

## 10. Barita (Celestina)

A protocol client, built from the approved preview: the unit card (state chips, actions, protected line,
«Cambiada con Calisto · Deshacer» from the `journal` area joined by unit key), the dialog from the dry run's
effects, the wait for the password, the four outcomes, the notice with «Deshacer». Barita sends `act` with
`dry_run:true` when the dialog opens and again whenever a switch changes, and sends the same batch with
`dry_run:false` on confirmation. Barita downgrades to read-only Inicio when the service does not list the unit
kinds in `hello.actions`. Copy in Spanish lives in `copy.rs`, as now.

## 11. Risks the plan checks first

1. Whether Celestina's agent answers a `manage-unit-files` request whose subject is `calisto-session.service`.
   This needs a real call, so it is checked by the author with a unit that changes nothing: a read-only
   `pkcheck --action-id org.freedesktop.systemd1.manage-unit-files --process <pid of calisto-session>
   --allow-user-interaction`, which the author runs and cancels. If no prompt appears, Barita's actions go
   through a short-lived `calisto` child started by the session in the user's scope, and the design comes back to
   the author.
2. `pkttyagent` behaviour on a TTY without a graphical session: checked by the author on a TTY, cancelling the
   prompt.

## 12. Documents and tests

- `PROTOCOL-V<N>.md` and its fixtures; PROTOCOL.md §10 row F6 points to it; DESIGN §8 gains the six names and the
  rule, and §8's manual-equivalent block gains `systemctl enable` and `start`; THREAT_MODEL §6 gains a row
  (actions on units: no privilege, polkit decides; a process of the user's uid could already call systemd the same
  way) and §7 invariant 7 names the rule; ROADMAP F6 status and the `drift_ack` line; README.
- Tests: the rule on the machine fixtures (every named entry refused, by test, as the ROADMAP's exit asks; the
  graph cases of section 5); planning and ordering; the journal round trip `mask` → `undo` restoring both `enabled`
  and `active`, `disable` with triggers → `undo`, a partial failure that rolls back, `changed_since`,
  `install_differs`, against a fake manager on a private D-Bus peer (as F3's permission store tests); the name
  check with hostile inputs; older fixtures unchanged byte for byte.
- No test calls the real system or user manager.

## 13. What stays for the author

- Section 11's two checks.
- Installing (`scripts/install.sh`) and restarting `calisto-session`, when the author asks.
- Validation on the real machine: disable avahi with its socket and undo; mask a user unit and undo; stop a
  user unit and undo; try `dbus.socket`, which must be refused; `calisto undo --print` matches what happened.

## 14. Where the code goes

- `calisto-core`: the unit-name check, the graph type, the rule, the planner, the `Unit` journal effect, undo
  and `--print`. A `UnitManager` trait, as `PortalStore`: read a graph snapshot, the file calls, reload, stop and
  start. Core takes no D-Bus dependency.
- `calisto-session`: the zbus `UnitManager` (system and session bus), the peer pid, the read-only dry-run path, the
  description reading. `calisto` links it already (as it does for `DbusPortalStore`), plus the `pkttyagent` child.
- `calisto-proto`: the new version's types and fixtures. Barita: Celestina repository.

## 15. Left to the builder

Names of internal types and modules; how the fake manager is built; the exact Spanish strings of the command line
(following the preview); fixture file layout.
