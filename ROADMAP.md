# Calisto roadmap

One phase is active at a time. Each phase is one delivery: it is verified and
merged once, with all its parts done, and each ends in something a person
uses. Every area becomes visible in one phase and gains actions in a later
one.

- **Active phase:** F3 (Calisto's part built on branch `f3-actions`, not merged). F1 is merged and in use; F2 is
  built and in the author's trial.
- **Design:** [DESIGN.md](DESIGN.md), approved 2026-12-24

## Sequence

```text
F0 Documents (done)
  -> F1 See, without root                      0.1
      -> F2 AUR: review and isolated build     0.2
      -> F3 Barita, the window in Celestina    0.3
          -> F6 First actions                  0.6
      -> F4 calistod: see the network          0.4
          -> F7 Block the network              0.7
      -> F5-A Run isolated                     0.9
          -> F5-B AppImage, on top of A         0.10
          -> F9 Mark isolated windows (niri fork)
      -> F8 Antivirus                          0.8
  -> 1.0: every area delivered, protocol frozen, threat model reviewed
```

The numbers give the intended order. F2, F4, F5-A and F8 depend only on F1, so
the author may reorder them.

## F0: Documents

**Status:** done, 2026-12-24.

README, DESIGN, THREAT_MODEL, PROTOCOL (draft), ROADMAP and AGENTS, with the
author's decisions D1–D11.

## F1: See, without root (0.1)

**Status:** built, in the author's trial.

### Outcome

`calisto status` answers, every day and in a few lines: which installed
packages have a known advisory, what uses the camera or the microphone now,
which Flatpak applications hold broad permissions, what listens on a port,
what starts at boot, and what changed since yesterday. Nothing runs as root
and nothing changes the system.

### In

- The workspace: `calisto-proto`, `calisto-core`, `calisto-session`,
  `calisto-cli`.
- Protocol v1 with its fixtures: `hello`, `get`, `subscribe`.
- Areas `overview`, `vulnerabilities`, `services`, `listeners` (own
  processes), `sensors`, `permissions`, `drift`.
- The command line: `status`, one subcommand per area, `--json`, `watch`.
- A user unit for `calisto-session` and `scripts/install.sh`.
- Desktop notifications for a new advisory with a fix and for a new drift
  item, each switchable.

### Out

- Anything that changes the system, including editing permissions.
- `calistod`, eBPF, nftables, polkit.
- A window.

### Exit

- The checks in AGENTS.md pass.
- With `curl`, `pw-dump` or Flatpak missing, the matching area reports
  `unavailable` and the rest work.
- A client that connects during a burst of changes ends with the same state
  as one that connected before it.
- The author has used `calisto status` for a week; PROTOCOL.md is then frozen.

## F2: AUR: review and isolated build (0.2)

Status: built on 2026-12-24 (`docs/evidence/2026-12-f2.md`). The first two
exit items are covered by the sandbox tests; the third waits for the
author's first real `paru` run.

### Outcome

`paru` asks Calisto before it builds. The author sees what changed since the
version they approved, with warnings that name their evidence, and the build
runs with no home directory and no network after `prepare()`.

### In

- A spike first: the exact `makepkg` calls paru makes, and the stage each
  maps to.
- AUR clone store, the text-only review, the rules of DESIGN.md section 6.1,
  the approval record.
- The two-stage bubblewrap build and the `makepkg` wrapper.
- `calisto aur gate|review|status|log|setup`, the `paru.conf` snippet, the
  listing of a built package's privileged payload.
- Area `reviews`, added to protocol version 1 while it is a draft.
- Fixture packages that exercise each rule and each sandbox denial.

### Out

- Installing packages, resolving dependencies, updating.
- Front ends other than paru.

### Exit

- A fixture PKGBUILD that reads a planted file in the home directory fails
  to find it; one that opens a connection in `build()` fails to connect.
- Each rule fires on its fixture and stays silent on a clean package.
- The author's current AUR packages build through the wrapper, or the
  evidence says which did not and why.

## F3: Barita, the window in Celestina (0.3)

### Outcome

A window in the suite shows every area F1 and F2 deliver, and edits Flatpak
permissions as Flatseal does.

### In

- In Celestina's repository, under its rules: the previews the author
  approves first, the client crate, the application.
- In Celestina's shell: applications start in their own systemd scope
  (DESIGN.md section 7).
- Here: the first actions in a new protocol version (`act`, `dry_run`,
  `undo`, area `journal`): edit and reset a Flatpak override, the global
  override, set or delete a portal permission, acknowledge a drift item
  (`drift_ack`; PROTOCOL.md section 10 lists it, this roadmap did not). The
  protocol is [PROTOCOL-V2.md](PROTOCOL-V2.md).
- `calisto undo`, `calisto journal` and `calisto flatpak`.
- `[actions] enabled = false` switches the actions off.

### Out

- Actions on units, the network or files outside Flatpak's override
  directory and the permission store.
- System-wide Flatpak overrides.

### Status

Calisto 0.3 is built (`docs/evidence/2026-12-f3-calisto.md`). The window and the
shell change are in the other repository. Not yet tried on the author's
machine: the round trip with Flatseal.

### Exit

- An override Calisto writes reads back identically in Flatseal, and one
  Flatseal writes reads back identically in Calisto.
- Every action undoes to a byte-identical file.
- With Calisto absent, Barita says so and the suite is unchanged.

## F4: calistod: see the network (0.4)

**Status:** merged into `main` (Calisto 0.4); not pushed, root test partial (see the evidence). Design, plan and evidence:
`docs/superpowers/specs/2026-12-24-f4-calistod-design.md`, `docs/superpowers/plans/2026-12-24-f4-calisto-0.4.md`,
`docs/evidence/2026-12-f4.md`. The Conexiones page of Barita is a delivery of the Celestina repository.

### Outcome

The author sees which application connects where, by name, and gets a notice
the first time an application reaches a new destination. Listeners gain full
attribution.

### In

- A spike first: resolving another user's executable through an eBPF
  iterator. Done 2026-12-24: `CAP_BPF` and `CAP_PERFMON` are enough.
- `calistod`, its unit with the hardening of DESIGN.md section 5, the polkit
  policy with `org.calisto.read`, the kill switch.
- `bpf/`: C kernel programs tracing new TCP connections and UDP destinations (D12).
- Names through systemd-resolved's monitor; the per-application set of known
  destinations.
- Area `connections`, the relay in `calisto-session`, the learning period
  before notices start.

### Out

- Blocking. The programs observe only.
- Stored payloads, packet capture.

### Exit

- Killing `calistod` at any moment leaves no program attached and the
  network untouched.
- A connection made by a fixture in a known cgroup shows that identity and
  the resolved name.
- The security review of this phase runs three rounds.

## F5-A: Run isolated (0.9)

**Status:** built on branch `f5-isolate`, not merged. Design, plan and evidence:
`docs/superpowers/specs/2026-12-25-f5-isolate-design.md`, `docs/superpowers/plans/2026-12-25-f5a-calisto-0.5.md`,
`docs/evidence/2026-12-f5a.md`. The profile editor in Barita is a delivery of the Celestina repository.

### Outcome

An application runs with a profile that names its network, files, devices and
portals, and `calisto panic` starts every application unprofiled again.

### In

- A spike first (D7): an identity the portals accept for a bubblewrap
  sandbox. Done 2026-12-24: option B, a Flatpak-compatible identity.
- `calisto-run`, the profile model, launcher entries, the security-context
  connection, file arguments through the document portal.
- Areas `profiles` and `profile_candidates` and their actions, `calisto
  perfil …`, `calisto panic`; protocol version 8.
- The profile editor in Barita, sharing the Flatpak screen's categories.

### Out

- Profiles for the distribution's own packages by default. The person adds
  one per application.
- A seccomp filter. (Applications that need X11 came in 0.12.0.)
- AppImage (F5-B).

### Exit

- A fixture application inside a profile cannot read a file outside its
  paths, cannot connect when `network` is off, cannot create a user namespace
  and cannot use a privileged Wayland protocol.
- `calisto panic` makes every launcher start its application unprofiled.
- The security review of this phase runs three rounds.

## F5-B: AppImage

**Status:** Calisto's part (E1, 0.10, protocol v9, `calisto appimage`) built on branch `f5b-appimage`, not merged.
Design, plan and evidence: `docs/superpowers/specs/2026-12-26-calisto-f5b-appimage-design.md`,
`docs/superpowers/plans/2026-12-26-calisto-f5b-plan.md`, `docs/evidence/2026-12-f5b.md`. Barita's part (E2) is a
Celestina delivery after E1 is on `main`; Malaquita's door is Malaquita's program.

### Outcome

An AppImage installs, updates and rolls back without ever executing its own
extractor, and runs in a profile.

### In

- The AppImage reader, signature check with a pinned key, integration,
  update, rollback.
- Area `appimages` and its actions.

### Out

- AppImage payload formats other than squashfs, until one is needed.

## F6: First actions on services and permissions (0.6)

**Status:** Calisto's part (delivery E1, protocol v5, `calisto services disable|mask|stop`) built on branch
`f6-unit-actions`, not merged. Design, plan and evidence: `docs/superpowers/specs/2026-12-24-f6-unit-actions-design.md`,
`docs/superpowers/plans/2026-12-24-f6-calisto-0.6.md`, `docs/evidence/2026-12-f6.md`. Barita's actions (E2) are a
delivery of the Celestina repository, after E1 is on `main`. Acknowledging drift items shipped in F3 (`drift_ack`).

### Outcome

From the security view the author disables, masks or stops a unit, sees what
depends on it first, and undoes it.

### In

- Unit actions through systemd with interactive authorisation, the dry run
  that lists dependents, the protected list as tested code.

### Out

- Start and restart, which stay in Hematita.

### Exit

- Every protected entry is refused, by test.
- Mask, then undo, restores the unit's previous enabled and active state.

## F7: Block the network (0.7)

### Outcome

The author blocks an application's network, or one destination for it, and
the block cannot leave them without a network.

### In

- The table `inet calisto`, rules by cgroup and destination, the 60-second
  confirmation with automatic revert, deletion when `calistod` exits (the
  table's owner flag).
- `org.calisto.network.modify`, mode `enforce`, the rule editor in Barita,
  `calisto net`.
- Tests in a network namespace or a virtual machine only.

### Out

- An allow-list default.
- A prompt on each new connection. After this phase has seen daily use, the
  project decides between a kernel cgroup hook and embedding `opensnitchd`.

### Exit

- An unconfirmed rule reverts; a killed `calistod` leaves no table; ufw's
  rules are untouched before and after.
- The security review runs three rounds.

### Status

Calisto 0.7 is built (`docs/evidence/2026-12-f7.md`): rules in `calistod`,
protocol version 6, `calisto net` and `calisto panic`. Barita's «Bloqueos»
(Celestina) follows. The author validated it on their machine on 2026-12-25.

## F8: Antivirus (0.8)

**Status:** Calisto's part built on branch `f8-antivirus` (`docs/evidence/2026-12-f8.md`), not merged; protocol
version 7, `calisto scan` and `calisto quarantine`. Barita's pages are delivery E2 in Celestina.

### Outcome

New downloads and AppImage files are scanned when they arrive and the rest
in quiet hours, with no resident scanner and no file ever deleted.

### In

- The on-demand, isolated user `clamd`; the watch; the daily pass and its
  conditions; the quick scan and path scans; quarantine, restore and
  exemptions; areas `scans` and `quarantine`; the `scan` and `quarantine`
  commands.

### Out

- On-access scanning, a system `clamd`, third-party signature feeds.

### Exit

- The EICAR test file dropped in the downloads directory lands in quarantine
  and restores to the same bytes and path.
- The scanner holds no memory while idle.

## F9: Mark isolated windows

**Status:** built in the niri fork, 2026-12-27 (`55f82163`, local): `is-restricted` in window rules and IPC.
Not installed, the border rule is not in the niri configuration yet, and nothing was seen on screen.

### Outcome

A window whose client runs isolated carries a visible mark.

### In

- In the niri fork: the IPC window record says whether its client is
  restricted, and a window rule can match it.
- A border rule in the author's niri configuration.

### Exit

- A profiled application's window shows the mark; the same application
  started with `calisto panic` set does not.

## Non-goals

DESIGN.md section 3 lists them. In short: no package manager, no second
service manager, no inbound firewall, no kernel or boot hardening, no
telemetry.
