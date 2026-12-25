# F4 design: calistod, the connections area and its page in Barita

Status: approved by the author, 2026-12-24 (with D12 to D15). Implements ROADMAP F4 and DESIGN.md sections 4, 5, 6.6, 7.
Preview approved by the author on 2026-12-24 (six recommendations):
`CODIGO/docs/planes/2026-12-24-calisto-f4-preview-artefactos/index.html`.

## 1. Intent

The author sees which application connects where, by name, and gets one grouped notice when an application
reaches destinations it had not used. Every listener gains an owner. F4 observes only: no code of this phase can
drop, delay or change a packet.

Goals: `calistod` with the smallest privilege that works; area `connections` in the protocol; `calisto
connections`; the Conexiones page in Barita; Puertos with full attribution.
Non-goals: blocking (F7), stored payloads, packet capture, grouping names by site, a per-connection prompt.
Anti-goals: a failure of `calistod` that affects the network, the login or an application; a root process that
reads files under a home directory or runs a child process.

## 2. What the spike showed (2026-12-24, kernel 7.3.9-2-cachyos)

Throwaway code in `CODIGO/spikes/calisto-f4/`, run as a transient unit with `CAP_BPF`, `CAP_PERFMON`,
`CAP_NET_ADMIN`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=yes`.

| Question | Result |
|---|---|
| Executable of another user's process without `CAP_SYS_PTRACE` | Yes. `iter/task` and `iter/task_vma` with `bpf_d_path` named 173 of 173 processes in 12 to 22 ms. `readlink /proc/<pid>/exe` was denied, as expected |
| Listeners of every process | Yes. `iter/task_file` listed 97 sockets in 19 ms; port 5355 belongs to `systemd-resolved` |
| Tracing | `fentry` on `tcp_connect`, `udp_sendmsg`, `udpv6_sendmsg` attached. 485 events in 600 s (315 TCP, 170 UDP after a 60 s quiet window per destination) |
| Identity | Every event carried a cgroup id that mapped to a path by inode under `/sys/fs/cgroup` |
| Short-lived processes | 126 of 485 events came from a process the periodic iterator never saw (`adb`, `git-remote-http`). The event's own dentry walk named them, with the btrfs subvolume (`@`) as a false first component |
| Names | resolved's monitor socket answered root; 256 of 290 non-loopback events got a name. An unprivileged peer gets `InteractiveAuthenticationRequired` |
| Leftovers | After exit `bpftool prog list` showed no program and `/run` no file |

Also checked: polkit 128 treats a `systemd --user` service as the active session
(`pkcheck` from a transient user unit on an `allow_active=yes` action exits 0).

## 3. Approaches

| | Approach | Trade-off |
|---|---|---|
| A (chosen) | `fentry` on the functions that open a TCP connection and send UDP | Outside the path that decides whether traffic passes, so a flaw cannot cut the network. Depends on kernel function names: after a kernel change that renames one, the area reports `unavailable` |
| B | `cgroup/connect4`, `connect6`, `sendmsg4`, `sendmsg6` on the root cgroup | The hook F7 needs to block, and a stable interface. It sits in the decision path from the first day, against "see first, block later" |
| C | Stable tracepoints only (`sock:inet_sock_set_state`) | Survives kernel changes. Sees TCP only: no DNS, QUIC or games |

## 4. Decisions that change DESIGN.md

Each needs the author's yes; the plan amends DESIGN.md, THREAT_MODEL.md and ROADMAP.md with them.

| # | DESIGN.md says | F4 does | Why |
|---|---|---|---|
| D12 | "Write the tracing and the attribution with aya" | Kernel programs in C with CO-RE (about 250 lines, `clang -target bpf`), loaded by aya from Rust | Rust eBPF has no field relocation: bindings are generated for one kernel, and this machine's kernel changes weekly. The spike proved the C path. Unverified: whether current aya-ebpf closes this gap; the plan's first step checks and keeps C unless it does |
| D13 | `calistod` holds three capabilities | F4 grants `CAP_BPF` and `CAP_PERFMON`. `CAP_NET_ADMIN` arrives with F7. Invariant 3 becomes "no capability beyond the three, and none before the phase that uses it" | Nothing in F4 uses it |
| D14 | `calistod` persists the per-application set of known destinations | `calistod` writes nothing to disk. `calisto-session` keeps the known sets, the learning period, the per-application switch and the notices, under `$XDG_STATE_HOME/calisto/net/` | Less code and no state parsing in the root process. The history `calistod` holds in memory covers the time before the session starts |
| D15 | `calisto-session` relays `calistod`'s areas | It relays `listeners` unchanged except display names, and builds `connections` and `destinations` from `calistod`'s raw area | Display names and packages come from files of the home and from `pacman`; root touches neither |

## 5. Components

```text
 kernel: 3 fentry programs -> ring buffer; 2 iterators (task, task_file); counters map
            |
 calistod   root, CAP_BPF + CAP_PERFMON, no disk state, no child process
            events -> identity (cgroup path, executable) -> name (resolved monitor) -> bounded memory
            /run/calisto/calistod.sock   protocol v3, polkit org.calisto.read
            |
 calisto-session   one subscription, reconnect with backoff 1 s to 30 s
            display names, packages, known sets, learning, notices, actions
            |
 calisto connections        Barita: Conexiones, Puertos
```

New crates: `calistod` (binary), `calisto-bpf` (the C sources, a minimal hand-written `vmlinux.h` holding only
the fields read, each with `preserve_access_index`, and the build script). `calisto-bpf` is outside
`default-members`, so the three checks of AGENTS.md need neither clang nor root.

`calistod` embeds the object with `include_bytes!` behind the feature `embed`. Without it the binary builds, and
serves `destinations` and `listeners` as `unavailable` with reason `built without the kernel programs`.
`scripts/install.sh` builds the object and then `calistod --features embed`.

## 6. Kernel programs

- `fentry/tcp_connect`: one event per call.
- `fentry/udp_sendmsg`, `fentry/udpv6_sendmsg`: destination from `msg_name`, else from the socket. An LRU map
  (16384 entries) keyed by cgroup, address, port drops repeats inside 60 s.
- Loopback destinations (`127.0.0.0/8`, `::1`, and the v4-mapped form) raise no event: a per-cgroup counter in
  an LRU hash map (4096 entries) counts them.
- Event (fixed size): time, cgroup id, tgid, uid, family, protocol, port, 16 address bytes, executable inode,
  and up to 8 dentry names of 32 bytes, leaf first. No command name.
- Ring buffer of 1 MiB. A failed reserve increments a `dropped` counter the service reports.
- `iter/task`: tgid and `bpf_d_path` of `mm->exe_file`, 256 bytes.
- `iter/task_file`: for each `AF_INET` or `AF_INET6` socket with a local port: tgid, uid, family, protocol,
  state, local port, local address.
- No program returns a value the kernel acts on. No map or link is pinned.

## 7. calistod

**Start.** Refuse to run unless uid 0. If `/etc/calisto/disabled` exists: attach nothing, serve `hello` with
mode `disabled`, both areas `disabled`. Otherwise load and attach; each program that fails to load or attach
is logged with its name and the verifier's last 2 KiB. With no tracing program attached `destinations` is
`unavailable` (`reason`: the kernel release and the function). `listeners` depends only on its iterator.

**Identity** (DESIGN section 7, pure, in `calisto-core::identity`, extended):

1. cgroup id to path: a map built by walking `/sys/fs/cgroup` (directory inode equals cgroup id), depth 12,
   8192 directories, rebuilt on a miss at most once a second.
2. Executable: cache tgid to path filled by `iter/task`, run on a miss at most once a second and every 30 s. An
   entry is used only when its inode equals the event's. On a miss the event's dentry names form the path,
   marked `exe_exact:false`.
3. Kind and id from the cgroup path's last component, then the executable. `desktop` needs a name file the
   root process cannot read, so `calistod` reports the scope's id and `calisto-session` decides between
   `desktop` and `exe` (a scope whose id has no desktop file, like `app-niri-sh-<n>.scope`, is `exe`).

**Names.** One connection to `/run/systemd/resolve/io.systemd.Resolve.Monitor`,
`SubscribeQueryResults`, reconnect with backoff. Messages over 64 KiB are skipped. A name is kept only if it
is a hostname: at most 253 bytes, labels of `[A-Za-z0-9_-]`. Cache: address to the question name of the newest
answer that held it, 16384 entries, LRU. An address with no entry has `name: null`.

**Memory.** Per (application, name or address, port, protocol): addresses seen (at most 8), count, first and
last time. At most 1024 destinations per application and 8192 in all; the least recently seen leaves first.
Entries older than 24 hours leave.

**Listeners.** `iter/task_file` every 5 s and when a subscriber arrives.

**Socket.** `/run/calisto/calistod.sock` in `RuntimeDirectory=calisto`, mode 0666. Same framing and bounds as
the session socket (PROTOCOL.md section 1). At most 8 connections per uid and 32 in all; over that, `busy`.
Each request is authorised before it is parsed beyond its envelope: peer pidfd from `SO_PEERPIDFD`, uid from
`SO_PEERCRED`, polkit `CheckAuthorization` on `org.calisto.read` with a `unix-process` subject built from the
pidfd, no user interaction, 2 s deadline. Refusal or timeout: `unauthorized`. A subscription is authorised
once, when it starts.

**Unit** (`contrib/systemd/calistod.service`): `Type=notify` is not used (no dependency on libsystemd);
`Type=simple`, `WantedBy=multi-user.target`, no `Before=`/`After=` beyond the defaults, `Restart=on-failure`,
`RestartSec=5`. `CapabilityBoundingSet=` and `AmbientCapabilities=` `CAP_BPF CAP_PERFMON`;
`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp`, `PrivateDevices`,
`ProtectKernelModules`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `LockPersonality`,
`RestrictRealtime`, `RestrictSUIDSGID`, `RestrictNamespaces`, `RestrictAddressFamilies=AF_UNIX`,
`SystemCallArchitectures=native`, `SystemCallFilter=@system-service bpf perf_event_open`, `MemoryMax=96M`,
`TasksMax=16`, `RuntimeDirectory=calisto`. `ProtectKernelTunables` and `MemoryDenyWriteExecute` are tried in
the root test and kept if loading still works.

**Dependencies** of `calistod`: `aya`, `zbus` (blocking, system bus, for polkit), `rustix`, `serde`,
`serde_json`, the workspace crates. No async runtime.

## 8. Protocol v3

`PROTOCOL-V3.md` extends v2 and repeats none of it. `SUPPORTED_VERSIONS` becomes `[1, 2, 3]` in
`calisto-session`; `calistod` supports `[3]` only.

| Addition | Shape |
|---|---|
| Area `connections` (session only) | One item per application with a destination in memory (8.1) |
| Area `destinations` (both services) | One item per application and destination (8.2) |
| `get` and `subscribe` | Optional `"app":"<key of a connections item>"`, valid only with the single area `destinations`: only that application's items are sent |
| `listeners` at v3 | `attribution` is `full` when `calistod` answers; the item is unchanged |
| `hello` of `calistod` | `service:"calistod"`, `mode`: `observe` or `disabled`, areas `destinations` and `listeners`; `destinations` carries `detail` `{"dropped":n,"programs":["tcp_connect",…]}` |
| Actions (session) | `connection_notify` `{app, on: true\|false\|null}`; `destination_ack` `{app, keys: [1..64 keys] \| null for all}` |
| `overview` at v3 | `connections`: `{"apps":n,"destinations":n,"new":n,"learning":bool}`, `null` when not ready |

### 8.1 `connections`

```json
{"key":"flatpak:one.ablaze.floorp","app":{"kind":"flatpak","id":"one.ablaze.floorp","name":"Floorp","exe":"/app/lib/floorp/floorp","unit":"app-flatpak-one.ablaze.floorp-4074508135.scope","package":null},
 "destinations":53,"new":0,"loopback":4,"last_seen":"2026-12-25T01:32:46Z",
 "notify":true,"notify_default":false,"learning_until":"2026-12-31T01:24:00Z",
 "programs":[{"exe":"/app/lib/floorp/floorp","package":null,"exact":true}]}
```

- `key` is `<kind>:<id>`, with `user:` or `system:` before a unit name.
- `notify` is the effective switch; `notify_default` is what it would be without the person's choice.
- `learning_until` is `null` once the period ended.
- `programs` lists the executables seen in that cgroup, at most 32, with `programs_more`.

### 8.2 `destinations`

```json
{"key":"flatpak:one.ablaze.floorp|www.youtube.com:443/tcp","app":"flatpak:one.ablaze.floorp",
 "name":"www.youtube.com","addresses":["142.250.1.93","2607:f8b0::200e"],"addresses_more":1,
 "port":443,"proto":"tcp","reach":"internet","count":51,
 "first_seen":"2026-12-25T01:25:11Z","last_seen":"2026-12-25T01:32:46Z","new":false}
```

- `reach` is `internet`, `lan` (private or link-local) or `multicast`. Loopback has no item.
- `name` is `null` when no answer of resolved held the address. The name is the newest question that resolved
  to that address on this machine, whoever asked; THREAT_MODEL gains that limit.
- `new` is always `false` from `calistod`; `calisto-session` sets it.
- Without `app` a snapshot keeps the 2048 most recently seen and sets `truncated`.

## 9. calisto-session

- Source `calistod`: one v3 subscription to `destinations` and `listeners`. While it is down, `connections`
  and `destinations` are `unavailable` (`reason`: `calistod is not running`, `calistod refused this session`,
  or the reason it gave) and `listeners` falls back to its own collector with `own_only`.
- Display names from `desktop.rs` and the Flatpak list; packages from `pacman -Qo` for paths under `/usr`,
  cached per path.
- State file `$XDG_STATE_HOME/calisto/net/apps.json`, 0600, atomic, at most 512 applications: first seen, the
  person's `notify` choice, and the known keys (name or address, port, protocol; at most 4096 per application,
  least recently seen leaves first).
- Learning: 7 days from an application's first destination (`[connections] learning_days`, 0 to 30). During
  it every destination joins the known set.
- After it, a destination outside the known set has `new:true` until `destination_ack`, or for 7 days, and
  then joins the set.
- `notify_default` is `false` for an application whose desktop entry lists `WebBrowser` in `Categories`, and
  `true` otherwise.
- Notice: one per application, when it gains new destinations and `notify` is on: title
  `<Nombre> habló con N sitios nuevos`, body the first two names and `y N más`, action `Ver` (opens Barita on
  that application through the existing notice action). At most one per application per 10 minutes; later ones
  fold into the next. `[notifications] destinations = true` switches all of them.
- Both actions are journaled and undone like the F3 ones; `dry_run` reports what would change.

## 10. Command line

`calisto connections [--app KEY|NAME] [--new] [--json]`: per application, its three busiest destinations and
the rest as a count; with `--app`, all of them. `calisto status` gains one line. With `calistod` absent the
line says so and gives `sudo systemctl enable --now calistod`. Spanish text in `copy.rs`, as the preview's
lámina 9.

## 11. Install and removal

- `scripts/install.sh` (as the user, as today) also builds `calisto-bpf` and `calistod --features embed`,
  and ends by printing the one command that needs root.
- `sudo scripts/install-system.sh` copies and nothing else: `/usr/local/lib/calisto/calistod` (root, 0755),
  `/etc/systemd/system/calistod.service`, `/usr/share/polkit-1/actions/org.calisto.policy`
  (`org.calisto.read`: active yes, inactive no, any no), then `systemctl daemon-reload`. It never enables or
  starts the unit.
- `sudo scripts/uninstall-system.sh` disables, stops and removes those three files.
- Build needs: `clang`, `libbpf` headers. Neither is needed to run.

## 12. Barita (Celestina repository)

One delivery in Celestina, after Calisto 0.4 is on `main`: the client crate speaks v3; new page Conexiones
between AUR and Puertos, as the approved preview (list and detail; one page per application under 720;
"Sin aplicación reconocida"; loopback counted, not listed; the learning line; "Nuevos" with "Lo conozco" and
"Los conozco todos"; the switch per application; the states of lámina 7); the Resumen row; Puertos without
"Sin identificar". The notice's `Ver` opens that application. Celestina's own rules decide its unit id, plan
location and landing.

## 13. Tests and exit

Without root (the three checks): identity from cgroup path and executable (table-driven, including the
spike's seven real cases); hostname validation; memory bounds and eviction; event decoding from fixed bytes,
including short and oversized records; request authorisation against a fake polkit; connection limits;
protocol v3 fixtures; learning, known sets, `new`, notice folding with a fake clock; both actions with undo;
the relay against a fake `calistod` socket (down, refusing, restarting mid-subscription); v1 and v2 clients
see no v3 addition.

With root, run by the author (`sudo scripts/root-test.sh`, which starts `calistod` as a transient unit under
another socket path and stops it at the end):

1. A fixture started with `systemd-run --user --scope` connects to a name resolved through resolved; the area
   shows that scope's identity, the name and the port.
2. `kill -9` of `calistod`: `bpftool prog list` shows none of its programs; a `curl` to the same fixture
   still answers.
3. With `/etc/calisto/disabled` (a test path passed by flag) nothing attaches.
4. A request from a process outside an active session is `unauthorized`.
5. `systemd-analyze security` of the unit is recorded in the evidence.

The security review runs three rounds (ROADMAP F4).

## 14. Left to the builder

File layout inside the crates, the event decoding style, the exact Spanish strings beyond those fixed here
and in the preview, test names.
