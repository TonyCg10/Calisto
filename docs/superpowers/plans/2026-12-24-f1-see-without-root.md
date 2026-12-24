# F1: See, without root. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan chunk by chunk. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `calisto status` answers every day, with nothing running as root and nothing changed: vulnerable packages, camera and microphone in use, broad Flatpak permissions, listening ports, what starts at boot, what changed since yesterday.

**Architecture:** A user service (`calisto-session`) runs one thread per source and one broker thread that owns every area's state and serialises snapshots, changes and subscriptions (Melibea's `src/service.rs` pattern). Pure rules live in `calisto-core`; the wire types in `calisto-proto`; the command line renders Spanish tables from protocol messages and falls back to a one-shot direct read when the service is stopped.

**Tech stack:** Rust edition 2024, `rust-version = "1.85"`. Dependencies: `serde`, `serde_json`, `toml`, `zbus` 5 (`default-features = false`, features `async-io`, `blocking-api`), `rustix` 1 (`fs`, `process`). No logging crate (stderr lines `level: message`, journald keeps them), no time crate, no HTTP crate, no argument parser.

**Spec:** [DESIGN.md](../../../DESIGN.md), [PROTOCOL.md](../../../PROTOCOL.md), [ROADMAP.md](../../../ROADMAP.md) (F1), [THREAT_MODEL.md](../../../THREAT_MODEL.md), [AGENTS.md](../../../AGENTS.md).

## Delivery

One delivery, one branch (`f1`), one merge. A chunk is a commit on `f1`.

| Delivery | Chunks |
|---|---|
| F1 (0.1.0) | F1.1 proto · F1.2 core base · F1.3 service and CLI skeleton · F1.4 permissions · F1.5 sensors · F1.6 services and listeners · F1.7 vulnerabilities · F1.8 drift, overview, notices · F1.9 CLI views · F1.10 install and documents · F1.R final review |

| Chunk | Model | Reasoning | Why |
|---|---|---|---|
| Session | Sonnet 5.5 | medium | Detailed plan, no privileged path |
| F1.1, F1.2 | Sonnet 5.5 (session) | medium | Types and pure rules; later chunks depend on their exact names |
| F1.3 | Sonnet 5.5 (subagent) | high | Broker ordering and socket bounds; effort raised before the model |
| F1.4 to F1.7 | Sonnet 5.5 (subagent each) | medium | Independent areas, two at a time |
| F1.8, F1.9 | Sonnet 5.5 (subagent each) | medium | Depend on the four areas |
| F1.10 | Sonnet 5.5 (session) | low | Script, unit, documents |
| F1.R | Opus 5.5 | high | Different from the implementer |

Heuristic estimate. If the session needs a third review round or the checks fail twice for the same cause, say so and move up.

Rules of the delivery:

- Per chunk: `cargo check -p <crate>` and `cargo test -p <crate> <filter>` only.
- With every chunk done: `cargo fmt --all`, then once `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. Again only after a fix from them or from the review.
- Then `/simplify` in the session, then F1.R with `/code-review`. Two review rounds at most.
- No smoke, no nested session, no service started or enabled on the author's machine. Tests use fixtures and temporary directories. The evidence says what stayed unseen.
- Subagents work in separate worktrees, two compiling at most, never on the same files. `sources/mod.rs` and `calisto-cli/src/main.rs` are the two shared files: each area adds its lines there and the session resolves the merge.
- Subagent briefs: start with "Responde en modo caveman: frases cortas, sin relleno"; carry the chunk's text from this plan, the Global Constraints and the commands; say not to read DESIGN or THREAT_MODEL, not to write plans, and to report what was not done or not checked.
- Commit subjects: English imperative. Merge to `main` and push only on the author's word.

## Global Constraints

- No `unsafe`. Workspace lints as in Melibea: `unsafe_code = "forbid"`, clippy `all` and `pedantic` at `warn`.
- No production `unwrap`, `expect` or `panic!` unless the invariant is shown at the use site.
- Nothing in F1 writes outside `$XDG_STATE_HOME/calisto/` and the socket path. Nothing changes the system.
- Every child: fixed argv, no shell, `LC_ALL=C`, stdin `/dev/null`, stdout read up to a cap, a deadline, its own process group; past the cap or the deadline the group gets `SIGTERM`, then `SIGKILL` after 2 s.
- Hostile input: the socket, files under the home and `/var/lib/flatpak`, D-Bus replies, child output, the tracker's bytes. Bound size, count and time; never index or slice without a check.
- Protocol bounds (PROTOCOL.md): request 64 KiB, message 1 MiB, 2048 items per snapshot, 32 entries per inner list, 512 UTF-16 units per text field, 8 areas per `subscribe`.
- Protocol tokens, diagnostics, test names and comments are English. Words a person reads in `calisto`'s tables and in notifications are Spanish, and every such literal lives in a `copy.rs`.
- Every source file starts with a `//!` header of one or two lines.
- No code copied from Celestina or niri (GPL-3). Write from the public specifications.
- One outbound request exists in F1: `GET https://security.archlinux.org/issues/all.json`, switchable.

## Amendments to the approved design

Pending the author's approval with this plan. F1.10 writes them into the documents.

| Id | Change | Why |
|---|---|---|
| A1 | No dependency on `arch-audit`. Calisto fetches the tracker's JSON with a `curl` child, reads `pacman -Q` and compares versions with its own port of alpm's `vercmp` | `arch-audit` is not installed and does little beyond this; `curl` and `pacman` always are. The area never reports "install arch-audit" |
| A2 | Findings split into fixable (a fixed version exists and the installed one is older) and unfixed. Notices only for fixable ones | Measured 2026-12-24: 22 groups apply to the reference machine, most without a fix and old; the tracker holds 3 groups with a 2026 CVE |
| A3 | `overview` gains `"services":{"system_at_boot":N,"user_at_boot":N}` and `vulnerabilities.data_as_of`. `permissions.broad` counts applications with at least one broad permission | `calisto status` shows them |
| A4 | Listener drift ignores loopback and ports inside `ip_local_port_range` | Development tools open random loopback ports all day |
| A5 | Portal tables read: `devices`, `location`, `notifications`, `background`, `screencast`. `documents` is left out | It holds file grants in another shape; F5 needs it, F1 does not |
| A6 | With the service stopped, `calisto` reads each area once, directly | DESIGN.md says `status` works with the services stopped |

## Facts verified on the reference machine (2026-12-24)

- Tracker JSON: a list of 2444 objects `{name:"AVG-n", packages:[..], status, severity, type, affected, fixed|null, ticket, issues:[CVE..], advisories:[..]}`; 898 KB. `status` is `Vulnerable`, `Fixed`, `Not affected` or `Unknown`; `severity` is `Critical`, `High`, `Medium`, `Low` or `Unknown`.
- `vercmp 1.2.3-1.1 1.2.3-1` prints `1`: CachyOS's dotted `pkgrel` compares above Arch's.
- Permission store: bus name `org.freedesktop.impl.portal.PermissionStore`, path `/org/freedesktop/impl/portal/PermissionStore`, same interface name. `List(s table) -> as`, `Lookup(s table, s id) -> (a{sas} permissions, v data)`, signal `Changed(s table, s id, b deleted, v data, a{sas} permissions)`. A table with no grant yet has no database file and `List` fails; treat that as empty.
- Flatpak: system installation `/var/lib/flatpak`, user installation `$XDG_DATA_HOME/flatpak`. Metadata at `<inst>/app/<id>/current/active/metadata`. Overrides at `$XDG_DATA_HOME/flatpak/overrides/<id>` and `.../global`. Key files with `;`-separated lists; sections `[Context]` (`shared`, `sockets`, `devices`, `features`, `filesystems`, `persistent`, `unset-environment`), `[Session Bus Policy]`, `[System Bus Policy]`, `[Environment]`. An override entry starting with `!` removes that value.
- `pw-dump` prints one JSON array of objects `{id, type, info:{props:{..}, state, ..}}`. `pw-dump --monitor` prints that array, then one array per change; a removed object arrives as `{"id":N,"info":null}`. Node props used: `media.class`, `client.id`, `media.role`, `node.name`, `node.description`. Client props used: `application.name`, `application.process.id`, `application.process.binary`, `pipewire.access.portal.app_id`. Link info: `output-node-id`, `input-node-id`, `state`.
- A Flatpak client reports its application id in `pipewire.access.portal.app_id`, and its `application.process.id` is a pid inside the sandbox (seen: `209`, `2`). Never resolve a cgroup from that pid.
- `/proc/net/{tcp,tcp6,udp,udp6}` are world-readable; columns `sl local_address rem_address st … uid timeout inode`; TCP state `0A` is LISTEN.
- Celestina's shell starts applications with `setsid`, so unsandboxed applications share its cgroup and resolve to kind `exe` until F3.

## Preview of `calisto status`

Reference for F1.9 and for the review. Width 80, no colour when stdout is not a terminal.

```text
Calisto 0.1.0 · solo lectura · servicio activo

Vulnerabilidades   3 con arreglo disponible · 19 sin arreglo (datos del 23 dic)
Cámara y micro     Micrófono: Floorp, desde hace 12 min
Permisos Flatpak   12 apps con permisos amplios · 7 ajustes huérfanos
Puertos            2 abiertos a la red (Steam 27036, magnetitad 1760) · 14 locales
Inicio             12 servicios de sistema · 4 de usuario
Cambios (24 h)     1 nuevo: «example.service» arranca al inicio

Detalle: calisto vulns | sensors | permissions | listeners | services | drift
```

A line whose area is not ready reads `no disponible: <reason>`. With the service stopped the first line ends `servicio parado, lectura directa`.

## Review Focus

1. A client subscribes during a burst of changes: it ends with the same state as one that connected before the burst (test in F1.3).
2. A subscriber stops reading: the broker and every other client keep working; the stuck one is dropped (F1.3).
3. The tracker answers with HTML, truncated JSON, 9 MiB or nothing: the area keeps its last good findings and their `data_as_of`, or reports `unavailable` when it has none; no panic (F1.7).
4. PipeWire restarts or `pw-dump` is missing: `sensors` reports `unavailable`, then a fresh snapshot after the child is back; restart delay doubles from 1 s to 30 s (F1.5).
5. Names and files nobody chose: a unit description of 10 000 characters, an override file named `../x`, a key file with no section, a line without `=`, invalid UTF-8, a `/proc/net/tcp` line with too few columns. Each yields bounded items or is skipped with one stderr line (F1.4, F1.6).

---

## File structure

```text
Cargo.toml                     workspace, shared lints and dependency versions
crates/calisto-proto/src/      lib.rs area.rs envelope.rs message.rs hello.rs app.rs items.rs text.rs
crates/calisto-core/src/       lib.rs store.rs identity.rs config.rs time.rs protected.rs
                               flatpak.rs portal.rs pipewire.rs procnet.rs units.rs
                               vercmp.rs advisories.rs drift.rs overview.rs
crates/calisto-session/src/    lib.rs main.rs socket.rs broker.rs child.rs notify.rs copy.rs log.rs
                               sources/{mod,flatpak,portal,sensors,units,listeners,advisories,drift,overview}.rs
crates/calisto-cli/src/        main.rs args.rs client.rs offline.rs copy.rs
                               views/{mod,status,vulnerabilities,services,listeners,sensors,permissions,drift}.rs
proto/fixtures/v1/             hello.jsonl errors.jsonl <area>.jsonl
contrib/systemd/calisto-session.service
scripts/install.sh
config.example.toml
```

---

### F1.1: Workspace and `calisto-proto`

**Files:** `Cargo.toml`, `crates/calisto-proto/{Cargo.toml,src/*}`, `proto/fixtures/v1/*.jsonl`.

**Produces:**

```rust
pub const PROTOCOL_VERSION: u32 = 1;
pub const SUPPORTED_VERSIONS: &[u32] = &[1];
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_ITEMS: usize = 2048;
pub const MAX_LIST: usize = 32;
pub const MAX_TEXT_UNITS: usize = 512;
pub const MAX_SUBSCRIBE_AREAS: usize = 8;

pub enum Area { Overview, Vulnerabilities, Services, Listeners, Sensors, Permissions, Drift }
impl Area { pub const ALL: [Area; 7]; pub fn name(self) -> &'static str; pub fn from_name(&str) -> Option<Area>; }

pub enum Request { Hello, Get { area: Area }, Subscribe { areas: Vec<Area> } }
pub struct RequestEnvelope { pub version: u32, pub request: Request }
pub fn decode_request(line: &[u8]) -> Result<RequestEnvelope, ProtocolError>;

pub enum Message { Hello(Hello), Snapshot { area: Area, revision: u64, truncated: bool, items: Vec<serde_json::Value> },
                   Changes { area: Area, revision: u64, changes: Vec<Change> },
                   Unavailable { area: Area, revision: u64, reason: String }, Error(ProtocolError) }
pub enum Change { Upsert { key: String, item: serde_json::Value }, Remove { key: String } }
pub fn encode_message(version: u32, message: &Message) -> Vec<u8>;      // one line, trailing '\n'
pub fn decode_message(line: &[u8]) -> Result<(u32, Message), ProtocolError>;

pub struct ProtocolError { pub code: ErrorCode, pub message: String, pub supported_versions: Vec<u32> }
pub enum ErrorCode { IncompatibleVersion, InvalidRequest, UnknownArea, Unavailable, Unauthorized, Busy }

pub struct Hello { pub service: String, pub calisto_version: String, pub supported_versions: Vec<u32>,
                   pub mode: Mode, pub areas: BTreeMap<Area, AreaStatus> }
pub enum Mode { Observe, Disabled }
pub struct AreaStatus { pub state: AreaState, pub reason: Option<String>, pub detail: Option<String> }
pub enum AreaState { Ready, Starting, Unavailable, Disabled }

pub struct AppRef { pub kind: AppKind, pub id: String, pub name: String,
                    pub exe: Option<String>, pub unit: Option<String>, pub package: Option<String> }
pub enum AppKind { Flatpak, Profile, Desktop, Unit, Exe, Unknown }

pub trait Item: serde::Serialize { const AREA: Area; fn key(&self) -> &str; }
pub struct OverviewItem; pub struct VulnerabilityItem; pub struct ServiceItem; pub struct ListenerItem;
pub struct SensorItem; pub struct PermissionItem; pub struct DriftItem;   // fields: PROTOCOL.md section 7, plus A3
pub fn bound_text(text: &str) -> String;
pub fn bound_list<T>(list: Vec<T>) -> (Vec<T>, u32);                       // kept, number left out
```

Decisions:

- serde: `tag = "type"`, `rename_all = "snake_case"`, `deny_unknown_fields` on requests only.
- `decode_request` reads `version` first through a probe struct; an unsupported version returns `incompatible_version` whatever the rest holds. `area` decodes as a string and maps through `Area::from_name`; a miss is `unknown_area`. `subscribe` with 0 areas, more than 8, or a repeat is `invalid_request`.
- `Option` fields serialise as `null`, never omitted, except `supported_versions` (omitted when empty) and `reason`, `detail` in `AreaStatus` (omitted when `None`).
- Enumerated item fields (`severity`, `exposure`, `attribution`, `via`, `source`, `set_by`, drift `kind`) are enums with the words of PROTOCOL.md.

- [ ] Tests in `crates/calisto-proto/src/*` (`cargo test -p calisto-proto`):
  - `version_is_probed_before_the_request`: `{"version":7,"request":{"type":"nonsense"}}` → `IncompatibleVersion`, `supported_versions == [1]`.
  - `unknown_field_is_refused`, `unknown_area_has_its_own_code`, `subscribe_refuses_none_nine_and_repeated_areas`.
  - `oversized_request_is_refused`: 64 KiB + 1 byte → `InvalidRequest`.
  - `bound_text_cuts_at_a_character_boundary`: 600 `é` → 512 units; a string ending in a surrogate pair at the limit keeps whole characters.
  - `bound_list_reports_what_it_left_out`: 40 entries → 32 kept, 8.
  - `fixtures_round_trip`: every line of `proto/fixtures/v1/*.jsonl` decodes and re-encodes to an equal `serde_json::Value`.
- [ ] Write the fixtures: the examples of PROTOCOL.md sections 2 to 8, one file per area, plus `hello.jsonl` and `errors.jsonl` (one line per code).
- [ ] Commit: `Add the workspace and the protocol crate`.

### F1.2: `calisto-core` base

**Files:** `crates/calisto-core/{Cargo.toml,src/{lib,store,identity,config,time,protected}.rs}`.

**Consumes:** F1.1 types. **Produces:**

```rust
pub struct AreaStore;                                   // one per area, owned by the broker
impl AreaStore {
    pub fn new(area: Area) -> Self;                     // state Starting, revision 0
    pub fn replace(&mut self, items: Vec<(String, serde_json::Value)>) -> Replaced;
    pub fn set_unavailable(&mut self, reason: &str) -> bool;   // true when the state changed
    pub fn snapshot(&self) -> Message;                  // Snapshot, or Error(Unavailable) when not ready
    pub fn status(&self) -> AreaStatus;
    pub fn revision(&self) -> u64;
    pub fn set_detail(&mut self, detail: Option<&str>);
}
pub enum Replaced { Unchanged, Changes(Vec<Change>), Fresh }   // Fresh: send a snapshot, not changes
pub fn to_entries<T: Item>(items: &[T]) -> Vec<(String, serde_json::Value)>;

pub struct Identity { pub kind: AppKind, pub id: String, pub unit: Option<String> }
pub fn identify(cgroup: &str, exe: Option<&str>) -> Identity;

pub struct Config { pub vulnerabilities: VulnConfig, pub notifications: NoticeConfig, pub drift: DriftConfig, pub sensors: SensorConfig }
pub fn parse_config(text: &str) -> Result<Config, ConfigError>;   // Config::default() when the file is absent

pub fn rfc3339(time: std::time::SystemTime) -> String;            // "2026-12-24T10:02:11Z"
pub fn parse_rfc3339(text: &str) -> Option<std::time::SystemTime>;
pub fn is_protected(unit: &str) -> bool;
```

Decisions:

- `replace`: the first call, and the first call after `set_unavailable`, move the area to `Ready`, add 1 to the revision and return `Fresh`, even with no item. Later calls return `Unchanged` when nothing differs; otherwise revision + 1 and `Changes`, removals first, then upserts in key order. `set_unavailable` adds 1 to the revision when the state changed.
- `snapshot`: items in key order; stops before item 2049 or before the encoded message would pass 1 MiB, and sets `truncated`.
- `identify`: take the last component of the cgroup path and undo systemd escapes (`\x2d`). `app-flatpak-<id>-<digits>.scope` → `Flatpak`; `app-calisto-<id>-<digits>.scope` → `Profile`; `app-<id>-<digits>.scope` and `app-<id>@<x>.service` → `Desktop`, the id taken whole; `<name>.service`, `.socket`, `.timer`, `.mount` not starting with `app-` and not `user@…` → `Unit` with `unit = name`; otherwise `Exe` with `id = exe` when given, else `Unknown`.
- Config keys, all optional, unknown keys refused: `[vulnerabilities] enabled = true, fetch = true, interval_hours = 24` (1 to 168); `[notifications] advisories = true, drift = true`; `[drift] setuid_scan = true`; `[sensors] v4l2_scan = true`.
- Protected units (DESIGN.md section 8): `greetd.service`, `systemd-logind.service`, `dbus.service`, `dbus-broker.service`, `polkit.service`, `NetworkManager.service`, `systemd-resolved.service`, `systemd-journald.service`, any `user@*.service`, `niri.service`, `celestina.service`, `calistod.service`, `calisto-session.service`.

- [ ] Tests (`cargo test -p calisto-core store`, `identity`, `config`, `time`, `protected`):
  - `first_replace_is_fresh_even_when_empty`, `identical_replace_is_unchanged`, `changes_reproduce_the_new_state` (apply the returned changes to the old map, compare), `replace_after_unavailable_is_fresh`, `every_state_change_advances_the_revision`.
  - `snapshot_stops_at_2048_items_and_says_so`, `snapshot_stops_before_one_mebibyte`.
  - `identify` table: `…/app.slice/app-flatpak-com.example.Chat-4211.scope` → Flatpak `com.example.Chat`; `…/app-org.example.Edit-9.scope` → Desktop; `…/app-foo\x2dbar-3.scope` → Desktop `foo-bar`; `/system.slice/sshd.service` → Unit; `/user.slice/user-1000.slice/session-2.scope` with exe → Exe; no exe → Unknown.
  - `config_refuses_an_unknown_key`, `config_refuses_interval_zero`, `absent_file_is_the_default`.
  - `rfc3339_round_trips` for 1970-01-01, 2024-02-29, 2026-12-24T23:59:59Z.
  - `every_protected_unit_is_protected`, `sshd_is_not_protected`.
- [ ] Commit: `Add the area store, identity, configuration and time`.

### F1.3: Service and command-line skeleton

**Files:** `crates/calisto-session/{Cargo.toml,src/{lib,main,socket,broker,child,log,proc,pacman,desktop}.rs,src/sources/mod.rs}`, `crates/calisto-cli/{Cargo.toml,src/{main,args,client}.rs}`.

**Consumes:** F1.1, F1.2. **Produces:**

```rust
// calisto-session
pub fn socket_path() -> Result<PathBuf, SocketError>;      // $CALISTO_SOCKET, else $XDG_RUNTIME_DIR/calisto.sock
pub struct Publisher;                                       // Clone; what a source holds
impl Publisher {
    pub fn publish<T: Item>(&self, items: &[T]);
    pub fn unavailable(&self, area: Area, reason: &str);
    pub fn detail(&self, area: Area, detail: Option<&str>);
    pub fn disabled(&self, area: Area);
}
pub struct Context { pub config: Config, pub publisher: Publisher, pub shutdown: Arc<AtomicBool>, pub state_dir: PathBuf }
pub trait Source { fn area(&self) -> Area; fn spawn(self: Box<Self>, ctx: Context) -> std::thread::JoinHandle<()>; }
pub fn sources(config: &Config) -> Vec<Box<dyn Source>>;    // sources/mod.rs; each area chunk adds its line

pub struct ChildSpec<'a> { pub argv: &'a [&'a str], pub stdout_cap: usize, pub deadline: Duration }
pub fn run_child(spec: &ChildSpec, shutdown: &AtomicBool) -> Result<Vec<u8>, ChildError>;   // ChildError::{Missing, Failed{code}, TooLarge, TimedOut, Io}
pub struct StreamChild;                                     // a long-lived child read in pieces (pw-dump --monitor)
impl StreamChild { pub fn spawn(argv: &[&str]) -> Result<Self, ChildError>;
                   pub fn read(&mut self, buffer: &mut Vec<u8>, wait: Duration) -> Result<usize, ChildError>;   // Ok(0): nothing yet
                   pub fn stop(self); }

// adapters every area shares (proc.rs, pacman.rs, desktop.rs)
pub fn own_pids(proc_root: &Path, uid: u32) -> Vec<u32>;
pub fn fd_links(proc_root: &Path, pid: u32) -> Vec<String>;                  // link targets, at most 4096 per process
pub fn app_of_pid(proc_root: &Path, pid: u32) -> AppRef;
pub fn package_owners(paths: &[String]) -> BTreeMap<String, String>;         // `pacman -Qo`, batches of 200, LC_ALL=C
pub fn installed_packages() -> Result<BTreeMap<String, String>, ChildError>; // `pacman -Q`
pub fn foreign_packages() -> Result<BTreeSet<String>, ChildError>;           // `pacman -Qm`
pub fn display_name(data_dirs: &[PathBuf], desktop_id: &str) -> Option<String>;   // `Name=` of <id>.desktop, 64 KiB cap

// calisto-cli
pub enum Command { Status, Area(Area), Watch(Vec<Area>), CheckConfig, Version, Help }
pub struct Args { pub command: Command, pub json: bool, pub config: Option<PathBuf> }
pub fn parse_args(args: impl Iterator<Item = String>) -> Result<Args, ArgsError>;
pub fn request(socket: &Path, request: &Request) -> Result<Message, ClientError>;            // ClientError::NotRunning when connect fails
pub fn subscribe(socket: &Path, areas: &[Area], on: &mut dyn FnMut(Message) -> bool) -> Result<(), ClientError>;
```

Decisions:

- Read `MELIBEA/src/service.rs` (sibling repository, MIT, the author's) for the broker shape: one broker thread, an `mpsc` command queue, per-connection threads. Reimplement; the items differ.
- Socket: mode `0600` set before `listen` (create under a `0700` umask). An existing path that is a regular file, or a socket that accepts a connection, is an error; a dead socket is removed.
- Connection: read up to 64 KiB + 1 until `\n` with a 2 s timeout; one request; at most 64 live connections, the 65th receives `busy`.
- Broker commands: `Publish`, `Unavailable`, `Detail`, `Disabled`, `Hello`, `Get`, `Subscribe`, `Drop(subscriber)`. `Get` on a `Starting` area waits up to 2 s for its first publish, then answers `unavailable`.
- Subscriber: a bounded queue of 256 messages and a writer thread with a 2 s write timeout. A full queue or a failed write drops the subscriber. On `Subscribe` the broker enqueues one snapshot per area (or `unavailable`) before any later change of that area.
- Area command names in `calisto`: `status`, `vulns`, `services`, `listeners`, `sensors`, `permissions`, `drift`, `watch [area…]`, `check-config`, `version`, `help`. `--json` prints each received message line as it arrived. Exit codes: 0, 1 (error), 2 (usage).
- `calisto-session [--config PATH]`. No signal handling: the default `SIGTERM` action ends it and systemd's cgroup kill ends its children. An invalid configuration is a fatal start error that names the key.
- `app_of_pid`: cgroup and exe through `identify`; `name` from `display_name` for `flatpak` and `desktop` kinds, the unit name for `unit`, the executable's file name for `exe`; `package` for `exe` from `package_owners`. `pacman -Qo` output parses at ` is owned by `; an unowned path has no entry. Owners are cached by path and modification time.
- `display_name` searches `$XDG_DATA_HOME/applications`, each `$XDG_DATA_DIRS/applications`, and both Flatpak `exports/share/applications`.
- F1.3 registers one test-only source so the skeleton is testable; no real area yet.

- [ ] Tests (`cargo test -p calisto-session broker`, `socket`, `child`; `cargo test -p calisto-cli args`), each service test on a socket in a temporary directory:
  - `a_regular_file_at_the_socket_path_is_refused`, `a_dead_socket_is_replaced`, `a_live_socket_is_refused`, `the_socket_mode_is_0600`.
  - `hello_lists_every_area_with_its_state`.
  - `get_waits_for_the_first_publish_then_answers`, `get_on_an_unavailable_area_answers_unavailable`.
  - `a_subscriber_during_a_burst_ends_with_the_final_state`: publish 500 changing snapshots from one thread while 20 clients subscribe at random moments; each client applies what it received; all equal the last published state. (Review Focus 1.)
  - `a_stuck_subscriber_is_dropped_and_others_continue`: one client never reads; publish until its queue fills; a second client still receives; the broker's subscriber count falls by one. (Review Focus 2.)
  - `the_65th_connection_is_busy`, `a_request_without_newline_times_out`.
  - `run_child_kills_a_child_past_its_deadline` (`sleep 30`, deadline 200 ms), `run_child_refuses_output_past_the_cap` (`yes`), `a_missing_program_is_missing`, `a_stream_child_delivers_pieces_and_stops`.
  - `app_of_pid_reads_a_fake_proc_tree` (one Flatpak scope, one service, one bare executable), `fd_links_stop_at_4096`.
  - `pacman_owner_lines_parse` (`/usr/lib/systemd/system/sshd.service is owned by openssh 9.9p1-1`), `an_unowned_path_has_no_package`, `display_name_reads_the_name_key`.
  - `parse_args` table: no arguments → `Status`; `vulns --json`; `watch sensors listeners`; `watch nonsense` → usage error.
- [ ] Commit: `Add the session service skeleton and the command line`.

### F1.4: Area `permissions`

**Files:** `crates/calisto-core/src/{flatpak,portal}.rs`, `crates/calisto-session/src/sources/{flatpak,portal}.rs`, one line in `sources/mod.rs`.

**Produces:**

```rust
// calisto-core
pub struct KeyFile;                                            // section -> key -> raw value
pub fn parse_keyfile(text: &str) -> KeyFile;                   // never fails; skips lines it cannot read
pub struct EffectivePermission { pub permission: String, pub value: Vec<String>, pub set_by: SetBy }
pub fn effective(metadata: &KeyFile, global: Option<&KeyFile>, app_override: Option<&KeyFile>) -> Vec<EffectivePermission>;
pub fn is_broad(permission: &str, value: &[String]) -> bool;
pub fn flatpak_items(app: &AppRef, permissions: &[EffectivePermission]) -> Vec<PermissionItem>;
pub fn orphan_item(id: &str, override_file: &KeyFile) -> PermissionItem;
pub fn portal_items(table: &str, id: &str, grants: &BTreeMap<String, Vec<String>>, installed: &dyn Fn(&str) -> bool) -> Vec<PermissionItem>;
// calisto-session
pub fn collect_flatpak(installations: &[PathBuf], overrides: &Path) -> Vec<PermissionItem>;
pub fn collect_portal(connection: &zbus::blocking::Connection, installed: &dyn Fn(&str) -> bool) -> Result<Vec<PermissionItem>, SourceError>;
```

Decisions:

- Permissions reported per application: `shared`, `sockets`, `devices`, `features`, `filesystems`, `persistent` from `[Context]`; `session_bus` and `system_bus` as `name=policy` strings. One item each, key `flatpak:<id>:<permission>`; an empty effective list yields no item.
- Layers apply in the order metadata, global override, application override. A value prefixed `!` removes it. `set_by` is the last layer that changed the key: `app`, `global` or `user`.
- Broad: `devices` contains `all`; `filesystems` contains `host`, `host-os`, `host-etc` or `home`, with or without a `:ro`, `:rw`, `:create` suffix; `sockets` contains `x11`, `session-bus` or `system-bus`; `session_bus` grants `talk` or `own` on `org.freedesktop.Flatpak` or on a name ending in `*`.
- Orphan: an override file whose id has no installed application. Key `flatpak:<id>:override`, `permission = "override"`, `value` = the `section.key` names it sets, `set_by = "user"`, `installed = false`, `broad` by the rules above applied to its own values.
- Application ids come from directory names and are accepted only when they match `[A-Za-z0-9_.-]{1,255}` with at least one dot and no leading dot; anything else is skipped. Metadata and override files are read with a 256 KiB cap. `name` comes from the application's exported desktop file `Name=` when readable, else the id's last segment.
- Portal items: key `portal:<table>:<id>:<app>`, `source = "portal"`, `permission` = `<id>` for table `devices`, else `<table>`; `value` = the grant list; `set_by = "user"`; `broad = false`; `installed` by the callback (an empty application id means the host and counts as installed). Tables per A5; a failing `List` is an empty table.
- The source polls the directories' modification times every 15 s and listens to the store's `Changed` signal; either triggers one recollection, coalesced to at most one per second. With no Flatpak installation directory and no session bus the area is `unavailable`; with one of the two it is `ready` and `detail` names the missing half (`no_flatpak` or `no_portal_store`).

- [ ] Tests (`cargo test -p calisto-core flatpak`, `portal`; `cargo test -p calisto-session sources::flatpak`):
  - `an_override_adds_and_a_bang_removes`: metadata `filesystems=xdg-download;`, override `filesystems=!xdg-download;/data` → `["/data"]`, `set_by` user.
  - `the_global_override_applies_before_the_application_one`.
  - `devices_all_is_broad`, `home_read_only_is_broad`, `fallback_x11_is_not_broad`, `talk_to_the_flatpak_portal_is_broad`.
  - `an_override_without_an_application_is_an_orphan`.
  - `a_keyfile_with_no_section_and_lines_without_equals_parses_to_what_it_can`, `invalid_utf8_is_read_lossily`.
  - `a_directory_named_dot_dot_is_skipped`, `a_metadata_file_over_the_cap_is_skipped` (temporary tree). (Review Focus 5.)
  - `portal_grants_become_one_item_per_application`, `a_grant_for_a_missing_application_is_not_installed`.
- [ ] Commit: `Add the permissions area`.

### F1.5: Area `sensors`

**Files:** `crates/calisto-core/src/pipewire.rs`, `crates/calisto-session/src/sources/sensors.rs`, one line in `sources/mod.rs`, `crates/calisto-core/tests/data/pw-dump-*.json`.

**Produces:**

```rust
// calisto-core
pub struct Graph;
impl Graph { pub fn apply(&mut self, objects: &[serde_json::Value]); pub fn uses(&self) -> Vec<SensorUse>; }
pub struct SensorUse { pub kind: SensorKind, pub node: u64, pub portal_app_id: Option<String>,
                       pub pid: Option<u32>, pub binary: Option<String>, pub name: Option<String> }
pub fn parse_stream(buffer: &mut Vec<u8>) -> Vec<Vec<serde_json::Value>>;   // drains every complete top-level array
// calisto-session
pub fn collect_sensors_once() -> Result<Vec<SensorItem>, SourceError>;      // `pw-dump`, for the offline read
pub fn video_holders(proc_root: &Path, uid: u32) -> Vec<(u32, String)>;     // (pid, device) of own processes holding /dev/video*; built on own_pids and fd_links
```

Decisions:

- `apply` keeps nodes, clients and links by id; an object with `info: null` removes that id; other types are ignored. At most 4096 objects are kept; beyond that new ones are dropped with one stderr line.
- A use exists per stream node `S` with a link in state `active` or `paused` from a source node `N` to `S`:
  - `S.media.class == "Stream/Input/Audio"` and `N.media.class == "Audio/Source"` → `microphone`. Classes ending in `/Internal` never count.
  - `S.media.class == "Stream/Input/Video"` and `N.media.class == "Video/Source"`: `screen` when `N`'s client binary starts with `xdg-desktop-portal`, else `camera`.
- The application of a use is `S`'s client. With `portal_app_id` set: `AppRef` kind `flatpak`, that id, `pid = null`. Otherwise `app_of_pid`; when that yields `unknown`, `name` comes from `application.name`.
- Key `pw:<node id>`, `via = "pipewire"` (`"portal"` when `kind` is `screen`). `since` is the time the service first saw the use.
- V4L2: every 10 s, when `sensors.v4l2_scan` is on, list own processes whose descriptors link to `/dev/video*`, excluding binaries `pipewire`, `wireplumber` and `pipewire-pulse`. Key `v4l2:<pid>:<device>`, `via = "v4l2"`, `kind = "camera"`.
- The source runs `pw-dump --monitor` through `StreamChild`; a top-level array that passes 8 MiB restarts the child. Child gone → `unavailable`, restart after 1 s, doubling to 30 s. `pw-dump` missing → `unavailable` with reason `pw-dump is not installed`, retried every 60 s.

- [ ] Fixtures: `pw-dump-idle.json` (camera node suspended, no stream), `pw-dump-microphone.json`, `pw-dump-camera.json`, `pw-dump-screen.json`, `pw-dump-flatpak-client.json`, built by hand from the fact sheet's property names; no machine-specific names.
- [ ] Tests (`cargo test -p calisto-core pipewire`; `cargo test -p calisto-session sources::sensors`):
  - `an_idle_graph_has_no_use`, `a_linked_input_stream_is_a_microphone`, `an_internal_stream_is_ignored`, `a_stream_from_a_portal_source_is_a_screen`, `a_flatpak_client_carries_its_application_id_and_no_pid`.
  - `removing_the_link_removes_the_use` (`{"id":N,"info":null}`).
  - `parse_stream_returns_complete_arrays_and_keeps_the_rest`: feed two arrays split at an arbitrary byte.
  - `a_missing_pw_dump_makes_the_area_unavailable`, `the_restart_delay_doubles_to_thirty_seconds` (pure function over the attempt count). (Review Focus 4.)
  - `video_holders_reads_a_fake_proc_tree`.
- [ ] Commit: `Add the sensors area`.

### F1.6: Areas `services` and `listeners`

**Files:** `crates/calisto-core/src/{units,procnet}.rs`, `crates/calisto-session/src/sources/{units,listeners}.rs`, two lines in `sources/mod.rs`.

**Consumes:** `own_pids`, `fd_links`, `app_of_pid`, `package_owners` (F1.3). **Produces:**

```rust
// calisto-core
pub struct UnitFacts { pub name: String, pub scope: Scope, pub description: String, pub fragment: Option<String>,
                       pub enabled: String, pub active: String, pub required_by: Vec<String>, pub listens: Vec<String> }
pub fn boot_closure(roots: &[&str], wants: &BTreeMap<String, Vec<String>>) -> BTreeSet<String>;
pub fn service_items(units: &[UnitFacts], at_boot: &BTreeSet<String>, owners: &BTreeMap<String, String>) -> Vec<ServiceItem>;
pub struct BoundSocket { pub proto: Proto, pub address: std::net::IpAddr, pub port: u16, pub inode: u64, pub uid: u32 }
pub fn parse_tcp(text: &str, v6: bool) -> Vec<BoundSocket>;     // LISTEN only
pub fn parse_udp(text: &str, v6: bool) -> Vec<BoundSocket>;     // local port != 0 and remote address zero
pub fn exposure(address: std::net::IpAddr) -> Exposure;
pub fn listener_items(sockets: &[BoundSocket], owners: &BTreeMap<u64, (u32, AppRef)>) -> Vec<ListenerItem>;
// calisto-session
pub fn collect_units(system: Option<&zbus::blocking::Connection>, user: Option<&zbus::blocking::Connection>) -> Result<Vec<ServiceItem>, SourceError>;
pub fn collect_listeners(proc_root: &Path, uid: u32) -> Vec<ListenerItem>;
pub fn socket_owners(proc_root: &Path, uid: u32) -> BTreeMap<u64, u32>;      // socket inode -> pid, own processes; built on own_pids and fd_links
```

Decisions:

- Units come from `org.freedesktop.systemd1` on both buses: `ListUnits` plus `ListUnitFiles`, kept when the name ends in `.service`, `.socket` or `.timer`, templates (`name@.service`) left out. Per kept unit read `Description`, `FragmentPath`, `UnitFileState`, `ActiveState`, `RequiredBy`, `WantedBy`, `BoundBy`, and `Listen` on socket units. Every call has a 5 s timeout and passes no interactive-authorisation flag. A bus that is absent yields that scope empty; both absent → `unavailable`.
- `required_by` is the union of `RequiredBy`, `WantedBy` and `BoundBy`, bounded with `required_by_more`. `listens` holds `<type>:<address>` from `Listen`.
- `at_boot`: the unit is in the closure of `Wants` and `Requires` from `default.target` (per scope), walked breadth-first over loaded units, at most 4096 visited.
- `package`: the owner of `FragmentPath` through `package_owners`; `null` for unowned or user-written files.
- Key `<scope>:<unit>`. `protected` from `is_protected`.
- The units source refreshes on systemd's `UnitFilesChanged` and `Reloading` signals and every 60 s, coalesced to one per 2 s.
- Listeners: `/proc/net/tcp`, `tcp6`, `udp`, `udp6`; addresses decode from hex in the kernel's per-word byte order. `exposure`: loopback (`127.0.0.0/8`, `::1`) → `loopback`; private, link-local and unique-local ranges → `lan`; the rest, including `0.0.0.0` and `::` → `any`. One item per (proto, address, port); key `<proto>:<address>:<port>`.
- Attribution: own processes only, through `/proc/<pid>/fd` links of the form `socket:[<inode>]`. Others get `app` and `pid` `null`. The area's `detail` is `own_only` and every item carries `attribution = "own_only"`.
- The listeners source rescans every 10 s.

- [ ] Tests (`cargo test -p calisto-core units`, `procnet`; `cargo test -p calisto-session sources::listeners`):
  - `the_boot_closure_follows_wants_and_requires`, `a_cycle_ends`, `the_closure_stops_at_4096`.
  - `a_template_unit_is_left_out`, `a_description_of_ten_thousand_characters_is_bounded`. (Review Focus 5.)
  - `a_listening_tcp_line_parses`, `a_connected_tcp_line_is_not_a_listener`, `an_ipv6_any_address_parses`, `a_short_line_is_skipped`. (Review Focus 5.)
  - `exposure` table: `127.0.0.53` loopback, `192.168.1.5` lan, `fe80::1` lan, `0.0.0.0` any, `::` any, `8.8.8.8` any.
  - `own_sockets_get_their_application_and_others_stay_null` against a fake `/proc` tree.
- [ ] Commit: `Add the services and listeners areas`.

### F1.7: Area `vulnerabilities`

**Files:** `crates/calisto-core/src/{vercmp,advisories}.rs`, `crates/calisto-session/src/sources/advisories.rs`, one line in `sources/mod.rs`, `crates/calisto-core/tests/data/tracker-*.json`.

**Produces:**

```rust
pub fn vercmp(a: &str, b: &str) -> std::cmp::Ordering;                       // alpm's rules: epoch, version, release
pub struct Group { pub name: String, pub packages: Vec<String>, pub status: String, pub severity: String,
                   pub kind: String, pub fixed: Option<String>, pub issues: Vec<String> }
pub fn parse_tracker(bytes: &[u8]) -> Result<Vec<Group>, AdvisoryError>;      // at most 8192 groups
pub fn findings(groups: &[Group], installed: &BTreeMap<String, String>, data_as_of: &str) -> Vec<VulnerabilityItem>;
```

Decisions:

- `vercmp` follows `alpm_pkg_vercmp`: split `epoch:version-release` (missing epoch is 0; a missing release compares equal to any); compare version and release with the rpm segment rule (alternating numeric and alphabetic segments, numeric beats alphabetic, longer numeric wins after stripping zeros).
- A finding exists for each (group, package) with the package installed and either `status == "Vulnerable"` and `fixed == null` (item `fixed = null`), or `fixed` present and `vercmp(installed, fixed) == Less` with status `Vulnerable` or `Fixed`. `Not affected` and `Unknown` yield nothing.
- Key `<AVG>:<package>`; `severity` lower-cased, anything unrecognised → `unknown`; `kinds = [type]`; `advisories` = `issues`, bounded; `source = "arch_tracker"`. AUR and Flatpak sources arrive in F2 and F3.
- The installed versions come from `installed_packages` (F1.3).
- Fetch: `curl --silent --show-error --fail --location --proto =https --max-time 20 --max-filesize 8388608 https://security.archlinux.org/issues/all.json`, stdout cap 8 MiB. The body is cached at `$XDG_STATE_HOME/calisto/tracker.json` (written to a temporary file, then renamed) with its fetch time; `data_as_of` is that time.
- Schedule: at start from the cache if present; a fetch when the cache is older than `interval_hours`; a recomputation without fetch when `/var/lib/pacman/local`'s modification time changes (checked every 60 s).
- Failure: a failed fetch or parse keeps the last good findings and logs one line; with no cache the area is `unavailable` with reason `advisory list not fetched`. `fetch = false` uses the cache only; `enabled = false` → `disabled`.

- [ ] Fixtures: `tracker-small.json` (six groups covering each rule), `tracker-html.txt`, `tracker-truncated.json`.
- [ ] Tests (`cargo test -p calisto-core vercmp`, `advisories`; `cargo test -p calisto-session sources::advisories`):
  - `vercmp` table: `1.0-1 < 1.0-2`, `1:1.0-1 > 2.0-1`, `1.2.3-1.1 > 1.2.3-1`, `1.0a < 1.0.1`, `1.10 > 1.9`, `1.0 == 1.0-5`, `2.0rc1 < 2.0`… taken from pacman's own test list; write at least 30 pairs.
  - `vercmp_agrees_with_the_system_binary`: the same pairs through `/usr/bin/vercmp`; skipped with a printed note when the binary is absent.
  - `a_vulnerable_group_without_a_fix_is_reported_unfixed`, `an_older_installed_version_is_reported_with_its_fix`, `an_up_to_date_package_is_not_reported`, `a_package_that_is_not_installed_is_not_reported`, `not_affected_is_ignored`.
  - `html_is_a_parse_error`, `truncated_json_is_a_parse_error`, `nine_thousand_groups_are_refused`.
  - `a_failed_fetch_keeps_the_last_findings`, `no_cache_and_no_fetch_is_unavailable` (the fetcher behind a trait, faked). (Review Focus 3.)
- [ ] Commit: `Add the vulnerabilities area`.

### F1.8: Drift, overview and notices

**Files:** `crates/calisto-core/src/{drift,overview}.rs`, `crates/calisto-session/src/{notify,copy}.rs`, `crates/calisto-session/src/sources/{drift,overview}.rs`, two lines in `sources/mod.rs`, a tap in `broker.rs`.

**Consumes:** every area's items through a broker tap: `Publisher`'s counterpart `pub fn tap(&self) -> Receiver<(Area, Vec<serde_json::Value>)>`, added here to `broker.rs`.

**Produces:**

```rust
pub struct Baseline { pub units: BTreeMap<String, String>, pub listeners: BTreeSet<String>, pub autostart: BTreeSet<String>,
                      pub foreign: BTreeSet<String>, pub setuid: BTreeSet<String>, pub grants: BTreeSet<String> }
pub fn diff(old: &Baseline, new: &Baseline, now: &str) -> Vec<DriftItem>;
pub fn expire(items: Vec<DriftItem>, now: std::time::SystemTime) -> Vec<DriftItem>;      // drops first_seen older than 30 days
pub fn listener_key(item: &ListenerItem, ephemeral: (u16, u16)) -> Option<String>;      // None for loopback or an ephemeral port (A4)
pub fn overview(states: &BTreeMap<Area, (AreaState, Vec<serde_json::Value>)>, now: std::time::SystemTime) -> OverviewItem;
pub fn notice_for(change: &Change, area: Area) -> Option<Notice>;                        // Notice { summary, body }
```

Decisions:

- `foreign` comes from `foreign_packages` (F1.3).
- Baseline parts and their drift kinds: unit files (`unit_added` for a new name, `unit_enabled` when the state becomes `enabled` or `enabled-runtime`); listeners by `listener_key` = `<proto>:<port>:<app id or "-">` (`listener_added`); `.desktop` files in `$XDG_CONFIG_HOME/autostart` and `/etc/xdg/autostart` (`autostart_added`); `pacman -Qm` names (`foreign_package_added`); setuid or setgid regular files under `/usr/bin`, `/usr/lib`, `/usr/local/bin`, walked once a day without following links, at most 200 000 entries (`setuid_added`); portal grants with a value other than `no` (`permission_granted`).
- Storage: `$XDG_STATE_HOME/calisto/baseline.json` and `drift.json`, each written to a temporary file and renamed. A missing baseline is recorded without producing drift. An unreadable or malformed file is renamed to `<name>.broken` and treated as missing, with one stderr line.
- A part is compared only when its area is `ready`; an unavailable area never looks like a mass removal or a mass addition after it returns.
- Removals update the baseline and produce no item.
- Drift key `<kind>:<subject>`; a kind and subject already present keeps its first `first_seen`.
- `overview`: counts per PROTOCOL.md and A3; `vulnerabilities.data_as_of` is the newest `data_as_of` among the findings, or the cache's time when there are none; `permissions.orphan` counts orphan overrides; `drift.last_day` counts items with `first_seen` in the last 24 h; a count is `null` when its area is not `ready`. Recomputed on every tap message, at most once per second.
- Notices through `org.freedesktop.Notifications.Notify`, application name `Calisto`, only for: an upsert in `vulnerabilities` of a key not seen before whose `fixed` is not `null` (switch `notifications.advisories`), and an upsert in `drift` of a new key (switch `notifications.drift`). A key already noticed is never noticed again: the keys live in `$XDG_STATE_HOME/calisto/noticed.json` (at most 4096, oldest dropped), and when that file is absent the first population is silent. At most 5 notices per minute; the rest collapse into one summary. A failed call is logged once and never retried.
- Copy, in `copy.rs` (Spanish): advisory summary `Paquete con fallo conocido`, body `{package} {installed}: hay arreglo en {fixed}`; drift summary `Cambio en el sistema`, body by kind: `Nuevo servicio: {subject}`, `{subject} arranca al inicio`, `Nuevo puerto abierto: {subject}`, `Nuevo programa de inicio: {subject}`, `Nuevo paquete del AUR: {subject}`, `Nuevo archivo con setuid: {subject}`, `Permiso concedido: {subject}`; collapse `{n} cambios más`.

- [ ] Tests (`cargo test -p calisto-core drift`, `overview`; `cargo test -p calisto-session notify`):
  - `the_first_baseline_produces_no_drift`, `a_new_enabled_unit_is_drift`, `a_removed_unit_is_not_drift`, `a_loopback_listener_is_not_drift`, `an_ephemeral_port_is_not_drift`, `a_known_item_keeps_its_first_seen`, `items_older_than_thirty_days_expire`.
  - `an_unavailable_area_is_not_compared` (units part skipped, baseline untouched).
  - `a_malformed_baseline_is_set_aside`.
  - `overview_counts_are_null_for_an_unready_area`, `drift_last_day_counts_only_the_last_24_hours`.
  - `no_notice_for_an_unfixed_finding`, `the_first_run_is_silent`, `a_restart_does_not_replay`, `the_sixth_notice_in_a_minute_collapses`.
- [ ] Commit: `Add drift, the overview and notices`.

### F1.9: Command-line views

**Files:** `crates/calisto-cli/src/{offline,copy}.rs`, `crates/calisto-cli/src/views/*.rs`, `main.rs`.

**Consumes:** F1.3 client, every item type, each `collect_*` function of F1.4 to F1.8 for the offline read.

**Produces:** `pub fn render(items: &[T], options: &RenderOptions) -> String` per area in `views/`, `pub fn render_status(overview: &OverviewItem, hello: &Hello, parts: &StatusParts, options: &RenderOptions) -> String`, `pub struct RenderOptions { pub width: usize, pub colour: bool, pub now: SystemTime }`.

Decisions:

- `status` matches the preview above line for line. It needs `overview` plus the names for two lines: it also gets `sensors` (who uses what) and `listeners` (the first three exposed ones) and `drift` (the newest item).
- Area tables, columns in order, widest text column truncated with `…` to fit `width` (terminal width, else 80):
  - `vulns`: `Paquete`, `Instalado`, `Arreglo`, `Gravedad`, `Aviso`. Fixable first, then by severity.
  - `sensors`: `Qué`, `Aplicación`, `Desde`, `Vía`.
  - `permissions`: `Aplicación`, `Permiso`, `Valor`, `Puesto por`; broad ones marked `amplio`; orphans under a heading `Ajustes de aplicaciones no instaladas`. `--all` shows every permission; the default shows broad ones and orphans.
  - `listeners`: `Puerto`, `Protocolo`, `Dirección`, `Alcance`, `Aplicación`. Exposed first. A footer `Solo se identifican tus procesos; el resto llega con calistod` when attribution is `own_only`.
  - `services`: `Unidad`, `Ámbito`, `Inicio`, `Estado`, `Paquete`, `Qué hace`. Default: `at_boot` only; `--all` shows every unit.
  - `drift`: `Cuándo`, `Qué`, `Detalle`, newest first.
- Relative times in Spanish (`hace 12 min`, `hace 3 h`, `ayer`, then `23 dic`). Severity words: `crítica`, `alta`, `media`, `baja`, `desconocida`. Exposure: `local`, `red local`, `cualquiera`.
- Empty states, one line each: `Ningún paquete instalado tiene un fallo conocido.`, `Nada usa la cámara, el micrófono ni la pantalla.`, and so on, one per area.
- `calisto-cli` depends on the `calisto-session` library for the direct read.
- Service not running: a first line `El servicio calisto-session está parado; lectura directa.` and the same tables from `collect_*`; `drift` shows the stored `drift.json` and updates nothing; `watch` then exits 1 with `watch necesita el servicio en marcha`.
- An area that is not ready prints `No disponible: <reason>` and the command exits 0.
- Colour only when stdout is a terminal and `NO_COLOR` is unset: red for `crítica` and `alta`, yellow for `amplio` and `cualquiera`. Never colour alone: the word is always there.
- `check-config` prints `Configuración válida` or the error with its key, exit 0 or 1.

- [ ] Tests (`cargo test -p calisto-cli views`): one exact-string test per view at width 80 and one at width 50, an empty-state test per view, `status_matches_the_preview` (the preview's numbers as input, the preview's text as the expected string), `status_names_an_unavailable_area`, `a_long_application_name_is_cut_with_an_ellipsis`, `no_colour_codes_without_a_terminal`.
- [ ] Commit: `Add the Spanish views of the command line`.

### F1.10: Install script, unit and documents

**Files:** `scripts/install.sh`, `contrib/systemd/calisto-session.service`, `config.example.toml`, `README.md`, `DESIGN.md`, `PROTOCOL.md`, `ROADMAP.md`, `AGENTS.md`, `docs/evidence/2026-12-f1.md`.

- [ ] `scripts/install.sh [--keep-target]`, modelled on Melibea's: `cargo build --release --locked --workspace`; install `calisto` and `calisto-session` into `${CALISTO_PREFIX:-$HOME/.local}/bin` through a temporary file and a rename; copy the unit to `${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/`; compare installed bytes with the build; remove `target/` unless `--keep-target`. It never enables, starts or restarts anything and prints the two commands that do.
- [ ] Unit: `Type=simple`, `ExecStart=%h/.local/bin/calisto-session`, `Restart=on-failure`, `RestartSec=2s`, `Nice=10`, `NoNewPrivileges=yes`, `WantedBy=default.target`. No unit requires it. No `ProtectSystem=`, `PrivateTmp=` or other option that needs a mount or user namespace: in a user unit they imply a user namespace, and nobody has checked under systemd that the service still reads `/proc/<pid>/fd` and `exe` of the user's other processes from inside one, which `listeners` and `sensors` need. This delivery starts no unit, so the unit stays minimal; hardening it is a follow-up after the author's first live run. A comment in the unit says so.
- [ ] `config.example.toml`: every key of F1.2 with its default, commented.
- [ ] Documents: write amendments A1 to A6 into DESIGN.md (6.7, 6.4, 7) and PROTOCOL.md (`overview`, the `hello` example's reason, the portal tables); README's reuse line loses `arch-audit`; ROADMAP F1 status `built, in the author's trial` and its exit line names `curl`, `pw-dump` and Flatpak; AGENTS.md's Checks section loses "There is no code yet". Run `stop-slop` on the changed prose.
- [ ] Evidence, short: model and reasoning per chunk, review rounds and defects found, number of full-check runs, and what nobody saw on a screen: the live socket, real PipeWire use, a real notification, the unit under systemd.
- [ ] Commit: `Add the install script, the user unit and the F1 documents`.

### F1.R: Final review

- [ ] `cargo fmt --all`, then the three checks of AGENTS.md, once.
- [ ] `/simplify` in the session.
- [ ] Review with `/code-review` on Opus 5.5, high: the branch against `main`, this plan, the preview and the Review Focus list. Second round only to reread the fixes.
- [ ] Report to the author: what was built, what stayed unseen, the install commands. Merge and push on their word.

## Left to the author after the merge

- Install and start: `scripts/install.sh`, then `systemctl --user enable --now calisto-session`.
- One live check per area that tests cannot reach: a call with the microphone open, a screen share, a new enabled unit.
- A week of `calisto status`; then PROTOCOL.md freezes.
