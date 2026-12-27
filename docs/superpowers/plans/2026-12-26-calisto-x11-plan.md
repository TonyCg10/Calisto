# Own X11 server per isolated application: implementation plan

**Goal:** an application that needs X11 runs isolated with an X server of its own, instead of being refused.
**Architecture:** `calisto-run` starts `xwayland-satellite` in a second bwrap (as it does `xdg-dbus-proxy`) and gives the application's box only that server's socket. The session decides when a profile gets it. Protocol v11.
**Stack:** Rust, bubblewrap, xwayland-satellite 0.8.3, Xwayland 26.1.
**Spec:** `2026-12-26-calisto-x11-design.md`. **Look:** variant A of the preview. Both approved by the author on 2026-12-26.
**Proof the shape works:** a spike, summed up in `docs/evidence/2026-12-x11.md`.

| Delivery | Repository | Chunks | Lands |
|---|---|---|---|
| E1 · Calisto 0.12.0 | this repository, base `508cad9`, branch `x11-own-server` | P1, P2, P3, P4 | first, one landing |
| E2 · Barita and Malaquita | Celestina, base: main with MAL-2 landed; suite unit, id free at opening | C1, C2, C3 | after 0.12.0 is installed, one landing |

E1 touches nothing of Celestina and today's clients keep refusing X11 on their own side, so E1 does not need MAL-2. E2 does. COH-2 edits Barita and Malaquita too: before opening E2 run `git worktree list`, and merge main after whichever lands first.

## Global constraints

- The session's X11 is never bound, offered or fallen back to. Any failure of the own server refuses the launch with today's notice.
- Protocol versions 1 to 10 and their fixtures do not change a byte.
- Files that do not use X11 stay byte-identical: `x11` is written in a profile and in `state.json` only when `true`. Both parsers deny unknown fields, so an older Calisto refuses only the profiles that use it; README says so.
- An X11 box gets no Wayland socket and no `WAYLAND_DISPLAY`.
- Texts a person reads are Spanish, exact, below. Repository text is English.
- Chunks: `cargo check -p <crate>` and `cargo test -p <crate> <filter>` only.
- No unit, service or package of the author's machine is touched.

## Decisions taken while planning

| # | Decision | Why |
|---|---|---|
| Q1 | An update, a rollback or a key acceptance changes `x11` by comparing versions: the new one needs it → `true`; the old one needed it and the new one does not → `false`; neither → stays as the person left it | Rolling back must undo the automatic change without losing a choice made by hand. Needs `State.x11` |
| Q2 | `profile_set x11 true` with the bridge missing is refused with `x11_required`; `false` always works | Otherwise it saves a profile that cannot open |
| Q3 | Calisto older than 0.12 under a new Barita: rows and refusals as today, last line «Necesita Calisto 0.12 o posterior.» | «falta xwayland-satellite» would be false |
| Q4 | The display number is chosen at launch, from 99 up | With network, libxcb tries the host's abstract socket first; Landlock answers `EPERM` and it does not try the file |

## Review focus

1. The host has a display `:99`: take the next free one.
2. The X server starts and dies before or after its handshake: refusal, or the application ends; never a hang over 5 s.
3. Two boxes at once, and the same profile twice: each has its own socket and server; closing one leaves the other.
4. A profile switched to Wayland by hand, then its AppImage updated: Q1 decides, and undo restores the exact text.
5. `calisto-run` killed: the X server's box goes too (`--die-with-parent`).

---

# E1 · Calisto 0.12.0

### P1 · Profile, box and protocol v11

**Files:** `crates/calisto-proto/src/{lib,profile_item,items,envelope}.rs`, `crates/calisto-core/src/profile/{file,mod,boxspec}.rs`, `crates/calisto-core/src/overview.rs`, `crates/calisto-session/src/{broker,sources/overview}.rs`, new `PROTOCOL-V11.md`, `proto/fixtures/v11/*.jsonl`.

**Produces**
- `SUPPORTED_VERSIONS` with 11, `LATEST_VERSION = 11`.
- `ProfileValues.x11: bool` with `#[serde(default)]`; `ProfileKey::X11` (`"x11"`); `OverviewProfiles.x11_ready: Option<bool>` (`default`, skipped when `None`).
- `boxspec.rs`: `pub const XWAYLAND_SATELLITE: &str = "/usr/bin/xwayland-satellite"`, `pub const XWAYLAND: &str = "/usr/bin/Xwayland"`, `pub struct XServer { pub display: u32, pub socket: PathBuf, pub listen_fd: u32 }`, `BoxSpec.x11: Option<XServer>`, `BoxSpec::x_server_argv(&self) -> Option<Vec<OsString>>`.
- `box_spec` fills `Some(XServer { display: 99, socket: <instance_dir>/x11/X99, listen_fd: 3 })` when `values.x11`; the launcher overwrites display, socket and fd.

**Box of the application, with `x11`**
- No `--bind` of `wayland_socket`. Adds `--dir /tmp/.X11-unix` and `--ro-bind <socket> /tmp/.X11-unix/X<n>`, after the `/tmp` tmpfs.
- Env: `DISPLAY=:<n>`, `XDG_SESSION_TYPE=x11`, no `WAYLAND_DISPLAY`.
- `ELECTRON_ARGS` becomes `fn electron_args(x11: bool) -> [&'static str; 2]`: `--no-sandbox`, `--ozone-platform=wayland` or `=x11`.

**Every box:** `--ro-bind-try /var/cache/fontconfig /var/cache/fontconfig`.

**Box of the server** (`x_server_argv`, in this order): the isolation words of `proxy_argv` through `/etc/ld.so.cache` (extract them into one private function), `--ro-bind-try /etc/X11 /etc/X11`, `--proc /proc`, `--dev /dev`, `--tmpfs /tmp`, `--dir /tmp/.X11-unix`, `--dir /run/w`; with `dri` the same nodes, `/sys/dev/char` and PCI roots as the application; `--bind <wayland_socket> /run/w/wayland-0`; env `XDG_RUNTIME_DIR=/run/w`, `WAYLAND_DISPLAY=wayland-0`, `PATH=/usr/bin`; `--`, `xwayland-satellite :<n> -ac -listenfd <fd>`. No home, no granted path, no bus, no Pulse, no network.

**File:** `wayland = true` stays mandatory and is still written: it says the profile reaches the compositor only through the restricted connection, which the X server uses. DESIGN's key table says so.

**Other crates:** the new field and key break exhaustive matches and struct literals in `calisto-session`, `calisto-cli` and `calisto-core`. P1 leaves the workspace compiling (`cargo check --workspace --tests`, once): `x11: false` in literals, the plain assignment in `profiles/actions.rs`, no grant in `appimage_cmd.rs`.

**Wire**
- `check_actions`: `profile_set` with key `x11` below 11 is `invalid_request`, "profile_set x11 needs protocol version 11".
- `strip_overview` below 11: `values.x11` out of `profiles` items, `profiles.x11_ready` out of `overview`. The arms are exclusive today: make sure a peer at 8 to 10 gets both the old and the new removals.
- `x11_ready` = both programs are files; the session's overview source sets it where it sets `panic`, and republishes when it changes.
- `PROTOCOL-V11.md`: status draft, same shape as V10. States: the three additions, Q2, that `x11_required` now means "needs X11 and the bridge is missing", that `profile_create`, `appimage_install` and `appimage_update` accept X11 applications when `x11_ready`, and that `x11` in `profile_candidates` and `appimage_inspected` keeps its shape.

**Steps**
- [ ] Failing tests:
  - `file.rs`: `x11_is_written_only_when_on` (render of `EXAMPLE` parsed is the same text; with `values.x11` the `[sockets]` section ends in `x11 = true`; it parses back equal).
  - `boxspec.rs`: `an_x11_box_has_no_wayland`, `a_wayland_box_has_no_display`, `the_x_server_box_has_no_home_network_or_bus`, `the_gpu_reaches_the_x_server_only_with_dri`, `an_electron_with_x11_asks_for_x11`, `every_box_has_the_font_cache`.
  - `envelope.rs`: `the_x11_key_needs_v11`. `broker.rs`: `peers_below_11_see_no_x11`, at versions 1, 8 and 10.
  - every v11 fixture line parses and writes back the same.
- [ ] Run them: `cargo test -p calisto-core x11`, `cargo test -p calisto-proto`, `cargo test -p calisto-session peers_below_11`. Expected: they fail.
- [ ] Implement; run again. Expected: pass, with the existing boxspec tests changed only by the font cache line.
- [ ] Commit `Give a profile an X server of its own, in the file, the box and protocol v11`.

### P2 · The launcher

**Files:** new `crates/calisto-run/src/xserver.rs`; `lib.rs`, `launch.rs`, `cleanup.rs`, `copy.rs`, `real.rs`; `tests/launch.rs`, `tests/exit.rs`.

**Consumes:** `BoxSpec.x11`, `x_server_argv`, the two constants. **Produces**
- `RunEnv.satellite: PathBuf`, `RunEnv.xwayland: PathBuf`, set in `run_env_from_process` from the constants.
- `pub fn free_display(dir: &Path, abstract_names: &str) -> Option<u32>`: first of 99..=599 with neither `<dir>/X<n>` nor `@/tmp/.X11-unix/X<n>` as a whole name in the text of `/proc/net/unix`.
- `pub fn start(host: &mut dyn Host, spec: &mut BoxSpec, bwrap: &Path) -> Result<Child, Refusal>`.
- `Cleanup.x_server: Option<Child>`, stopped before the proxy by the same code.

**Order in `launch`:** with `spec.x11`, `require` both programs beside `bubblewrap`, before anything is created. Start the server after the security context and the proxy, before the documents.

**`start`:** `mkdir_private` of `<instance_dir>/x11` (0700); bind a `UnixListener` on `X<n>`; spawn `x_server_argv` with `Reach::Namespace`, keeping the listener's descriptor; close our copy at once, so a dead server gives an error and not a wait. Ready = connect, send the 12-byte X11 setup (`6c 00 0b 00` and eight zeros), read a first byte `1`. 5 s in all (`proxy::READY`); on failure kill the group and wait.

**Copy:** `X_SERVER_NOT_READY = "Su servidor X11 no arrancó a tiempo."`; a missing program uses `missing_tool("xwayland-satellite", …)` or `missing_tool("Xwayland", …)`.

**Steps**
- [ ] Failing tests, fake host in `tests/launch.rs` (its `spawn` answers the setup on the inherited listener): `an_x11_profile_starts_its_server_before_the_box`, `without_the_bridge_nothing_is_created`, `a_silent_x_server_refuses_within_the_deadline`, `a_dead_x_server_refuses_at_once`, `the_x_server_stops_with_the_box`, `two_launches_have_two_sockets`; unit `a_taken_display_is_skipped` (file, abstract name, and `X990` not hiding `X99`).
- [ ] `tests/exit.rs`, real bwrap with `calisto-probe` in place of the server: from an X11 box with network the host's abstract socket is refused and `/tmp/.X11-unix` holds only its own; killing `calisto-run` ends both boxes. Skip with a message without `bwrap`, as its neighbours.
- [ ] Run `cargo test -p calisto-run`. Expected: the new ones fail. Implement. Expected: pass.
- [ ] Commit `Start an isolated application's own X server in a box of its own`.

### P3 · The session: create, set, install, update

**Files:** `crates/calisto-session/src/profiles/{mod,actions}.rs`, `crates/calisto-session/src/appimage/{jobs,inspect,tests}.rs`, `crates/calisto-core/src/appimage/{plan,store,tests}.rs`.

**Produces:** `ProfileEnv.x11_programs: [PathBuf; 2]` and `fn x11_ready(&self) -> bool`, read at each plan; `Image.x11: bool`; `State.x11: bool` (`default`, skipped when `false`), set by `describe`.

- `create`: a verdict sets `profile.values.x11 = true`; without the bridge, `x11_required`.
- `edit` for `ProfileKey::X11`: Q2.
- `jobs.rs` 299, 526 and 1216: refuse only without the bridge.
- `new_profile` takes `image.x11`; `launcher_files` applies Q1 with `installed.state.x11`. The change is in the same `FileOp::Profile`, so undo restores the previous text.

**Steps**
- [ ] Failing tests: `an_x11_entry_gets_its_own_server`; `an_x11_entry_is_refused_without_the_bridge` (the present test, with the programs missing); `x11_can_be_turned_off_but_not_on_without_the_bridge`; in `appimage/tests.rs` the five cases of Q1: needs → `true`; back → `false`; by hand `true` and neither needs → `true`; by hand `false` and both need → `true`; undo restores the text. An older `state.json` without `x11` parses and renders the same.
- [ ] Run `cargo test -p calisto-core appimage` and `cargo test -p calisto-session x11`. Expected: fail. Implement. Expected: pass.
- [ ] Commit `Isolate applications and AppImages that need X11`.

### P4 · Command line and documents

**Files:** `crates/calisto-cli/src/{profile_cmd,appimage_cmd,copy,client}.rs`, `views/profiles.rs`, `appimage_tests.rs`; `DESIGN.md`, `THREAT_MODEL.md`, `README.md`, `ROADMAP.md`, `Cargo.toml` (0.12.0), `docs/evidence/2026-12-x11.md`; this plan and its spec copied to `docs/superpowers/{plans,specs}/`, without links outside the repository.

- The client asks `overview` before it creates or installs an X11 application. `None` (older service) refuses.

| Where | Text |
|---|---|
| `perfil crear`, `appimage instalar`, before the question | `Necesita X11 ({motivo}): tendrá un servidor X11 solo para ella, sin ver las demás ventanas.` |
| Refusal, second line | `Falta «xwayland-satellite», que le daría uno propio. Instálalo y vuelve a intentarlo. Calisto no le da el X11 de tu sesión.` |
| `perfil ver`, Ventanas | `Wayland restringida` or `X11 propio · solo para ella` |
| Reason `x11_required` | `necesita X11 y falta «xwayland-satellite»` |

- DESIGN: D52 points to the new D62 (own server per box, never the session's); section 6 row X11 rewritten with the launch steps; `/var/cache/fontconfig` in the box table. THREAT_MODEL: T9 and row "Isolated application, X11", with the limits of the spec (clipboard with focus, the person's unsandboxed programs reach the private socket, an Xwayland flaw stays in its box with a restricted Wayland connection). ROADMAP: out of the F5 "Out" list. README: status 0.12.0, optional dependency, the older-Calisto note.

**Steps**
- [ ] Failing tests: the two present refusal tests with `x11_ready` false; new `an_x11_entry_says_it_gets_its_own_server` and its AppImage twin; `--json` refusal unchanged; `perfil ver` with and without `x11`.
- [ ] Run `cargo test -p calisto-cli x11`. Expected: fail. Implement. Expected: pass.
- [ ] Commit `Say in the command line when an application gets its own X11`.

### Close of E1
1. Once: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`.
2. `/simplify` in the session. `stop-slop` on the documents.
3. Nested proof, needed because this is the isolation boundary: recipe of the spike with the branch's `calisto-run` and throwaway `HOME`/`XDG_*`. Run `spy.py` as the application, with and without network: it must list no window of `victim.py`, read none of its keys and inject none. Then open Audacity, Dexed and Ryujinx. Result in the evidence.
4. P.R · final review with `/code-review`, up to 3 rounds. 5. The author asks for the merge, the push and the install.

---

# E2 · Barita and Malaquita

### C1 · `calisto-client` v11
**Files:** `celestina-rs/crates/calisto-client/src/{client,profiles,preview}.rs`, `fake/profiles.rs`, fixtures v11.
**Produces:** `MAX_VERSION = 11`; `ProfileValues.x11: bool` (`default`); `ProfileKey::X11`; `OverviewProfiles.x11_ready: Option<bool>` (`default`); `FakeSource::set_x11_ready(Option<bool>)`; in the fake, creating `audacity.desktop` follows it. `None` = service below v11.
- [ ] Tests: fixtures round trip; against a v10 service `x11` is never sent and `x11_ready` is `None`; the fake in its three states. `cargo test -p calisto-client`.
- [ ] Commit.

### C2 · Barita
**Files:** `barita/parts/src/copy_profiles.rs`, `permissions/{profile,profile_dialogs,profile_page,profile_tests}.rs`. `profile.rs` has 993 lines: the windows row goes to a new `permissions/profile_windows.rs`.
- `Some(_)`: one row «Ventanas», control `segmented` with `Wayland` and `X11 propio`, `mono` `sockets=wayland` or `sockets=x11`; choosing sends `profile_set x11`. With a profile that cannot be edited it is shown and does not act.
- `Some(false)` with `x11` on: extra line in warning colour. `None`: today's two rows.
- `blocked(candidate, x11_ready)`: X11 blocks only when not `Some(true)`. Dialogs as in the preview.

| Constant | Text |
|---|---|
| `WAYLAND_TEXT` (in this row) | `Por la conexión restringida: no puede capturar la pantalla ni leer el teclado de otras ventanas.` |
| `OWN_X11_TEXT` | `Tiene un servidor X11 solo para ella: no ve las demás ventanas ni lo que tecleas en ellas.` |
| `BRIDGE_GONE` | `Falta «xwayland-satellite»: sin él no se abre aislada.` |
| Row in the list | `Con su propio X11` / `Necesita X11: falta xwayland-satellite` |
| Confirm note | `Necesita X11: {lo pide su entrada del menú \| no sabe hablar Wayland}. Tendrá un servidor X11 solo para ella, sin ver las demás ventanas.` |
| Refusal title | `{app} no se puede aislar todavía` |
| Refusal, bridge missing | `Necesita X11, y falta el programa que le da uno propio. Instala «xwayland-satellite» y vuelve a intentarlo.` + `Calisto no le da nunca el X11 de tu sesión: desde ahí vería las demás ventanas X11 y lo que tecleas en ellas.` |
| Refusal, older Calisto | `Necesita X11. Necesita Calisto 0.12 o posterior.` |
| Notice after switching | `{app}: ventanas por Wayland` / `{app}: ventanas por su propio X11`, with today's «vale al volver a abrirla» when it runs |
| `Reason::X11Required` | `La versión nueva necesita X11 y falta «xwayland-satellite». No se instaló.` |

- [ ] Tests at 1000×680 and 640×420: the row in each of the three states; the control by keyboard sends one action; refused with the bridge gone; the list order; confirm note for both rules; both refusals. `cargo test -p barita-parts profile`.
- [ ] Commit.

### C3 · Malaquita
**Files:** `celestina-rs/crates/malaquita-core/src/appimage.rs`, `malaquita/src/appimage/{mod,sheet,tests}.rs`, `malaquita/src/copy.rs`.
- `sheet_action(inspected: &Inspected, x11_ready: Option<bool>)`: `NeedsX11` only when it needs X11 and the bridge is not `Some(true)`. The window already follows `Area::Overview`.
- With X11 and the bridge: a fact «Ventanas» · `X11 propio. Solo para ella: no ve las demás ventanas ni lo que tecleas en ellas.`
- `NeedsX11`, bridge missing: `Necesita X11, y falta «xwayland-satellite» para darle uno propio. No se puede instalar.`; older Calisto: `Necesita X11. Hace falta Calisto 0.12 o posterior.` `Reason::X11Required`: `Esta aplicación necesita X11 y falta «xwayland-satellite».`
- [ ] Tests: the sheet in the three states; `Instalar` present only with the bridge. `cargo test -p malaquita-core appimage`, `cargo test -p malaquita appimage`.
- [ ] Commit.

### Close of E2
`cargo fmt`; `python3 scripts/session-checks.py` for the projects touched, once; clippy and tests of `calisto-client`; `/simplify`; C.R with `/code-review`, up to 2 rounds; landing with `scripts/land-unit.py` if the author has asked. No smoke, no nest: the evidence says so.

**By hand, the author (one `VAL-BAR` and one `VAL-MAL` row):** isolate Audacity and open it from the menu; Decent Sampler and Ryujinx; menus, resize, copy and paste, drag and drop, scale of the real screen; switch Audacity to Wayland and back; undo; remove. Malaquita: the sheet of an AppImage that needs X11.

## Models (heuristic estimate)

| Chunk | Model | Effort | Why |
|---|---|---|---|
| P1 | Opus 5.6 | medium | Shape of the isolation boundary and its negative tests |
| P2 | Opus 5.6 | medium | Launcher: descriptors, order, cleanup |
| P3, P4 | Sonnet 5.6 | medium | Determined above, existing patterns |
| P.R | Fable 5.2 | high | Security boundary, not the implementer; the author allows it for critical security |
| C1, C2, C3 | Sonnet 5.6 | medium | Look approved, existing pieces |
| C.R | Opus 5.6 | high | Not the implementer |

One session per delivery. In E1 the session does P1 and P2 itself and delegates P3 and P4.
