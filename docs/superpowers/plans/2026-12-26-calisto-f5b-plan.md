# F5 delivery B plan: Calisto 0.10.0 (AppImage) and Barita's origin block

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development (chunks marked subagent) or
> superpowers:executing-plans (chunks marked session). Steps use checkbox (`- [ ]`) syntax.

**Status:** approved by the author, 2026-12-26 (with Q1, E2 and the model table).
**Goal:** install, update, roll back and remove a type 2 AppImage without executing it, and run it in an F5-A profile,
with protocol v9 for Malaquita and Barita.
**Spec:** `/home/toni/CODIGO/docs/planes/2026-12-26-calisto-f5b-appimage-design.md` (B1–B4, P1–P4, N1–N16, Q1; section
numbers below are the spec's). Executors read it whole. Spec and plan move to `CALISTO/docs/superpowers/{specs,plans}/`
in E1's first commit.
**Look:** `/home/toni/CODIGO/docs/planes/2026-12-26-calisto-f5b-preview-artefactos/index.html` (approved 2026-12-26).
**Base:** CALISTO `main` 30c7801 (0.9.0, protocol v8). F5-A spec and plan on `main` describe the profile code this
builds on: `crates/calisto-core/src/profile/`, `crates/calisto-run/`, `crates/calisto-session/src/profiles/`.

## Deliveries

| Delivery | Repository, branch | Chunks | Lands |
|---|---|---|---|
| E1 · Calisto 0.10.0 | CALISTO, `f5b-appimage` | C0 facts · C1 protocol v9 · C2 reader · C3 image rules · C4 store and plans · C5 profile and launcher · C6 session · C7 command line · C8 exit tests and documents | One merge to `main` when the author says |
| E2 · Barita profiles and AppImage | CELESTINA, next free Barita unit id | F5-A plan's B1–B4, then B5 client v9 · B6 origin block, banners, proposals · B7 key review | One `land-unit.py`, after E1 is on `main` |

Two landings because there are two repositories. E2 carries F5-A's Barita delivery (B1–B4 of the F5-A plan, not
started on 2026-12-26) and F5-B's together: one Celestina landing (author, 2026-12-26). Malaquita's door (spec 9) is Malaquita's
program, not this plan. At most two sessions compile at a time.

## Global constraints

- Calisto depends on no other project. Protocol v1–v8 documents and fixtures stay byte-identical. N = 9 unless
  another version lands first: then renumber (`PROTOCOL-V<N>.md`, `proto/fixtures/v<N>/`) and the workspace minor.
- **Never execute an AppImage.** No test, chunk or session runs a sample or a fixture's runtime, makes one
  executable, or runs an extracted `AppRun` outside a test box over fixture content. The samples of C0 are read only.
- **The live machine.** No session installs an AppImage, creates a profile or entry under the author's real
  `~/.config/calisto/`, `~/.local/share/calisto/`, `~/.local/share/applications/`, uses the real trash, runs `sudo`,
  installs anything or restarts `calisto-session`. Tests use temporary `XDG_*` directories and a temp trash.
- Network: no test reaches the internet. Update tests use a local TLS server on 127.0.0.1 with a test CA given to curl
  through an argument the test injects (`--cacert`), never through the environment of production code.
- New workspace dependency, justified in `Cargo.toml`: `backhand` (`default-features = false`, features for gzip, xz,
  zstd, lz4), only in `crates/calisto-appimage`. Stop and ask the author if C0 measures more than 25 new crates or an
  unbundled C library. Nothing else: JSON through `serde_json`, SHA-256 as `calisto-core::sha256`, SHA-1 written in
  `calisto-appimage` (≈ 80 lines, test vectors from FIPS 180-1), HTTP through `curl`, OpenPGP through `gpg`/`gpgv`.
- New crate `crates/calisto-appimage` (lib + bin `calisto-appimage-read`; depends on `calisto-proto`, `calisto-core`
  (pure `profile::exec` and `profile::x11`, no new deps there) and `backhand`). `calisto-core` and `calisto-run` never
  depend on it.
- Children: fixed argv, `calisto-core::child` bounds (deadline, capped output, own process group). `gpg`, `gpgv` and
  `calisto-appimage-read` run in bubblewrap with `--unshare-all --disable-userns --die-with-parent --new-session
  --clearenv`, `/usr` read-only and only the fds and directories the spec names.
- Bounds (spec 5–6): file 2 GiB; tree 8 GiB, 200 000 inodes, depth 64, name 255 bytes; sections 64 KiB; `.upd_info`
  1 KiB; icon 1 MiB; reader report 1 MiB; `.zsync` 64 KiB; GitHub JSON 1 MiB; download `Length` + 1 MiB; `state.json`
  64 KiB; gpg 10 s; curl connect 30 s, 5 redirects, HTTPS only; `job` published at most twice a second.
- Chunk checks only: `cargo check -p <crate>`, `cargo test -p <crate> <filter>`, `CARGO_BUILD_JOBS=3`. Battery once per
  delivery: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- No smoke, no nest, no screenshots. The VAL rows are the live proof.
- Repo text English; Spanish copy in each crate's `copy.rs`, word for word from the preview's section 5. Every new
  file starts with a header comment. No `unsafe`, no production `unwrap`/`expect`/`panic!`.
- Subagent prompts start with "Responde en modo caveman: frases cortas, sin relleno", carry their chunk text and
  these constraints, and say: no battery, no clippy, no landing documents, no plans, never run an AppImage; report
  what was not done or not checked.

## Review focus

1. An image whose squashfs writes through a symlink it created (`a -> /home/u`, then `a/.bashrc`): the writer never
   follows a link under `/out`. Test C2 `a_symlink_then_file_through_it_is_refused`.
2. A section table that points past the end, overlaps the payload, or a huge `e_shnum`: refused without reading
   beyond the cap. Test C2 `hostile_elf_headers_are_refused` (table of 6 cases).
3. Update while the app is open: the open box keeps its tree; the old tree is deleted only after the last instance
   exits; panic during that time starts the new `current`. Test C6 `update_with_a_running_instance_defers_cleanup`.
4. The session dies mid-update (after extract, before switch): the next start finds `v<new>` without a switch record,
   deletes it, and `current` is untouched. Test C6 `an_interrupted_update_is_rolled_back_at_start`.
5. A downloaded file that is a valid AppImage of another app (different entry name): refused `mismatch`, never
   installed under the old name. Test C4 `an_update_for_another_app_is_refused`.

## E1 chunks

Worktree: `git -C /home/toni/CODIGO/CALISTO worktree add ../CALISTO-f5b -b f5b-appimage main`.

### C0 · Facts before code (session; samples approved by the author on 2026-12-26)

- [ ] `mkdir /home/toni/CODIGO/spikes/calisto-f5b/muestras` (new, empty). For each sample, `curl -sIL` first and
  record the final URL and `Content-Length`; download with `curl -fL --proto =https -o`; never `chmod +x`:
  1. appimagetool `appimagetool-x86_64.AppImage`, latest release of github.com/AppImage/appimagetool (≈ 10 MB);
  2. Obsidian, latest `Obsidian-<v>.AppImage` of github.com/obsidianmd/obsidian-releases (≈ 120 MB);
  3. Krita, latest stable `krita-<v>-x86_64.AppImage` from download.kde.org/stable/krita/ (≈ 200–300 MB).
  If one is over 400 MB, skip it and say so.
- [ ] Throwaway reader in `spikes/calisto-f5b/probe/` (Rust, backhand) run as the user, never on the samples as
  programs: magic, `e_machine`, payload offset rule (5.1), sections present and sizes, `.upd_info` text, squashfs
  compression, inode count, tree size, root `.desktop`, icon, Electron markers, `X-AppImage-Version`.
- [ ] Signature digest rule (6.1): apply the AppImage spec's rule with `gpg`/`gpgv` (in bubblewrap) to each sample
  that carries `.sha256_sig`. If none does, write that down; C4's fixtures then sign a fixture image by that rule with a
  throwaway key (never with appimagetool, which would mean running it).
- [ ] `cargo tree -p probe -e normal | wc -l` and the list of `-sys` crates: N1 threshold.
- [ ] Record everything in `docs/evidence/2026-12-f5b.md` (E1 branch). Stop and ask the author if N1 fails, or if no
  sample matches the offset rule or the compression list.

### C1 · Protocol v9 (subagent)

**Files:** modify `crates/calisto-proto/src/{lib,area,envelope,hello,items,action,message}.rs`; create
`crates/calisto-proto/src/appimage_item.rs`, `proto/fixtures/v9/{hello,appimages,appimage_inspect,appimage_check,act,result,overview,errors}.jsonl`,
`PROTOCOL-V9.md` (spec 8 as the v8 document's shape).

**Produces:** `LATEST_VERSION = 9`; `Area::Appimages` (`min_version` 9); `AppimageItem` and nested `Signature`,
`SignatureState::{Signed, Unsigned}`, `Update { kind: UpdateKind::{Zsync, Github, None}, line, r#where, checked_at,
available, error }`, `Previous`, `Review { version, kind: ReviewKind::{KeyChanged, UnsignedAfterSigned}, fingerprint,
uid, since }`, `Scan { state: ScanState::{Clean, NotScanned, Detected}, at, detail }`, `Proposal { key: ProfileKey,
why }`, `Job { kind: JobKind, phase: JobPhase, done, total }` exactly as spec 8.1; `Request::{AppimageInspect { path },
AppimageCheck { name: Option<String> }}` and answers `Inspected {…}` (8.2), `Checked { results }`;
`Action::{AppimageInstall { path, grants: Grants { network, dri, pulseaudio } }, AppimageUpdate { name },
AppimageRollback { name }, AppimageRemove { name }, AppimageKeyAccept { name, fingerprint: Option<String>, typed },
AppimageKeyReject { name }, AppimageCancel { name }, AppimageDismiss { name }}` (install carries `sha256` and
`replace`, N11); `AppimageItem.last_failure`; `result` `accepted` with `job` for the three long actions (N10); the
`Reason`s of spec 8 including `changed_since` and `appimage`; effect targets `appimage`, `trash`;
`OverviewAppimages { count, updates, reviews }`.

**Tests:** round trip of every v9 fixture line; v1–v8 `hello` lists no v9 area or kind and their fixtures are
unchanged byte for byte; a name outside `[a-z0-9][a-z0-9-]{0,62}` and a relative `path` are `invalid_request`.

Run: `cargo test -p calisto-proto v9` → PASS.

### C2 · Reader and extraction: `calisto-appimage` (subagent, high effort)

**Files:** create `crates/calisto-appimage/{Cargo.toml,src/lib.rs,src/elf.rs,src/extract.rs,src/report.rs,src/bin/calisto-appimage-read.rs,tests/reader.rs,tests/fixture.rs}`.

**Produces:**
- `elf::probe(file: &File) -> Result<Probe { arch, payload_offset, upd_info: Option<String>, sig: Option<Vec<u8>>,
  key: Option<Vec<u8>>, sig_ranges: [Range<u64>; 2] }, ReadError>` (spec 5.1; `ReadError` maps 1:1 to the v9 reasons).
- `extract::extract(file: &File, offset: u64, out: &Dir) -> Result<Counts { files, dirs, links, skipped, bytes },
  ReadError>` (5.2 rules; writes with `openat`/`O_NOFOLLOW` through `rustix`).
- bin `calisto-appimage-read --report` (fd 3 = image, `/out` = target): runs probe, extract, then C3's `inspect_tree`,
  prints `report::Report` as one JSON line on stdout.
- `tests/fixture.rs`: `build_image(spec: FixtureSpec) -> Vec<u8>` (stub ELF with `AI\x02`, sections, backhand-written
  squashfs; the stub's text writes `$MARKER` if executed, used by C8).

**Tests:** `type2_fixture_extracts_byte_for_byte`; `type1_and_plain_elf_are_refused`; `hostile_elf_headers_are_refused`
(offset past end, overlap with payload, `e_shnum` 65 535, section 70 KiB, wrong machine, truncated squashfs);
`a_symlink_then_file_through_it_is_refused`; `dotdot_and_slash_names_are_refused`; `device_nodes_are_skipped_and_counted`;
`setuid_bits_are_cleared`; `hard_links_become_copies`; `inode_and_size_caps_refuse` (200 001 inodes; 8 GiB by a sparse
declared size); `unknown_compression_names_itself`.

Run: `cargo test -p calisto-appimage reader` → PASS.

### C3 · Image rules (subagent)

**Files:** create `crates/calisto-appimage/src/{entry,icon,version,electron,x11,propose,updinfo,zsync,sha1}.rs`,
`tests/rules.rs`.

**Produces:** `inspect_tree(root: &Dir) -> Result<TreeFacts { entry_file, entry: DesktopFacts, icon: Option<PathBuf>,
version: Option<String>, electron: Option<Vec<String>>, x11: Option<X11Rule>, proposals: Vec<Proposal> }, ReadError>`
(5.3–5.6; `Exec` through `calisto_core::profile::exec`, the X11 verdict through `calisto_core::profile::x11`; the
program's arguments kept minus `--no-sandbox` and `--disable-gpu-sandbox`, N12);
`updinfo::parse(&str) -> UpdateSource::{Zsync { url }, Github { owner, repo, tag, pattern }, None { line }}`;
`zsync::parse_header(&[u8]) -> Result<Control { filename, url, sha1: [u8; 20], length }, ReadError>`;
`sha1::digest(reader) -> [u8; 20]`.

**Tests:** `one_root_entry_or_refused`; `icon_search_order` (root png, `.DirIcon` svg, hicolor 256, none);
`version_sources_in_order`; `electron_markers` (app.asar + libnode; package.json alone is not enough);
`x11_rule_on_trees` (qwayland plugin → none; libX11 only → `LoadsX11Only`; script AppRun → none);
`proposals_name_the_file` (each row of the 5.6 table); `updinfo_table` (zsync, gh latest, gh tag, pling → None, garbage);
`zsync_header_relative_url_and_cap`; `sha1_fips_vectors`.

Run: `cargo test -p calisto-appimage rules` → PASS.

### C4 · Store and plans: `calisto-core::appimage` (subagent, high effort)

**Files:** create `crates/calisto-core/src/appimage/{mod,store,sig,plan}.rs`; modify `crates/calisto-core/src/lib.rs`,
`journal.rs` (record kind for store switches), `profile/validate.rs` (forbid `$XDG_DATA_HOME/calisto/appimages`).

**Produces:**
- `store::Layout::new(data_home) ` with paths of spec 6.4; `store::State` (de)serialised bounded JSON; `switch(layout,
  to: Version) -> io::Result<Switch { before, after }>` (symlink swap with `rename`), `undo_switch`.
- `sig::decide(pin: Option<&Pin>, new: &SigFacts) -> Decision::{Proceed { new_pin: Option<Pin> }, Review(ReviewKind)}`
  (the 6.2 table) and `sig::digest_input(file, sig_ranges) -> [u8; 32]`.
- `plan::{install, update, rollback, remove, key_accept, key_reject}` → `Plan { effects: Vec<Effect>, files: Vec<FileOp> }`
  with the effects of spec 8; names by 5.4 and N8; `remove` plans trash moves (freedesktop spec, `.trashinfo`,
  `$XDG_DATA_HOME/Trash`); every plan checks `entry_file` equality for updates (`mismatch`).

**Tests:** `signature_table_every_row`; `an_update_for_another_app_is_refused`; `name_clash_takes_appimage_suffix`;
`switch_and_undo_restore_symlinks`; `undo_of_key_accept_restores_the_old_pin`; `undo_of_update_says_the_older_previous_is_gone`; `remove_plans_trash_and_keeps_home`; `undo_of_remove_needs_both_trash_files`
(`changed_since` when one is gone); `appimages_dir_is_forbidden_in_filesystems`.

Run: `cargo test -p calisto-core appimage` → PASS.

### C5 · Profile and launcher (session, Opus)

**Files:** modify `crates/calisto-core/src/profile/{file,validate,boxspec,entry}.rs`, `crates/calisto-run/src/{launch,real}.rs`
(`require_program` gains the `[appimage]` branch: program in the host tree),
`crates/calisto-run/tests/launch.rs`.

**Produces:** `Profile.appimage: Option<AppimageTable { name, electron }>` (strict, stable render); validator accepts
`exec[0]` under `<data>/calisto/appimages/<name>/current/tree/` only with a matching table; `BoxSpec.app_tree:
Option<OwnedFd>` bound with `--ro-bind-fd … /app`, `APPDIR=/app`, `APPIMAGE` unset; `entry::appimage_entry(facts,
profile) -> String` (spec 7.1); in `calisto-run`, after the M4 check: the tree prefix of the first word → `/app`,
Electron args inserted before the remaining arguments, only inside the box; on the panic and unprofiled paths,
`APPDIR` from a pure path test (spec 7.2), no profile read.

**Tests:** `appimage_table_round_trip_and_unknown_key_refused`; `appimage_exec_only_with_matching_table`;
`box_binds_tree_read_only_at_app` (argv golden); `electron_args_only_inside_the_box`; `panic_execs_host_apprun_without_electron_args_with_appdir`; `require_program_finds_the_host_tree`;
`unprofiled_once_execs_host_apprun`.

Run: `cargo test -p calisto-core profile && cargo test -p calisto-run launch` → PASS.

### C6 · Session (subagent, high effort)

**Files:** create `crates/calisto-session/src/appimage/{mod,area,inspect,fetch,gpg,jobs,cleanup}.rs`; modify
`crates/calisto-session/src/{actions,broker,lib}.rs`, `sources/{mod,overview}.rs`, `scan/{jobs,places,move_}.rs`
(tree job, the store report-only as `held`, trees in the daily pass: N14), `profiles/actions.rs` (`profile_remove`
refuses `appimage`, N15), `copy.rs`.

**Produces:** area `appimages` (re-read on inotify of the store and on job phase changes); `appimage_inspect` (reader in
a temp dir, deleted); `appimage_check` (curl child per 6.3; GitHub API with `Accept: application/vnd.github+json`, no
token); the long actions in an AppImage worker apart from the action worker (N10: `accepted`, journal at the switch,
`last_failure`, cancel, dismiss), the others through the action worker, `dry_run` honoured, one AppImage job at a time
(`busy`); deferred tree deletion by scopes and `/proc/*/{maps,cwd}` (N16);
gpg children per 6.1; antivirus job per 7.3; deferred cleanup when `running` drops to 0; start-up recovery of a
half-done update; `[appimage] updates = true` config key (false: `appimage_check` answers `no_update` with reason
`disabled`).

**Tests (fake curl server, fake gpg only where real gpg is absent, temp XDG):** `install_journals_and_undoes`;
`update_with_a_running_instance_defers_cleanup`; `an_interrupted_update_is_rolled_back_at_start`;
`key_change_parks_pending_and_accept_installs_it`; `typed_name_must_match`; `detection_refuses_and_deletes_version`;
`engine_absent_marks_not_scanned`; `check_over_local_tls_length_and_sha1` (mismatch, cap, 6 redirects);
`busy_when_a_job_runs`; `job_progress_is_throttled`; `cancel_deletes_the_new_version`; `first_install_failure_stays_until_dismissed`;
`changed_digest_refuses_install`; `f8_holds_a_detection_in_the_store`; `profile_remove_refuses_an_appimage_profile`;
`an_unprofiled_process_in_the_tree_defers_cleanup`.

Run: `cargo test -p calisto-session appimage` → PASS.

### C7 · Command line (subagent)

**Files:** create `crates/calisto-cli/src/{appimage_cmd.rs,views/appimages.rs}`; modify `args.rs`, `main.rs`,
`offline.rs`, `copy.rs`, `views/status.rs`.

**Produces:** spec 10 with the preview's section 5 texts; in-process path when the session is stopped (same
`calisto-session::appimage` functions, scan skipped and said); proposals asked one by one, default no; `revisar`
with typed name.

**Tests:** golden output per command against a fake service; offline `instalar` + `calisto undo` in temp XDG.

Run: `cargo test -p calisto-cli appimage` → PASS.

### C8 · Exit tests and documents (session)

**Files:** create `crates/calisto-appimage/tests/never_runs.rs`; modify `DESIGN.md`, `THREAT_MODEL.md`, `PROTOCOL.md`,
`ROADMAP.md`, `README.md`, `AGENTS.md`, `config.example.toml`, `Cargo.toml` (version 0.10.0), evidence
`docs/evidence/2026-12-f5b.md` (spec 12 list).

**Tests (spec 13):** `install_inspect_update_rollback_never_execute_the_file` (marker absent, mode never `+x`);
the extracted fixture's `AppRun` (a test script) runs only inside a real bwrap box from `calisto-run` and sees `/app`
read-only; C0 samples through `appimage_inspect` only, behind `CALISTO_SAMPLES=<dir>` (skipped otherwise).

### After E1's chunks

1. Battery, once. 2. `/simplify` in the session. 3. `stop-slop` on the documents. 4. Evidence (models, rounds,
battery runs, C0 facts). 5. Final review `/code-review`, three rounds at most (reader, signature, launcher: security),
the second and third re-read fixes only, by a model other than the implementer. 6. Fixes. 7. **Stop:** merge command
for the author, then the VAL rows of spec 13.

## E2 · Celestina chunks

Opened by its own session under Celestina's `AGENTS.md` (unit id, ledger, `land-unit.py`) after E1 is on `main`.
First F5-A plan's B1–B4 (`CALISTO/docs/superpowers/plans/2026-12-25-f5a-calisto-0.5.md`, E2 table), with B1 written
against v9 instead of v8; then:

| Chunk | Files (Celestina) | What |
|---|---|---|
| B5 | `celestina-rs/crates/calisto-client/src/{proto,fake,preview}.rs` | v9 area, requests and actions; fixtures copied from `proto/fixtures/v9/` at E1's merge commit |
| B6 | `barita/src/permissions/{profile,list}.rs` (F5-A's), new `barita/src/permissions/origin.rs`, `copy.rs` | Row subtitle «AppImage · <v>», «Origen» block at the top (P1), Electron and «recién instalada» banners, «propuesto» chips with their `why`, «Su programa» row, launcher rows without a hiding entry, «Abrir en Malaquita» (`malaquita --page instalados`) |
| B7 | `barita/src/permissions/dialogs.rs` | «Quitar perfil» on an AppImage profile points to Malaquita (N15); key review dialog (both fingerprints in two lines, typed name, «Seguir con la de siempre»), unsigned variant, «Deshacer» |

After the chunks: Celestina's battery and landing rules, one landing, the author's VAL rows (Barita).

## Models (heuristic estimate)

| Piece | Model | Effort | Why |
|---|---|---|---|
| E1 session (C0, C5, C8, integration) | Opus 5.5 | medium; high for C5 | The launcher change is the sandbox boundary |
| C1 protocol | Sonnet 5.5 subagent | medium | Types and fixtures from a fixed spec |
| C2 reader | Sonnet 5.5 subagent | high | Hostile input; Opus if C2's first review finds a traversal or bound defect |
| C3 image rules | Sonnet 5.5 subagent | medium | Pure parsers with tables |
| C4 store and plans | Sonnet 5.5 subagent | high | Journal, trash and the signature table |
| C6 session | Sonnet 5.5 subagent | high | Children, jobs and recovery |
| C7 command line | Sonnet 5.5 subagent | medium | Views and copy |
| E1 final review | Fable 5.2 | high | Security-critical reader and launcher; the author allows Fable there. Opus 5.5 high if the author prefers |
| E2 session and B5–B7 | Sonnet 5.5 | medium | Follows the F5-A Barita pieces |
| E2 final review | Opus 5.5 | high | Different from the implementer |

## Commands

- Chunk: `CARGO_BUILD_JOBS=3 cargo test -p <crate> <filter>` as each chunk says.
- Battery (once, E1): `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.
- Samples (C8, optional): `CALISTO_SAMPLES=/home/toni/CODIGO/spikes/calisto-f5b/muestras cargo test -p calisto-appimage samples`.

## Decided with the author (2026-12-26)

- Q1 (spec 13b): stop and ask. C5 adds `calisto-run`'s check of `detected.json` (test
  `a_detected_appimage_refuses_with_the_notice`, `panic_ignores_detected`); C6 writes and clears it (test
  `detection_in_tree_writes_flag_and_exemption_clears_it`).
- E2 = one Celestina delivery: F5-A's Barita chunks B1–B4 (F5-A plan, client types at v9 directly) plus B5–B7 here,
  opened after E1 is on `main`. One landing.
