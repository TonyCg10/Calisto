# F2: AUR review gate and isolated build. Implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development.
> One delivery session; chunks are commits on one branch.

**Goal:** `paru` asks Calisto before it builds; every `makepkg` call runs in
bubblewrap with an empty home and, after the sources are fetched, no network.

**Architecture:** pure rules in `calisto-core::aur`; a new crate `calisto-aur`
holds the record, the AUR lookup, the sandbox and the wrapper logic, and ships
the binary `calisto-makepkg`; `calisto` gains `aur` subcommands;
`calisto-session` publishes area `reviews`.

**Stack:** Rust 2024, no new dependency. Children: `bwrap`, `/usr/bin/makepkg`,
`sha256sum`, `git`, `bsdtar`, `curl -q`.

**Spec:** `docs/superpowers/specs/2026-12-24-f2-aur-design.md`. Read it whole;
this plan does not repeat its rule table, sandbox list or limits.

## Delivery

One delivery, branch `f2`, one merge, version `0.2.0`.

| Chunk | Content | Depends on |
|---|---|---|
| F2.1 | `calisto-core::aur`: `.SRCINFO`, PKGBUILD text scan, rules, approval types, payload classes | none |
| F2.2 | Crate `calisto-aur`: content hash, record store, AUR lookup | F2.1 |
| F2.3 | `calisto-aur`: call mapping, sandbox argv, runner; binary `calisto-makepkg`; payload check | F2.2 |
| F2.4 | `calisto aur gate|review|status|log|setup`, Spanish copy | F2.2 |
| F2.5 | Fixture packages and sandbox integration tests | F2.3 |
| F2.6 | Area `reviews`, overview count, `install.sh`, documents, evidence | F2.2 |
| F2.R | Final review | all |

F2.3 and F2.4 may run in parallel after F2.2; F2.5 after F2.3; F2.6 any time
after F2.2.

## Models (heuristic estimate)

| Chunk | Who | Model | Effort | Why |
|---|---|---|---|---|
| Session, F2.2, F2.6, integration, `/simplify` | session | Opus 5.5 | medium | Sensitive unit: the session reads every diff of a sandbox |
| F2.1 | subagent | Sonnet 5.5 | default | Pure parsing and rules with exact tests |
| F2.3 | subagent | Opus 5.5 | default | The sandbox and the fail-closed mapping are the guarantee. Reason for Opus in a subagent: a wrong bind or a mapping hole defeats F2 |
| F2.4 | subagent | Sonnet 5.5 | default | Terminal flow over F2.1 and F2.2 |
| F2.5 | subagent | Sonnet 5.5 | default | Fixtures and assertions |
| F2.R | subagent | Fable 5.2 | high | Security-critical review, different from every implementer; the author allowed Fable here on 2026-12-24 |

## Delivery rules

- Per chunk: `cargo check -p <crate>` and `cargo test -p <crate> <filter>` only.
- Once, all chunks done: `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`. Runs counted in the evidence.
- Subagent briefs: caveman opening; the chunk's text; Global Constraints; the lint line below; "do not read THREAT_MODEL.md, do not write plans, say what you did not do or check".
- Lint line for every brief: "The workspace denies clippy `all` and `pedantic` at the end: write `#[must_use]` where it applies, backtick identifiers in docs, take `&T` not `T` when not consumed, no `as` casts, no `unwrap`/`expect`/`panic!` outside tests." (F1 lost a full run to 25 such findings.)
- `/simplify` in the session, `stop-slop` on prose, then F2.R with `/code-review`: up to 3 rounds (security), later rounds reread fixes only.
- No merge, no push, nothing on the live machine: no `calisto aur setup --write`, no edit of any `paru.conf`, no `paru` run against a real AUR package.

## Global Constraints

- No PKGBUILD is sourced outside bubblewrap, tests included. Rules read text.
- The wrapper execs the real `makepkg` unsandboxed in exactly one case: the kill switch `/etc/calisto/disabled` exists.
- Unknown `makepkg` arguments are refused, never passed through.
- Real `makepkg` is `/usr/bin/makepkg`; refuse if it is not owned by uid 0 or is group- or world-writable.
- Children: fixed argv, no shell, bounded output where captured, deadline where non-interactive. Interactive children (`bwrap … makepkg`) inherit stdio and have no deadline.
- Bounds: PKGBUILD and `.install` 1 MiB each; `.SRCINFO` 256 KiB; 512 files per package directory; 256 sources; 256 warnings; RPC reply 256 KiB; record 1 MiB and 2048 packages; payload listing 64 MiB of `bsdtar` output, 200 000 entries.
- Record: `$XDG_STATE_HOME/calisto/aur/approvals.json`, mode 0600, `write_atomic`, directory 0700. A corrupt record is renamed `approvals.json.corrupt` and treated as empty (every package becomes `first_review`).
- Prompts read from `/dev/tty`, never stdin. No terminal: refuse with exit code 3.
- Exit codes: gate `0` approved, `1` declined, `2` usage or internal error, `3` no terminal. `calisto aur review`: `0` clean, `10` mild, `20` serious, `2` error. Wrapper: the child's code, or `2` for a refusal.
- Spanish for what the author reads; English for `--json`, the record, diagnostics.
- Every new source file starts with a one- or two-line header comment.
- No code copied from `../CELESTINA`, `../NIRI-MELIBEA` (GPL-3) or paru (GPL-3).

## Preview: the gate

Reference for the build and the review. Width 80, colour only on a terminal
(serious red, mild yellow), names stripped of control characters.

```text
Calisto · revisión de example-bin 2.4.1-1

  GRAVE  mantenedor distinto            antes «alice», ahora «mallory»
  GRAVE  servidor de descarga nuevo     downloads.example.net
         PKGBUILD:14  source=("https://downloads.example.net/example-2.4.1.tar.gz")
  GRAVE  usa la red al compilar         PKGBUILD:31  curl -fsSL https://example.net/x.sh
         Si aceptas, este paquete compilará con red.
  leve   fuente sin verificar           PKGBUILD:15  sha256sums=('SKIP')

Aprobado antes: 2.4.0-1, el 3 dic. Cambian 2 archivos: PKGBUILD, example.install
Calisto revisa el empaquetado, no el programa.

Hay 3 avisos graves. Escribe «example-bin» para compilar, o Enter para cancelar:
```

Mild only: last line `Hay 1 aviso leve. ¿Compilar? [s/N]:`. Clean and already
approved: prints nothing. First review, no warning beyond `first_review`:
`Primera revisión de example-bin 2.4.1-1. Sin avisos. ¿Compilar? [s/N]:`.

Refusal of the wrapper:

```text
calisto-makepkg: example-bin cambió después de aprobarlo; no se compila.
  Revisar:            calisto aur review /ruta/al/paquete
  Saltar una vez:     paru --makepkg /usr/bin/makepkg …
```

After the build:

```text
Calisto · example-bin 2.4.1-1 instalará con privilegios:
  servicio systemd    usr/lib/systemd/system/example.service
  script de pacman    .INSTALL (post_install, post_upgrade)
  setuid              usr/bin/example-helper
Novedad respecto a lo aprobado: setuid. ¿Seguir con la instalación? [s/N]:
```

## Review Focus

1. A build that reads paths the sandbox lacks (`/sys`, `/var/tmp`, a tool in `/opt`): fails with the build's own error, never falls back to no sandbox.
2. Ctrl-C during a build: the sandbox dies with the wrapper (`--die-with-parent`), no orphan; test with a fixture that sleeps.
3. A package directory with a symlink that leaves it, a FIFO, or 10 000 files: hash refuses or bounds, never follows or hangs.
4. `PKGDEST`, `SRCDEST`, `BUILDDIR` set to paths with spaces or to the home directory: bound at their own path; a path equal to or above `$HOME` is refused.
5. Two `paru` runs at once writing the record: last write wins without corruption (`write_atomic`); test two writers.

## File structure

```text
crates/calisto-core/src/aur/{mod,srcinfo,pkgbuild,rules,approval,payload}.rs
crates/calisto-aur/Cargo.toml
crates/calisto-aur/src/{lib,hash,store,rpc,calls,sandbox,run,payload_io}.rs
crates/calisto-aur/src/bin/calisto-makepkg.rs
crates/calisto-aur/tests/{sandbox.rs,fixtures/<name>/PKGBUILD…}
crates/calisto-cli/src/aur/{mod,gate,report,setup}.rs      (+ args.rs, copy.rs, main.rs)
crates/calisto-session/src/sources/reviews.rs              (+ sources/mod.rs)
crates/calisto-proto/src/{area.rs,items.rs}                (+ proto/fixtures/v1/reviews.jsonl)
```

`calisto-aur` depends on `calisto-core`, `serde`, `serde_json`.
`calisto-cli` and `calisto-session` depend on it. The child runner moves:
F2.2 moves `crates/calisto-session/src/child.rs` to
`crates/calisto-core/src/child.rs` unchanged (it needs `rustix`, a workspace
dependency) and leaves `pub use calisto_core::child` in `calisto-session`, so
no other file changes its imports.

## F2.1 · core rules

**Produces** (`calisto_core::aur`):

```rust
pub struct SrcInfo { pub pkgbase: String, pub version: String, pub pkgnames: Vec<String>,
    pub sources: Vec<Source>, pub install: Vec<String> }
pub struct Source { pub raw: String, pub url: Option<String>, pub host: Option<String>,
    pub vcs: bool, pub checksum_skip: bool }
pub fn parse_srcinfo(text: &str) -> Result<SrcInfo, SrcInfoError>;

pub struct Scan { pub functions: Vec<Function> }           // prepare, build, check, package*, pkgver
pub struct Function { pub name: String, pub first_line: u32, pub lines: Vec<(u32, String)> }
pub fn scan_pkgbuild(text: &str) -> Scan;                  // text only: brace depth, heredocs, quotes

pub enum Severity { Mild, Serious }
pub enum RuleId { MaintainerChanged, SourceHostNew, InstallScriptChanged, Obfuscation,
    NetworkAfterFetch, WritesOutside, SrcinfoMismatch, UnverifiedSource, Stale, FirstReview }
pub struct Warning { pub rule: RuleId, pub severity: Severity, pub file: Option<String>,
    pub line: Option<u32>, pub evidence: String }
pub struct Facts<'a> { pub srcinfo: &'a SrcInfo, pub pkgbuild: &'a str,
    pub installs: &'a [(String, String)],                  // (file name, text)
    pub sandbox_srcinfo: Option<&'a SrcInfo>,              // from sandboxed --printsrcinfo
    pub aur: Option<&'a AurInfo>, pub previous: Option<&'a Approval>,
    pub changed_files: &'a [String], pub now: SystemTime }
pub struct AurInfo { pub maintainer: Option<String>, pub out_of_date: bool, pub first_submitted: SystemTime }
pub fn judge(facts: &Facts) -> Vec<Warning>;               // sorted: serious first, then rule order of the spec
pub fn worst(warnings: &[Warning]) -> Option<Severity>;

pub struct Approval { pub pkgbase: String, pub content: String, pub commit: Option<String>,
    pub version: String, pub approved_at: String, pub maintainer: Option<String>,
    pub hosts: Vec<String>, pub accepted: Vec<RuleId>, pub network_in_build: bool,
    pub payload: Vec<PayloadKind>, pub files: BTreeMap<String, String> }   // path -> sha256
pub struct Record { pub version: u32, pub packages: BTreeMap<String, Approval>, pub log: Vec<LogEntry> }
pub fn combine(files: &BTreeMap<String, String>) -> String; // sha256 input text: "<hex>  <path>\n" sorted
pub fn changed_files(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> Vec<String>;

pub enum PayloadKind { Setuid, SystemdUnit, PacmanHook, UdevRule, Polkit, Sudoers, Pam,
    DbusSystemService, KernelModule, Dkms, EtcFile, InstallScriptlet }
pub struct PayloadEntry { pub kind: PayloadKind, pub path: String }
pub fn classify_payload(listing: &str) -> Vec<PayloadEntry>; // `bsdtar -tvf` lines
```

**Decisions**

- `combine` returns the text to hash; hashing happens in F2.2 (child). Core stays pure.
- `host`: lower-case host of `http`, `https`, `ftp`, `git+…`, `git://`; `None` for local files.
- `SourceHostNew` is serious when `previous` is `Some` and the host is absent from `previous.hosts`; on first review every host is listed once under `FirstReview` evidence, mild.
- `Stale`: `out_of_date`, or no maintainer, or `first_submitted` under 14 days before `now`. `aur == None` yields no `Stale` and no `MaintainerChanged`; the caller prints "no comprobado".
- `Obfuscation` patterns: `| sh`, `| bash`, `bash <(`, `eval`, `base64 -d`/`--decode`, `xxd -r`, `openssl enc -d`, a quoted literal of 200+ base64 or hex characters. Whole PKGBUILD and install files, not only functions.
- `NetworkAfterFetch`: the command words of the spec in `build`, `check`, `package*` only.
- `WritesOutside`: in any function, `$HOME`, `~/`, `sudo`, or a redirection or `install`/`cp`/`mv`/`ln`/`rm`/`mkdir`/`tee` target that is an absolute path not starting with `$srcdir`, `${srcdir}`, `$pkgdir`, `${pkgdir}`, `$startdir`, `/tmp`, `/dev/null`.
- `SrcinfoMismatch`: source lists of `srcinfo` and `sandbox_srcinfo` differ as sets.
- `classify_payload`: mode string with `s`/`S` in user or group execute position → `Setuid`; path prefixes `usr/lib/systemd/system/`, `usr/lib/systemd/user/`, `etc/systemd/` → `SystemdUnit`; `usr/share/libalpm/hooks/`, `etc/pacman.d/hooks/` → `PacmanHook`; `usr/lib/udev/rules.d/`, `etc/udev/rules.d/` → `UdevRule`; `usr/share/polkit-1/`, `etc/polkit-1/` → `Polkit`; `etc/sudoers` → `Sudoers`; `etc/pam.d/`, `usr/lib/security/` → `Pam`; `usr/share/dbus-1/system-services/`, `usr/share/dbus-1/system.d/` → `DbusSystemService`; `*.ko`, `*.ko.zst`, `*.ko.xz` → `KernelModule`; `usr/src/*/dkms.conf` → `Dkms`; other `etc/` → `EtcFile`; `.INSTALL` → `InstallScriptlet`. Directories are skipped.

**Tests** (names fix behaviour): `srcinfo_parses_split_package_and_arch_sources`,
`srcinfo_rejects_oversize_and_missing_pkgbase`, `scan_keeps_function_bodies_through_heredocs_and_quotes`,
`each_rule_fires_on_its_fixture_and_not_on_clean` (one case per `RuleId`),
`curl_in_prepare_is_not_network_after_fetch`, `first_review_lists_hosts_as_mild`,
`offline_skips_maintainer_and_stale`, `combine_is_order_independent`,
`changed_files_reports_added_removed_modified`, `payload_classifies_each_kind`,
`warnings_are_bounded_at_256`.

Commit: `Add the AUR rules, approval types and payload classes`.

## F2.2 · crate, hash, record, lookup

**Produces** (`calisto_aur`):

```rust
pub fn package_files(dir: &Path) -> Result<Vec<PathBuf>, HashError>;   // git ls-files, else walk
pub fn hash_files(dir: &Path, shutdown: &AtomicBool) -> Result<BTreeMap<String, String>, HashError>;
pub fn content_hash(files: &BTreeMap<String, String>, shutdown: &AtomicBool) -> Result<String, HashError>;
pub fn git_commit(dir: &Path, shutdown: &AtomicBool) -> Option<String>;

pub fn record_path() -> Option<PathBuf>;
pub fn load_record(path: &Path) -> Record;                             // corrupt -> renamed, empty
pub fn save_record(path: &Path, record: &Record) -> io::Result<()>;
pub fn update_record(path: &Path, f: impl FnOnce(&mut Record)) -> io::Result<()>; // load, edit, save

pub fn fetch_aur_info(pkgbase: &str, shutdown: &AtomicBool) -> Result<AurInfo, RpcError>;
pub fn parse_aur_info(json: &[u8], pkgbase: &str) -> Result<AurInfo, RpcError>;
```

**Decisions**

- `package_files` (amended 2026-12-24: `makepkg` downloads sources into the package dir, `SRCDEST` defaults to `$startdir`, so untracked files must not count): inside a git work tree (`<dir>/.git` is a directory), the tracked files only (`git ls-files -z`); without git, a walk that skips `src/`, `pkg/`, `.git/`, built packages, logs and the download names `.SRCINFO` gives its remote sources (`name::url`, the URL's last segment, a VCS repo name), and refuses (`HashError::DownloadName`) a download name equal to `PKGBUILD`, `.SRCINFO`, an install file or a local source. Either way, files `.SRCINFO` names as local sources or install files count. No symlink is followed, in the walk or in a tracked path's parents. A symlink, FIFO, socket or device among the files → `HashError::NotRegular(path)`. More than 512 files, or a walk past 4096 entries → `HashError::TooMany`. Calisto's `git` runs with `--git-dir=.git --work-tree=. --no-optional-locks -c core.fsmonitor=false -c core.hooksPath=/dev/null`.
- `hash_files`: one `sha256sum -z -- <absolute files…>` child (NUL lines, no name escaping), deadline 30 s.
- `content_hash`: `sha256sum` of `combine(files)` on stdin, through a new `run_child_with_input` (`ChildSpec` unchanged).
- `fetch_aur_info`: `curl -q --silent --show-error --fail --max-time 15 --max-filesize 262144 --proto =https --tlsv1.2 "https://aur.archlinux.org/rpc/v5/info?arg[]=<pkgbase>"`. `pkgbase` must match `[a-z0-9@._+-]{1,128}` or `RpcError::BadName` before any child runs. Reply: `results[0].Maintainer`, `.OutOfDate` (non-null), `.FirstSubmitted` (unix seconds); `resultcount == 0` → `RpcError::NotInAur`.
- `LogEntry { at, pkgbase, version, event: approved|declined|built|refused|payload_accepted, detail }`, log capped at 500 entries, oldest dropped.

**Tests**: `hash_is_stable_and_changes_with_one_byte`, `downloaded_sources_leave_the_hash_unchanged`, `a_download_named_like_a_package_file_is_refused`, `a_planted_fsmonitor_does_not_run`, `symlink_and_fifo_are_refused`,
`ignored_and_build_outputs_are_excluded`, `too_many_files_is_refused`,
`corrupt_record_is_set_aside`, `two_writers_leave_a_valid_record`,
`rpc_reply_parses_and_bad_name_never_runs_curl`, `log_is_capped`.

Commit: `Add the AUR crate: content hash, approval record and AUR lookup`.

## F2.3 · wrapper and sandbox

**Produces**:

```rust
pub enum Stage { ReadOnly, Fetch, Build }
pub struct Call { pub stage: Stage, pub argv: Vec<OsString> }         // argv as received, passed on verbatim
pub fn classify(args: &[OsString]) -> Result<Call, Refusal>;
pub enum Refusal { UnknownArguments(String), NotApproved{pkgbase:String}, Changed{pkgbase:String},
    UnsafeMakepkg, UnsafePath(PathBuf), NoPkgbuild }

pub struct SandboxSpec<'a> { pub dir: &'a Path, pub network: bool, pub extra_rw: &'a [PathBuf],
    pub extra_ro: &'a [PathBuf], pub home_user: &'a str, pub env: &'a [(OsString, OsString)] }
pub fn bwrap_argv(spec: &SandboxSpec, makepkg_args: &[OsString]) -> Vec<OsString>;
pub fn run_sandboxed(spec: &SandboxSpec, makepkg_args: &[OsString]) -> io::Result<ExitStatus>;  // stdio inherited
pub fn capture_sandboxed(spec: &SandboxSpec, makepkg_args: &[OsString], shutdown: &AtomicBool)
    -> Result<Vec<u8>, ChildError>;                                    // stdout, 1 MiB, 60 s
pub fn sandboxed_srcinfo(dir: &Path, shutdown: &AtomicBool) -> Option<SrcInfo>; // --printsrcinfo, no network
pub fn run_wrapper(args: Vec<OsString>, env: &Env) -> u8;              // whole wrapper, for the bin and tests
pub fn list_payload(package: &Path, shutdown: &AtomicBool) -> Result<Vec<PayloadEntry>, PayloadError>;
```

**Decisions**

- `classify`, after dropping `--config <p>` / `--config=<p>` (kept in `argv`):
  - `ReadOnly`: exactly `--printsrcinfo`, or `--packagelist` with optional `--ignorearch`.
  - `Fetch`: contains `--verifysource`, or a short cluster containing `o`.
  - `Build`: a short cluster containing `e` and no `o`, with `--noprepare` present.
  - Allowed extra flags, any stage: `-A`/`--ignorearch`, `-f`, `-c`, `-C`, `-d`, `--noconfirm`, `--holdver`, `--skippgpcheck`, `--skipchecksums`, `--skipinteg`, `--nocheck`, `--nocolor`, `--needed`, `--noprogressbar`. Short clusters are split per letter; allowed letters `A f c C d e o`.
  - `-s`, `-i`, `-r`, `-R`, `--asroot`, `-p <file>`, `--allsource`, `-S`, `-g`, anything else → `UnknownArguments`.
- Approval check (stages `Fetch` and `Build`): pkgbase from `.SRCINFO` when present, else from the sandboxed `--printsrcinfo`; `hash_files` + `content_hash` must equal `record.packages[pkgbase].content`. Missing → `NotApproved`; different → `Changed`.
- Network: `Fetch` yes; `ReadOnly` no; `Build` only when `approval.network_in_build`.
- `bwrap_argv`, in this order: `--unshare-user --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup` (+ `--unshare-net` when no network) `--die-with-parent --new-session --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/bin /sbin --symlink usr/lib /lib --symlink usr/lib /lib64 --ro-bind /etc /etc --ro-bind /var/lib/pacman /var/lib/pacman --proc /proc --dev /dev --tmpfs /tmp --tmpfs /var/tmp --tmpfs /home --dir /home/<user>` then each `extra_ro` as `--ro-bind p p`, the package dir and each `extra_rw` as `--bind p p`, `--chdir <dir> --clearenv`, each env pair as `--setenv`, `--setenv HOME /home/<user>`, `-- /usr/bin/makepkg <args>`.
- Env allowlist copied from the caller: `PATH` (replaced by `/usr/local/sbin:/usr/local/bin:/usr/bin`), `LANG`, `LC_*`, `TERM`, `COLORTERM`, `MAKEFLAGS`, `PKGDEST`, `SRCDEST`, `BUILDDIR`, `SRCPKGDEST`, `LOGDEST`, `PACKAGER`, `SOURCE_DATE_EPOCH`, `CARCH`, `PKGEXT`, `SRCEXT`, `GNUPGHOME` is never copied.
- `extra_rw`: `PKGDEST`, `SRCDEST`, `BUILDDIR`, `SRCPKGDEST`, `LOGDEST` when set, created if missing. Any of them, or the package dir, that is `/`, `$HOME` itself, an ancestor of `$HOME`, or inside `~/.ssh`, `~/.gnupg`, `~/.config`, `~/.local/share/keyrings` → `UnsafePath`. Under `$HOME` otherwise is fine (paru's clone directory is `~/.cache/paru/clone`): the tmpfs `/home` is laid first, the binds on top.
- `<dir>/.git`, when it exists, is bound read-only over the package dir's read-write bind (amended 2026-12-24): a build that plants a hook or `core.fsmonitor` there would run it at the next unsandboxed `git` in that directory.
- `extra_ro`: `~/.makepkg.conf`, `~/.config/pacman/makepkg.conf` when they exist, at their own path; `~/.gnupg/pubring.kbx` and `~/.gnupg/trustdb.gpg` when they exist, bound to `/home/<user>/.gnupg/` (public keys only; no agent socket, no private keys directory).
- `/etc/resolv.conf` that is a symlink (systemd-resolved stub): its canonical target is bound read-only at its own path, so stage `Fetch` resolves names. Measured on the author's machine: a regular file, names resolve in the sandbox with network and the connection fails with `--unshare-net`.
- `--new-session` stays (terminal injection); Ctrl-C still works because the wrapper has no signal handler, dies with the foreground group, and `--die-with-parent` takes the sandbox down.
- Kill switch: `/etc/calisto/disabled` exists → print `calisto-makepkg: Calisto está desactivado; makepkg corre sin aislar.` to stderr and exec `/usr/bin/makepkg` with the original arguments.
- After a `Build` call that exits 0: run the sandboxed `--packagelist`, keep paths that exist, `list_payload` each (`bsdtar -tvf <pkg>`, captured, deadline 60 s), print the block of the preview. Kinds not in `approval.payload` need `s` from `/dev/tty`; yes → added to the approval, `payload_accepted` logged; no or no terminal → exit 2 (paru does not install). No privileged payload: one line `Calisto · <pkg>: sin carga privilegiada.`
- Every refusal and every build is logged in the record.
- `bin/calisto-makepkg.rs`: `std::process::exit(run_wrapper(args_os().skip(1).collect(), &Env::from_process()).into())`.

**Tests** (unit, no bwrap): `classify_accepts_the_five_paru_calls` (the five argument lists of the spec, verbatim),
`classify_refuses_syncdeps_install_and_unknown`, `config_flag_is_kept_and_ignored_for_classification`,
`argv_has_no_network_flag_only_when_allowed`, `argv_binds_the_package_dir_at_its_own_path`,
`argv_never_carries_session_variables`, `home_and_its_ancestors_are_unsafe_paths`,
`gnupg_private_material_is_never_bound`, `unapproved_and_changed_are_refused`,
`kill_switch_is_the_only_unsandboxed_path`, `new_payload_kind_without_terminal_fails`.

Commit: `Add the makepkg wrapper and the build sandbox`.

## F2.4 · command line

`calisto aur gate` (no argument; `PKGBASE` and `VERSION` from the environment,
package directory = cwd), `calisto aur review <dir> [--json]`,
`calisto aur status [--json]`, `calisto aur log [<pkgbase>] [--json]`,
`calisto aur setup [--write|--remove]`.

**Decisions**

- Gate flow: read files (bounded) → `parse_srcinfo` → sandboxed `--printsrcinfo` through `calisto_aur::sandboxed_srcinfo` (F2.3; while the chunks run in parallel F2.4 codes against that signature with a local stub returning `None`, and the session swaps it at integration) → `fetch_aur_info` → `judge` → render → prompt → `update_record`.
- Silent pass: content hash equals the approved one. Nothing printed, exit 0, no RPC call.
- Prompt answers: serious → the exact pkgbase; mild → `s` or `S`; anything else declines. Three wrong answers decline.
- Approval written on yes: all fields of `Approval`; `network_in_build = warnings contain NetworkAfterFetch`; `payload` carried over from the previous approval.
- `review` runs the same report and never prompts or writes.
- `status`: one row per `pacman -Qm` package: name, installed version, approved version and date or `nunca revisado`, warnings accepted, `compila con red` flag.
- `setup` without flags prints the snippet of the spec with the real paths. `--write`: target `$XDG_CONFIG_HOME/paru/paru.conf`; if absent, copy `/etc/paru.conf` first; add or replace the three keys in their sections; keep a copy `paru.conf.calisto-backup`; refuse if the file already has a `Makepkg` or `PreBuildCommand` that is not Calisto's. `--remove`: delete the two `[bin]` keys Calisto wrote, leave `MinimumReleaseAge`, say so. Both print the resulting diff. Tests use a temporary `XDG_CONFIG_HOME`.
- Copy lives in `copy.rs`, tested as exact text against the preview.

**Tests**: `gate_output_matches_the_preview`, `mild_only_asks_s_n`, `clean_approved_content_is_silent`,
`serious_needs_the_exact_name`, `no_terminal_exits_3`, `offline_says_not_checked_and_still_asks`,
`setup_write_then_remove_restores_the_file`, `setup_refuses_a_foreign_makepkg`,
`status_marks_never_reviewed`.

Commit: `Add the AUR gate and its commands to the command line`.

## F2.5 · fixtures and sandbox tests

`crates/calisto-aur/tests/fixtures/`, each a directory with `PKGBUILD` and
`.SRCINFO` written by hand (no `makepkg` run to produce them):

| Fixture | Proves |
|---|---|
| `clean` | builds in both stages; package listed; no privileged payload |
| `reads-home` | `build()` cats `$HOME/.ssh/id_test`; test plants that file in a fake real home; the build's output never contains its content |
| `net-in-build` | `build()` runs `curl --max-time 3 https://archlinux.org`; fails; with `network_in_build` approved the sandbox argv has no `--unshare-net` (asserted on argv, no real request) |
| `writes-outside` | `package()` writes to `/usr/local/x` and to `$HOME/x`; both fail or land in the tmpfs; the host paths do not exist after |
| `toplevel-code` | top-level `touch` of a marker under `$HOME`; marker absent on the host after `--printsrcinfo` |
| `payload` | installs a unit, a setuid file and an `.install`; `list_payload` returns the three kinds |
| `sleeper` | `build()` sleeps 60 s; killing the wrapper leaves no `makepkg` or `sleep` process of that run (matched by a unique argument) |

Tests in `tests/sandbox.rs` call `run_wrapper` / `run_sandboxed` with temporary
`HOME`, `XDG_STATE_HOME` and package copies. Each test skips with a printed
reason when `bwrap` or `makepkg` is missing or user namespaces are off. No
test makes a network request: the only connection attempt is the one that
must fail inside `--unshare-net`.

Commit: `Add the AUR fixtures and the sandbox tests`.

## F2.6 · area, install, documents

- `Area::Reviews` in `calisto-proto` (`ALL` grows to 8), item:
  `{"key":"<pkgbase>","pkgbase","installed":"<ver>|null","approved":"<ver>|null","approved_at":"<rfc3339>|null","state":"approved|stale|never","accepted":["rule_id"…],"network_in_build":bool,"payload":["kind"…]}`.
  `stale` = installed version differs from the approved one. Source: `pacman -Qm` + the record; refreshed when the record's mtime or the pacman database's mtime changes (the 60 s check F1 has).
- Overview gains `reviews: {never: u32|null}`; `calisto status` gains a line `AUR  2 de 5 paquetes sin revisar` after `Permisos Flatpak`. Update the status preview test.
- `scripts/install.sh` installs `calisto-makepkg`. It does not touch `paru.conf`.
- Documents: PROTOCOL.md (area, overview field, fixtures), DESIGN.md 6.1 (the measured call list, the approval definition, `network_in_build`, exit from the spike), ROADMAP.md F2 marked, THREAT_MODEL.md T1 to T3 rows checked against what was built, README, `docs/evidence/2026-12-f2.md` (models, runs, review rounds, defects, what nobody saw).

Commit: `Add the reviews area, install the wrapper and write the F2 documents`.

## Left to the author after the merge

- `scripts/install.sh`, then `calisto aur setup` to read the lines and `calisto aur setup --write` to add them.
- First real run: `paru -S` of one small AUR package, then rebuild each of the five installed ones and report which fail in the sandbox.
- Nothing here ran against a real AUR package or the real `paru.conf`.
