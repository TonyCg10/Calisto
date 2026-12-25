# F3, delivery E1: Calisto 0.3 (protocol v2, actions, journal, undo)

Branch `f3-actions` from `1b995ff`. Not merged, not pushed, not installed.

## Models and effort

| Chunk | Who | Model | Effort |
|---|---|---|---|
| C1, C4, C5, simplify | session | Sonnet 5.5 | medium |
| C2 override writer | subagent | Sonnet 5.5 | high |
| C3 actions, journal, undo | subagent | Sonnet 5.5 | high |
| E1.R | reviewer | Opus 5.5 | high |

## Checks

- Chunks: `cargo check -p` and `cargo test -p <crate> <filter>` only, `CARGO_BUILD_JOBS=3`.
- Battery (`fmt --check`, `clippy --workspace --all-targets -D warnings`, `test --workspace`): two full
  passes. #1 after C5 (clippy ran three times before it came clean, pedantic findings in C2, C3, C4 code).
  #2 after the review fixes (one `too_many_lines` and one doc backtick fix, then clean). Second pass is
  over the 1-pass target: the review found defects that changed code. Final: fmt clean, clippy clean, all
  tests pass (core 199, session 63, cli 67, proto 18).
- `proto/fixtures/v1/` is byte-identical to `1b995ff`; `proto/fixtures/v2/` has six files.
- No test touches `~/.local/share/flatpak`, `~/.local/state/calisto` or the real permission store. Core tests
  use temporary directories and an in-memory store; the session tests use a temporary directory, an in-memory
  store and, for `DbusPortalStore`, a fake store served on a private peer connection (no bus).

## Deviations from the plan

- Journal lock file `journal/.lock`; `JEffect::Override` has `before_mode`/`after_mode` (serde default);
  portal effects per batch capped at 8; `ACTION_TIMEOUT` 120 s.
- `Roots` has a fifth field, `enabled`, so `run` and `undo` can answer `refused`/`disabled`.
- The journal stores the bytes written, not their SHA-256: no new dependency, and the comparison is stronger.
  A record over 1 MiB is refused as `too_large`.
- `drift_ack` keeps its keys in `drift-acks.json` beside `drift.json`; the drift source reloads the file
  before each merge and filters acknowledged keys. A drift effect in the journal stores the removed item.
- A request holds at most 64 actions (protocol); `run` itself accepts 256 as an internal bound.
- `calisto undo --all` undoes applied records that are not themselves undos, newest first.
- `calisto journal` always reads in-process; `calisto flatpak` asks the service at version 2 and reads
  in-process when it is stopped. `watch` without areas keeps the v1 areas.
- `flatpak` items carry `version: null`: nothing in the metadata gives it.
- Dev-dependency: `zbus` with feature `p2p` in `calisto-session`, tests only, for the private peer.

## Defects found

- Own review of C1: `Area::ALL` growing to ten areas would have made `watch` and the offline readers ask a
  version-1 service for version-2 areas; fixed with `Area::for_version`.
- Fake store in the first D-Bus test returned a generic error for a missing id; the real store answers
  `org.freedesktop.portal.Error.NotFound`; the test now uses that name.
- E1.R round 1 (Opus 5.5, high, manual read-only review; `/code-review` not used because it starts
  subagents): 15 findings. Fixed by the session, no second reviewer:
  - Two writers lost journal records (probe: 135 of 296 lost) -> `flock` on `journal/.lock`, taken after a
    first plan with effects, then re-plan; size check before the lock; undo needs an existing journal dir.
  - Failed rollback dropped the record -> `Rollback{reason, complete}`; record kept if incomplete; undo
    accepts targets already at `before`.
  - Temp file name could equal another override -> `.<name>.<pid>.tmp`.
  - Whole-id `portal_delete` mixed with sets of the same id in a batch -> refused.
  - Backslash in entries -> refused.
  - File modes lost on recreate -> `before_mode`/`after_mode` in the journal effect.
  - `Warning::Broad` missed reset/default lifting a denial -> computed from effective before/after.
  - Kill switch was not honoured at `hello` -> v2 hello shows `disabled`, no actions.
  - Unbounded portal effects and 30 s action timeout -> `MAX_PORTAL_EFFECTS = 8`, `ACTION_TIMEOUT` 120 s.
  - `undo --all` hid the lines done before a failure -> printed.
  - Regression tests added for each; one more for the kill-switch hello.
- Left open from the review (not fixed):
  - Undo after the app was uninstalled recreates the override. Kept on purpose: Barita's B5 script needs
    undo of a leftover reset. PROTOCOL-V2 section 6 says so.
  - `drift.json` written by the worker and by the drift source at once: unique temp names make the file
    safe, but an undo of an ack can report `changed_since` meanwhile.
  - Symlink swapped between check and read of an override (`open_regular` follows links, no `O_NOFOLLOW`),
    and the gap between plan and write.
  - `overrides/` stays created after a refused batch (nit).

## Second review round

Reviewer: Fable 5.2, high, `/code-review` over `origin/main...f3-actions`. Five defects, all fixed by the reviewer
and covered by tests; no third reviewer read the fixes.

| Defect | Fix |
|---|---|
| Undo of a whole-id `portal_delete` lost the id's data (a screencast restore entry came back empty); an id with no host grant was never deleted | `JEffect::PortalId` keeps grants and data; `PortalStore::id_state` and `put` (`Lookup` and `Set`) |
| `deny` on `persistent` wrote `!path`, which Flatpak reads as one more path | Refused with `invalid_target` |
| An environment value with `;` was refused (`QT_QPA_PLATFORM=wayland;xcb`) | Own rule for values: 1024 bytes, no backslash or control character |
| `calisto status` always said «solo lectura»: `hello` went at version 1 | `hello` at version 2, again at 1 for an older service |
| `deny` in `global` wrote nothing | Always writes `!entry` there |

## Not seen or not tried

- The round trip with Flatseal on the real machine: Calisto writes an override, Flatseal reads it, Flatseal
  writes one, Calisto reads it. Fixtures are Flatseal-written files from the author's machine; the real
  program was not run.
- `DbusPortalStore` against the real `xdg-desktop-portal` permission store (only a private fake).
- Restart of `calisto-session` with the new binary; `scripts/install.sh` was not run.
- A symlink swapped between the check and the read of an override (a race the code does not close; the write
  side replaces the link instead of following it).
- Journal lock (`journal/.lock`, `flock`) under a real service and a real `calisto undo` at once: tested
  with threads in one process only.
- No smoke, no nest, no screenshots.
