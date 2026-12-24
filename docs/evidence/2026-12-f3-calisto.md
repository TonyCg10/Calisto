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
- Battery (`fmt --check`, `clippy --workspace --all-targets -D warnings`, `test --workspace`): one full
  pass. Clippy ran three times before it came clean (pedantic findings in C2, C3 and C4 code), tests once
  after. Final result: fmt clean, clippy clean, all tests pass.
- `proto/fixtures/v1/` is byte-identical to `1b995ff`; `proto/fixtures/v2/` has six files.
- No test touches `~/.local/share/flatpak`, `~/.local/state/calisto` or the real permission store. Core tests
  use temporary directories and an in-memory store; the session tests use a temporary directory, an in-memory
  store and, for `DbusPortalStore`, a fake store served on a private peer connection (no bus).

## Deviations from the plan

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
- Review rounds: see the end of this file.

## Not seen or not tried

- The round trip with Flatseal on the real machine: Calisto writes an override, Flatseal reads it, Flatseal
  writes one, Calisto reads it. Fixtures are Flatseal-written files from the author's machine; the real
  program was not run.
- `DbusPortalStore` against the real `xdg-desktop-portal` permission store (only a private fake).
- Restart of `calisto-session` with the new binary; `scripts/install.sh` was not run.
- A symlink swapped between the check and the read of an override (a race the code does not close; the write
  side replaces the link instead of following it).
- Journal and drift acks under two writers at once (service and `calisto undo`): no lock.
- No smoke, no nest, no screenshots.
