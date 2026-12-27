# Evidence: AUR approval without a terminal (Malaquita E1)

Branch `aur-window-approval`. Spec: `docs/superpowers/specs/2026-12-25-aur-window-approval-design.md`. Protocol v4: `PROTOCOL-V4.md`.

## Chunks

| Chunk | Commit subject | Done |
|---|---|---|
| spec | Add the AUR approval without a terminal spec | copied from Malaquita spec 5.9 |
| A1 | Add protocol v4 | area `aur_pending`, actions `aur_approve`/`aur_reject`, reasons `changed`/`typed_mismatch`/`not_pending`, fixtures v4; v1 to v3 fixtures byte-identical |
| A2 | Write a pending review when the gate or the payload check has no terminal | `calisto-aur/src/pending.rs`; gate exit 3; payload review pending, wrapper exit 2 |
| A3 | Approve and reject pending AUR reviews from a client | core `AurStore` + `JEffect::{AurApproval,AurPending}`; session store, area source, origin log |
| A4 | Add calisto aur pending and approve | CLI, DESIGN 6.1, THREAT_MODEL T16, README |

## Decisions and deviations

- Action wire names are `aur_approve`/`aur_reject` (snake_case like every kind), not `aur.approve`.
- Area name `aur_pending` (plan), item key = package base, extra field `key`.
- A2 and A3 were done by the session itself, not subagents (context was already loaded; less handoff).
- Payload pending exits 2 (the wrapper's refusal code); only the gate exits 3.
- Gate without terminal now runs the AUR lookup and the sandboxed `--printsrcinfo` to fill the report.
- `network_in_build` and earlier payload kinds are kept from the previous approval; a window never sets them.
- Reject is journaled and undoable (undo puts the review back). Approve undo restores the earlier approval and the review.
- `calisto undo` offline now carries the AUR store, so window approvals undo from the CLI.
- A report with `warnings_more > 0` counts as serious (typed name required).
- Workspace version bumped to 0.4.1 (patch + 1); re-bump if main moves before the merge.

## Checks

- Battery runs: 1 full (fmt check, clippy `-D warnings`, `cargo test --workspace`), green after clippy fixes (3 findings: `match_same_arms`, large enum variant, `option_option`, too_many_lines, unused must_use).
- Model/effort: Sonnet 5.5 medium (session). Review rounds and defects: see below.
- No smoke, no nest, no live system touched: no `calistod`/`calisto-session` start, no paru.conf or polkit change.

## Not verified

- Real paru run with the gate without a terminal (only tests with fixture packages).
- Barita/Malaquita clients (E2 M10).
- The `aur_pending` source's inotify-free polling at 2 s on a real state dir (tested through a service in a temp dir).

## Review

Round 1, Opus 5.5 (subagent, manual diff review: the `code-review` skill diffed `main` against itself and reviewed main's own commits, so its 4 findings are out of scope and unverified). No serious defects; hash binding, typed name, v1-v3 intact confirmed.
Fixed: drop of a pending review now skips a newer review of other content; journal `strip` empties the review; approval refused (`invalid_target`) when `hosts_more > 0`; payload kinds cleaned in CLI output; undo-after-build limit documented in PROTOCOL-V4.
Not fixed, for the author: `calisto aur approve` and `calisto undo` ignore the kill switch (like the gate); area `aur_pending` can pass 1 MiB only with 64 huge reviews; `contrib/systemd/calisto-session.service` Description still says read-only.
Rounds: 1 of 3. Defects: 6 low, 0 serious. Battery runs: 1 full plus a re-run of fmt, clippy and the touched crates' tests after the fixes.

## Follow-up (2026-12-26)

- `calisto aur approve` refuses with the kill switch set, before asking anything (exit 2).
- `calisto undo` unchanged: F3 and F6 keep it working with the kill switch on purpose; a redo is already refused.
- The `aur_pending` source stops reading just past 1 MiB (at most one 256 KiB record over). The wire was already
  bounded: a snapshot cuts at 1 MiB and sets `truncated`.
- Service description no longer says read-only.
- No subagent review (light unit), no smoke; not run against the installed service.
