# Calisto: AUR approval without a terminal (delivery E1)

Copied on 2026-12-25 from the Malaquita spec (`CODIGO/docs/planes/2026-12-24-malaquita-design.md` §5.9, approved
by the author 2026-12-25) and the Malaquita plan (E1 part). Branch `aur-window-approval`.

Decisions fixed by the plan, beyond the spec:

- Protocol version N = newest `PROTOCOL-V*.md` on `main` when A1 starts, plus one: **v4**. Renumber on rebase if
  F6 or F8 lands first.
- Area name `aur_pending` (the spec says `aur`; `aur` is not an area today and `reviews` already exists).
- Errors/reasons `changed`, `typed_mismatch`, `not_pending`.
- Gap the spec missed: `payload_io` also asks on `/dev/tty` after the build when a privileged payload kind is
  new. Without a terminal it records a **pending payload** (same store, kind `payload`) and refuses; approving it
  accepts those kinds for that package base, and paru reruns the build.
- Gate exit code when it wrote a pending review: `3`.

### 5.9 Calisto: approval without a terminal (delivery E1, Calisto repository)

Today the gate (`calisto aur gate`, DESIGN §6.1) asks on the terminal and refuses without one. E1 changes only that:

- **Pending review.** Without a terminal, a gate that would ask writes a pending review instead of refusing, then
  exits non-zero (a distinct exit code paru reports as a failed PreBuildCommand). The record:
  `$XDG_STATE_HOME/calisto/aur/pending/<pkgbase>.json`, mode 0600, written like `approvals.json` (lock, private
  temporary file, rename): package base, version, package directory, content hash (DESIGN §6.1), the full report
  (rules, file, line, matched text, severity), source hosts (new ones marked), maintainer, time. One per package
  base; a newer gate run replaces it. Records older than 7 days are dropped.
- **Protocol.** A new protocol version after the newest one live when E1 starts (F4 took v3; F6 and F8 work is in
  flight on branches, so the number is fixed in the plan): area `aur` lists pending reviews; actions
  `aur.approve { pkgbase, content_hash, typed? }` and `aur.reject { pkgbase, content_hash }`. Calisto recomputes the
  hash from the package directory; a mismatch refuses with `changed` ("El paquete cambió, vuelve a revisarlo").
  A report with a serious warning needs `typed == pkgbase`, the same human signal the terminal asks for; mild only
  needs the action. The approval written is the same record the terminal writes (`approvals.json`, rules accepted,
  hosts, `network_in_build` stays terminal-only through `allow-network`). Every approval and rejection goes to the
  journal with its origin (`ventana`), and the existing undo covers approve (it removes the approval).
- **Threat model note**: the socket accepts the user's own processes, as every Calisto action does; a process
  running as the user could approve, but it could also run paru with the stock makepkg. The typed name stops
  accidental approval, not malware. Added to `THREAT_MODEL.md`.
- **CLI**: `calisto aur pending` lists them; `calisto aur approve <pkgbase>` approves from a terminal with the
  current prompts (so the terminal path still works without paru running).
- **Where the review is shown**: D5 of the preview (Barita's AUR page with "Pendientes de revisar" and the review
  sheet, or a sheet inside Malaquita); both call the same actions through `calisto-client`.

