# Calisto local protocol v4

**Status: draft.** Version 4 extends [PROTOCOL-V3.md](PROTOCOL-V3.md) and repeats none of it: transport, envelope,
state messages, errors, actions and the v1 to v3 areas are as there. A service that speaks 4 also answers 1, 2 and 3
unchanged (`calistod` speaks 3 only); `PROTOCOL.md`, `PROTOCOL-V2.md`, `PROTOCOL-V3.md` and `proto/fixtures/v1`,
`v2` and `v3` do not change a byte. This file freezes when the author freezes it.

Version 4 serves one feature: approving an AUR package in a window, without a terminal (design:
`docs/superpowers/specs/2026-12-25-aur-window-approval-design.md`).

## 1. Negotiation

- A client sends `"version":4` on every request. `hello.supported_versions` of `calisto-session` is `[1,2,3,4]`.
- A peer at 1 to 3 never sees a v4 addition: its `hello` lists no v4 area and no v4 action kind; `aur_pending` and the
  two actions are `invalid_request` at those versions.

| Addition | Shape |
|---|---|
| Area `aur_pending` (`calisto-session` only) | One item per package base whose review waits for the person (section 2) |
| Actions | `aur_approve`, `aur_reject` (section 3) |
| Result `reason` | `changed`, `typed_mismatch`, `not_pending` |
| Result `effects` | `aur_approval`, `aur_pending` |

## 2. Area `aur_pending`

Written by `calisto aur gate` and the build wrapper when they would ask on a terminal and have none
(`$XDG_STATE_HOME/calisto/aur/pending/<pkgbase>.json`, mode 0600, one per package base, a newer run replaces it,
older than 7 days dropped). Key = the package base.

```json
{"key":"example-bin","pkgbase":"example-bin","version":"2.4.1-1","kind":"gate","dir":"/home/u/.cache/paru/clone/example-bin",
 "content_hash":"3f78…","warnings":[{"rule":"network_after_fetch","severity":"serious","file":"PKGBUILD","line":31,"text":"curl -fsSL https://…"}],
 "hosts":[{"name":"downloads.example.net","new":true}],"payload_kinds":[],"maintainer":"alice","created":"2026-12-25T10:02:11Z"}
```

- `kind`: `gate` (the review before the build) or `payload` (a privileged payload kind new for the package, found after
  the build; `payload_kinds` lists them and `warnings` is empty).
- `content_hash` is the SHA-256 of DESIGN section 6.1 over the package directory at the time of the run; `dir` is that directory.
- `warnings` holds at most 32 entries and `hosts` at most 32; `warnings_more` and `hosts_more` (absent when 0) count the rest.
- `severity` is `serious` or `mild`; `file` and `line` are `null` when the rule has no place.
- The area is `unavailable` when the pending directory cannot be read; an empty directory is an empty list.

## 3. Actions

| `kind` | Fields | Effect |
|---|---|---|
| `aur_approve` | `pkgbase`; `content_hash`; `typed`: string or `null` | Writes the approval record a terminal review writes (rules accepted, hosts, maintainer, version; `network_in_build` is not touched); for `payload`, adds the kinds to the approval; removes the pending review |
| `aur_reject` | `pkgbase`; `content_hash` | Removes the pending review; the package stays unapproved |

- Calisto recomputes the content hash of the pending review's `dir`. It refuses with `reason: "changed"` when the request's
  `content_hash`, the stored one or the recomputed one differ.
- A report with a serious warning needs `typed == pkgbase`; otherwise `typed_mismatch`. Mild reports and `payload` reviews need no typed name.
- No pending review for `pkgbase`: `not_pending`.
- `dry_run` returns the effects without writing anything.
- Both actions go to the journal; undo of an approval restores the previous approval (or none) and the pending review.
- The origin of the change is `ventana` in the approval log (`calisto aur log`).
- Effects: `{"target":"aur_approval","pkgbase","version","accepted":[rule ids],"payload":[kinds]}` and `{"target":"aur_pending","pkgbase"}`. An approval returns both (the record written, then the review dropped); a rejection returns the second only.
- A payload review can only add kinds to an approval of the same content; with no approval, or one of other content, it is `changed`.
- Once paru has listed the built packages the approval record changes (its package list), so undo then refuses with `changed_since`.
- A review whose `hosts_more` is above 0 cannot be approved from a client (`invalid_target`): the approval would hold fewer hosts than a terminal's.
- A rejection is journaled and can be undone: undo puts the review back.

## 4. Gate exit code

When `calisto aur gate` or the build wrapper wrote a pending review it exits `3` (the code it already used for "no terminal"); paru
reports a failed `PreBuildCommand` or build. After the approval paru is run again and passes silently.

## 5. Fixtures

`proto/fixtures/v4/` holds `hello`, `aur_pending`, `act`, `result` and `errors`, in the same format as the earlier ones.
