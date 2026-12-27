# Files handed to an isolated application: see and withdraw them

**Goal:** the profile editor of Barita and `calisto perfil` list what the document portal lets an isolated
application read, and withdraw it one by one or all at once.
**Look:** variant A of `CODIGO/docs/planes/2026-12-26-barita-carpetas-entregadas-preview/` (approved by the author on
2026-12-26). **Deliveries:** E1 Calisto 0.11.0 (protocol v10), E2 Barita `BAR-8`. Two repositories, one landing each.

## Facts, measured on 2026-12-26 (xdg-desktop-portal 1.22.2, throwaway files)

| Fact | Consequence |
|---|---|
| `Documents.List(app_id)` gives `a{say}`: id and host path with a trailing NUL. `Info(id)` gives the path and every application's permissions | One `List` and one `Info` per document |
| `RevokePermissions(id, app, [read, write, grant-permissions, delete])` cuts that application at once; another one with the same document keeps it | Revoke, never `Delete` (it would take it from everybody) |
| A folder withdrawn while it is the working directory answers "permission denied" | A running application needs no restart |
| A file already open stays readable through its descriptor | The notice says so when the application runs |
| `List` still gives a file that was moved or deleted | The service checks the path and marks it `missing` |
| `flatpak permission-remove` does not cut a running portal | Not used |
| The interface has no signal | Barita asks again: section "Refresh" |

## Decisions

- **Request, not area:** nothing announces a change, so the list is read when somebody asks.
- **No undo:** withdrawing only takes access away; the person hands it over again from the application. The journal keeps
  a record that is not undoable. It is an exception to "records its inverse"; DESIGN.md gets its own decision row.
- **Removing a profile withdraws nothing**, as today: what was handed over waits, and shows again if the profile is
  created again under the same name.
- **Read-only list works in every mode;** withdrawing follows the kill switch (`disabled`), like every action.
- **Only the profile's own documents:** an id the application does not hold is skipped; if none is left, `unchanged`.
- **Refresh in Barita:** on opening the editor, after each withdrawal, and every 5 s while the editor is on screen.
- **Two texts differ from the preview** (author to approve with this plan):
  - the first line adds files opened with the application: `Lo elegiste tú al abrir o guardar desde la app, o al abrirlo
    con ella. Sigue valiendo cuando la vuelvas a abrir, hasta que lo retires.`
  - with the application running, the notice adds: `Si lo tiene abierto ahora, lo conserva hasta cerrarlo.`

## Wire, protocol v10 (`PROTOCOL-V10.md`, `proto/fixtures/v10/`; v1 to v9 do not change a byte)

```json
{"version":10,"request":{"type":"handed","name":"obsidian"}}
{"version":10,"message":{"type":"handed","items":[{"id":"xkKJ…","path":"/home/u/Notas","kind":"folder","mode":"rw","missing":false}],"more":0}}
{"version":10,"request":{"type":"act","dry_run":false,"action":{"kind":"handed_withdraw","name":"obsidian","ids":["xkKJ…"]}}}
```

- `kind` `file` | `folder`; `mode` `ro` | `rw`; `path` lossy UTF-8. At most 256 items sorted by path; `more` counts the rest.
- `ids` `null` = all of them, read by the service at that moment; else 1 to 256 ids of 1 to 64 bytes `[A-Za-z0-9_-]`.
- Effect: `{"target":"handed","profile":"obsidian","path":"/home/u/Notas","mode":"rw"}`, one per document withdrawn.
- Portal silent for 5 s or absent: `error` `unavailable`. Unknown profile: `invalid_target`. A peer at 1 to 9 gets
  `invalid_request` and never sees the action kind in `hello` or in the journal.

## Chunks

| Entrega | Chunk | Model | Effort | Why |
|---|---|---|---|---|
| E1 | H1 · protocol v10 | Sonnet 5.6 | medium | Repeats the v9 pattern |
| E1 | H2 · portal, action, journal | Sonnet 5.6 | medium | Contained; withdraws access, so its diff is read line by line |
| E1 | H3 · command line and documents | Sonnet 5.6 | medium | Existing patterns |
| E1 | H.R · final review | Opus 5.6 | high | Another model than the implementer; access control |
| E2 | B1 · `calisto-client` v10 | Sonnet 5.6 | medium | Repeats the v9 pattern |
| E2 | B2 · the section in the editor | Sonnet 5.6 | medium | Look approved, existing rows |
| E2 | BAR-8.R · final review | Opus 5.6 | high | Another model than the implementer |

Heuristic estimate. The planning session integrates and reads each diff. E2 starts when H1 is on its branch (B1 needs only
the fixtures) and lands after Calisto 0.11.0 is installed.

### H1 · protocol v10
- `crates/calisto-proto/src/envelope.rs`: `Request::Handed { name }` beside `ProfileFind`, check for version 10 and name.
  `message.rs`: `Message::Handed { items: Vec<HandedItem>, more: u32 }`. New `handed_item.rs`: `HandedItem`,
  `HandedKind`. `action.rs`: `Action::HandedWithdraw { name, ids: Option<Vec<String>> }`, kind needs 10. Effect `handed`.
- `calistod/src/socket.rs`: `Handed` refused like `ProfileFind`.
- Tests: every v10 fixture line parses and writes back the same; a v9 peer gets `invalid_request` for both and no kind in
  `hello`; `ids` empty, 257 long, or with `/` is `invalid_request`.

### H2 · portal, action, journal
- New `crates/calisto-session/src/profiles/handed.rs`: trait `Portal { list, info, revoke }`, real one over `zbus` with a
  5 s deadline and a fake for tests; `pub fn read(portal, app_id) -> Result<(Vec<HandedItem>, u32), Unavailable>`.
- `socket.rs`: `Handed` answered on the connection's thread, like `AppimageInspect`: a silent portal must not hold the
  action lane. `actions.rs`: `HandedWithdraw` on the apply lane; read, keep the ids it holds, revoke, read again;
  one still there is `failed`. `calisto-core/src/journal.rs`: the record, never undoable.
- Tests (fake portal): only the profile's ids are revoked and another application keeps its own; `null` takes all; a
  foreign id is skipped, only foreign ids is `unchanged`; `dry_run` revokes nothing; a silent portal is `unavailable`
  and a profile action still runs meanwhile; a moved file is `missing`; a non-UTF-8 path and the trailing NUL; 257
  documents give 256 and `more` 1; the kill switch refuses withdrawing and still lists; `calisto undo` refuses it.

### H3 · command line and documents
- `calisto perfil ver NOMBRE` ends with `Entregados (n)`; `calisto perfil retirar NOMBRE RUTA` and `… --todo`, with
  `--dry-run`, `--yes` and `--json` as its neighbours; control characters of a path escaped as in the other views.
- `PROTOCOL-V10.md`, DESIGN.md (decision row and section), THREAT_MODEL.md row "Forwarded files", README, evidence
  `docs/evidence/2026-12-handed.md`; version 0.11.0.
- Tests: parsing; a path the application does not hold says so and changes nothing; without a service it names the order
  that starts it.

### B1 · `calisto-client` v10
- `celestina-rs/crates/calisto-client/`: fixtures v10, `MAX_VERSION` 10, `Source::handed(&str) -> Result<Handed,
  CallError>`, the action and its bounds, the fake with the three documents of the preview.
- Tests: a v9 service answers "needs newer" and nothing is sent; bounds; fixtures round trip.

### B2 · the section in the editor
- New `barita/parts/src/permissions/profile_handed.rs`; called in `profile.rs` `body()` after `files()`; job and refresh in
  `profile_page.rs`, on the pattern of `FindJob`. Copy in `barita/parts/src/copy_profiles.rs`.
- Icons `folder` and `file-text`; second line `carpeta · lectura y escritura`, `archivo · solo lectura`, and
  `ya no existe` when `missing`; button `Retirar`; `Retirar todas` from two up; no dialog.
- States: list, none, portal silent, first read (nothing drawn for 200 ms, then the loading line), Calisto older than v10
  (no section), profile with an error (no section, as its neighbours).
- Tests: each state at 1000×680 and 640×420; the buttons with the keyboard; a late answer for another profile is dropped; a
  refresh keeps scroll and focus; `Retirar` sends that id only; the notice with one, with several and with the
  application running.

## Verification
- E1: chunk by chunk `cargo check -p` and filtered tests; once at the end `cargo fmt --all -- --check`, `cargo clippy
  --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`; `/simplify`; H.R (up to 3 rounds).
- E2: `python3 scripts/session-checks.py barita` once, clippy and tests of `calisto-client`; `/simplify`; BAR-8.R (up to 2).
- No smoke and no nest. By hand, the author (`VAL-BAR-28`): isolate an application, choose a folder and a file from it, see
  both, withdraw the folder with the application open, open it again.

## Not in this program
- A warning before handing over the whole home (Siderita's chooser).
- The same list for Flatpak applications.
