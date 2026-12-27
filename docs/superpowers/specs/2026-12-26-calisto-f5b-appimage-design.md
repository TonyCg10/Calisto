# F5 design, delivery B: AppImage (Calisto 0.10.0, protocol v9) and Barita's origin block

Status: approved by the author, 2026-12-26. Decisions B1–B4 and Q1 taken in chat the same day; preview approved the
same day with its four recommendations (P1–P4 below); Barita's part lands with F5-A's Barita delivery (one landing). Base: CALISTO `main` 30c7801 (Calisto 0.9.0, protocol v8, F5-A merged).
Moves to `CALISTO/docs/superpowers/specs/` with the plan when E1 starts. Version numbers are fixed at merge.
Look: `CODIGO/docs/planes/2026-12-26-calisto-f5b-preview-artefactos/index.html` (server `calisto-f5b-preview`, port
8821); summary `2026-12-26-calisto-f5b-preview-resumen.md`. Builds on
`CALISTO/docs/superpowers/specs/2026-12-25-f5-isolate-design.md` (F5-A, "the F5-A spec" below) and DESIGN.md 6.2.

## 1. Intent

An AppImage installs, updates and rolls back without ever executing its own code, and runs in an F5-A profile.
Malaquita (the suite's store, first version without AppImage) needs this to offer AppImage; Calisto does the file
work, Malaquita is the door, Barita shows the security side. Nothing here may leave the author unable to open an
app, and every step is undone from a terminal.

## 2. Decisions

| Id | Question | Chosen | Rejected |
|---|---|---|---|
| B1 | Who does what | Calisto: read, signature and fingerprint, extract, integrate, profile, update, roll back, remove, all over protocol v9 and `calisto appimage`. Malaquita: install from a file or a double click, Instalados, «Actualizar todo», «Volver a la anterior», the stop «Calisto necesita tu revisión». Barita: the profile (F5-A editor), the «Origen» block and the review of a changed key (as the AUR review, Malaquita D5) | Everything in Barita; both install |
| B2 | Permissions at install | The F5-A closed profile. Calisto proposes network, GPU and sound from what the image carries (5.6), ticks nothing; the install request takes the grants the person ticked | Proposals ticked; no proposals |
| B3 | Electron | Detected (5.5); launched in the box with `--no-sandbox --ozone-platform=wayland` appended (corrected in 0.10.1: the spec had `--ozone-platform-hint=auto`, which Electron 45 no longer knows, so it picked X11 and exited 1); the box sets `XDG_SESSION_TYPE=wayland`; Barita and the install answer say so | Refuse Electron; drop `--disable-userns` for them (reopens forgeable identity, F5-A D7 item 10) |
| B4 | Versions on disk | Current version extracted plus its `.AppImage`; the previous one only as its `.AppImage`; rollback re-extracts | Both extracted |
| P1 | Where «Origen» goes | Top of the profile editor, before «Compartir» | After «Lanzador» |
| P2 | Accepting a new key | Typing the app's name, as the AUR approval | One button |
| P3 | Removing | Tree, profile and menu entry deleted; both `.AppImage` files to the freedesktop trash, `undo` takes them back; home stays (F5-A P2) | Delete without trash |
| P4 | Unsigned image | Installs; «Sin firma» in amber with what it means | Typed confirmation |

My calls (the author may still reject them):

| Id | Call | Why |
|---|---|---|
| N1 | Squashfs reader: crate `backhand` (pure Rust), `default-features = false`, features for gzip, xz, zstd, lz4. Chunk C0 measures its tree; more than 25 new crates, or a C library that is not bundled, stops and goes back to the author (fallback: an own read-only reader) | Memory-safe reader (THREAT_MODEL T7); bundled C inside the binary is allowed by the author's rule |
| N2 | Signatures through `gpg --show-keys` and `gpgv` as children in bubblewrap, keyring of Calisto's own | No OpenPGP crate; `gpg` is installed; children are how Calisto uses curl and bsdtar |
| N3 | Downloads through `curl` as a child, whole file, no zsync delta | Calisto already fetches with curl; delta is an optimisation with a large parser surface |
| N4 | Calisto checks for updates only when asked (Malaquita's refresh, `calisto appimage buscar`); no timer | No resident behaviour; Malaquita already owns the update schedule (its §5.5) |
| N5 | The extracted tree is bound read-only at `/app`; `APPDIR=/app`; the entry's `Exec` names the host path, which `calisto-run` maps to `/app` inside the box | An unprofiled launch (panic, «Abrir sin perfil esta vez») must find the program on the host |
| N6 | Electron flags live in the profile (`[appimage] electron = true`), appended only inside the box | Panic execs the entry command unchanged, where Chromium's own sandbox works |
| N7 | The version a rollback or update leaves behind is deleted when it is not `current` or `previous`. It is Calisto's own copy; the person's original file is never touched | Disk; AGENTS "deletes no user file" holds |
| N8 | Name clash with an existing profile: the AppImage's profile takes `<name>-appimage` | Never overwrite an F5-A profile of a repo app of the same name |
| N9 | No catalogue: AppImages come from a file the person has. No search of AppImageHub | No trustworthy index; Malaquita's search stays AppStream |

## 3. Scope

In: type 2 AppImage (ELF runtime + squashfs), x86_64 and the machine's own architecture only; the reader; signature
check with a pinned key; integration (menu entry, icon); F5-A profile with an `[appimage]` table; updates from
`zsync|<url>` and `gh-releases-zsync|…`; rollback; remove; area `appimages`, request `appimage_inspect`, six actions;
`calisto appimage`; Barita's origin block, banners, proposals, key review; antivirus pass through F8.

Out: type 1 (ISO 9660), payloads other than squashfs (dwarfs, DESIGN Out), `pling-v1-zsync` and other update kinds
(the item says «sin actualizaciones automáticas»; a newer file installed by hand is still an update, 6.4), zsync
delta, a catalogue, FUSE mounting, running the AppImage runtime, auto-updates without a request, Malaquita's
screens (Malaquita program), Chromium/Electron apps installed by other means in F5-A profiles (still do not start:
limit, 11).

Measured: no AppImage exists on the reference machine (F5-A spec §2; the four "AppImage" files under
`~/.config/Ryujinx/` are PyInstaller executables). `gpg` 2.x and `bwrap` are installed; `squashfs-tools` and
`zsync` are not.

## 4. Components

```text
calisto-appimage (new crate)  reader: ELF end, sections, squashfs listing and extraction (backhand), desktop entry and
                              icon pick, Electron/X11/proposal rules, update-info and zsync parsing, SHA-1 (own)
  bin calisto-appimage-read   the reader as a child: runs in bubblewrap, file by fd, output dir bound, no network
calisto-core::appimage        store layout, version records, signature state machine, plan of each action (pure)
calisto-core::profile         `[appimage]` table: tree bind at /app, APPDIR, Electron args (box_spec), exec mapping
calisto-run                   maps the entry's host path to /app; appends Electron args inside the box only
calisto-session::appimage     area `appimages`, `appimage_inspect`, the six actions, jobs (download, extract, scan)
calisto-cli                   `calisto appimage …` (in-process when the session is stopped, as `calisto perfil`)
Barita (Celestina)            Permisos: origin block, banners, proposals, key review dialog (E2)
Malaquita (Celestina)         not in this design: consumes v9 (section 9)
```

`calisto-appimage` links `calisto-proto` only for shared bounds; `calisto-core` does not link it (the reader's
dependencies stay out of `calisto-run`). The session and the CLI start `calisto-appimage-read` as a child.

## 5. Reading an AppImage

### 5.1 Recognise

Read by fd, never executed, never `chmod +x`. Checks in order, each a refusal reason:
- ELF64 little-endian, magic `AI\x02` at offset 8 (type 2); `AI\x01` → `type1`; neither → `not_appimage`.
- `e_machine` equals the machine's (`x86_64` here) → else `wrong_arch`.
- Payload offset = end of the ELF section header table (`e_shoff + e_shnum * e_shentsize`, the AppImage spec rule);
  squashfs magic `hsqs` there → else `payload_unsupported`.
- File size ≤ 2 GiB → else `too_large`.
- ELF sections read (bounded, 64 KiB each): `.upd_info`, `.sha256_sig`, `.sig_key`.

### 5.2 Extract (`calisto-appimage-read`, in bubblewrap)

bwrap: `--unshare-all --disable-userns --die-with-parent --new-session --clearenv`, `/usr` read-only, the AppImage
passed as fd 3, the target `v<k>/tree` bound read-write at `/out`, nothing else of the home. Rules:
- Compression: gzip, xz, zstd, lz4; others → `payload_unsupported` naming it.
- Bounds: tree ≤ 8 GiB, ≤ 200 000 inodes, depth ≤ 64, name ≤ 255 bytes; over → `too_large`.
- Regular files, directories and symlinks only; device nodes, fifos and sockets skipped and counted.
- Modes: setuid, setgid and sticky bits cleared; files 0644 or 0755, directories 0755; owner = the user.
- Names with `/`, `..`, NUL or that are not valid as one path component → refused (`payload_unsupported`).
- Symlinks kept as written (absolute ones resolve inside the box against `/usr` or `/app`); never followed while
  writing: the writer opens each parent with `O_NOFOLLOW` under `/out`.
- Hard links become copies.
- Output: the tree plus a JSON report on stdout (bounded 1 MiB): version, desktop entry, icon path, Electron, X11
  verdict, proposals, counts, sizes.

### 5.3 Desktop entry and icon

The one `*.desktop` at the tree's root (none, or more than one → `payload_unsupported`). `Name`, `Icon`,
`MimeType`, `Categories`, `Comment` kept; `Exec` parsed with F5-A's `exec.rs` (no shell lines: `shell_exec`); its
program must be `AppRun` or a path inside the tree. Icon: `<Icon>.png|.svg` at the root, else `.DirIcon` if PNG or
SVG, else `usr/share/icons/hicolor/{256x256,128x128,scalable}/apps/<Icon>.*`; copied to `<name>/icon.<ext>`, at
most 1 MiB. Version: `X-AppImage-Version`, else the AppStream file's newest `<release version>` (quick-xml is not
added: a bounded text scan of `usr/share/metainfo/*.xml` for `<release version="…"`), else the file name's version
pattern, else «sin versión».

### 5.4 Name

From the entry's file name as F5-A P4 (`obsidian.desktop` → `obsidian`), `<name>-appimage` on a clash (N8). Profile
id `org.calisto.run.<name>`, which must not equal an installed Flatpak id (F5-A rule).

### 5.5 Electron and X11

- Electron: the tree holds `resources/app.asar` or `resources/app/package.json` and a binary that names
  `libnode.so` or the string `Electron/`. Verdict names the files that matched.
- X11 (F5-A 4.7 applied to the tree): the main binary (the entry's program, or `AppRun`'s target if ELF) plus the
  tree's `usr/lib` and `lib` are Wayland-capable when any of them names `libwayland-client`, the tree holds a Qt
  `platforms/libqwayland*.so`, or the app is Electron. Else, if anything names `libX11.so` → `x11_required`
  (install refused, the answer says why). With a script `AppRun` and no ELF main binary every ELF file in the tree decides (changed 2026-12-27: LMMS 1.2.2 was taken for Wayland). Not seen: a program behind an ELF launcher `AppRun` outside `usr/lib` and `lib`, a toolkit left to the host, and a script that forces X11 itself.

### 5.6 Proposals (explainable, never applied by themselves)

| Proposal | Rule (any file in the tree, or the main binary, names) |
|---|---|
| `dri` | `libGL.so`, `libEGL.so`, `libvulkan.so`, `libgbm.so`; or Electron |
| `pulseaudio` | `libpulse.so`, `libasound.so`, `libpipewire-0.3.so`, `libSDL2`; or Electron |
| `network` | `libcurl.so`, `libssl.so`, `libQt6Network`/`libQt5Network`, `libsoup`; or Electron |

Each proposal carries `why` (the first file and library that matched). Nothing proposes portals, paths or bus names.

## 6. Signature, updates, versions

### 6.1 Signature state

- The image carries `.sha256_sig` and `.sig_key`, both non-empty: the digest is SHA-256 of the file with those two
  sections zero-filled (AppImage spec; chunk C0 confirms against the samples). `gpg --batch --no-options --homedir
  <empty tmp> --with-colons --show-keys` reads the key's fingerprint and first user id; `gpgv --keyring
  <tmp keyring from that key>` checks the signature over the digest. Both in bubblewrap, no network, 10 s deadline.
- States: `signed` (valid; key = fingerprint), `unsigned` (sections absent or all zero), `bad` (present, does not
  verify) → install refused with `bad_signature`.
- Pinning: the first install pins the fingerprint in `appimages/<name>/key.json` (and the key in `key.gpg`).

### 6.2 Review

A new version (update or a newer file installed by hand) is checked against the pin:

| Pin | New | Result |
|---|---|---|
| fingerprint F | signed by F | proceeds |
| fingerprint F | signed by G | `review_needed` (`key_changed`); nothing installed |
| fingerprint F | unsigned | `review_needed` (`unsigned_after_signed`) |
| none (unsigned so far) | unsigned | proceeds, still «Sin firma» |
| none | signed by G | proceeds; G becomes the pin (shown as «Firmado desde la <version>») |

`review_needed` keeps the downloaded file in `appimages/<name>/pending.AppImage` (one at most; a newer one replaces
it) and the item's `review`. `appimage_key_accept {name, fingerprint|null, typed}` (typed must equal `name`, P2)
pins the new key (or clears the pin for `null`) and, in the same batch, installs the pending file as an update.
Rejecting = doing nothing; the next check asks again; `appimage_key_reject {name}` drops the pending file.

### 6.3 Update information

`.upd_info` text, at most 1 KiB, one line:
- `zsync|<https url>` → fetch the `.zsync` control file (≤ 64 KiB), parse header lines `Filename`, `URL`, `SHA-1`,
  `Length` until the blank line; `URL` relative to the control file's URL.
- `gh-releases-zsync|<owner>|<repo>|<tag or latest>|<pattern>` → `https://api.github.com/repos/<owner>/<repo>/releases/latest`
  (or `/tags/<tag>`), JSON ≤ 1 MiB, first asset whose name matches `<pattern>` (`*` only) → its
  `browser_download_url` is the control file; then as above.
- anything else → `update.kind = "none"` with the line kept for display.

Hosts are shown before any download (`update.where`). HTTPS only, curl `--proto =https --max-redirs 5
--max-filesize`, 30 s connect, the file's `Length` + 1 MiB cap. The new version is known from the control file's
`Filename` and, after download, from 5.3. The download must match `Length` and `SHA-1` (`mismatch` otherwise), then
passes 5.1–5.6 and 6.2 like a new file.

### 6.4 Layout and switches

```text
$XDG_DATA_HOME/calisto/appimages/<name>/
  v<k>/file.AppImage      0600, the file as read
  v<k>/tree/              current only (B4)
  current -> v<k>         symlink (so the program is current/tree/…), swapped with rename(2)
  previous -> v<j>        symlink or absent; v<j>/tree absent
  pending.AppImage        a download waiting for review (6.2)
  key.json, key.gpg       the pin
  icon.<ext>
  state.json              versions, sizes, sources, last check, last scan, proposals; 0600, ≤ 64 KiB
```

- Update: extract into `v<new>/tree`, scan, then one journalled switch: `previous` → old `current`, `current` → new,
  old `previous` deleted (N7), old current's tree deleted — unless an instance runs (`running` from the scopes of
  F5-A): then its deletion waits, `state.json` marks it, and the session (or the next `calisto appimage` run)
  removes it when no instance runs. A running app keeps its tree until it exits.
- Rollback: extract `previous` into its tree, swap the symlinks (the newer becomes `previous`, its tree deleted as
  above). Unavailable without `previous`.
- A file installed by hand for a name that exists is an update (same entry file name) after a confirmation that
  names both versions; an older version than current is a rollback-like switch, said so.

## 7. Integration and the box

### 7.1 Files written at install (one journal record)

- `appimages/<name>/…` as 6.4.
- The F5-A profile `$XDG_CONFIG_HOME/calisto/profiles/<name>.toml`, with the grants the request carried, plus:
  ```toml
  [appimage]
  name = "obsidian"          # the store directory
  electron = true            # appends --no-sandbox --ozone-platform=wayland inside the box only
  ```
  `exec = ["<data>/calisto/appimages/obsidian/current/tree/<program>", <image args>]` (absolute host path; N12). The F5-A validator accepts this
  path as the program only for a profile with `[appimage]` whose `name` matches the store directory.
- `$XDG_DATA_HOME/applications/org.calisto.run.<name>.desktop` from the image's entry: `Exec=calisto-run <name> --
  <exec> <field code>`, `Icon=<absolute path of icon.<ext>>`, `X-Calisto-Profile=<name>`, `X-Calisto-AppImage=<name>`;
  `Actions` dropped (F5-A rule). There is no system entry, so no hiding file.
- The home `homes/org.calisto.run.<name>/` (F5-A M6).

The journal records file contents for the profile and the entry (F5-A rule) and, for the store, the symlink targets
and the version directories created; the trees are not copied into the journal. Undo of an install removes the
version directory it created and the files; undo of an update or rollback swaps the symlinks back while both
`.AppImage` files exist (re-extracting a tree if needed); undo of a remove takes the two files back from the trash
(they keep a `.trashinfo`), re-extracts and rewrites profile and entry. A missing file → `changed_since`.

### 7.2 Box additions (calisto-core `box_spec`, calisto-run)

- `--ro-bind-fd <fd of current/tree opened at launch> /app` (the version cannot change under a running box);
  `APPDIR=/app`, `APPIMAGE` unset, `ARGV0` = the entry's name.
- The command after `--` must start with the profile's `exec` (F5-A M4). `calisto-run` replaces the tree prefix of that
  first word by `/app` inside the box and appends `--no-sandbox --ozone-platform=wayland` when `electron`, before the
  remaining arguments. File arguments go through the document portal as F5-A 4.6.
- Panic and «Abrir sin perfil esta vez»: exec the entry command on the host as written (`current/tree/AppRun …`,
  Chromium's sandbox works there). Before the exec, still without reading a profile, `calisto-run` sets
  `APPDIR=<dir of the program>` when the program path matches `<data>/calisto/appimages/<name>/current/tree/` (a pure
  path test). Nothing else changes in F5-A section 5.
- The tree is never in `[filesystems]`; it cannot be made writable (`.local/share/calisto` is already on F5-A's
  forbidden list). `calisto-run`'s program check (`require_program`, which looks for a program under `$HOME` in the
  profile's home) gains an `[appimage]` branch: the program must exist in the host tree named by the table.

### 7.3 Antivirus (F8 changes, N14)

- Install and update: after extraction and before the switch, the session submits `v<new>/tree` as one job to F8's
  queue (arrivals priority) and waits up to 10 minutes for the engine (start-up included); past that, or engine absent,
  or the session stopped (CLI offline): proceeds with `scan.state = "not_scanned"`, said «sin analizar». A detection
  refuses (`detected`, signature name in the answer) and deletes `v<new>`.
- F8 treats the store `$XDG_DATA_HOME/calisto/appimages` as report-only: a detection there is `held` (F8's state for
  a file it must not move), never moved by F8; trees are included in the daily pass. This is new F8 code (C6).
- A detection on an installed version sets `scan.state = "detected"` and `detail`, and the item's notice and Barita's
  banner say so. What the launcher does then is Q1 (13b).

## 8. Protocol v9

New `PROTOCOL-V9.md` extending v8; fixtures `proto/fixtures/v9/`. Peers at 1–8 see none of it.

| Addition | Shape |
|---|---|
| Area `appimages` | Item per installed AppImage, key = name (8.1) |
| Request `appimage_inspect {path}` | What an install would do, nothing changed (8.2) |
| Request `appimage_check {name|null}` | Fetches update information for one or all; answers `checked {results}`; the area updates |
| Actions | `appimage_install {path, sha256, replace, grants: {network, dri, pulseaudio}}`, `appimage_cancel {name}`, `appimage_dismiss {name}`, `appimage_update {name}`, `appimage_rollback {name}`, `appimage_remove {name}`, `appimage_key_accept {name, fingerprint|null, typed}`, `appimage_key_reject {name}` |
| Refusals | `not_appimage`, `type1`, `wrong_arch`, `payload_unsupported`, `too_large`, `bad_signature`, `review_needed`, `detected`, `no_update`, `download_failed`, `mismatch`, `x11_required`, `shell_exec`, `flatpak_id`, `exists`, `typed_mismatch`, `busy`, `changed_since`, `appimage` (v8 `profile_remove` on an AppImage profile) |
| Effects | `target` `appimage` (`name`, `before`, `after`: `{current, previous}` versions), `profile`, `desktop_entry` (v8), `trash` (`path`, `trashed_as`) |
| `overview` | `appimages`: `{"count":n,"updates":n,"reviews":n}` |

### 8.1 Item

```json
{"key":"krita","name":"Krita","profile":"krita","entry":"org.kde.krita.desktop","icon":"/home/u/.local/share/calisto/appimages/krita/icon.png",
 "version":"5.2.9","installed_at":"<UTC>","file_bytes":205520896,"tree_bytes":432013312,
 "signature":{"state":"signed","fingerprint":"7A1D…A9B4","uid":"Krita (AppImage signing key)","pinned_at":"<UTC>","since_version":"5.2.9"},
 "update":{"kind":"zsync","line":"zsync|https://…","where":"download.kde.org","checked_at":"<UTC>","available":"5.2.10","error":null},
 "previous":{"version":"5.2.8","file_bytes":203423744},"review":null,
 "scan":{"state":"clean","at":"<UTC>","detail":null},"electron":false,
 "proposals":[{"key":"dri","why":"usr/lib/libGL.so.1"}],"running":0,"cleanup_pending":false,
 "job":null,"last_failure":null}
```

- `signature.state`: `signed` | `unsigned`. `review`: `null` or `{"version","kind":"key_changed"|"unsigned_after_signed","fingerprint"|null,"uid"|null,"since":"<UTC>"}`.
- `update.kind`: `zsync` | `github` | `none`; `error` names the last failed check (`download_failed` text).
- `scan.state`: `clean` | `not_scanned` | `detected`.
- `job`: `null` or `{"kind":"install"|"update"|"rollback","phase":"download"|"verify"|"extract"|"scan"|"switch","done":n,"total":n|null}`,
  updated at most twice a second: Malaquita draws its progress panel from it.

### 8.2 `appimage_inspect`

`{"type":"appimage_inspect","path":"/home/u/Descargas/krita-5.2.9-x86_64.AppImage"}` →
`{"type":"inspected","name","display","sha256","version","file_bytes","tree_bytes_estimate","signature":{…, "pin":"new"|"same"|"changed"|"none"},
"update":{kind,line,where},"electron","x11":null|rule,"proposals":[…],"exists":null|{"version","relation":"newer"|"older"|"same"}}`
or the refusal reason. Reads and runs the reader into a temporary directory that is deleted. `path` must be a
regular file the user owns or can read, outside Calisto's directories.

Each action is journalled and honours `dry_run`; `busy` when another AppImage job runs (one at a time).

## 9. Malaquita's contract (Celestina, not in this design)

- Opening: Malaquita's entry declares `MimeType=application/vnd.appimage;application/x-iso9660-appimage;`;
  `malaquita --install <path>` calls `appimage_inspect` and shows its sheet: name, version, size, signature line,
  update source, Electron note, the proposals as unticked switches with their `why`; «Instalar» sends
  `appimage_install` with the ticks.
- Instalados: the `appimages` area beside the other origins; «Volver a la anterior» → `appimage_rollback`,
  «Quitar» → `appimage_remove`.
- Actualizaciones: `appimage_check {null}` on open and «Comprobar»; «Actualizar todo» sends `appimage_update` per
  item with `available`, after repositories and Flatpak; `review_needed` stops the panel on «Calisto necesita tu
  revisión» with «Revisar» → `barita --page permisos --app calisto:<profile>`.
- Malaquita never reads the files, never runs curl or gpg for AppImage, never decides a key.

## 10. Command line

`calisto appimage` (list), `calisto appimage ver|instalar <ruta>|buscar [<nombre>]|actualizar <nombre>|atras
<nombre>|quitar <nombre>|revisar <nombre>` with the preview's section 5 texts. `instalar` asks each proposal
(«¿Darle la GPU? Trae libGL (s/N)»), default no. `revisar` prints both fingerprints and asks for the typed name.
`--yes`, `--dry-run`, `--json` (English). With the session stopped, `calisto appimage` runs in-process (reader child,
curl, gpg as in the session); the scan is skipped and said.

## 10b. Builder check resolutions (my calls, N10–N16)

| Id | Call |
|---|---|
| N10 | Long jobs do not use the one-at-a-time action worker. `appimage_install`, `_update`, `_rollback` validate, answer `result` `accepted` with `job` (name), and run in an AppImage worker (one job at a time, `busy` otherwise). The journal record is written at the switch, before it. A job's outcome lives in the area: during a first install the item exists with `version: null`, `job` set; a failure leaves `last_failure {at, reason, detail}` on it until `appimage_dismiss {name}` or the next try. `appimage_cancel {name}` stops download, extract or scan (not the switch) and deletes `v<new>`. `appimage_remove` and `_key_*` are ordinary actions. |
| N11 | `appimage_install` carries `sha256` (from `inspected`, which gains it) and `replace: bool`. A different digest → `changed_since`; an existing name without `replace` → `exists`. |
| N12 | `exec` = the image entry's program inside the tree (`AppRun` or another tree path) plus its arguments, with `--no-sandbox` and `--disable-gpu-sandbox` removed (host launches keep Chromium's sandbox; N6 adds them back inside the box only). |
| N13 | Undo restores what the switch touched: symlinks, `key.json`/`key.gpg` (journalled as whole contents, so undo of `appimage_key_accept` restores the old pin), `state.json`, profile, entry. The older `previous` that an update deletes (N7) is not restored; the undo result says so and it is the only thing not byte for byte. |
| N14 | F8: the store is report-only (`held`), trees join the daily pass; install waits ≤ 10 min for the engine (7.3). |
| N15 | F5-A actions on an AppImage profile: `profile_remove` (and `calisto perfil quitar`, Barita's «Quitar perfil») refuse with new reason `appimage` («quítala como AppImage»); switches, paths, portals and bus work as for any profile. A hand edit of `exec` or `[appimage]` that breaks the matching rule is a profile `error` (F5-A), and the launcher offers «Abrir sin perfil esta vez», which runs the host tree. |
| N16 | Deferred tree deletion checks both the profile's scopes and `/proc/*/maps` and `/proc/*/cwd` for a path under that tree (unprofiled and panic launches leave no scope). |

## 11. Limits said out loud

- Most AppImages are unsigned: Calisto then knows the file matches what its server publishes over TLS, nothing about
  who made it. The first signed file is trusted on first use.
- Electron apps run without Chromium's own sandbox; the box is the only barrier between their renderer and the rest.
- Chromium or Electron apps installed by other means still do not start in an F5-A profile; F5-B does not change
  that.
- An `AppImage` that exits on its own within 10 s of the start (any code but 0 and a stop someone sent) gives the
  notice «Se cerró nada más arrancar dentro de su perfil (código N)…» with «Abrir sin perfil esta vez» (0.10.1). One
  that keeps running without a window still says nothing: Calisto cannot tell "no window" from "still loading".
- Proposals read library names; an app that loads sound another way gets no proposal.
- A flaw in the squashfs reader runs as the user inside bubblewrap (THREAT_MODEL T7); `gpg` parses the key and
  signature, also in bubblewrap.

## 12. Documents to change (E1)

DESIGN 6.2 (sections 5–7 in short), 9 (the layout of 6.4, `pending.AppImage`, trash use), 10 (update hosts:
the image's own `zsync` host, `api.github.com`, GitHub's asset hosts; config switch `[appimage] updates = true`),
12 (B1–B4, N1–N3 as the next free D numbers). F8 spec/DESIGN 6.4: the store is report-only (`held`) and its trees
join the daily pass (N14). THREAT_MODEL: T6/T7 rows updated (pin, review, reader in bwrap, gpg in
bwrap, Electron without its sandbox), surface row "AppImage reader" and "gpg". PROTOCOL.md row F5-B. ROADMAP F5-B
status. README. AGENTS.md: eight crates; `calisto-appimage` reader runs isolated. Workspace dependency `backhand`
(N1). `config.example.toml` `[appimage]`.

## 13. Exit and validation

ROADMAP exit as tests, all on fixture images built in the tests (backhand's writer, a stub ELF with the AppImage
magic and sections, gpg-signed with a throwaway key in a temp home):
- Installing never executes the file: the fixture's runtime stub writes a marker if run; the marker never appears
  (install, inspect, update, rollback). The file is never made executable.
- A crafted image (path traversal, symlink then file through it, device node, 300 000 inodes, setuid file, wrong
  section offsets) is refused or sanitised as 5.2 says.
- Signature table 6.2, every row.
- Update over a local HTTPS server in the test (or curl against `file://` refused: the test uses a tiny TLS
  server with a test CA passed through `CURL_CA_BUNDLE` only in tests): mismatch, length cap, redirect cap.
- Rollback and undo of install, update, rollback and remove restore files byte for byte.
- `calisto panic` with an AppImage profile execs `current/tree/AppRun` on the host without Electron flags and with `APPDIR`.
- The real-image check: C0's samples inspected (`appimage_inspect` only, never run) and their signatures checked.

Security review: three rounds (reader, signature, launcher change). VAL rows for the author: install Obsidian from
the file through `calisto appimage instalar` (or Malaquita once it has the door), open it from the menu, grant
network and write a note in a granted folder; Krita (signed) update and rollback; key-change review on a re-signed
fixture; panic and back; remove and undo.

## 13b. Author question

Q1 · A later antivirus detection on an installed AppImage (author, 2026-12-26): **stop and ask**. The session writes
`appimages/<name>/detected.json` (`at`, `signature`, `path`, 0600) when F8 holds a detection under that app's
`current/tree`. `calisto-run`, on the profiled path only, refuses an `[appimage]` profile while that file exists:
F5-A's notice with the detection («Kdenlive no se abrió: el antivirus encontró <firma>») and «Abrir sin perfil esta
vez»; panic is unchanged. The file goes with an update, a rollback, a remove, or F8's exemption («No volver a
avisar», keyed by SHA-256 and signature). Barita's origin block and Malaquita's row say it. Rejected: only warn;
block every launch.

## 14. Not checked while designing

The exact signature digest rule and how many real images carry one (C0); backhand's dependency tree and its
handling of the samples' compression (C0); Obsidian's start with `--no-sandbox --ozone-platform=wayland` inside an
F5-A box (no session runs a sample: the author's VAL row); whether F8's engine scans a
400 MB tree within its job bounds; the GitHub API's unauthenticated rate limit (60 requests per hour) with many
AppImages; how Celestina's launcher shows an absolute `Icon=` path.

## Amendments after security review round 3 (author, 2026-12-26)

| Finding | Was | Now |
|---|---|---|
| H1 | The profile owns the entry's name on the bus | Owns none; the name comes from the image. `profile_bus` adds it |
| H2 | 7.3 and Q1: the tree is scanned and flagged | The version directory, file and tree; a detection in either refuses or flags |
| H3 | Remove deletes the pin | The pin stays while the home does; an install over that home with another key or unsigned is `review_needed` |
| H6 | 6.4 warns of an older version only for a manual install | A downloaded update older than the installed version is refused (`no_update`) |
| H9 | 5.3 copies `MimeType` | `x-scheme-handler/http` and `/https` are dropped |
