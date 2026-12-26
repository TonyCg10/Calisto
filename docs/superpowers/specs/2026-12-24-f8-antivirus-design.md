# F8 design: antivirus (Calisto 0.8) and its Barita pages

Status: approved by the author, 2026-12-24, with P1 and P2 as recommended (A12, A13). Implements ROADMAP F8 and DESIGN.md sections 6.8, 8 and 9. Look:
`/home/toni/CODIGO/docs/planes/2026-12-24-calisto-f8-preview-artefactos/index.html`, approved 2026-12-24 with
the six recommendations of its section 10.

## 1. Decisions

Fixed before F8 (DESIGN D5, ROADMAP): a user `clamd`, on demand and isolated (read-only, no network); no
on-access scanning, no system `clamd`, no third-party signatures; quarantine moves and restores; it is Calisto's
only automatic change; the scanner holds no memory while idle.

Taken with the author on 2026-12-24:

| Id | Question | Chosen | Rejected |
|---|---|---|---|
| A1 | What the daily pass covers | Downloads, Documents and the AppImage directory, extendable; plus the quick scan's places | The whole home: gigabytes of build trees for Windows-leaning signatures; downloads only |
| A2 | Scans the person starts | A quick scan (places something would hide to start again) and a scan of a chosen path | None |
| A3 | Quiet hours | No fixed hour: once a day, the first time the machine is on mains and idle for 1 min; stop when that ends. Amended by the author 2026-12-26 (was 10 min): the shell suspends at 240 s, so 10 min never came; about 3 min a time, resumed from the cursor. Limit: with caffeine on, the pass runs only while the session is locked | A time window; manual only |
| A4 | False positives | Restore offers «No volver a avisar», on by default: an exemption keyed by SHA-256 and signature name | No exemption; exemption by path |
| A5 | Where the work runs | All inside `calisto-session`; `clamd` in bubblewrap with no home, scanning file descriptors Calisto passes | systemd timer and user unit (no idle condition, `clamd` cannot exit when idle); `clamscan` per batch (reopens the decided engine) |
| A6 | Sidebar | One entry «Antivirus» with tabs Análisis and Cuarentena; the count of quarantined files on the entry | Two entries |
| A7 | Notices | On a detection, and once when the daily pass is 3 days late; never for a clean scan | One per scan |
| A8 | Restore from a notice | Never; the notice opens Barita | A button on the notice |
| A9 | Restore onto an occupied path | The file returns as `name (devuelto).ext`; the other file is untouched | Refuse |
| A10 | Adding folders | From Barita or the command line, undoable, kept in Calisto's state, not `config.toml` | `config.toml` only |
| A11 | Deleting from quarantine | Calisto does not; the person removes the directory by hand | A delete button |
| A12 | Idle (P1) | The Celestina shell sets logind `IdleHint` at its first idle step; Calisto reads logind and falls back to `LockedHint` | `LockedHint` only |
| A13 | Programs that start with the session (P2) | A detection in 5.4 items 1 and 2 is reported, not moved; «Mover a cuarentena» moves it | Move everything on its own |

Section 12 keeps the reasoning behind A12 and A13.

## 2. Measured on the reference machine (2026-12-24, read only)

| Fact | Value |
|---|---|
| ClamAV | `clamav 1.5.5-1`; `clamav-freshclam.service` enabled and active; `clamav-daemon` disabled |
| Signatures | `/var/lib/clamav`: `main.cvd` (v63, 3 287 027), `daily.cld` (v28221, 355 842, built 2026-12-24 06:26 UTC, written 13:01 local), `bytecode.cvd` (80); 170 MB |
| Engine load | `clamscan` on an EICAR file in a private temp dir: 3.5 s, peak RSS 973 MiB, `Eicar-Test-Signature FOUND` |
| Downloads | `XDG_DOWNLOAD_DIR=$HOME/Descargas`, empty; same Btrfs as `~/.local/share` (`/dev/nvme1n1p2[/@home]`) |
| AppImage directory | None yet (F5). Four AppImage files under `~/.config/Ryujinx/` (273 MB) |
| Quick scan places | 7 own processes run from outside `/usr`; 9 user units; no `~/.config/autostart`; `~/.local/bin` 47 files, 366 MB; 80 desktop entries; own executables in `/tmp`, `/var/tmp`, `/dev/shm`: 10 492 (3.3 GB), 10 015 (22 MB) under rule 5.4 |
| Power | A battery; UPower `OnBattery` false at the time |
| Idle | logind `IdleHint=no`, `IdleSinceHint=0`: nothing ever set it. The shell sets `LockedHint` only |

## 3. Components

```text
calisto-session
  scan/watch      inotify on the watched directories -> queue
  scan/quiet      logind + UPower conditions -> daily pass, checkpointed
  scan/engine     starts clamd in bubblewrap, passes fds, stops it after 60 s idle
  scan/jobs       one job at a time: arrival, daily, quick, path; progress into area `scans`
  quarantine      move, record, restore, exemptions (pure rules in calisto-core)
calisto           scan, quarantine (restore works with the service stopped)
Barita            page «Antivirus» (Celestina)
Celestina shell   sets logind IdleHint at its first idle step (P1)
```

Pure rules (target lists, partial-download names, verdict parsing, the move protocol's decisions, exemption
matching, quiet conditions) live in `calisto-core` under `scan/` and `quarantine.rs`, testable without IO.

## 4. Engine

- **Start.** On the first queued file. `calisto-session` writes `$XDG_RUNTIME_DIR/calisto/clamd/clamd.conf` (0600,
  in a 0700 directory) and runs, with a fixed argv, `nice -n 19 ionice -c 3 bwrap … /usr/bin/clamd --config-file=…
  --foreground`. bubblewrap: `--unshare-all` (no network), `--die-with-parent`, `--new-session`, `--ro-bind /usr
  /usr`, the usual `/lib`, `/lib64`, `/bin` symlinks, `--ro-bind /etc/ld.so.cache`, `--ro-bind /var/lib/clamav
  /var/lib/clamav`, `--bind` of the runtime `clamd/` directory, `--proc /proc`, `--dev /dev`, `--tmpfs /tmp`. No home,
  no session bus, no Wayland socket. Same shape as `calisto-aur/src/sandbox.rs`; the argv builder is a sibling of
  `bwrap_argv`, with its own allowlist and tests.
- **Configuration written.** `LocalSocket` in the runtime directory, `Foreground yes`, `DatabaseDirectory
  /var/lib/clamav`, `TemporaryDirectory /tmp` (the sandbox's tmpfs), `ConcurrentDatabaseReload no` (a reload would
  hold two copies), `SelfCheck 0`, `MaxThreads 2`, `MaxFileSize 1024M`, `MaxScanSize 1024M`, `StreamMaxLength 1M`
  (streams are not used), `AlertExceedsMax yes`, `DetectPUA no`, `LogSyslog no`, no `User`.
- **Scanning.** Calisto opens each file itself (`O_RDONLY | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK`, regular files
  only, owner = the user unless the person chose the path) and sends `zFILDES\0` with the descriptor over
  `SCM_RIGHTS` (nix `sendmsg`, already a dependency). `clamd` never receives a path, so it reads only what it is
  handed. Reply bound 4 KiB, deadline 120 s per file.
- **Verdicts.** `OK` → clean. `<sig> FOUND` → detection, unless `<sig>` starts with `Heuristics.Limits.Exceeded`,
  which is «not fully scanned» (shown, never quarantined). `ERROR` or a deadline → error for that file, the job
  goes on.
- **Stop.** 60 s with an empty queue: `SIGTERM` to the process group, `SIGKILL` after 5 s. A daily pass, a quick
  scan or a path scan keeps it running only while it has files. Exit check: no `clamd` process and no runtime
  socket while idle.
- **New signatures.** When the newest `*.cvd`/`*.cld` mtime is later than the engine's start, the next job
  restarts it. Calisto never runs `freshclam`.
- **Failures.** `clamd` that exits before its socket answers (3 tries, 10 s apart) → area `scans` state
  `unavailable` with the last stderr line (bounded 512 bytes). Watched arrivals stay queued (at most 4096, oldest
  dropped and counted) until the engine works.

## 5. What gets scanned

### 5.1 On arrival

- inotify on each watched directory and its subdirectories (`IN_CLOSE_WRITE`, `IN_MOVED_TO`, `IN_CREATE` of a
  directory). At most 8192 watches; past that, the area says so and those files wait for the daily pass.
- A name ending in `.part`, `.crdownload`, `.download`, `.partial`, `.tmp` or `.!qB` waits; the rename to its
  final name is the arrival. A file is queued 2 s after its last event.
- Watched by default: `XDG_DOWNLOAD_DIR`, `XDG_DOCUMENTS_DIR` and the AppImage directory
  (`$XDG_DATA_HOME/calisto/appimages`, which F5 creates; until then the item says «llega con F5»). Added folders:
  `$XDG_STATE_HOME/calisto/scan/paths.json`. A watched path must be a directory under the home, not a symlink.

### 5.2 Daily pass

- Runs when every condition holds: on mains (UPower `OnBattery` false, or no battery), idle (logind `IdleHint`
  true for 1 min, or `LockedHint` true), battery above 30 % when one exists, and no complete pass in the last
  20 h. It covers the watched directories and the quick scan's places.
- Stops when a condition ends. The cursor (place and path) goes to `$XDG_STATE_HOME/calisto/scan/pass.json`;
  the next pass continues there.
- Three days without a complete pass: one notice and the «Repaso atrasado» bar, until one completes.
- Bounds: 200 000 files and depth 32 per pass, no symlink followed, directories holding `CACHEDIR.TAG` skipped.

### 5.3 Path scan

`calisto scan PATH`, or «Elegir…» in Barita (the portal's file chooser, directory or file). Same bounds as 5.2,
`CACHEDIR.TAG` honoured, files of any owner the user can read.

### 5.4 Quick scan

1. The executable of each own process whose path is outside `/usr`, opened through `/proc/<pid>/exe` (works for a
   deleted file).
2. The programs named by `ExecStart=` of the user units that start with the session, and by
   `~/.config/autostart/*.desktop`.
3. `~/.local/bin` and the `Exec=` targets of `~/.local/share/applications/*.desktop` that resolve under the home.
4. Every `*.AppImage` (case ignored) under the home, depth 8, `CACHEDIR.TAG` honoured.
5. In `/tmp`, `/var/tmp` and `/dev/shm`: own regular files with an execute bit, an ELF header or `#!`, at most two
   directory levels deep, skipping `CACHEDIR.TAG` directories.

Not covered, said in the view: memory (ClamAV scans memory only on Windows) and `/usr` (`pacman -Qkk`).

## 6. Quarantine

- **Layout.** `$XDG_DATA_HOME/calisto/quarantine/q-NNNNNN/` (0700) holds `data` (mode 0400) and `record.json`
  (0600): original path, size, mode, mtime, SHA-256, signature, how it arrived (`arrival`, `daily`, `quick`,
  `path`), time, and `engine` (ClamAV and daily versions).
- **Move.** Journal record first (state `planned`, effect `quarantine` with id, from and to), then: `lstat` the
  path and compare device and inode with the descriptor that was scanned; refuse if they differ. Same filesystem:
  `renameat` into the new directory, then `fstat` the destination to check the inode. Another filesystem: copy
  from the scanned descriptor, `fsync`, compare SHA-256, then remove the source only if its inode is still the
  one scanned. Record `applied`. A move that fails leaves the file in place and the detection in the area with
  `reason`.
- **Exemptions.** `$XDG_STATE_HOME/calisto/scan/allow.json`: `{sha256, signature, name, from, at}`, at most 1024.
  A detection whose SHA-256 and signature match an entry is recorded in the history as allowed and not moved.
- **Restore.** Action `quarantine_restore {id, allow}`: check `data` against the recorded SHA-256 (else
  `changed_since`), `renameat` back to the original path; if a file exists there, use `name (devuelto).ext`,
  then `(devuelto 2)` and so on; the original directory is recreated if gone. With `allow`, add the exemption in
  the same record. Undo of a restore quarantines the file again (same id).
- **By hand.** `mv ~/.local/share/calisto/quarantine/q-000001/data <original path>` restores; `rm -r` of the
  directory removes it for good. Calisto shows a record whose `data` is gone as «ya no está» and drops it after
  30 days.
- **Running programs.** Moving a running executable does not stop it; the notice says «sigue en marcha». Calisto
  stops no process. A detection in 5.4 items 1 and 2 is not moved (A13): it becomes a `held` item, and action
  `quarantine_move {id}` moves it as above.

## 7. Protocol

One new version, `PROTOCOL-V<N>.md`, where N is the number after the newest version on `main` when F8 lands (F5
and F6 also add versions); fixtures in `proto/fixtures/v<N>/`. Below, `N`.

| Addition | Shape |
|---|---|
| Area `scans` | Item `engine`: `state` (`idle`, `running`, `unavailable`, `missing`, `off`), `clamav`, `signatures` `{built, fetched, count, daily}`, `old` (bool, older than 3 days), `watched` `[{path, kind: default/added, exists, files}]`, `job` (`null` or `{kind, done, total, current, paused}`), `daily` `{last, late}`. History items `s-NNNNNN`: `{at, kind, scope, files, found, allowed, errors, seconds, stopped}`, newest 64 |
| Area `quarantine` | Items `q-NNNNNN`: `{name, from, size, sha256, signature, how, at, state}`, `state` = `quarantined`, `held` (A13, not moved) or `gone` (`data` removed by hand); items `allow:<sha256>:<sig>`: `{name, from, at}` |
| Request `scan` | `{"type":"scan","what":"quick"}`, `{"what":"daily"}` or `{"what":"path","path":"…"}`; answers `result` `applied` (queued) or `refused` with `busy`, `disabled`, `invalid_target` |
| Request `scan_stop` | Stops the running job; what was scanned counts |
| Actions | `quarantine_restore {id, allow}`, `quarantine_move {id}` (a `held` item), `scan_allow_revoke {sha256, signature}`, `scan_path_add {path}`, `scan_path_remove {path}`, each journalled and undoable |
| `overview` | `antivirus`: `{"state":…, "quarantined":n, "old":bool, "late":bool}` |

`hello` at N lists both areas and the five action kinds. A peer at an older version sees none of it. Effects in
`result`: `target` `quarantine` (`id`, `from`, `to`), `scan_allow`, `scan_path`.

## 8. Command line

Spanish output, `--json` English, as in the preview's section 8.

- `calisto scan`: state, watched folders, signatures, last daily pass and quick scan.
- `calisto scan quick`, `calisto scan PATH`, `calisto scan stop`.
- `calisto scan watch PATH [--remove]`, `calisto scan allow --revoke ID`.
- `calisto quarantine`, `calisto quarantine restore ID [--no-allow]`: the person types the file's name to
  confirm. Restore runs in-process through `calisto-core` when the service is stopped.
- `calisto status` gains the line `Antivirus`.

## 9. Barita (Celestina)

The page «Antivirus» as in the preview: tabs Análisis and Cuarentena, the states of its section 6, the restore
dialog of section 5, the summary row and the 640×420 minimum. Barita's client gains the types of version N.
«Elegir…» uses the portal's file chooser. The detection notice's `view` action opens Barita on Cuarentena
(hint `x-calisto-area`, beside the `x-calisto-app` hint F4 notices carry).

## 10. Configuration

`[antivirus]` in `config.toml`, every key optional: `enabled` (true), `idle_minutes` (1), `battery_floor` (30),
`late_days` (3), `old_signatures_days` (3), `max_file_mib` (1024), `notify` (true). Missing `clamd` or signatures →
area `missing` with the install commands; nothing fails.

## 11. Documents to change

- DESIGN.md 6.8 (sections 4 to 6 here in short), 8 (the manual restore and removal lines), 9 (`scan/` state,
  quarantine layout), 12 (A1–A11 as D16+).
- THREAT_MODEL.md section 6: the scanner gets descriptors, not paths; the exemption list is as strong as the uid;
  a quarantined running program keeps running; a scan of a path the person chose may read other owners' files
  the user can read.
- PROTOCOL.md section 10 row F8 → the new version file. ROADMAP F8 status. README.

## 12. Reasoning behind A12 and A13

- **P1, idle.** Nothing sets logind's `IdleHint` on this machine, so «idle» could only mean «locked». Recommended:
  the Celestina shell calls `SetIdleHint(true)` at its first idle step and `false` on activity, as other desktops
  do; one small change in the Barita delivery. Calisto reads only logind, so it keeps working with any desktop,
  and falls back to `LockedHint` alone. Alternative: only `LockedHint`, no shell change.
- **P2, programs that start with the session.** A false positive on `~/.local/bin/melibea` would move it and the
  next login would start without it. Recommended: a detection in a place of 5.4 items 1 and 2 (running or
  starting with the session) is reported and not moved; the notice and the page offer «Mover a cuarentena».
  Everything else moves on its own. Alternative: everything moves on its own, as the documents say today.

## 13. Exit and validation

- The EICAR test file, written into the downloads directory, lands in quarantine within 10 s of its close and
  restores to the same bytes (SHA-256) and path. Tests write it into a temporary `XDG_DOWNLOAD_DIR`; the string is
  built at run time from two halves so the repository holds no signature match.
- With no job for 60 s, no `clamd` process and no socket remain.
- Integration tests needing the real engine run only with `CALISTO_CLAMD_TEST=1` (they read `/var/lib/clamav`);
  the rest talk to a fake `clamd` on a socketpair.
- VAL rows for the author: EICAR in `~/Descargas`; restore with and without the exemption; the daily pass on
  mains and idle, and its stop when the person returns; the quick scan's time on this machine; Barita's pages.

Not checked while designing: scan times of the daily pass and the quick scan (the home was not scanned); that
`clamd` 1.5.5 starts inside this bubblewrap shape; that `FILDES` works with this build; how the shell's idle chain
would call `SetIdleHint`.
