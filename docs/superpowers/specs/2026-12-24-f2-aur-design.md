# F2 design: AUR review gate and isolated build

Status: draft for the author's approval (2026-12-24). Implements ROADMAP F2 and
DESIGN.md section 6.1. Threats: THREAT_MODEL.md T1 to T3.

## Intent

The author installs from the AUR with `paru` and reads no PKGBUILD. Today a
PKGBUILD runs with the whole home directory and the network. F2 makes `paru`
ask Calisto before it builds: Calisto names what changed and why it matters,
stops on a serious warning until the author types the package name, and runs
every `makepkg` call in a sandbox with an empty home and, after the sources
are fetched, no network.

## Goals, non-goals, anti-goals

Goals:

- One gate per package base, inside the normal `paru` run, in the terminal.
- Warnings that name the rule, the file and the line.
- No `makepkg` call outside the sandbox, the ones that only read included.
- An approval is for exact content; a changed file needs a new approval.
- Leaving F2 is two lines removed from `paru.conf`.

Non-goals: resolving dependencies, installing, updating, showing the diff
(paru does all four); front ends other than paru; a window (Barita, F3);
judging the upstream source code.

Anti-goals: a gate the author learns to accept without reading; a sandbox that
breaks so many builds that the author turns it off; a Calisto fault that
leaves the author unable to install a package.

## Facts from the spike (2026-12-24, paru 2.2.1, bubblewrap 0.13.1)

Measured with a fixture package and a logging `makepkg`, nothing installed.

| Fact | Evidence |
|---|---|
| `[bin] PreBuildCommand` exists though `paru.conf(5)` omits it | Ran through `sh -c` with `PKGBASE`, `VERSION`, cwd = the package directory |
| A non-zero exit of it aborts before any build call | `exit 7`: paru stopped, no build call followed |
| It is refused in `[options]` | `unknown option` |
| paru's `makepkg` calls, in order | `--printsrcinfo` (local directories only) · `--verifysource -Af -Cc` · `-ofA -C` · `--packagelist --ignorearch` · `-feA --noconfirm --noprepare --holdver -c` |
| Every one of them sources the PKGBUILD | Top-level code of the fixture ran five times |
| The two-stage sandbox builds | Stage A fetched and ran `prepare()`; stage B built and packaged |
| The sandbox denies what it must | `$HOME/.ssh` absent, `/home/<user>` absent, `curl` in `build()`: host not resolved |
| paru installs the path `--packagelist` prints | So the build directory must be bound at its own path |

Not verified, and the design does not depend on them: the `FileManager` review
mode, how paru records its own reviewed commit.

## Approaches

| Approach | Trade-off | Verdict |
|---|---|---|
| A. `PreBuildCommand` gate + `Makepkg` wrapper that enforces and isolates | Two hooks paru already has; the wrapper holds the guarantee, so `--skipreview` or a hook that paru skips cannot bypass it | **Chosen** (D6 as approved) |
| B. `FileManager` as the review surface | Replaces paru's own diff view; behaviour unverified; no gain over A | Rejected |
| C. paru's `Chroot` mode (devtools) | Clean root, but needs root, `LocalRepo`, and gives no network cut and no review | Rejected |
| D. Own installer | Repeats paru | Rejected (D6) |

## How it works

```text
paru -S x
  paru: clone, its own diff review, "Proceed?"
  PreBuildCommand -> calisto aur gate          (per package base)
      rules on the files as text + AUR RPC
      no warning, content already approved -> silent, exit 0
      mild warnings   -> "s" to go on
      serious warning -> type the package name
      records the approval of this exact content
  Makepkg -> calisto-makepkg <args>            (every call)
      content not approved -> refuse, say how to review
      map the call to a stage, run /usr/bin/makepkg in bubblewrap
      after packaging: list the privileged payload; new kinds need a yes
  paru: sudo pacman -U                         (unchanged)
```

### Parts

| Part | Where | Does |
|---|---|---|
| `calisto-core::aur` | new module | `.SRCINFO` parser, text rules, severity, approval record, payload classifier. Pure, no I/O |
| `calisto aur gate` | CLI | The interactive gate `PreBuildCommand` runs |
| `calisto aur review <dir>` | CLI | Same report, changes nothing, exit code says clean, mild or serious |
| `calisto aur status` | CLI | Foreign packages: approved content, date, warnings accepted, never reviewed |
| `calisto aur log [pkg]` | CLI | Past approvals and builds |
| `calisto aur setup` | CLI | Prints the `paru.conf` lines; `--write` adds them, `--remove` takes them out |
| `calisto-makepkg` | new binary, same crate as the CLI | The wrapper: enforce, map, isolate |
| Area `reviews` | `calisto-session` | Reads the approval record and publishes it; added to protocol v1 while it is a draft |

The gate and the wrapper work with `calisto-session` stopped: they read and
write the approval record themselves, as `calisto undo` will.

### What an approval is

Key: package base. Value: SHA-256 over the sorted list of (path, SHA-256) of
every file in the package directory that is tracked by git or, without git,
every regular file outside `src/`, `pkg/` and built packages. Also stored: git
commit when there is one, version, time, AUR maintainer, source hosts,
warnings accepted, privileged payload kinds accepted.

The wrapper recomputes the hash before every call. An edit after the gate, by
the author or by anything else, makes it refuse. File:
`$XDG_STATE_HOME/calisto/aur/approvals.json`, written atomically, mode 0600,
bounded (1 MiB, 2048 packages).

### Rules

Evidence is text: files are read, never sourced. Each warning carries rule id,
file, line and the matched text.

| Rule | Severity | Fires when |
|---|---|---|
| `maintainer_changed` | serious | AUR RPC maintainer differs from the recorded one |
| `source_host_new` | serious | A host in `.SRCINFO` sources absent from the approved set (first review: listed, mild) |
| `install_script_changed` | serious | A `*.install` file added or changed since the approval |
| `obfuscation` | serious | Decoded or downloaded content piped to a shell; `eval` of built text; `base64 -d`, `xxd -r`, long hex or base64 literals |
| `network_after_fetch` | serious | `curl`, `wget`, `git clone`, `pip install`, `npm install`, `go get`, `cargo fetch` and kin in `build()`, `check()` or `package()` |
| `writes_outside` | serious | An absolute path outside `$srcdir` and `$pkgdir` written in a function, or any use of `$HOME`, `~`, `sudo` |
| `srcinfo_mismatch` | serious | `.SRCINFO` sources differ from what the sandboxed `--printsrcinfo` reports |
| `unverified_source` | mild | A non-VCS source with checksum `SKIP` |
| `stale` | mild | Flagged out of date, no maintainer, first submitted under 14 days ago |
| `first_review` | mild | No approval on record |

Serious: type the package base to go on. Mild only: `s`. Anything else, or no
terminal: refuse. `network_after_fetch` accepted for a package is what lets
that package's stage B keep the network (see Sandbox); the prompt says so.

Honest limit, stated in the gate's output: the rules read the packaging, not
the program. A clean report means nothing in the packaging looks wrong.

### AUR RPC

One GET per gate to `https://aur.archlinux.org/rpc/v5/info?arg[]=<pkgbase>`
through the `curl -q` child that F1 uses, with the same bounds. It is one of
the four requests DESIGN.md section 10 allows. Offline: the maintainer and
stale rules report `not checked` and the gate says so; it does not block.

### The wrapper

`calisto-makepkg` accepts only the argument sets below, after removing
`--config <path>` and the author's `MFlags`, which it passes through.

| Call | Network | Approval needed |
|---|---|---|
| `--printsrcinfo` | no | no |
| `--packagelist [--ignorearch]` | no | no |
| `--verifysource …` | yes | yes |
| `-o…` (fetch, extract, `prepare()`, `pkgver()`) | yes | yes |
| `-…e…` with `--noprepare` (build, check, package) | no, unless approved for this package | yes |
| anything else | refuse | n/a |

A refusal prints the reason and the two ways on: `calisto aur review <dir>`
or, for one run, `paru --makepkg /usr/bin/makepkg`. The kill switch
`/etc/calisto/disabled` makes the wrapper exec `/usr/bin/makepkg` unchanged
with one warning line. The wrapper never execs the real `makepkg` unsandboxed
for any other reason.

### Sandbox

bubblewrap, as the user, no setuid helper of ours:

- New user, pid, ipc, uts and cgroup namespaces; new network namespace when
  the table says no network. `--die-with-parent`, `--new-session`.
- Read-only: `/usr`, `/etc`, `/var/lib/pacman` (dependency check).
- Writable: the package directory at its own path, and `SRCDEST`, `PKGDEST`,
  `BUILDDIR` when set, each at its own path; a tmpfs `/tmp`.
- `/home` is a tmpfs with an empty `$HOME`; a private GnuPG home inside it,
  with the author's public keyring copied in read-only so signature checks
  still pass.
- No session bus, no Wayland or X socket, no `XDG_RUNTIME_DIR`, no ssh or gpg
  agent socket. Environment rebuilt from an allowlist (`PATH`, `LANG`, `TERM`,
  `MAKEFLAGS`, the `makepkg` variables).
- `makepkg` reads `/etc/makepkg.conf`; the author's `~/.makepkg.conf` and
  `~/.config/pacman/makepkg.conf` are bound read-only when they exist.

Left to the plan to measure: whether `fakeroot` needs anything more, and which
of the author's five AUR packages build unchanged.

### After the build

When the build call succeeds, the wrapper lists the package's files with
`bsdtar -tvf` and classifies the privileged payload: setuid or setgid bits,
systemd units, pacman hooks, udev rules, polkit rules and actions, sudoers,
PAM, D-Bus system services, kernel modules and DKMS sources, files under
`/etc`, and the `.INSTALL` scriptlet. It prints the list. A kind not accepted
before for this package needs a `s`; without a terminal the wrapper exits
non-zero, so paru does not install.

### Setup and undo

`calisto aur setup` prints, and with `--write` adds to the author's
`paru.conf`:

```ini
[options]
MinimumReleaseAge = 3d
[bin]
Makepkg = /home/<user>/.local/bin/calisto-makepkg
PreBuildCommand = calisto aur gate
```

The author has no `~/.config/paru/paru.conf` today; paru reads the first file
it finds, so `--write` copies `/etc/paru.conf` there first and records the
change in the undo journal. `--remove` restores it. Nothing in F2 runs as
root, and removing the two `[bin]` lines by hand returns paru to what it was.

## Constraints

- Global rules of AGENTS.md: no PKGBUILD sourced outside the sandbox (tests
  included), children with fixed argument vectors, bounded reads, deadlines.
- No new crate. SHA-256 comes from the `sha256sum` child; if the plan finds
  that too slow or awkward it proposes a crate to the author.
- Spanish for what the author reads in the gate; English for `--json`, the
  record and diagnostics.
- Tests build fixture packages in bubblewrap inside temporary directories.
  They never touch the author's `paru.conf`, clone store or real packages.

## What F2 does not protect

- The installed package. Its files, its `.INSTALL` scriptlet and its hooks run
  as root or as the user once the author accepts. Two of the author's five AUR
  packages (`it87-dkms-git`, `input-remapper-git`) install root code.
- DKMS rebuilds at each kernel update: they run as root outside the sandbox.
- Stage A has the network: a hostile `prepare()` can download anything. It
  finds nothing of the author's to send.
- A kernel or bubblewrap flaw that escapes the namespaces.
- A package installed with another front end, or with the wrapper bypassed.
- Upstream source that is itself malicious and builds cleanly.

## Left to the builder

Exact regular expressions of each rule, the layout of the gate's text, the
record's JSON field names, the item shape of area `reviews`, and how the
wrapper finds the real `makepkg` (fixed path `/usr/bin/makepkg`, checked
root-owned).
