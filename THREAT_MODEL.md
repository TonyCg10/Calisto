# Calisto threat model

Date 2026-12-24. Status: approved with the design. Review it at the start of
each phase that adds a privilege, a parser of hostile input or an action that
changes the system (F2 to F8), and amend it in the same
delivery.

Where this document and a plan differ, this document wins.

## 1. Who and what

**The person.** One user at the seat of their own machine, administrator of
it, who installs software from the distribution's repositories, Flatpak, the
AUR and AppImage files.

**Assets, in order.**

1. The ability to log in, reach the network and open applications.
2. Secrets in the home directory: SSH and GPG keys, browser profiles, the
   keyring, tokens in configuration files.
3. The root account and the integrity of system files.
4. Privacy at the sensors: camera, microphone, screen.
5. Knowledge of what the machine runs and talks to.

Asset 1 ranks first on purpose. A security tool that locks its owner out has
failed, so every design choice prefers an open failure to a closed one.

**Trust boundaries.**

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| AUR build sandbox | The host, the home directory | The PKGBUILD, its sources, its build |
| Application sandbox | The session, the home directory | The application inside its profile |
| Scanner sandbox | The session | The files being scanned |
| Session socket | `calisto-session` | Any process with the user's uid |
| System socket | `calistod` | Any local process |
| Kernel events | `calistod` | Process names and arguments, which the process chooses |
| Downloads | Calisto | Every byte from the AUR, an AppImage, an update server |

## 2. Adversaries

| Id | Adversary | In scope |
|---|---|---|
| A1 | A malicious or taken-over AUR package | Yes |
| A2 | A tampered or malicious AppImage | Yes |
| A3 | An application that does more than its purpose needs: reads the whole home, opens the microphone, phones home | Yes |
| A4 | Software that persists: a new unit, a new listener, a new autostart entry | Visibility only |
| A5 | Known-vulnerable installed packages | Notice only |
| A6 | Known malware in a downloaded file | Signature detection only |
| A7 | Code already running unsandboxed with the user's uid | No: see section 5 |
| A8 | Code running as root or in the kernel | No |
| A9 | A compromised package from the distribution's repositories | No |
| A10 | Physical access, the boot chain, firmware | No |
| A11 | A remote attacker against Calisto itself | Calisto listens on no network socket |

## 3. What Calisto does about each threat

| Id | Threat | Defence | What remains |
|---|---|---|---|
| T1 | A PKGBUILD reads keys or tokens from the home directory while building | Every `makepkg` call, `--printsrcinfo` included, runs in bubblewrap with a tmpfs `/home` and an empty `$HOME`; only the package directory and the `makepkg` output directories are bound, never one that holds the home, `~/.ssh`, `~/.gnupg`, `~/.config` or the keyring; no session bus, display, runtime directory or agent socket (checked in F2) | Files inside the bound directories, and the public GnuPG keyring, which the build can read. See T3 for after the install |
| T2 | A build downloads a second payload | `build()`, `check()` and `package()` run in a new network namespace (checked in F2) | `prepare()` and `pkgver()` run with network, because well-formed packages fetch there. A package whose author accepted `network_after_fetch` keeps the network in its build stage. The review flags network tools in `build()`, `check()` and `package()` |
| T3 | The package installs a root scriptlet, a setuid binary, a unit, a hook, a kernel module | The wrapper lists the privileged payload of the built package; a kind not accepted before for that package needs a yes on the terminal, or paru does not install (checked in F2) | **Once approved, it runs as root.** The sandbox protects the build, not the installed result. DKMS modules build as root outside the sandbox at each kernel update. The review covers the paths the wrapper gave paru, which must lie in the package directory or `PKGDEST`; a file the build stage put there under another name is not installed and not reviewed |
| T4 | A package changes hands and the new maintainer adds a payload | Maintainer, source hosts and install scripts are compared with the last approval, which covers the exact content; paru shows the diff (checked in F2) | A patient attacker who changes little, or hides code in a large upstream source the review does not read |
| T5 | Obfuscated code passes the review | Rules for decoded content piped to a shell and for `eval` of downloaded data | Obfuscation the rules do not know. The review assists a person; it does not prove a package safe |
| T6 | An AppImage was replaced on its download path | Signature check with a pinned key, when the file is signed | Most AppImage files are unsigned. The first download of a signed one trusts whatever key it carries |
| T7 | An AppImage runs hostile code when inspected | Calisto reads the payload and never runs the file's own extractor | A flaw in Calisto's squashfs reader, which runs as the user inside a sandbox |
| T8 | An application reads more of the home than it needs | A profile exposes named paths only | Applications without a profile, which is every application until the person makes one |
| T9 | An application records the screen or logs keys through Wayland | Sandboxed clients arrive through security-context and niri denies them the privileged protocols | Unsandboxed clients. X11 clients can observe each other |
| T10 | An application opens the camera or microphone unnoticed | The sensor view and, from the shell, an indicator | Capture that bypasses both PipeWire and the video devices Calisto can inspect. Calisto shows use; it prevents it only inside a profile |
| T11 | Something adds a service, a listener or an autostart entry | Drift report against the last baseline | It is a report. Calisto does not stop the change |
| T12 | An application contacts an unexpected host | Connection view, new-destination notice, per-application block | See section 4 |
| T13 | An installed package has a public advisory | Notice with the fixed version | Advisories the tracker lacks; AUR and Flatpak software |
| T14 | A downloaded file carries known malware | Scan on arrival, quarantine | Anything without a signature. ClamAV's coverage of Linux threats is thin |
| T15 | A Flatpak application holds broad static permissions | The permission view flags them and a client edits the overrides through `act`, with a dry run that warns before a broad grant and an undo for every change | An application that stops working when narrowed; the person decides |

## 4. Limits of the network area

- Calisto sees addresses, ports and the names systemd-resolved returned. It
  does not see content, and with TLS nobody on the machine does without
  breaking it.
- An application that resolves names itself (DNS over HTTPS inside a browser)
  shows an address without a name.
- A name is the newest question that resolved to that address on this machine,
  whoever asked. Of everything Calisto shows, it is the weakest claim: another
  application can have asked for the same address under another name.
- A block on one application does not stop it from asking an allowed one: a
  script can call `curl`, a page can make the browser fetch.
- Exfiltration to a destination the application legitimately uses looks like
  normal traffic.
- Attribution rests on cgroups. Applications that share a cgroup share a
  verdict (DESIGN.md, section 7).
- A process with root can remove the table or the tracing programs.
- Blocking is a list of explicit drops over an open default. It is not an
  allow-list firewall.

## 5. What Calisto does not protect against

- **Root and kernel compromise.** Anything with root can blind `calistod`,
  edit its rules or unload its programs.
- **The distribution's own packages.** A compromised official package installs
  as root through pacman with no review by Calisto.
- **Approved root payload.** Install scriptlets, pacman hooks, units and
  kernel modules of a package the person approved.
- **Code already running as the user, unsandboxed.** It can read the home,
  talk to `calisto-session`, edit profiles and the user's configuration,
  start any application without its profile, and stop the user service. The
  session side of Calisto informs the person; it is no barrier against their
  own uid. Only what `calistod` enforces (network rules, behind polkit
  authentication) resists it.
- **Unprofiled applications.** Everything from the repositories runs with the
  user's full rights unless the person gives it a profile.
- **Windows programs under Wine or Proton** without a profile: they see the
  home as any other program does.
- **Browser extensions and the pages a browser loads.**
- **New malware and zero-day flaws.**
- **The phone link, remote desktops and other machines.**
- **Physical access, the bootloader, firmware, disk encryption.**
- **Mistakes of approval.** Calisto asks before a risky step. A person who
  approves without reading gains nothing from the question.

## 6. Calisto as a target

Calisto adds code that runs with privilege and code that reads hostile input.
The design keeps those two apart.

| Surface | Risk | Mitigation |
|---|---|---|
| `calistod` | A flaw there is a flaw with root's capabilities | Two capabilities (`CAP_BPF`, `CAP_PERFMON`), `NoNewPrivileges`, a read-only system, no home access, a system-call filter, no internet socket, no child process, no file written; it parses kernel records and resolved's messages, both bounded |
| System socket | A local process sends malformed or oversized requests | One line per connection, 64 KiB bound, a 10 s read deadline, strict schema with unknown fields refused, at most 8 connections per uid and 32 in all, every request authorised |
| systemd-resolved's monitor | Root reads a stream another service writes; a hostile answer names a host | Messages over 64 KiB are skipped; a name is kept only if it is a hostname (253 bytes, letters, digits, `_` and `-`); the stream is data for display and decides nothing |
| polkit subject | A racing process borrows another's identity | The subject comes from the socket's pidfd, never from a bare pid |
| eBPF programs | A flaw affects the kernel | The verifier bounds them; they only observe until F7; their links die with the process |
| Process names in events | A process names itself to mislead | Identity comes from the cgroup and the executable, never from the command name alone; the views label which rule matched |
| Network rules | A wrong rule cuts the network | Open default, confirmation window with automatic revert, protected list, table deleted on stop |
| Session socket | Another process of the user drives Calisto | Accepted: see section 5. No request there grants more than the uid already has |
| PKGBUILD handling | Reading one runs it | Text-only review; every makepkg call inside the sandbox |
| Build sandbox | An escape reaches the home | bubblewrap with user, pid, ipc and uts namespaces, no session bus, no Wayland socket; an escape needs a kernel or bubblewrap flaw |
| Scanner | A crafted file exploits ClamAV | The scanner runs as the user with read-only access and no network |
| AppImage reader | A crafted image exploits the reader | A memory-safe reader, bounded sizes and counts, extraction into a private directory, run isolated |
| Update and metadata downloads | A server returns hostile data | TLS, size bounds, strict parsing; an AppImage update must match the pinned key |
| Quarantine | A restore puts malware back; a move loses a file | Restore is an explicit action that names the detection; a move across filesystems verifies the copy before it removes the source |
| Actions (F3) | A process with the user's uid drives `act` to widen an application's permissions | It could already write the override files and call the permission store; `act` adds no privilege. Inputs are bounded and validated, every path is built by Calisto, a symlink or a non-regular file is refused, and `[actions] enabled = false` or the kill switch turns it off |
| Action journal | The journal holds past override contents | Mode 0600 in a 0700 directory, newest 256 records keep contents; the files hold only what the user's own override files held |
| Isolated application (F5) identity | Unsandboxed code of the user forges `/.flatpak-info` or the portal grants of a profile's id | Accepted: it is the user's uid (section 5). Inside the box `--disable-userns` stops a nested namespace from forging one, and `--new-session` stops `TIOCSTI` |
| Isolated application, X11 | An X11 client reads other windows | X11 is never offered; an application that needs it gets no profile and the verdict names the rule. A box with `network` shares the host's network namespace, where Xwayland listens on an abstract socket without a cookie: Landlock (Linux 6.12) keeps the box to the abstract sockets it opens itself, and without it a profile with network is refused |
| Isolated application, network | With `network` the box reaches the local network and every service listening on the machine's own addresses (`127.0.0.1`), an X server that accepts TCP included | Not mitigated: bwrap gives the host's network or none. The profile has no network by default |
| Isolated application, sound | A box with sound records the microphone | Granted on purpose: the `pulse` socket carries the microphone stream (measured in F5, a box with only that socket recorded the default source). The sound label says so; the PipeWire socket is never bound |
| Isolated application, granted paths | A granted directory holds more than the person thought | The application owns what a granted path holds; the home, `~/.ssh`, `~/.gnupg`, the keyring, Calisto's directories and what the session runs at start-up (shell files, autostart, systemd, D-Bus services, `~/.local/bin`) cannot be granted, there or where their links point. A symlink is judged by its target |
| Isolated application, next launch | The application swaps something it can write for a link, so that its next launch mounts another folder or an unprofiled launch runs its file | A granted path, or any path in the program's command, may not be reached through a folder the profile writes; appearance folders are never writable; each granted path is opened at launch and bwrap mounts that descriptor (the own home and the appearance files go by path). Another profile that writes a folder above a granted path can still redirect it |
| Refusal notice | A box answers the notice for the person and gets an unprofiled launch | Only the notification server's own unique bus name is believed, and the action's key is random for each notice, so a box that may talk to the server cannot replace the notice and answer it; no profile owns the server's name. A box can still make its own launch fail and so bring the notice up: opening unprofiled stays the person's click |
| Descriptors of the launcher | `calisto-run` inherits an open socket or terminal and the box uses it | Everything above stderr is closed before anything else. Started from a terminal, stdout and stderr stay that terminal |
| Profile files | A hand edit or `calisto-run --sin-perfil` widens or removes a box | Allowed on purpose: a profile never stops its owner. The file is validated at each launch, a hand-edited file is marked, and a change never reaches a running instance |
| Isolated application, system calls | No seccomp filter filters the box's calls | Not mitigated in F5 (needs a BPF builder dependency). Namespaces, `--disable-userns` and `--new-session` cover forged identities and `TIOCSTI`; the kernel attack surface stays that of any unprivileged process |
| Forwarded files | A file passed as an argument stays reachable | It enters the document store for the profile's id, read-write, until the person removes it; the box sees that file only. A link the application may have planted, or one into a forbidden path, refuses the launch |
| Launcher process | A `SIGKILL` of `calisto-run` leaves its runtime directory | The box dies with it (`--die-with-parent`); the directory holds sockets on tmpfs and goes at logout |
| Journal and baselines | Tampering hides a change or forges an undo | Files of the user are only as strong as the uid (section 5); the system journal sits under root |

## 7. Invariants

A change that breaks one of these is a defect, whatever its purpose.

1. Nothing in the boot or login path depends on a Calisto unit.
2. With both services stopped or removed, the network, the login and every
   application work.
3. `calistod` holds no capability beyond the three of DESIGN.md, and none
   before the phase that uses it: F4 holds `CAP_BPF` and `CAP_PERFMON`;
   `CAP_NET_ADMIN` arrives with F7.
4. Root parses no file that an application, a package or a download controls.
5. No PKGBUILD is sourced or run outside the build sandbox.
6. The nftables table `inet calisto` is the only place Calisto writes network
   rules, and its base chains have policy `accept`.
7. No action touches the protected list.
8. Every change records its inverse before it runs, and `calisto undo` and
   `calisto panic` work without the services.
9. Calisto deletes no file of the user.
10. Calisto makes no outbound request beyond the four in DESIGN.md and sends
    nothing beyond what that table lists.
