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
| T6 | An AppImage was replaced on its download path | TLS, the `.zsync` length and SHA-1, and the signature against the pinned key; another key or a missing signature after a signed one waits for the person to type the app's name | Most AppImage files are unsigned: Calisto then knows the file matches what its server publishes, nothing about who made it. The first signed one is trusted on first use |
| T7 | An AppImage runs hostile code when inspected | Calisto reads the payload from a read-only descriptor and never runs the file or its extractor; the reader runs in bubblewrap with every namespace unshared; `gpg` too | A flaw in the squashfs reader or in `gpg` runs as the user inside that box. Electron apps run without Chromium's own sandbox: the profile's box is the only barrier |
| T8 | An application reads more of the home than it needs | A profile exposes named paths only | Applications without a profile, which is every application until the person makes one |
| T9 | An application records the screen or logs keys through Wayland | Sandboxed clients arrive through security-context and niri denies them the privileged protocols | Unsandboxed clients. X11 clients of the session can observe each other; an isolated application is never one of them |
| T10 | An application opens the camera or microphone unnoticed | The sensor view and, from the shell, an indicator | Capture that bypasses both PipeWire and the video devices Calisto can inspect. Calisto shows use; it prevents it only inside a profile |
| T11 | Something adds a service, a listener or an autostart entry | Drift report against the last baseline | It is a report. Calisto does not stop the change |
| T12 | An application contacts an unexpected host | Connection view, new-destination notice, a rule per application on the whole network, an address or a name, rejected at once (F7) | See section 4 |
| T13 | An installed package has a public advisory | Notice with the fixed version | Advisories the tracker lacks; AUR and Flatpak software |
| T14 | A downloaded file carries known malware | Scan on arrival, quarantine | Anything without a signature. ClamAV's coverage of Linux threats is thin |
| T15 | A Flatpak application holds broad static permissions | The permission view flags them and a client edits the overrides through `act`, with a dry run that warns before a broad grant and an undo for every change | An application that stops working when narrowed; the person decides |
| T16 | A package is approved from a window instead of a terminal | `aur_approve` recomputes the content hash and refuses a package that changed since the review; a serious report needs the package base typed, as on the terminal; the approval log names the origin and the journal can undo it | The session socket accepts the user's own processes, as every Calisto action does. A process running as the user could approve, but it could also run paru with the stock `makepkg`; it is A7. The typed name stops an accidental approval, not malware |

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
- A process with root can stop `calistod`, which removes the table, or detach
  the tracing programs.
- Blocking is a list of explicit rejections over an open default. It is not an
  allow-list firewall.
- A name rule blocks the addresses resolved returned for that name. An
  application that resolves names itself (DNS over HTTPS) can reach the name at
  an address resolved did not return; a whole-network or address rule still
  applies. `calistod` asks resolved for the rule's own name, never for its
  subdomains: those are blocked once something on the machine asks for them. A
  name rule without addresses cuts nothing, and `calisto net` says so. DNS itself is never blocked, so a blocked application can still
  ask names and send data inside the questions.
- An address shared by several names (a CDN) is blocked for all of them while
  it sits in a name rule's set, up to 3600 s after resolved last returned it.
- A new cgroup of a blocked application joins the rule from a kernel event,
  usually before its first connection; a connection in that gap passes. The
  root test measures it. A restart of `calistod` opens the network until the
  new instance reapplies the kept rules.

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
| `calistod` | A flaw there is a flaw with root's capabilities | Three capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`), `NoNewPrivileges`, a read-only system, no home access, a system-call filter, `AF_UNIX` and `AF_NETLINK` only, no internet socket, no child process; it writes only `/var/lib/calisto` and parses kernel records, netlink acknowledgements and resolved's messages, all bounded. Its netlink messages are written by hand and checked byte for byte against `nft`'s |
| System socket | A local process sends malformed or oversized requests | One line per connection, 64 KiB bound, a 10 s read deadline, strict schema with unknown fields refused, at most 8 connections per uid and 32 in all, every request authorised |
| systemd-resolved's monitor | Root reads a stream another service writes; a hostile answer names a host | Messages over 64 KiB are skipped, and a cache dump over 4 MiB or a lookup reply over 64 KiB is refused whole; multicast answers in the dump are ignored; a name is kept only if it is a hostname (253 bytes, letters, digits, `_` and `-`); an answer decides one thing, which addresses a name rule cuts: whoever controls a blocked name can make its rule cut other addresses, for that application only and at most 4096 |
| polkit subject | A racing process borrows another's identity | The subject comes from the socket's pidfd, never from a bare pid |
| eBPF programs | A flaw affects the kernel | The verifier bounds them; they only observe until F7; their links die with the process |
| Process names in events | A process names itself to mislead | Identity comes from the cgroup and the executable, never from the command name alone; the views label which rule matched |
| Network rules | A wrong rule cuts the network | Open default, 60 s window with automatic revert, protected list, never-blocked ports and loopback, one pending change, the table owned by `calistod` and gone when it exits, three failed starts pause enforcement, `calisto panic` |
| Rules file | A corrupt or edited `rules.json` | Root writes it 0600 in a 0700 directory; read with bounds (64 KiB, 256 rules, 64 per application), unknown fields refused; an unreadable file is renamed and `calistod` starts with no rule |
| Change requests | A process with the user's uid adds or confirms a rule | polkit `org.calisto.network.modify` asks for the password on every add and remove; the change id returns only to the asking connection (DESIGN D29) |
| Session socket | Another process of the user drives Calisto | Accepted: see section 5. No request there grants more than the uid already has |
| PKGBUILD handling | Reading one runs it | Text-only review; every makepkg call inside the sandbox |
| Build sandbox | An escape reaches the home | bubblewrap with user, pid, ipc and uts namespaces, no session bus, no Wayland socket; an escape needs a kernel or bubblewrap flaw |
| Scanner | A crafted file exploits ClamAV | `clamd` runs as the user, in its own systemd user unit (`NoNewPrivileges`, an empty environment, no memory ceiling), in bubblewrap with every namespace unshared, nested user namespaces disabled, no network, no home, no `/proc` and no session bus; it receives open read-only descriptors, never paths. Without `/proc` it cannot reopen a descriptor for writing. Limit: a compromised `clamd` can still change the mode, times and `user.*` attributes of a file it was handed (`fchmod`, `futimens`, `fsetxattr`), and lies about verdicts; a seccomp filter would close the first |
| Path scan | The person scans a shared folder | A path scan reads every file the user can read, other owners' included. Arrivals, the daily pass and the quick scan open only the user's own files |
| Exemptions | Another process of the user adds an exemption so a file stays | `allow.json` is as strong as the uid (section 5); an exemption names one SHA-256 and one signature, never a path |
| AppImage reader | A crafted image exploits the reader or writes outside its tree | backhand (memory-safe) behind an own listing that checks every bound first (file 2 GiB, tree 8 GiB, 200 000 inodes, depth 64, names); writes by `openat` with `O_NOFOLLOW` under the target only; device nodes skipped, setuid cleared; bubblewrap with every namespace unshared, no network, no home, only the target bound |
| gpg | A crafted key or signature exploits `gpg` | `gpg --show-keys` and `gpgv` in bubblewrap with no network and an empty home, 10 s deadline; Calisto's own keyring per app |
| Update and metadata downloads | A server returns hostile data | TLS, size bounds, strict parsing; an AppImage update must match the pinned key |
| Quarantine | A restore puts malware back; a move loses a file; a download manager swaps the file between scan and move | Restore is an explicit action that names the detection and checks the hash; a move first compares device and inode with the scanned descriptor and refuses on a mismatch; across filesystems it copies from that descriptor and verifies before it removes the source. A quarantined program that was running keeps running: Calisto stops no process, and the notice says so |
| Actions (F3) | A process with the user's uid drives `act` to widen an application's permissions | It could already write the override files and call the permission store; `act` adds no privilege. Inputs are bounded and validated, every path is built by Calisto, a symlink or a non-regular file is refused, and `[actions] enabled = false` or the kill switch turns it off |
| Unit actions (F6) | A process with the user's uid drives `act` to disable, mask or stop a unit | No privilege is added: systemd and polkit decide each call (`auth_admin_keep` for system units), exactly as for `systemctl` run by the same uid. The protected rule refuses a batch that reaches login, network, bus, journal, input or password prompts, or the requester's own units; unit names are checked before any bus call; Calisto never runs `sudo` and never asks `calistod` |
| Action journal | The journal holds past override contents | Mode 0600 in a 0700 directory, newest 256 records keep contents; the files hold only what the user's own override files held |
| Isolated application (F5) identity | Unsandboxed code of the user forges `/.flatpak-info` or the portal grants of a profile's id | Accepted: it is the user's uid (section 5). Inside the box `--disable-userns` stops a nested namespace from forging one, and `--new-session` stops `TIOCSTI` |
| Isolated application, X11 | An X11 client reads other windows | The session's X11 is never offered. An application that needs X11 gets a server of its own (0.12.0), which holds its windows only and reaches niri through the restricted Wayland connection. The server runs in a second box without home, granted paths, bus, sound or network, so a flaw in Xwayland gives the application that box and not more of the host. Limits: the application reads the clipboard while its window has the focus, as a Wayland client does; the server asks for no cookie, so the person's own unsandboxed programs can connect to its socket, in a 0700 directory. A box with `network` shares the host's network namespace, where Xwayland listens on an abstract socket without a cookie: Landlock (Linux 6.12) keeps the box to the abstract sockets it opens itself, and without it a profile with network is refused. Such a box can still open abstract sockets with the names of X displays: another X11 application with network then fails to start or to open new windows, and never talks to a false server |
| Isolated application, network | With `network` the box reaches the local network and every service listening on the machine's own addresses (`127.0.0.1`), an X server that accepts TCP included | Not mitigated: bwrap gives the host's network or none. The profile has no network by default |
| Isolated application, sound | A box with sound records the microphone | Granted on purpose: the `pulse` socket carries the microphone stream (measured in F5, a box with only that socket recorded the default source). The sound label says so; the PipeWire socket is never bound |
| Isolated application, granted paths | A granted directory holds more than the person thought | The application owns what a granted path holds; the home, `~/.ssh`, `~/.gnupg`, the keyring, Calisto's directories and what the session runs at start-up (shell files, autostart, systemd, D-Bus services, `~/.local/bin`) cannot be granted, there or where their links point. A symlink is judged by its target |
| Isolated application, next launch | The application swaps something it can write for a link, so that its next launch mounts another folder or an unprofiled launch runs its file | A granted path, or any path in the program's command, may not be reached through a folder the profile writes; appearance folders are never writable; each granted path is opened at launch and bwrap mounts that descriptor (the own home and the appearance files go by path). Another profile that writes a folder above a granted path can still redirect it |
| Refusal notice | A box answers the notice for the person and gets an unprofiled launch | Only the notification server's own unique bus name is believed, and the action's key is random for each notice, so a box that may talk to the server cannot replace the notice and answer it; no profile owns the server's name. A box can still make its own launch fail and so bring the notice up: opening unprofiled stays the person's click |
| Descriptors of the launcher | `calisto-run` inherits an open socket or terminal and the box uses it | Everything above stderr is closed before anything else. Started from a terminal, stdout and stderr stay that terminal |
| Profile files | A hand edit or `calisto-run --sin-perfil` widens or removes a box | Allowed on purpose: a profile never stops its owner. The file is validated at each launch, a hand-edited file is marked, and a change never reaches a running instance |
| Isolated application, system calls | No seccomp filter filters the box's calls | Not mitigated in F5 (needs a BPF builder dependency). Namespaces, `--disable-userns` and `--new-session` cover forged identities and `TIOCSTI`; the kernel attack surface stays that of any unprivileged process |
| Isolated application, image loaders | An image that exploits a glycin loader runs code with everything the profile grants, where an unprofiled GTK application would hold it in a box of its own | Not mitigated: a nested box needs the user namespaces `--disable-userns` takes away. The loader also loses glycin's own seccomp filter and memory limit, so it has the kernel surface of the row on system calls. The code stays inside the profile's box |
| Forwarded files | A file passed as an argument stays reachable | It enters the document store for the profile's id, read-write, not marked persistent, so the portal keeps it for the session unless the person withdraws it before; the box sees that file only. Since 0.11.0 `calisto perfil ver` shows it and `perfil retirar` withdraws it, as it does what the file chooser handed over. Limits: a file the application already holds open stays readable until it closes it, and removing a profile withdraws nothing. Handing a file over reads who else has it and gives that access back when the portal drops it (0.11.2), never more than each had just before; a withdrawal of the same file made while a hand-over runs can be undone by it. A link the application may have planted, or one into a forbidden path, refuses the launch |
| Launcher process | A `SIGKILL` of `calisto-run` leaves its runtime directory | The box dies with it (`--die-with-parent`); the directory holds sockets on tmpfs and goes at logout |
| Journal and baselines | Tampering hides a change or forges an undo | Files of the user are only as strong as the uid (section 5); the system journal sits under root |

## 7. Invariants

A change that breaks one of these is a defect, whatever its purpose.

1. Nothing in the boot or login path depends on a Calisto unit.
2. With both services stopped or removed, the network, the login and every
   application work.
3. `calistod` holds no capability beyond the three of DESIGN.md: `CAP_BPF`
   and `CAP_PERFMON` since F4, `CAP_NET_ADMIN` since F7, used only for its own
   table `inet calisto`.
4. Root parses no file that an application, a package or a download controls.
5. No PKGBUILD is sourced or run outside the build sandbox.
6. The nftables table `inet calisto` is the only place Calisto writes network
   rules, and its base chains have policy `accept`.
7. No action touches the protected list, and no unit action reaches a protected
   unit by the rule of DESIGN.md section 8 (by any of its names, through the
   graph's edges, or as the requester's own unit).
8. Every change records its inverse before it runs, and `calisto undo` and
   `calisto panic` work without the services.
9. Calisto deletes no file of the user.
10. Calisto makes no outbound request beyond the five in DESIGN.md and sends
    nothing beyond what that table lists.
