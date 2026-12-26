# F7 design: blocking the network (Calisto 0.7) and its Barita pages

Status: draft for the author, 2026-12-25. Implements ROADMAP F7 and DESIGN.md sections 5, 6.6, 8 and 9.
Look: `/home/toni/CODIGO/docs/planes/2026-12-25-calisto-f7-preview-artefactos/index.html`, approved 2026-12-25
with the five recommendations of its section 10 (summary: `…/2026-12-25-calisto-f7-preview-resumen.md`).

## 1. Intent

The author blocks an application's network, or one destination for it, from Barita or `calisto net`, and no
failure of Calisto leaves them without a network, a login or their applications. Every block can be removed from
a text console with no desktop and no Calisto running.

Goals: `calistod` enforces rules in the nftables table `inet calisto`; a 60-second window reverts any new rule
not kept; rules survive a reboot; a new protocol version carries rules and changes; `calisto net`; Barita's
block buttons and its Bloqueos page.
Non-goals: an allow-list default; a prompt per new connection; content inspection; blocking inbound traffic (ufw
keeps it, D9); domain lists or site grouping; blocking applications Calisto knows only by executable.
Anti-goals: a rule that outlives `calistod`; a change to ufw's tables; a block of the protected list, DNS, DHCP
or loopback; a window that closes by itself before the person answers.

## 2. Decisions

Fixed before F7 (ROADMAP, DESIGN, THREAT_MODEL): table `inet calisto` only, base chains policy `accept`; rules
by cgroup and optional destination; 60 s confirmation with automatic revert; no table after `calistod` stops;
polkit `org.calisto.network.modify` (`auth_admin`, not kept); mode `enforce`; rule editor in Barita; `calisto
net`; tests only in a network namespace or a virtual machine; no allow-list, no per-connection prompt; ufw's
rules identical before and after; three review rounds.

Taken with the author on 2026-12-25:

| Id | Question | Chosen | Rejected |
|---|---|---|---|
| B1 | Rules at reboot | Kept rules persist in `/var/lib/calisto/rules.json`, written by `calistod`, reapplied at start without a new window. An unreadable file starts `calistod` with no rule | Rules end at reboot: a password after every boot |
| B2 | Destination whose address changes | By name, live: answers seen on resolved's monitor feed the rule's address sets, with a timeout; addresses already cached join at creation | Addresses seen at creation only: stale within minutes |
| B3 | Subdomains | Exact name by default; the editor has «Y sus subdominios». No domain list ships | Always subdomains |
| B4 | Never blocked | Protected list of DESIGN §8 plus `wpa_supplicant`, `iwd`, `systemd-networkd`, `systemd-timesyncd`, `chronyd`, `dhcpcd`, `ModemManager`. For every application: loopback, DNS (53, 853), DHCP (67, 68, 546, 547). LAN destinations can be blocked | A shorter list; LAN never blocked |
| B5 | What a blocked connection gets | Rejected at once: TCP reset, `icmpx admin-prohibited` for the rest | Silent drop: applications hang 20 to 120 s |
| B6 | How `calistod` writes rules | In-process netlink, table created with `flags owner`: the kernel deletes it when `calistod` exits by any path. While `calistod` runs no other process can change the table; the way out is `systemctl stop calistod` | `calistod` runs `/usr/bin/nft` (a root child process; the table survives a `calistod` that died outside systemd) |
| B7 | Look (preview §10) | A quiet block button per destination row; «Cortar su red» button in a «Red» card; a floating 60 s bar that follows every page, plus a shell notice with «Mantener»; a sidebar entry «Bloqueos»; removing a rule acts at once, with password and no window | Switch; covering dialog; rules only inside each application |

Calls of this design (no author decision needed, each follows from the documents):

| Id | Call | Why |
|---|---|---|
| B8 | Identities of kind `exe` cannot be blocked | DESIGN §7: rule 5 shares a cgroup with unrelated processes (a terminal's scope); a cgroup rule would cut all of them. Barita and the CLI say so and point to the Celestina launcher |
| B9 | A rule naming the requester's own application, or the shell, is refused | DESIGN §8 already protects «the processes of the terminal that runs the command» |
| B10 | Removing a rule needs polkit and has no window | Opening cannot lock the person out; the inverse (adding back) goes through a window |
| B11 | One pending change at a time | A second change while one is pending is `busy`; the window stays one clear question |
| B12 | Three failed starts in a row pause enforcement | A rule set that crashes `calistod` must not loop: it starts with no rule and says so until the person resumes (with a window) |
| B13 | Clients reach `calistod` through `calisto-session`, as in F4 (D15) | polkit's subject is the session's process, which polkit counts as the active session (F4 spike); the shell's agent asks for the password whether the request came from Barita or the CLI. With no agent (a text console) a change fails `unauthorized`, and the way out there is `systemctl stop calistod` |
| B14 | The change id is proof of intent, not a security boundary | The session returns it only to the connection that asked and forwards `net_keep` only from that connection or from the notice's action. Code with the person's uid can drive the session anyway (THREAT_MODEL §5); what resists it is the password on every add and remove |
| B15 | The session decides whether an identity can be blocked; `calistod` checks what it can | Only the session tells `desktop` from `exe` (DESIGN §7). It sends `desktop`, `flatpak`, `calisto` or unit keys only; `calistod` refuses `exe:` keys, the protected list and loopback itself. A lying session costs the person their own password and their own network: same-uid code, out of scope |
| B16 | One chain per blocked application, reached by cgroup | Per-rule counters (the attempts the preview shows) and overlapping rules (a cut plus a destination) need it; sets shared by all rules count only per set |
| B17 | A restart of `calistod` drops every block until the new instance reapplies them | The table dies with its owner (B6). The new instance applies the kept rules before it opens its socket. The gap fails open, as asset 1 asks; `flags persist` would close it and break «a killed `calistod` leaves no table» |
| B18 | Removing a rule while a window runs is allowed | Removal never needs a window (B10); removing the pending rule is the same as «Deshacer ya» |

## 3. Facts and what is not verified

Checked read-only on the author's machine, 2026-12-25:

- nftables 1.1.7, kernel 7.3.9-2-cachyos, `iptables v1.8.13 (nf_tables)`; ufw enabled, `nftables.service`
  disabled. ufw's rules live in nftables tables of its own.
- Application scopes are `app-<id>-<n>.scope` under
  `/user.slice/user-1000.slice/user@1000.service/app.slice/`, cgroup level 5; `<n>` changes at each launch, so
  cgroup ids are not stable. System services sit at level 2 (`system.slice/<unit>`).
- `nft(8)`: `socket cgroupv2 level N` matches the ancestor at level N; nftables resolves a path to the cgroup id
  when the rule loads, so a cgroup created later needs an element added. Table flags `owner` and `persist` exist
  (`NFT_TABLE_F_OWNER`, `NFT_TABLE_F_PERSIST` in the installed headers); `owner` «excludes other processes from
  manipulating it» and removes it when the process exits.

Not verified (C0 checks them in a network namespace, run by the author):

1. `socket cgroupv2 level N` as a verdict map key (§5 has the fallback).
2. That a non-owner `nft delete table inet calisto` fails with the table owned, and that `kill -9` of the owner
   removes the table at once.
3. Latency from `cgroup_mkdir` (tracepoint) to an element in the set, against a fixture that connects at once.
4. Whether resolved's monitor messages carry the answer's TTL.
5. A pure-Rust, safe netlink crate for nf_tables in the registry (otherwise a hand-written encoder, §6.2).

## 4. Components

```text
 kernel   table inet calisto (owner = calistod): sets of cgroup ids, address sets with timeout,
          one output chain, reject; tracepoint cgroup_mkdir -> ring buffer (new program)
 calistod root, CAP_BPF + CAP_PERFMON + CAP_NET_ADMIN, writes /var/lib/calisto only
          rules model -> cgroup tracker -> name feeder (resolved) -> netlink batches
          window timer; rules.json; start counter; protocol v<N> on /run/calisto/calistod.sock
 calisto-session  relays the rules area and the requests; display names; notice with «Mantener»
 calisto net      Barita: Conexiones (buttons, «Red» card), Bloqueos (list, editor), 60 s bar
```

## 5. The ruleset

One table, rebuilt by `calistod` in one netlink batch at start and changed only by batches (B16):

```text
table inet calisto {                                   # flags owner
  chain out { type filter hook output priority filter; policy accept;
    oif "lo" accept
    meta l4proto { tcp, udp } th dport { 53, 853, 67, 68, 546, 547 } accept
    socket cgroupv2 level N vmap @apps_l<N>             # cgroup id -> jump app_<k>; one map per level in use
  }
  chain app_<k> {                                      # one per blocked application
    ip  daddr @r<id>_4 counter name r<id> goto rej     # destination rule: address sets, flags timeout
    ip6 daddr @r<id>_6 counter name r<id> goto rej
    counter name r<id> goto rej                         # whole-network rule, last
  }
  chain rej { meta l4proto tcp reject with tcp reset; reject with icmpx admin-prohibited }
}
```

- Levels: one map per cgroup level an active rule uses (2 for system units, 5 for user scopes and user units,
  others as found, at most 8).
- Fallback if C0 finds a map keyed by `socket cgroupv2` refused: one line per live cgroup,
  `socket cgroupv2 level N <id> jump app_<k>`, added and removed with the cgroup. Few scopes per application, so
  the chain stays short. The model and the protocol do not change.
- An address literal rule is a static element (CIDR in an interval set); a name rule's sets carry timeouts.
- «Intentos hoy» is the rule's counter minus its value at local midnight, computed by `calisto-session`.
- Inbound and forwarded traffic are not matched. Loopback and the never-block ports are accepted before any jump.

## 6. calistod

### 6.1 Rules model (`calisto-core::netrule`, pure)

```text
Rule { id: "n<k>", app: <identity key>, dest: None | Name{name, subdomains} | Addr{ip or CIDR},
       created: time, kept: time }
```

Validation, in order, each refusal with a reason code the CLI and Barita translate:
`protected` (protected list, DESIGN §8 plus B4, matched on the identity's unit or scope id), `self` (B9: the
requester's cgroup identity or the shell), `unblockable_kind` (B8: `exe`), `never_destination` (a loopback address
or `localhost`; rules carry no port, so DNS and DHCP stay open through the chain's accept lines), `bad_name` (hostname rules of `net::hostname`), `limit` (256 rules, 64 per application),
`duplicate`.

### 6.2 Netlink

- One module, `calistod::nft`, behind a trait (`Ruleset`) with a fake for tests: create the table with
  `owner`, sets, chain, rules, counters; add and delete elements (with timeout); read counters; all in batches
  (`NFNL_MSG_BATCH_BEGIN`/`END`), each batch atomic.
- Crate: C0 picks a safe, pure-Rust crate if one covers these messages; otherwise a hand-written encoder of only
  these messages over a netlink socket from `rustix`/`nix`, with golden byte tests taken from
  `nft --debug=netlink` output recorded in C0. No `unsafe` (AGENTS). A crate that needs a system library or
  `unsafe` in our code stops and asks the author.
- The netlink socket lives as long as the process; it is the table's owner. No `persist` flag.

### 6.3 Cgroup tracker

- At start and on each rule change: walk `/sys/fs/cgroup` (the F4 walker), map each cgroup to its identity
  (DESIGN §7, `calistod`'s rules), add every cgroup of a blocked identity to the set for its level.
- New cgroups: a new kernel program on the stable tracepoint `cgroup:cgroup_mkdir` sends id, level and the last
  path component (ring buffer layout, a tag or a second buffer, is the builder's); `calistod` matches the identity and adds the element.
- Backup: a connection event (F4) from a cgroup of a blocked identity not yet in the set adds it.
- Removed cgroups: elements of a deleted cgroup are removed on the next walk (cgroup ids are not reused while
  the inode lives; a stale element matches nothing).
- Limit (honest, in THREAT_MODEL §4): a process can connect between the scope's creation and the element; C0
  measures it, the root test records it, and Barita's «Lo que nunca se bloquea» states it if over 10 ms.

### 6.4 Name feeder

- For each name rule: on every resolved monitor answer whose question equals the name (or ends in `.<name>`
  with subdomains), add each answer address to the rule's address set with timeout `max(ttl, 60 s) + 300 s`
  (fixed 3600 s if C0 finds no TTL); refresh on each answer.
- At rule creation, addresses the F4 name cache holds for the name (or its subdomains) join at once.
- Limits (THREAT_MODEL §4 and Barita's dialog): an application with its own DNS (DNS over HTTPS) evades a name
  rule; the first connection after an answer can pass before the element lands; an address shared with another
  name is cut for that application only.

### 6.5 Change window

- A change (add, resume) gets a random 128-bit id and a deadline of 60 s on the monotonic clock. The rule is
  enforced at once and marked `pending`. The session hands the id only to the connection that asked (B14).
- `net_keep {change}` or `net_revert {change}` with that id ends it. No second password.
- At the deadline, or when `calistod` stops, a pending change is undone; a pending change is never written to
  `rules.json`.
- Removal (B10) acts at once after polkit and is written at once.

### 6.6 Persistence and starts

- `StateDirectory=calisto`: `/var/lib/calisto/rules.json` (0600, root, atomic write, at most 256 rules, strict
  schema, unknown fields refused, 64 KiB bound). Written after a keep or a removal.
- Unreadable or invalid file: start with no rule, keep the file as `rules.json.bad-<time>`, area state says so.
- Kept rules are applied before the socket opens (B17).
- `/var/lib/calisto/starts`: a counter incremented before applying rules and reset after 30 s running. At 3,
  `calistod` starts with enforcement paused (rules kept, none applied, area `paused`) until `net_resume`, which
  opens a window like any change (B12).
- `/etc/calisto/disabled` keeps working: no program, no table, mode `disabled`.

### 6.7 Mode, unit, privilege

- `hello.mode`: `enforce` (table up), `observe` (no `CAP_NET_ADMIN` in the effective set: the F4 unit; the rules
  area is `unavailable`, reason `no CAP_NET_ADMIN`), `disabled`.
- Unit: `CapabilityBoundingSet=` and `AmbientCapabilities=` add `CAP_NET_ADMIN`; `RestrictAddressFamilies=AF_UNIX
  AF_NETLINK`; `StateDirectory=calisto`; nothing else changes. No `ExecStopPost=`: the owner flag replaces it.
- polkit policy gains `org.calisto.network.modify`: `auth_admin` for active, `no` otherwise, not kept.
- Invariant 3 reaches its third capability; invariant 6 holds.

## 7. Protocol v<N>

`PROTOCOL-V<N>.md`, N fixed when F7 merges (v4 is the AUR-window draft; F6 and F8 add versions first). Work on
the branch uses the next free number at branch time and renumbers at merge. Extends the newest version, repeats
none of it; older versions do not change a byte. `calistod` moves from 3 to N.

| Addition | Shape |
|---|---|
| Area `net_rules` (`calistod`, relayed by the session with display names) | One item per rule: `id`, `app`, `dest` (`null` or `{name, subdomains}` or `{addr}`), `state` (`kept`, `pending`), `since`, `hits` (counter), `addresses` (count now in its sets), `cgroups` (count), and in the session only `hits_today` and `name` |
| Item `pending` in `net_rules` | `{key:"pending", change_rule, deadline}` while a window runs |
| `hello` of `calistod` | `mode` adds `enforce`; area `net_rules` with `detail` `paused` or `bad_file` when so |
| Requests (system socket, relayed) | `net_rule_add {app, dest}` → `{change, rule}`; `net_rule_remove {id}`; `net_keep {change}`; `net_revert {change}`; `net_resume` → `{change}` |
| Errors | `refused` with `reason`: `protected`, `self`, `unblockable_kind`, `never_destination`, `bad_name`, `limit`, `duplicate`; `busy` (a window runs); `unauthorized` |
| `destinations` | optional `blocked: "<rule id>"` |
| `connections` | optional `cut: "<rule id>"`, `blockable: false` with `why` (`protected`, `exe`) |
| Session memory | the last 16 reverted changes, as items `reverted:<id>` with `why` (`timeout`, `reverted`), for «Deshechos hace poco» |

The session's notice «Bloqueo sin confirmar: <app> → <dest>» carries action `keep` and the change id; it fires
when a window opens and Barita does not hold the change (closed, or a change from the CLI).

## 8. Command line

`calisto net [--json]`; `calisto net block APP [DEST] [--subdomains]` (no DEST: the whole network);
`calisto net unblock ID`; `calisto net keep` and `calisto net revert` (the pending change started by this uid);
`calisto net resume`; `calisto net protected`. `block` asks «¿Mantenerlo? [s/N]» with the seconds left; no
answer or not a tty reverts. Spanish text in `copy.rs`, as the preview's lámina 8.

`calisto panic` (DESIGN §8; built in F7): its network part becomes `systemctl stop calistod` (polkit asks) and,
as root, `/etc/calisto/disabled`; the `calisto-run` flag of DESIGN §8 stays for F5. Without root it prints the
commands. The person removes `/etc/calisto/disabled` by hand; Bloqueos and `calisto net` show the command. DESIGN §8's manual list replaces
`nft delete table inet calisto` (refused while the owner lives) with `sudo systemctl stop calistod`.

## 9. Barita (Celestina repository)

One delivery in Celestina after Calisto 0.7 is on `main`, built from the approved preview: the client speaks
v<N>; Conexiones gains the «Red» card (cut, give back, protected, not blockable), the block button per row,
blocked rows (struck name, «bloqueado», attempts today); the confirm dialog (LAN line, DNS over HTTPS warning
for applications whose desktop entry lists `WebBrowser`); the 60 s floating bar on every page with «Deshacer
ya» and «Mantener»; the sidebar entry «Bloqueos» (rules by application, «Nueva regla» with «Y sus
subdominios», «Deshechos hace poco» with «Volver a aplicar», «Lo que nunca se bloquea», the stop command);
the states of lámina 6; the Resumen row. Celestina's own rules decide its unit id, plan location and landing.

## 10. Documents amended in the delivery

DESIGN §5 (unit, StateDirectory, netlink), §6.6 (owner flag replaces `ExecStopPost=`, reject, name rules), §8
(protected additions, manual list, `calisto panic`), §9 (`/var/lib/calisto/`: rules and start counter), §12
(B1–B18 as new D rows); THREAT_MODEL §3 T12, §4 (name rules, leak window, DoH,
shared addresses), §6 rows `calistod` and network rules (CAP_NET_ADMIN, netlink, rules file), §7 invariant 3;
ROADMAP F7 status; PROTOCOL.md §10 row F7 points to `PROTOCOL-V<N>.md`.

## 11. Tests and exit

Without root (the three checks): validation table (every refusal code, the protected list including B4, `exe`,
self); name matching exact and suffix; window state machine with a fake clock (keep, revert, timeout, stop,
busy); rules file codec (bounds, unknown fields, bad file renamed); start counter and pause; netlink batches
against golden bytes or the fake; cgroup tracker with a fake cgroup tree and mkdir events; name feeder with
fake answers and timeouts; protocol fixtures; older versions see no addition; relay and notice; CLI text.

With root, run by the author (`sudo scripts/net-test.sh`): a network namespace with a veth pair and a test
`calistod` under another socket path, fixtures in `app-calistonettest-<pid>.scope` joined to the namespace.

1. A rule not kept: the fixture is rejected at once (reset, not timeout) and connects again after 60 s.
2. A kept rule: the fixture is rejected; a second scope connects; DNS and loopback from the blocked scope pass.
3. A name rule fed by an injected answer (test hook): the address set holds it, the fixture is rejected.
4. `kill -9` of `calistod`: the table is gone within 1 s; the fixture connects.
5. While `calistod` runs, `nft delete table inet calisto` from the shell fails (owner).
6. Restart: kept rules return without a window; three forced failed starts leave enforcement paused.
7. A rule for a protected unit and for the requester's scope is refused.
8. `nft list ruleset` of the host is identical before and after, apart from nothing; inside the namespace, a
   copy of ufw's tables loaded before the test is identical after.
9. The leak window: a fixture that connects at once in a new scope; packets that passed are counted and recorded.
10. `systemd-analyze security` of the unit with `CAP_NET_ADMIN` and `AF_NETLINK`, recorded; the netlink calls
    pass the unit's system-call filter.

Not covered by the namespace: resolved's real monitor feeding a name rule (C0 or a VM; the evidence says which).
The security review runs three rounds (ROADMAP F7).

## 12. Left to the builder

The builder check (2026-12-25) raised seven questions; all are settled above as B13 to B18, §5, §7 and §8.


File layout, the encoder's internal shape, test names, exact Spanish strings beyond the preview and §8, the
order of chain lines that do not change a verdict.
