# AGENTS.md: Calisto

Calisto is an MIT Rust project: a security centre for a niri desktop on an
Arch-based system. It has a user service (`calisto-session`), a small root
service (`calistod`), a command line (`calisto`) and a versioned local
protocol. Repository text, identifiers, diagnostics and commit subjects are
English. The words a person reads in the command line's output and in
notifications are Spanish. Speak to the author in Spanish.

## Read before acting

Read now, completely: this file and [ROADMAP.md](ROADMAP.md) (which phase is
active and what it may touch).

Read when the trigger applies, before acting on that matter:

- [DESIGN.md](DESIGN.md): when a change adds a component, a privilege, a
  dependency, an outbound request or a file Calisto writes outside its own
  directories.
- [THREAT_MODEL.md](THREAT_MODEL.md): when a change touches `calistod`,
  polkit, the build sandbox, the launcher, quarantine or network rules.
- [PROTOCOL.md](PROTOCOL.md): when a change touches the wire format, an area's
  items or what a client sends.
- `docs/superpowers/specs/` and `docs/superpowers/plans/`: when working on the
  phase they design.

## Boundaries

- Calisto is independent. Celestina consumes the protocol and owns no Calisto
  policy; Calisto never depends on Celestina, on Melibea or on the niri fork.
- A frozen protocol version never changes a byte. A new field or request goes
  into a new version with its own document.
- Privilege grows only by decision. `calistod` holds the capabilities
  DESIGN.md lists and nothing else; a change that needs one more stops and
  asks the author.
- Root never parses a file an application or a download controls. The scanner,
  the PKGBUILD tools and the AppImage reader run as the user, isolated.
- Nobody sources or runs a PKGBUILD outside the build sandbox, tests included.
- Every action that changes the system records its inverse before it runs and
  honours `dry_run`. The one exception is `handed_withdraw`, which only takes
  access away and has no inverse (DESIGN.md D61). Calisto deletes no user file; quarantine moves it.
- The protected list in DESIGN.md is code, covered by tests. No action stops,
  disables, masks or blocks an entry of it.
- Network rules live in the nftables table `inet calisto` and nowhere else.
  Its base chains keep policy `accept`.
- No telemetry and no outbound request beyond the five in DESIGN.md.
- Rules that judge a package or a connection are explicit and explainable:
  each warning names the rule and the evidence. No learned or opaque scoring.
- Calisto does not repeat its neighbours: no package manager (paru), no
  service start and stop page (Hematita), no network configuration (Cuprita),
  no inbound firewall (ufw).

## Checks

The workspace has eight crates (`calisto-proto`, `calisto-core`, `calisto-session`, `calisto-cli`,
`calisto-aur`, `calisto-run`, `calisto-appimage`, `calistod`); `calisto-appimage` is the AppImage reader, which the
session and the command line run only inside bubblewrap. None needs clang or root to build or test. The kernel programs in `bpf/`
build with `scripts/build-bpf.sh` (clang, `llvm-objdump`, `/usr/include/bpf`) and `calistod --features embed`
needs that object (`scripts/install.sh` does both). Run:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`cargo test` builds `crates/calisto-run/examples/calisto-probe.rs`, the fixture of the box exit tests. Those
tests need `bwrap` with user namespaces and skip with a message without it. `CALISTO_WAYLAND_TEST=1` adds the
Wayland exit test against the running compositor; it opens no window.
Tests that need the real ClamAV engine run only with `CALISTO_CLAMD_TEST=1` (they read `/var/lib/clamav` and
take about 70 s); the battery passes without ClamAV.

While working on a chunk, run only `cargo check -p <crate>` and
`cargo test -p <crate> <filter>`; the three commands above run once per
delivery.

## The author's live machine

- Never enable, start, stop or restart `calistod`, `calisto-session` or any
  other unit on the author's machine without a request.
- Never load nftables rules, attach an eBPF program, write a polkit rule or
  policy, or edit `paru.conf`, `/etc` or a desktop entry on the live system
  without a request.
- Test network rules in a network namespace or a virtual machine, never on the
  live interface. Test the launcher and the build sandbox against fixture
  packages, never against the author's real AUR packages unless asked.
- Never touch PAM, greetd, the initramfs or the bootloader. No phase needs
  them.
- Stop only processes you started, by pid.
- No commit or push without the author's request.

## Rust

- `unsafe` is forbidden outside the eBPF crate. Any other use needs the
  author's approval and a comment that states its invariant.
- No production `unwrap`, `expect` or `panic!` unless the invariant is shown
  at the use site.
- Treat the socket, the filesystem, D-Bus, child process output and every
  downloaded byte as hostile: bound sizes, counts, time and depth.
- Children run with a fixed argument vector, never through a shell, with
  stdin on `/dev/null`, a bounded read of their output, a deadline and their
  own process group. The AppImage reader is the one exception for stdin: it
  gets the image as a read-only descriptor and nothing else.
- Justify each dependency in its manifest. A heavy runtime or a system library
  needs the author's approval.
- Every new source file starts with a header comment of one or two lines that
  says what it is.
