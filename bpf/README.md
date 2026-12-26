# bpf

C sources of the kernel programs `calistod` loads (F4). Not a workspace member: the Rust checks need neither
clang nor this directory's output.

- `calisto.bpf.c`: three `fentry` hooks (`tcp_connect`, `udp_sendmsg`, `udpv6_sendmsg`), the `cgroup_mkdir`
  tracepoint and two iterators (`iter/task`, `iter/task_file`). No program may hold a loop: `build-bpf.sh` checks. No program returns a value the kernel acts on; nothing is pinned.
- `vmlinux_min.h`: only the kernel types and fields read, each struct with `preserve_access_index`, so offsets
  are relocated against the running kernel's BTF (decision D12: Rust eBPF cannot emit these relocations).
- Record layouts are the wire contract with `calisto-core::net::event`; change both together.

Build: `scripts/build-bpf.sh` (needs `clang`, `llvm-objdump`, `/usr/include/bpf`). Output:
`target/bpf/calisto.bpf.o`. The verifier's verdict comes only from `scripts/root-test.sh` and `scripts/net-test.sh`, run
by the author: run them again after a kernel update.
