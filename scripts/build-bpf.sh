#!/bin/sh
# Builds bpf/calisto.bpf.c into target/bpf/calisto.bpf.o and checks that the six program sections are there.
set -eu
repo_root=$(cd "$(dirname "$0")/.." && pwd)
missing=
command -v clang >/dev/null 2>&1 || missing="$missing clang"
command -v llvm-objdump >/dev/null 2>&1 || missing="$missing llvm-objdump"
[ -f /usr/include/bpf/bpf_helpers.h ] || missing="$missing libbpf-headers(/usr/include/bpf)"
if [ -n "$missing" ]; then
	echo "build-bpf: missing:$missing" >&2
	exit 1
fi
mkdir -p "$repo_root/target/bpf"
out="$repo_root/target/bpf/calisto.bpf.o"
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Werror -I "$repo_root/bpf" \
	-c "$repo_root/bpf/calisto.bpf.c" -o "$out"
sections=$(llvm-objdump -h "$out")
for s in fentry/tcp_connect fentry/udp_sendmsg fentry/udpv6_sendmsg tp_btf/cgroup_mkdir iter/task iter/task_file; do
	if ! printf '%s\n' "$sections" | grep -qF " $s "; then
		echo "build-bpf: section $s missing from $out" >&2
		exit 1
	fi
done
echo "build-bpf: $out"
