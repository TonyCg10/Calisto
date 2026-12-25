#!/bin/sh
# f7-facts.sh: the F7 facts that need root, checked in a network namespace of their own. Run: sudo scripts/f7-facts.sh
#
# Everything runs inside the namespace calistofacts-<pid> (a dummy link 10.99.0.1/24, no route out), except
# fact 5, which reads systemd-resolved's monitor on the host and asks one name. It never touches the host's
# nftables tables, ufw or an interface of the host. It creates two test cgroups at the top of /sys/fs/cgroup
# and removes them, with the namespace, on any exit.
#
#   1. Spec section 5's ruleset loads with `nft -f`; which form of the cgroup map loads (typeof, type, or the
#      fallback line per cgroup); a blocked cgroup gets a TCP reset and an ICMP error at once, while DNS ports,
#      loopback and an unblocked process pass; the named counter counts.
#   2. A table created with `flags owner` by a holder process: `nft delete table` from another process fails;
#      after `kill -9` of the holder the table is gone, and how fast.
#   3. Leak window: a fixture in a new cgroup connects in a loop while a watcher adds the cgroup to the map.
#      bpftrace is not used; the watcher polls the cgroup directory every 0.5 ms and calls nft, an upper bound
#      of what calistod (netlink in process, fed by the cgroup_mkdir tracepoint) will do.
#   4. `nft --debug=netlink,mnl` output of each message the C2 encoder builds, one file per message, into
#      docs/evidence/f7-netlink-golden/.
#   5. One resolved monitor message with answers, to see whether records carry a TTL.
#
# Output: docs/evidence/f7-facts-out/report.txt (also printed) and the golden files, owned by the sudo user.
# `sudo scripts/f7-facts.sh owner` runs fact 2 only, into report-owner.txt.

set -u

[ "$(id -u)" -eq 0 ] || { echo "f7-facts: run as root (sudo scripts/f7-facts.sh)" >&2; exit 1; }
for tool in nft ip nsenter python3 resolvectl; do
    command -v "$tool" >/dev/null 2>&1 || { echo "f7-facts: needs $tool" >&2; exit 1; }
done

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=$repo_root/docs/evidence/f7-facts-out
golden=$repo_root/docs/evidence/f7-netlink-golden
work=/run/calisto-f7facts-$$
ns=calistofacts-$$
cg1=/sys/fs/cgroup/calistofacts-$$
cg2=/sys/fs/cgroup/calistofacts-leak-$$
holder_pid=""
only=${1:-}
case "$only" in "" | owner) ;; *) echo "f7-facts: usage: f7-facts.sh [owner]" >&2; exit 2 ;; esac
report=$out/report${only:+-$only}.txt

cleanup() {
    [ -z "$holder_pid" ] || kill -9 "$holder_pid" 2>/dev/null
    for pid in $(cat "$cg1/cgroup.procs" "$cg2"/*/cgroup.procs 2>/dev/null); do kill -9 "$pid" 2>/dev/null; done
    sleep 0.2
    for dir in "$cg2"/*/; do [ -d "$dir" ] && rmdir "$dir" 2>/dev/null; done
    rmdir "$cg2" "$cg1" 2>/dev/null
    ip netns delete "$ns" 2>/dev/null
    rm -rf "$work"
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        chown -R "$SUDO_USER:$(id -g "$SUDO_USER")" "$out" "$golden" 2>/dev/null
    fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

mkdir -p "$out" "$golden" "$work"
: > "$report"
say() { echo "$*" | tee -a "$report"; }
in_ns() { nsenter --net="/run/netns/$ns" "$@"; }

ip netns add "$ns" || { echo "f7-facts: cannot create the namespace" >&2; exit 1; }
in_ns ip link set lo up
in_ns ip link add d0 type dummy
in_ns ip addr add 10.99.0.1/24 dev d0
in_ns ip link set d0 up
mkdir "$cg1" "$cg2" || { echo "f7-facts: cannot create the test cgroups" >&2; exit 1; }

say "f7-facts $(date -u +%Y-%m-%dT%H:%M:%SZ) kernel $(uname -r) $(nft --version)"
say "namespace $ns; test cgroups ${cg1#/sys/fs/cgroup/} (level 1) and ${cg2#/sys/fs/cgroup/}/<n> (level 2)"

# probe.py: one outcome per call. Modes: tcp HOST PORT, udp HOST PORT. Prints refused, reset, timeout,
# unreachable, denied, ok, or errno:<n>. Optional CGROUP_DIR env: move itself there first.
cat > "$work/probe.py" <<'EOF'
import errno, os, socket, sys, time
cg = os.environ.get("CGROUP_DIR")
if cg:
    with open(os.path.join(cg, "cgroup.procs"), "w") as f:
        f.write("0")
mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
names = {errno.ECONNREFUSED: "refused", errno.ECONNRESET: "reset", errno.EHOSTUNREACH: "unreachable",
         errno.ENETUNREACH: "unreachable", errno.EACCES: "denied", errno.EPERM: "denied"}
start = time.monotonic()
try:
    if mode == "tcp":
        s = socket.create_connection((host, port), timeout=1.5)
        print("ok", end="")
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.connect((host, port))
        s.send(b"x")
        try:
            s.recv(16)
            print("ok", end="")
        except socket.timeout:
            print("timeout", end="")
except socket.timeout:
    print("timeout", end="")
except OSError as e:
    print(names.get(e.errno, "errno:%d" % e.errno), end="")
print(" %.1fms" % ((time.monotonic() - start) * 1000))
EOF

form=""
if [ -z "$only" ]; then
# ---------------------------------------------------------------- fact 1
say ""
say "== fact 1: the spec section 5 ruleset"
rules_common='
  chain app_1 {
    ip daddr @r1_4 counter name r1 goto rej
    ip6 daddr @r1_6 counter name r1 goto rej
  }
  chain app_2 {
    counter name r2 goto rej
  }
  chain rej {
    meta l4proto tcp reject with tcp reset
    reject with icmpx admin-prohibited
  }
  counter r1 { }
  counter r2 { }
  set r1_4 { type ipv4_addr; flags timeout; }
  set r1_6 { type ipv6_addr; flags timeout; }
  set r3_4 { type ipv4_addr; flags interval; }
'
out_head='
  chain out {
    type filter hook output priority filter; policy accept;
    oif "lo" accept
    meta l4proto { tcp, udp } th dport { 53, 853, 67, 68, 546, 547 } accept
'
form=""
cat > "$work/typeof.nft" <<EOF
table inet facts {
  map apps_l1 { typeof socket cgroupv2 level 1 : verdict; }
$rules_common
$out_head
    socket cgroupv2 level 1 vmap @apps_l1
  }
}
EOF
cat > "$work/type.nft" <<EOF
table inet facts {
  map apps_l1 { type cgroupsv2 : verdict; }
$rules_common
$out_head
    socket cgroupv2 level 1 vmap @apps_l1
  }
}
EOF
cat > "$work/fallback.nft" <<EOF
table inet facts {
$rules_common
$out_head
    socket cgroupv2 level 1 "${cg1#/sys/fs/cgroup/}" jump app_2
  }
}
EOF
for candidate in typeof type fallback; do
    if in_ns nft -f "$work/$candidate.nft" 2>"$work/$candidate.err"; then
        form=$candidate
        say "loaded: form $candidate"
        break
    fi
    say "refused: form $candidate: $(tr '\n' ' ' < "$work/$candidate.err")"
done
if [ -z "$form" ]; then
    say "FAIL: no form of the ruleset loads"
else
    if [ "$form" != fallback ]; then
        if in_ns nft add element inet facts apps_l1 "{ \"${cg1#/sys/fs/cgroup/}\" : jump app_2 }" 2>"$work/elem.err"; then
            say "map element by cgroup path: added"
        else
            say "map element by cgroup path: refused: $(tr '\n' ' ' < "$work/elem.err")"
        fi
    fi
    in_ns nft list table inet facts > "$out/fact1-ruleset.txt" 2>&1
    say "listed ruleset: docs/evidence/f7-facts-out/fact1-ruleset.txt"
    # A blocked process (in cg1) and an unblocked one, against the dummy link: no reply ever comes, so an
    # unblocked TCP connect times out and a blocked one is refused at once.
    # Passes first, then the counter must still read zero, then the blocked attempts.
    blocked() { in_ns env CGROUP_DIR="$cg1" python3 "$work/probe.py" "$@"; }
    say "blocked tcp 127.0.0.1:9 (lo)  -> $(blocked tcp 127.0.0.1 9)"
    say "blocked tcp 10.99.0.2:53      -> $(blocked tcp 10.99.0.2 53)"
    say "blocked udp 10.99.0.2:53      -> $(blocked udp 10.99.0.2 53)"
    say "blocked udp 10.99.0.2:67      -> $(blocked udp 10.99.0.2 67)"
    say "counter r2 after the passes (expect 0 packets): $(in_ns nft list counter inet facts r2 2>&1 | tr -s ' \n' ' ')"
    say "blocked tcp 10.99.0.2:80      -> $(blocked tcp 10.99.0.2 80)"
    say "blocked udp 10.99.0.2:9       -> $(blocked udp 10.99.0.2 9)"
    say "unblocked tcp 10.99.0.2:80    -> $(in_ns python3 "$work/probe.py" tcp 10.99.0.2 80)"
    say "counter r2 after two blocked attempts: $(in_ns nft list counter inet facts r2 2>&1 | tr -s ' \n' ' ')"
    in_ns nft add element inet facts r1_4 '{ 10.99.0.7 timeout 2s }' 2>"$work/timeout.err" \
        && say "timeout element: $(in_ns nft list set inet facts r1_4 | grep -o '10.99.0.7[^,}]*')" \
        || say "timeout element: refused: $(tr '\n' ' ' < "$work/timeout.err")"
    in_ns nft add element inet facts r3_4 '{ 10.99.1.0/24 }' 2>"$work/interval.err" \
        && say "interval element: added" \
        || say "interval element: refused: $(tr '\n' ' ' < "$work/interval.err")"
    in_ns nft delete table inet facts
fi

fi
# ---------------------------------------------------------------- fact 2
say ""
say "== fact 2: flags owner"
mkfifo "$work/holder.in"
# Not through in_ns: $! must be the pid of nft itself (nsenter execs it), not of a subshell.
nsenter --net="/run/netns/$ns" nft -i < "$work/holder.in" > "$work/holder.out" 2>&1 &
holder_pid=$!
exec 3> "$work/holder.in"
echo 'add table inet calisto { flags owner; }' >&3
sleep 0.5
if in_ns nft list table inet calisto > "$out/fact2-owned.txt" 2>&1; then
    say "owned table present: $(grep -o 'flags[^#]*' "$out/fact2-owned.txt" | head -1)"
    if in_ns nft delete table inet calisto 2>"$work/delete.err"; then
        say "FAIL: a non-owner deleted the owned table"
    else
        say "non-owner delete refused: $(tr '\n' ' ' < "$work/delete.err")"
    fi
    in_ns nft add chain inet calisto intruder 2>"$work/chain.err" \
        && say "FAIL: a non-owner added a chain" \
        || say "non-owner add chain refused: $(tr '\n' ' ' < "$work/chain.err")"
    say "holder pid $holder_pid runs: $(cat "/proc/$holder_pid/comm" 2>/dev/null)"
    kill -9 "$holder_pid"
    holder_pid=""
    gone=$(python3 - "$ns" <<'EOF'
import subprocess, sys, time
start = time.monotonic()
while time.monotonic() - start < 2.0:
    r = subprocess.run(["nsenter", "--net=/run/netns/" + sys.argv[1], "nft", "list", "table", "inet", "calisto"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        print("gone after %.1f ms" % ((time.monotonic() - start) * 1000))
        sys.exit(0)
    time.sleep(0.005)
print("still there after 2 s")
EOF
)
    say "after kill -9 of the holder: $gone"
else
    say "FAIL: the holder did not create the owned table: $(tr '\n' ' ' < "$work/holder.out")"
fi
exec 3>&-
[ -z "$holder_pid" ] || { kill -9 "$holder_pid" 2>/dev/null; holder_pid=""; }

if [ -z "$only" ]; then
# ---------------------------------------------------------------- fact 3
say ""
say "== fact 3: leak window (polling stand-in for the cgroup_mkdir tracepoint)"
if bpftool btf dump file /sys/kernel/btf/vmlinux 2>/dev/null | grep -q "'btf_trace_cgroup_mkdir'"; then
    say "btf_trace_cgroup_mkdir is in the kernel BTF: SEC(\"tp_btf/cgroup_mkdir\") can attach"
else
    say "btf_trace_cgroup_mkdir not found in the kernel BTF (or no bpftool)"
fi
leak_map="map apps_l2 { typeof socket cgroupv2 level 2 : verdict; }"
[ "$form" = type ] && leak_map="map apps_l2 { type cgroupsv2 : verdict; }"
if [ "$form" = typeof ] || [ "$form" = type ]; then
    cat > "$work/leak.nft" <<EOF
table inet leak {
  $leak_map
  chain rej { meta l4proto tcp reject with tcp reset; reject with icmpx admin-prohibited; }
  chain app_1 { goto rej; }
  chain out { type filter hook output priority filter; policy accept; socket cgroupv2 level 2 vmap @apps_l2; }
}
EOF
    in_ns nft -f "$work/leak.nft"
    cat > "$work/leak.py" <<'EOF'
import errno, os, socket, subprocess, sys, time
ns, parent, runs = sys.argv[1], sys.argv[2], int(sys.argv[3])
rel = parent[len("/sys/fs/cgroup/"):]
def nsrun(*args):
    return subprocess.run(["nsenter", "--net=/run/netns/" + ns, *args], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
for run in range(runs):
    child = "%s/c%d" % (parent, run)
    pid = os.fork()
    if pid == 0:
        # Watcher: poll for the new directory, then add it to the map.
        seen = time.monotonic()
        while not os.path.isdir(child):
            time.sleep(0.0005)
        seen = time.monotonic()
        nsrun("nft", "add", "element", "inet", "leak", "apps_l2", "{ \"%s/c%d\" : jump app_1 }" % (rel, run))
        print("  run %d: watcher added the element %.1f ms after it saw the directory"
              % (run, (time.monotonic() - seen) * 1000), flush=True)
        os._exit(0)
    time.sleep(0.05)
    r, w = os.pipe()
    fixture = os.fork()
    if fixture == 0:
        os.close(r)
        os.mkdir(child)
        made = time.monotonic()
        with open(child + "/cgroup.procs", "w") as f:
            f.write("0")
        with open("/run/netns/" + ns) as f:
            os.setns(f.fileno(), os.CLONE_NEWNET)
        passed, first = 0, None
        while time.monotonic() - made < 3.0:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.005)
            try:
                s.connect(("10.99.0.2", 80))
            except socket.timeout:
                passed += 1
            except OSError as e:
                if e.errno == errno.ECONNREFUSED:
                    first = (time.monotonic() - made) * 1000
                    break
            finally:
                s.close()
        os.write(w, ("%d %s" % (passed, "%.1f" % first if first is not None else "never")).encode())
        os._exit(0)
    os.close(w)
    os.waitpid(fixture, 0)
    os.waitpid(pid, 0)
    data = os.read(r, 64).decode().split()
    os.close(r)
    print("  run %d: %s connection attempts left before the first refusal, refused at %s ms after mkdir"
          % (run, data[0], data[1]), flush=True)
EOF
    python3 "$work/leak.py" "$ns" "$cg2" 5 2>&1 | tee -a "$report"
    in_ns nft delete table inet leak
else
    say "skipped: needs a cgroup map (fact 1 loaded the fallback form only)"
fi

# ---------------------------------------------------------------- fact 4
say ""
say "== fact 4: netlink goldens into docs/evidence/f7-netlink-golden/"
rm -f "$golden"/*.txt
gold() {
    name=$1
    shift
    if in_ns nft --debug=netlink,mnl "$@" > "$golden/$name.txt" 2>&1; then
        say "  $name: ok"
    else
        say "  $name: FAILED: $(tail -3 "$golden/$name.txt" | tr '\n' ' ')"
    fi
}
gold g01-table-owner add table inet calisto '{ flags owner; }'
in_ns nft add table inet calisto
gold g02-chain-out add chain inet calisto out '{ type filter hook output priority filter; policy accept; }'
gold g03-chain-app add chain inet calisto app_1
gold g04-chain-rej add chain inet calisto rej
gold g05-counter add counter inet calisto r1
gold g06-set-addr4-timeout add set inet calisto r1_4 '{ type ipv4_addr; flags timeout; }'
gold g07-set-addr6-timeout add set inet calisto r1_6 '{ type ipv6_addr; flags timeout; }'
gold g08-set-addr4-interval add set inet calisto r3_4 '{ type ipv4_addr; flags interval; }'
gold g09-set-addr6-interval add set inet calisto r3_6 '{ type ipv6_addr; flags interval; }'
if [ "$form" = type ]; then
    gold g10-map-level2 add map inet calisto apps_l2 '{ type cgroupsv2 : verdict; }'
else
    gold g10-map-level2 add map inet calisto apps_l2 '{ typeof socket cgroupv2 level 2 : verdict; }'
fi
gold g11-rule-loopback add rule inet calisto out oif '"lo"' accept
gold g12-rule-never-ports add rule inet calisto out meta l4proto '{ tcp, udp }' th dport '{ 53, 853, 67, 68, 546, 547 }' accept
gold g13-rule-vmap add rule inet calisto out socket cgroupv2 level 2 vmap @apps_l2
mkdir "$cg2/golden" 2>/dev/null
gold g14-rule-fallback add rule inet calisto out socket cgroupv2 level 2 "\"${cg2#/sys/fs/cgroup/}/golden\"" jump app_1
gold g15-rule-dest4 add rule inet calisto app_1 ip daddr @r1_4 counter name r1 goto rej
gold g16-rule-dest6 add rule inet calisto app_1 ip6 daddr @r1_6 counter name r1 goto rej
gold g17-rule-all add rule inet calisto app_1 counter name r1 goto rej
gold g18-rule-rej-tcp add rule inet calisto rej meta l4proto tcp reject with tcp reset
gold g19-rule-rej-icmpx add rule inet calisto rej reject with icmpx admin-prohibited
gold g20-elem-vmap add element inet calisto apps_l2 "{ \"${cg2#/sys/fs/cgroup/}/golden\" : jump app_1 }"
gold g21-elem-addr4-timeout add element inet calisto r1_4 '{ 10.99.0.7 timeout 360s }'
gold g22-elem-addr6-timeout add element inet calisto r1_6 '{ 2001:db8::7 timeout 360s }'
gold g23-elem-addr4-interval add element inet calisto r3_4 '{ 10.99.1.0/24 }'
gold g24-elem-addr6-interval add element inet calisto r3_6 '{ 2001:db8:1::/48 }'
gold g25-del-elem-vmap delete element inet calisto apps_l2 "{ \"${cg2#/sys/fs/cgroup/}/golden\" }"
gold g26-list-counters list counters table inet calisto
gold g27-flush-chain flush chain inet calisto app_1
gold g28-delete-chain delete chain inet calisto app_1
gold g29-delete-table delete table inet calisto
rmdir "$cg2/golden" 2>/dev/null

# ---------------------------------------------------------------- fact 5
say ""
say "== fact 5: a resolved monitor message (host, read only, one query for example.org)"
python3 - "$out/fact5-monitor.json" <<'EOF' 2>&1 | tee -a "$report"
import json, socket, subprocess, sys, time
path = "/run/systemd/resolve/io.systemd.Resolve.Monitor"
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(path)
except OSError as e:
    print("  cannot connect to %s: %s" % (path, e))
    sys.exit(0)
s.sendall(b'{"method":"io.systemd.Resolve.Monitor.SubscribeQueryResults","more":true}\0')
time.sleep(0.3)
subprocess.run(["resolvectl", "query", "--cache=no", "example.org"], stdout=subprocess.DEVNULL,
               stderr=subprocess.DEVNULL, timeout=10)
s.settimeout(0.5)
buf, end = b"", time.monotonic() + 5
while time.monotonic() < end:
    try:
        chunk = s.recv(65536)
    except socket.timeout:
        continue
    if not chunk:
        break
    buf += chunk
    while b"\0" in buf:
        msg, buf = buf.split(b"\0", 1)
        try:
            value = json.loads(msg)
        except ValueError:
            continue
        params = value.get("parameters", {})
        if params.get("answer"):
            with open(sys.argv[1], "w") as f:
                json.dump(value, f, indent=1)
            keys = sorted({k for a in params["answer"] for k in a} | {k for a in params["answer"] for k in a.get("rr", {})})
            text = json.dumps(params["answer"])
            print("  first message with answers saved; keys seen: %s" % ", ".join(keys))
            print("  ttl present: %s" % ("yes" if '"ttl"' in text.lower() else "no"))
            sys.exit(0)
print("  no message with answers in 5 s")
EOF

fi
say ""
say "done; the namespace, the test cgroups and $work are removed on exit"
