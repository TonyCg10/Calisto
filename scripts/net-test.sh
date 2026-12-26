#!/bin/sh
# net-test.sh: the F7 test that needs root (network rules). Run: sudo scripts/net-test.sh (after
# scripts/install.sh --keep-target). Spec 2026-12-25-f7-network-block-design.md §11, items 1 to 10.
#
# Two network namespaces joined by a veth pair: calistonet-<pid> (10.98.0.1) holds a test calistod, started
# as the transient unit calistod-nettest with NetworkNamespacePath= and the real unit's hardening; calistopeer-
# <pid> (10.98.0.2 and 10.98.0.3) holds the listeners. The test calistod uses /run/calisto-nettest for its
# socket, kill switch and state, and a fake resolved monitor that answers blocked.calisto.test = 10.98.0.3.
# Its table inet calisto lives in calistonet-<pid> only: the host's ruleset is listed before and after and
# must not change. Fixtures run as root in the system scopes app-calistonettest-<pid>*.scope (desktop key
# desktop:calistonettest) and app-calistonetother-<pid>.scope, joined to calistonet-<pid> with nsenter.
#
# The client runs as root; polkit authorizes uid 0 for every action, so no password is asked. polkit must know the action
# org.calisto.network.modify: when the installed policy lacks it, the script puts dist/system's copy in place
# for the run and restores the old file at the end (the only write outside /run). It never touches the real
# calistod, /var/lib/calisto, the host's nftables or ufw. Prints PASS or FAIL per check; exits 1 on a FAIL.

set -u

[ "$(id -u)" -eq 0 ] || { echo "net-test: run as root (sudo scripts/net-test.sh)" >&2; exit 1; }

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin="$repo_root/dist/system/calistod"
[ -x "$bin" ] || { echo "net-test: $bin is missing; run scripts/install.sh --keep-target first" >&2; exit 1; }
for tool in python3 nft ip nsenter systemd-run systemd-analyze pkaction; do
    command -v "$tool" >/dev/null 2>&1 || { echo "net-test: needs $tool" >&2; exit 1; }
done

dir=/run/calisto-nettest
sock=$dir/calistod.sock
ns=calistonet-$$
peer=calistopeer-$$
unit=calistod-nettest
app=app-calistonettest-$$
other=app-calistonetother-$$
key=desktop:calistonettest
fails=0
holders=""
pids=""
policy_dest=/usr/share/polkit-1/actions/org.calisto.policy
policy_saved=""
policy_added=0

cleanup() {
    systemctl stop "$unit.service" >/dev/null 2>&1
    systemctl reset-failed "$unit.service" >/dev/null 2>&1
    for scope in $holders; do systemctl stop "$scope.scope" >/dev/null 2>&1; done
    for pid in $pids; do kill "$pid" 2>/dev/null; done
    ip netns del "$ns" 2>/dev/null
    ip netns del "$peer" 2>/dev/null
    # Left on the host only when moving it into a namespace failed.
    ip link del "cnt$$" 2>/dev/null
    if [ -n "$policy_saved" ]; then mv -f "$policy_saved" "$policy_dest"; elif [ "$policy_added" -eq 1 ]; then rm -f "$policy_dest"; fi
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1${2:+: $2}"; fails=$((fails + 1)); }
info() { echo "INFO  $1"; }

# The host's ruleset, without counters, before anything runs (item 8).
nft -s list ruleset > "/run/calisto-nettest-host-before.$$" 2>&1

if ! grep -q 'org.calisto.network.modify' "$policy_dest" 2>/dev/null; then
    if [ -e "$policy_dest" ]; then
        policy_saved=$(mktemp /usr/share/polkit-1/actions/.calisto-saved.XXXXXX) && cp -p "$policy_dest" "$policy_saved"
    else
        policy_added=1
    fi
    install -m 0644 -o root -g root "$repo_root/dist/system/org.calisto.policy" "$policy_dest" || exit 1
    echo "note: put dist/system/org.calisto.policy in $policy_dest for this run; the old state returns at the end"
    i=0
    while ! pkaction --action-id org.calisto.network.modify >/dev/null 2>&1 && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
fi

rm -rf "$dir"
mkdir -p "$dir/state" && chmod 0755 "$dir"
mv "/run/calisto-nettest-host-before.$$" "$dir/host-before.txt"
# The unit hides /home (ProtectHome=yes), so it runs a copy kept under /run.
install -m 0755 -o root -g root "$bin" "$dir/calistod" || exit 1

# client.py SOCKET REQUEST...: each REQUEST is a JSON request body, or KEEP, which sends net_keep with
# the change of the last net_result. calistod answers one line per connection, so each request opens its
# own. Prints one reply line per request.
cat > "$dir/client.py" <<'PY'
import json, socket, sys
change = None
for arg in sys.argv[2:]:
    body = {"type": "net_keep", "change": change} if arg == "KEEP" else json.loads(arg)
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(sys.argv[1])
    s.sendall((json.dumps({"version": 6, "request": body}) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            sys.exit("closed")
        buf += chunk
    s.close()
    line = buf.split(b"\n", 1)[0]
    print(line.decode(), flush=True)
    message = json.loads(line).get("message", {})
    if message.get("type") == "net_result" and message.get("change"):
        change = message["change"]
PY
# probe.py HOST PORT [udp]: one attempt; prints ok, refused, denied or timeout and the milliseconds it took.
cat > "$dir/probe.py" <<'PY'
import errno, socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
udp = len(sys.argv) > 3
start = time.monotonic()
ms = lambda: int((time.monotonic() - start) * 1000)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.settimeout(3)
    if udp:
        s.sendto(b"x", (host, port))
        s.recv(16)
    else:
        s.connect((host, port))
    print("ok", ms())
except ConnectionRefusedError:
    print("refused", ms())
except PermissionError:
    print("denied", ms())
except socket.timeout:
    print("timeout", ms())
except OSError as e:
    print("error", errno.errorcode.get(e.errno, e.errno), ms())
PY
# listen.py LOG ADDR:PORT[/udp]...: accepts TCP and echoes UDP; logs "tcp ADDR PORT" per connection.
cat > "$dir/listen.py" <<'PY'
import selectors, socket, sys
log = open(sys.argv[1], "a", buffering=1)
sel = selectors.DefaultSelector()
for spec in sys.argv[2:]:
    udp = spec.endswith("/udp")
    addr, port = spec.removesuffix("/udp").rsplit(":", 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, int(port)))
    if not udp:
        s.listen(64)
    sel.register(s, selectors.EVENT_READ, (udp, addr, port))
print("ready", file=log)
while True:
    for k, _ in sel.select():
        udp, addr, port = k.data
        if udp:
            data, sender = k.fileobj.recvfrom(64)
            k.fileobj.sendto(data, sender)
        else:
            c, _ = k.fileobj.accept()
            print("tcp", addr, port, file=log)
            c.close()
PY
# monitor.py SOCKET: a fake resolved monitor; after the subscription, every second it reports
# blocked.calisto.test with the address 10.98.0.3.
cat > "$dir/monitor.py" <<'PY'
import json, os, socket, sys, threading, time
frame = json.dumps({"parameters": {"state": "success",
    "question": [{"class": 1, "type": 1, "name": "blocked.calisto.test"}],
    "answer": [{"rr": {"key": {"class": 1, "type": 1, "name": "blocked.calisto.test"},
                       "address": [10, 98, 0, 3]}, "ifindex": 2}]},
    "continues": True}).encode() + b"\0"
def serve(c):
    try:
        while b"\0" not in c.recv(4096):
            pass
        while True:
            c.sendall(frame)
            time.sleep(1)
    except OSError:
        c.close()
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen(4)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY

python3 "$dir/monitor.py" "$dir/monitor.sock" &
pids="$pids $!"

# --- the namespaces -------------------------------------------------------------------------------------
ip netns add "$ns" && ip netns add "$peer" || { echo "net-test: cannot create the namespaces" >&2; exit 1; }
ip link add "cnt$$" type veth peer name "cnp$$" || exit 1
ip link set "cnt$$" netns "$ns" && ip link set "cnp$$" netns "$peer" || exit 1
ip -n "$ns" addr add 10.98.0.1/24 dev "cnt$$"
ip -n "$peer" addr add 10.98.0.2/24 dev "cnp$$"
ip -n "$peer" addr add 10.98.0.3/24 dev "cnp$$"
for n in "$ns" "$peer"; do ip -n "$n" link set lo up; done
ip -n "$ns" link set "cnt$$" up
ip -n "$peer" link set "cnp$$" up

nsenter --net="/run/netns/$peer" python3 "$dir/listen.py" "$dir/peer.log" \
    10.98.0.2:80 10.98.0.2:53 10.98.0.2:53/udp 10.98.0.3:80 &
pids="$pids $!"
nsenter --net="/run/netns/$ns" python3 "$dir/listen.py" "$dir/lo.log" 127.0.0.1:7070 &
pids="$pids $!"

# A copy of the host's tables (ufw's among them) inside the namespace, as the host has them (item 8).
python3 - "$dir/host-before.txt" > "$dir/copied.nft" <<'PY'
import sys
out, keep = [], True
for line in open(sys.argv[1]):
    if line.startswith("table "):
        keep = line.split()[1:3] != ["inet", "calisto"]
    if keep:
        out.append(line)
sys.stdout.write("".join(out))
PY
copied=0
# The namespace's iptables tables, without counters or the dump's date lines.
xt_list() {
    { nsenter --net="/run/netns/$ns" iptables-save; nsenter --net="/run/netns/$ns" ip6tables-save 2>/dev/null; } |
        grep -v '^#' | sed 's/\[[0-9]*:[0-9]*\]//'
}
if [ -s "$dir/copied.nft" ]; then
    if nsenter --net="/run/netns/$ns" nft -f "$dir/copied.nft" 2> "$dir/copied.err"; then
        copied=1
        nsenter --net="/run/netns/$ns" nft -s list ruleset > "$dir/ns-before.txt"
    elif command -v iptables-save >/dev/null 2>&1 && command -v iptables-restore >/dev/null 2>&1; then
        # ufw's tables hold xtables matches that nft cannot load: copy them the way ufw writes them.
        nsenter --net="/run/netns/$ns" nft flush ruleset
        if iptables-save | nsenter --net="/run/netns/$ns" iptables-restore 2> "$dir/copied.err" &&
            { ! command -v ip6tables-save >/dev/null 2>&1 ||
                ip6tables-save | nsenter --net="/run/netns/$ns" ip6tables-restore 2>> "$dir/copied.err"; }; then
            copied=2
            xt_list > "$dir/ns-before.txt"
        else
            info "the host's iptables tables do not load in the namespace; item 8 compares the host only: $(head -c 200 "$dir/copied.err")"
        fi
    else
        info "the host's tables do not load in the namespace; item 8 compares the host only: $(head -c 200 "$dir/copied.err")"
    fi
else
    info "the host has no nftables tables; item 8 compares the empty ruleset"
fi

i=0
while ! grep -q ready "$dir/peer.log" 2>/dev/null && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done

# --- helpers --------------------------------------------------------------------------------------------
start_unit() {
    systemd-run --unit="$unit" --collect --quiet \
        -p NetworkNamespacePath="/run/netns/$ns" \
        -p RuntimeDirectory=calisto-nettest -p RuntimeDirectoryPreserve=yes \
        -p "CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN" \
        -p "AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_NET_ADMIN" \
        -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
        -p PrivateDevices=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes -p ProtectClock=yes \
        -p ProtectHostname=yes -p LockPersonality=yes -p RestrictRealtime=yes -p RestrictSUIDSGID=yes \
        -p RestrictNamespaces=yes -p "RestrictAddressFamilies=AF_UNIX AF_NETLINK" -p SystemCallArchitectures=native \
        -p "SystemCallFilter=@system-service bpf perf_event_open" -p MemoryMax=96M -p TasksMax=128 \
        -p ProtectKernelTunables=yes -p MemoryDenyWriteExecute=yes -p UMask=0077 \
        -- "$dir/calistod" --socket "$sock" --disabled-file "$dir/disabled" --state-dir "$dir/state" \
        --resolved-socket "$dir/monitor.sock"
    i=0
    while [ ! -S "$sock" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
stop_unit() {
    systemctl stop "$unit.service" >/dev/null 2>&1
    systemctl reset-failed "$unit.service" >/dev/null 2>&1
    rm -f "$sock"
}
kill_unit() {
    main_pid=$(systemctl show -p MainPID --value "$unit.service")
    case "$main_pid" in ""|*[!0-9]*|0|1) return 1;; esac
    kill -9 "$main_pid"
}
ask() { python3 "$dir/client.py" "$sock" "$@" 2>&1; }
# all_programs ASK...: ASK prints a hello; waits up to 5 s for the areas to leave `starting`.
all_programs() {
    i=0
    until out=$("$@" 2>&1 | python3 "$repo_root/scripts/check-programs.py" 2>&1); do
        i=$((i + 1)); [ "$i" -lt 10 ] || { echo "$out"; return 1; }
        sleep 0.5
    done
    echo "$out"
}
# hold SCOPE: a long-lived system scope whose cgroup the probes join.
hold() {
    systemd-run --scope --quiet --unit="$1" sleep 900 >/dev/null 2>&1 &
    holders="$holders $1"
    i=0
    while [ -z "$(systemctl show -p ControlGroup --value "$1.scope" 2>/dev/null)" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
# in_scope SCOPE COMMAND...: COMMAND in SCOPE's cgroup and in calistonet-<pid>.
in_scope() {
    cg=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$1.scope"); shift
    sh -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' sh "$cg" nsenter --net="/run/netns/$ns" "$@"
}
probe() { scope=$1; shift; in_scope "$scope" python3 "$dir/probe.py" "$@" 2>&1; }
table() { nsenter --net="/run/netns/$ns" nft list table inet calisto 2>&1; }
# expect WHAT GOT WANT: PASS when GOT's first word is WANT.
expect() { case "$2" in "$3"*) pass "$1 ($2)";; *) fail "$1" "$2";; esac; }

hold "$app"
hold "$other"

echo "== calistod in the namespace"
start_unit
hello=$(ask '{"type":"hello"}')
case "$hello" in
    *'"mode":"enforce"'*) case "$hello" in
        *'"net_rules":{"state":"ready"}'*) pass "calistod is up and enforces";;
        *) fail "net_rules is not ready" "$(printf '%s' "$hello" | cut -c1-400)";; esac;;
    *) fail "hello" "$(printf '%s' "$hello" | cut -c1-400)";;
esac
# The rules work without the connection programs, so a program the kernel refuses must fail here by itself.
if out=$(all_programs ask '{"type":"hello"}'); then
    pass "every kernel program is attached on $(uname -r) ($out)"
else
    fail "kernel programs on $(uname -r)" "$out"
fi

echo "== item 1: a rule not kept rejects at once and ends after 60 s"
out=$(ask "{\"type\":\"net_rule_add\",\"app\":\"$key\",\"dest\":null}")
case "$out" in *'"net_result"'*'"rule":"n'*) pass "the rule is added, pending";; *) fail "net_rule_add" "$out";; esac
got=$(probe "$app" 10.98.0.2 80)
case "$got" in refused\ *) ms=${got#refused }; [ "$ms" -lt 500 ] && pass "rejected by a reset ($ms ms)" || fail "rejected, but slowly" "$got";; *) fail "not rejected" "$got";; esac
expect "another application connects" "$(probe "$other" 10.98.0.2 80)" ok
info "waiting 62 s for the window to end"
sleep 62
expect "the fixture connects again after the window" "$(probe "$app" 10.98.0.2 80)" ok
out=$(ask '{"type":"get","area":"net_rules"}')
case "$out" in *'"state":"pending"'*|*'"key":"pending"'*) fail "the rule is still pending" "$(printf '%s' "$out" | cut -c1-300)";; *'"snapshot"'*) pass "no pending rule left";; *) fail "get net_rules" "$out";; esac

echo "== item 2: a kept rule; DNS and loopback still pass"
out=$(ask "{\"type\":\"net_rule_add\",\"app\":\"$key\",\"dest\":{\"addr\":\"10.98.0.2\"}}" KEEP)
case "$out" in *'"net_result"'*'"rule":"n'*'"net_result"'*) pass "the address rule is added and kept";; *) fail "add and keep" "$out";; esac
expect "the fixture is rejected" "$(probe "$app" 10.98.0.2 80)" refused
expect "another application connects" "$(probe "$other" 10.98.0.2 80)" ok
expect "the fixture reaches another address" "$(probe "$app" 10.98.0.3 80)" ok
expect "DNS over TCP passes" "$(probe "$app" 10.98.0.2 53)" ok
expect "DNS over UDP passes" "$(probe "$app" 10.98.0.2 53 udp)" ok
expect "loopback passes" "$(probe "$app" 127.0.0.1 7070)" ok
nsenter --net="/run/netns/$ns" nft list chain inet calisto out > "$dir/out-chain.txt" 2>&1
grep -q 'policy accept' "$dir/out-chain.txt" && pass "the base chain keeps policy accept" || fail "base chain policy" "$(head -c 300 "$dir/out-chain.txt")"

echo "== item 3: a name rule fed by the monitor"
out=$(ask "{\"type\":\"net_rule_add\",\"app\":\"$key\",\"dest\":{\"name\":\"blocked.calisto.test\",\"subdomains\":false}}" KEEP)
case "$out" in *'"rule":"n'*'"net_result"'*) pass "the name rule is added and kept";; *) fail "add name rule" "$out";; esac
sleep 2
table | grep -q '10\.98\.0\.3' && pass "the rule's address set holds 10.98.0.3" || fail "10.98.0.3 is not in the table" "$(table | head -c 400)"
expect "the fixture is rejected by name" "$(probe "$app" 10.98.0.3 80)" refused
# The monitor answers every second: each answer must restart the element's hour, not leave it to run out.
sleep 5
left=$(nsenter --net="/run/netns/$ns" nft -j list table inet calisto 2>/dev/null | python3 -c '
import json, sys
best = -1
for obj in json.load(sys.stdin).get("nftables", []):
    for elem in (obj.get("set") or {}).get("elem") or []:
        e = elem.get("elem") if isinstance(elem, dict) else None
        if e and e.get("val") == "10.98.0.3":
            best = max(best, int(e.get("expires", -1)))
print(best)' 2>/dev/null)
case "$left" in
    ''|-1) fail "no expiry read for 10.98.0.3" "$left";;
    *) [ "$left" -ge 3595 ] && pass "an answer restarts the element's hour (${left} s left)" ||
        fail "the element's hour is not restarted by answers" "${left} s left after 7 s of answers";;
esac
info "resolved's real monitor feeding a name rule is not covered here (spec §11)"

echo "== item 5: the table belongs to calistod"
if nsenter --net="/run/netns/$ns" nft delete table inet calisto 2> "$dir/delete.err"; then
    fail "nft delete table inet calisto succeeded while calistod runs"
else
    pass "nft delete table is refused ($(head -c 120 "$dir/delete.err" | tr '\n' ' '))"
fi

echo "== item 7: refusals"
out=$(ask '{"type":"net_rule_add","app":"unit:system:systemd-resolved.service","dest":null}')
case "$out" in *'"reason":"protected"'*) pass "a protected unit is refused";; *) fail "protected unit" "$out";; esac
out=$(ask '{"type":"net_rule_add","app":"unit:system:iwd.service","dest":null}')
case "$out" in *'"reason":"protected"'*) pass "a network-protected unit is refused";; *) fail "network-protected unit" "$out";; esac
out=$(ask '{"type":"net_rule_add","app":"exe:/usr/bin/curl","dest":null}')
case "$out" in *'"reason":"unblockable_kind"'*) pass "an exe identity is refused";; *) fail "exe identity" "$out";; esac
out=$(in_scope "$app" python3 "$dir/client.py" "$sock" "{\"type\":\"net_rule_add\",\"app\":\"$key\",\"dest\":null}" 2>&1)
case "$out" in *'"reason":"self"'*) pass "the requester's own scope is refused";; *) fail "requester's scope" "$out";; esac

echo "== item 9: the leak window of a new scope"
leaks=0
for n in 1 2 3 4 5 6 7 8 9 10; do
    got=$(systemd-run --scope --quiet --unit="$app$n" -- nsenter --net="/run/netns/$ns" \
        python3 "$dir/probe.py" 10.98.0.2 80 2>&1)
    case "$got" in ok\ *) leaks=$((leaks + 1));; esac
done
info "connections that passed from 10 new scopes of a blocked application: $leaks (copy into the evidence)"
[ "$leaks" -lt 10 ] && pass "new scopes join the rule (leaks recorded: $leaks of 10)" || fail "every new scope leaked: none joined the rule in time"

echo "== item 4: kill -9 removes the table"
if kill_unit; then
    i=0
    while table >/dev/null 2>&1 && [ "$i" -lt 10 ]; do sleep 0.1; i=$((i + 1)); done
    if table >/dev/null 2>&1; then fail "the table is still there 1 s after kill -9"; else pass "the table is gone within $((i * 100)) ms"; fi
    expect "the fixture connects" "$(probe "$app" 10.98.0.2 80)" ok
else
    fail "no main pid for $unit.service"
fi
stop_unit

echo "== item 6: restart, then three failed starts"
start_unit
out=$(ask '{"type":"get","area":"net_rules"}')
case "$out" in
    *'"key":"pending"'*) fail "a window opened at start" "$(printf '%s' "$out" | cut -c1-300)";;
    *'"state":"kept"'*'"state":"kept"'*) pass "both kept rules return without a window";;
    *) fail "kept rules after restart" "$(printf '%s' "$out" | cut -c1-300)";;
esac
expect "the fixture is rejected at once after restart" "$(probe "$app" 10.98.0.2 80)" refused
paused=0
for n in 1 2 3; do
    kill_unit; sleep 0.5; stop_unit
    start_unit
    case "$(ask '{"type":"hello"}')" in *'"detail":"paused"'*) paused=$n; break;; esac
done
if [ "$paused" -gt 0 ]; then
    pass "enforcement is paused after $paused fast failure(s) in a row"
    table >/dev/null 2>&1 && fail "the table exists while paused" || pass "no table while paused"
    expect "the fixture connects while paused" "$(probe "$app" 10.98.0.2 80)" ok
    out=$(ask '{"type":"net_resume"}')
    case "$out" in *'"net_result"'*) pass "net_resume answers";; *) fail "net_resume" "$out";; esac
    expect "after resume the fixture is rejected" "$(probe "$app" 10.98.0.2 80)" refused
else
    fail "three failed starts did not pause enforcement"
fi

echo "== item 10: systemd-analyze security (copy into the evidence)"
systemd-analyze security "$unit.service" --no-pager 2>&1 | tail -n 12
systemd-analyze security --offline=true "$repo_root/dist/system/calistod.service" --no-pager 2>&1 | tail -n 4
journalctl -u "$unit.service" --no-pager --since "-10min" 2>&1 | grep -i -E 'seccomp|SIGSYS|status=31' | head -5 > "$dir/filter.txt"
[ -s "$dir/filter.txt" ] && fail "the journal names the filter or netlink" "$(cat "$dir/filter.txt")" || pass "the netlink calls pass the unit's system-call filter"
stop_unit

echo "== item 8: nothing else changed"
nft -s list ruleset > "$dir/host-after.txt" 2>&1
if cmp -s "$dir/host-before.txt" "$dir/host-after.txt"; then pass "the host's ruleset is unchanged"; else
    fail "the host's ruleset changed" "$(diff "$dir/host-before.txt" "$dir/host-after.txt" | head -n 20)"
fi
if [ "$copied" -ne 0 ]; then
    if [ "$copied" -eq 1 ]; then nsenter --net="/run/netns/$ns" nft -s list ruleset > "$dir/ns-after.txt"; else xt_list > "$dir/ns-after.txt"; fi
    if cmp -s "$dir/ns-before.txt" "$dir/ns-after.txt"; then pass "the copied tables in the namespace are unchanged"; else
        fail "the copied tables changed" "$(diff "$dir/ns-before.txt" "$dir/ns-after.txt" | head -n 20)"
    fi
fi
info "peer connections logged: $(grep -c '^tcp' "$dir/peer.log")"

echo
if [ "$fails" -eq 0 ]; then echo "ALL PASS"; else
    echo "$fails check(s) FAILED. What calistod logged:"
    journalctl -u "$unit.service" --no-pager -n 40 --since "-10min" 2>&1 | cut -c1-300
    exit 1
fi
