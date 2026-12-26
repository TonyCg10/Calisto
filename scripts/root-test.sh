#!/bin/sh
# root-test.sh: the F4 test that needs root. Run: sudo scripts/root-test.sh (after scripts/install.sh --keep-target).
#
# Starts dist/system/calistod as the transient unit calistod-test, under the real unit's hardening, with its
# socket and kill switch under /run/calisto-test. It never touches /run/calisto, /etc or /usr, and removes
# everything it made. Prints PASS or FAIL per step; exits 1 if any step failed.
#
# polkit must know the action org.calisto.read. When the policy file is not installed the script copies it to
# /usr/share/polkit-1/actions for the length of the run and removes it again (the only write outside /run).
#
# Step 1 sends one TCP connection to this machine's own LAN address (port 9) and one to a resolved name
# (port 9): the name is the machine's own hostname when resolved gives it a non-loopback address, otherwise
# example.com, which the script prints first. Both connections only send a SYN; nothing is transferred.
# They run in the scope app-calistoroottest-<pid>.scope, so calistod must name them by the cgroup
# (desktop:calistoroottest); a root reader of resolved's monitor records whether resolved reported the name.
#
# The real calistod.service may run during the test: the program counts leave out the program ids that
# were loaded before the test started.

set -u

[ "$(id -u)" -eq 0 ] || { echo "root-test: run as root (sudo scripts/root-test.sh)" >&2; exit 1; }
[ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] || { echo "root-test: run it with sudo from the session to test" >&2; exit 1; }

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin="$repo_root/dist/system/calistod"
[ -x "$bin" ] || { echo "root-test: $bin is missing; run scripts/install.sh --keep-target first" >&2; exit 1; }
for tool in python3 bpftool resolvectl systemd-run setpriv getent ip; do
    command -v "$tool" >/dev/null 2>&1 || { echo "root-test: needs $tool" >&2; exit 1; }
done

user_id=$(id -u "$SUDO_USER")
dir=/run/calisto-test
sock=$dir/calistod.sock
fails=0
policy_added=0
policy_dest=/usr/share/polkit-1/actions/org.calisto.policy
units=""
fixture=app-calistoroottest-$$
fixture_key=desktop:calistoroottest
watch_pid=""

as_user() {
    # setpriv, not runuser: runuser opens a PAM session of its own, which polkit does not count as active.
    setpriv --reuid="$user_id" --regid="$(id -g "$SUDO_USER")" --init-groups -- \
        env XDG_RUNTIME_DIR="/run/user/$user_id" HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$user_id/bus" "$@"
}

cleanup() {
    for unit in $units; do systemctl stop "$unit" >/dev/null 2>&1; systemctl reset-failed "$unit" >/dev/null 2>&1; done
    as_user systemctl --user stop "$fixture.scope" >/dev/null 2>&1
    [ -z "$watch_pid" ] || kill "$watch_pid" 2>/dev/null
    [ "$policy_added" -eq 0 ] || rm -f "$policy_dest"
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

if [ ! -e "$policy_dest" ]; then
    install -m 0644 -o root -g root "$repo_root/dist/system/org.calisto.policy" "$policy_dest" || exit 1
    policy_added=1
    echo "note: installed $policy_dest for this run; it is removed at the end"
    i=0
    while ! pkaction --action-id org.calisto.read >/dev/null 2>&1 && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
fi

pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1${2:+: $2}"; fails=$((fails + 1)); }

mkdir -p "$dir" && chmod 0755 "$dir"
# The unit hides /home (ProtectHome=yes), so it runs a copy kept under /run.
install -m 0755 -o root -g root "$bin" "$dir/calistod" || exit 1
bin="$dir/calistod"
cat > "$dir/ask.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(12)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
data = b""
while not data.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.decode())
PY
chmod 0755 "$dir/ask.py"
# For SECONDS, prints each question name resolved's monitor reports and how many addresses its answer held.
cat > "$dir/watch.py" <<'PY'
import json, socket, sys, time
end = time.monotonic() + float(sys.argv[1])
s = socket.socket(socket.AF_UNIX)
s.settimeout(1)
s.connect("/run/systemd/resolve/io.systemd.Resolve.Monitor")
s.sendall(b'{"method":"io.systemd.Resolve.Monitor.SubscribeQueryResults","more":true}\0')
print("ready", flush=True)
pending = b""
while time.monotonic() < end:
    try:
        chunk = s.recv(65536)
    except socket.timeout:
        continue
    if not chunk:
        break
    pending += chunk
    *frames, pending = pending.split(b"\0")
    for frame in frames:
        try:
            params = json.loads(frame).get("parameters", {})
        except ValueError:
            continue
        for question in params.get("question") or []:
            addresses = sum("address" in a.get("rr", {}) for a in params.get("answer") or [])
            print(question.get("name"), addresses, flush=True)
PY

HELLO='{"version":6,"request":{"type":"hello"}}'
GET_DEST='{"version":6,"request":{"type":"get","area":"destinations"}}'

# start_unit NAME SOCKET [extra systemd-run properties...]: the real unit's hardening as properties.
start_unit() {
    # sh has no locals: a variable set here is global, so it must not reuse a name the steps use (name).
    unit_name=$1; socket_path=$2; shift 2
    units="$units $unit_name.service"
    systemd-run --unit="$unit_name" --collect --quiet \
        -p RuntimeDirectory=calisto-test -p RuntimeDirectoryPreserve=yes \
        -p CapabilityBoundingSet="CAP_BPF CAP_PERFMON" -p AmbientCapabilities="CAP_BPF CAP_PERFMON" \
        -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes \
        -p PrivateDevices=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes -p ProtectClock=yes \
        -p ProtectHostname=yes -p LockPersonality=yes -p RestrictRealtime=yes -p RestrictSUIDSGID=yes \
        -p RestrictNamespaces=yes -p RestrictAddressFamilies=AF_UNIX -p SystemCallArchitectures=native \
        -p "SystemCallFilter=@system-service bpf perf_event_open" -p MemoryMax=96M -p TasksMax=128 -p ProtectKernelTunables=yes -p MemoryDenyWriteExecute=yes -p UMask=0077 \
        "$@" -- "$bin" --socket "$socket_path" --disabled-file "$dir/disabled" \
        --state-dir "$dir/state"
    i=0
    while [ ! -S "$socket_path" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}

# all_programs ASK...: ASK prints a hello; waits up to 5 s for the areas to leave `starting`.
all_programs() {
    i=0
    until out=$("$@" 2>&1 | python3 "$repo_root/scripts/check-programs.py" 2>&1); do
        i=$((i + 1)); [ "$i" -lt 10 ] || { echo "$out"; return 1; }
        sleep 0.5
    done
    echo "$out"
}

stop_unit() {
    systemctl stop "$1.service" >/dev/null 2>&1
    systemctl reset-failed "$1.service" >/dev/null 2>&1
    rm -f "$2"
}

# Ids of the loaded programs that carry calistod's names (bpftool may cut a name at 15 bytes).
calisto_prog_ids() {
    bpftool -j prog list 2>/dev/null | python3 -c '
import json, sys
names = ("on_tcp_connect", "on_udp_sendmsg", "on_udpv6_sendms", "on_cgroup_mkdi", "exe_by_task", "socks_by_task")
try:
    progs = json.load(sys.stdin)
except ValueError:
    sys.exit("root-test: bpftool -j prog list gave no JSON; the program counts read 0")
for prog in progs:
    if str(prog.get("name", "")).startswith(names):
        print(prog["id"])'
}
# Programs of calistod's names that were not loaded before the test: those of the test units only.
programs_attached() { calisto_prog_ids | grep -c -v -x -F -f "$dir/progs-before"; }
calisto_prog_ids > "$dir/progs-before"
already=$(wc -l < "$dir/progs-before")
[ "$already" -eq 0 ] || echo "note: $already calistod programs were loaded before the test (calistod.service); the counts leave them out"

lan=$(ip -4 -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
[ -n "$lan" ] || { echo "root-test: no LAN address found" >&2; exit 1; }
name=$(hostname)
resolved_to=$(resolvectl query --legend=no -4 "$name" 2>/dev/null | awk '{print $2; exit}')
case "$resolved_to" in
    ""|127.*) name=example.com
        echo "note: the hostname resolves to loopback; step 1 uses the outside name $name (one SYN to port 9)";;
esac

echo "== step 1: scope identity, name and port"
start_unit calistod-test "$sock"
sleep 1
hello=$(as_user python3 "$dir/ask.py" "$sock" "$HELLO" 2>&1)
case "$hello" in
    *'"service":"calistod"'*'"destinations":{"state":"ready"'*) pass "calistod is up and destinations is ready";;
    *) fail "hello" "$hello";;
esac
if out=$(all_programs as_user python3 "$dir/ask.py" "$sock" "$HELLO"); then pass "every kernel program is attached on $(uname -r) ($out)"; else
    fail "kernel programs on $(uname -r)" "$out"
fi
python3 "$dir/watch.py" 9 > "$dir/monitor.txt" 2>&1 &
watch_pid=$!
i=0
while ! grep -q '^ready$' "$dir/monitor.txt" && [ "$i" -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
# The scope stays 2 s after the connections, so the cgroup walk (at most once a second) still finds it.
as_user systemd-run --user --scope --quiet --unit="$fixture" \
    bash -c "(exec 3<>/dev/tcp/$lan/9) 2>/dev/null; timeout 3 bash -c \"exec 3<>/dev/tcp/$name/9\" 2>/dev/null; sleep 2" >/dev/null 2>&1
sleep 1
dest=$(as_user python3 "$dir/ask.py" "$sock" "$GET_DEST" 2>&1)
wait "$watch_pid" 2>/dev/null
watch_pid=""
printf '%s' "$dest" > "$dir/dest.json"
check_dest() {
    python3 -c '
import json, sys
which, name, lan, key, monitor = sys.argv[1:6]
try:
    items = json.load(open(sys.argv[6]))["message"]["items"]
except (ValueError, KeyError, TypeError):
    print("calistod gave no destinations snapshot")
    sys.exit(3)
by_lan = [i for i in items if lan in i.get("addresses", []) and i.get("port") == 9]
by_name = [i for i in items if i.get("name") == name and i.get("port") == 9]
if which == "lan":
    print("fixture items (LAN address, port 9):", [i["app"] for i in by_lan])
    sys.exit(0 if any(i["app"] == key for i in by_lan) else 1)
reported = [line.split() for line in open(monitor) if line.split(" ")[0].rstrip(".") == name]
print("items with a name:", len([i for i in items if i.get("name")]), "of", len(items))
print("items named", name + ", port 9:", [i["app"] for i in by_name])
print("resolved monitor results for", name + ":", [" ".join(r) for r in reported] or "none")
if any(i["app"] == key for i in by_name):
    sys.exit(0)
sys.exit(1 if any(r[-1] != "0" for r in reported) else 2)' "$1" "$name" "$lan" "$fixture_key" "$dir/monitor.txt" "$dir/dest.json"
}
if check_dest lan; then
    pass "the fixture's LAN connection is named by its scope ($fixture_key)"
else
    fail "no LAN item on port 9 for $fixture_key" "$(cut -c1-400 "$dir/dest.json")"
fi
check_dest name
case $? in
    0) pass "the fixture's connection to $name carries the name resolved gave";;
    1) fail "resolved reported $name with addresses, but no $fixture_key item carries that name" "$(cut -c1-400 "$dir/dest.json")";;
    3) fail "get destinations failed" "$(cut -c1-400 "$dir/dest.json")";;
    *) fail "resolved's monitor reported no answer for $name, so no item can carry it" "$(head -c 400 "$dir/monitor.txt")";;
esac

echo "== step 2: kill -9 leaves no program, traffic keeps flowing"
units="$units calisto-test-http.service"
systemd-run --unit=calisto-test-http --collect --quiet -p User="$SUDO_USER" -p WorkingDirectory=/var/empty \
    python3 -m http.server 8099 --bind "$lan"
sleep 1
before=$(programs_attached)
[ "$before" -ge 6 ] && pass "programs attached while running ($before)" || fail "programs attached while running (6 expected)" "$before"
main_pid=$(systemctl show -p MainPID --value calistod-test.service)
case "$main_pid" in
    ""|*[!0-9]*|0|1) fail "no main pid for calistod-test.service (got '$main_pid'); skipping the kill" ;;
    *) kill -9 "$main_pid" ;;
esac
sleep 2
after=$(programs_attached)
[ "$after" -eq 0 ] && pass "no calistod program after kill -9" || fail "programs left after kill -9" "$after"
if curl -s -o /dev/null --max-time 5 "http://$lan:8099/"; then pass "the fixture still answers"; else fail "the fixture does not answer"; fi
stop_unit calisto-test-http "$dir/none"
stop_unit calistod-test "$sock"

echo "== step 3: the kill switch attaches nothing"
touch "$dir/disabled"
start_unit calistod-test-off "$dir/off.sock"
hello=$(as_user python3 "$dir/ask.py" "$dir/off.sock" "$HELLO" 2>&1)
case "$hello" in *'"mode":"disabled"'*) pass "hello says disabled";; *) fail "hello" "$hello";; esac
[ "$(programs_attached)" -eq 0 ] && pass "nothing attached" || fail "programs attached under the kill switch"
stop_unit calistod-test-off "$dir/off.sock"
rm -f "$dir/disabled"

echo "== step 4: a process outside a session is refused"
start_unit calistod-test "$sock"
out=$(systemd-run --system --pipe --wait --collect --quiet -p User=nobody python3 "$dir/ask.py" "$sock" "$HELLO" 2>&1)
case "$out" in *'"code":"unauthorized"'*) pass "unauthorized";; *) fail "expected unauthorized" "$out";; esac
out=$(as_user python3 "$dir/ask.py" "$sock" "$HELLO" 2>&1)
case "$out" in *'"service":"calistod"'*) pass "the session user is served";; *) fail "session user not served" "$out";; esac

echo "== step 5: systemd-analyze security (copy into the evidence)"
systemd-analyze security calistod-test.service --no-pager 2>&1 | tail -n 12
systemd-analyze security --offline=true "$repo_root/dist/system/calistod.service" --no-pager 2>&1 | tail -n 4
stop_unit calistod-test "$sock"

for extra in ProtectKernelTunables=yes MemoryDenyWriteExecute=yes; do
    echo "== extra: with $extra"
    start_unit calistod-test "$sock" -p "$extra"
    if out=$(all_programs as_user python3 "$dir/ask.py" "$sock" "$HELLO"); then pass "$extra: every program loads, keep it in the unit"; else
        fail "$extra: a program does not load, leave it out of the unit" "$out"
    fi
    stop_unit calistod-test "$sock"
done

echo
if [ "$fails" -eq 0 ]; then echo "ALL PASS"; else
    echo "$fails step(s) FAILED. What calistod logged:"
    journalctl -u calistod-test.service -u calistod-test-off.service --no-pager -n 40 --since "-5min" 2>&1 | cut -c1-300
    exit 1
fi
