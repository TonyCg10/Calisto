#!/bin/sh
set -eu

# install-system.sh: copy calistod, its unit and its polkit policy from dist/system/ into the system.
#
# Run as root: sudo scripts/install-system.sh. It copies and runs `systemctl daemon-reload`; it never
# enables, starts or restarts the unit. To run the service afterwards: sudo systemctl enable --now calistod

[ "$(id -u)" -eq 0 ] || {
    echo "install-system: run as root (sudo scripts/install-system.sh)" >&2
    exit 1
}

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dist="$repo_root/dist/system"
for file in calistod calistod.service org.calisto.policy; do
    [ -f "$dist/$file" ] || {
        echo "install-system: $dist/$file is missing; run scripts/install.sh --keep-target first" >&2
        exit 1
    }
done

install_file() {
    # install_file MODE SOURCE DESTINATION
    directory=$(dirname -- "$3")
    mkdir -p -- "$directory"
    temporary=$(mktemp "$directory/.calisto.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT HUP INT TERM
    install -m "$1" -o root -g root "$2" "$temporary"
    mv -f -- "$temporary" "$3"
    trap - EXIT HUP INT TERM
    cmp -s -- "$2" "$3" || {
        echo "install-system: $3 does not match $2" >&2
        exit 1
    }
    echo ">> installed $3" >&2
}

install_file 0755 "$dist/calistod" /usr/local/lib/calisto/calistod
install_file 0644 "$dist/calistod.service" /etc/systemd/system/calistod.service
install_file 0644 "$dist/org.calisto.policy" /usr/share/polkit-1/actions/org.calisto.policy
systemctl daemon-reload
echo "Nothing was enabled, started or restarted. To run the service: sudo systemctl enable --now calistod" >&2
echo "If calistod already runs, load the new version with: sudo systemctl restart calistod" >&2
