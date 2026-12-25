#!/bin/sh
set -eu

# uninstall-system.sh: stop and disable calistod and remove the three files install-system.sh put in place.
# Run as root: sudo scripts/uninstall-system.sh

[ "$(id -u)" -eq 0 ] || {
    echo "uninstall-system: run as root (sudo scripts/uninstall-system.sh)" >&2
    exit 1
}

systemctl disable --now calistod.service 2>/dev/null || true
rm -f -- /usr/local/lib/calisto/calistod \
    /etc/systemd/system/calistod.service \
    /usr/share/polkit-1/actions/org.calisto.policy
rmdir /usr/local/lib/calisto 2>/dev/null || true
systemctl daemon-reload
echo ">> calistod removed" >&2
