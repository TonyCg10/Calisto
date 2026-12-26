#!/bin/sh
set -eu

# install.sh: build Calisto in release, install it, then drop the build tree.
#
# Installs calisto, calisto-session, calisto-makepkg, calisto-run and calisto-appimage-read into $CALISTO_PREFIX/bin (default
# ~/.local) and the user unit into $XDG_CONFIG_HOME/systemd/user. Each binary
# goes through a temporary file and a rename, so a running service keeps its
# open binary until it restarts. This script never enables, starts or restarts
# anything and never edits paru.conf; it prints the commands that do.
#
# The root service is built separately: the kernel programs (clang, libbpf headers) go into
# dist/system/ together with its unit and polkit policy; `sudo scripts/install-system.sh` copies them.
# Without clang the user part still installs and calistod is skipped.
#
# target/ is removed once the installed bytes match the build. Pass
# --keep-target to leave it.

usage() {
    echo "usage: scripts/install.sh [--keep-target]" >&2
    exit 2
}

keep_target=0
case $# in
    0) ;;
    1) [ "$1" = --keep-target ] || usage; keep_target=1 ;;
    *) usage ;;
esac

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
prefix=${CALISTO_PREFIX:-$HOME/.local}
unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user

(cd "$repo_root" && cargo build --release --locked --workspace)

install_file() {
    # install_file MODE SOURCE DESTINATION
    directory=$(dirname -- "$3")
    mkdir -p -- "$directory"
    temporary=$(mktemp "$directory/.calisto.XXXXXX")
    trap 'rm -f -- "$temporary"' EXIT HUP INT TERM
    install -m "$1" "$2" "$temporary"
    mv -f -- "$temporary" "$3"
    trap - EXIT HUP INT TERM
    cmp -s -- "$2" "$3" || {
        echo "install: $3 does not match $2" >&2
        exit 1
    }
    echo ">> installed $3" >&2
}

for name in calisto calisto-session calisto-makepkg calisto-run calisto-appimage-read; do
    install_file 0755 "$repo_root/target/release/$name" "$prefix/bin/$name"
done
install_file 0644 "$repo_root/contrib/systemd/calisto-session.service" \
    "$unit_dir/calisto-session.service"

system_ready=0
if "$repo_root/scripts/build-bpf.sh"; then
    (cd "$repo_root" && CALISTO_BPF_OBJECT="$repo_root/target/bpf/calisto.bpf.o" \
        cargo build --release --locked -p calistod --features embed)
    dist="$repo_root/dist/system"
    mkdir -p -- "$dist"
    install -m 0755 "$repo_root/target/release/calistod" "$dist/calistod"
    install -m 0644 "$repo_root/contrib/systemd/calistod.service" "$dist/calistod.service"
    install -m 0644 "$repo_root/contrib/polkit/org.calisto.policy" "$dist/org.calisto.policy"
    echo ">> built calistod into $dist" >&2
    system_ready=1
else
    echo ">> calistod skipped: the kernel programs did not build (see above)" >&2
fi

if [ "$keep_target" -eq 0 ]; then
    (cd "$repo_root" && cargo clean --quiet)
    echo ">> removed target/; the next build regenerates it" >&2
fi

if [ "$system_ready" -eq 1 ]; then
    echo "To install the root service (copies files, enables nothing):" >&2
    echo "  sudo scripts/install-system.sh" >&2
fi

cat >&2 <<MSG
Nothing was enabled or started. To run the service:
  systemctl --user daemon-reload
  systemctl --user enable --now calisto-session
Nothing was added to paru.conf. To route AUR builds through Calisto:
  calisto aur setup           (prints the lines)
  calisto aur setup --write   (adds them)
MSG
