#!/bin/bash
#
# Systemd application ladder (`make check-apps-systemd`,
# `make check-apps-systemd-arm`): boots a GPT ext4 Debian trixie systemd disk
# image with unmodified nginx, redis-server, ssh, postgresql, GNU autotools
# build, and CPython stdlib tests on reference Linux and hk in parallel, and
# runs e2fsck -fn on the ext4 root partition after clean poweroff.
#
# Usage: tools/debian/apps-systemd.sh <x86_64|aarch64> [suite...]
# Env:   DEBIAN_MEM      Guest RAM (default: 2048M)
#        TIMEOUT         QEMU timeout in seconds (default: 900 on x86_64, 1800 on aarch64)
#        ONLY_KERNEL     Set to 'hk' or 'linux' to run a single lane (diagnosis only)

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
ARCH=${1:-x86_64}
shift || true

case "$ARCH" in
    x86_64|amd64)   ARCH=x86_64;  DEFAULT_TIMEOUT=900 ;;
    aarch64|arm64)  ARCH=aarch64; DEFAULT_TIMEOUT=1800 ;;
    *) echo "apps-systemd: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

# Build/verify the cached GPT disk image once before launching both lanes.
"$TOP/tools/debian/apps-systemd-disk.sh" "$ARCH"

export DEBIAN_APPS="$*"
export DEBIAN_MEM=${DEBIAN_MEM:-2048M}
export TIMEOUT=${TIMEOUT:-$DEFAULT_TIMEOUT}
mkdir -p "$TOP/target/debian"

LANES="linux hk"
if [ -n "${ONLY_KERNEL:-}" ]; then
    LANES="$ONLY_KERNEL"
fi

for k in $LANES; do
    rm -f "$TOP/target/debian/serial-$k-$ARCH-apps-systemd.log"
done

declare -A pid
cleanup_lanes() {
    for p in "${pid[@]:-}"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    for p in "${pid[@]:-}"; do
        [ -n "$p" ] && wait "$p" 2>/dev/null || true
    done
}
trap 'cleanup_lanes; exit 130' INT TERM

for k in $LANES; do
    "$TOP/tools/debian/boot.sh" --kernel "$k" --arch "$ARCH" \
        --mode apps-systemd --fsck-after \
        > "$TOP/target/debian/apps-systemd-$k-$ARCH.out" 2>&1 &
    pid[$k]=$!
done

rc=0
for k in $LANES; do
    out="$TOP/target/debian/apps-systemd-$k-$ARCH.out"
    wait "${pid[$k]}" || { rc=1; echo "== $k: boot/fsck failed ($out)"; tail -n 15 "$out"; }
    log="$TOP/target/debian/serial-$k-$ARCH-apps-systemd.log"
    echo "== $k ($log)"
    [ -f "$log" ] || { rc=1; echo "no log"; continue; }
    tr -d '\r' < "$log" | grep -aE 'hk-apps-systemd-test\[[0-9]+\]: (SD_STATE=|APP |    |APPS_SYSTEMD DONE:)|KERNEL PANIC|Busy inodes|MIGHT_ALLOC:FAIL|LOCKDEP:FAIL' || true
    if ! grep -aq 'APPS_SYSTEMD DONE: OK' "$log" || grep -aqE 'KERNEL PANIC|Busy inodes|MIGHT_ALLOC:FAIL|LOCKDEP:FAIL' "$log"; then
        rc=1
    fi
done

if [ $rc = 0 ]; then
    echo "Systemd application ladder ($ARCH) PASSED"
else
    echo "Systemd application ladder ($ARCH) FAILED"
fi
exit $rc
