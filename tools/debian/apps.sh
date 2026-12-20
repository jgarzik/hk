#!/bin/bash
#
# Application ladder (`make check-apps`, `check-apps-arm`): unmodified
# Debian programs (tools/debian/apps-root.sh) run tools/debian/apps-test.sh
# on reference Linux and on hk, at once. Linux must pass too: a failure
# there is the test's.
#
# Usage: tools/debian/apps.sh <x86_64|aarch64> [app...]

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
ARCH=$1
shift
DEBIAN_BASE_CPIO=$("$TOP/tools/debian/apps-root.sh" "$ARCH")
export DEBIAN_BASE_CPIO DEBIAN_APPS="$*"
# The image is unpacked into RAM, twice over while it is read
export DEBIAN_MEM=${DEBIAN_MEM:-3G} TIMEOUT=${TIMEOUT:-600}
mkdir -p "$TOP/target/debian"

# A lane that fails before it boots must not be judged by an older log
rm -f "$TOP/target/debian/serial-"{linux,hk}"-$ARCH-apps.log"
declare -A pid
for k in linux hk; do
    "$TOP/tools/debian/boot.sh" --kernel "$k" --arch "$ARCH" --mode apps \
        > "$TOP/target/debian/apps-$k-$ARCH.out" 2>&1 &
    pid[$k]=$!
done

rc=0
for k in linux hk; do
    out="$TOP/target/debian/apps-$k-$ARCH.out"
    wait "${pid[$k]}" || { rc=1; echo "== $k: failed ($out)"; tail -n 5 "$out"; }
    log="$TOP/target/debian/serial-$k-$ARCH-apps.log"
    echo "== $k ($log)"
    [ -f "$log" ] || { rc=1; echo "no log"; continue; }
    tr -d '\r' < "$log" | grep -aE '^(APP|    )|KERNEL PANIC|Busy inodes' || true
    if ! grep -aq '^APPS DONE: OK' "$log" || grep -aqE 'KERNEL PANIC|Busy inodes' "$log"; then
        rc=1
    fi
done
[ $rc = 0 ] && echo "Application ladder ($ARCH) PASSED" || echo "Application ladder ($ARCH) FAILED"
exit $rc
