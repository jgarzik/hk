#!/bin/bash
#
# The full gate (CLAUDE.md), boots in parallel:
#   1. fmt-check, unsafe-check (doc/UNSAFE.md audit), clippy and
#      clippy-arm, each also with lockdep (-D warnings), test and
#      test-arm (host unit tests, x86-64 and arm64): fail fast
#   2. build everything the boots need, serially (shared target dirs)
#   3. check, check-uefi (x86 hosts), check-arm, check-linux, check-linux-arm and the -ci pair
#      (CI's reference Linux) plus both Debian workloads concurrently
#      (NOBUILD=1; each boot has its own serial log in $QEMU_LOG_DIR)
# Prints one line per boot, then GATE-OK or GATE-FAILED. Output of each
# step: $QEMU_LOG_DIR/gate/<step>.out. Make variables pass through the
# environment, e.g. NO_KVM=1 LINUX_NOCACHE=1 tools/gate.sh
#
# Usage: tools/gate.sh   (or make gate)

set -uo pipefail
cd "$(dirname "$0")/.."

export QEMU_LOG_DIR=${QEMU_LOG_DIR:-$PWD/target/qemu}
OUT=$QEMU_LOG_DIR/gate
rm -rf "$OUT"
mkdir -p "$OUT"

# step <name> <make args...>: make, output to $OUT/<name>.out
step() {
    local name=$1
    shift
    make --no-print-directory "$@" > "$OUT/$name.out" 2>&1
}

fail() {
    tail -30 "$OUT/$1.out"
    echo "GATE-FAILED: $1 ($OUT/$1.out, ${SECONDS}s)"
    exit 1
}

serial() {
    local name=$1
    echo "gate: $name"
    step "$@" || fail "$name"
}

serial fmt-check fmt-check
serial unsafe-check unsafe-check
serial clippy clippy "CLIPPY_FLAGS=-D warnings"
serial clippy-arm clippy-arm "CLIPPY_FLAGS=-D warnings"
# The LOCKDEP build's code (lockdep, mmcheck, their selftests), each
# arch's own
serial clippy-lockdep clippy "CLIPPY_FLAGS=-D warnings" "CLIPPY_FEATURES=--features lockdep"
serial clippy-arm-lockdep clippy-arm "CLIPPY_FLAGS=-D warnings" "CLIPPY_FEATURES=--features lockdep"
serial test test
serial test-arm test-arm
serial test-debian test-debian
serial build iso build-arm modules-arm vfat-image disk-image
serial build-host-x86_64 -C user host ARCH=x86_64
serial build-host-aarch64 -C user host ARCH=aarch64

# On an arm64 host check-linux is aarch64 already. The -ci boots run
# CI's reference Linux beside the host's
BOOTS="check check-arm check-linux check-linux-arm check-linux-ci check-linux-arm-ci"
[ "$(uname -m)" = x86_64 ] || BOOTS="check check-arm check-linux check-linux-ci"

[ "$(uname -m)" = x86_64 ] && BOOTS="$BOOTS check-uefi"
BOOTS="$BOOTS check-debian check-debian-arm"
echo "gate: $BOOTS (parallel, ${SECONDS}s so far)"
for b in $BOOTS; do
    (
        t=$SECONDS
        step "$b" "$b" NOBUILD=1 DEBIAN_TARGET=l7
        echo "$? $((SECONDS - t))" > "$OUT/$b.rc"
    ) &
done
wait

ok=true
for b in $BOOTS; do
    read -r rc secs < "$OUT/$b.rc"
    res=PASS
    [ "$rc" = 0 ] || { res=FAIL; ok=false; }
    line=$(grep -aE 'PASSED|FAILED|cached PASS|DEBIAN-CHECK' "$OUT/$b.out" | tail -1)
    printf '%-18s %s %4ss  %s\n' "$b" "$res" "$secs" "$line"
    if [ "$res" = FAIL ]; then
        # Where it stopped: the last serial lines and any failure lines
        log=$QEMU_LOG_DIR/serial.log
        case $b in check-arm) log=$QEMU_LOG_DIR/serial_arm.log ;; check-uefi) log=$QEMU_LOG_DIR/uefi/serial.log ;; check-linux*|check-debian*) log=$OUT/$b.out ;; esac
        grep -aE 'FAIL|panic|PANIC|abort|EXCEPTION|Busy inodes' "$log" 2>/dev/null | tail -5 | sed 's/^/    /'
        echo "    (last lines of $log)"
        tail -3 "$log" 2>/dev/null | sed 's/^/    /'
    fi
done
if $ok; then
    echo "GATE-OK (${SECONDS}s)"
else
    echo "GATE-FAILED (${SECONDS}s, logs in $OUT)"
    exit 1
fi
