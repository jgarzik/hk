#!/bin/bash
#
# Flake sweep (make check-stress): boot_tester and the Debian workload, repeated.
#   1. build everything the boots need, once
#   2. boot reference Linux once per arch for the Debian comparison
#   3. STRESS_N pairs of boots per arch, at most STRESS_JOBS at a time, each with
#      its own serial log ($QEMU_LOG_DIR/stress/<arch>-<n>/)
# Prints one line per failed boot (with its FAIL lines), then
# STRESS-OK or STRESS-FAILED with the counts. Make variables pass
# through the environment, e.g. NO_KVM=1 LOCKDEP=1 tools/stress.sh
#
# Environment: STRESS_N (10), STRESS_JOBS (3), STRESS_ARCHS ("x86 arm"),
# QEMU_SMP (guest CPUs, 4)

set -uo pipefail
cd "$(dirname "$0")/.."

N=${STRESS_N:-10}
JOBS=${STRESS_JOBS:-3}
ARCHS=${STRESS_ARCHS:-x86 arm}
export QEMU_LOG_DIR=${QEMU_LOG_DIR:-$PWD/target/qemu}
OUT=$QEMU_LOG_DIR/stress
rm -rf "$OUT"
mkdir -p "$OUT"

targets=()
for a in $ARCHS; do
    case $a in
        x86) targets+=(iso) ;;
        arm) targets+=(build-arm modules-arm) ;;
        *) echo "stress: unknown arch '$a' (x86 or arm)"; exit 2 ;;
    esac
done
echo "stress: build"
if ! make --no-print-directory "${targets[@]}" vfat-image disk-image > "$OUT/build.out" 2>&1; then
    tail -30 "$OUT/build.out"
    echo "STRESS-FAILED: build ($OUT/build.out)"
    exit 1
fi

# A fresh guest on every iteration, sharing only read-only boot inputs.
declare -A deb_arch=([x86]=x86_64 [arm]=aarch64) images
for a in $ARCHS; do
    arch=${deb_arch[$a]}
    ref=$OUT/reference_$a
    mkdir -p "$ref"
    echo "stress: Debian reference $arch"
    if ! tools/debian-root.sh "$arch" >"$ref/root.out" 2>&1; then
        tail -30 "$ref/root.out"
        exit 1
    fi
    images[$a]=$(readlink -f "target/debian/debian-$arch.cpio")
    linux_log="$ref/serial-linux-$arch-full.log"
    if ! DEBIAN_RUN_DIR="$ref" DEBIAN_BASE_CPIO="${images[$a]}" \
        tools/debian-boot.sh --kernel linux --arch "$arch" --mode full >"$ref/boot.out" 2>&1 ||
        ! python3 tools/debian-diff.py --reference "$linux_log"; then
        echo "STRESS-FAILED: Debian reference ($ref)"
        exit 1
    fi
done

# boot <arch> <n>: one boot test, its result in <dir>/rc
boot() {
    local dir=$OUT/$1-$2 target=check log=serial.log
    [ "$1" = arm ] && target=check-arm log=serial_arm.log
    mkdir -p "$dir"
    QEMU_LOG_DIR=$dir make --no-print-directory "$target" NOBUILD=1 > "$dir/make.out" 2>&1
    local rc=$? arch=${deb_arch[$1]}
    if ! DEBIAN_RUN_DIR="$dir" DEBIAN_BASE_CPIO="${images[$1]}" \
        tools/debian-boot.sh --kernel hk --arch "$arch" --mode full >"$dir/debian.out" 2>&1 ||
        ! python3 tools/debian-diff.py --full \
            "$OUT/reference_$1/serial-linux-$arch-full.log" \
            "$dir/serial-hk-$arch-full.log" >>"$dir/debian.out" 2>&1; then
        rc=1
    fi
    echo "$rc" > "$dir/rc"
    [ -f "$dir/$log" ] || cp "$dir/make.out" "$dir/$log"
}

echo "stress: $N boot pairs each of $ARCHS, $JOBS at a time"
for i in $(seq 1 "$N"); do
    for a in $ARCHS; do
        while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do
            wait -n
        done
        boot "$a" "$i" &
    done
done
wait

fails=0
total=0
for dir in "$OUT"/*-*/; do
    total=$((total + 1))
    name=$(basename "$dir")
    [ "$(cat "$dir/rc")" = 0 ] && continue
    fails=$((fails + 1))
    echo "$name FAIL ($dir)"
    tail -5 "$dir/debian.out"
    grep -ahE 'FAIL|panic|PANIC|EXCEPTION' "$dir"/serial*.log 2>/dev/null | head -5 | sed 's/^/    /'
done
if [ "$fails" = 0 ]; then
    echo "STRESS-OK ($total boot pairs, ${SECONDS}s)"
else
    echo "STRESS-FAILED ($fails of $total boot pairs, ${SECONDS}s, logs in $OUT)"
    exit 1
fi
