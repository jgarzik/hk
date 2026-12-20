#!/bin/bash
#
# Debian ladder harness (`make check-debian` / `make check-debian-arm`).
# Cached by input hash under
# DEBIAN_CHECK_CACHE_DIR (default ~/.cache/hk-debian-check).
#
# Usage: tools/debian/check.sh <x86_64|aarch64> [--target l0|l0b|l1|l2|l3|l4|l5|l6|l7]
# Env:   DEBIAN_NOCACHE=1  Force rerun even when cached
#        DEBIAN_MEM        Guest RAM (default: 1536M)

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
cd "$TOP"
# Stress-only paths must never redirect a gate boot away from its hashed inputs.
unset DEBIAN_RUN_DIR DEBIAN_BASE_CPIO

ARCH=${1:-$(uname -m)}
shift || true
TARGET=l7
while [ $# -gt 0 ]; do
    case "$1" in
        --target) TARGET=$2; shift 2 ;;
        *) echo "debian-check: unknown arg '$1'" >&2; exit 1 ;;
    esac
done

case "$TARGET" in
    l0|l0b|l1|l2|l3|l4|l5|l6|l7) ;;
    *) echo "debian-check: unknown target $TARGET" >&2; exit 1 ;;
esac

case "$ARCH" in
    x86_64|amd64)
        ARCH=x86_64
        HK_KERNEL="$TOP/target/x86_64-unknown-none/release/kernel"
        MOD_CPIO="$TOP/target/modules/x86_64/modules.cpio"
        [ -f "$HK_KERNEL" ] || nice make build
        if [ ! -f "$MOD_CPIO" ] || [ "$HK_KERNEL" -nt "$MOD_CPIO" ]; then
            nice make modules
        fi
        ;;
    aarch64|arm64)
        ARCH=aarch64
        HK_KERNEL="$TOP/target/aarch64-unknown-none-softfloat/release/kernel"
        MOD_CPIO="$TOP/target/modules/aarch64/modules.cpio"
        [ -f "$HK_KERNEL" ] || nice make build-arm
        if [ ! -f "$MOD_CPIO" ] || [ "$HK_KERNEL" -nt "$MOD_CPIO" ]; then
            nice make modules-arm
        fi
        ;;
    *) echo "debian-check: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

# Ensure rootfs exists so its hash is included in the lane cache key
"$TOP/tools/debian/root.sh" "$ARCH" >/dev/null
SD_ROOT_HASH=none
if [ "$TARGET" = l7 ]; then
    "$TOP/tools/debian/systemd-disk.sh" "$ARCH" >/dev/null
    SD_ROOT_HASH=$(sha256sum < "$TOP/target/debian/debian-systemd-$ARCH.cpio")
fi
# Fresh images are built once per lane. All boots use that same image.
NOCACHE=${DEBIAN_NOCACHE:-0}
export DEBIAN_NOCACHE=0
ROOT_HASH=$(sha256sum < "$TOP/target/debian/debian-$ARCH.cpio")
REFERENCE=$("$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode reference)
CACHE_DIR=${DEBIAN_CHECK_CACHE_DIR:-$HOME/.cache/hk-debian-check}
KEY=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n%s\n' "$ARCH" "$TARGET" "$ROOT_HASH" "$SD_ROOT_HASH" "${DEBIAN_MEM:-1536M}"
    echo "$(uname -m) $(test -w /dev/kvm && echo kvm || echo tcg) ${TIMEOUT:-default}"
    echo "$REFERENCE ${NIC:-virtio} ${QEMU_SMP:-4} ${NO_KVM:-0} ${QEMU_NET_EXTRA:-}"
    "qemu-system-$ARCH" --version
    sha256sum "$TOP/target/user/initramfs-$ARCH.cpio" "$MOD_CPIO" "$TOP/tools/qemu-net.sh" "$TOP/tools/netpeer/apt.py"
    sha256sum "$HK_KERNEL" "$TOP/tools/debian/check.sh" "$TOP/tools/debian/boot.sh" \
        "$TOP/tools/debian/disk.sh" "$TOP/tools/busybox-root.sh" \
        "$TOP/tools/debian/size-test.sh" "$TOP/tools/debian/guest-test.sh" \
        "$TOP/tools/debian/login-test.py" "$TOP/tools/debian/net-test.py" \
        "$TOP/tools/debian/systemd-root.sh" "$TOP/tools/debian/systemd-disk.sh" \
        "$TOP/tools/debian/systemd-test.sh" "$TOP/tools/debian/systemd-login-test.py" \
        "$TOP/tools/netpeer/http.py" \
        "$TOP/tools/debian/debian_shutdown.py" "$TOP/tools/stop_signals.py" \
        "$TOP/tools/debian/diff.py" "$TOP/tools/debian/ledger.py" "$TOP/tools/debian/manifest.py"
) | sha256sum | cut -c1-32 )
STAMP="$CACHE_DIR/$ARCH-$TARGET-$KEY.pass"
if [ -z "${CI:-}" ] && [ "$NOCACHE" != 1 ] && [ -f "$STAMP" ]; then
    echo "check-debian: cached PASS ($ARCH target=$TARGET $KEY)"
    exit 0
fi

# Step 1: L0 (Debian rootfs + reference Linux boot + strace demand manifest)
"$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode l0

# Step 2: L0b (hk large-initramfs size test)
"$TOP/tools/debian/size-test.sh" "$ARCH"

if [ "$TARGET" = l0 ] || [ "$TARGET" = l0b ]; then
    mkdir -p "$CACHE_DIR"
    : > "$STAMP"
    echo "DEBIAN-CHECK ($ARCH, target=$TARGET): PASS"
    exit 0
fi

# Step 3: L1 (DEB_SH) differential test on Linux vs hk + compat miss ledger
"$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode sh
"$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode sh

LEDGER="$TOP/target/debian/ledger-$ARCH-sh.txt"
python3 "$TOP/tools/debian/ledger.py" \
    "$TOP/target/debian/serial-hk-$ARCH-sh.log" \
    --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" \
    --out "$LEDGER"

if python3 "$TOP/tools/debian/diff.py" \
    "$TOP/target/debian/serial-linux-$ARCH-sh.log" \
    "$TOP/target/debian/serial-hk-$ARCH-sh.log"; then
    echo "L1 DEB_SH ($ARCH): PASS"
else
    echo "L1 DEB_SH ($ARCH): FAIL (ranked compat ledger: $LEDGER)" >&2
    exit 1
fi

if [ "$TARGET" != l1 ]; then
    "$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode rcs
    LEDGER_RCS="$TOP/target/debian/ledger-$ARCH-rcs.txt"
    python3 "$TOP/tools/debian/ledger.py" \
        "$TOP/target/debian/serial-hk-$ARCH-rcs.log" \
        --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" \
        --out "$LEDGER_RCS"
    if grep -q "HK_DEBIAN_RCS_OK" "$TOP/target/debian/serial-hk-$ARCH-rcs.log"; then
        echo "L2 DEB_RCS ($ARCH): PASS"
    else
        echo "L2 DEB_RCS ($ARCH): FAIL (ranked compat ledger: $LEDGER_RCS)" >&2
        exit 1
    fi
fi

if [[ "$TARGET" =~ ^l[34567]$ ]]; then
    LOGIN_LOG="$TOP/target/debian/serial-hk-$ARCH-login.log"
    LEDGER_LOGIN="$TOP/target/debian/ledger-$ARCH-login.txt"
    if python3 "$TOP/tools/debian/login-test.py" --arch "$ARCH" --log "$LOGIN_LOG"; then
        python3 "$TOP/tools/debian/ledger.py" \
            "$LOGIN_LOG" \
            --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" \
            --out "$LEDGER_LOGIN"
        echo "L3 DEB_LOGIN ($ARCH): PASS"
    else
        [ -f "$LOGIN_LOG" ] && python3 "$TOP/tools/debian/ledger.py" \
            "$LOGIN_LOG" \
            --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" \
            --out "$LEDGER_LOGIN" || true
        echo "L3 DEB_LOGIN ($ARCH): FAIL (ranked compat ledger: $LEDGER_LOGIN)" >&2
        exit 1
    fi
fi

if [[ "$TARGET" =~ ^l[4567]$ ]]; then
    NET_LOG="$TOP/target/debian/serial-hk-$ARCH-net.log"
    LEDGER_NET="$TOP/target/debian/ledger-$ARCH-net.txt"
    if python3 "$TOP/tools/debian/net-test.py" --arch "$ARCH" --log "$NET_LOG"; then
        python3 "$TOP/tools/debian/ledger.py" \
            "$NET_LOG" \
            --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" \
            --out "$LEDGER_NET"
        echo "L4 DEB_NET ($ARCH): PASS"
    else
        [ -f "$NET_LOG" ] && python3 "$TOP/tools/debian/ledger.py" \
            "$NET_LOG" \
            --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" \
            --out "$LEDGER_NET" || true
        echo "L4 DEB_NET ($ARCH): FAIL (ranked compat ledger: $LEDGER_NET)" >&2
        exit 1
    fi
fi

if [[ "$TARGET" =~ ^l[567]$ ]]; then
    FULL_LOG="$TOP/target/debian/serial-hk-$ARCH-full.log"
    LEDGER_FULL="$TOP/target/debian/ledger-$ARCH-full.txt"
    LINUX_LOG="$TOP/target/debian/serial-linux-$ARCH-full.log"
    if ! "$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode full ||
        ! python3 "$TOP/tools/debian/diff.py" --reference "$LINUX_LOG"; then
        echo "L5 DEB_TESTS ($ARCH): reference boot failed ($LINUX_LOG)" >&2
        exit 1
    fi
    if "$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode full &&
        python3 "$TOP/tools/debian/diff.py" --full \
            "$LINUX_LOG" "$FULL_LOG"; then
        echo "L5 DEB_TESTS ($ARCH): PASS"
    else
        python3 "$TOP/tools/debian/ledger.py" "$FULL_LOG" \
            --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" --out "$LEDGER_FULL" || true
        echo "L5 DEB_TESTS ($ARCH): FAIL ($LINUX_LOG, $FULL_LOG, $LEDGER_FULL)" >&2
        exit 1
    fi
fi

if [[ "$TARGET" =~ ^l[67]$ ]]; then
    # L6 (DEB_DISK): ext4 root on virtio-blk via standard initramfs + switch_root:
    #   1. root=PARTUUID=... ro (Linux vs hk)
    #   2. root=/dev/vda1 ro (hk vs Linux disk-ro baseline)
    #   3. root=UUID=... ro -> sysvinit checkroot.sh remount,rw -> full Debian +
    #      apt-get install hello on ext4 -> clean poweroff -> host e2fsck -fn
    LINUX_RO_LOG="$TOP/target/debian/serial-linux-$ARCH-disk-ro.log"
    HK_RO_LOG="$TOP/target/debian/serial-hk-$ARCH-disk-ro.log"
    HK_DEV_LOG="$TOP/target/debian/serial-hk-$ARCH-disk-dev.log"
    LINUX_RW_LOG="$TOP/target/debian/serial-linux-$ARCH-disk-rw.log"
    HK_RW_LOG="$TOP/target/debian/serial-hk-$ARCH-disk-rw.log"
    LEDGER_DISK="$TOP/target/debian/ledger-$ARCH-disk.txt"

    if ! "$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode disk-ro ||
        ! python3 "$TOP/tools/debian/diff.py" --reference --disk-ro "$LINUX_RO_LOG"; then
        echo "L6 DEB_DISK ($ARCH): reference disk-ro failed ($LINUX_RO_LOG)" >&2
        exit 1
    fi
    if ! "$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode disk-ro ||
        ! python3 "$TOP/tools/debian/diff.py" --disk-ro "$LINUX_RO_LOG" "$HK_RO_LOG"; then
        echo "L6 DEB_DISK ($ARCH): hk disk-ro (PARTUUID) failed ($HK_RO_LOG)" >&2
        exit 1
    fi
    if ! "$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode disk-ro \
            --root /dev/vda1 --log "$HK_DEV_LOG" ||
        ! python3 "$TOP/tools/debian/diff.py" --disk-ro "$LINUX_RO_LOG" "$HK_DEV_LOG"; then
        echo "L6 DEB_DISK ($ARCH): hk disk-ro (/dev/vda1) failed ($HK_DEV_LOG)" >&2
        exit 1
    fi
    if ! "$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode disk-rw ||
        ! python3 "$TOP/tools/debian/diff.py" --reference --disk-rw "$LINUX_RW_LOG"; then
        echo "L6 DEB_DISK ($ARCH): reference disk-rw failed ($LINUX_RW_LOG)" >&2
        exit 1
    fi
    if "$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode disk-rw --fsck-after &&
        python3 "$TOP/tools/debian/diff.py" --disk-rw "$LINUX_RW_LOG" "$HK_RW_LOG"; then
        echo "L6 DEB_DISK ($ARCH): PASS"
    else
        python3 "$TOP/tools/debian/ledger.py" "$HK_RW_LOG" \
            --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt" --out "$LEDGER_DISK" || true
        echo "L6 DEB_DISK ($ARCH): FAIL ($LINUX_RW_LOG, $HK_RW_LOG, $LEDGER_DISK)" >&2
        exit 1
    fi
fi

if [ "$TARGET" = l7 ]; then
    # L7 (DEB_SYSTEMD): Debian trixie with systemd as PID 1 on 768 MiB GPT disk
    # (vfat ESP + swap + ext4 root), udev, dbus, systemd-networkd DHCP, autofs4
    # automount, cgroup2, clean poweroff + host e2fsck -fn, and interactive
    # serial-getty login test under systemd.
    LINUX_SD_LOG="$TOP/target/debian/serial-linux-$ARCH-systemd.log"
    HK_SD_LOG="$TOP/target/debian/serial-hk-$ARCH-systemd.log"
    HK_SD_LOGIN_LOG="$TOP/target/debian/serial-hk-$ARCH-systemd-login.log"

    if ! "$TOP/tools/debian/boot.sh" --kernel linux --arch "$ARCH" --mode systemd ||
        ! python3 "$TOP/tools/debian/diff.py" --reference --systemd "$LINUX_SD_LOG"; then
        echo "L7 DEB_SYSTEMD ($ARCH): reference boot failed ($LINUX_SD_LOG)" >&2
        exit 1
    fi
    if ! "$TOP/tools/debian/boot.sh" --kernel hk --arch "$ARCH" --mode systemd --fsck-after ||
        ! python3 "$TOP/tools/debian/diff.py" --systemd "$LINUX_SD_LOG" "$HK_SD_LOG"; then
        echo "L7 DEB_SYSTEMD ($ARCH): hk systemd boot failed ($LINUX_SD_LOG, $HK_SD_LOG)" >&2
        exit 1
    fi
    if ! python3 "$TOP/tools/debian/systemd-login-test.py" --arch "$ARCH" --log "$HK_SD_LOGIN_LOG"; then
        echo "L7 DEB_SYSTEMD ($ARCH): hk systemd login failed ($HK_SD_LOGIN_LOG)" >&2
        exit 1
    fi
    echo "L7 DEB_SYSTEMD ($ARCH): PASS"
fi

mkdir -p "$CACHE_DIR"
: > "$STAMP"
echo "DEBIAN-CHECK ($ARCH, target=$TARGET): PASS"
