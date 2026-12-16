#!/bin/bash
#
# Build a Debian trixie systemd rootfs as an uncompressed newc cpio using
# rootless mmdebstrap (--mode=unshare), cached by input hash under
# DEBIAN_CACHE_DIR (default ~/.cache/hk-debian). Kept separate from
# tools/debian-root.sh so L0-L6 sysvinit images and cache hashes stay intact.
#
# Usage: tools/debian-systemd-root.sh <x86_64|aarch64>
# Env:   DEBIAN_RELEASE    Debian suite (default: trixie)
#        DEBIAN_MIRROR     Debian mirror URL (default: http://deb.debian.org/debian)
#        DEBIAN_CACHE_DIR  Shared cache dir (default: ~/.cache/hk-debian)
#        DEBIAN_NOCACHE=1  Rebuild even when cached

set -euo pipefail

TOP=$(cd "$(dirname "$0")/.." && pwd)
ARCH=${1:-$(uname -m)}
case "$ARCH" in
    x86_64|amd64)
        ARCH=x86_64
        DEB_ARCH=amd64
        CONSOLE=ttyS0
        ;;
    aarch64|arm64)
        ARCH=aarch64
        DEB_ARCH=arm64
        CONSOLE=ttyAMA0
        ;;
    *)
        echo "debian-systemd-root: unsupported arch '$ARCH' (use x86_64 or aarch64)" >&2
        exit 1
        ;;
esac

RELEASE=${DEBIAN_RELEASE:-trixie}
MIRROR=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
KEYRING=/usr/share/keyrings/debian-archive-keyring.gpg

# Full systemd stack: PID 1 (systemd-sysv), journald, systemd-networkd,
# systemd-udevd (udev), dbus-daemon (dbus), kmod (modprobe), plus CLI tools.
PACKAGES="systemd-sysv,udev,dbus,kmod,iproute2,procps,strace,iputils-ping,ethtool"

for tool in mmdebstrap newuidmap python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "debian-systemd-root: missing required tool '$tool' (see DEVELOPMENT.md)" >&2
        exit 1
    fi
done
if [ ! -f "$KEYRING" ]; then
    echo "debian-systemd-root: missing $KEYRING (install debian-archive-keyring)" >&2
    exit 1
fi
if [ "$ARCH" != "$(uname -m)" ] && [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] && [ ! -e /proc/sys/fs/binfmt_misc/qemu-x86_64 ]; then
    echo "debian-systemd-root: foreign arch $ARCH requires qemu-user-binfmt" >&2
    exit 1
fi

HASH=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n' "$RELEASE" "$MIRROR" "$DEB_ARCH" "$PACKAGES"
    cat "$TOP/tools/debian-systemd-root.sh" "$TOP/tools/tar2cpio.py"
) | sha256sum | cut -c1-16 )

mkdir -p "$CACHE_DIR" "$TOP/target/debian"
CACHED_CPIO="$CACHE_DIR/debian-systemd-$RELEASE-$DEB_ARCH-$HASH.cpio"
OUT_CPIO="$TOP/target/debian/debian-systemd-$ARCH.cpio"

exec 9>"$CACHED_CPIO.lock"
flock 9
if [ "${DEBIAN_NOCACHE:-0}" = 1 ] || [ ! -s "$CACHED_CPIO" ]; then
    echo "debian-systemd-root: building Debian $RELEASE systemd ($DEB_ARCH, hash $HASH)..."
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/hk-debian-sd-root.XXXXXX")
    trap 'rm -rf "$WORK" "$CACHED_CPIO.tmp"' EXIT
    TAR="$WORK/root.tar"

    CUSTOMIZE=$(cat <<EOF
set -e
echo "hk-debian-sd" > "\$1/etc/hostname"
cat > "\$1/etc/hosts" <<'HOSTS'
127.0.0.1 localhost hk-debian-sd
::1 localhost ip6-localhost ip6-loopback
HOSTS

# Deterministic machine-id so systemd does not treat every boot as first-boot
# or fail if /etc is temporarily read-only.
printf '6b4d2e10000040008000000000005d00\n' > "\$1/etc/machine-id"

# Configure systemd-networkd for eth0 DHCP (matches QEMU user-net 10.0.2.0/24).
mkdir -p "\$1/etc/systemd/network"
cat > "\$1/etc/systemd/network/20-eth0.network" <<'NETCFG'
[Match]
Name=eth0

[Network]
DHCP=ipv4
NETCFG

# Enable systemd-networkd and serial-getty on the arch console.
mkdir -p "\$1/etc/systemd/system/multi-user.target.wants"
mkdir -p "\$1/etc/systemd/system/sockets.target.wants"
mkdir -p "\$1/etc/systemd/system/getty.target.wants"
ln -sf /usr/lib/systemd/system/systemd-networkd.service \
    "\$1/etc/systemd/system/multi-user.target.wants/systemd-networkd.service"
if [ -f "\$1/usr/lib/systemd/system/systemd-networkd.socket" ]; then
    ln -sf /usr/lib/systemd/system/systemd-networkd.socket \
        "\$1/etc/systemd/system/sockets.target.wants/systemd-networkd.socket"
fi
ln -sf /usr/lib/systemd/system/serial-getty@.service \
    "\$1/etc/systemd/system/getty.target.wants/serial-getty@${CONSOLE}.service"

# Disable VT getty@tty1 (no VTs until Phase V).
rm -f "\$1/etc/systemd/system/getty.target.wants/getty@tty1.service"

# Volatile journal (no /var/log/journal persistent bloat on small disk).
mkdir -p "\$1/etc/systemd/journald.conf.d"
cat > "\$1/etc/systemd/journald.conf.d/10-hk.conf" <<'JCONF'
[Journal]
Storage=volatile
JCONF

chroot "\$1" /bin/sh -c '
    echo "root:root" | chpasswd
    id debuser >/dev/null 2>&1 || useradd -m -s /bin/bash debuser
    echo "debuser:debuser" | chpasswd
'
rm -rf "\$1"/var/cache/apt/archives/*.deb "\$1"/var/cache/apt/archives/partial/*
EOF
)

    unset QEMU_CPU
    # Close inherited FDs >= 3 in a subshell so mmdebstrap's apt InfoFD stays < 10
    # (dash rejects multi-digit FD redirections like `cat >&10`), while the parent
    # keeps flock on FD 9.
    (
        for fd_path in /proc/self/fd/*; do
            fd=${fd_path##*/}
            if [ "$fd" -gt 2 ] 2>/dev/null; then
                eval "exec ${fd}>&-" 2>/dev/null || true
            fi
        done
        exec nice mmdebstrap \
            --mode=unshare \
            --variant=minbase \
            --architectures="$DEB_ARCH" \
            --include="$PACKAGES" \
            --keyring="$KEYRING" \
            --format=tar \
            --customize-hook="$CUSTOMIZE" \
            "$RELEASE" "$TAR" "$MIRROR"
    )

    nice python3 "$TOP/tools/tar2cpio.py" "$TAR" "$CACHED_CPIO.tmp"
    mv "$CACHED_CPIO.tmp" "$CACHED_CPIO"
    rm -rf "$WORK"
    trap - EXIT
else
    echo "debian-systemd-root: cached $CACHED_CPIO"
fi

ln -sfn "$CACHED_CPIO" "$OUT_CPIO"
stat -c '%s' "$CACHED_CPIO" > "$TOP/target/debian/debian-systemd-$ARCH.size"
printf '%s\n' "$HASH" > "$TOP/target/debian/debian-systemd-$ARCH.hash"
SIZE_MB=$(( ($(stat -c '%s' "$CACHED_CPIO") + 1048575) / 1048576 ))
echo "debian-systemd-root: $OUT_CPIO -> ${SIZE_MB} MiB (hash $HASH)"
