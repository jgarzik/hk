#!/bin/bash
#
# Build a Debian trixie sysvinit rootfs as an uncompressed newc cpio
# using rootless mmdebstrap (--mode=unshare), cached by input hash under
# DEBIAN_CACHE_DIR (default ~/.cache/hk-debian) so worktrees share the
# ~200 MB images. Foreign architecture (arm64 on x86_64) runs maintainer
# scripts through qemu-user-binfmt.
#
# Usage: tools/debian-root.sh <x86_64|aarch64>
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
        echo "debian-root: unsupported arch '$ARCH' (use x86_64 or aarch64)" >&2
        exit 1
        ;;
esac

RELEASE=${DEBIAN_RELEASE:-trixie}
MIRROR=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
KEYRING=/usr/share/keyrings/debian-archive-keyring.gpg

# Packages for the Debian workload and networking checks.
# sysvinit-core provides PID 1; minbase brings apt, bash, coreutils, dpkg,
# login, util-linux (agetty, su).
PACKAGES="sysvinit-core,kmod,iproute2,ifupdown,isc-dhcp-client,procps,strace,iputils-ping,ethtool"

for tool in mmdebstrap newuidmap python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "debian-root: missing required tool '$tool' (see DEVELOPMENT.md)" >&2
        exit 1
    fi
done
if [ ! -f "$KEYRING" ]; then
    echo "debian-root: missing $KEYRING (install debian-archive-keyring)" >&2
    exit 1
fi
if [ "$ARCH" != "$(uname -m)" ] && [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] && [ ! -e /proc/sys/fs/binfmt_misc/qemu-x86_64 ]; then
    echo "debian-root: foreign arch $ARCH requires qemu-user-binfmt" >&2
    exit 1
fi

# Cache key covers script, converter, suite, mirror, arch, and package set.
HASH=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n' "$RELEASE" "$MIRROR" "$DEB_ARCH" "$PACKAGES"
    cat "$TOP/tools/debian-root.sh" "$TOP/tools/tar2cpio.py"
) | sha256sum | cut -c1-16 )

mkdir -p "$CACHE_DIR" "$TOP/target/debian"
CACHED_CPIO="$CACHE_DIR/debian-$RELEASE-$DEB_ARCH-$HASH.cpio"
OUT_CPIO="$TOP/target/debian/debian-$ARCH.cpio"

exec 9>"$CACHED_CPIO.lock"
flock 9
if [ "${DEBIAN_NOCACHE:-0}" = 1 ] || [ ! -s "$CACHED_CPIO" ]; then
    echo "debian-root: building Debian $RELEASE ($DEB_ARCH, hash $HASH)..."
    TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/hk-debian-root.XXXXXX")
    trap 'rm -rf "$TMPDIR"' EXIT
    TAR="$TMPDIR/root.tar"

    # Customize hook runs inside the unshared userns as uid 0:
    # - configure hostname, /etc/hosts, /etc/network/interfaces (lo + eth0 dhcp)
    # - configure serial getty on the arch's console in /etc/inittab
    # - set root password ('root') and create unprivileged 'debuser' for L5 su
    # - remove downloaded .deb cache to keep the initramfs lean
    CUSTOMIZE=$(cat <<EOF
set -e
echo "hk-debian" > "\$1/etc/hostname"
cat > "\$1/etc/hosts" <<'HOSTS'
127.0.0.1 localhost hk-debian
::1 localhost ip6-localhost ip6-loopback
HOSTS
mkdir -p "\$1/etc/network/interfaces.d"
cat > "\$1/etc/network/interfaces" <<'IFACES'
auto lo
iface lo inet loopback

allow-hotplug eth0
auto eth0
iface eth0 inet dhcp
IFACES
if [ -f "\$1/etc/inittab" ]; then
    # Disable virtual-terminal gettys (no VTs until Phase V) and enable serial console.
    sed -i -E 's/^([1-6]:[0-9]+:respawn:)/#\1/' "\$1/etc/inittab"
    grep -q '^T0:' "\$1/etc/inittab" || \
        echo "T0:23:respawn:/sbin/agetty -L --noclear 115200 $CONSOLE vt100" >> "\$1/etc/inittab"
fi
chroot "\$1" /bin/sh -c '
    echo "root:root" | chpasswd
    id debuser >/dev/null 2>&1 || useradd -m -s /bin/bash debuser
    echo "debuser:debuser" | chpasswd
'
rm -rf "\$1"/var/cache/apt/archives/*.deb "\$1"/var/cache/apt/archives/partial/*
EOF
)

    # The system-emulator CPU override also affects qemu-user via binfmt.
    # Even an empty value breaks the mmdebstrap foreign-architecture probe.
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
    rm -rf "$TMPDIR"
    trap - EXIT
else
    echo "debian-root: cached $CACHED_CPIO"
fi

ln -sfn "$CACHED_CPIO" "$OUT_CPIO"
stat -c '%s' "$CACHED_CPIO" > "$TOP/target/debian/debian-$ARCH.size"
printf '%s\n' "$HASH" > "$TOP/target/debian/debian-$ARCH.hash"
SIZE_MB=$(( ($(stat -c '%s' "$CACHED_CPIO") + 1048575) / 1048576 ))
echo "debian-root: $OUT_CPIO -> ${SIZE_MB} MiB (hash $HASH)"
