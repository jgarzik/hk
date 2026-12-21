#!/bin/bash
#
# Build a Debian trixie systemd + application-services rootfs as an
# uncompressed newc cpio using rootless mmdebstrap (--mode=unshare), cached
# by input hash under DEBIAN_CACHE_DIR (default ~/.cache/hk-debian).
#
# Installs unmodified Debian services (nginx, redis-server, openssh-server,
# postgresql), C build toolchain (build-essential, autoconf, automake, ...),
# CPython test suite (libpython3.13-testsuite), and stages upstream GNU gzip
# 1.13 source tarball at /usr/src/gzip-1.13.tar.xz.
#
# All Debian systemd unit files and default service configs are kept 100%
# unmodified.
#
# Usage: tools/debian/apps-systemd-root.sh <x86_64|aarch64>
# Env:   DEBIAN_RELEASE    Debian suite (default: trixie)
#        DEBIAN_MIRROR     Debian mirror URL (default: http://deb.debian.org/debian)
#        DEBIAN_CACHE_DIR  Shared cache dir (default: ~/.cache/hk-debian)
#        DEBIAN_NOCACHE=1  Rebuild even when cached

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
. "$TOP/tools/image-work.sh"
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
        echo "debian-apps-systemd-root: unsupported arch '$ARCH' (use x86_64 or aarch64)" >&2
        exit 1
        ;;
esac

RELEASE=${DEBIAN_RELEASE:-trixie}
MIRROR=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
KEYRING=/usr/share/keyrings/debian-archive-keyring.gpg

GZIP_URL="${MIRROR}/pool/main/g/gzip/gzip_1.13.orig.tar.xz"
GZIP_SHA256="7454eb6935db17c6655576c2e1b0fabefd38b4d0936e0f87f48cd062ce91a057"

# Unmodified Debian systemd + production services + autotools C build + CPython testsuite.
PACKAGES="systemd-sysv,udev,dbus,kmod,iproute2,procps,strace,iputils-ping,ethtool"
PACKAGES+=",curl,ca-certificates"
PACKAGES+=",nginx,redis-server,redis-tools,openssh-server,openssh-client,postgresql,postgresql-client"
PACKAGES+=",build-essential,autoconf,automake,pkg-config,gawk,m4,xz-utils"
PACKAGES+=",python3,python3-venv,libpython3.13-testsuite"

for tool in mmdebstrap newuidmap python3 curl sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "debian-apps-systemd-root: missing required tool '$tool' (see DEVELOPMENT.md)" >&2
        exit 1
    fi
done
if [ ! -f "$KEYRING" ]; then
    echo "debian-apps-systemd-root: missing $KEYRING (install debian-archive-keyring)" >&2
    exit 1
fi
if [ "$ARCH" != "$(uname -m)" ] && [ ! -e "/proc/sys/fs/binfmt_misc/qemu-$ARCH" ]; then
    echo "debian-apps-systemd-root: foreign arch $ARCH requires qemu-user-binfmt" >&2
    exit 1
fi

mkdir -p "$CACHE_DIR" "$TOP/target/debian"

# Cache upstream GNU gzip 1.13 source tarball with SHA256 verification.
CACHED_GZIP="$CACHE_DIR/gzip_1.13.orig.tar.xz"
exec 8>"$CACHED_GZIP.lock"
flock 8
if [ ! -s "$CACHED_GZIP" ] || [ "$(sha256sum "$CACHED_GZIP" | awk '{print $1}')" != "$GZIP_SHA256" ]; then
    echo "debian-apps-systemd-root: fetching $GZIP_URL..." >&2
    curl -fsSL "$GZIP_URL" -o "$CACHED_GZIP.tmp"
    GOT=$(sha256sum "$CACHED_GZIP.tmp" | awk '{print $1}')
    if [ "$GOT" != "$GZIP_SHA256" ]; then
        rm -f "$CACHED_GZIP.tmp"
        echo "debian-apps-systemd-root: SHA256 mismatch for gzip_1.13.orig.tar.xz: $GOT" >&2
        exit 1
    fi
    mv "$CACHED_GZIP.tmp" "$CACHED_GZIP"
fi
exec 8>&-

HASH=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n%s\n' "$RELEASE" "$MIRROR" "$DEB_ARCH" "$PACKAGES" "$GZIP_SHA256"
    cat "$TOP/tools/debian/apps-systemd-root.sh" "$TOP/tools/tar2cpio.py"
) | sha256sum | cut -c1-16 )

CACHED_CPIO="$CACHE_DIR/debian-apps-systemd-$RELEASE-$DEB_ARCH-$HASH.cpio"
OUT_CPIO="$TOP/target/debian/debian-apps-systemd-$ARCH.cpio"

exec 9>"$CACHED_CPIO.lock"
flock 9
if [ "${DEBIAN_NOCACHE:-0}" = 1 ] || [ ! -s "$CACHED_CPIO" ]; then
    echo "debian-apps-systemd-root: building Debian $RELEASE apps-systemd ($DEB_ARCH, hash $HASH)..."
    work_begin hk-debian-apps-sd-root "$CACHED_CPIO"
    TAR="$WORK/root.tar"

    CUSTOMIZE=$(cat <<EOF
set -e
echo "hk-debian-apps" > "\$1/etc/hostname"
cat > "\$1/etc/hosts" <<'HOSTS'
127.0.0.1 localhost hk-debian-apps
::1 localhost ip6-localhost ip6-loopback
HOSTS

printf '6b4d2e10000040008000000000006d00\n' > "\$1/etc/machine-id"

# Configure systemd-networkd for eth0 DHCP (matches QEMU user-net 10.0.2.0/24).
mkdir -p "\$1/etc/systemd/network"
cat > "\$1/etc/systemd/network/20-eth0.network" <<'NETCFG'
[Match]
Type=ether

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

mkdir -p "\$1/etc/systemd/journald.conf.d"
cat > "\$1/etc/systemd/journald.conf.d/10-hk.conf" <<'JCONF'
[Journal]
Storage=volatile
JCONF

# Create debuser with a pre-generated ed25519 key for unmodified ssh.service testing.
# Keep /etc/ssh/sshd_config, /etc/nginx/*, /etc/redis/*, /etc/postgresql/*,
# and all /usr/lib/systemd/system/*.service units 100% unmodified.
chroot "\$1" /bin/sh -c '
    echo "root:root" | chpasswd
    id debuser >/dev/null 2>&1 || useradd -m -s /bin/bash debuser
    echo "debuser:debuser" | chpasswd
    mkdir -p /home/debuser/.ssh
    chmod 0700 /home/debuser/.ssh
    ssh-keygen -q -t ed25519 -N "" -f /home/debuser/.ssh/id_ed25519
    cp /home/debuser/.ssh/id_ed25519.pub /home/debuser/.ssh/authorized_keys
    chmod 0600 /home/debuser/.ssh/id_ed25519 /home/debuser/.ssh/authorized_keys
    chown -R debuser:debuser /home/debuser/.ssh
'
rm -rf "\$1"/var/cache/apt/archives/*.deb "\$1"/var/cache/apt/archives/partial/*
EOF
)

    unset QEMU_CPU
    work_mmdebstrap \
        --variant=minbase \
        --architectures="$DEB_ARCH" \
        --include="$PACKAGES" \
        --keyring="$KEYRING" \
        --format=tar \
        --customize-hook="$CUSTOMIZE" \
        "$RELEASE" "$TAR" "$MIRROR"

    nice python3 "$TOP/tools/tar2cpio.py" "$TAR" "$CACHED_CPIO.tmp"
    mv "$CACHED_CPIO.tmp" "$CACHED_CPIO"
    work_end
else
    echo "debian-apps-systemd-root: cached $CACHED_CPIO"
fi

ln -sfn "$CACHED_CPIO" "$OUT_CPIO"
cache_used "$CACHED_CPIO"
stat -c '%s' "$CACHED_CPIO" > "$TOP/target/debian/debian-apps-systemd-$ARCH.size.$$"
mv -f "$TOP/target/debian/debian-apps-systemd-$ARCH.size.$$" "$TOP/target/debian/debian-apps-systemd-$ARCH.size"
printf '%s\n' "$HASH" > "$TOP/target/debian/debian-apps-systemd-$ARCH.hash.$$"
mv -f "$TOP/target/debian/debian-apps-systemd-$ARCH.hash.$$" "$TOP/target/debian/debian-apps-systemd-$ARCH.hash"
SIZE_MB=$(( ($(stat -c '%s' "$CACHED_CPIO") + 1048575) / 1048576 ))
echo "debian-apps-systemd-root: $OUT_CPIO -> ${SIZE_MB} MiB (hash $HASH)"
