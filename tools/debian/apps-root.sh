#!/bin/bash
#
# Build the application ladder's image: Debian trixie minbase plus the
# unmodified packages of PACKAGES, as an uncompressed newc cpio, with
# rootless mmdebstrap. Cached by input hash like tools/debian/root.sh.
# Prints the image's path.
#
# Usage: tools/debian/apps-root.sh <x86_64|aarch64>
# Env:   DEBIAN_MIRROR, DEBIAN_CACHE_DIR as tools/debian/root.sh

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
. "$TOP/tools/image-work.sh"
case "$1" in
    x86_64) DEB_ARCH=amd64 ;;
    aarch64) DEB_ARCH=arm64 ;;
    *) echo "debian-apps-root: unsupported arch '$1'" >&2; exit 1 ;;
esac
RELEASE=trixie
MIRROR=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
KEYRING=/usr/share/keyrings/debian-archive-keyring.gpg
PACKAGES="kmod,iproute2,procps,strace,sqlite3,git,redis-server,redis-tools,nginx-light,curl,openssh-server,openssh-client"

HASH=$( (
    echo "$RELEASE $MIRROR $DEB_ARCH"
    cat "$0" "$TOP/tools/tar2cpio.py"
) | sha256sum | cut -c1-16)
CPIO="$CACHE_DIR/debian-apps-$RELEASE-$DEB_ARCH-$HASH.cpio"
mkdir -p "$CACHE_DIR"
exec 9> "$CPIO.lock"
flock 9
if [ ! -s "$CPIO" ]; then
    work_begin hk-debian-apps "$CPIO"
    # Affects qemu-user too (see tools/debian/root.sh)
    unset QEMU_CPU
    work_mmdebstrap --variant=minbase --architectures="$DEB_ARCH" \
        --include="$PACKAGES" --keyring="$KEYRING" --format=tar \
        --customize-hook='echo hk-apps > "$1/etc/hostname"; echo "127.0.0.1 localhost hk-apps" > "$1/etc/hosts"; rm -f "$1"/var/cache/apt/archives/*.deb' \
        "$RELEASE" "$WORK/root.tar" "$MIRROR" >&2
    nice python3 "$TOP/tools/tar2cpio.py" "$WORK/root.tar" "$CPIO.tmp" >&2
    mv "$CPIO.tmp" "$CPIO"
    work_end
fi
cache_used "$CPIO"
echo "$CPIO"
