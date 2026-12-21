#!/bin/bash
#
# Build a deterministic 2560 MiB GPT disk image from the cached Debian trixie
# apps-systemd rootfs cpio (rootless via fakeroot + mkfs.ext4 -d + mkfs.vfat +
# mkswap), cached by input hash under DEBIAN_CACHE_DIR.
#
# Partition layout (sfdisk GPT):
#   p1    36 MiB  vfat ESP (label HK-ESP, UUID=6B4D-2E11,
#                           PARTUUID=6b4d2e10-0000-4000-8000-000000006d01)
#   p2    64 MiB  swap     (label hk-swap, UUID=6b4d2e10-0000-4000-8000-000000006a02,
#                           PARTUUID=6b4d2e10-0000-4000-8000-000000006d02)
#   p3  2456 MiB  ext4     (label hk-debian-apps,
#                           UUID=6b4d2e10-0000-4000-8000-000000006d04,
#                           PARTUUID=6b4d2e10-0000-4000-8000-000000006d03)
#
# Usage: tools/debian/apps-systemd-disk.sh <x86_64|aarch64>
# Env:   DEBIAN_CACHE_DIR  Shared cache dir (default: ~/.cache/hk-debian)
#        DEBIAN_NOCACHE=1  Rebuild even when cached

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
. "$TOP/tools/image-work.sh"
ARCH=${1:-$(uname -m)}
case "$ARCH" in
    x86_64|amd64)   ARCH=x86_64;  DEB_ARCH=amd64 ;;
    aarch64|arm64)  ARCH=aarch64; DEB_ARCH=arm64 ;;
    *) echo "debian-apps-systemd-disk: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

"$TOP/tools/debian/apps-systemd-root.sh" "$ARCH" >/dev/null
BASE_CPIO="$TOP/target/debian/debian-apps-systemd-$ARCH.cpio"
BASE_HASH=$(cat "$TOP/target/debian/debian-apps-systemd-$ARCH.hash")
CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
CACHED_GZIP="$CACHE_DIR/gzip_1.13.orig.tar.xz"

MKFS_EXT4=$(command -v mkfs.ext4 || echo /usr/sbin/mkfs.ext4)
MKFS_VFAT=$(command -v mkfs.vfat || echo /usr/sbin/mkfs.vfat)
MKSWAP=$(command -v mkswap || echo /usr/sbin/mkswap)
E2FSCK=$(command -v e2fsck || echo /usr/sbin/e2fsck)
SFDISK=$(command -v sfdisk || echo /usr/sbin/sfdisk)
for tool in fakeroot cpio mmd mcopy "$MKFS_EXT4" "$MKFS_VFAT" "$MKSWAP" "$E2FSCK" "$SFDISK"; do
    if ! command -v "$tool" >/dev/null 2>&1 && [ ! -x "$tool" ]; then
        echo "debian-apps-systemd-disk: missing required tool '$tool'" >&2
        exit 1
    fi
done

ESP_PART_UUID="6b4d2e10-0000-4000-8000-000000006d01"
ESP_FS_ID="6b4d2e11"
ESP_FS_UUID="6B4D-2E11"
SWAP_PART_UUID="6b4d2e10-0000-4000-8000-000000006d02"
SWAP_UUID="6b4d2e10-0000-4000-8000-000000006a02"
ROOT_PART_UUID="6b4d2e10-0000-4000-8000-000000006d03"
ROOT_FS_UUID="6b4d2e10-0000-4000-8000-000000006d04"

HASH=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n%s\n%s\n' \
        "$DEB_ARCH" "$BASE_HASH" "$ESP_FS_UUID" "$SWAP_UUID" "$ROOT_PART_UUID" "$ROOT_FS_UUID"
    "$MKFS_EXT4" -V 2>&1 | head -2
    cat "$TOP/tools/debian/apps-systemd-disk.sh" "$TOP/tools/debian/apps-systemd-test.sh"
) | sha256sum | cut -c1-16 )

mkdir -p "$CACHE_DIR" "$TOP/target/debian"
CACHED_IMG="$CACHE_DIR/debian-apps-systemd-disk-$DEB_ARCH-$HASH.img"
OUT_IMG="$TOP/target/debian/debian-apps-systemd-$ARCH.img"

exec 9>"$CACHED_IMG.lock"
flock 9
if [ "${DEBIAN_NOCACHE:-0}" = 1 ] || [ ! -s "$CACHED_IMG" ]; then
    echo "debian-apps-systemd-disk: building 2560 MiB GPT apps-systemd disk ($DEB_ARCH, hash $HASH)..."
    work_begin hk-debian-apps-sd-disk "$CACHED_IMG"

    # 1. Partition 1: 36 MiB FAT32 ESP
    truncate -s 36M "$WORK/p1.vfat"
    "$MKFS_VFAT" -F 32 -i "$ESP_FS_ID" -n "HK-ESP" "$WORK/p1.vfat" >/dev/null
    mmd -i "$WORK/p1.vfat" ::/EFI ::/EFI/hk
    printf 'hk-apps-esp-ok\n' > "$WORK/sentinel.txt"
    mcopy -i "$WORK/p1.vfat" "$WORK/sentinel.txt" ::/EFI/hk/sentinel.txt

    # 2. Partition 2: 64 MiB Linux swap
    truncate -s 64M "$WORK/p2.swap"
    chmod 0600 "$WORK/p2.swap"
    "$MKSWAP" -L hk-swap -U "$SWAP_UUID" "$WORK/p2.swap" >/dev/null

    # 3. Partition 3: 2456 MiB ext4 root
    fakeroot bash -euo pipefail -c '
        TOP=$1; BASE_CPIO=$2; WORK=$3; MKFS_EXT4=$4
        ROOT_FS_UUID=$5; ESP_FS_UUID=$6; SWAP_UUID=$7; CACHED_GZIP=$8
        ROOT="$WORK/root"
        mkdir -p "$ROOT"
        (cd "$ROOT" && cpio -id --no-absolute-filenames --quiet < "$BASE_CPIO")

        mkdir -p "$ROOT/etc/systemd/system/multi-user.target.wants" \
                 "$ROOT/usr/local/bin" "$ROOT/boot/efi" "$ROOT/lib/modules" "$ROOT/usr/src"
        cp "$CACHED_GZIP" "$ROOT/usr/src/gzip-1.13.tar.xz"
        ln -sf /proc/mounts "$ROOT/etc/mtab"
        printf '\''6b4d2e10000040008000000000006d00\n'\'' > "$ROOT/etc/machine-id"

        cat > "$ROOT/etc/fstab" <<FSTAB
# /etc/fstab: static file system information for hk Debian apps-systemd
UUID=$ROOT_FS_UUID / ext4 defaults 0 0
UUID=$ESP_FS_UUID /boot/efi vfat defaults,iocharset=cp437 0 0
UUID=$SWAP_UUID none swap sw 0 0
FSTAB

        cp "$TOP/tools/debian/apps-systemd-test.sh" "$ROOT/usr/local/bin/hk-apps-systemd-test"
        chmod 0755 "$ROOT/usr/local/bin/hk-apps-systemd-test"

        cat > "$ROOT/etc/systemd/system/hk-apps-systemd-test.service" <<'\''UNIT'\''
[Unit]
Description=hk Debian apps-systemd verification
After=multi-user.target nginx.service redis-server.service ssh.service postgresql.service
ConditionKernelCommandLine=hk.deb=apps-systemd

[Service]
Type=simple
SyslogIdentifier=hk-apps-systemd-test
StandardOutput=journal+console
StandardError=journal+console
ExecStart=/usr/local/bin/hk-apps-systemd-test

[Install]
WantedBy=multi-user.target
UNIT
        ln -sf /etc/systemd/system/hk-apps-systemd-test.service \
            "$ROOT/etc/systemd/system/multi-user.target.wants/hk-apps-systemd-test.service"

        truncate -s 2456M "$WORK/p3.ext4"
        E2FSPROGS_FAKE_TIME=1700000000 nice "$MKFS_EXT4" -q -F -b 4096 \
            -L hk-debian-apps -U "$ROOT_FS_UUID" -E "hash_seed=$ROOT_FS_UUID" \
            -d "$ROOT" "$WORK/p3.ext4" >/dev/null
    ' _ "$TOP" "$BASE_CPIO" "$WORK" "$MKFS_EXT4" "$ROOT_FS_UUID" "$ESP_FS_UUID" "$SWAP_UUID" "$CACHED_GZIP"

    "$E2FSCK" -fn "$WORK/p3.ext4" >/dev/null

    # Wrap all 3 partitions into a 2560 MiB GPT disk image:
    #   p1:   1 MiB ..   37 MiB (  36 MiB ESP)
    #   p2:  37 MiB ..  101 MiB (  64 MiB swap)
    #   p3: 101 MiB .. 2557 MiB (2456 MiB ext4 root)
    truncate -s 2560M "$CACHED_IMG.tmp"
    "$SFDISK" --quiet --no-reread --no-tell-kernel "$CACHED_IMG.tmp" <<EOF
label: gpt
label-id: 6B4D2E10-0000-4000-8000-000000006D00
unit: sectors
start=2048, size=73728, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="hk-esp", uuid=$ESP_PART_UUID
start=75776, size=131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, name="hk-swap", uuid=$SWAP_PART_UUID
start=206848, size=5029888, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="hk-debian-apps-root", uuid=$ROOT_PART_UUID
EOF
    dd if="$WORK/p1.vfat" of="$CACHED_IMG.tmp" bs=1M seek=1 conv=notrunc status=none
    dd if="$WORK/p2.swap" of="$CACHED_IMG.tmp" bs=1M seek=37 conv=notrunc status=none
    dd if="$WORK/p3.ext4" of="$CACHED_IMG.tmp" bs=1M seek=101 conv=notrunc status=none

    mv "$CACHED_IMG.tmp" "$CACHED_IMG"
    work_end
else
    echo "debian-apps-systemd-disk: cached $CACHED_IMG"
fi

ln -sfn "$CACHED_IMG" "$OUT_IMG"
cache_used "$CACHED_IMG"
printf '%s\n' "$HASH" > "$TOP/target/debian/debian-apps-systemd-disk-$ARCH.hash.$$"
mv -f "$TOP/target/debian/debian-apps-systemd-disk-$ARCH.hash.$$" "$TOP/target/debian/debian-apps-systemd-disk-$ARCH.hash"
SIZE_MB=$(( ($(stat -c '%s' "$CACHED_IMG") + 1048575) / 1048576 ))
echo "debian-apps-systemd-disk: $OUT_IMG -> ${SIZE_MB} MiB (hash $HASH)"
