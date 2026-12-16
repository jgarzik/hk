#!/bin/bash
#
# Build a deterministic 512 MiB GPT ext4 disk image from the cached Debian
# trixie sysvinit rootfs cpio (rootless via fakeroot + mkfs.ext4 -d), cached
# by input hash under DEBIAN_CACHE_DIR (default ~/.cache/hk-debian).
#
# Partition layout (sfdisk GPT):
#   p1  510 MiB  ext4 (label hk-debian,
#                      UUID=6b4d2e10-0000-4000-8000-00000000de04,
#                      PARTUUID=6B4D2E10-0000-4000-8000-00000000DE01)
#
# Usage: tools/debian-disk.sh <x86_64|aarch64>
# Env:   DEBIAN_CACHE_DIR  Shared cache dir (default: ~/.cache/hk-debian)
#        DEBIAN_NOCACHE=1  Rebuild even when cached

set -euo pipefail

TOP=$(cd "$(dirname "$0")/.." && pwd)
ARCH=${1:-$(uname -m)}
case "$ARCH" in
    x86_64|amd64)   ARCH=x86_64;  DEB_ARCH=amd64 ;;
    aarch64|arm64)  ARCH=aarch64; DEB_ARCH=arm64 ;;
    *) echo "debian-disk: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

# Ensure base Debian rootfs cpio exists first.
"$TOP/tools/debian-root.sh" "$ARCH" >/dev/null
BASE_CPIO="$TOP/target/debian/debian-$ARCH.cpio"
BASE_HASH=$(cat "$TOP/target/debian/debian-$ARCH.hash")

MKFS_EXT4=$(command -v mkfs.ext4 || echo /usr/sbin/mkfs.ext4)
E2FSCK=$(command -v e2fsck || echo /usr/sbin/e2fsck)
SFDISK=$(command -v sfdisk || echo /usr/sbin/sfdisk)
for tool in fakeroot cpio "$MKFS_EXT4" "$E2FSCK" "$SFDISK"; do
    if ! command -v "$tool" >/dev/null 2>&1 && [ ! -x "$tool" ]; then
        echo "debian-disk: missing required tool '$tool'" >&2
        exit 1
    fi
done

CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
PART_UUID="6b4d2e10-0000-4000-8000-00000000de01"
FS_UUID="6b4d2e10-0000-4000-8000-00000000de04"

HASH=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n' "$DEB_ARCH" "$BASE_HASH" "$PART_UUID" "$FS_UUID"
    "$MKFS_EXT4" -V 2>&1 | head -2
    cat "$TOP/tools/debian-disk.sh" "$TOP/tools/debian-guest-test.sh"
) | sha256sum | cut -c1-16 )

mkdir -p "$CACHE_DIR" "$TOP/target/debian"
CACHED_IMG="$CACHE_DIR/debian-disk-$DEB_ARCH-$HASH.img"
OUT_IMG="$TOP/target/debian/debian-$ARCH.img"

exec 9>"$CACHED_IMG.lock"
flock 9
if [ "${DEBIAN_NOCACHE:-0}" = 1 ] || [ ! -s "$CACHED_IMG" ]; then
    echo "debian-disk: building ext4 disk image ($DEB_ARCH, hash $HASH)..."
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/hk-debian-disk.XXXXXX")
    trap 'rm -rf "$WORK" "$CACHED_IMG.tmp"' EXIT

    # Unpack cpio, install /etc/fstab, /etc/rc.local, /usr/local/bin/hk-deb-test,
    # and run mkfs.ext4 -d all inside one fakeroot session so uid/gid/setuid
    # metadata (including /usr/bin/su 4755) is preserved verbatim on ext4.
    fakeroot bash -euo pipefail -c '
        TOP=$1; BASE_CPIO=$2; WORK=$3; MKFS_EXT4=$4; FS_UUID=$5
        ROOT="$WORK/root"
        mkdir -p "$ROOT"
        (cd "$ROOT" && cpio -id --no-absolute-filenames --quiet < "$BASE_CPIO")

        mkdir -p "$ROOT/etc" "$ROOT/usr/local/bin" "$ROOT/mnt"
        ln -sf /proc/mounts "$ROOT/etc/mtab"
        cat > "$ROOT/etc/fstab" <<FSTAB
# /etc/fstab: static file system information for hk Debian L6 (DEB_DISK)
UUID=$FS_UUID / ext4 defaults 0 0
FSTAB

        cat > "$ROOT/etc/rc.local" <<'\''RCLOCAL'\''
#!/bin/sh
CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)
for tok in $CMDLINE; do
    case "$tok" in
        hk.epoch=*)
            epoch=${tok#hk.epoch=}
            if [ "$(date +%s)" -lt "$epoch" ]; then
                date -s "@$epoch" >&2
            fi
            ;;
    esac
done
case " $CMDLINE " in
    *" hk.deb=disk-rw "*)
        if [ -x /usr/local/bin/hk-deb-test ]; then
            /usr/local/bin/hk-deb-test disk-rw
        fi
        (sleep 1; /sbin/poweroff) >/dev/null 2>&1 &
        ;;
esac
exit 0
RCLOCAL
        chmod 0755 "$ROOT/etc/rc.local"

        cp "$TOP/tools/debian-guest-test.sh" "$ROOT/usr/local/bin/hk-deb-test"
        chmod 0755 "$ROOT/usr/local/bin/hk-deb-test"

        # 510 MiB ext4 partition with Debian trixie defaults (has_journal,
        # extent, 64bit, metadata_csum, flex_bg, dir_index, etc.).
        truncate -s 510M "$WORK/p1.ext4"
        E2FSPROGS_FAKE_TIME=1700000000 nice "$MKFS_EXT4" -q -F -b 4096 \
            -L hk-debian -U "$FS_UUID" -E "hash_seed=$FS_UUID" \
            -d "$ROOT" "$WORK/p1.ext4" >/dev/null
    ' _ "$TOP" "$BASE_CPIO" "$WORK" "$MKFS_EXT4" "$FS_UUID"

    "$E2FSCK" -fn "$WORK/p1.ext4" >/dev/null

    # Wrap partition 1 in a 512 MiB GPT disk image (p1 at 1 MiB = sector 2048).
    truncate -s 512M "$CACHED_IMG.tmp"
    "$SFDISK" --quiet --no-reread --no-tell-kernel "$CACHED_IMG.tmp" <<EOF
label: gpt
label-id: 6B4D2E10-0000-4000-8000-00000000DE00
unit: sectors
start=2048, size=1044480, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="hk-debian-root", uuid=$PART_UUID
EOF
    dd if="$WORK/p1.ext4" of="$CACHED_IMG.tmp" bs=1M seek=1 conv=notrunc status=none
    mv "$CACHED_IMG.tmp" "$CACHED_IMG"
    rm -rf "$WORK"
    trap - EXIT
else
    echo "debian-disk: cached $CACHED_IMG"
fi

ln -sfn "$CACHED_IMG" "$OUT_IMG"
printf '%s\n' "$HASH" > "$TOP/target/debian/debian-disk-$ARCH.hash"
echo "debian-disk: $OUT_IMG -> 512 MiB GPT ext4 (hash $HASH)"
