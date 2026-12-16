#!/bin/bash
#
# Build a deterministic 768 MiB GPT disk image from the cached Debian trixie
# systemd rootfs cpio (rootless via fakeroot + mkfs.ext4 -d + mkfs.vfat + mkswap),
# cached by input hash under DEBIAN_CACHE_DIR (default ~/.cache/hk-debian).
#
# Partition layout (sfdisk GPT):
#   p1   36 MiB  vfat ESP (label HK-ESP, UUID=6B4D-2E01,
#                          PARTUUID=6b4d2e10-0000-4000-8000-000000005d01)
#   p2   64 MiB  swap     (label hk-swap, UUID=6b4d2e10-0000-4000-8000-000000005a02,
#                          PARTUUID=6b4d2e10-0000-4000-8000-000000005d02)
#   p3  664 MiB  ext4     (label hk-debian-sd,
#                          UUID=6b4d2e10-0000-4000-8000-000000005d04,
#                          PARTUUID=6b4d2e10-0000-4000-8000-000000005d03)
#
# Usage: tools/debian-systemd-disk.sh <x86_64|aarch64>
# Env:   DEBIAN_CACHE_DIR  Shared cache dir (default: ~/.cache/hk-debian)
#        DEBIAN_NOCACHE=1  Rebuild even when cached

set -euo pipefail

TOP=$(cd "$(dirname "$0")/.." && pwd)
ARCH=${1:-$(uname -m)}
case "$ARCH" in
    x86_64|amd64)   ARCH=x86_64;  DEB_ARCH=amd64 ;;
    aarch64|arm64)  ARCH=aarch64; DEB_ARCH=arm64 ;;
    *) echo "debian-systemd-disk: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

# Ensure base Debian systemd rootfs cpio exists first.
"$TOP/tools/debian-systemd-root.sh" "$ARCH" >/dev/null
BASE_CPIO="$TOP/target/debian/debian-systemd-$ARCH.cpio"
BASE_HASH=$(cat "$TOP/target/debian/debian-systemd-$ARCH.hash")

MKFS_EXT4=$(command -v mkfs.ext4 || echo /usr/sbin/mkfs.ext4)
MKFS_VFAT=$(command -v mkfs.vfat || echo /usr/sbin/mkfs.vfat)
MKSWAP=$(command -v mkswap || echo /usr/sbin/mkswap)
E2FSCK=$(command -v e2fsck || echo /usr/sbin/e2fsck)
SFDISK=$(command -v sfdisk || echo /usr/sbin/sfdisk)
for tool in fakeroot cpio mmd mcopy "$MKFS_EXT4" "$MKFS_VFAT" "$MKSWAP" "$E2FSCK" "$SFDISK"; do
    if ! command -v "$tool" >/dev/null 2>&1 && [ ! -x "$tool" ]; then
        echo "debian-systemd-disk: missing required tool '$tool'" >&2
        exit 1
    fi
done

CACHE_DIR=${DEBIAN_CACHE_DIR:-$HOME/.cache/hk-debian}
ESP_PART_UUID="6b4d2e10-0000-4000-8000-000000005d01"
ESP_FS_ID="6b4d2e01"
ESP_FS_UUID="6B4D-2E01"
SWAP_PART_UUID="6b4d2e10-0000-4000-8000-000000005d02"
SWAP_UUID="6b4d2e10-0000-4000-8000-000000005a02"
ROOT_PART_UUID="6b4d2e10-0000-4000-8000-000000005d03"
ROOT_FS_UUID="6b4d2e10-0000-4000-8000-000000005d04"

HASH=$( (
    printf 'v1\n%s\n%s\n%s\n%s\n%s\n%s\n' \
        "$DEB_ARCH" "$BASE_HASH" "$ESP_FS_UUID" "$SWAP_UUID" "$ROOT_PART_UUID" "$ROOT_FS_UUID"
    "$MKFS_EXT4" -V 2>&1 | head -2
    cat "$TOP/tools/debian-systemd-disk.sh" "$TOP/tools/debian-systemd-test.sh"
) | sha256sum | cut -c1-16 )

mkdir -p "$CACHE_DIR" "$TOP/target/debian"
CACHED_IMG="$CACHE_DIR/debian-systemd-disk-$DEB_ARCH-$HASH.img"
OUT_IMG="$TOP/target/debian/debian-systemd-$ARCH.img"

exec 9>"$CACHED_IMG.lock"
flock 9
if [ "${DEBIAN_NOCACHE:-0}" = 1 ] || [ ! -s "$CACHED_IMG" ]; then
    echo "debian-systemd-disk: building 768 MiB GPT systemd disk image ($DEB_ARCH, hash $HASH)..."
    WORK=$(mktemp -d "${TMPDIR:-/tmp}/hk-debian-sd-disk.XXXXXX")
    trap 'rm -rf "$WORK" "$CACHED_IMG.tmp"' EXIT

    # 1. Partition 1: 36 MiB FAT32 ESP with /EFI/hk/sentinel.txt
    truncate -s 36M "$WORK/p1.vfat"
    "$MKFS_VFAT" -F 32 -i "$ESP_FS_ID" -n "HK-ESP" "$WORK/p1.vfat" >/dev/null
    mmd -i "$WORK/p1.vfat" ::/EFI ::/EFI/hk
    printf 'hk-esp-ok\n' > "$WORK/sentinel.txt"
    mcopy -i "$WORK/p1.vfat" "$WORK/sentinel.txt" ::/EFI/hk/sentinel.txt

    # 2. Partition 2: 64 MiB Linux swap
    truncate -s 64M "$WORK/p2.swap"
    chmod 0600 "$WORK/p2.swap"
    "$MKSWAP" -L hk-swap -U "$SWAP_UUID" "$WORK/p2.swap" >/dev/null

    # 3. Partition 3: 664 MiB ext4 root with fstab, autofs4 automount unit, and test service
    fakeroot bash -euo pipefail -c '
        TOP=$1; BASE_CPIO=$2; WORK=$3; MKFS_EXT4=$4
        ROOT_FS_UUID=$5; ESP_FS_UUID=$6; SWAP_UUID=$7
        ROOT="$WORK/root"
        mkdir -p "$ROOT"
        (cd "$ROOT" && cpio -id --no-absolute-filenames --quiet < "$BASE_CPIO")

        mkdir -p "$ROOT/etc/systemd/system/multi-user.target.wants" \
                 "$ROOT/etc/systemd/network" \
                 "$ROOT/usr/local/bin" "$ROOT/boot/efi" "$ROOT/mnt/auto" "$ROOT/lib/modules"
        ln -sf /proc/mounts "$ROOT/etc/mtab"
        printf '6b4d2e10000040008000000000005d00\n' > "$ROOT/etc/machine-id"

        cat > "$ROOT/etc/systemd/network/20-eth0.network" <<'\''NETCFG'\''
[Match]
Type=ether

[Network]
DHCP=ipv4
NETCFG

        cat > "$ROOT/etc/fstab" <<FSTAB
# /etc/fstab: static file system information for hk Debian L7 (DEB_SYSTEMD)
UUID=$ROOT_FS_UUID / ext4 defaults 0 0
UUID=$ESP_FS_UUID /boot/efi vfat defaults,iocharset=cp437 0 0
UUID=$SWAP_UUID none swap sw 0 0
FSTAB

        # autofs4 automount unit + backing tmpfs mount unit
        cat > "$ROOT/etc/systemd/system/mnt-auto.mount" <<'\''AUTOMNT'\''
[Unit]
Description=hk autofs4 test backing mount

[Mount]
What=tmpfs
Where=/mnt/auto
Type=tmpfs
Options=mode=0755,size=4m
AUTOMNT

        cat > "$ROOT/etc/systemd/system/mnt-auto.automount" <<'\''AUTOMNT2'\''
[Unit]
Description=hk autofs4 test automount

[Automount]
Where=/mnt/auto
TimeoutIdleSec=60

[Install]
WantedBy=multi-user.target
AUTOMNT2
        ln -sf /etc/systemd/system/mnt-auto.automount \
            "$ROOT/etc/systemd/system/multi-user.target.wants/mnt-auto.automount"

        # Guest verification service (Type=simple so initial boot transaction
        # completes and `systemctl is-system-running` reaches `running`).
        cp "$TOP/tools/debian-systemd-test.sh" "$ROOT/usr/local/bin/hk-systemd-test"
        chmod 0755 "$ROOT/usr/local/bin/hk-systemd-test"

        # Tiny post-switch_root wrapper used only on reference Linux systemd-probe
        # to attach strace to PID 1 before execing /sbin/init (mirrors L0 /init).
        mkdir -p "$ROOT/usr/local/sbin"
        cat > "$ROOT/usr/local/sbin/hk-init-strace" <<'\''STRACEINIT'\''
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
if [ -x /usr/bin/strace ] && [ -c /dev/vport0p1 ]; then
    /usr/bin/strace -f -y -s 96 -e trace=all -o /dev/vport0p1 -p 1 >/dev/null 2>&1 &
    sleep 1
fi
exec /sbin/init
STRACEINIT
        chmod 0755 "$ROOT/usr/local/sbin/hk-init-strace"

        cat > "$ROOT/etc/systemd/system/hk-systemd-test.service" <<'\''UNIT'\''
[Unit]
Description=hk Debian L7 systemd verification
After=multi-user.target systemd-networkd.service mnt-auto.automount
ConditionKernelCommandLine=hk.deb

[Service]
Type=simple
SyslogIdentifier=hk-systemd-test
StandardOutput=journal+console
StandardError=journal+console
ExecStart=/bin/sh -c '\''CMD=$(cat /proc/cmdline); case " $CMD " in *" hk.deb=systemd-probe "*) exec /usr/local/bin/hk-systemd-test probe ;; *" hk.deb=systemd "*) exec /usr/local/bin/hk-systemd-test boot ;; esac; exit 0'\''

[Install]
WantedBy=multi-user.target
UNIT
        ln -sf /etc/systemd/system/hk-systemd-test.service \
            "$ROOT/etc/systemd/system/multi-user.target.wants/hk-systemd-test.service"

        # 664 MiB ext4 root partition
        truncate -s 664M "$WORK/p3.ext4"
        E2FSPROGS_FAKE_TIME=1700000000 nice "$MKFS_EXT4" -q -F -b 4096 \
            -L hk-debian-sd -U "$ROOT_FS_UUID" -E "hash_seed=$ROOT_FS_UUID" \
            -d "$ROOT" "$WORK/p3.ext4" >/dev/null
    ' _ "$TOP" "$BASE_CPIO" "$WORK" "$MKFS_EXT4" "$ROOT_FS_UUID" "$ESP_FS_UUID" "$SWAP_UUID"

    "$E2FSCK" -fn "$WORK/p3.ext4" >/dev/null

    # Wrap all 3 partitions into a 768 MiB GPT disk image:
    #   p1:   1 MiB ..  37 MiB (36 MiB ESP)
    #   p2:  37 MiB .. 101 MiB (64 MiB swap)
    #   p3: 101 MiB .. 765 MiB (664 MiB ext4 root)
    truncate -s 768M "$CACHED_IMG.tmp"
    "$SFDISK" --quiet --no-reread --no-tell-kernel "$CACHED_IMG.tmp" <<EOF
label: gpt
label-id: 6B4D2E10-0000-4000-8000-000000005D00
unit: sectors
start=2048, size=73728, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="hk-esp", uuid=$ESP_PART_UUID
start=75776, size=131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, name="hk-swap", uuid=$SWAP_PART_UUID
start=206848, size=1359872, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="hk-debian-sd-root", uuid=$ROOT_PART_UUID
EOF
    dd if="$WORK/p1.vfat" of="$CACHED_IMG.tmp" bs=1M seek=1 conv=notrunc status=none
    dd if="$WORK/p2.swap" of="$CACHED_IMG.tmp" bs=1M seek=37 conv=notrunc status=none
    dd if="$WORK/p3.ext4" of="$CACHED_IMG.tmp" bs=1M seek=101 conv=notrunc status=none
    mv "$CACHED_IMG.tmp" "$CACHED_IMG"
    rm -rf "$WORK"
    trap - EXIT
else
    echo "debian-systemd-disk: cached $CACHED_IMG"
fi

ln -sfn "$CACHED_IMG" "$OUT_IMG"
printf '%s\n' "$HASH" > "$TOP/target/debian/debian-systemd-disk-$ARCH.hash"
echo "debian-systemd-disk: $OUT_IMG -> 768 MiB GPT (ESP+swap+ext4, hash $HASH)"
