#!/bin/bash
#
# Build the boot tests' virtio disk image (rootless, deterministic).
#
# 128 MiB, GPT (sfdisk):
#   p1  32 MiB  vfat, label HKDISK, file HKDISK.TXT   (sectors 2048..)
#   p2  64 MiB  swap (mkswap, label hkswap)
#   p3  16 MiB  pattern: 32-bit LE word i = i * 1103515245 + 12345 (mod 2^32)
#   p4  14 MiB  ext4 (has_journal,extent,64bit,metadata_csum,flex_bg,dir_index,inline_data)
# The boot tests attach it read-write with snapshot=on: every run sees
# this pristine image. Needs sfdisk (fdisk), mkfs.vfat (dosfstools),
# mcopy (mtools), mkswap (util-linux), mkfs.ext4/debugfs (e2fsprogs), perl.
#
# Usage: tools/mkdisk.sh [out.img]   (default target/disk.img)

set -euo pipefail

OUT=${1:-target/disk.img}
TMP=$OUT.tmp
P1=1     # MiB offsets
P2=33
P3=97
P4=113

mkdir -p "$(dirname "$OUT")"
rm -rf "$TMP" "$TMP.swap" "$TMP.ext4" "$TMP.ext4dir"
truncate -s 128M "$TMP"

sfdisk --quiet --no-reread --no-tell-kernel "$TMP" <<EOF
label: gpt
label-id: 6B4D2E10-0000-4000-8000-00000000AB01
unit: sectors
start=2048, size=65536, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7, name="HKDISK", uuid=6B4D2E10-0000-4000-8000-000000000001
start=67584, size=131072, type=0657FD6D-A4AB-43C4-84E5-0933C84B4F4F, name="hkswap", uuid=6B4D2E10-0000-4000-8000-000000000002
start=198656, size=32768, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="hkpattern", uuid=6B4D2E10-0000-4000-8000-000000000003
start=231424, size=28672, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="hkext4", uuid=6B4D2E10-0000-4000-8000-000000000004
EOF

# p1: FAT32 with 512-byte clusters (hk's vfat is FAT32-only)
mkfs.vfat -F 32 -s 1 -S 512 -n HKDISK -i 484b4431 --offset $((P1 * 2048)) "$TMP" 32768 >/dev/null 2>&1
echo "hk virtio disk" | mcopy -i "$TMP@@${P1}M" - ::HKDISK.TXT

# p2: swap, made in a file and copied in
truncate -s 64M "$TMP.swap"
mkswap -L hkswap -U 6b4d2e10-0000-4000-8000-0000000000aa "$TMP.swap" >/dev/null 2>&1
dd if="$TMP.swap" of="$TMP" bs=1M seek=$P2 conv=notrunc status=none
rm -f "$TMP.swap"

# p3: the LCG pattern
perl -e 'use integer; binmode STDOUT;
    my $buf = ""; for my $i (0 .. 16 * 1024 * 1024 / 4 - 1) {
        $buf .= pack("V", ($i * 1103515245 + 12345) & 0xffffffff);
        if (length($buf) >= 65536) { print $buf; $buf = ""; }
    } print $buf;' |
    dd of="$TMP" bs=1M seek=$P3 conv=notrunc status=none

# p4: 14 MiB ext4 with modern Debian trixie features (has_journal, extent, 64bit,
# metadata_csum, flex_bg, dir_index, inline_data)
mkdir -p "$TMP.ext4dir/sub/nested" "$TMP.ext4dir/htree"
printf 'hello ext4\n' > "$TMP.ext4dir/hello.txt"
printf 'nested ext4\n' > "$TMP.ext4dir/sub/nested/deep.txt"
ln -s hello.txt "$TMP.ext4dir/fast_link"
ln -s "sub/nested/../../../../sub/nested/../../../../sub/nested/../../../../sub/nested/deep.txt" "$TMP.ext4dir/slow_link"
printf 'shared inode\n' > "$TMP.ext4dir/hard_a"
ln "$TMP.ext4dir/hard_a" "$TMP.ext4dir/hard_b"
perl -e 'binmode STDOUT; for (0..65535) { print chr(($_ * 31 + 7) & 0xff); }' > "$TMP.ext4dir/big.bin"
python3 -c '
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"HEAD-EXT4-SPARSE")
    f.seek(65536)
    f.write(b"TAIL-EXT4-SPARSE")
' "$TMP.ext4dir/sparse.bin"
for i in $(seq -w 0 349); do
    printf 'v%s' "$i" > "$TMP.ext4dir/htree/entry_$i"
done

truncate -s 14M "$TMP.ext4"
MKFS_EXT4=$(command -v mkfs.ext4 || echo /usr/sbin/mkfs.ext4)
DEBUGFS=$(command -v debugfs || echo /usr/sbin/debugfs)
"$MKFS_EXT4" -q -F -b 4096 -L hkext4 \
    -U 6b4d2e10-0000-4000-8000-0000000000e4 \
    -J size=4 \
    -O has_journal,extent,64bit,metadata_csum,flex_bg,dir_index,inline_data \
    -d "$TMP.ext4dir" "$TMP.ext4" >/dev/null
"$DEBUGFS" -w -R 'ea_set hello.txt user.hk "ext4-xattr"' "$TMP.ext4" >/dev/null 2>&1
E2FSCK=$(command -v e2fsck || echo /usr/sbin/e2fsck)
"$E2FSCK" -fyD "$TMP.ext4" >/dev/null 2>&1 || [ $? -le 1 ]
dd if="$TMP.ext4" of="$TMP" bs=1M seek=$P4 conv=notrunc status=none
rm -rf "$TMP.ext4" "$TMP.ext4dir"

mv "$TMP" "$OUT"
echo "Created $OUT"
