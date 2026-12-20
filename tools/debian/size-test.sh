#!/bin/bash
#
# L0b size test: verify hk boots an initramfs padded to the Debian rootfs's
# size on x86_64 and aarch64, fixing the check-debian memory size (DEBIAN_MEM).
#
# Usage: tools/debian/size-test.sh <x86_64|aarch64>
# Env:   DEBIAN_MEM  Guest RAM (default: 1536M)
#        TIMEOUT     QEMU timeout seconds (default: 120 on x86_64, 240 on aarch64)
#        NO_KVM=1    Force TCG on x86_64

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
cd "$TOP"

ARCH=${1:-$(uname -m)}
case "$ARCH" in
    x86_64|amd64)
        ARCH=x86_64; QEMU_BIN=qemu-system-x86_64; CONSOLE=ttyS0
        DEFAULT_TIMEOUT=120
        ;;
    aarch64|arm64)
        ARCH=aarch64; QEMU_BIN=qemu-system-aarch64; CONSOLE=ttyAMA0
        DEFAULT_TIMEOUT=240
        ;;
    *) echo "debian-size-test: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

MEM=${DEBIAN_MEM:-1536M}
SMP=${QEMU_SMP:-4}
TIMEOUT=${TIMEOUT:-$DEFAULT_TIMEOUT}

"$TOP/tools/debian/root.sh" "$ARCH" >/dev/null
TARGET_BYTES=$(cat "$TOP/target/debian/debian-$ARCH.size")

# Ensure hk kernel + busybox initramfs exist for this arch
if [ "$ARCH" = x86_64 ]; then
    HK_KERNEL="$TOP/target/x86_64-unknown-none/release/kernel"
    BASE_CPIO="$TOP/target/user/initramfs-x86_64.cpio"
    [ -f "$HK_KERNEL" ] || nice make build
    [ -f "$BASE_CPIO" ] || nice make user
else
    HK_ELF="$TOP/target/aarch64-unknown-none-softfloat/release/kernel"
    HK_KERNEL="$TOP/target/debian/Image-l0b-$ARCH"
    BASE_CPIO="$TOP/target/user/initramfs-aarch64.cpio"
    [ -f "$HK_ELF" ] || nice make build-arm
    [ -f "$BASE_CPIO" ] || nice make user-arm
    aarch64-linux-gnu-objcopy -O binary "$HK_ELF" "$HK_KERNEL"
fi

BASE_BYTES=$(stat -c '%s' "$BASE_CPIO")
PAD_BYTES=$(( TARGET_BYTES > BASE_BYTES ? TARGET_BYTES - BASE_BYTES : 1048576 ))

WORK="$TOP/target/debian/l0b-$ARCH"
rm -rf "$WORK"
mkdir -p "$WORK"

# Build a padded newc cpio archive containing /l0b_pad.bin of PAD_BYTES plus
# /init that verifies /l0b_pad.bin and powers off cleanly.
PAD_CPIO="$WORK/pad.cpio"
python3 - "$PAD_CPIO" "$PAD_BYTES" <<'PY'
import os, stat, sys

out_path, pad_bytes = sys.argv[1], int(sys.argv[2])

def write_hdr(fh, ino, mode, size, name):
    nb = name.encode("ascii")
    ns = len(nb) + 1
    hdr = (
        f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{size:08x}{0:08x}{1:08x}{0:08x}{0:08x}{ns:08x}{0:08x}"
    ).encode("ascii")
    fh.write(hdr + nb + b"\0")
    rem = (len(hdr) + ns) & 3
    if rem:
        fh.write(b"\0" * (4 - rem))

init_script = (
    f"#!/bin/busybox sh\n"
    f"sz=$(/bin/busybox stat -c %s /l0b_pad.bin 2>/dev/null || echo 0)\n"
    f"echo \"L0B_PAD_SIZE=$sz EXPECTED={pad_bytes}\"\n"
    f"if [ \"$sz\" = \"{pad_bytes}\" ]; then\n"
    f"    echo \"HK_L0B_SIZE_OK\"\n"
    f"fi\n"
    f"exec /bin/busybox poweroff -f\n"
).encode("ascii")

with open(out_path, "wb") as fh:
    write_hdr(fh, 900001, stat.S_IFREG | 0o755, len(init_script), "init")
    fh.write(init_script)
    if len(init_script) & 3:
        fh.write(b"\0" * (4 - (len(init_script) & 3)))

    write_hdr(fh, 900002, stat.S_IFREG | 0o644, pad_bytes, "l0b_pad.bin")
    zero = b"\0" * (1024 * 1024)
    left = pad_bytes
    while left > 0:
        n = min(left, len(zero))
        fh.write(zero[:n])
        left -= n
    if pad_bytes & 3:
        fh.write(b"\0" * (4 - (pad_bytes & 3)))

    write_hdr(fh, 0, 0, 0, "TRAILER!!!")
    rem = fh.tell() % 512
    if rem:
        fh.write(b"\0" * (512 - rem))
PY

COMBINED="$WORK/initramfs-l0b.cpio"
cat "$BASE_CPIO" "$PAD_CPIO" > "$COMBINED"
TOTAL_MB=$(( ($(stat -c '%s' "$COMBINED") + 1048575) / 1048576 ))

SERIAL_LOG="$TOP/target/debian/serial-l0b-$ARCH.log"
rm -f "$SERIAL_LOG"
CMDLINE="console=$CONSOLE rdinit=/init"

if [ "$ARCH" = x86_64 ]; then
    ISO_DIR="$WORK/iso"
    mkdir -p "$ISO_DIR/boot/grub"
    objcopy --strip-debug "$HK_KERNEL" "$ISO_DIR/boot/kernel"
    ln "$COMBINED" "$ISO_DIR/boot/initramfs.cpio" 2>/dev/null || cp "$COMBINED" "$ISO_DIR/boot/initramfs.cpio"
    cat > "$ISO_DIR/boot/grub/grub.cfg" <<GRUB
set timeout=0
set default=0
menuentry "hk-l0b" {
    multiboot2 /boot/kernel $CMDLINE
    module2 /boot/initramfs.cpio initramfs
    boot
}
GRUB
    ISO="$WORK/hk-l0b-x86_64.iso"
    nice grub-mkrescue -o "$ISO" "$ISO_DIR" 2>/dev/null
    QEMU_ARGS=(-cdrom "$ISO" -boot d -nographic -no-reboot -m "$MEM" -smp "$SMP")
    if [ -w /dev/kvm ] && [ "${NO_KVM:-0}" != 1 ]; then
        QEMU_ARGS+=(-enable-kvm -cpu host)
    else
        QEMU_ARGS+=(-cpu max)
    fi
    QEMU_ARGS+=(-serial "file:$SERIAL_LOG" -serial null)
else
    QEMU_ARGS=(-nographic -m "$MEM" -smp "$SMP")
    if [ "$(uname -m)" = aarch64 ] && [ -w /dev/kvm ] && [ "${NO_KVM:-0}" != 1 ]; then
        QEMU_ARGS+=(-accel kvm -machine virt,gic-version=host -cpu host)
    else
        QEMU_ARGS+=(-machine virt,gic-version=3 -cpu neoverse-n1)
    fi
    QEMU_ARGS+=(
        -kernel "$HK_KERNEL"
        -initrd "$COMBINED"
        -append "$CMDLINE"
        -serial "file:$SERIAL_LOG"
    )
fi

echo "L0b ($ARCH): booting ${TOTAL_MB} MiB padded initramfs on hk (mem=$MEM)..."
timeout "$TIMEOUT" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null || true

if grep -q "HK_L0B_SIZE_OK" "$SERIAL_LOG" && ! grep -q "KERNEL PANIC" "$SERIAL_LOG"; then
    echo "L0b ($ARCH): PASS (${TOTAL_MB} MiB initramfs, mem=$MEM)"
    rm -rf "$WORK"
    exit 0
fi

echo "L0b ($ARCH): FAIL (see $SERIAL_LOG)" >&2
tail -n 40 "$SERIAL_LOG" >&2 || true
exit 1
