#!/bin/bash
#
# Boot the Debian trixie sysvinit rootfs on reference Linux or hk in QEMU.
#
# Concatenates a tiny overlay cpio (rebuilt in <1s without touching the
# cached base rootfs) containing /init, /etc/rc2.d/S99hk-probe, and
# /usr/local/bin/hk-deb-test.
#
# Usage:
#   tools/debian-boot.sh --kernel linux|hk --arch x86_64|aarch64 --mode l0|sh|rcs|full
#
# Env:
#   DEBIAN_MEM      Guest RAM (default: 1536M)
#   QEMU_SMP        Guest vCPUs (default: 4)
#   TIMEOUT         Boot timeout in seconds (default: 180 on x86_64, 360 on aarch64)
#   NO_KVM=1        Force TCG on x86_64
#   LINUX_RELEASE   Ubuntu release for reference Linux kernel (same as linux-boot-tester.sh)
#   DEBIAN_STRACE=1 Capture strace -f -y -p 1 on reference Linux (default on --mode l0)

set -euo pipefail

TOP=$(cd "$(dirname "$0")/.." && pwd)
cd "$TOP"

KERNEL_KIND=linux
ARCH=$(uname -m)
MODE=l0

while [ $# -gt 0 ]; do
    case "$1" in
        --kernel) KERNEL_KIND=$2; shift 2 ;;
        --arch)   ARCH=$2; shift 2 ;;
        --mode)   MODE=$2; shift 2 ;;
        -h|--help)
            sed -n '2,18p' "$0"
            exit 0
            ;;
        *) echo "debian-boot: unknown option '$1'" >&2; exit 1 ;;
    esac
done

case "$ARCH" in
    x86_64|amd64)
        ARCH=x86_64; DEB_ARCH=amd64; CONSOLE=ttyS0; QEMU_BIN=qemu-system-x86_64
        DEFAULT_TIMEOUT=180
        ;;
    aarch64|arm64)
        ARCH=aarch64; DEB_ARCH=arm64; CONSOLE=ttyAMA0; QEMU_BIN=qemu-system-aarch64
        DEFAULT_TIMEOUT=360
        ;;
    *) echo "debian-boot: unsupported arch '$ARCH'" >&2; exit 1 ;;
esac

MEM=${DEBIAN_MEM:-1536M}
SMP=${QEMU_SMP:-4}
TIMEOUT=${TIMEOUT:-$DEFAULT_TIMEOUT}
STRACE=${DEBIAN_STRACE:-$([ "$KERNEL_KIND" = linux ] && [ "$MODE" = l0 ] && echo 1 || echo 0)}

if [ "$KERNEL_KIND" = linux ]; then
    . "$TOP/tools/fetch-deb.sh"
    NATIVE=false
    [ "$ARCH" = "$(uname -m)" ] && NATIVE=true
    USE_APT=false
    $NATIVE && [ -z "${LINUX_RELEASE:-}" ] && USE_APT=true

    if [ -n "${LINUX_RELEASE:-}" ]; then
        export UBUNTU_CODENAME=$LINUX_RELEASE
        read -r KVER PKGVER < <(archive_kernel "$DEB_ARCH")
    else
        KVER=$(apt-cache depends linux-image-generic | grep -o 'linux-image-[0-9][^ ]*-generic' | head -1)
        KVER=${KVER#linux-image-}
        PKGVER=$(apt-cache show "linux-image-$KVER" | sed -n 's/^Version: //p' | head -1)
    fi
    KDIR="$TOP/target/linux-kernel/$DEB_ARCH/$KVER"
    LINUX_KERNEL="$KDIR/boot/vmlinuz-$KVER"
    mkdir -p "$KDIR"
    exec 8>"$KDIR/.fetch.lock"
    flock 8
    if [ ! -f "$LINUX_KERNEL" ]; then
        echo "debian-boot: fetching reference Linux $KVER ($DEB_ARCH)..." >&2
        if $USE_APT; then
            (cd "$KDIR" && apt-get download "linux-image-$KVER" >/dev/null)
        else
            fetch_deb "linux-image-unsigned-$KVER" "$DEB_ARCH" "$KDIR/linux-image.deb" "$PKGVER"
        fi
        dpkg-deb -x "$KDIR"/linux-image*.deb "$KDIR"
    fi

    exec 8>&-
    if [ "$MODE" = reference ]; then
        sha256sum "$LINUX_KERNEL"
        exit 0
    fi
fi

# Ensure base Debian rootfs exists (cached by input hash)
if [ -z "${DEBIAN_BASE_CPIO:-}" ]; then
    "$TOP/tools/debian-root.sh" "$ARCH" >/dev/null
fi
BASE_CPIO=${DEBIAN_BASE_CPIO:-$TOP/target/debian/debian-$ARCH.cpio}
RUN_DIR=${DEBIAN_RUN_DIR:-$TOP/target/debian}
mkdir -p "$RUN_DIR"
WORK=$(mktemp -d "$RUN_DIR/run-$KERNEL_KIND-$ARCH-$MODE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

# Build tiny overlay cpio (/init, /etc/rc.local, /usr/local/bin/hk-deb-test)
OVERLAY_DIR="$WORK/overlay"
mkdir -p "$OVERLAY_DIR/etc" "$OVERLAY_DIR/usr/local/bin"

cat > "$OVERLAY_DIR/init" <<'INIT'
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)

case " $CMDLINE " in
    *" hk.deb=full "*)
        # Set the clock before DHCP leases and account checks use it.
        epoch=$(cat /etc/hk-epoch)
        if [ "$(date +%s)" -lt "$epoch" ]; then
            date -s "@$epoch" >&2
        fi
        ;;
    *" hk.deb=sh "*)
        if [ -x /usr/local/bin/hk-deb-test ]; then
            /usr/local/bin/hk-deb-test sh
        fi
        exec /sbin/poweroff -f
        ;;
esac

case " $CMDLINE " in
    *" hk.strace=1 "*)
        if [ -x /usr/bin/strace ] && [ -c /dev/vport0p1 ]; then
            /usr/bin/strace -f -y -s 96 -e trace=all -o /dev/vport0p1 -p 1 >/dev/null 2>&1 &
            # Wait briefly so strace attaches before /sbin/init starts
            sleep 1
        fi
        ;;
esac

exec /sbin/init
INIT
chmod 0755 "$OVERLAY_DIR/init"

cat > "$OVERLAY_DIR/etc/rc.local" <<'RCLOCAL'
#!/bin/sh
CMDLINE=$(cat /proc/cmdline 2>/dev/null || true)
case " $CMDLINE " in
    *" hk.deb=l0 "*)
        echo "HK_DEBIAN_RUNLEVEL2_OK"
        # Let sysvinit spawn serial agetty and print login:, then stop
        # strace cleanly and power off.
        (
            sleep 3
            pkill -TERM strace 2>/dev/null || true
            sleep 1
            /sbin/poweroff -f
        ) >/dev/null 2>&1 &
        ;;
    *" hk.deb=rcs "*)
        echo "HK_DEBIAN_RCS_OK"
        (sleep 1; /sbin/poweroff -f) >/dev/null 2>&1 &
        ;;
    *" hk.deb=full "*)
        if [ -x /usr/local/bin/hk-deb-test ]; then
            /usr/local/bin/hk-deb-test full
        fi
        (sleep 1; /sbin/poweroff) >/dev/null 2>&1 &
        ;;
esac
exit 0
RCLOCAL
chmod 0755 "$OVERLAY_DIR/etc/rc.local"

if [ -f "$TOP/tools/debian-guest-test.sh" ]; then
    cp "$TOP/tools/debian-guest-test.sh" "$OVERLAY_DIR/usr/local/bin/hk-deb-test"
    chmod 0755 "$OVERLAY_DIR/usr/local/bin/hk-deb-test"
fi

if [ "$MODE" = full ]; then
    # Generic arm64 Linux can start at the Unix epoch without an RTC driver.
    # Supply a lower bound for APT's signature checks on both kernels.
    date +%s > "$OVERLAY_DIR/etc/hk-epoch"
    QEMU_NET_EXTRA="${QEMU_NET_EXTRA:+$QEMU_NET_EXTRA,}guestfwd=tcp:10.0.2.100:3142-cmd:python3 -I $TOP/tools/netpeer/apt.py"
fi

OVERLAY_CPIO="$WORK/overlay.cpio"
(cd "$OVERLAY_DIR" && find . -mindepth 1 | sort | cpio -o -H newc --owner=0:0 --quiet > "$OVERLAY_CPIO")

COMBINED_CPIO="$WORK/initramfs.cpio"
cat "$BASE_CPIO" "$OVERLAY_CPIO" > "$COMBINED_CPIO"

. "$TOP/tools/qemu-net.sh"
qemu_net_args "${NIC:-virtio}"

SERIAL_LOG="$RUN_DIR/serial-$KERNEL_KIND-$ARCH-$MODE.log"
STRACE_LOG="$TOP/target/debian/strace-$ARCH.log"
rm -f "$SERIAL_LOG"

if [ "$KERNEL_KIND" = linux ]; then
    # Unpack EFI zboot on arm64 if needed (Ubuntu 26.04+)
    if [ "$(dd if="$LINUX_KERNEL" bs=1 skip=4 count=4 status=none | tr -d '\0')" = zimg ]; then
        le32() { od -An -tu4 -j"$1" -N4 --endian=little "$LINUX_KERNEL" | tr -d ' '; }
        comp=$(dd if="$LINUX_KERNEL" bs=1 skip=24 count=8 status=none | tr -d '\0')
        img="$WORK/Image-$(sha256sum < "$LINUX_KERNEL" | cut -c1-16)"
        if [ ! -f "$img" ]; then
            dd if="$LINUX_KERNEL" iflag=skip_bytes,count_bytes bs=1M status=none \
                skip="$(le32 8)" count="$(le32 12)" |
                if [ "$comp" = zstd ]; then zstd -dcq; else gzip -dc; fi > "$img.tmp"
            mv "$img.tmp" "$img"
        fi
        LINUX_KERNEL=$img
    fi

    KHO_OFF=
    CONFIG="$KDIR/usr/lib/linux/$KVER/config"
    if [ -f "$CONFIG" ] && grep -qx "CONFIG_KEXEC_HANDOVER=y" "$CONFIG"; then
        KHO_OFF=kho=off
    fi

    QEMU_ARGS=(-nographic -no-reboot -smp "$SMP" -m "$MEM")
    if [ "$ARCH" = x86_64 ]; then
        if [ -w /dev/kvm ] && [ "${NO_KVM:-0}" != 1 ]; then
            QEMU_ARGS+=(-enable-kvm -cpu host)
        else
            QEMU_ARGS+=(-cpu max)
        fi
    else
        if [ "$(uname -m)" = aarch64 ] && [ -w /dev/kvm ] && [ "${NO_KVM:-0}" != 1 ]; then
            QEMU_ARGS+=(-accel kvm -machine virt,gic-version=host -cpu host)
        else
            QEMU_ARGS+=(-machine virt,gic-version=3 -cpu max)
        fi
    fi

    CMDLINE="console=$CONSOLE rdinit=/init hk.deb=$MODE $KHO_OFF"
    if [ "$STRACE" = 1 ]; then
        rm -f "$STRACE_LOG"
        CMDLINE="$CMDLINE hk.strace=1"
        QEMU_ARGS+=(
            -device virtio-serial-pci
            -chardev "file,id=strace0,path=$STRACE_LOG"
            -device virtserialport,chardev=strace0,name=strace
        )
    fi

    QEMU_ARGS+=(
        -kernel "$LINUX_KERNEL"
        -initrd "$COMBINED_CPIO"
        -append "$CMDLINE"
        -serial "file:$SERIAL_LOG"
        "${QEMU_NET[@]}"
    )

    echo "debian-boot: booting Debian ($ARCH, mode=$MODE) on Linux ($KVER, mem=$MEM)..."
    timeout "$TIMEOUT" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null || [ "$MODE" != full ]

    if [ "$MODE" = l0 ]; then
        ok=true
        grep -q "HK_DEBIAN_RUNLEVEL2_OK" "$SERIAL_LOG" || {
            echo "debian-boot: FAIL: missing HK_DEBIAN_RUNLEVEL2_OK in $SERIAL_LOG" >&2
            ok=false
        }
        grep -q "login:" "$SERIAL_LOG" || {
            echo "debian-boot: FAIL: missing login: prompt in $SERIAL_LOG" >&2
            ok=false
        }
        if [ "$STRACE" = 1 ]; then
            [ -s "$STRACE_LOG" ] || {
                echo "debian-boot: FAIL: empty strace log $STRACE_LOG" >&2
                ok=false
            }
        fi
        $ok || { tail -n 40 "$SERIAL_LOG" >&2; exit 1; }
        echo "L0 ($ARCH): PASS (runlevel 2 + login prompt on reference Linux)"
        if [ "$STRACE" = 1 ]; then
            nice python3 "$TOP/tools/debian-manifest.py" \
                "$STRACE_LOG" \
                --arch "$ARCH" \
                --out "$TOP/target/debian/manifest-$ARCH.txt" \
                --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt"
        fi
    fi
else
    # Boot on hk with trace_event=compat tp_printk
    HK_CMDLINE="console=$CONSOLE rdinit=/init hk.deb=$MODE trace_event=compat tp_printk"
    if [ "$ARCH" = x86_64 ]; then
        HK_KERNEL="$TOP/target/x86_64-unknown-none/release/kernel"
        [ -f "$HK_KERNEL" ] || nice make build
        ISO_DIR="$WORK/iso"
        rm -rf "$ISO_DIR"
        mkdir -p "$ISO_DIR/boot/grub"
        objcopy --strip-debug "$HK_KERNEL" "$ISO_DIR/boot/kernel"
        ln "$COMBINED_CPIO" "$ISO_DIR/boot/initramfs.cpio" 2>/dev/null || cp "$COMBINED_CPIO" "$ISO_DIR/boot/initramfs.cpio"
        cat > "$ISO_DIR/boot/grub/grub.cfg" <<GRUB
set timeout=0
set default=0
menuentry "hk-debian" {
    multiboot2 /boot/kernel $HK_CMDLINE
    module2 /boot/initramfs.cpio initramfs
    boot
}
GRUB
        ISO="$WORK/hk-debian-x86_64.iso"
        nice grub-mkrescue -o "$ISO" "$ISO_DIR" 2>/dev/null
        QEMU_ARGS=(-cdrom "$ISO" -boot d -nographic -no-reboot -m "$MEM" -smp "$SMP")
        if [ -w /dev/kvm ] && [ "${NO_KVM:-0}" != 1 ]; then
            QEMU_ARGS+=(-enable-kvm -cpu host)
        else
            QEMU_ARGS+=(-cpu max)
        fi
        QEMU_ARGS+=(-serial "file:$SERIAL_LOG" -serial null "${QEMU_NET[@]}")
    else
        HK_ELF="$TOP/target/aarch64-unknown-none-softfloat/release/kernel"
        HK_KERNEL="$WORK/Image"
        [ -f "$HK_ELF" ] || nice make build-arm
        aarch64-linux-gnu-objcopy -O binary "$HK_ELF" "$HK_KERNEL"
        QEMU_ARGS=(-nographic -m "$MEM" -smp "$SMP")
        if [ "$(uname -m)" = aarch64 ] && [ -w /dev/kvm ] && [ "${NO_KVM:-0}" != 1 ]; then
            QEMU_ARGS+=(-accel kvm -machine virt,gic-version=host -cpu host)
        else
            QEMU_ARGS+=(-machine virt,gic-version=3 -cpu neoverse-n1)
        fi
        QEMU_ARGS+=(
            -kernel "$HK_KERNEL"
            -initrd "$COMBINED_CPIO"
            -append "$HK_CMDLINE"
            -serial "file:$SERIAL_LOG"
            "${QEMU_NET[@]}"
        )
    fi

    echo "debian-boot: booting Debian ($ARCH, mode=$MODE) on hk (mem=$MEM)..."
    timeout "$TIMEOUT" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null || [ "$MODE" != full ]
    echo "debian-boot: hk serial log -> $SERIAL_LOG"
fi
