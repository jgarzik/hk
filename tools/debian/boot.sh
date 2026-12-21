#!/bin/bash
#
# Boot the Debian trixie sysvinit rootfs on reference Linux or hk in QEMU.
#
# Concatenates a tiny overlay cpio (rebuilt in <1s without touching the
# cached base rootfs) containing /init, /etc/rc2.d/S99hk-probe, and
# /usr/local/bin/hk-deb-test.
#
# Usage:
#   tools/debian/boot.sh --kernel linux|hk --arch x86_64|aarch64 \
#       --mode l0|sh|rcs|full|disk-ro|disk-rw|systemd|systemd-probe|apps [--root <spec>] [--log <path>] [--fsck-after]
#
# Env:
#   DEBIAN_MEM      Guest RAM (default: 1536M)
#   QEMU_SMP        Guest vCPUs (default: 4)
#   TIMEOUT         Boot timeout in seconds (default: 180 on x86_64, 360 on aarch64)
#   NO_KVM=1        Force TCG on x86_64
#   LINUX_RELEASE   Ubuntu release for reference Linux kernel (same as linux-boot-tester.sh)
#   DEBIAN_STRACE=1 Capture strace -f -y -p 1 on reference Linux (default on --mode l0)

set -euo pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
cd "$TOP"

KERNEL_KIND=linux
ARCH=$(uname -m)
MODE=l0
ROOT_SPEC=
LOG_OVERRIDE=
FSCK_AFTER=0

while [ $# -gt 0 ]; do
    case "$1" in
        --kernel)     KERNEL_KIND=$2; shift 2 ;;
        --arch)       ARCH=$2; shift 2 ;;
        --mode)       MODE=$2; shift 2 ;;
        --root)       ROOT_SPEC=$2; shift 2 ;;
        --log)        LOG_OVERRIDE=$2; shift 2 ;;
        --fsck-after) FSCK_AFTER=1; shift ;;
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
STRACE=${DEBIAN_STRACE:-$([ "$KERNEL_KIND" = linux ] && { [ "$MODE" = l0 ] || [ "$MODE" = systemd-probe ]; } && echo 1 || echo 0)}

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
            fetch_deb "linux-image-$KVER" "$DEB_ARCH" "$KDIR/linux-image.deb"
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

IS_DISK=0
IS_SYSTEMD=0
IS_APPS_SYSTEMD=0
if [ "$MODE" = disk-ro ] || [ "$MODE" = disk-rw ]; then
    IS_DISK=1
elif [ "$MODE" = systemd ] || [ "$MODE" = systemd-probe ]; then
    IS_DISK=1
    IS_SYSTEMD=1
elif [ "$MODE" = apps-systemd ]; then
    IS_DISK=1
    IS_SYSTEMD=1
    IS_APPS_SYSTEMD=1
fi

# Ensure base Debian rootfs exists (cached by input hash)
if [ "$IS_APPS_SYSTEMD" = 1 ]; then
    if [ -z "${DEBIAN_BASE_CPIO:-}" ]; then
        "$TOP/tools/debian/apps-systemd-root.sh" "$ARCH" >/dev/null
    fi
    BASE_CPIO=${DEBIAN_BASE_CPIO:-$TOP/target/debian/debian-apps-systemd-$ARCH.cpio}
elif [ "$IS_SYSTEMD" = 1 ]; then
    if [ -z "${DEBIAN_BASE_CPIO:-}" ]; then
        "$TOP/tools/debian/systemd-root.sh" "$ARCH" >/dev/null
    fi
    BASE_CPIO=${DEBIAN_BASE_CPIO:-$TOP/target/debian/debian-systemd-$ARCH.cpio}
else
    if [ -z "${DEBIAN_BASE_CPIO:-}" ]; then
        "$TOP/tools/debian/root.sh" "$ARCH" >/dev/null
    fi
    BASE_CPIO=${DEBIAN_BASE_CPIO:-$TOP/target/debian/debian-$ARCH.cpio}
fi
RUN_DIR=${DEBIAN_RUN_DIR:-$TOP/target/debian}
mkdir -p "$RUN_DIR"
WORK=$(mktemp -d "$RUN_DIR/run-$KERNEL_KIND-$ARCH-$MODE.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

DISK_ARGS=()
DISK_IMG_COPY=
EXTRA_CMDLINE=

if [ "$IS_DISK" = 1 ]; then
    if [ "$IS_APPS_SYSTEMD" = 1 ]; then
        "$TOP/tools/debian/apps-systemd-disk.sh" "$ARCH" >/dev/null
        BASE_DISK="$TOP/target/debian/debian-apps-systemd-$ARCH.img"
    elif [ "$IS_SYSTEMD" = 1 ]; then
        "$TOP/tools/debian/systemd-disk.sh" "$ARCH" >/dev/null
        BASE_DISK="$TOP/target/debian/debian-systemd-$ARCH.img"
    else
        "$TOP/tools/debian/disk.sh" "$ARCH" >/dev/null
        BASE_DISK="$TOP/target/debian/debian-$ARCH.img"
    fi
    if [ "$FSCK_AFTER" = 1 ]; then
        # Writable temporary copy so host e2fsck -fn can verify the ext4
        # partition after the guest shuts down cleanly.
        DISK_IMG_COPY="$WORK/disk-rw.img"
        cp --reflink=auto "$BASE_DISK" "$DISK_IMG_COPY"
        DISK_ARGS=(
            -drive "file=$DISK_IMG_COPY,if=none,id=vd0,format=raw"
            -device "virtio-blk-pci,drive=vd0,num-queues=2,serial=hk0,disable-legacy=on"
        )
    else
        DISK_ARGS=(
            -drive "file=$BASE_DISK,if=none,id=vd0,format=raw,snapshot=on"
            -device "virtio-blk-pci,drive=vd0,num-queues=2,serial=hk0,disable-legacy=on"
        )
    fi

    # Build a standard minimal Linux initramfs (busybox + util-linux blkid +
    # /init resolving root=/dev/*, UUID=, PARTUUID=, mounting ext4, switch_root).
    INITRD_DIR="$WORK/initrd"
    mkdir -p "$INITRD_DIR/proc" "$INITRD_DIR/sys" "$INITRD_DIR/dev" "$INITRD_DIR/newroot" "$INITRD_DIR/lib"
    "$TOP/tools/busybox-root.sh" "$INITRD_DIR" "$ARCH" >/dev/null

    if [ "$ARCH" = x86_64 ]; then
        MULTIARCH=x86_64-linux-gnu
        (cd "$INITRD_DIR" && cpio -id --no-absolute-filenames --quiet \
            usr/sbin/blkid \
            "usr/lib/$MULTIARCH/libc.so.6" \
            "usr/lib/$MULTIARCH/libblkid.so.1" \
            "usr/lib/$MULTIARCH/libblkid.so.1.*" \
            "usr/lib/$MULTIARCH/ld-linux-x86-64.so.2" < "$BASE_CPIO")
        mkdir -p "$INITRD_DIR/lib64"
        cp -L "$INITRD_DIR/usr/lib/$MULTIARCH/ld-linux-x86-64.so.2" "$INITRD_DIR/lib64/ld-linux-x86-64.so.2"
    else
        MULTIARCH=aarch64-linux-gnu
        (cd "$INITRD_DIR" && cpio -id --no-absolute-filenames --quiet \
            usr/sbin/blkid \
            "usr/lib/$MULTIARCH/libc.so.6" \
            "usr/lib/$MULTIARCH/libblkid.so.1" \
            "usr/lib/$MULTIARCH/libblkid.so.1.*" \
            "usr/lib/$MULTIARCH/ld-linux-aarch64.so.1" < "$BASE_CPIO")
        cp -L "$INITRD_DIR/usr/lib/$MULTIARCH/ld-linux-aarch64.so.1" "$INITRD_DIR/lib/ld-linux-aarch64.so.1"
    fi

    cat > "$INITRD_DIR/init" <<'DISK_INIT'
#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

ROOT=
ROOTFSTYPE=ext4
RO_RW=ro
INIT=/sbin/init
INIT_ARG=
for tok in $(cat /proc/cmdline); do
    case "$tok" in
        root=*) ROOT=${tok#root=} ;;
        rootfstype=*) ROOTFSTYPE=${tok#rootfstype=} ;;
        ro) RO_RW=ro ;;
        rw) RO_RW=rw ;;
        init=*) INIT=${tok#init=} ;;
        hk.deb=disk-ro) INIT=/usr/local/bin/hk-deb-test; INIT_ARG=disk-ro ;;
    esac
done

# Standard modalias coldplug for modular PCI and virtio drivers (virtio_pci,
# virtio_blk, virtio_net, e1000) before resolving root=.
for bus in pci virtio; do
    for ma in /sys/bus/"$bus"/devices/*/modalias; do
        [ -r "$ma" ] || continue
        modprobe -q -- "$(cat "$ma")" 2>/dev/null || true
    done
done

resolve_root() {
    case "$1" in
        /dev/*) [ -b "$1" ] && echo "$1" ;;
        UUID=*|PARTUUID=*)
            key=${1%%=*}
            val=$(printf '%s' "${1#*=}" | tr 'A-Z' 'a-z')
            /usr/sbin/blkid -c /dev/null -t "$key=$val" -o device 2>/dev/null | head -n 1
            ;;
    esac
}

DEV=
i=0
    while [ $i -lt 50 ]; do
        DEV=$(resolve_root "$ROOT" || true)
        [ -n "$DEV" ] && [ -b "$DEV" ] && break
        sleep 1
        i=$((i + 1))
    done
if [ -z "$DEV" ] || [ ! -b "$DEV" ]; then
    echo "initramfs: FAILED to resolve root=$ROOT" >&2
    ls -la /dev/vd* >&2 || true
    /usr/sbin/blkid -c /dev/null >&2 || true
    exit 1
fi

mkdir -p /newroot
mount -t "$ROOTFSTYPE" -o "$RO_RW" "$DEV" /newroot

# If initramfs carries /lib/modules/<release> (hk .ko modules or reference
# Linux autofs4.ko), expose it inside /newroot/lib/modules on a tmpfs so
# post-switch_root request_module/modprobe (e.g. fs-vfat, autofs4) works
# without baking kernel-versioned .ko files into the cached disk image.
KREL=$(uname -r)
if [ -d "/lib/modules/$KREL" ] && [ -d /newroot/lib/modules ] && [ ! -d "/newroot/lib/modules/$KREL" ]; then
    mount -t tmpfs -o mode=0755 tmpfs /newroot/lib/modules
    cp -a "/lib/modules/$KREL" "/newroot/lib/modules/$KREL"
fi

# Move devtmpfs into the new root (standard Linux initramfs handoff so /dev/vda*
# and /dev/console are live before PID 1 starts).
mount -o move /dev /newroot/dev
umount /sys /proc
if [ -n "$INIT_ARG" ]; then
    exec /sbin/switch_root /newroot "$INIT" "$INIT_ARG"
else
    exec /sbin/switch_root /newroot "$INIT"
fi
DISK_INIT
    chmod 0755 "$INITRD_DIR/init"

    COMBINED_CPIO="$WORK/initramfs.cpio"
    (cd "$INITRD_DIR" && find . -mindepth 1 | sort | cpio -o -H newc --owner=0:0 --quiet > "$COMBINED_CPIO")
    if [ "$KERNEL_KIND" = hk ]; then
        MOD_CPIO="$TOP/target/modules/$ARCH/modules.cpio"
        if [ "$ARCH" = x86_64 ]; then
            HK_K="$TOP/target/x86_64-unknown-none/release/kernel"
        else
            HK_K="$TOP/target/aarch64-unknown-none-softfloat/release/kernel"
        fi
        if [ ! -f "$MOD_CPIO" ] || [ "$HK_K" -nt "$MOD_CPIO" ]; then
            "$TOP/tools/build-modules.sh" "$ARCH" >/dev/null
        fi
        cat "$MOD_CPIO" >> "$COMBINED_CPIO"
    elif [ "$IS_SYSTEMD" = 1 ]; then
        # Reference Ubuntu kernels build autofs4 as a module (CONFIG_AUTOFS_FS=m).
        # Stage autofs4.ko (+ depmod index) into the initramfs so Linux's
        # mnt-auto.automount unit exercises real autofs4 too.
        AUTOFS_CACHE="$KDIR/autofs4.ko"
        if [ ! -f "$AUTOFS_CACHE" ]; then
            exec 8>"$KDIR/.fetch.lock"
            flock 8
            if [ ! -f "$AUTOFS_CACHE" ]; then
                HOST_AUTOFS="/lib/modules/$KVER/kernel/fs/autofs/autofs4.ko"
                if $NATIVE && [ -f "${HOST_AUTOFS}.zst" ] && command -v zstd >/dev/null 2>&1; then
                    zstd -dcq "${HOST_AUTOFS}.zst" > "$AUTOFS_CACHE.tmp" || { rm -f "$AUTOFS_CACHE.tmp"; exit 1; }
                    mv "$AUTOFS_CACHE.tmp" "$AUTOFS_CACHE"
                elif $NATIVE && [ -f "$HOST_AUTOFS" ]; then
                    cp "$HOST_AUTOFS" "$AUTOFS_CACHE.tmp" || { rm -f "$AUTOFS_CACHE.tmp"; exit 1; }
                    mv "$AUTOFS_CACHE.tmp" "$AUTOFS_CACHE"
                else
                    echo "debian-boot: fetching linux-modules-$KVER ($DEB_ARCH) for autofs4.ko..." >&2
                    MOD_TMP="$WORK/linux-mods"
                    mkdir -p "$MOD_TMP"
                    if $USE_APT; then
                        fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb"
                    else
                        fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb" "$PKGVER"
                    fi
                    dpkg-deb -x "$MOD_TMP"/linux-modules*.deb "$MOD_TMP/ext"
                    FOUND_AUTOFS=$(find "$MOD_TMP/ext" -name 'autofs4.ko*' | head -n 1)
                    if [ -z "$FOUND_AUTOFS" ]; then
                        echo "debian-boot: FAIL: autofs4.ko not found in linux-modules-$KVER" >&2
                        exit 1
                    fi
                    case "$FOUND_AUTOFS" in
                        *.zst) zstd -dcq "$FOUND_AUTOFS" > "$AUTOFS_CACHE.tmp" || { rm -f "$AUTOFS_CACHE.tmp"; exit 1; } ;;
                        *.xz)  xz -dc "$FOUND_AUTOFS" > "$AUTOFS_CACHE.tmp" || { rm -f "$AUTOFS_CACHE.tmp"; exit 1; } ;;
                        *)     cp "$FOUND_AUTOFS" "$AUTOFS_CACHE.tmp" || { rm -f "$AUTOFS_CACHE.tmp"; exit 1; } ;;
                    esac
                    mv "$AUTOFS_CACHE.tmp" "$AUTOFS_CACHE"
                fi
            fi
            exec 8>&-
        fi
        LMOD_STAGE="$WORK/linux-mod-stage"
        mkdir -p "$LMOD_STAGE/lib/modules/$KVER/kernel/fs/autofs"
        cp "$AUTOFS_CACHE" "$LMOD_STAGE/lib/modules/$KVER/kernel/fs/autofs/autofs4.ko"
        : > "$LMOD_STAGE/lib/modules/$KVER/modules.builtin"
        : > "$LMOD_STAGE/lib/modules/$KVER/modules.builtin.modinfo"
        echo "kernel/fs/autofs/autofs4.ko" > "$LMOD_STAGE/lib/modules/$KVER/modules.order"
        if [ "$IS_APPS_SYSTEMD" = 1 ]; then
            BINFMT_CACHE="$KDIR/binfmt_misc.ko"
            if [ ! -f "$BINFMT_CACHE" ]; then
                exec 8>"$KDIR/.fetch.lock"
                flock 8
                if [ ! -f "$BINFMT_CACHE" ]; then
                    HOST_BINFMT="/lib/modules/$KVER/kernel/fs/binfmt_misc.ko"
                    if $NATIVE && [ -f "${HOST_BINFMT}.zst" ] && command -v zstd >/dev/null 2>&1; then
                        zstd -dcq "${HOST_BINFMT}.zst" > "$BINFMT_CACHE.tmp" && mv "$BINFMT_CACHE.tmp" "$BINFMT_CACHE" || rm -f "$BINFMT_CACHE.tmp"
                    elif $NATIVE && [ -f "$HOST_BINFMT" ]; then
                        cp "$HOST_BINFMT" "$BINFMT_CACHE.tmp" && mv "$BINFMT_CACHE.tmp" "$BINFMT_CACHE" || rm -f "$BINFMT_CACHE.tmp"
                    else
                        MOD_TMP="$WORK/linux-mods-binfmt"
                        mkdir -p "$MOD_TMP"
                        if $USE_APT; then
                            fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb"
                        else
                            fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb" "$PKGVER"
                        fi
                        dpkg-deb -x "$MOD_TMP"/linux-modules*.deb "$MOD_TMP/ext"
                        FOUND_BF=$(find "$MOD_TMP/ext" -name 'binfmt_misc.ko*' | head -n 1 || true)
                        if [ -n "$FOUND_BF" ]; then
                            case "$FOUND_BF" in
                                *.zst) zstd -dcq "$FOUND_BF" > "$BINFMT_CACHE.tmp" ;;
                                *.xz)  xz -dc "$FOUND_BF" > "$BINFMT_CACHE.tmp" ;;
                                *)     cp "$FOUND_BF" "$BINFMT_CACHE.tmp" ;;
                            esac && mv "$BINFMT_CACHE.tmp" "$BINFMT_CACHE" || rm -f "$BINFMT_CACHE.tmp"
                        fi
                    fi
                fi
                exec 8>&-
            fi
            if [ -f "$BINFMT_CACHE" ]; then
                cp "$BINFMT_CACHE" "$LMOD_STAGE/lib/modules/$KVER/kernel/fs/binfmt_misc.ko"
                echo "kernel/fs/binfmt_misc.ko" >> "$LMOD_STAGE/lib/modules/$KVER/modules.order"
            fi
        fi
        DEPMOD=$(command -v depmod || echo /usr/sbin/depmod)
        "$DEPMOD" -b "$LMOD_STAGE" -a "$KVER"
        (cd "$LMOD_STAGE" && find lib | sort | cpio -o -H newc --owner=0:0 --quiet >> "$COMBINED_CPIO")
    fi

    if [ -z "$ROOT_SPEC" ]; then
        if [ "$IS_APPS_SYSTEMD" = 1 ]; then
            ROOT_SPEC="PARTUUID=6b4d2e10-0000-4000-8000-000000006d03"
        elif [ "$IS_SYSTEMD" = 1 ]; then
            ROOT_SPEC="PARTUUID=6b4d2e10-0000-4000-8000-000000005d03"
        elif [ "$MODE" = disk-ro ]; then
            ROOT_SPEC="PARTUUID=6b4d2e10-0000-4000-8000-00000000de01"
        else
            ROOT_SPEC="UUID=6b4d2e10-0000-4000-8000-00000000de04"
        fi
    fi
    EXTRA_CMDLINE="root=$ROOT_SPEC rootfstype=ext4 ro"
    if [ "$IS_APPS_SYSTEMD" = 1 ] && [ -n "${DEBIAN_APPS:-}" ]; then
        APPS_CSV=$(printf '%s' "$DEBIAN_APPS" | tr ' ' ',')
        EXTRA_CMDLINE="$EXTRA_CMDLINE hk.apps=$APPS_CSV"
    fi
    if [ "$MODE" = disk-rw ]; then
        EXTRA_CMDLINE="$EXTRA_CMDLINE hk.epoch=$(date +%s)"
        QEMU_NET_EXTRA="${QEMU_NET_EXTRA:+$QEMU_NET_EXTRA,}guestfwd=tcp:10.0.2.100:3142-cmd:python3 -I $TOP/tools/netpeer/apt.py"
    fi
else
    # Build tiny overlay cpio (/init, /etc/rc.local, /usr/local/bin/hk-deb-test)
    OVERLAY_DIR="$WORK/overlay"
    mkdir -p "$OVERLAY_DIR/etc" "$OVERLAY_DIR/usr/local/bin"

    cat > "$OVERLAY_DIR/init" <<'INIT'
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

# Coldplug modular PCI and virtio drivers (virtio_pci, virtio_net, e1000)
# before sysvinit networking configures eth0.
if command -v modprobe >/dev/null 2>&1; then
    for bus in pci virtio; do
        for ma in /sys/bus/"$bus"/devices/*/modalias; do
            [ -r "$ma" ] || continue
            modprobe -q -- "$(cat "$ma")" 2>/dev/null || true
        done
    done
fi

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
    *" hk.deb=apps "*)
        # The application ladder (tools/debian/apps.sh)
        hostname -F /etc/hostname
        ip link set lo up
        mkdir -p /dev/pts /dev/shm
        mount -t devpts -o ptmxmode=666 devpts /dev/pts
        mount -t tmpfs tmpfs /dev/shm
        # What udev would make
        ln -s /proc/self/fd /dev/fd
        APPS=$(cat /etc/hk-apps) /usr/local/bin/hk-app-test
        # The image has no init system, so no poweroff: reboot(2)
        sync
        perl -e 'syscall($ARGV[0], 0xfee1dead, 672274793, 0x4321fedc, 0)' \
            "$([ "$(uname -m)" = aarch64 ] && echo 142 || echo 169)"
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

    if [ -f "$TOP/tools/debian/guest-test.sh" ]; then
        cp "$TOP/tools/debian/guest-test.sh" "$OVERLAY_DIR/usr/local/bin/hk-deb-test"
        chmod 0755 "$OVERLAY_DIR/usr/local/bin/hk-deb-test"
    fi

    if [ "$MODE" = apps ]; then
        cp "$TOP/tools/debian/apps-test.sh" "$OVERLAY_DIR/usr/local/bin/hk-app-test"
        printf '%s\n' "${DEBIAN_APPS:-}" > "$OVERLAY_DIR/etc/hk-apps"
    fi

    if [ "$MODE" = full ]; then
        # Generic arm64 Linux can start at the Unix epoch without an RTC driver.
        # Supply a lower bound for APT's signature checks on both kernels.
        date +%s > "$OVERLAY_DIR/etc/hk-epoch"
        QEMU_NET_EXTRA="${QEMU_NET_EXTRA:+$QEMU_NET_EXTRA,}guestfwd=tcp:10.0.2.100:3142-cmd:python3 -I $TOP/tools/netpeer/apt.py"
    fi

    if [ "$KERNEL_KIND" = hk ]; then
        MOD_CPIO="$TOP/target/modules/$ARCH/modules.cpio"
        if [ "$ARCH" = x86_64 ]; then
            HK_K="$TOP/target/x86_64-unknown-none/release/kernel"
        else
            HK_K="$TOP/target/aarch64-unknown-none-softfloat/release/kernel"
        fi
        if [ ! -f "$MOD_CPIO" ] || [ "$HK_K" -nt "$MOD_CPIO" ]; then
            "$TOP/tools/build-modules.sh" "$ARCH" >/dev/null
        fi
        # Debian trixie is usr-merged (/lib -> usr/lib); stage modules under
        # usr/lib/modules so unpacking never collides with the /lib symlink.
        mkdir -p "$OVERLAY_DIR/usr"
        (cd "$OVERLAY_DIR/usr" && cpio -id --no-absolute-filenames --quiet < "$MOD_CPIO")
    fi

    OVERLAY_CPIO="$WORK/overlay.cpio"
    (cd "$OVERLAY_DIR" && find . -mindepth 1 | sort | cpio -o -H newc --owner=0:0 --quiet > "$OVERLAY_CPIO")

    COMBINED_CPIO="$WORK/initramfs.cpio"
    cat "$BASE_CPIO" "$OVERLAY_CPIO" > "$COMBINED_CPIO"
fi

. "$TOP/tools/qemu-net.sh"
qemu_net_args "${NIC:-virtio}"

SERIAL_LOG=${LOG_OVERRIDE:-$RUN_DIR/serial-$KERNEL_KIND-$ARCH-$MODE.log}
if [ "$IS_SYSTEMD" = 1 ]; then
    STRACE_LOG="$TOP/target/debian/strace-systemd-$ARCH.log"
else
    STRACE_LOG="$TOP/target/debian/strace-$ARCH.log"
fi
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

    CMDLINE="console=$CONSOLE rdinit=/init hk.deb=$MODE $EXTRA_CMDLINE $KHO_OFF"
    if [ "$STRACE" = 1 ]; then
        rm -f "$STRACE_LOG"
        CMDLINE="$CMDLINE hk.strace=1"
        if [ "$MODE" = systemd ]; then
            CMDLINE="$CMDLINE init=/usr/local/sbin/hk-init-strace"
        fi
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
        "${DISK_ARGS[@]}"
        "${QEMU_NET[@]}"
    )

    echo "debian-boot: booting Debian ($ARCH, mode=$MODE) on Linux ($KVER, mem=$MEM)..."
    timeout "$TIMEOUT" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null || {
        if [ "$MODE" = full ] || [ "$MODE" = disk-rw ] || [ "$MODE" = disk-ro ] || [ "$MODE" = systemd ] || [ "$MODE" = systemd-probe ] || [ "$MODE" = apps-systemd ]; then
            echo "debian-boot: FAIL: Linux QEMU timed out or exited non-zero ($SERIAL_LOG)" >&2
            exit 1
        fi
    }
    if [ "$FSCK_AFTER" = 1 ] && [ -n "$DISK_IMG_COPY" ]; then
        E2FSCK=$(command -v e2fsck || echo /usr/sbin/e2fsck)
        if [ "$IS_APPS_SYSTEMD" = 1 ]; then
            dd if="$DISK_IMG_COPY" of="$WORK/root.after.ext4" bs=1M skip=101 count=2456 status=none
        elif [ "$IS_SYSTEMD" = 1 ]; then
            dd if="$DISK_IMG_COPY" of="$WORK/root.after.ext4" bs=1M skip=101 count=664 status=none
        else
            dd if="$DISK_IMG_COPY" of="$WORK/root.after.ext4" bs=1M skip=1 count=510 status=none
        fi
        if "$E2FSCK" -fn "$WORK/root.after.ext4"; then
            echo "debian-boot: e2fsck -fn PASS (linux $ARCH, mode=$MODE)"
        else
            echo "debian-boot: FAIL: e2fsck -fn found errors after $MODE on linux $ARCH" >&2
            exit 1
        fi
    fi

    if [ "$MODE" = systemd-probe ] && [ "$STRACE" = 1 ] && [ -s "$STRACE_LOG" ]; then
        nice python3 "$TOP/tools/debian/manifest.py" \
            "$STRACE_LOG" \
            --arch "$ARCH" \
            --out "$TOP/target/debian/manifest-systemd-$ARCH.txt" \
            --linux-enoent "$TOP/target/debian/linux-enoent-systemd-$ARCH.txt"
    fi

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
            nice python3 "$TOP/tools/debian/manifest.py" \
                "$STRACE_LOG" \
                --arch "$ARCH" \
                --out "$TOP/target/debian/manifest-$ARCH.txt" \
                --linux-enoent "$TOP/target/debian/linux-enoent-$ARCH.txt"
        fi
    fi
else
    # Boot on hk; omit tp_printk in mode=systemd/apps-systemd so concurrent compat trace
    # printks from systemd daemons cannot split guest verification lines.
    if [ "$MODE" = systemd ] || [ "$MODE" = apps-systemd ]; then
        HK_CMDLINE="console=$CONSOLE rdinit=/init hk.deb=$MODE $EXTRA_CMDLINE"
    else
        HK_CMDLINE="console=$CONSOLE rdinit=/init hk.deb=$MODE $EXTRA_CMDLINE trace_event=compat tp_printk"
    fi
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
        QEMU_ARGS+=(-serial "file:$SERIAL_LOG" -serial null "${DISK_ARGS[@]}" "${QEMU_NET[@]}")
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
            "${DISK_ARGS[@]}"
            "${QEMU_NET[@]}"
        )
    fi

    echo "debian-boot: booting Debian ($ARCH, mode=$MODE) on hk (mem=$MEM)..."
    timeout "$TIMEOUT" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null || {
        if [ "$MODE" = full ] || [ "$MODE" = disk-rw ] || [ "$MODE" = disk-ro ] || [ "$MODE" = systemd ] || [ "$MODE" = apps-systemd ]; then
            echo "debian-boot: FAIL: QEMU timed out or exited non-zero ($SERIAL_LOG)" >&2
            exit 1
        fi
    }
    echo "debian-boot: hk serial log -> $SERIAL_LOG"
    if [ "$FSCK_AFTER" = 1 ] && [ -n "$DISK_IMG_COPY" ]; then
        E2FSCK=$(command -v e2fsck || echo /usr/sbin/e2fsck)
        if [ "$IS_APPS_SYSTEMD" = 1 ]; then
            dd if="$DISK_IMG_COPY" of="$WORK/root.after.ext4" bs=1M skip=101 count=2456 status=none
        elif [ "$IS_SYSTEMD" = 1 ]; then
            dd if="$DISK_IMG_COPY" of="$WORK/root.after.ext4" bs=1M skip=101 count=664 status=none
        else
            dd if="$DISK_IMG_COPY" of="$WORK/root.after.ext4" bs=1M skip=1 count=510 status=none
        fi
        if "$E2FSCK" -fn "$WORK/root.after.ext4"; then
            echo "debian-boot: e2fsck -fn PASS ($ARCH, mode=$MODE)"
        else
            echo "debian-boot: FAIL: e2fsck -fn found errors after $MODE on $ARCH" >&2
            exit 1
        fi
    fi
fi
