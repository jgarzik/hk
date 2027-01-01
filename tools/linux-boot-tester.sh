#!/bin/bash
#
# Differential test: run boot_tester as init on a real Linux kernel in QEMU.
#
# Same initramfs layout and QEMU machine as hk, but booting Ubuntu's generic
# kernel. Tests whose expectations disagree with real Linux FAIL here.
# Needs no root: the kernel .deb is fetched by tools/fetch-deb.sh and
# cached under target/linux-kernel/. Defaults to the native architecture;
# `-a` selects the other one (emulated; kernel fetched from Ubuntu ports).
#
# A PASS is cached (see linux_cache_key): a rerun with the same inputs
# skips the boot. The cache is shared by all worktrees and off on CI.
#
# Usage: tools/linux-boot-tester.sh [-a x86_64|aarch64] [-T timeout_seconds]
# Env:   LINUX_KERNEL=/path/to/vmlinuz  use this kernel instead of Ubuntu's
#        LINUX_RELEASE=noble   Ubuntu release whose linux-image-generic to
#                              boot (CI's runner's), not the host's
#        NO_KVM=1          force TCG even if /dev/kvm works (as on CI)
#        LINUX_NOCACHE=1   boot even if this PASS is cached
#        LINUX_CACHE_DIR   cache (default ~/.cache/hk-linux-check)
#        QEMU_LOG_DIR      serial log directory (default target/qemu)
#        QEMU_SMP          guest CPUs (default 4)
#        QEMU_MEM          guest RAM (default 512M)
#        HK_CMDLINE        extra kernel parameters (make BENCH=1: hk.bench)

set -euo pipefail

cd "$(dirname "$0")/.."
TOP=$PWD

TIMEOUT=120
SMP=${QEMU_SMP:-4}
MEM=${QEMU_MEM:-512M}
ARCH=$(uname -m)
while getopts "a:T:" opt; do
    case $opt in
        a) ARCH=$OPTARG ;;
        T) TIMEOUT=$OPTARG ;;
        *) echo "Usage: $0 [-a x86_64|aarch64] [-T seconds]"; exit 1 ;;
    esac
done
NATIVE=false
[ "$ARCH" = "$(uname -m)" ] && NATIVE=true

case "$ARCH" in
    x86_64)
        ARCH=x86_64; DEB_ARCH=amd64; QEMU_BIN=qemu-system-x86_64
        QEMU_MACHINE=(-cpu max -vga std)
        CONSOLE=ttyS0
        # COM2 (ttyS1) goes nowhere, as in run-qemu.sh: a non-console tty
        SERIAL2=(-serial null)
        ;;
    aarch64)
        ARCH=aarch64; DEB_ARCH=arm64; QEMU_BIN=qemu-system-aarch64
        # neoverse-n1 (ARMv8.2, PAN) matches run-qemu.sh and avoids QEMU TCG's
        # software QARMA5 pointer-authentication overhead under -cpu max
        QEMU_MACHINE=(-machine virt,gic-version=3 -cpu neoverse-n1)
        CONSOLE=ttyAMA0
        SERIAL2=()
        ;;
    *) echo "Unsupported architecture: $ARCH"; exit 1 ;;
esac

# Verified .deb downloads (native apt or Ubuntu archive/ports)
. tools/fetch-deb.sh

# The host's apt has the packages of its own release, native arch only
USE_APT=false
$NATIVE && [ -z "${LINUX_RELEASE:-}" ] && USE_APT=true

# Per Ubuntu release, so the host's and CI's kernels boot side by side
REL=${LINUX_RELEASE:+-$LINUX_RELEASE}
WORK=target/linux-test-$ARCH$REL
QEMU_LOG_DIR=${QEMU_LOG_DIR:-$TOP/target/qemu}
SERIAL_LOG=$QEMU_LOG_DIR/serial_linux_$ARCH$REL.log
mkdir -p "$WORK" "$QEMU_LOG_DIR"

# Kernel: Ubuntu generic, fetched once per version
if [ -z "${LINUX_KERNEL:-}" ]; then
    if [ -n "${LINUX_RELEASE:-}" ]; then
        # Another release's kernel: its archive index, verified
        export UBUNTU_CODENAME=$LINUX_RELEASE
        read -r KVER PKGVER < <(archive_kernel "$DEB_ARCH")
        [ -n "${PKGVER:-}" ] || exit 1
    else
        KVER=$(apt-cache depends linux-image-generic | grep -o 'linux-image-[0-9][^ ]*-generic' | head -1)
        KVER=${KVER#linux-image-}
        PKGVER=$(apt-cache show "linux-image-$KVER" | sed -n 's/^Version: //p' | head -1)
    fi
    KDIR=target/linux-kernel/$DEB_ARCH/$KVER
    LINUX_KERNEL=$KDIR/boot/vmlinuz-$KVER
    mkdir -p "$KDIR"
    exec 8>"$KDIR/.fetch.lock"
    flock 8
    if [ ! -f "$LINUX_KERNEL" ]; then
        echo "Fetching Linux $KVER ($DEB_ARCH)..."
        # One of an interrupted run, under the other name
        rm -f "$KDIR"/linux-image*.deb
        if $USE_APT; then
            fetch_deb "linux-image-$KVER" "$DEB_ARCH" "$KDIR/linux-image.deb"
        else
            # Foreign arch: same version from the ports archive (no multiarch needed)
            fetch_deb "linux-image-unsigned-$KVER" "$DEB_ARCH" "$KDIR/linux-image.deb" "$PKGVER"
        fi
        dpkg-deb -x "$KDIR"/linux-image*.deb "$KDIR"
    fi
    exec 8>&-
fi
echo "Kernel: $LINUX_KERNEL"

# arm64 EFI zboot (Ubuntu 26.04 and later): QEMU's -kernel loads only
# gzip payloads, so unpack the zstd one. Header: "zimg" at 4, payload
# offset and size (le32) at 8 and 12, compression name at 24.
if [ "$(dd if="$LINUX_KERNEL" bs=1 skip=4 count=4 status=none | tr -d '\0')" = zimg ]; then
    le32() { od -An -tu4 -j"$1" -N4 --endian=little "$LINUX_KERNEL" | tr -d ' '; }
    comp=$(dd if="$LINUX_KERNEL" bs=1 skip=24 count=8 status=none | tr -d '\0')
    [ "$comp" = zstd ] || [ "$comp" = gzip ] || {
        echo "linux-boot-tester: zboot compression $comp unsupported" >&2
        exit 1
    }
    # Named by the zboot file's hash: dpkg-deb keeps package mtimes, so
    # a newer kernel can look older than the last unpack
    img=$WORK/Image-$(sha256sum < "$LINUX_KERNEL" | cut -c1-16)
    if [ ! -f "$img" ]; then
        rm -f "$WORK"/Image-*
        dd if="$LINUX_KERNEL" iflag=skip_bytes,count_bytes bs=1M status=none \
            skip="$(le32 8)" count="$(le32 12)" |
            if [ "$comp" = zstd ]; then zstd -dcq; else gzip -dc; fi > "$img.tmp"
        mv "$img.tmp" "$img"
    fi
    LINUX_KERNEL=$img
    echo "Kernel: unpacked $comp zboot to $LINUX_KERNEL"
fi

# The tests need these built in (no modules in the initramfs): check the
# kernel's config from its linux-buildinfo package (small; fetched once)
if [ -n "${KDIR:-}" ]; then
    CONFIG=$KDIR/usr/lib/linux/$KVER/config
    exec 8>"$KDIR/.fetch.lock"
    flock 8
    if [ ! -f "$CONFIG" ]; then
        rm -f "$KDIR"/linux-buildinfo*.deb
        if $USE_APT; then
            fetch_deb "linux-buildinfo-$KVER" "$DEB_ARCH" "$KDIR/linux-buildinfo.deb"
        else
            fetch_deb "linux-buildinfo-$KVER" "$DEB_ARCH" "$KDIR/linux-buildinfo.deb" "$PKGVER"
        fi
        dpkg-deb -x "$KDIR"/linux-buildinfo*.deb "$KDIR"
    fi
    exec 8>&-
    for opt in VIRTIO_BLK EFI_PARTITION DEVTMPFS VFAT_FS NLS_CODEPAGE_437; do
        if ! grep -qx "CONFIG_$opt=y" "$CONFIG"; then
            echo "Linux $KVER ($DEB_ARCH): CONFIG_$opt is not =y ($CONFIG);"
            echo "the boot tests need it built in"
            exit 1
        fi
    done
fi

# kho=off: kernels with kexec handover (Ubuntu's since 7.0) enable it by
# default, and its scratch areas (200% of the kernel's boot reservations,
# made MIGRATE_CMA: no unmovable allocations) take ~300 of the guest's
# 512 MB when they fit. hk has no such reserve; with it, BPF_PROG_LOAD_BIG's
# ~80 MB of verifier vmalloc can exhaust the rest and the guest panics on
# OOM. Only where the config has KHO: an older kernel would hand the
# unknown parameter to init's environment (INIT_ENV)
KHO_OFF=
if [ -n "${CONFIG:-}" ] && grep -qx "CONFIG_KEXEC_HANDOVER=y" "$CONFIG"; then
    KHO_OFF=kho=off
fi

# Initramfs: host build of boot_tester, same layout as user/Makefile
# (busybox and /etc from tools/busybox-root.sh)
make -s -C user host ARCH=$ARCH
BIN=target/user-host/$ARCH-unknown-linux-gnu/release
ROOT=$WORK/root
rm -rf "$ROOT"
mkdir -p "$ROOT/bin" "$ROOT/mnt"
tools/busybox-root.sh "$ROOT" "$ARCH"
tools/dyn-root.sh "$ROOT" "$ARCH"
cp "$BIN/boot_tester" "$BIN/boot_tester2" "$ROOT/bin/"
ln -sf boot_tester "$ROOT/bin/init"
echo -n "Hello from ramfs!" > "$ROOT/test.txt"

# Stage kernel modules that reference Linux builds as =m so differential
# boot tests (autofs4, dummy, veth, USB/SCSI topology) run on Linux too.
if [ -n "${KDIR:-}" ] && [ -n "${CONFIG:-}" ]; then
    STAGE_MODS=()
    grep -qx "CONFIG_AUTOFS_FS=m" "$CONFIG" && STAGE_MODS+=("autofs4:fs/autofs/autofs4.ko")
    grep -qx "CONFIG_DUMMY=m" "$CONFIG" && STAGE_MODS+=("dummy:drivers/net/dummy.ko")
    grep -qx "CONFIG_VETH=m" "$CONFIG" && STAGE_MODS+=("veth:drivers/net/veth.ko")
    grep -qx "CONFIG_USB_XHCI_PCI_RENESAS=m" "$CONFIG" && STAGE_MODS+=("xhci-pci-renesas:drivers/usb/host/xhci-pci-renesas.ko")
    grep -qx "CONFIG_USB_XHCI_PCI=m" "$CONFIG" && STAGE_MODS+=("xhci-pci:drivers/usb/host/xhci-pci.ko")
    grep -qx "CONFIG_USB_STORAGE=m" "$CONFIG" && STAGE_MODS+=("usb-storage:drivers/usb/storage/usb-storage.ko")
    grep -qx "CONFIG_SATA_AHCI=m" "$CONFIG" && STAGE_MODS+=("libahci:drivers/ata/libahci.ko" "ahci:drivers/ata/ahci.ko")

    # What `ss` reads; inet_diag before the modules that need it
    for m in INET_DIAG:ipv4/inet_diag INET_TCP_DIAG:ipv4/tcp_diag \
        INET_UDP_DIAG:ipv4/udp_diag INET_RAW_DIAG:ipv4/raw_diag \
        UNIX_DIAG:unix/unix_diag PACKET_DIAG:packet/af_packet_diag \
        NETLINK_DIAG:netlink/netlink_diag; do
        grep -qx "CONFIG_${m%%:*}=m" "$CONFIG" && STAGE_MODS+=("${m##*/}:net/${m#*:}.ko")
    done

    # What this kernel has built in is in no package (arm64: libahci)
    BUILTIN=$KDIR/usr/lib/linux/$KVER/modules.builtin
    for i in "${!STAGE_MODS[@]}"; do
        if grep -qx "${STAGE_MODS[i]%%:*}" "$BUILTIN"; then unset "STAGE_MODS[i]"; fi
    done

    MISSING_MODS=false
    for spec in "${STAGE_MODS[@]}"; do
        mname=${spec%%:*}
        [ -f "$KDIR/$mname.ko" ] || MISSING_MODS=true
    done

    if $MISSING_MODS; then
        exec 8>"$KDIR/.fetch.lock"
        flock 8
        NEED_DEB=false
        for spec in "${STAGE_MODS[@]}"; do
            mname=${spec%%:*}
            mrel=${spec#*:}
            mcache="$KDIR/$mname.ko"
            [ -f "$mcache" ] && continue
            hmod="/lib/modules/$KVER/kernel/$mrel"
            if $NATIVE && [ -f "${hmod}.zst" ] && command -v zstd >/dev/null 2>&1; then
                zstd -dcq "${hmod}.zst" > "$mcache.tmp"
                mv "$mcache.tmp" "$mcache"
            elif $NATIVE && [ -f "$hmod" ]; then
                cp "$hmod" "$mcache.tmp"
                mv "$mcache.tmp" "$mcache"
            else
                NEED_DEB=true
            fi
        done
        if $NEED_DEB; then
            MOD_TMP="$WORK/linux-mods"
            rm -rf "$MOD_TMP" && mkdir -p "$MOD_TMP"
            if $USE_APT; then
                fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb"
            else
                fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb" "$PKGVER"
            fi
            dpkg-deb -x "$MOD_TMP"/linux-modules*.deb "$MOD_TMP/ext"
            for spec in "${STAGE_MODS[@]}"; do
                mname=${spec%%:*}
                mcache="$KDIR/$mname.ko"
                [ -f "$mcache" ] && continue
                FOUND_MOD=$(find "$MOD_TMP/ext" -name "$mname.ko*" | head -n 1)
                if [ -n "$FOUND_MOD" ]; then
                    case "$FOUND_MOD" in
                        *.zst) zstd -dcq "$FOUND_MOD" > "$mcache.tmp" ;;
                        *.xz)  xz -dc "$FOUND_MOD" > "$mcache.tmp" ;;
                        *)     cp "$FOUND_MOD" "$mcache.tmp" ;;
                    esac
                    mv "$mcache.tmp" "$mcache"
                fi
            done
            rm -rf "$MOD_TMP"
        fi
        exec 8>&-
    fi

    for spec in "${STAGE_MODS[@]}"; do
        mname=${spec%%:*}
        mcache="$KDIR/$mname.ko"
        if [ -f "$mcache" ]; then
            mkdir -p "$ROOT/lib/modules"
            cp "$mcache" "$ROOT/lib/modules/$mname.ko"
        fi
    done

    # Stage loadable modules plus their transitive .modinfo dependencies
    # (in dependency-first order) so differential tests for overlay, bridge,
    # vxlan, nf_tables, wireguard, sunrpc, nfs, and iscsi_tcp run on Linux too.
    STAGE_MOD_TREES=(
        overlay bridge br_netfilter vxlan
        nf_conntrack nf_tables wireguard
        sunrpc nfs iscsi_tcp
    )
    MISSING_TREES=false
    for m in "${STAGE_MOD_TREES[@]}"; do
        if [ ! -f "$KDIR/$m.order" ]; then
            MISSING_TREES=true
            break
        fi
        while IFS= read -r dep; do
            [ -z "$dep" ] && continue
            [ -f "$KDIR/$dep.ko" ] || { MISSING_TREES=true; break 2; }
        done < "$KDIR/$m.order"
    done

    if $MISSING_TREES; then
        exec 8>"$KDIR/.fetch.lock"
        flock 8
        SRC_MODS=""
        MOD_TMP=""
        if $NATIVE && [ -d "/lib/modules/$KVER/kernel" ]; then
            SRC_MODS="/lib/modules/$KVER/kernel"
        else
            MOD_TMP="$WORK/linux-mod-trees"
            rm -rf "$MOD_TMP" && mkdir -p "$MOD_TMP"
            if $USE_APT; then
                fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb"
            else
                fetch_deb "linux-modules-$KVER" "$DEB_ARCH" "$MOD_TMP/linux-modules.deb" "$PKGVER"
            fi
            dpkg-deb -x "$MOD_TMP"/linux-modules*.deb "$MOD_TMP/ext"
            SRC_MODS="$MOD_TMP/ext"
        fi
        python3 - "$SRC_MODS" "$KDIR" "$BUILTIN" "${STAGE_MOD_TREES[@]}" <<'PY'
import pathlib, re, shutil, subprocess, sys

src_root = pathlib.Path(sys.argv[1])
kdir = pathlib.Path(sys.argv[2])
builtin_path = pathlib.Path(sys.argv[3])
roots = sys.argv[4:]

def norm(name: str) -> str:
    return name.replace("-", "_")

builtin = set()
if builtin_path.exists():
    for line in builtin_path.read_text(errors="ignore").splitlines():
        s = line.strip()
        if s:
            builtin.add(norm(pathlib.Path(s).stem))

index = {}
for p in src_root.rglob("*.ko*"):
    name = p.name
    for suf in (".ko.zst", ".ko.xz", ".ko"):
        if name.endswith(suf):
            index.setdefault(norm(name[: -len(suf)]), p)
            break

def extract_ko(mod: str) -> pathlib.Path | None:
    key = norm(mod)
    dst = kdir / f"{key}.ko"
    if dst.exists():
        return dst
    src = index.get(key)
    if src is None:
        return None
    tmp = kdir / f"{key}.ko.tmp"
    if src.name.endswith(".zst"):
        with open(tmp, "wb") as out:
            subprocess.run(["zstd", "-dcq", str(src)], stdout=out, check=True)
    elif src.name.endswith(".xz"):
        with open(tmp, "wb") as out:
            subprocess.run(["xz", "-dc", str(src)], stdout=out, check=True)
    else:
        shutil.copyfile(src, tmp)
    tmp.replace(dst)
    return dst

def deps_of(ko: pathlib.Path) -> list[str]:
    data = ko.read_bytes()
    m = re.search(rb"(?:\x00|^)depends=([^\x00]*)\x00", data)
    if not m or not m.group(1):
        return []
    return [d for d in m.group(1).decode("ascii", "ignore").split(",") if d]

for root in roots:
    order = []
    seen = set()
    def visit(mod: str):
        key = norm(mod)
        if key in seen or key in builtin:
            return
        seen.add(key)
        ko = extract_ko(key)
        if ko is None:
            return
        for d in deps_of(ko):
            visit(d)
        order.append(key)
    visit(root)
    tmp = kdir / f"{norm(root)}.order.tmp"
    tmp.write_text("".join(f"{m}\n" for m in order))
    tmp.replace(kdir / f"{norm(root)}.order")
PY
        [ -n "$MOD_TMP" ] && rm -rf "$MOD_TMP"
        exec 8>&-
    fi

    mkdir -p "$ROOT/lib/modules"
    for m in "${STAGE_MOD_TREES[@]}"; do
        if [ -f "$KDIR/$m.order" ]; then
            cp "$KDIR/$m.order" "$ROOT/lib/modules/$m.order"
            while IFS= read -r dep; do
                [ -z "$dep" ] && continue
                [ -f "$KDIR/$dep.ko" ] && cp "$KDIR/$dep.ko" "$ROOT/lib/modules/$dep.ko"
            done < "$KDIR/$m.order"
        fi
    done
fi

tools/cpio-test.sh tree "$ROOT"
(cd "$ROOT" && find . | cpio -o -H newc --quiet) > "$WORK/initramfs.cpio"
tools/cpio-test.sh append "$WORK/initramfs.cpio"

# KVM whenever the host can run this arch natively (x86_64 on x86_64,
# aarch64 on an arm64 host such as CI's ubuntu-24.04-arm if it exposes
# /dev/kvm); TCG otherwise
KVM=()
if [ -w /dev/kvm ] && $NATIVE && [ "${NO_KVM:-}" != 1 ]; then
    KVM=(-accel kvm)
    case $ARCH in
        x86_64) QEMU_MACHINE=(-cpu host -vga std) ;;
        aarch64) QEMU_MACHINE=(-machine virt,gic-version=host -cpu host) ;;
    esac
fi

# The virtio test disk, attached like run-qemu.sh does (make disk-image)
DISK=()
if [ -f target/disk.img ]; then
    DISK=(-drive file=target/disk.img,if=none,id=vd0,format=raw,snapshot=on
        -device virtio-blk-pci,drive=vd0,num-queues=2,serial=hk0,disable-legacy=on)
fi

# USB topology: dual xHCI controllers, direct usb-storage on xhci.0, and an
# external usb-hub + downstream usb-storage on xhci2.0 (matching run-qemu.sh)
USB=(
    -device qemu-xhci,id=xhci
    -device usb-kbd,bus=xhci.0
    -device virtio-keyboard-pci,disable-legacy=on
    -device qemu-xhci,id=xhci2
    -device usb-hub,id=hub0,bus=xhci2.0,port=1
)
if [ -f target/vfat.img ]; then
    USB+=(
        -drive id=usbdisk,if=none,format=raw,file=target/vfat.img,snapshot=on
        -device usb-storage,drive=usbdisk,bus=xhci.0
        -drive id=usbdisk2,if=none,format=raw,file=target/vfat.img,snapshot=on
        -device usb-storage,drive=usbdisk2,bus=xhci2.0,port=1.1,removable=on
    )
fi

# SATA disk on an ICH9 AHCI controller (as run-qemu.sh); its driver is
# loaded by the tests that use it
AHCI=(-device ich9-ahci,id=ahci)
if [ -f target/vfat.img ]; then
    AHCI+=(
        -drive id=ahcidisk,if=none,format=raw,file=target/vfat.img,snapshot=on
        -device ide-hd,drive=ahcidisk,bus=ahci.0
    )
fi

# Network: same slirp network as hk (tools/qemu-net.sh); virtio-net is
# built into Ubuntu's generic kernel (CONFIG_VIRTIO_NET=y, VIRTIO_PCI=y on
# amd64 and arm64), so it comes up as eth0 without modules
. tools/qemu-net.sh
qemu_net_args virtio

# Hash of everything that decides the result, hk's kernel sources excluded:
# the sources (user/ workspace, these scripts, Makefile, toolchain pin),
# what gets booted (kernel, its config, initramfs tree; the disk image by
# mkdisk.sh and its tools, as its FAT timestamps differ per build) and
# how (QEMU version, machine/KVM, network, timeout, host kernel)
linux_cache_key() {
    local f files
    files=$(git ls-files -co --exclude-standard -- user Makefile rust-toolchain.toml \
        tools/linux-boot-tester.sh tools/mkdisk.sh tools/busybox-root.sh \
        tools/fetch-deb.sh tools/qemu-net.sh tools/netpeer tools/cpio-test.sh \
        tools/dyn-root.sh | LC_ALL=C sort -u) || return 1
    {
        echo "$ARCH $TIMEOUT $SMP $MEM ${KVM[*]} ${QEMU_MACHINE[*]} ${DISK[*]} ${USB[*]} ${AHCI[*]} ${HK_CMDLINE:-}" &&
            echo "${QEMU_NET[*]//"$TOP"/}" &&
            "$QEMU_BIN" --version &&
            uname -r &&
            for f in $files; do [ ! -f "$f" ] || sha256sum "$f" || return 1; done &&
            sha256sum "$LINUX_KERNEL" ${CONFIG:+"$CONFIG"} &&
            dpkg-query -W fdisk dosfstools mtools util-linux perl &&
            (cd "$ROOT" && find . -printf '%p %y %m %l\n' | LC_ALL=C sort &&
                find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
    } > "$WORK/cache-key" || return 1
    sha256sum < "$WORK/cache-key" | cut -c1-32
}

rm -f "$SERIAL_LOG"
CACHE=
if [ -z "${CI:-}" ] && KEY=$(linux_cache_key); then
    CACHE=${LINUX_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/hk-linux-check}/$ARCH/$KEY
    if [ -f "$CACHE" ] && [ "${LINUX_NOCACHE:-}" != 1 ]; then
        echo "check-linux: cached PASS ($ARCH $KEY)"
        exit 0
    fi
fi

echo "Booting boot_tester on Linux ($([ ${#KVM[@]} = 0 ] && echo TCG || echo KVM), ${TIMEOUT}s timeout)..."
timeout "$TIMEOUT" "$QEMU_BIN" "${KVM[@]}" "${QEMU_MACHINE[@]}" \
    -m "$MEM" -smp "$SMP" -nographic -no-reboot -monitor none "${QEMU_NET[@]}" "${DISK[@]}" "${USB[@]}" "${AHCI[@]}" \
    -kernel "$LINUX_KERNEL" -initrd "$WORK/initramfs.cpio" \
    -append "console=$CONSOLE rdinit=/bin/init panic=-1 quiet $KHO_OFF ${HK_CMDLINE:-}" \
    -serial file:"$SERIAL_LOG" "${SERIAL2[@]}" </dev/null || true

# Verdicts come from the log without kernel messages: a printk
# ("[   66.926307] reboot: Power down") can land inside a line the
# serial port was still sending ("BOOT_COMPLET[ ...] ...\nE")
LOG=$WORK/serial.clean
sed -zE 's/\[ *[0-9]+\.[0-9]+\] [^\n]*\n//g' "$SERIAL_LOG" > "$LOG"
if ! grep -aq "^BOOT_COMPLETE" "$LOG"; then
    echo "Linux boot test FAILED - boot_tester did not finish:"
    tail -20 "$SERIAL_LOG"
    exit 1
fi
FAILS=$(grep -ac FAIL "$LOG" || true)
echo "OK=$(grep -ac ':OK' "$LOG") FAIL=$FAILS SKIP=$(grep -ac ':SKIP' "$LOG")"
if [ "$FAILS" != 0 ]; then
    echo "Linux boot test FAILED - tests disagree with Linux:"
    grep -a FAIL "$LOG"
    exit 1
fi
echo "Linux boot test PASSED"
if [ -n "$CACHE" ]; then
    mkdir -p "${CACHE%/*}"
    grep -ac ':OK' "$LOG" > "$CACHE.$$"
    mv "$CACHE.$$" "$CACHE"
fi
