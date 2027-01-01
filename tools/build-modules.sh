#!/bin/bash
#
# Build all hk loadable .ko modules from the separate modules/ workspace
# against the kernel's DWARF-versioned Module.symvers and package them into
# target/modules/<arch>/modules.cpio (/lib/modules/<release>/kernel/...).
#
# Usage: tools/build-modules.sh <x86_64|aarch64>

set -euo pipefail

TOP=$(cd "$(dirname "$0")/.." && pwd)
cd "$TOP"

ARCH=${1:-x86_64}
PROFILE=${2:-release}
RELEASE=6.12.0-hk

case "$ARCH" in
    x86_64|amd64)
        ARCH=x86_64
        RUST_TARGET=x86_64-unknown-none
        AS_CMD=(as --64)
        STRIP_CMD=(strip --strip-debug)
        ;;
    aarch64|arm64)
        ARCH=aarch64
        RUST_TARGET=aarch64-unknown-none-softfloat
        AS_CMD=(aarch64-linux-gnu-as)
        STRIP_CMD=(aarch64-linux-gnu-strip --strip-debug)
        ;;
    *)
        echo "build-modules: unsupported arch '$ARCH'" >&2
        exit 1
        ;;
esac

case "$PROFILE" in
    release)
        SYMVERS="$TOP/target/$RUST_TARGET/Module.symvers"
        KERNEL="$TOP/target/$RUST_TARGET/release/kernel"
        OUT_BASE="$TOP/target/modules/$ARCH"
        ;;
    debug)
        SYMVERS="$TOP/target/$RUST_TARGET/Module-debug.symvers"
        KERNEL="$TOP/target/$RUST_TARGET/debug/kernel"
        OUT_BASE="$TOP/target/modules/$ARCH-debug"
        ;;
    *)
        echo "build-modules: unsupported profile '$PROFILE' (use release or debug)" >&2
        exit 1
        ;;
esac

if [ ! -f "$KERNEL" ]; then
    echo "build-modules: missing kernel $KERNEL (build kernel first)" >&2
    exit 1
fi
if [ ! -f "$SYMVERS" ] || [ "$KERNEL" -nt "$SYMVERS" ]; then
    python3 "$TOP/tools/genmodcrc.py" patch-kernel "$KERNEL" --symvers "$SYMVERS"
fi

HOST_TRIPLE=$(rustc -vV | awk '/^host:/{print $2}')
RUST_LLD="$(rustc --print sysroot)/lib/rustlib/$HOST_TRIPLE/bin/rust-lld"

MOD_WORK="$OUT_BASE/work"
ROOTFS="$OUT_BASE/rootfs"
MOD_DIR="$ROOTFS/lib/modules/$RELEASE/kernel"
WORK_SYMVERS="$OUT_BASE/Module.symvers"

rm -rf "$MOD_WORK" "$ROOTFS"
mkdir -p "$MOD_WORK" "$MOD_DIR"
cp "$SYMVERS" "$WORK_SYMVERS"

# Build all staticlib crates in modules/ in one cargo invocation (from modules/
# so modules/.cargo/config.toml sets KBUILD rustflags and target-dir).
(cd "$TOP/modules" && cargo build --release --target "$RUST_TARGET")

# Ordered list: "<crate_pkg>:<lib_name>:<mod_name>:<subdir>"
# Dependency modules MUST come before their consumers so Module.symvers picks
# up their exported symbols and DWARF CRCs first.
MODULES=(
    "hk-modtest-dep:hk_modtest_dep:hk_modtest_dep:test"
    "hk-modtest:hk_modtest:hk_modtest:test"
    "hk-mod-vfat:hk_mod_vfat:vfat:fs/fat"
    "hk-mod-jbd2:hk_mod_jbd2:jbd2:fs/jbd2"
    "hk-mod-ext4:hk_mod_ext4:ext4:fs/ext4"
    "hk-mod-overlay:hk_mod_overlay:overlay:fs/overlayfs"
    "hk-mod-sunrpc:hk_mod_sunrpc:sunrpc:net/sunrpc"
    "hk-mod-nfs:hk_mod_nfs:nfs:fs/nfs"
    "hk-mod-brd:hk_mod_brd:brd:drivers/block"
    "hk-mod-e1000:hk_mod_e1000:e1000:drivers/net/ethernet/intel/e1000"
    "hk-mod-e1000e:hk_mod_e1000e:e1000e:drivers/net/ethernet/intel/e1000e"
    "hk-mod-r8169:hk_mod_r8169:r8169:drivers/net/ethernet/realtek"
    "hk-mod-virtio:hk_mod_virtio:virtio:drivers/virtio"
    "hk-mod-virtio-pci:hk_mod_virtio_pci:virtio_pci:drivers/virtio"
    "hk-mod-virtio-blk:hk_mod_virtio_blk:virtio_blk:drivers/block"
    "hk-mod-nvme:hk_mod_nvme:nvme:drivers/nvme/host"
    "hk-mod-virtio-net:hk_mod_virtio_net:virtio_net:drivers/net"
    "hk-mod-bridge:hk_mod_bridge:bridge:net/bridge"
    "hk-mod-br-netfilter:hk_mod_br_netfilter:br_netfilter:net/bridge"
    "hk-mod-vxlan:hk_mod_vxlan:vxlan:drivers/net"
    "hk-mod-nf-conntrack:hk_mod_nf_conntrack:nf_conntrack:net/netfilter"
    "hk-mod-nf-tables:hk_mod_nf_tables:nf_tables:net/netfilter"
    "hk-mod-wireguard:hk_mod_wireguard:wireguard:drivers/net/wireguard"
    "hk-mod-scsi:hk_mod_scsi:scsi:drivers/scsi"
    "hk-mod-iscsi-tcp:hk_mod_iscsi_tcp:iscsi_tcp:drivers/scsi"
    "hk-mod-ata:hk_mod_ata:ata:drivers/ata"
    "hk-mod-ahci:hk_mod_ahci:ahci:drivers/ata"
    "hk-mod-usbcore:hk_mod_usbcore:usbcore:drivers/usb/core"
    "hk-mod-xhci-hcd:hk_mod_xhci_hcd:xhci_hcd:drivers/usb/host"
    "hk-mod-usb-storage:hk_mod_usb_storage:usb_storage:drivers/usb/storage"
    "hk-mod-ftdi-sio:hk_mod_ftdi_sio:ftdi_sio:drivers/usb/serial"
    "hk-mod-usbhid:hk_mod_usbhid:usbhid:drivers/hid"
    "hk-mod-virtio-input:hk_mod_virtio_input:virtio_input:drivers/virtio"
    "hk-mod-simpledrm:hk_mod_simpledrm:simpledrm:drivers/gpu/drm/tiny"
    "hk-mod-virtio-gpu:hk_mod_virtio_gpu:virtio_gpu:drivers/gpu/drm/virtio"
)

if [ "$ARCH" = "x86_64" ]; then
    MODULES+=(
        "hk-mod-atkbd:hk_mod_atkbd:atkbd:drivers/input/keyboard"
        "hk-mod-pcspkr:hk_mod_pcspkr:pcspkr:drivers/input/misc"
    )
fi

for spec in "${MODULES[@]}"; do
    IFS=: read -r pkg lib mod subdir <<< "$spec"
    afile="$TOP/target/modules-build/$RUST_TARGET/release/lib${lib}.a"
    pre_o="$MOD_WORK/${mod}.pre.o"
    mod_s="$MOD_WORK/${mod}.mod.S"
    mod_o="$MOD_WORK/${mod}.mod.o"
    raw_ko="$MOD_WORK/${mod}.debug.ko"
    final_ko="$MOD_DIR/$subdir/${mod}.ko"

    mkdir -p "$MOD_DIR/$subdir"

    # 1. Partial relocatable link keeping only code/data reachable from __this_module
    #    (and #[used] SHF_GNU_RETAIN sections: .modinfo, __ksymtab).
    "$RUST_LLD" -flavor gnu -r --gc-sections -u __this_module \
        -T "$TOP/modules/module.lds" "$afile" -o "$pre_o"

    # 2. Validate imports against Module.symvers and emit .mod.S (.modinfo + __versions).
    python3 "$TOP/tools/genmodcrc.py" modpost "$pre_o" \
        --symvers "$WORK_SYMVERS" \
        --name "$mod" \
        --arch "$ARCH" \
        --release "$RELEASE" \
        --out-asm "$mod_s"

    # 3. Assemble .mod.S and link into the relocatable .ko.
    "${AS_CMD[@]}" -o "$mod_o" "$mod_s"
    "$RUST_LLD" -flavor gnu -r -T "$TOP/modules/module.lds" "$pre_o" "$mod_o" -o "$raw_ko"

    # 4. Patch DWARF CRCs into any __ksymtab exported by this module and append to symvers.
    python3 "$TOP/tools/genmodcrc.py" patch-module "$raw_ko" \
        --name "$mod" \
        --symvers "$WORK_SYMVERS"

    # 5. Strip .debug_* sections so initramfs .ko images stay compact.
    cp "$raw_ko" "$final_ko"
    "${STRIP_CMD[@]}" "$final_ko"
    echo "kernel/$subdir/${mod}.ko" >> "$ROOTFS/lib/modules/$RELEASE/modules.order"
done

# Generate standard kmod/busybox module dependency & alias indices with depmod(8).
: > "$ROOTFS/lib/modules/$RELEASE/modules.builtin"
: > "$ROOTFS/lib/modules/$RELEASE/modules.builtin.modinfo"
DEPMOD=$(command -v depmod || echo /usr/sbin/depmod)
"$DEPMOD" -b "$ROOTFS" -a "$RELEASE"

if [[ -n "${FIRMWARE_DIR:-}" ]]; then
    tools/stage-firmware.sh "$FIRMWARE_DIR" "$ROOTFS" "$RELEASE"
fi

# Package /lib/modules/<release>/... into a concatenatable newc cpio archive atomically.
(cd "$ROOTFS" && find lib | sort | cpio -o -H newc --owner=0:0 --quiet > "$OUT_BASE/modules.cpio.tmp")
mv "$OUT_BASE/modules.cpio.tmp" "$OUT_BASE/modules.cpio"
echo "build-modules: packaged $OUT_BASE/modules.cpio (${#MODULES[@]} modules for $ARCH)"
