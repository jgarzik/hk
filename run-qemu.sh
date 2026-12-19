#!/bin/bash
# Run hk kernel in QEMU (unified for x86-64 and AArch64)
#
# Usage: ./run-qemu.sh [options]
#   --arch ARCH  Select architecture: x86 (default) or arm
#   -d           Enable debug (no reboot on crash)
#   -g           Enable GDB server on port 1234
#   -t           Test mode (exit after timeout, used by make check)
#   -T N         Timeout in seconds for test mode (default: 30)
#   -u           USB serial console mode (x86 only, for make check-usb)
#
# Environment:
#   QEMU_CPU     Override the -cpu model (default: host under KVM; under
#                TCG max on x86, neoverse-n1 on arm), e.g. QEMU_CPU=qemu64.
#                The defaults have SMAP/SMEP (x86) and PAN (arm), so boot
#                tests catch kernel accesses to user memory that bypass the
#                uaccess helpers.
#   NIC          Network card: virtio (default, modern virtio-net-pci) or
#                e1000 or e1000e, e.g. make check NIC=e1000e
#   NO_KVM=1     Force TCG even if /dev/kvm works (KVM: x86 on x86, arm
#                on an arm64 host)
#   UEFI=1       x86: boot a q35 machine with OVMF instead of SeaBIOS on
#                i440FX (package ovmf; OVMF_DIR: its directory)
#   QEMU_LOG_DIR Serial log directory (default: target/qemu in this tree)
#
# Serial output (in $QEMU_LOG_DIR):
#   x86: serial.log (USB serial: usb_serial.log, the console with -u)
#   arm: serial_arm.log

set -e

QEMU_LOG_DIR=${QEMU_LOG_DIR:-$(cd "$(dirname "$0")" && pwd)/target/qemu}
mkdir -p "$QEMU_LOG_DIR"

# Shared network options
. "$(dirname "$0")/tools/qemu-net.sh"

# virtio-blk test disk (make disk-image), shared with
# tools/linux-boot-tester.sh: snapshot=on, so every boot sees the
# pristine image; two queues exercise blk-mq; modern-only like the NIC
# (hk has no legacy virtio)
QEMU_DISK=()
if [ -f target/disk.img ]; then
    QEMU_DISK=(
        -drive file=target/disk.img,if=none,id=vd0,format=raw,snapshot=on
        -device virtio-blk-pci,drive=vd0,num-queues=2,serial=hk0,disable-legacy=on
    )
fi

# Default options
ARCH="x86"
DEBUG_MODE=false
GDB_MODE=false
TEST_MODE=false
TIMEOUT=30
USB_CONSOLE=false

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --arch)
            ARCH="$2"
            shift 2
            ;;
        -d)
            DEBUG_MODE=true
            shift
            ;;
        -g)
            GDB_MODE=true
            shift
            ;;
        -t)
            TEST_MODE=true
            shift
            ;;
        -T)
            TIMEOUT="$2"
            shift 2
            ;;
        -u)
            USB_CONSOLE=true
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--arch x86|arm] [-d] [-g] [-t] [-T seconds] [-u]"
            echo "  --arch ARCH  Architecture: x86 (default) or arm"
            echo "  -d           Debug mode (no reboot on crash)"
            echo "  -g           Enable GDB server on port 1234"
            echo "  -t           Test mode (run with timeout, log to file)"
            echo "  -T seconds   Timeout in seconds (default: 30)"
            echo "  -u           USB serial console mode (x86 only)"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

# Validate architecture
if [[ "$ARCH" != "x86" && "$ARCH" != "arm" ]]; then
    echo "Error: Invalid architecture '$ARCH'. Use 'x86' or 'arm'."
    exit 1
fi

# Architecture-specific configuration
setup_x86_config() {
    QEMU_BIN="qemu-system-x86_64"
    ISO="target/hk-x86_64.iso"
    SERIAL_LOG="$QEMU_LOG_DIR/serial.log"
    USB_SERIAL_LOG="$QEMU_LOG_DIR/usb_serial.log"

    # Check if ISO exists
    if [ ! -f "$ISO" ]; then
        echo "Error: ISO not found at $ISO"
        echo "Run 'make iso' first"
        exit 1
    fi

    # USB serial console mode needs `console=ttyUSB0` on the kernel command line
    # (the standard ISO boots with `console=ttyS0`). Build a small variant ISO
    # in $QEMU_LOG_DIR from target/iso when available.
    if [ "$USB_CONSOLE" = true ] && [ -d "target/iso/boot/grub" ] && command -v grub-mkrescue >/dev/null 2>&1; then
        local usb_stage="$QEMU_LOG_DIR/iso-usb"
        local usb_iso="$QEMU_LOG_DIR/hk-x86_64-usb.iso"
        rm -rf "$usb_stage"
        cp -a target/iso "$usb_stage"
        if grep -q 'console=ttyS0' "$usb_stage/boot/grub/grub.cfg"; then
            sed -i 's|console=ttyS0|console=ttyUSB0|g' "$usb_stage/boot/grub/grub.cfg"
        else
            sed -i 's|multiboot2 /boot/kernel .*|& console=ttyUSB0|' "$usb_stage/boot/grub/grub.cfg"
        fi
        grub-mkrescue -o "$usb_iso" "$usb_stage" 2>/dev/null
        rm -rf "$usb_stage"
        ISO="$usb_iso"
    fi

    # Base QEMU arguments
    # Use KVM if available for proper CPU feature support (invtsc)
    # Fall back to TCG (software emulation) if KVM not available or NO_KVM=1
    if [ -w /dev/kvm ] && [ "${NO_KVM:-}" != 1 ]; then
        QEMU_ARGS=(
            -enable-kvm
            -cpu "${QEMU_CPU:-host}"
            -cdrom "$ISO"
            -boot d
            -vga std
            -nographic
            -m "${QEMU_MEM:-512M}"
            -smp "${QEMU_SMP:-4}"
        )
    else
        QEMU_ARGS=(
            # TCG: max has SMAP/SMEP, keeping SMAP coverage in CI
            -cpu "${QEMU_CPU:-max}"
            -cdrom "$ISO"
            -boot d
            -vga std
            -nographic
            -m "${QEMU_MEM:-512M}"
            -smp "${QEMU_SMP:-4}"
        )
    fi

    if [ "${UEFI:-}" = 1 ]; then
        setup_uefi
    fi

    # Serial configuration
    if [ "$USB_CONSOLE" = true ]; then
        # USB serial console mode: USB serial is primary, standard serial disabled
        QEMU_ARGS+=(
            -serial null
            -serial null
            -device qemu-xhci,id=xhci
            -chardev file,id=usbserial0,path="$USB_SERIAL_LOG"
            -device usb-serial,chardev=usbserial0
        )
        SERIAL_LOG="$USB_SERIAL_LOG"
    else
        # Standard mode: regular serial console, USB devices present;
        # COM2 (ttyS1) goes nowhere, for tests of a non-console tty
        QEMU_ARGS+=(
            -serial file:"$SERIAL_LOG"
            -serial null
            -device qemu-xhci,id=xhci
            -chardev file,id=usbserial0,path="$USB_SERIAL_LOG"
            -device usb-serial,chardev=usbserial0
        )
    fi

    # USB mass storage (make vfat-image); snapshot=on like the virtio
    # disk: every boot sees it pristine, and x86 and arm boots can share it
    VFAT_IMG="target/vfat.img"
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=usbdisk,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device usb-storage,drive=usbdisk,bus=xhci.0
        )
    fi

    # An idle EHCI next to the xHCI, like the Intel chipsets that pair
    # them: boots run the USB BIOS hand-off's EHCI path (QEMU's EHCI has
    # no legacy support capability: halt and quiesce only)
    QEMU_ARGS+=(-device ich9-usb-ehci1,id=ehci)
    # A second xHCI with an external USB hub and downstream storage:
    # exercises multi-controller bus numbers, external hub topology
    # (B-P.P / route strings), and SCSI I/O behind a hub
    QEMU_ARGS+=(
        -device qemu-xhci,id=xhci2
        -device usb-hub,id=hub0,bus=xhci2.0,port=1
    )
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=usbdisk2,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device usb-storage,drive=usbdisk2,bus=xhci2.0,port=1.1,removable=on
        )
    fi

    # ICH9 AHCI SATA controller + snapshot disk (exercises ahci/libahci/libata)
    QEMU_ARGS+=(-device ich9-ahci,id=ahci)
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=ahcidisk,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device ide-hd,drive=ahcidisk,bus=ahci.0
        )
    fi

    # NVMe PCIe controller + snapshot disk (exercises nvme.ko + MSI-X)
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=nvme0,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device nvme,drive=nvme0,serial=hknvme0
        )
    fi

    QEMU_ARGS+=("${QEMU_DISK[@]}")

    # Hardware input devices (P7) and VirtIO GPU 2D (P9)
    QEMU_ARGS+=(
        -device usb-kbd,bus=xhci.0
        -device virtio-keyboard-pci,disable-legacy=on
        -device virtio-gpu-pci,disable-legacy=on
    )

    # Network: virtio-net (or NIC=e1000) on the shared slirp network
    # (tools/qemu-net.sh)
    qemu_net_args "${NIC:-virtio}"
    QEMU_ARGS+=("${QEMU_NET[@]}")
    qemu_extra_args
}

# UEFI firmware on q35 (PCIe, ICH9), as a modern PC: ACPI tables only
# through the bootloader, APIC-mode interrupt routing, a GOP framebuffer.
# The variable store is a fresh copy each boot
setup_uefi() {
    local dir=${OVMF_DIR:-/usr/share/OVMF}
    local vars="$QEMU_LOG_DIR/ovmf_vars.fd"
    if [ ! -f "$dir/OVMF_CODE_4M.fd" ]; then
        echo "Error: no UEFI firmware in $dir (package ovmf)"
        exit 1
    fi
    cp "$dir/OVMF_VARS_4M.fd" "$vars"
    QEMU_ARGS+=(
        -machine q35
        -drive "if=pflash,unit=0,format=raw,readonly=on,file=$dir/OVMF_CODE_4M.fd"
        -drive "if=pflash,unit=1,format=raw,file=$vars"
    )
}

# Extra arguments for one-off configurations (e.g. NUMA nodes), split
# on spaces
qemu_extra_args() {
    if [ -n "${QEMU_EXTRA:-}" ]; then
        local extra
        read -r -a extra <<< "$QEMU_EXTRA"
        QEMU_ARGS+=("${extra[@]}")
    fi
}

setup_arm_config() {
    QEMU_BIN="qemu-system-aarch64"
    KERNEL="target/aarch64-unknown-none-softfloat/release/Image"
    if [ ! -f "$KERNEL" ]; then
        KERNEL="target/aarch64-unknown-none-softfloat/release/kernel"
    fi
    if [ -f "target/modules/aarch64/initramfs.cpio" ]; then
        INITRAMFS="target/modules/aarch64/initramfs.cpio"
    else
        INITRAMFS="target/user/initramfs-aarch64.cpio"
    fi
    SERIAL_LOG="$QEMU_LOG_DIR/serial_arm.log"

    # Check if kernel exists
    if [ ! -f "$KERNEL" ]; then
        echo "Error: Kernel not found at $KERNEL"
        echo "Run 'make build-arm' first"
        exit 1
    fi

    # Check if initramfs exists
    if [ ! -f "$INITRAMFS" ]; then
        echo "Error: Initramfs not found at $INITRAMFS"
        echo "Run 'cd user && make ARCH=aarch64' first"
        exit 1
    fi

    # USB console mode not supported on ARM
    if [ "$USB_CONSOLE" = true ]; then
        echo "Warning: USB console mode (-u) not supported on ARM, ignoring"
        USB_CONSOLE=false
    fi

    # KVM on an arm64 host with a usable /dev/kvm (host CPU and GIC);
    # TCG otherwise: neoverse-n1 (ARMv8.2) has PAN, the arm64 analogue
    # of SMAP
    if [ "$(uname -m)" = aarch64 ] && [ -w /dev/kvm ] && [ "${NO_KVM:-}" != 1 ]; then
        ARM_MACHINE=(-accel kvm -machine virt,gic-version=host -cpu "${QEMU_CPU:-host}")
    else
        ARM_MACHINE=(-machine virt,gic-version=3 -cpu "${QEMU_CPU:-neoverse-n1}")
    fi

    # Base QEMU arguments
    QEMU_ARGS=(
        "${ARM_MACHINE[@]}"
        -smp "${QEMU_SMP:-4}"
        -m "${QEMU_MEM:-512M}"
        -kernel "$KERNEL"
        -initrd "$INITRAMFS"
        -nographic
    )
    # Extra kernel parameters (make BENCH=1 / HK_CMDLINE); x86 takes
    # them from the ISO's grub.cfg
    if [ -n "${HK_CMDLINE// /}" ]; then
        QEMU_ARGS+=(-append "$HK_CMDLINE")
    fi

    # Serial configuration (test vs interactive)
    if [ "$TEST_MODE" = true ]; then
        QEMU_ARGS+=(-serial file:"$SERIAL_LOG")
    else
        QEMU_ARGS+=(-serial mon:stdio)
    fi

    # xHCI USB controller, and an idle EHCI (as on x86)
    QEMU_ARGS+=(-device qemu-xhci,id=xhci -device ich9-usb-ehci1,id=ehci)
    # A second xHCI with an external USB hub (as on x86)
    QEMU_ARGS+=(
        -device qemu-xhci,id=xhci2
        -device usb-hub,id=hub0,bus=xhci2.0,port=1
    )

    # USB mass storage (make vfat-image), snapshot=on as on x86: one direct
    # on xhci.0 (sda) and one behind the external hub on xhci2 (sdb)
    VFAT_IMG="target/vfat.img"
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=usbdisk,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device usb-storage,drive=usbdisk,bus=xhci.0
            -drive id=usbdisk2,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device usb-storage,drive=usbdisk2,bus=xhci2.0,port=1.1,removable=on
        )
    fi

    # ICH9 AHCI SATA controller + snapshot disk (same as x86)
    QEMU_ARGS+=(-device ich9-ahci,id=ahci)
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=ahcidisk,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device ide-hd,drive=ahcidisk,bus=ahci.0
        )
    fi

    # NVMe PCIe controller + snapshot disk (exercises nvme.ko + GICv3 ITS MSI-X)
    if [ -f "$VFAT_IMG" ]; then
        QEMU_ARGS+=(
            -drive id=nvme0,if=none,format=raw,file="$VFAT_IMG",snapshot=on
            -device nvme,drive=nvme0,serial=hknvme0
        )
    fi

    QEMU_ARGS+=("${QEMU_DISK[@]}")

    # Hardware input devices (P7) and VirtIO GPU 2D (P9)
    QEMU_ARGS+=(
        -device usb-kbd,bus=xhci.0
        -device virtio-keyboard-pci,disable-legacy=on
        -device virtio-gpu-pci,disable-legacy=on
    )

    # Network: virtio-net (or NIC=e1000) on the shared slirp network
    # (tools/qemu-net.sh)
    qemu_net_args "${NIC:-virtio}"
    QEMU_ARGS+=("${QEMU_NET[@]}")
    qemu_extra_args
}

# Check QEMU availability
check_qemu() {
    if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
        if [ "$ARCH" = "x86" ]; then
            echo "QEMU not found. Install with: sudo apt install qemu-system-x86"
        else
            echo "QEMU not found. Install with: sudo apt install qemu-system-arm"
        fi
        exit 1
    fi
}

# Setup configuration based on architecture
if [ "$ARCH" = "x86" ]; then
    setup_x86_config
else
    setup_arm_config
fi

check_qemu

# Add debug options
if [ "$DEBUG_MODE" = true ]; then
    QEMU_ARGS+=(-no-reboot -no-shutdown)
fi

# Add GDB options
if [ "$GDB_MODE" = true ]; then
    QEMU_ARGS+=(-s -S)
fi

# Run QEMU
if [ "$TEST_MODE" = true ]; then
    # Test mode: run with timeout
    # -no-reboot: exit instead of reboot on triple fault (x86)
    # </dev/null: detach stdin to avoid TTY issues when run from make
    if [ "$ARCH" = "x86" ]; then
        QEMU_ARGS+=(-no-reboot)
    fi

    rm -f "$SERIAL_LOG"
    echo "Starting QEMU ($ARCH) with ${TIMEOUT}s timeout..."
    timeout "$TIMEOUT" "$QEMU_BIN" "${QEMU_ARGS[@]}" </dev/null || true

    # Ensure file buffers are flushed
    sync
    sleep 0.5

    # Check if serial log was created
    if [ -f "$SERIAL_LOG" ]; then
        echo "Serial output saved to $SERIAL_LOG"
    else
        echo "Warning: Serial log not created at $SERIAL_LOG"
    fi
else
    # Interactive mode
    if [ "$ARCH" = "x86" ]; then
        echo "Starting QEMU (x86)..."
    else
        echo "Starting QEMU (ARM, Ctrl-A X to exit)..."
    fi
    "$QEMU_BIN" "${QEMU_ARGS[@]}"
fi
