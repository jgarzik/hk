# hk kernel Makefile

TARGET = x86_64-unknown-none
KERNEL = target/$(TARGET)/release/kernel
KERNEL_DEBUG = target/$(TARGET)/debug/kernel

# ARM64 target
TARGET_ARM = aarch64-unknown-none-softfloat
KERNEL_ARM = target/$(TARGET_ARM)/release/kernel

# VFAT test image settings
VFAT_IMAGE = target/vfat.img
VFAT_SIZE_KB = 1024

# virtio-blk test disk (GPT: vfat, swap, pattern; tools/mkdisk.sh)
DISK_IMAGE = target/disk.img

# LOCKDEP=1: build with lockdep-lite (spin-lock tracking, lock order and
# sleep-in-atomic reports as LOCKDEP:FAIL) and the VMA/PTE agreement
# check (MMCHECK:FAIL), e.g. make check LOCKDEP=1
KERNEL_FEATURES = $(if $(LOCKDEP),--features lockdep)

# OVERFLOW=1: the release kernel (not user/) with overflow checks, so an
# unintended integer wrap panics instead of wrapping silently, e.g.
# make check OVERFLOW=1 (phase-end heavy gate; intended wraps use
# wrapping_* / overflowing_*)
KERNEL_FEATURES += $(if $(OVERFLOW),--config profile.release.overflow-checks=true)

# Machine-specific ISO configuration
# Usage: make iso MACHINE=dell
MACHINE ?=

.PHONY: all build debug user modules modules-debug modules-arm iso iso-debug run run-debug test check clean info help vfat-image disk-image
.PHONY: test-debian test-arm build-arm run-arm check-arm check-linux check-linux-arm check-linux-ci check-linux-arm-ci check-debian check-debian-arm check-debian-linux check-debian-linux-arm check-debian-size check-debian-size-arm user-arm clippy clippy-arm fmt fmt-check list-machines gate check-stress unsafe-stats unsafe-check check-dup check-bigmem check-uefi check-dell check-gfx check-apps check-apps-arm check-apps-systemd check-apps-systemd-arm mutants

# Default: build everything (kernel, user binaries, ISO)
all: iso

help:
	@echo "hk kernel Makefile targets:"
	@echo ""
	@echo "  make          - Build kernel, user binaries, and ISO (default)"
	@echo "  make build    - Build kernel (release)"
	@echo "  make debug    - Build kernel (debug)"
	@echo "  make user     - Build userspace binaries and initramfs"
	@echo "  make iso      - Build bootable ISO image"
	@echo "  make iso-debug- Build bootable ISO with debug kernel"
	@echo "  make iso MACHINE=<name> - Build ISO for specific machine (e.g., MACHINE=dell)"
	@echo "  make list-machines      - List available machine configurations"
	@echo ""
	@echo "  make run      - Run kernel in QEMU"
	@echo "  make run-debug- Run debug kernel in QEMU (no reboot on crash)"
	@echo ""
	@echo "  make test     - Run cargo tests (host)"
	@echo "  make disk-image - Build the virtio-blk test disk (target/disk.img)"
	@echo "  make check    - Boot kernel in QEMU, verify tests pass"
	@echo "  make check LOCKDEP=1 - Same with lockdep-lite (LOCKDEP:FAIL reports)"
	@echo "  make check OVERFLOW=1 - Same with integer overflow checks (panics)"
	@echo ""
	@echo "  make build-arm - Build ARM64 kernel"
	@echo "  make run-arm   - Run ARM64 kernel in QEMU"
	@echo "  make check-arm - Boot ARM64 kernel, verify tests pass"
	@echo "  make check-linux - Run boot tests on a real Linux kernel (native arch)"
	@echo "  make check-linux-arm - Same, aarch64 Linux (emulated on x86 hosts)"
	@echo "  make check-linux-ci, check-linux-arm-ci - Same, on CI's Linux (CI_UBUNTU)"
	@echo "  make check-debian, check-debian-arm - Debian through L7 (DEBIAN_TARGET=l7)"
	@echo "  make gate     - Full gate including Debian on both architectures"
	@echo "  make check-stress - Repeat hk boot tests and Debian L5 on both architectures"
	@echo "                  (STRESS_N=10 per arch, STRESS_JOBS=3 at a time)"
	@echo "  make check-uefi - x86 boot test under UEFI (OVMF, q35, Dell-sized)"
	@echo "  make check-dell - Dell diagnostic image: inventory, early panic screen"
	@echo "  make check-bigmem - x86 boot tests with RAM above 4GB, with virtio-net and e1000"
	@echo ""
	@echo "  make clippy   - Run clippy linter (x86-64)"
	@echo "  make clippy-arm - Run clippy linter (aarch64)"
	@echo "  make fmt      - Format code"
	@echo "  make unsafe-stats - unsafe use and SAFETY coverage per directory"
	@echo "  make unsafe-check - the same, failing on a missing SAFETY comment or a static mut"
	@echo "  make check-dup - Cross-file Rust code duplication report"
	@echo ""
	@echo "  make clean    - Remove all build artifacts"
	@echo "  make info     - Show kernel binary info"

build:
	cd kernel && cargo build -p hk-kernel --target $(TARGET) --release $(KERNEL_FEATURES)
	python3 tools/genmodcrc.py patch-kernel $(KERNEL) --symvers target/$(TARGET)/Module.symvers

modules: build
	./tools/build-modules.sh x86_64

debug:
	cd kernel && cargo build -p hk-kernel --target $(TARGET) $(KERNEL_FEATURES)
	python3 tools/genmodcrc.py patch-kernel $(KERNEL_DEBUG) --symvers target/$(TARGET)/Module-debug.symvers

modules-debug: debug
	./tools/build-modules.sh x86_64 debug

user:
	$(MAKE) -C user

# Create a small FAT32 test image with test files
# Requires: dosfstools (mkfs.vfat), mtools (mcopy, mmd)
vfat-image:
	@mkdir -p target
	@dd if=/dev/zero of=$(VFAT_IMAGE) bs=1K count=$(VFAT_SIZE_KB) 2>/dev/null
	@mkfs.vfat -F 32 -n "VFAT_TEST" $(VFAT_IMAGE) >/dev/null
	@echo "Hello from FAT32!" | mcopy -i $(VFAT_IMAGE) - ::HELLO.TXT
	@mmd -i $(VFAT_IMAGE) ::TESTDIR
	@echo "Nested file content" | mcopy -i $(VFAT_IMAGE) - ::TESTDIR/NESTED.TXT
	@echo "Created $(VFAT_IMAGE) with test files"

# Rebuilt when the script changes
disk-image: $(DISK_IMAGE)

$(DISK_IMAGE): tools/mkdisk.sh
	@tools/mkdisk.sh $@

# Stage the image tree: $(1) the kernel, $(2) the modules' directory,
# $(3) objcopy's flags
define stage_iso
	@mkdir -p target/iso/boot/grub
	@objcopy $(3) $(1) target/iso/boot/kernel
	@cat target/user/initramfs-x86_64.cpio target/modules/$(2)/modules.cpio > target/iso/boot/initramfs.cpio
	@if [ -z "$(MACHINE)" ]; then \
		cp boot/grub.cfg target/iso/boot/grub/grub.cfg; \
	elif [ -f "boot/machines/$(MACHINE)/grub.cfg" ]; then \
		cp "boot/machines/$(MACHINE)/grub.cfg" target/iso/boot/grub/grub.cfg; \
	else \
		echo "Error: Machine '$(MACHINE)' not found (missing boot/machines/$(MACHINE)/grub.cfg)"; \
		exit 1; \
	fi
	@sed -i 's|multiboot2 /boot/kernel .*|& $(if $(MACHINE),$(MACHINE_CMDLINE),$(HK_CMDLINE))|' target/iso/boot/grub/grub.cfg
	@if [ -n "$(MACHINE)" ] && [ -d "boot/machines/$(MACHINE)/rootfs" ]; then \
		(cd "boot/machines/$(MACHINE)/rootfs" && find . | sort | cpio -o -H newc --owner=0:0 --quiet) >> target/iso/boot/initramfs.cpio; \
	fi
endef

# The image to write, for a machine's: target/$(MACHINE).iso, or
# target/$(MACHINE)-debug.iso from iso-debug
ISO_OUT ?=

iso: ISO := $(or $(ISO_OUT),target/$(or $(MACHINE),hk-x86_64).iso)
iso: build modules user
	$(call stage_iso,$(KERNEL),x86_64,--strip-debug)
	@grub-mkrescue -o $(ISO) target/iso 2>/dev/null
	@echo "Created $(ISO)"

iso-debug: ISO := $(or $(ISO_OUT),target/$(if $(MACHINE),$(MACHINE)-debug,hk-x86_64).iso)
iso-debug: debug modules-debug user
	$(call stage_iso,$(KERNEL_DEBUG),x86_64-debug,)
	@grub-mkrescue -o $(ISO) target/iso 2>/dev/null
	@echo "Created $(ISO)"

# List available machine configurations
list-machines:
	@echo "Available machines for ISO builds:"
	@for dir in boot/machines/*/; do \
		name=$$(basename "$$dir"); \
		if [ -f "$$dir/grub.cfg" ]; then \
			echo "  - $$name (make iso MACHINE=$$name)"; \
		fi; \
	done

run: iso vfat-image disk-image
	@if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then \
		echo "QEMU not found. Install with: sudo apt install qemu-system-x86"; \
		exit 1; \
	fi
	./run-qemu.sh

run-debug: iso-debug vfat-image disk-image
	@if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then \
		echo "QEMU not found. Install with: sudo apt install qemu-system-x86"; \
		exit 1; \
	fi
	./run-qemu.sh -d

test:
	cd abi && cargo test
	cd kernel && cargo test -p hk-kernel
	cd modules && cargo test --lib

# Host unit tests built for arm64 (on an x86-64 host they run under
# qemu-user: packages qemu-user, qemu-user-binfmt, libc6-dev-arm64-cross)
# (QEMU_CPU, meant for qemu-system, would also steer qemu-user). The
# arm64 kernel embeds the arm64 initramfs (arch/aarch64/mod.rs)
TEST_ARM_ENV := env -u QEMU_CPU CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
	QEMU_LD_PREFIX=/usr/aarch64-linux-gnu
TEST_ARM_TARGET := --target aarch64-unknown-linux-gnu

test-arm: user-arm
	cd abi && $(TEST_ARM_ENV) cargo test $(TEST_ARM_TARGET)
	cd kernel && $(TEST_ARM_ENV) cargo test -p hk-kernel $(TEST_ARM_TARGET)
	cd modules && $(TEST_ARM_ENV) cargo test --lib $(TEST_ARM_TARGET)

# QEMU boot test timeout in seconds (TCG on CI hosts without KVM is slow)
# Bounds hangs only; the full suite takes ~1 min locally, longer on CI
BOOT_TEST_TIMEOUT ?= 600

# QEMU -cpu override for the boot tests (see run-qemu.sh), e.g. QEMU_CPU=max
export QEMU_CPU

# Guest CPU count for every boot test, hk and Linux (run-qemu.sh,
# tools/linux-boot-tester.sh), e.g. QEMU_SMP=8 make check-stress
QEMU_SMP ?= 4
export QEMU_SMP

# Guest RAM for every boot test, hk and Linux, e.g. QEMU_MEM=3400M
# (the Dell's size); check-bigmem puts RAM above 4GB
QEMU_MEM ?= 512M
export QEMU_MEM

# hk boot test NIC (see run-qemu.sh): virtio (default), e1000 or e1000e
export NIC

# UEFI=1: boot x86 through UEFI firmware (see run-qemu.sh, check-uefi)
export UEFI

# NO_KVM=1: force TCG on x86 (CI's conditions); LINUX_NOCACHE=1: boot
# check-linux* even if the PASS is cached (tools/linux-boot-tester.sh)
export NO_KVM LINUX_NOCACHE

# BENCH=1: boot with hk.bench on the kernel command line (hk and the
# Linux reference), which runs the boot tester's print-only benchmarks
# (DIO_BENCH, NET_BENCH); extra words go in HK_CMDLINE. Every boot gives virtio-blk
# a poll queue (Linux's poll_queues module parameter; default 0), so the
# io_uring IOPOLL tests poll on both kernels
HK_CMDLINE ?=
override HK_CMDLINE += virtio_blk.poll_queues=1
override HK_CMDLINE += $(if $(BENCH),hk.bench)
export HK_CMDLINE

# Serial logs, per tree (so worktrees and parallel boots don't collide)
QEMU_LOG_DIR ?= $(CURDIR)/target/qemu
export QEMU_LOG_DIR
SERIAL_LOG = $(QEMU_LOG_DIR)/serial.log
SERIAL_LOG_ARM = $(QEMU_LOG_DIR)/serial_arm.log
# NOBUILD=1: boot what is already built (make gate builds first, then
# boots in parallel; rebuilding would race)
nobuild = $(if $(NOBUILD),,$(1))

check: $(call nobuild,iso vfat-image disk-image)
	@rm -f $(SERIAL_LOG)
	@echo "Running boot test ($(BOOT_TEST_TIMEOUT) second timeout)..."
	@./run-qemu.sh -t -T $(BOOT_TEST_TIMEOUT)
	@python3 -B tools/check_boot.py x86_64 "$(SERIAL_LOG)"

# The x86 boot test under UEFI on a machine shaped like the Dell OptiPlex
# 3020: q35, 2 CPUs, RAM up to the 32-bit PCI hole (package ovmf, and
# grub-efi-amd64-bin for the ISO's EFI image). Own log directory, so it
# runs beside `check`
check-uefi:
	@$(MAKE) check UEFI=1 QEMU_SMP=2 QEMU_MEM=3400M QEMU_LOG_DIR=$(QEMU_LOG_DIR)/uefi

clean:
	rm -rf target

info: build
	@echo "Kernel: $(KERNEL)"
	@ls -la $(KERNEL)
	@file $(KERNEL)

# ============================================================================
# ARM64 (AArch64) targets
# ============================================================================

user-arm:
	$(MAKE) -C user ARCH=aarch64

build-arm: user-arm
	cd kernel && cargo build -p hk-kernel --target $(TARGET_ARM) --release $(KERNEL_FEATURES)
	python3 tools/genmodcrc.py patch-kernel $(KERNEL_ARM) --symvers target/$(TARGET_ARM)/Module.symvers
	aarch64-linux-gnu-objcopy -O binary $(KERNEL_ARM) target/$(TARGET_ARM)/release/Image

modules-arm: build-arm
	./tools/build-modules.sh aarch64
	@cat target/user/initramfs-aarch64.cpio target/modules/aarch64/modules.cpio > target/modules/aarch64/initramfs.cpio

run-arm: build-arm modules-arm vfat-image disk-image
	./run-qemu.sh --arch arm

check-arm: $(call nobuild,build-arm modules-arm vfat-image disk-image)
	@rm -f $(SERIAL_LOG_ARM)
	@echo "Running ARM boot test ($(BOOT_TEST_TIMEOUT) second timeout)..."
	@./run-qemu.sh --arch arm -t -T $(BOOT_TEST_TIMEOUT)
	@python3 -B tools/check_boot.py aarch64 "$(SERIAL_LOG_ARM)"

# Differential test: boot_tester as init on a real Linux kernel (native arch)
# Bounds hangs only
LINUX_TEST_TIMEOUT ?= 600
check-linux: $(call nobuild,disk-image vfat-image)
	./tools/linux-boot-tester.sh -T $(LINUX_TEST_TIMEOUT)

# Same, aarch64 Linux emulated on any host (for local iteration on x86):
# under TCG the suite takes close to 300 s alone, more in parallel (the
# gate's boots), so it gets CI's bound
LINUX_ARM_TEST_TIMEOUT ?= 900
check-linux-arm: $(call nobuild,disk-image vfat-image)
	./tools/linux-boot-tester.sh -a aarch64 -T $(LINUX_ARM_TEST_TIMEOUT)

# Both, on CI's reference Linux (the runners' Ubuntu release, so its
# linux-image-generic), beside the host's: behavior that changed between
# Linux versions shows before CI
CI_UBUNTU ?= noble
check-linux-ci: $(call nobuild,disk-image vfat-image)
	LINUX_RELEASE=$(CI_UBUNTU) ./tools/linux-boot-tester.sh -T $(LINUX_TEST_TIMEOUT)

check-linux-arm-ci: $(call nobuild,disk-image vfat-image)
	LINUX_RELEASE=$(CI_UBUNTU) ./tools/linux-boot-tester.sh -a aarch64 -T $(LINUX_ARM_TEST_TIMEOUT)

# Select a lower rung for diagnosis. The gate always runs through L7.
DEBIAN_TARGET ?= l7
check-debian-linux:
	./tools/debian/boot.sh --kernel linux --arch x86_64 --mode l0

check-debian-linux-arm:
	./tools/debian/boot.sh --kernel linux --arch aarch64 --mode l0

check-debian-size: build user
	./tools/debian/size-test.sh x86_64

check-debian-size-arm: build-arm user-arm
	./tools/debian/size-test.sh aarch64

check-debian: $(call nobuild,build modules user)
	./tools/debian/check.sh x86_64 --target $(DEBIAN_TARGET)

check-debian-arm: $(call nobuild,build-arm modules-arm user-arm)
	./tools/debian/check.sh aarch64 --target $(DEBIAN_TARGET)

info-arm: build-arm
	@echo "ARM Kernel: $(KERNEL_ARM)"
	@ls -la $(KERNEL_ARM)
	@file $(KERNEL_ARM)

# ============================================================================
# Code quality targets
# ============================================================================

# Extra clippy args, e.g. CLIPPY_FLAGS="-D warnings" (CI); kernel
# features to lint with, e.g. CLIPPY_FEATURES="--features lockdep"
CLIPPY_FLAGS ?=
CLIPPY_FEATURES ?=

# Run clippy for x86-64 kernel (and the abi, modules, and user workspaces when no
# kernel-only features set); user/ builds with --release only (panic=abort)
clippy:
	cd kernel && cargo clippy --target $(TARGET) -p hk-kernel $(CLIPPY_FEATURES) -- $(CLIPPY_FLAGS)
	@if [ -z "$(CLIPPY_FEATURES)" ]; then \
		(cd abi && cargo clippy --target $(TARGET) -- $(CLIPPY_FLAGS)) && \
		(cd modules && cargo clippy --target $(TARGET) --workspace -- $(CLIPPY_FLAGS)) && \
		(cd user && cargo clippy --release --target x86_64-unknown-linux-gnu --workspace -- $(CLIPPY_FLAGS)); \
	fi

# Run clippy for aarch64 kernel, and the abi, modules, and user workspaces
clippy-arm: user-arm
	cd kernel && cargo clippy --target $(TARGET_ARM) -p hk-kernel $(CLIPPY_FEATURES) -- $(CLIPPY_FLAGS)
	@if [ -z "$(CLIPPY_FEATURES)" ]; then \
		(cd abi && cargo clippy --target $(TARGET_ARM) -- $(CLIPPY_FLAGS)) && \
		(cd modules && cargo clippy --target $(TARGET_ARM) --workspace -- $(CLIPPY_FLAGS)) && \
		(cd user && cargo clippy --release --target aarch64-unknown-linux-gnu --workspace -- $(CLIPPY_FLAGS)); \
	fi

# Format all code (abi/, kernel/, modules/, and user/ areas)
fmt:
	cd abi && cargo fmt
	cd kernel && cargo fmt
	cd user && cargo fmt
	cd modules && cargo fmt

# Check formatting without modifying
fmt-check:
	cd abi && cargo fmt --check
	cd kernel && cargo fmt --check
	cd user && cargo fmt --check
	cd modules && cargo fmt --check

# Graphics/text VT renderer verification (fbcon + vgacon + sendkey + virtio-gpu x86/arm64)
check-gfx:
	@$(MAKE) iso MACHINE=qemu-gfx
	@$(MAKE) build-arm modules-arm user-arm
	python3 -B tools/check-gfx.py

# x86 boot tests with RAM above 4GB (DMA addressing); by hand, not in
# the gate. The second has a 32-bit NIC and little RAM it can reach, the
# third boot tables sized for much RAM, and no 1GB pages (needs KVM)
check-bigmem:
	@$(MAKE) check QEMU_MEM=6G
	@$(MAKE) check QEMU_MEM=6G NIC=e1000 QEMU_EXTRA="-machine max-ram-below-4g=512M"
	@$(MAKE) check QEMU_MEM=64G QEMU_CPU=host,-pdpe1gb \
		QEMU_EXTRA="-object memory-backend-ram,id=big,size=64G,reserve=off -machine memory-backend=big"

test-debian:
	cd tools && python3 -B -m unittest discover -s tests

# The Dell's diagnostic image (boot/machines/dell) on a machine shaped
# like it, under UEFI: the inventory must be complete and the disk
# unwritten. An image of its own (it powers off instead of giving a
# shell): target/dell.iso is never a test image. By hand, not in the gate
check-dell:
	@$(MAKE) iso MACHINE=dell MACHINE_CMDLINE="hk.diag=test usb_storage.delay_use=30" ISO_OUT=target/dell-test.iso
	python3 -B tools/check-dell.py target/dell-test.iso

# Unmodified Debian programs (OpenSSH, nginx, SQLite, Redis, Git) on
# reference Linux and hk; APPS="git redis" runs only those. By hand
check-apps:
	@$(MAKE) build modules
	tools/debian/apps.sh x86_64 $(APPS)

check-apps-arm:
	@$(MAKE) build-arm modules-arm
	tools/debian/apps.sh aarch64 $(APPS)

# Unmodified Debian systemd services (nginx, redis-server, ssh, postgresql),
# upstream GNU autotools build, and CPython stdlib tests on GPT ext4 + systemd
# on reference Linux and hk with e2fsck -fn; APPS="systemd nginx redis" filters.
check-apps-systemd:
	@$(MAKE) build modules
	tools/debian/apps-systemd.sh x86_64 $(APPS)

check-apps-systemd-arm:
	@$(MAKE) build-arm modules-arm
	tools/debian/apps-systemd.sh aarch64 $(APPS)

# The full gate (tools/gate.sh)
gate:
	@tools/gate.sh

# Phase-end flake sweep (tools/stress.sh): STRESS_N boots per arch
# (STRESS_ARCHS), STRESS_JOBS at a time
check-stress:
	@tools/stress.sh

# unsafe use per source directory (doc/UNSAFE.md)
unsafe-stats:
	@tools/unsafe-stats.py

# the gate's and CI's rule: full SAFETY coverage, no `static mut`
unsafe-check:
	@tools/unsafe-stats.py --check

# cross-file Rust code duplication report (tools/check-dup.py)
check-dup:
	@python3 -B tools/check-dup.py $(DUP_FLAGS)

# Ring 0 mutation suite (tools/mutants.py): deliberate breaks must fail tests
mutants:
	@nice python3 -B tools/mutants.py $(MUTANT_ARGS)

# Two-tier Ring 0 microbenchmark + pathological-flow suite (tools/bench_r0.py)
bench-r0:
	@python3 -B tools/bench_r0.py $(BENCH_ARGS)
