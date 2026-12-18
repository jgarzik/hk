# Userspace build for hk kernel
#
# Builds boot_tester and boot_tester2 (Rust no_std) and creates initramfs.cpio
# with busybox (tools/busybox-root.sh) and rootfs/ (/etc)
#
# Usage:
#   make              - Build for x86_64 (default)
#   make ARCH=aarch64 - Build for aarch64

# Architecture selection (default: x86_64)
ARCH ?= x86_64

OUT_DIR = ../target/user

ifeq ($(ARCH),aarch64)
    TARGET = aarch64-unknown-linux-gnu
    INITRAMFS = $(OUT_DIR)/initramfs-aarch64.cpio
else
    TARGET = x86_64-unknown-linux-gnu
    INITRAMFS = $(OUT_DIR)/initramfs-x86_64.cpio
endif

CARGO = cargo

# Output files (under repo-root target/user)
BOOT_TESTER = $(OUT_DIR)/$(TARGET)/release/boot_tester
BOOT_TESTER2 = $(OUT_DIR)/$(TARGET)/release/boot_tester2
INITRD_ROOT = $(OUT_DIR)/initrd-root

.PHONY: all clean boot_tester initramfs host

all: $(INITRAMFS)

boot_tester: $(BOOT_TESTER) $(BOOT_TESTER2)

# Every input of the two binaries: sources at any depth (suites live in
# subdirectories), manifests, lock file, rustflags and the toolchain pin
BOOT_TESTER_SRCS = $(shell find boot_tester syscall -name '*.rs') Cargo.toml \
	boot_tester/Cargo.toml syscall/Cargo.toml Cargo.lock .cargo/config.toml \
	../rust-toolchain.toml

$(BOOT_TESTER) $(BOOT_TESTER2): $(BOOT_TESTER_SRCS)
	$(CARGO) build --release --target $(TARGET)

# busybox + /etc (shared with the Linux harness)
ROOTFS_DEPS = ../tools/busybox-root.sh ../tools/fetch-deb.sh ../tools/cpio-test.sh ../tools/dyn-root.sh $(shell find rootfs -type f)

$(INITRAMFS): $(BOOT_TESTER) $(BOOT_TESTER2) $(ROOTFS_DEPS)
	@rm -rf $(INITRD_ROOT)
	@mkdir -p $(INITRD_ROOT)/bin
	@mkdir -p $(INITRD_ROOT)/mnt
	../tools/busybox-root.sh $(INITRD_ROOT) $(ARCH)
	../tools/dyn-root.sh $(INITRD_ROOT) $(ARCH)
	cp $(BOOT_TESTER) $(INITRD_ROOT)/bin/boot_tester
	cp $(BOOT_TESTER2) $(INITRD_ROOT)/bin/boot_tester2
	ln -sf boot_tester $(INITRD_ROOT)/bin/init
	echo -n "Hello from ramfs!" > $(INITRD_ROOT)/test.txt
	../tools/cpio-test.sh tree $(INITRD_ROOT)
	cd $(INITRD_ROOT) && find . | cpio -o -H newc > ../$(notdir $(INITRAMFS)) 2>/dev/null
	../tools/cpio-test.sh append $(INITRAMFS)
	@rm -rf $(INITRD_ROOT)
	@echo "Created $(INITRAMFS)"
	@ls -la $(INITRAMFS)

# Linux-host build for differential testing (../tools/linux-boot-tester.sh).
# Non-PIE static: Linux does not relocate an interpreter-less static-pie,
# while hk's ELF loader does. RUSTFLAGS replaces .cargo/config.toml rustflags.
HOST_TARGET_DIR = ../target/user-host
HOST_RUSTFLAGS = -C relocation-model=static -C target-feature=+crt-static -C link-arg=-nostartfiles
# x86-64: shrink-wrapping off, as .cargo/config.toml (rust-lang/rust#165958)
ifneq ($(findstring x86_64,$(TARGET)),)
HOST_RUSTFLAGS += -C llvm-args=-enable-shrink-wrap=false
endif

host:
	RUSTFLAGS="$(HOST_RUSTFLAGS)" CARGO_TARGET_DIR=$(HOST_TARGET_DIR) $(CARGO) build --release --target $(TARGET)

clean:
	rm -rf $(OUT_DIR) $(HOST_TARGET_DIR)
