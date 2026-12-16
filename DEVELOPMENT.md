# Development Guide

This guide covers building, testing, and running the hk kernel on Linux (Ubuntu).

## Prerequisites

### Required Packages

```bash
# Rust toolchain (if not installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# QEMU for x86-64 and aarch64 emulation
sudo apt install qemu-system-x86 qemu-system-arm

# Build tools for userspace, the ISO and the test disk images
sudo apt install build-essential cpio grub-pc-bin grub-common mtools xorriso dosfstools fdisk

# Cross-compiler for aarch64 userspace
sudo apt install gcc-aarch64-linux-gnu

# arm64 host unit tests (make test-arm) on an x86-64 host
sudo apt install qemu-user qemu-user-binfmt libc6-dev-arm64-cross

# Verified .deb downloads (busybox-static, glibc, bash and coreutils for
# the initramfs, Linux kernels for make check-linux*), the initramfs
# library closure (readelf), the HTTP test peer of the QEMU network and
# unpacking zstd-compressed arm64 kernels (Ubuntu 26.04 and later)
sudo apt install curl gpgv xz-utils ubuntu-keyring python3 binutils zstd

# Debian trixie rootfs builder (tools/debian-root.sh, make check-debian*)
sudo apt install mmdebstrap uidmap debian-archive-keyring
```

### Rust Components

The project uses stable Rust (no nightly features). Toolchain, components and targets are specified in `rust-toolchain.toml` and should be installed automatically. If needed:

```bash
rustup target add x86_64-unknown-none
rustup target add aarch64-unknown-none-softfloat
rustup target add x86_64-unknown-linux-gnu
rustup target add aarch64-unknown-linux-gnu
```

The arm64 kernel builds for `aarch64-unknown-none-softfloat`: no FP/SIMD
code generation (Linux `-mgeneral-regs-only`).

## Quick Start

```bash
# Build and test x86-64 (primary workflow)
make check          # Build + boot test in QEMU

# Build and test aarch64
make check-arm      # Build + boot test in QEMU

# Locking debug: lockdep-lite (spin-lock order, sleep-in-atomic) reports
# LOCKDEP:FAIL lines; run after lock changes (doc/LOCKING.md 1.5)
make check LOCKDEP=1
make check-arm LOCKDEP=1

# Integer overflow debug: the kernel (not user/) built with overflow
# checks, so an unintended wrap is a KERNEL PANIC instead of silent
# (release builds wrap); intended wraps use wrapping_*/overflowing_*.
# Part of the phase-end heavy gate; combines with LOCKDEP=1
make check OVERFLOW=1
make check-arm OVERFLOW=1

# Print-only benchmarks (DIO_BENCH: lines; hk.bench on the kernel
# command line), on hk and the Linux reference; not in the gates
make check BENCH=1
LINUX_NOCACHE=1 make check-linux BENCH=1

# Run interactively
make run            # x86-64 in QEMU
make run-arm        # aarch64 in QEMU
```

## Build Commands

### Kernel

```bash
# x86-64
make build          # Release build (optimized)
make debug          # Debug build

# aarch64
make build-arm      # Release build

# Or directly with cargo:
cargo build -p hk-kernel --target x86_64-unknown-none --release
cargo build -p hk-kernel --target aarch64-unknown-none-softfloat --release
```

The kernel binary is output to:
- x86-64: `target/x86_64-unknown-none/release/kernel`
- aarch64: `target/aarch64-unknown-none-softfloat/release/kernel`

### Userspace

Userspace builds automatically as part of `make check`/`make check-arm`:

```bash
cd user && make             # x86-64 userspace
cd user && make ARCH=aarch64 # aarch64 userspace
```

The userspace build creates:
- `user/initramfs-x86_64.cpio` - x86-64 initramfs
- `user/initramfs-aarch64.cpio` - aarch64 initramfs

Both initramfs images (and the one `make check-linux*` boots on Linux)
also hold Ubuntu's static busybox (`/bin/busybox` plus applet links) and
`user/rootfs/` (`/etc`: udhcpc script, hosts, passwd, group), installed
by `tools/busybox-root.sh`. The busybox-static .deb is downloaded once
with `tools/fetch-deb.sh` (apt for the native architecture, otherwise
the Ubuntu archive/ports with the InRelease signature and hashes
checked) and cached under `target/busybox/`; the first build needs
network access and current apt lists (`sudo apt-get update`).
`tools/dyn-root.sh` adds dynamically linked programs the same way
(cached under `target/glibc/`): glibc's dynamic linker at the path the
programs' PT_INTERP names, bash and a few coreutils programs in
`/usr/bin`, and their library closure in `/usr/lib/<triplet>`.
`tools/cpio-test.sh` adds the CPIO_* test entries (an empty file, hard
links, a FIFO, and an appended second archive with a device node).

The boot tests (hk and `make check-linux*`) attach `target/disk.img` as
a virtio-blk disk (`-drive ...,snapshot=on`: every boot sees it
pristine; modern-only device with two queues). `make disk-image` builds
it rootless with `tools/mkdisk.sh` (sfdisk, mkfs.vfat, mcopy, mkswap,
perl): 128 MiB GPT with vda1 32 MiB vfat (`HKDISK`, `HKDISK.TXT`), vda2
64 MiB swap, vda3 16 MiB pattern (32-bit LE word i = i * 1103515245 +
12345), the rest unallocated. The `check*` targets build it as needed.
`make check-linux*` also checks that the Linux kernel has the drivers
the tests need built in (`CONFIG_VIRTIO_BLK`, `EFI_PARTITION`,
`DEVTMPFS`, `VFAT_FS`, `NLS_CODEPAGE_437` =y, from its linux-buildinfo
package).

### Full Build + Test (Recommended)

```bash
make gate           # The per-commit gate (SUCCESS criteria: GATE-OK)

# Its parts, one at a time
make check          # Build x86-64 + boot test
make check-arm      # Build aarch64 + boot test
make check-linux    # boot_tester on real Linux (native arch)
make check-linux-arm # Same, aarch64 Linux (emulated on x86)
make clippy         # Linting for x86-64
make clippy-arm     # Linting for aarch64

make check-stress   # Repeat boot_tester and Debian on both architectures
```

`nice make check-stress OVERFLOW=1` runs one Debian Linux reference per
architecture, then pairs every boot_tester run with a fresh hk Debian boot.
Use `STRESS_N` (default 10), `STRESS_JOBS` (3), and `STRESS_ARCHS`
(`x86 arm`) to select repetitions, concurrency and architectures.
Each pair has its own serial logs and Debian diff under `target/qemu/stress/`.

`make gate` runs format and Clippy checks, unit tests on both architectures
and the Debian harness tests. It builds shared inputs first, then runs the
hk, Linux (host and CI kernels) and Debian lanes in parallel. Arm64 hosts
omit duplicate native Linux boots. Each step logs to
`target/qemu/gate/<step>.out`. A successful run ends with `GATE-OK`.

Debian serial logs go to `target/debian/`. Other boot logs go to
`QEMU_LOG_DIR` (default
`target/qemu/` of the tree), so worktrees and parallel boots never share
a log: `serial.log` (x86-64), `serial_arm.log` (aarch64),
`usb_serial.log` (x86-64 USB serial), `serial_linux_<arch>.log`
(`check-linux*`). `NO_KVM=1` (e.g. `NO_KVM=1 make check`) runs x86
under TCG, as CI does.

`tools/bt-names.sh LOG` prints a serial log's verdict names
(`NAME:OK|SKIP|FAIL`) in order; `tools/bt-names.sh OLD NEW` diffs two
logs' sequences. A change to the boot tests that should not change
what runs (a move, a refactor) keeps the Linux logs'
(`target/linux-test-<arch>/serial.clean`) sequence identical; make them
with `LINUX_NOCACHE=1`, since a cached PASS leaves the old log in place.
hk logs can show a verdict torn by a concurrent writer.

`check-linux*` results do not depend on the kernel sources, so a PASS is cached
in `~/.cache/hk-linux-check/<arch>/<hash>` (`LINUX_CACHE_DIR`), shared by
all worktrees; a rerun with the same hash prints `check-linux: cached
PASS (<arch> <hash>)` and skips the boot. The hash covers the tracked
and untracked files of `user/`, `Makefile`, `rust-toolchain.toml`,
`tools/{linux-boot-tester,mkdisk,busybox-root,fetch-deb,qemu-net,cpio-test,dyn-root}.sh`
and `tools/netpeer/`; the Linux kernel and its config, the initramfs
tree (paths, modes, link targets, contents), the versions of the tools
`mkdisk.sh` uses (the image's FAT timestamps differ per build); the
QEMU version, machine, KVM use, network and disk options, the timeout
and the host kernel release (`target/linux-test-<arch>/cache-key` shows
the input). `LINUX_NOCACHE=1` boots anyway; the cache is off when `CI`
is set.

## Running in QEMU

### Basic Run

```bash
make run            # x86-64
make run-arm        # aarch64
```

### Direct QEMU Scripts

```bash
# x86-64
./run-qemu.sh           # Basic run
./run-qemu.sh -d        # Debug mode (no reboot on crash)
./run-qemu.sh -g        # Enable GDB server on port 1234

# aarch64
./run-qemu.sh --arch arm     # Basic run
./run-qemu.sh --arch arm -d  # Debug mode
```

### QEMU Configuration

The default QEMU setup:
- Memory: 512MB, 4 CPUs (`QEMU_MEM=SIZE` and `QEMU_SMP=N` override, for hk and the Linux reference; `make check-bigmem` boots x86 with 6GB, RAM above 4GB)
- Serial output: logged to `target/qemu/serial.log` (x86-64) or `target/qemu/serial_arm.log` (aarch64); `QEMU_LOG_DIR` overrides the directory
- Display: `-nographic` (console mode)
- x86-64: Boots from ISO with GRUB
- aarch64: Direct kernel boot with device tree
- CPU: x86-64 `-cpu host` under KVM, `-cpu max` under TCG (SMAP/SMEP;
  `NO_KVM=1` forces TCG, as on CI);
  aarch64 `-cpu neoverse-n1` (PAN) under TCG, `-cpu host` under KVM on
  arm64 hosts. SMAP/PAN make any kernel access to
  user memory outside `uaccess.rs` fault, so the boot tests catch
  it. Override with `QEMU_CPU`, e.g. `make check QEMU_CPU=qemu64` or
  `make check-arm QEMU_CPU=cortex-a72` (no SMAP/PAN).

### Boot Test

A successful boot shows `BOOT_COMPLETE` in the serial log. The `make check` and `make check-arm` targets automatically verify this.

## Testing

### Boot Tests (Primary Testing Method)

The kernel includes a comprehensive boot_tester that runs syscall and subsystem tests during boot:

```bash
make check          # Build x86-64 + run boot tests
make check-arm      # Build aarch64 + run boot tests
```

Tests live in `user/boot_tester/<subsys>/*.rs`, one directory per
subsystem (`arch`, `exec`, `fs`, `io`, `ipc`, `mm`, `net`, `proc`,
`process`, `signal`, `time`), each declaring its suites in its `mod.rs`;
`main.rs::run_all_tests` calls every suite, in order. Shared helpers
are in `helpers.rs`, the verdict printers in `harness.rs`.

A successful boot shows all tests passing and ends with `BOOT_COMPLETE`.

### Kernel Unit Tests

Some kernel modules have unit tests that run on the host:

```bash
make test           # cargo test -p hk-kernel (host target)
```

Note: Most testing is done via boot tests since bare-metal kernel code requires QEMU.

## Code Quality

```bash
# Linting (must specify target for no_std kernel)
make clippy         # Run clippy for x86-64
make clippy-arm     # Run clippy for aarch64

# Formatting
make fmt            # Format code (kernel and user/)
make fmt-check      # Check formatting (kernel and user/) without modifying
```

**IMPORTANT**: Do NOT run bare `cargo clippy` - it will fail on this no_std kernel.
Always use the Makefile targets which specify the correct `--target` flags.

## Project Structure

```
hk/                      # The kernel crate (no_std, no_main) is the repo root
├── Cargo.toml           # hk-kernel package + workspace
├── main.rs              # Entry point and kernel init
├── build.rs             # Assembles arch/*/ .S files, links kernel.ld
├── arch/                # Architecture-specific code
│   ├── x86_64/          # x86-64: boot, interrupts, paging, syscalls
│   └── aarch64/         # aarch64: boot, exceptions, paging, syscalls
├── mm/                  # Memory management (mmap, vma, page tables, heap, frames)
├── task/                # Processes/threads, scheduler, futex, workqueues, exec
├── fs/                  # VFS + filesystem implementations, char devices
├── io/                  # fd-backed I/O and events (poll, epoll, pipes, inotify, io_uring)
├── time/                # Timekeeping, timers, hrtimers, POSIX/CPU timers, timerfd
├── sync/                # Locks, wait queues, completions
├── util/                # Lists, cpumasks, Pod, errors, ELF parsing
├── signal/              # Signal handling
├── base/                # Generic driver model (buses, drivers, platform)
├── block/               # Block layer (blk-mq, partitions, ramdisk, SCSI disk)
├── hw/                  # Hardware: code that touches a chip or device
│   ├── pci/  usb/  virtio/  acpi/
│   ├── net/             # NIC drivers (e1000, virtio-net)
│   ├── gfx/             # Framebuffer driver and console
│   └── mmio.rs dma.rs serial.rs
├── net/                 # Networking (sockets, IPv4, TCP/UDP, netlink)
├── gfx/                 # DRM-style graphics interface
├── tty/                 # TTY subsystem
├── ns/                  # Namespaces
├── dt/                  # Device tree parsing
├── *.rs                 # Core: entry, cpu/smp, irq, printk/kmsg, console, uaccess, ...
├── user/                # Userspace test binaries (separate workspace)
│   ├── boot_tester/     # Boot tests: main.rs (run_all_tests), harness.rs, helpers.rs,
│   │                    #   boot_tester2.rs; one dir per subsystem (fs/, mm/, net/, ...)
│   ├── syscall/         # Syscall wrappers (x86_64.rs, aarch64.rs)
│   └── rootfs/          # /etc files for the initramfs
├── tools/               # gate, disk image, busybox, Linux reference scripts
├── boot/                # GRUB configuration (x86-64; machines/ per MACHINE=)
├── doc/                 # Documentation
└── target/              # Build output
```

**Note**: Source files are placed directly in crate roots (no `src/` directories).

## Debugging with GDB

1. Start QEMU with GDB server:
   ```bash
   ./run-qemu.sh -g
   ```

2. In another terminal, connect GDB:
   ```bash
   gdb target/x86_64-unknown-none/release/kernel
   (gdb) target remote :1234
   (gdb) continue
   ```

## Build Artifacts

After a full build:

```
# x86-64
target/x86_64-unknown-none/release/kernel    # Kernel binary (ELF)
target/hk-x86_64.iso                         # Bootable ISO image
target/disk.img                              # virtio-blk test disk (both arches)
target/vfat.img                              # FAT32 USB mass-storage image (both arches)
user/initramfs-x86_64.cpio                   # Userspace CPIO archive

# aarch64
target/aarch64-unknown-none-softfloat/release/kernel   # Kernel binary (ELF)
user/initramfs-aarch64.cpio                  # Userspace CPIO archive

# Userspace binaries
user/target/x86_64-unknown-linux-gnu/release/boot_tester
user/target/aarch64-unknown-linux-gnu/release/boot_tester
user/target-host/<arch>-unknown-linux-gnu/release/boot_tester  # check-linux* build
```

## Cleaning

```bash
make clean      # Clean all build artifacts
```

Or separately:

```bash
cargo clean             # Clean kernel build
cd user && make clean   # Clean userspace build
```

## Troubleshooting

### "rust-lld: not found"

Install the LLD linker:
```bash
rustup component add llvm-tools-preview
```

### QEMU permission issues

Ensure QEMU is installed:
```bash
which qemu-system-x86_64
which qemu-system-aarch64
```

### Build fails with target errors

`rust-toolchain.toml` should install these automatically; if not:
```bash
rustup target add x86_64-unknown-none aarch64-unknown-none-softfloat
rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
```

### aarch64 cross-compilation fails

Install the cross-compiler:
```bash
sudo apt install gcc-aarch64-linux-gnu
```

### Kernel crashes immediately

Run with debug mode to see the error:
```bash
./run-qemu.sh -d        # x86-64
./run-qemu.sh --arch arm -d  # aarch64
```

Or enable GDB for step-by-step debugging:
```bash
./run-qemu.sh -g
```

## Debian differential workload

`nice make gate` runs `check-debian` and `check-debian-arm` through L5 on
every commit. Install qemu-user-binfmt for foreign-architecture rootfs
builds. The rootfs builder clears `QEMU_CPU` so QEMU system CPU options
do not affect user emulation. The builder needs unprivileged user namespaces and subordinate
UID/GID ranges. Use `nice make check-debian DEBIAN_TARGET=l4` for a shorter
diagnostic run. `DEBIAN_NOCACHE=1` rebuilds the image and bypasses cached
verdicts. Look under `target/debian/` for serial logs and compatibility
ledgers. `nice make test-debian` runs just the host harness tests.

Run `nice tools/debian-boot.sh --kernel linux --arch x86_64 --mode full`
and repeat with `--kernel hk` after building the kernel. Compare the logs with
`nice python3 tools/debian-diff.py --full target/debian/serial-{linux,hk}-x86_64-full.log`.
Use `aarch64` for the arm64 pair. Both boots must exit successfully and
reach sysvinit runlevel 0. Run host regressions with `nice python3 tools/debian-test.py`.

The full guest checks file links, permissions, process enumeration, signals
and wait status. It switches to debuser with su and checks both access
denial and ownership of newly written data.

The slirp APT peer maps Debian package and index requests to `DEBIAN_MIRROR`
(default `http://deb.debian.org/debian`). It allows only that archive, refuses
redirects, and caches successful downloads for a day under
`${DEBIAN_CACHE_DIR:-~/.cache/hk-debian}/apt`. The guest still verifies signed
metadata and package hashes. Run `nice python3 -B tools/debian-apt-test.py`
to exercise the peer against a temporary local HTTP server.

Full mode starts with empty APT lists and archives, runs `apt-get update`,
installs `hello` over the IPv4-only slirp network, verifies its dpkg status, and runs the binary.
Before sysvinit starts, the guest advances its clock to at least the host
launch time so DHCP, account checks and APT use valid dates without an RTC.
A cold run requires access to the Debian mirror. The gate validates the
Linux workload and shutdown before starting the hk comparison.
