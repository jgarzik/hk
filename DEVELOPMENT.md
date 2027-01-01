# Development guide

This guide covers building, testing, and running hk on Linux (Ubuntu).

## Prerequisites

### Required packages

```bash
# Rust toolchain (if not installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# QEMU for x86-64 and aarch64 emulation
sudo apt install qemu-system-x86 qemu-system-arm

# Build tools for userspace, the ISO and the test disk images
sudo apt install build-essential cpio grub-pc-bin grub-common mtools xorriso dosfstools fdisk

# UEFI boot test (make check-uefi, part of make gate on x86-64)
sudo apt install ovmf grub-efi-amd64-bin

# Cross-compiler for aarch64 userspace
sudo apt install gcc-aarch64-linux-gnu

# arm64 host unit tests (make test-arm) on an x86-64 host
sudo apt install qemu-user qemu-user-binfmt libc6-dev-arm64-cross

# Verified .deb downloads (busybox-static, glibc, bash and coreutils for
# the initramfs, Linux kernels for make check-linux*), the initramfs
# library closure (readelf), the HTTP test peer of the QEMU network and
# unpacking zstd-compressed arm64 kernels (Ubuntu 26.04 and later)
sudo apt install curl gpgv xz-utils ubuntu-keyring python3 binutils zstd

# Debian trixie rootfs builder (tools/debian/root.sh, make check-debian*)
sudo apt install mmdebstrap uidmap debian-archive-keyring
```

### Rust components

The project uses stable Rust (no nightly features). Toolchain, components and targets are specified in `rust-toolchain.toml` and should be installed automatically. If needed:

```bash
rustup target add x86_64-unknown-none
rustup target add aarch64-unknown-none-softfloat
rustup target add x86_64-unknown-linux-gnu
rustup target add aarch64-unknown-linux-gnu
```

The arm64 kernel builds for `aarch64-unknown-none-softfloat`: no FP/SIMD
code generation (Linux `-mgeneral-regs-only`).

## Quick start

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

## Build commands

### Kernel and modules

For Realtek NICs, use `make iso FIRMWARE_DIR=/lib/firmware` or
`make modules-arm FIRMWARE_DIR=/lib/firmware` to include available r8169
firmware in the module archive. The build searches for raw files first,
then Zstandard and XZ files. It unpacks compressed images on the build host.
The kernel reads raw firmware, including files under `updates/<release>`,
`updates` and `<release>` in that order before the base directory.
By default the build includes no host firmware. Check vendor redistribution
terms before sharing an image that includes firmware.

`make iso MACHINE=dell FIRMWARE_DIR=/lib/firmware` makes the diagnostic
image for the Dell OptiPlex 3020 (`target/dell.iso`, for a USB stick; UEFI
boot). Its init (`boot/machines/dell/rootfs/sbin/hk-diag`) loads the drivers,
makes every disk read-only, shows the hardware inventory (`hwinfo`) and gives
a BusyBox shell; it writes to no disk. The kernel log shows on the screen from
early boot (`earlycon=efifb`), panics included. `make check-dell` boots it in
QEMU: complete inventory, unwritten disk, readable early panic.

```bash
# x86-64
make build          # Core kernel release build + Module.symvers
make modules        # Build all .ko modules into target/modules/x86_64/modules.cpio
make debug          # Core kernel debug build

# aarch64
make build-arm      # Core kernel release build + Image + Module.symvers
make modules-arm    # Build all .ko modules + combined initramfs

# Or build the kernel ELF directly with cargo (note: `make build` also runs
# `tools/genmodcrc.py patch-kernel` to generate Module.symvers for .ko modules):
cd kernel && cargo build -p hk-kernel --target x86_64-unknown-none --release
cd kernel && cargo build -p hk-kernel --target aarch64-unknown-none-softfloat --release
```

The kernel binaries are written to:
- x86-64: `target/x86_64-unknown-none/release/kernel`
- aarch64: `target/aarch64-unknown-none-softfloat/release/kernel`

### Userspace

Userspace builds automatically as part of `make check`/`make check-arm`:

```bash
make user           # x86-64 userspace
make user-arm       # aarch64 userspace
```

The userspace build writes all outputs under repo-root `target/user/`:
- `target/user/initramfs-x86_64.cpio` — x86-64 initramfs
- `target/user/initramfs-aarch64.cpio` — aarch64 initramfs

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

### Full build and test (recommended)

```bash
make gate           # The full gate (SUCCESS criteria: GATE-OK)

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

Ubuntu packages and package indexes are kept by hash in
`~/.cache/hk-fetch` (`FETCH_CACHE_DIR`), shared by all worktrees; files
unused for two weeks go.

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

### Basic run

```bash
make run            # x86-64
make run-arm        # aarch64
```

### Direct QEMU scripts

```bash
# x86-64
./run-qemu.sh           # Basic run
./run-qemu.sh -d        # Debug mode (no reboot on crash)
./run-qemu.sh -g        # Enable GDB server on port 1234

# aarch64
./run-qemu.sh --arch arm     # Basic run
./run-qemu.sh --arch arm -d  # Debug mode
```

### QEMU configuration

The default QEMU setup:
- Memory: 512MB, 4 CPUs (`QEMU_MEM=SIZE` and `QEMU_SMP=N` override, for hk and the Linux reference; `make check-bigmem` boots x86 with 6GB, RAM above 4GB, then again with e1000, a 32-bit device, and 512MB below, then with 64GB and no 1GB pages; `make check-uefi` boots x86 through OVMF on q35 with the Dell's 2 CPUs and 3400MB; `HK_CMDLINE=swiotlb=force` bounces every streaming DMA mapping on any guest)
- Serial output: logged to `target/qemu/serial.log` (x86-64) or `target/qemu/serial_arm.log` (aarch64); `QEMU_LOG_DIR` overrides the directory
- Display: `-nographic` (console mode)
- x86-64: Boots from ISO with GRUB
- aarch64: Direct kernel boot with device tree
- CPU: x86-64 `-cpu host` under KVM, `-cpu max` under TCG (SMAP/SMEP;
  `NO_KVM=1` forces TCG, as on CI);
  aarch64 `-cpu neoverse-n1` (PAN) under TCG, `-cpu host` under KVM on
  arm64 hosts. SMAP/PAN make any kernel access to
  user memory outside `kernel/uaccess.rs` fault, so the boot tests catch
  it. Override with `QEMU_CPU`, e.g. `make check QEMU_CPU=qemu64` or
  `make check-arm QEMU_CPU=cortex-a72` (no SMAP/PAN).

## Testing

### Where a test belongs

| Behavior | Owner | Run |
|---|---|---|
| Algorithms and internal invariants | Kernel or module unit tests | `make test`, `make test-arm` |
| Checks requiring a live kernel | Subsystem self-tests and `kernel/selftest/mod.rs` | `make check`, `make check-arm` |
| Observable syscall and device behavior | `user/boot_tester/` | hk and reference Linux boots on both architectures |
| Debian workload compatibility | `tools/debian/` | `make check-debian`, `make check-debian-arm` |
| Host harness behavior | `tools/tests/test_*.py` | `make test-debian` |

Keep small unit tests in a private `#[cfg(test)] mod tests` beside their
implementation. For larger groups, use `#[cfg(test)] mod tests;` and split
by behavior inside that module. The TCP tests share a simulated network
and clock. Boot self-tests run with real interrupts and kernel threads.
Keep checks that must complete before userspace synchronous.

### Differential boot tests

Both kernels run `boot_tester` as PID 1 in QEMU. Run `make check` and
`make check-linux` for the x86-64 pair on an x86 host, and `make check-arm`
and `make check-linux-arm` for the arm64 pair. Linux defines the expected
ABI. Never invoke the init binary as a host test program.

Extend the module that owns the behavior. For a TCP listen regression,
start with `net/tcp/listen.rs`. For a new suite, declare a private module
and call it in the nearest `mod.rs`. Keep the top-level runner focused on
boot phases. Group variations in a table with distinct verdict names.
Split broad suites by behavior and keep helpers local until shared.

- Use `harness::verdict` for a single check, `check` and `report_r` for
  fallible steps, and `T` when cleanup must run after an assertion.
- Use `harness::isolated` when a test changes inherited process state
  such as a signal mask. Keep init-specific checks in PID 1. Document
  dependencies at the call site, such as checking eth0 before assigning
  addresses. Forking alone does not isolate network or filesystem state.
- Reuse `helpers/` for environment detection, device setup, output and
  child cleanup. Gate a check only on a real ABI, hardware or execution
  difference. Explain skips in the serial log.
- For moves, compare fresh Linux logs using `tools/bt-names.sh` as
  described above. For intentional reordering, sort the output for each
  log before comparing. Preserve multiplicity and explain any changes.

An hk boot needs `BOOT_COMPLETE` followed by shutdown. The shared validator
also rejects any failure, panic or busy-inode warning in the log.

### Kernel, ABI, and module unit tests

Run host unit tests for `abi/`, `kernel/`, and `modules/`:

```bash
make test           # Host unit tests (abi/ + kernel/ + modules/)
make test-arm       # aarch64 abi/, kernel/ and modules/ host unit tests via qemu-user
make test-debian    # Host tooling and Debian harness unit tests
```

## Code quality

```bash
# Linting (must specify target for no_std crates)
make clippy         # Run clippy for x86-64 (abi/, kernel/, modules/, user/)
make clippy-arm     # Run clippy for aarch64 (abi/, kernel/, modules/, user/)

# Formatting and audits
make fmt            # Format abi/, kernel/, modules/, and user/
make fmt-check      # Check formatting across abi/, kernel/, modules/, and user/
make unsafe-stats   # unsafe count and // SAFETY: coverage per directory (tools/unsafe-stats.py)
make unsafe-check   # the same as a pass/fail step (gate and CI)
make check-dup      # Cross-file Rust duplication report
```

Do not run bare `cargo clippy` without `--target`; always use the Makefile
targets.

## Project structure

All four Cargo areas (`abi/`, `kernel/`, `modules/`, `user/`) are pure source
trees with flat crate roots (no `src/` directories) and unified build output
under repo-root `target/`:

```text
hk/
├── abi/                 # Shared zero-dep no_std C-ABI leaf crate (hk-abi)
├── kernel/              # Core resident kernel image (hk-kernel, no_std)
│   ├── Cargo.toml       # Standalone manifest (.cargo/config.toml -> ../target)
│   ├── main.rs          # Entry point and kernel init
│   ├── build.rs         # Assembles arch/*/*.S and links kernel.ld
│   ├── arch/            # x86_64/ and aarch64/ boot, traps, paging, syscalls
│   ├── module/          # .ko ELF loader and versioned driver C-ABI exports
│   └── base/ block/ bpf/ cgroup/ fs/ gfx/ hw/ io/ ipc/ keys/ mm/
│       net/ ns/ printk/ seccomp/ signal/ sync/ task/ time/ tty/ util/ *.rs
├── modules/             # Unconditional loadable .ko workspace
│   ├── Cargo.toml       # .cargo/config.toml -> ../target/modules-build
│   ├── hk_mod/          # Safe no_std driver/fs SDK over hk-abi
│   ├── block/           # brd, virtio_blk
│   ├── net/             # intel_tx, e1000, e1000e, r8169, virtio_net
│   ├── nvme/            # PCIe NVMe host driver
│   ├── virtio/          # virtio_abi, virtio, virtio_pci
│   ├── scsi/            # scsi_abi, scsi (midlayer, sd, sg)
│   ├── ata/             # ata_abi, ata, ahci
│   ├── usb/             # usb_abi, usbcore, xhci_hcd, usb_storage, ftdi_sio
│   ├── input/           # atkbd, pcspkr, usbhid, virtio_input
│   ├── gfx/             # simpledrm, virtio_gpu
│   ├── fs/              # vfat, jbd2, ext4
│   └── test/            # hk_modtest, hk_modtest_dep
├── user/                # Userspace test binaries (.cargo -> ../target/user)
│   ├── boot_tester/     # Differential boot test suite (hk and Linux)
│   ├── syscall/         # Per-arch raw syscall wrappers
│   └── rootfs/          # /etc files staged into initramfs
├── boot/                # GRUB configuration (x86-64; machines/ per MACHINE=)
├── tools/               # Gate, module packaging, disk and Linux scripts
│   ├── debian/          # Workload builders, boots and comparisons
│   └── tests/           # Host harness regression tests
├── doc/                 # Architecture, locking, unsafe, syscall, roadmap docs
└── target/              # Unified build output (kernel, modules, user, QEMU)
```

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

## Build artifacts

After a full build, all generated files live under `target/`:

```text
target/
├── x86_64-unknown-none/release/kernel              # x86-64 kernel ELF
├── aarch64-unknown-none-softfloat/release/kernel   # aarch64 kernel ELF
├── hk-x86_64.iso                                   # Bootable x86-64 ISO
├── disk.img                                        # virtio-blk test disk
├── vfat.img                                        # FAT32 USB test image
├── modules/<arch>/modules.cpio                     # Packaged .ko + depmod
├── modules-build/                                  # modules/ Cargo artifacts
├── user/initramfs-<arch>.cpio                      # Base userspace initramfs
├── user/<triple>/release/boot_tester               # hk userspace binaries
└── user-host/<triple>/release/boot_tester          # check-linux* binaries
```

## Cleaning

```bash
make clean      # Remove repo-root target/ (all kernel, module, and user outputs)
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

`nice make gate` runs `check-debian` and `check-debian-arm` through L7.
Install qemu-user-binfmt for foreign-architecture rootfs
builds. The rootfs builder clears `QEMU_CPU` so QEMU system CPU options
do not affect user emulation. The builder needs unprivileged user namespaces and subordinate
UID/GID ranges. Use `nice make check-debian DEBIAN_TARGET=l4` for a shorter
diagnostic run. `DEBIAN_NOCACHE=1` rebuilds the image and bypasses cached
verdicts. Look under `target/debian/` for serial logs and compatibility
ledgers. `nice make test-debian` runs just the host harness tests.

The images are cached by input hash in `${DEBIAN_CACHE_DIR:-~/.cache/hk-debian}`,
shared by all worktrees. A builder removes the other versions of its image
that no tree has used for two days (`cache_used`, `tools/image-work.sh`).

`nice make check-apps` (arm64: `check-apps-arm`) runs unmodified Debian
programs at real work on both kernels at once: procps, strace, SQLite, Git,
Redis, nginx, OpenSSH (`tools/debian/apps-test.sh`). `APPS="git redis"` runs
only those. Each step prints `APP <name>: OK` or `FAIL` with the failing
line; the serial logs are `target/debian/serial-{linux,hk}-<arch>-apps.log`.
It is not in the gate. The image needs 3GB of guest RAM (`DEBIAN_MEM`).

`nice make check-apps-systemd` (arm64: `check-apps-systemd-arm`) boots a GPT
ext4 Debian rootfs under unmodified `systemd` on both kernels, running
`nginx`, `redis-server`, `ssh`, and `postgresql` 17 with their shipped unit
files, building and testing GNU `gzip` via autotools, running a 32-module
CPython 3.13 stdlib suite, and checking the root filesystem with `e2fsck -fn`.
`APPS="systemd nginx redis"` filters the steps. Additional manual hardware
checks include `make check-gfx` (fbcon, vgacon, sendkey, virtio-gpu),
`make check-bigmem` (RAM above 4GB), and `make check-dell` (UEFI diagnostic
image).

Run `nice tools/debian/boot.sh --kernel linux --arch x86_64 --mode full`
and repeat with `--kernel hk` after building the kernel. Compare the logs with
`nice python3 tools/debian/diff.py --full target/debian/serial-{linux,hk}-x86_64-full.log`.
Use `aarch64` for the arm64 pair. Both boots must exit successfully and
reach sysvinit runlevel 0. Run host regressions with `nice make test-debian`.

The full guest checks file links, permissions, process enumeration, signals
and wait status. It switches to debuser with su and checks both access
denial and ownership of newly written data.

The slirp APT peer maps Debian package and index requests to `DEBIAN_MIRROR`
(default `http://deb.debian.org/debian`). It allows only that archive, refuses
redirects, and caches successful downloads for a day under
`${DEBIAN_CACHE_DIR:-~/.cache/hk-debian}/apt`. The guest still verifies signed
metadata and package hashes. Run `nice make test-debian`
to exercise the peer against a temporary local HTTP server.

Full mode starts with empty APT lists and archives, runs `apt-get update`,
installs `hello` over the IPv4-only slirp network, verifies its dpkg status, and runs the binary.
Before sysvinit starts, the guest advances its clock to at least the host
launch time so DHCP, account checks and APT use valid dates without an RTC.
A cold run requires access to the Debian mirror. The gate validates the
Linux workload and shutdown before starting the hk comparison.
