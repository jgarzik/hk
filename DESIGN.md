# Design

This document defines hk's architectural goals, kernel/driver boundary,
compatibility scope, and engineering constraints.

## Core goals

1. **Speed on modern multi-core 64-bit hardware.** Target `x86-64` and
   `aarch64` SMP systems with per-CPU data structures, fine-grained locking,
   and clean 64-bit internals.
2. **Pragmatic Linux compatibility.** Run 100% of *useful* Linux userspace
   programs unmodified. Do not chase 100% coverage of Linux's legacy ABI
   surface.
3. **Micro-macrokernel separation.** Keep the built-in kernel image small by
   confining it to core subsystems, architecture support, and essential
   virtual filesystems. Ship hardware drivers unconditionally as loadable
   `.ko` modules from a separate subtree, with no option to compile them
   into the kernel.
4. **Minimal conditional compilation.** Build one canonical kernel per
   architecture. Reject Kconfig and compile-time subsystem or driver
   toggles.

## Architecture overview

hk is a macrokernel core with a hard architectural boundary separating the
resident kernel from loadable hardware drivers:

```text
+----------------------------------------------------------------------+
|                          Linux Userspace                             |
|       (glibc, bash, coreutils, Debian, unmodified ELF binaries)      |
+----------------------------------------------------------------------+
                     Linux syscall ABI (x86-64, aarch64)
+----------------------------------------------------------------------+
|                   Core Kernel Image (Always Built In)                |
|                                                                      |
|  Core:     mm, task/sched, sync/rcu, signal, ipc, ns, cgroup, bpf    |
|  VFS:      vfs core + ramfs, tmpfs, devtmpfs, devpts, procfs, sysfs  |
|  Classes:  base (device model), block (blk-mq), net, tty, io, gfx    |
|  Arch:     x86-64 / aarch64 boot, paging, traps, IRQ, timers, early  |
|  Loader:   module loader + versioned kernel/driver ABI               |
+----------------------------------------------------------------------+
                     Versioned Kernel/Driver ABI
+----------------------------------------------------------------------+
|            Separate Driver Subtree (Unconditionally .ko)             |
|            No compile-time option to build into the kernel           |
|                                                                      |
|  NICs (e1000, virtio-net, ...) | Storage (virtio-blk, AHCI, NVMe)    |
|  USB (xHCI, hub, msc, hid)     | Graphics, input, platform drivers   |
+----------------------------------------------------------------------+
```

### Target architectures and hardware discovery

hk targets 64-bit `x86-64` and `aarch64` exclusively:

- `x86-64` boots via Multiboot2 (GRUB; UEFI planned) and discovers CPUs and
  interrupt controllers through ACPI.
- `aarch64` boots via the Linux arm64 boot protocol and discovers platform
  hardware through the device tree.
- Both architectures enumerate expansion devices via PCI/PCIe.

Architecture-specific code lives in `arch/x86_64/` and `arch/aarch64/`
behind traits defined in `arch/mod.rs`. Generic subsystems call arch traits
rather than branching on architecture.

## Kernel and driver separation

Linux allows most drivers to build either into the kernel image (`=y`) or as
modules (`=m`), inflating the core image and multiplying configuration
states. hk draws a single hard line instead.

### Always built into the kernel image

Only components required to boot, schedule, manage memory, enforce
isolation, expose core kernel interfaces, and load modules live in the
resident kernel image:

- **Architecture support**: boot entry, paging/MMU, traps, SMP bring-up,
  interrupt controller and timer primitives, early boot console.
- **Core subsystems**: `mm/`, `task/`, `sync/`, `signal/`, `ipc/`, `ns/`,
  `cgroup/` (v2), `seccomp/`, `bpf/`, `keys/`, `time/`, `printk`/`kmsg`.
- **VFS and essential virtual filesystems**: VFS core plus `ramfs`, `tmpfs`,
  `devtmpfs`, `devpts`, `procfs`, `sysfs`, `cgroup2`, `nsfs`, `debugfs`, and
  `tracefs`.
- **Generic subsystem cores**: device model (`base/`), `block/` (`blk-mq`
  and partition/SCSI midlayers), `net/` (protocol stack and NAPI), `tty/`,
  `io/` (`epoll`, pipes, `io_uring`), and `gfx/` core.
- **Module loader and driver ABI**: module validation, relocation,
  lifecycle management (`init_module`, `finit_module`, `delete_module`), and
  the versioned kernel/driver ABI.

### Always built as loadable `.ko` modules

Hardware drivers live in a separate top-level subtree outside the core
kernel crate and build unconditionally into loadable `.ko` modules:

- Network drivers (e.g., `e1000`, `virtio-net`, Realtek, Intel families).
- Storage and bus-controller drivers (e.g., `virtio-blk`, AHCI, NVMe, xHCI
  and USB class drivers).
- Graphics, input, and other peripheral device drivers.
- Non-core on-disk filesystem drivers where separable from early boot.

There is **no** compile-time option to link these drivers into the kernel
image. Early-boot drivers load from the initramfs; remaining drivers load
from `/lib/modules` once the root filesystem mounts.

This hard split serves three purposes:

1. **Minimal resident image.** The core kernel stays small, fast to build,
   and easier to audit regardless of how many hardware devices hk supports.
2. **Enforced interface boundary.** Drivers interact with the kernel only
   through the explicit driver ABI rather than reaching into private core
   internals.
3. **Zero config matrix.** Every driver has one build mode (`.ko`) and one
   loading lifecycle.

### Enforcing the boundary in tree

The versioned `#[repr(C)]` kernel/driver ABI (`module/drv_abi.rs`,
`module/drv_exports.rs`) and `no_std` driver SDK (`modules/hk_mod/`) are live
in tree, and the entire SCSI and USB stacks (`scsi_mod`, `sd_mod`, `sg`,
`usbcore`, `xhci_hcd`, `usb_storage`, `ftdi_sio`) plus `vfat`, `jbd2`, and
`ext4` already build and ship unconditionally as `.ko` modules under
`modules/` with zero crate dependency on `hk-kernel` and zero in-kernel build
option. Remaining drivers still in `hw/` adhere to the same boundary while
queued for migration:

- Hardware-touching code stays in `hw/` or `arch/`; generic protocol and
  policy layers stay out of `hw/`.
- Drivers register through generic subsystem interfaces (`base/`, `block/`,
  `net/`, `tty/`) rather than hardcoding cross-subsystem hooks.
- Avoid introducing tight compile-time coupling between `hw/` and core
  internals that would block moving drivers across a dynamic `.ko` ABI.

## Minimal conditional compilation

hk has no Kconfig and no compile-time feature toggles for subsystems,
filesystems, or drivers. Each architecture has one canonical kernel build.

Permitted uses of `#[cfg]` are strictly bounded:

1. **Architecture selection** in `arch/mod.rs` (never scattered across
   generic subsystems).
2. **Host unit tests** (`#[cfg(test)]` / `#[cfg(not(test))]`).
3. **Narrow debug instrumentation** that does not alter kernel ABI or
   feature sets (currently `lockdep` and `mmcheck` in `Cargo.toml`).

Runtime mechanisms—kernel command-line parameters, `sysctl`, and loading
`.ko` modules—replace compile-time configuration.

## Linux compatibility

hk implements the Linux syscall ABI and semantics for each target
architecture (`x86-64` and `aarch64`). Linux defines expected behavior for
every implemented interface.

### Pragmatic scope

The goal is running 100% of *useful* modern Linux programs (such as standard
Debian userspace, toolchains, shells, networking tools, and servers)—not
reproducing 100% of Linux's legacy compatibility surface:

- **Syscalls**: prioritize modern syscalls needed by glibc, coreutils,
  Debian, and real workloads (`aarch64` exposes only the modern Linux
  syscall table). Track coverage in `doc/SYSCALLS.md`.
- **`ioctl`, `/proc`, and `/sys`**: implement pragmatically as real
  programs exercise them. Do not build speculative or obsolete pseudo-files.
- **Explicit non-goals**: 32-bit architectures and `compat` syscalls,
  cgroups v1 (cgroup v2 only), obsolete legacy hardware buses, and binary
  compatibility with upstream Linux `.ko` kernel modules (hk `.ko` modules
  target hk's own driver ABI).

### Differential verification

The boot test suite (`user/boot_tester`) and Debian image run unmodified on
both hk and a reference Linux kernel (`make check` vs `make check-linux`).
When hk disagrees with Linux on an implemented interface, Linux wins.

## Performance and concurrency

hk designs for high core counts from the start:

- **Per-CPU first.** Runqueues, page/slab caches, counters, and I/O queues
  default to per-CPU ownership. Shared globals require explicit
  justification and documented locking.
- **Linux-shaped locking.** Lock ordering, IRQ-safety classes, and RCU
  read-side paths follow Linux conventions and are documented in
  `doc/LOCKING.md`.
- **Zero-legacy data paths.** Per-queue block (`blk-mq`) and network (NAPI)
  paths avoid global locks and prepare for per-CPU MSI-X interrupt steering.

## Safety and verification

hk uses stable Rust (`no_std`, no nightly features) and confines `unsafe` to
a small set of audited wrappers (`arch/`, `mm/` core, `sync/`, `uaccess`,
and MMIO/DMA primitives). Subsystems and drivers above those wrappers stay
in safe Rust; see `doc/UNSAFE.md` and `doc/STYLE.md`.

Every commit must pass `make gate` independently: formatting, warning-free
Clippy on `x86-64`, `aarch64`, and `lockdep`, host unit tests, and parallel
QEMU boot suites against hk and reference Linux kernels. Phase-end gates add
`LOCKDEP=1`, `OVERFLOW=1`, TCG runs, and multi-boot stress sweeps.
