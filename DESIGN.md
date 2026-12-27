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
|                Core Kernel Image (kernel/, Always Built In)          |
|                                                                      |
|  Core:     mm, task/sched, sync/rcu, signal, ipc, ns, cgroup, bpf    |
|  VFS:      vfs core + ramfs, tmpfs, devtmpfs, devpts, procfs, sysfs  |
|  Classes:  base (device model), block (blk-mq), net, tty, input, io, gfx |
|  Arch:     x86-64 / aarch64 boot, paging, traps, IRQ, timers, early  |
|  Loader:   module loader + versioned kernel/driver C-ABI             |
+----------------------------------------------------------------------+
                     Versioned Kernel/Driver C-ABI
+----------------------------------------------------------------------+
|          Separate Module Tree (modules/, Unconditionally .ko)        |
|            No compile-time option to build into the kernel           |
|                                                                      |
|  Block (brd, virtio_blk, nvme)  | Net (e1000, e1000e, r8169,         |
|                                 |      virtio_net)                   |
|  Virtio (virtio, virtio_pci)    | SCSI (scsi: midlayer, sd, sg)      |
|  USB (usbcore, xhci_hcd,        | Filesystems (vfat, jbd2, ext4)     |
|       usb_storage, ftdi_sio)    | Graphics (simpledrm, virtio_gpu)   |
|  ATA (ata, ahci)                | Input (atkbd, pcspkr, usbhid,      |
|                                 |        virtio_input)               |
+----------------------------------------------------------------------+
```

### Target architectures and hardware discovery

hk targets 64-bit `x86-64` and `aarch64` exclusively:

- `x86-64` boots via Multiboot2 (GRUB, from BIOS or UEFI) and discovers CPUs and
  interrupt controllers through ACPI.
- `aarch64` boots via the Linux arm64 boot protocol and discovers platform
  hardware through the device tree.
- Both architectures enumerate expansion devices via PCI/PCIe.

Architecture-specific code lives in `kernel/arch/x86_64/` and
`kernel/arch/aarch64/` behind traits defined in `kernel/arch/mod.rs`. Generic
subsystems call arch traits rather than branching on architecture.
Single-architecture firmware and platform device code belongs under its
architecture directory—never under `kernel/hw/` or top-level `kernel/`:
ACPI (`arch/x86_64/acpi/`), APIC (`arch/x86_64/apic/`), 8259 PIC, 8250 serial,
and VGA live under `kernel/arch/x86_64/`; flattened device tree
(`arch/aarch64/dtb/`), GIC/ITS, and PL011 live under `kernel/arch/aarch64/`.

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
- **Core subsystems**: `kernel/mm/` (`alloc/`, `dma/`, `pgtable/`, `vma/` with
  red-black tree `VmaMap` and `Weak<Vma>` rmap, `cache/`, `reclaim/`),
  `kernel/task/` (`sched/`), `kernel/syscall.rs` (declarative
  `define_syscalls!` table with typed dispatch and Spectre v1 clamp),
  `kernel/sync/`, `kernel/signal/`, `kernel/ipc/`, `kernel/ns/`,
  `kernel/cgroup/` (v2 over `kernfs`), `kernel/seccomp/`, `kernel/bpf/`,
  `kernel/keys/`, `kernel/time/`, and `kernel/printk/` (`mod.rs`, `console.rs`,
  `kmsg.rs`, single structured record ring `printk::kmsg::LOG`).
- **VFS and essential virtual filesystems**: VFS core plus `ramfs`, `tmpfs`,
  `devtmpfs`, `devpts`, `procfs`, `sysfs`, `cgroup2`, `nsfs`, `debugfs`, and
  `tracefs` (concrete filesystems under `kernel/fs/filesystems/`).
- **Generic subsystem cores**: reference-counted device model
  (`kernel/base/` with `Arc<BusType>`, `Arc<Class>`, and `Arc<Driver>`),
  `kernel/block/` (`blk-mq` with `Request` owning `BioList`, gendisk, and
  partitions), `kernel/net/` (unified dual-stack IPv4/IPv6 protocol stack
  and NAPI), `kernel/tty/` (`Arc<Tty>`, `TtyCharNode`, `UartTty` serial
  core, and VTs), `kernel/input/` (`evdev`, `uinput`), `kernel/io/`
  (`epoll`, pipes, unified `IoReq` `io_uring`), and `kernel/gfx/`
  (`DrmCore` over `ScanoutOps` plus `fbcon`).
- **Module loader and driver ABI**: `kernel/module/` handles validation,
  relocation, lifecycle management (`init_module`, `finit_module`,
  `delete_module`), and the versioned `#[repr(C)]` kernel/driver C-ABI.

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

The shared zero-dependency `no_std` leaf crate `abi/` (`hk-abi`) is the
single source of truth for `#[repr(C)]` kernel/module ABI types, plain-old-data
(`pod`) traits, ELF module descriptors, and all exported `hk_*` symbol
signatures. Both `kernel/` (verified at compile time in
`kernel/module/abi_check.rs` and implemented in `kernel/module/*_exports*`)
and the `no_std` driver SDK (`modules/hk_mod/`) depend on `hk-abi`, keeping
`kernel/` and `modules/` in independent Cargo workspaces with zero crate
dependency from `modules/` on `hk-kernel`. Drivers implement safe Rust SDK
traits in `modules/hk_mod/` (`define_module!`, `PciDriverOps`, `NetDevOps`,
`TtyOps`, `MqOps`, `DiskOps`, `CharDevOps`, `DrmOps`, `InputDevOps`,
`FileSystem`, `BusOps`, `ClassOps`, `DriverOps`) rather than raw C
trampolines. All hardware and on-disk filesystem drivers—block (`brd`,
`virtio_blk`, `nvme`), network (`e1000`, `e1000e`, `r8169`,
`virtio_net`), virtio (`virtio`, `virtio_pci`), SCSI (`scsi`: midlayer, `sd` and `sg`), ATA (`ata`,
`ahci`), USB (`usbcore`, `xhci_hcd`, `usb_storage`,
`ftdi_sio`), input (`atkbd`, `pcspkr`, `usbhid`, `virtio_input`),
graphics (`simpledrm`, `virtio_gpu`), and filesystems (`vfat`, `jbd2`,
`ext4`)—build and ship unconditionally as `.ko` modules under `modules/`.
`kernel/hw/` retains only generic bus cores (PCI/PCIe); generic DMA and
MMIO layers live under `kernel/mm/` (`mm/dma/`, `mm/pgtable/mmio.rs`),
firmware loading lives in `kernel/base/firmware.rs`, and the RTC class lives
in `kernel/time/rtc.rs`:

- Hardware-touching bus cores and early boot consoles stay in `kernel/hw/`
  or `kernel/arch/`; generic protocol and policy layers stay out of
  `kernel/hw/`.
- Drivers register through generic subsystem interfaces (`kernel/base/`,
  `kernel/block/`, `kernel/net/`, `kernel/tty/`) via the versioned C-ABI
  rather than hardcoding cross-subsystem hooks.
- Never add new hardware drivers into `kernel/hw/`; place them under
  `modules/` behind the dynamic `.ko` ABI.

## Minimal conditional compilation

hk has no Kconfig and no compile-time feature toggles for subsystems,
filesystems, or drivers. Each architecture has one canonical kernel build.

Permitted uses of `#[cfg]` are strictly bounded:

1. **Architecture selection** in `kernel/arch/mod.rs` (never scattered across
   generic subsystems).
2. **Host unit tests** (`#[cfg(test)]` / `#[cfg(not(test))]`).
3. **Narrow debug instrumentation** that does not alter kernel ABI or
   feature sets (`lockdep` and `mmcheck` in `kernel/Cargo.toml`).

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

hk uses stable Rust (`no_std`, no nightly features) and enforces `doc/UNSAFE.md`
across the tree (zero `static mut`, `unsafe_op_in_unsafe_fn` denied, 100%
`// SAFETY:` and `# Safety` coverage checked by Clippy and `make unsafe-stats`).
Low-level wrappers (`kernel/arch/`, `kernel/mm/`, `kernel/sync/`, `kernel/util/`,
`kernel/uaccess.rs`, `kernel/module/`) hold most `unsafe` blocks, with smaller
FFI/RCU/intrusive-list surfaces in `fs/`, `task/`, and `modules/` and near-zero
`unsafe` in `net/`, `bpf/`, `ns/`, `cgroup/`, `keys/`, and `seccomp/`. See
`doc/UNSAFE.md` and `doc/STYLE.md`.

The tip of a series must pass `make gate`: formatting, warning-free
Clippy on `x86-64`, `aarch64`, and `lockdep`, host unit tests, and parallel
QEMU boot suites against hk and reference Linux kernels. Phase-end gates add
`LOCKDEP=1`, `OVERFLOW=1`, TCG runs, and multi-boot stress sweeps.
