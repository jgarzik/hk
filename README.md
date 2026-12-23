# hk

A fast, Linux-compatible operating system kernel written in stable Rust for
modern multi-core 64-bit machines (`x86-64` and `aarch64`).

## Goals

- **Multi-core performance**: target modern 64-bit SMP hardware (`x86-64`,
  `aarch64`) with per-CPU data structures, fine-grained locking, and no
  32-bit or legacy hardware baggage.
- **Pragmatic Linux compatibility**: implement the native Linux syscall ABI
  per architecture to run 100% of *useful* Linux programs rather than 100%
  of Linux's historical surface. Implement `ioctl`s, `/proc`, and `/sys`
  pragmatically as real workloads require them.
- **Micro-macrokernel separation**: keep the core kernel image minimal—arch
  support, core subsystems, and essential virtual filesystems only. Place
  hardware drivers in a separate subtree shipped unconditionally as loadable
  `.ko` modules, with no compile-time option to build them into the kernel.
- **Minimal conditional compilation**: maintain one canonical kernel build
  per architecture. No Kconfig and no compile-time feature matrix for
  subsystems or drivers.

## Current status

hk boots SMP on `x86-64` (Multiboot2/GRUB, BIOS and UEFI, ACPI) and `aarch64`
(Linux arm64 boot protocol, device tree) under QEMU. A shared differential
harness (`user/boot_tester`) and a Debian trixie image (L0–L7 through
`systemd`) validate behavior directly against a reference Linux kernel on
both architectures.

Working subsystems include:

- **Scheduler & tasks**: SMP scheduler (stop, RT, EEVDF fair, idle),
  namespaces, `cgroup2` with memory charging and OOM, `seccomp`, and a
  verified BPF interpreter with maps and socket filters.
- **Memory management**: buddy, slab, and vmalloc allocators, CoW, shared
  memory, swap, 4-list LRU reclaim (`kswapd0`), shrinkers, OOM killer, and
  TLB shootdown.
- **Filesystems & I/O**: VFS (`ramfs`, `tmpfs`, `devtmpfs`, `devpts`,
  `procfs`, `sysfs`, `cgroup2`, `tracefs`, `debugfs`, `autofs4`, `nullfs`),
  Linux new mount API, `blk-mq`, native AIO, and `io_uring`.
- **Networking**: dual-stack IPv4/IPv6 (TCP, UDP, ICMP/ICMPv6, NDP/DAD/SLAAC,
  raw, ping, `AF_UNIX`, `AF_PACKET`, netlink, `ethtool`, `sock_diag`).
- **Consoles, graphics & input**: virtual terminals (`tty0..tty63`),
  `vgacon`, `fbcon`, `/dev/vcs*`, DRM core, `evdev`, and `uinput`.
- **Userspace workloads**: dynamic ELF execution and unmodified Debian trixie
  services (`systemd`, `nginx`, `redis-server`, OpenSSH, PostgreSQL 17, Git,
  SQLite, GNU autotools builds, and CPython 3.13 stdlib tests).

The repository separates four independent Cargo areas with unified output
under `target/`:

- `abi/` — zero-dependency `no_std` leaf crate (`hk-abi`) defining the shared
  `#[repr(C)]` kernel/driver C-ABI types, POD traits, and symbol signatures.
- `kernel/` — core resident kernel image and module loader.
- `modules/` — unconditional loadable `.ko` modules (block `brd`/`virtio_blk`/
  `nvme`, network `e1000`/`e1000e`/`r8169`/`virtio_net`, virtio `virtio`/
  `virtio_pci`, SCSI `scsi`, ATA `ata`/`ahci`, USB `usbcore`/`xhci_hcd`/
  `usb_storage`/`ftdi_sio`, input `atkbd`/`pcspkr`/`usbhid`/`virtio_input`,
  graphics `simpledrm`/`virtio_gpu`, and filesystems `vfat`/`jbd2`/`ext4`)
  built on the safe `modules/hk_mod/` SDK.
- `user/` — `no_std` differential boot test harness (`boot_tester`).

## Quick start

Run the `x86-64` or `aarch64` boot tests under QEMU:

```bash
make check       # Build x86-64 kernel and run boot tests
make check-arm   # Build aarch64 kernel and run boot tests
make gate        # Run lint, unit tests, hk/Linux boot tests, and Debian L7
make help        # List all build and test targets
```

See `DEVELOPMENT.md` for required packages, Rust targets, QEMU options, and
debugging workflows.

## Documentation

- `DESIGN.md` — architecture, micro-macrokernel boundary, compatibility
  policy, and conditional compilation rules.
- `DEVELOPMENT.md` — prerequisites, build targets, testing, and debugging.
- `doc/ROADMAP.md` — active phases, Debian compatibility ladder, and planned
  milestones.
- `doc/STYLE.md` — Rust design principles and coding conventions.
- `doc/LOCKING.md` — lock hierarchy, IRQ rules, and `lockdep` usage.
- `doc/UNSAFE.md` — `unsafe` placement, wrapper policy, and soundness rules.
- `doc/MEMORY.md` — virtual address space layouts for `x86-64` and `aarch64`.
- `doc/SYSCALLS.md` — Linux syscall coverage by subsystem.
- `BUGS.md` — known bugs and remaining Linux compatibility gaps.
