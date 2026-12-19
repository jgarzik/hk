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

hk boots SMP on `x86-64` (Multiboot2/GRUB, ACPI) and `aarch64` (device tree)
under QEMU. A shared test harness (`user/boot_tester`) and a Debian trixie
image validate behavior directly against a real Linux kernel.

Working subsystems include an SMP scheduler (stop, RT, EEVDF fair, idle),
buddy/slab/vmalloc memory management (CoW, shared memory, swap, reclaim,
OOM, TLB shootdown), VFS (`ramfs`, `tmpfs`, `devtmpfs`, `devpts`, `procfs`,
`sysfs`, `cgroup2`, `tracefs`, `debugfs`, `autofs4`), virtual terminals
(`tty0..tty63`, `vgacon`, `fbcon`, `/dev/vcs*`), input (`evdev`, `uinput`,
VT keyboard), `blk-mq`, IPv4 networking (TCP, UDP, ICMP, `AF_UNIX`,
`AF_PACKET`, netlink), dynamic ELF execution, `io_uring`, `seccomp`, and a
verified BPF interpreter.

The repository separates three independent build areas with unified output
under `target/`:
- `kernel/` — core resident kernel image and versioned driver C-ABI.
- `modules/` — unconditional loadable `.ko` modules (block `brd`/`virtio_blk`/`nvme`,
  network `e1000`/`e1000e`/`r8169`/`virtio_net`,
  virtio `virtio`/`virtio_pci`, SCSI
  `scsi_mod`/`sd_mod`/`sg`, ATA `libata`/`libahci`/`ahci`, USB
  `usbcore`/`xhci_hcd`/`usb_storage`/`ftdi_sio`, input
  `atkbd`/`pcspkr`/`usbhid`/`virtio_input`, graphics
  `simpledrm`/`virtio_gpu`, and filesystems `vfat`/`jbd2`/`ext4`) built on
  `modules/hk_mod/`.
- `user/` — `no_std` differential boot test harness (`boot_tester`).

## Quick start

Run the `x86-64` or `aarch64` boot tests under QEMU:

```bash
make check       # Build x86-64 kernel and run boot tests
make check-arm   # Build aarch64 kernel and run boot tests
make gate        # Run lint, unit tests, hk/Linux boot tests and Debian workloads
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
