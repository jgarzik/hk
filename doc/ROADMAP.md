# hk roadmap

One sequence of phases, in order. Order rule: the lowest failing rung
of the Debian ladder first; a refactor or sweep moves ahead of it only
when a measured Debian failure lands in the code that refactor
rewrites; bugs the ladder finds are fixed as found. After the ladder:
largest blast radius, then dependencies. Every phase follows CLAUDE.md:
Linux semantics binding, each commit gated alone, LOCKING.md with each
lock change, a boot test on hk and Linux for new behavior, /code-review
and the heavy gate (uncached gate, LOCKDEP x86+arm, TCG, stress with
OVERFLOW=1) at phase end. Gaps a phase leaves go to BUGS.md.

When a subsystem is opened for a ladder item, that item is fixed to
Linux semantics and neighbouring gaps go to BUGS.md; deepening the
subsystem is a later phase.

## The Debian ladder

Debian trixie built by mmdebstrap, serial console, x86-64 and arm64 under
QEMU (`1536M` RAM). All rungs L0 through L7 (`DEB_SH`, `DEB_RCS`,
`DEB_LOGIN`/`DEB_SU`, `DEB_NET`, `DEB_TESTS`, `DEB_DISK`, `DEB_SYSTEMD`)
are gated on both architectures against the reference Linux kernel.

| # | Phase | Why here |
|---|-------|----------|
| 7 | V — virtual terminals (P7–P9) | hardware keyboard `.ko` drivers, fonts/maps, `virtio-gpu` 2D |
| 8 | M4 — DMA and MMIO | typed DMA for the real-hardware drivers |
| 9 | D — Dell OptiPlex 3020 bring-up | interrupt routing, xHCI, AHCI, UEFI, NIC |
| 10 | M3 — rest of the bus/DT cleanup | after the drivers settle |
| 11 | K — remaining `.ko` driver ABI & graphics split | micro-macrokernel boundary (`DESIGN.md`) |
| 12 | M5 — split functions over 150 lines | pure moves |
| 13 | S1 — idioms | small, wide |
| 14 | S2 — docs | last: describes the final code |
| 15 | E — eBPF attach points, then a JIT | extends `bpf/` (verified engine already in tree) |

Not scheduled: HADL proper (`doc/ideas/HADL-driver-architecture-research.md`:
declarative DSL, `.hkd` data packages, and native escape modules). The
active driver architecture targets unconditional `.ko` modules in a
separate driver subtree (`modules/`, `DESIGN.md`); `M4` and `D`'s firmware
loading remain as general prerequisites.

## 7. V — virtual terminals (remaining: P7–P9)

- **P7 keyboard hardware (`.ko` modules)**: xHCI interrupt endpoints, USB HID
  boot keyboard (`usbhid`), `i8042`/`atkbd`, and `virtio_input`.
- **P8 fonts and maps**: `KDFONTOP`, unimap and screen-map ioctls, colormap
  (`GIO_CMAP`/`PIO_CMAP`), and `KIOCSOUND`/`KDMKTONE`.
- **P9 `virtio-gpu` 2D** (checked in `make check-gfx`).

## 8. M4 — DMA and MMIO

The streaming DMA API kept and typed (no raw physical addresses, unmap
on completion), `DmaAddr` with a private constructor, `DmaRing<T: Pod>`
with volatile access (e1000, then virtio, xHCI), xHCI rings through
the DMA API, ordered IoMem writes plus `_relaxed` variants, PL011/
PL031 registers on IoMem, xHCI quirks as bitflags; releases the
matching BUGS.md "unsafe not yet wrapped" items.

## 9. D — Dell OptiPlex 3020 bring-up

In the Dell order: IOAPIC with ACPI _PRT routing, MSI and MSI-X (x86
LAPIC messages; arm64 GICv3 ITS/GICv2m on QEMU virt), ACPI namespace
enumeration enough for PNP devices; request_firmware (Linux
firmware_class paths); xHCI on Lynx Point; AHCI 8c02 through libata
and SAT on the SCSI midlayer; UEFI boot; RTL8168g.

## 10. M3 — rest of the bus/DT cleanup

- aarch64 DT information in its own type, not AcpiInfo; remaining
  "(stub for now)" banners.

## 11. K — remaining `.ko` driver ABI & graphics split

Extend the existing micro-macrokernel boundary (`DESIGN.md`, `modules/`):

- Extend the `#[repr(C)]` driver ABI for future driver classes (graphics/DRM,
  input/evdev, AHCI/libata, NVMe, firmware loading).
- Move `SimpleDRM` / `virtio-gpu` and future real-hardware drivers into
  `modules/` as they are implemented, leaving only arch support, core
  subsystems, generic class cores, early consoles, and essential virtual
  filesystems in `kernel/`.

## 12–14. M5, S1, S2

- M5 the functions over 150 lines (copy_process, sys_prctl,
  kmain, do_mmap, exec_file, sys_semctl, sys_mremap, the arm64 DT NUMA
  parser, exit_current, waitid, adjtimex) split into per-command or
  per-step helpers.
- S1 O(n²) VMA loops to iterators; sentinels to Option;
  `from_ne_bytes(..try_into().unwrap())` to `pod!`; `current_mm()`;
  struct-update syntax in user/;
  one LE/BE byte reader, no slice `unwrap` on
  device or disk data.
- S2 `# Arguments`/`# Returns` blocks and `// ====` banners removed;
  history and speculative comments rewritten to the current state;
  `TODO(unsafe)` lines kept.

## 15. E — eBPF attach points, then a JIT

`kernel/bpf/` runs seccomp, classic socket filters, and native
`BPF_PROG_TYPE_SOCKET_FILTER` programs (`SO_ATTACH_BPF`/`SO_DETACH_BPF`,
`PACKET_FANOUT_EBPF`). Remaining work, in order:

- Maps in programs: `BPF_PSEUDO_MAP_FD` loads, `map_lookup`/`update`/`delete`
  helpers, map-value pointers (or-null until checked) in the verifier and as
  a third interpreter region; map memory charged (`BUGS.md`).
- Full `struct __sk_buff` context field rewrites (`bpf_convert_ctx_access`).
- Verifier range tracking (scalar bounds, `tnum`) for variable offsets and
  bounded loops; bpf-to-bpf calls; cgroup skb/sock attach, `BPF_LINK`, and
  the BTF `libbpf` needs.
- Per-arch JIT with constant blinding: waits until the verifier is trusted
  (it gives up the interpreter's run-time region checks).
