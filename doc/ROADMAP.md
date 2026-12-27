# hk roadmap

One sequence of phases, in order. Order rule: the lowest failing rung
of the Debian ladder first; a refactor or sweep moves ahead of it only
when a measured Debian failure lands in the code that refactor
rewrites; bugs the ladder finds are fixed as found. After the ladder:
largest blast radius, then dependencies. Every phase follows CLAUDE.md:
Linux semantics binding, LOCKING.md with each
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

## The application ladder

Unmodified Debian programs at work, on the same two architectures and
against the same reference (`make check-apps`, `check-apps-arm`,
`check-apps-systemd`, `check-apps-systemd-arm`; by hand):
- `check-apps`: procps, strace, SQLite, Git, Redis, nginx, OpenSSH.
- `check-apps-systemd`: GPT ext4 rootfs booted under unmodified Debian
  systemd (`nginx`, `redis-server`, `ssh`, and `postgresql` 17 running
  with their shipped unit files and default configs), GNU `gzip` 1.13
  upstream C autotools (`./configure && make -j4 && make check`), and a
  32-module kernel-exercising CPython 3.13 stdlib suite (backed by a
  full CPython 3.13 discovery audit at 439/440 module parity with
  reference Linux 6.8, plus host IPv6 dual-stack networking).

Next rung:
- Docker's or Podman's container runtime.

| # | Phase | Why here |
|---|-------|----------|
| 9 | D — Dell OptiPlex 3020 bring-up | interrupt routing, xHCI, AHCI, UEFI, NIC |
| 10 | C — `kernel/` consolidation | plateau: remove debt before new surface |
| 11 | K — remaining `.ko` driver ABI | micro-macrokernel boundary (`DESIGN.md`) |
| 13 | S2 — docs | last: describes the final code |
| 14 | E — eBPF attach points, then a JIT | extends `bpf/` (verified engine already in tree) |

Not scheduled: HADL proper (`doc/ideas/HADL-driver-architecture-research.md`:
declarative DSL, `.hkd` data packages, and native escape modules). The
active driver architecture targets unconditional `.ko` modules in a
separate driver subtree (`modules/`, `DESIGN.md`); `D`'s firmware
loading remains as a general prerequisite.

## 9. D — Dell OptiPlex 3020 bring-up

Boot, interrupt routing, storage and network drivers are exercised in
QEMU (`make check-uefi`: OVMF, q35, the Dell's CPU count and RAM size).
Remaining, in the Dell order:

- On the machine itself, with the diagnostic image (`make iso
  MACHINE=dell`): UEFI cold and warm boot, USB keyboard and
  storage (Lynx Point xHCI, EHCI port routing), the AHCI `8086:8c02` PCS
  quirk, RTL8168g firmware load, MSI and sustained TCP, Debian to a
  login, clean shutdown.

## 10. C — `kernel/` consolidation

A top-down review of `kernel/` against Linux's structure, subsystem by
subsystem. The work list is `BUGS.md`, "Consolidation audit gaps, by
phase"; an entry is deleted by the commit that fixes it. Sub-phases, in
order:

- C1 correctness: bugs and syscall-path rule breaches, each with a
  reproducing test.
- C2 hygiene: dead code, lint suppressions, stray `cfg`, unused uapi
  constants, and S2's comment work for `kernel/`.
- A second review pass over function bodies, `doc/LOCKING.md` against
  the code, and `doc/UNSAFE.md`; its findings join the list.
- C3 shared helpers, C4 consolidation within one subsystem, C5 layout
  (file splits and moves), C6 redesign toward Linux's design.

## 11. K — remaining `.ko` driver ABI

Extend the existing micro-macrokernel boundary (`DESIGN.md`, `abi/`,
`modules/hk_mod/`):

- Place new real-hardware graphics and peripheral drivers under `modules/`
  implementing the safe `hk_mod` SDK traits (`DrmOps`, `PciDriverOps`,
  `NetDevOps`, `MqOps`/`DiskOps`, `TtyOps`, `InputDevOps`, `FileSystem`),
  leaving only arch support, core subsystems, generic class cores
  (`kernel/gfx/core.rs` `DrmCore`/`ScanoutOps` and `fbcon`), early consoles,
  and essential virtual filesystems in `kernel/`.

## 13. S2 — docs

- S2 `# Arguments`/`# Returns` blocks and `// ====` banners removed;
  history and speculative comments rewritten to the current state;
  `TODO(unsafe)` lines kept. Phase C does this for `kernel/`; `modules/`
  and `user/` remain here.

## 14. E — eBPF attach points, then a JIT

`kernel/bpf/` runs seccomp, classic socket filters, and native
`BPF_PROG_TYPE_SOCKET_FILTER` programs (`SO_ATTACH_BPF`/`SO_DETACH_BPF`,
`PACKET_FANOUT_EBPF`) with map access (`BPF_PSEUDO_MAP_FD`/
`BPF_PSEUDO_MAP_VALUE`, `map_lookup`/`update`/`delete`, `PTR_TO_MAP_VALUE`
with null-check refinement and atomic ops, map memory charging) and full
`struct __sk_buff` context access (`sk_filter_is_valid_access`, writable
`cb[0..5]`, `skb_load_bytes`). Remaining work, in order:

- Verifier range tracking (scalar bounds, `tnum`) for variable offsets and
  bounded loops; bpf-to-bpf calls; cgroup skb/sock attach, `BPF_LINK`, and
  the BTF `libbpf` needs.
- Per-arch JIT with constant blinding: waits until the verifier is trusted
  (it gives up the interpreter's run-time region checks).
