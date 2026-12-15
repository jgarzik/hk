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

Debian trixie built by mmdebstrap, sysvinit as PID 1, serial console,
x86-64 and arm64 under QEMU. The reference is the check-linux kernel.
Each rung is one result the harness prints.

| Rung | Name | Passes when |
|------|------|-------------|
| L0 | image | the root builds for both arches, cached by input hash, and boots to login on the reference Linux; the strace manifest is saved |
| L0b | size | hk boots an initramfs of the Debian root's size, both arches |
| L1 | DEB_SH | hk runs the root with `init=/bin/sh`; a command script matches Linux |
| L2 | DEB_RCS | `/sbin/init` completes rcS and runlevel 2 as on Linux |
| L3 | DEB_LOGIN | getty on the serial port, login, bash job control, clean `poweroff` |
| L4 | DEB_NET | ifup with dhclient on slirp, ping, DNS, a TCP fetch |
| L5 | DEB_TESTS | the test script matches Linux, with `su` and `apt-get install` of a package |
| L6 | DEB_DISK | ext4 root on virtio-blk, read-only, then read-write |
| L7 | DEB_SYSTEMD | systemd reaches multi-user (doc/res/hk-systemd-prep.md) |

The Debian target is met at L5 (tmpfs root); `check-debian{,-arm}`
joins `make gate` there.

| # | Phase | Why here |
|---|-------|----------|
| 0 | P — probes and harness | L0, L0b: measures what Debian needs before code is written |
| 1 | H — Debian userland | L1, L2 |
| 2 | N — login and su | L3, L5's `su` |
| 3 | I — Debian networking | L4 |
| 4 | DT — Debian tests | L5; check-debian joins the gate |
| 5 | X — ext4 | L6 |
| 6 | SD — systemd | L7 |
| 7 | NW — network sweep close-out | bugs first among the rest |
| 8 | Y — tty and console core | prerequisite of VT (11) |
| 9 | J — reclaim and OOM | long Debian runs |
| 10 | T — device topology | SCSI midlayer for AHCI, USB hubs |
| 11 | V — virtual terminals | console, keyboard, logind/Xorg ABI |
| 12 | M4 — DMA and MMIO | typed DMA for the real-hardware drivers |
| 13 | D — Dell OptiPlex 3020 bring-up | interrupt routing, xHCI, AHCI, UEFI, NIC |
| 14 | M3 — rest of the bus/DT cleanup | after the drivers settle |
| 15 | M5 — split functions over 150 lines | pure moves |
| 16 | S1 — idioms | small, wide |
| 17 | S2 — docs | last: describes the final code |
| 18 | E — eBPF attach points, then a JIT | the engine (`bpf/`) is specified and tested; README wishlist |

Phases 1 to 3 overlap: once L1 passes, ledger items are independent
and run in parallel worktrees.

Not scheduled: HADL proper (`doc/ideas/HADL-driver-architecture-research.md`:
typed register vocabulary, Ethernet engine, chip descriptions, signed
driver packages and loader, native escape modules). Only its
preparatory items are in the phases above (M4, D's firmware
loading); HADL itself waits for the owner's go-ahead.

## 0. P — probes and harness

- `tools/debian-root.sh`: mmdebstrap (minbase, sysvinit-core, iproute2,
  ifupdown, isc-dhcp-client, procps, strace) into an uncompressed cpio,
  cached by input hash; the foreign arch through qemu-user binfmt.
  `check-debian-linux{,-arm}` boots it on the reference Linux first.
- Linux demand manifest: `/init` is a shell wrapper that attaches
  `strace -f -y -p 1` (output to a second serial port), then execs
  `/sbin/init`. A script reduces the trace to one line per distinct
  demand (syscall and flags, ioctl request, socket triple, sockopt,
  netlink family and type, mount fstype and flags, /proc, /sys and
  /dev paths, prctl and fcntl commands) under `target/`, and marks
  each present, absent or unknown in hk. Static pre-check for
  lookahead package sets: `tools/debian-scan.py`.
- Miss ledger: a `compat` trace system (`trace_event=compat`, mirrored
  to the serial log) with one event, comm and pid, per refusal that
  means "not implemented": ENOSYS, an ioctl dispatcher's default arm,
  unknown sockopt, socket family, netlink family or type, filesystem
  type, mount flag, prctl/fcntl/madvise command, and ENOENT under
  /proc, /sys and /dev. The harness ranks it and drops paths Linux
  also answered ENOENT.
- Differential test script: one script run in the guest on both
  kernels, outputs normalised and diffed.
- L0b: a padded initramfs of the root's size boots on hk; the
  check-debian memory size is fixed.

`check-debian{,-arm}` runs as its own cached lane, outside `make gate`,
until L5.

## 1. H — Debian userland

Items in ledger order, from the manifest. Expected among them: devpts
and ptys (ptmx, TIOCGPTN/TIOCSPTLCK/TIOCGPTPEER, newinstance; also the
boot test of N_TTY input); /proc: stat, uptime, filesystems, cpuinfo,
swaps, devices (with the block section), consoles, modules,
sysvipc/{msg,sem}, sys/kernel/{hostname, osrelease, ostype,
random/{boot_id,uuid,entropy_avail,poolsize}, pid_max, cap_last_cap,
printk, sem, shm*, msg*}, pid/{comm, limits, oom_score_adj, loginuid};
uname release in Linux form. An item the manifest does not show is not
built here. Tests PTY_BASIC, PROC_BASICS, DEB_SH, DEB_RCS.

## 2. N — login and su

Interactive login on the serial port and on a pty, and `su` over the
set-id and capability paths already in the tree. Tests DEB_LOGIN
(agetty autologin, bash job control, poweroff), DEB_SU.

## 3. I — Debian networking

ifupdown with dhclient (AF_PACKET and raw paths), in ledger order;
SIOCETHTOOL where dhclient or ifup need it; Linux errnos where
AF_INET6 is tried. Test DEB_NET (DHCP on QEMU slirp, ip addr, ping,
TCP fetch, DNS).

## 4. DT — Debian tests

The differential script grown to the basic test set: file and process
tools, `su`, `apt-get update` and `apt-get install` of one package
over slirp, shutdown. `check-debian{,-arm}` joins `make gate`.
`check-stress` runs the Debian image.

## 5. X — ext4

Read-only first (extents, 64bit, metadata_csum, flex_bg, dir_index,
inline data as trixie's mkfs makes them), `root=` on a virtio-blk
partition by device, UUID and PARTUUID; then the journal (replay,
then write), orphan_file, and read-write. The block layer and buffer
head gaps in BUGS.md that ext4 meets come with it. Test DEB_DISK.

## 6. SD — systemd

doc/res/hk-systemd-prep.md, re-measured with the manifest and the
ledger on a systemd image: the new mount API (fsopen, fsconfig,
fsmount, move_mount, open_tree, mount_setattr), autofs4, cgroup2 as
systemd uses it, swap by unit. Test DEB_SYSTEMD.

## 7. NW — network sweep close-out

The rest of the network sweep, paused unstarted: classic socket
filters on every socket (SO_ATTACH_FILTER / SO_GET_FILTER beyond
AF_PACKET: tcp_filter, UDP, raw, ping, unix, netlink); the
rtnetlink and IP items left in BUGS.md (link rename and netns moves,
operstate/linkmode, address lifetimes, promote_secondaries,
`ip route get iif`, multipath and nexthop objects, IP options on
TCP, mq_notify SIGEV_THREAD); then an audit of the network parsers
added by the sweep (lengths, panics, copy-outs, per-user limits).

## 8. Y — tty and console core

- TtyDriver ops (install, ioctl fall-through, resize, init_termios)
  on the serial drivers.
- Console core: register_console with console= rules, preferred
  console and CON_CONSDEV order, `console_device` for /dev/console,
  arm64 stdout-path, per-console log replay, /proc/consoles,
  earlyprintk/earlycon boot consoles. `console/active` stays in Linux
  order.
- Each port's flip buffer pushed by its own work item on the IRQ-safe
  workqueue (the ttyflip thread goes).
- ioremap_wc (x86 PAT WC, arm64 Normal-NC) and bulk IoMem copies.
- Hangup by TIOCVHANGUP and carrier loss (vhangup, session-leader
  exit and port removal hang up already).
- `-vga std` pinned in run-qemu.sh and linux-boot-tester.sh.

Items the ladder pulled into phase 1 are not repeated here.

## 9. J — reclaim and OOM

kswapd, priority reclaim, the slab shrinker API, the OOM killer with
oom_score_adj; shmem/tmpfs pages swap out (Linux shmem_writeout). Test: 1000 fork+exec of a dynamic binary with slab flat;
OOM kill semantics. Moves ahead if the Debian tests show slab growth
or an OOM.

## 10. T — device topology

Missing intermediate subsystems, built in Linux's shape (no faked
paths):
- T1 SCSI midlayer: Scsi_Host and the scsi_host class, the scsi bus
  with targets and devices and their scan, sd as a scsi driver bound to
  disk devices, scsi_device attributes, the scsi_disk class;
  usb-storage registers a host per interface. Prerequisite of AHCI.
- T2 USB: both xHCI root hubs (USB2 and USB3 port ranges), the hub
  driver (port devices, port-status hotplug, route strings, B-P.P
  names), usbfs /dev/bus/usb.
- T3 amba bus: DT primecell devices (periphid, amba:d MODALIAS); PL011
  and PL031 move onto it. ECAM and DT device info from the device tree
  through arch callbacks.
- x86 ttyS0 below the ACPI PNP0501 device waits for ACPI namespace
  enumeration (D).

## 11. V — virtual terminals

Linux drivers/tty/vt equivalence:
- P1 VT core and dummycon: tty1..63 and tty0, con_write C0 controls
  and scrolling, the VT console (console=tty0/ttyN), KDGKBTYPE,
  VT_GETSTATE, VT_OPENQRY.
- P2 escape/CSI parser, SGR and palette, G0/G1 and consolemap, cp437
  and UTF-8, DSR/DA responses; /dev/vcs, vcsa, vcsu.
- P3 renderers: vgacon and fbcon (no scrollback, as Linux); the panic
  path; `make check-gfx` outside the gate.
- P4 switching and modes: VT_ACTIVATE/WAITACTIVE/SETMODE/RELDISP,
  KDSETMODE, VT_DISALLOCATE, VT_RESIZE, VT_LOCKSWITCH, TIOCLINUX
  subset; /sys/class/tty/tty0/active with poll.
- P5 input core, evdev (EVIOC* subset, grab, revoke, mask), uinput;
  /sys/class/input with uevents.
- P6 keyboard handler: keymaps, all key handlers, four modes, unicode,
  diacritics, the KD* keyboard ioctls, LEDs, Alt-Fn,
  Ctrl-Alt-Del.
- P7 keyboard hardware: xHCI interrupt endpoints, USB HID boot
  keyboard, i8042/atkbd, virtio-input.
- P8 fonts and maps: KDFONTOP, unimap and screen-map ioctls, colormap,
  KIOCSOUND/KDMKTONE.
- P9 virtio-gpu 2D (checked in check-gfx).

## 12. M4 — DMA and MMIO

The streaming DMA API kept and typed (no raw physical addresses, unmap
on completion), `DmaAddr` with a private constructor, `DmaRing<T: Pod>`
with volatile access (e1000, then virtio, xHCI), xHCI rings through
the DMA API, ordered IoMem writes plus `_relaxed` variants, PL011/
PL031 registers on IoMem, xHCI quirks as bitflags; releases the
matching BUGS.md "unsafe not yet wrapped" items.

## 13. D — Dell OptiPlex 3020 bring-up

In the Dell order: IOAPIC with ACPI _PRT routing, MSI and MSI-X (x86
LAPIC messages; arm64 GICv3 ITS/GICv2m on QEMU virt), ACPI namespace
enumeration enough for PNP devices; request_firmware (Linux
firmware_class paths); xHCI on Lynx Point; AHCI 8c02 through libata
and SAT on the SCSI midlayer; UEFI boot; RTL8168g.

## 14–17. M3, M5, S1, S2

- M3 aarch64 DT information in its own type, not AcpiInfo; remaining
  "(stub for now)" banners.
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

## 18. E — eBPF attach points, then a JIT

hk's single BPF engine (`bpf/`: RFC 9669 interpreter over checked
regions, iterative verifier, Linux's classic converter) runs seccomp
and classic socket filters; nothing yet runs a program loaded with
bpf(2). In order:

- Maps in programs: BPF_PSEUDO_MAP_FD loads, map_lookup/update/delete
  helpers, map-value pointers (or-null until checked) in the verifier
  and as a third interpreter region; map memory charged (BUGS.md).
- The socket filter context (struct __sk_buff field rewrites, Linux
  bpf_convert_ctx_access) and SO_ATTACH_BPF / SO_DETACH_BPF.
- Verifier range tracking (scalar bounds, tnum) for variable offsets
  and bounded loops; bpf-to-bpf calls; then cgroup skb/sock attach and
  BPF_LINK, and the BTF libbpf needs.
- Last, a per-arch JIT with constant blinding: it gives up the
  interpreter's run-time region checks, so it waits until the verifier
  is trusted (Linux's verifier bugs are its main CVE source).
