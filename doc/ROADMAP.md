# hk roadmap

One sequence of phases, in order. Order rule: bugs first, then the
largest blast radius (refactors before more code lands on them), then
dependencies, then the Debian goal (boot Debian trixie from a tmpfs
initramfs: sysvinit now, systemd next: doc/res/hk-systemd-prep.md). Every phase follows CLAUDE.md:
Linux semantics binding, each commit gated alone, LOCKING.md with each
lock change, a boot test on hk and Linux for new behavior, /code-review
and the heavy gate (uncached gate, LOCKDEP x86+arm, TCG, stress with OVERFLOW=1) at
phase end. Gaps a phase leaves go to BUGS.md.

| # | Phase | Why here |
|---|-------|----------|
| 0 | NW — network sweep close-out | bugs first: the network sweep's open items |
| 1 | Y — tty and console core | prerequisite of devpts (2) and VT (5) |
| 2 | H — Debian kernel interfaces | DEB_SH, DEB_RCS |
| 3 | I — Debian networking | DEB_NET |
| 4 | T — device topology | SCSI midlayer for AHCI, USB hubs |
| 5 | V — virtual terminals | console, keyboard, logind/Xorg ABI |
| 6 | J — reclaim and OOM | long Debian runs |
| 7 | N — credentials and login | DEB_LOGIN, DEB_SU; check-debian joins the gate |
| 8 | M4 — DMA and MMIO | typed DMA for the real-hardware drivers |
| 9 | D — Dell OptiPlex 3020 bring-up | interrupt routing, xHCI, AHCI, UEFI, NIC |
| 10 | M3 — rest of the bus/DT cleanup | after the drivers settle |
| 11 | M5 — split functions over 150 lines | pure moves |
| 12 | S1 — idioms | small, wide |
| 13 | S2 — docs | last: describes the final code |
| 14 | E — eBPF attach points, then a JIT | the engine (`bpf/`) is now specified and tested; README wishlist; not Debian-blocking |

Not scheduled: HADL proper (`doc/ideas/HADL-driver-architecture-research.md`:
typed register vocabulary, Ethernet engine, chip descriptions, signed
driver packages and loader, native escape modules). Only its
preparatory items are in the phases above (M4, D's firmware
loading); HADL itself waits for the owner's go-ahead.

## 0. NW — network sweep close-out

The rest of the network sweep, paused unstarted: classic socket
filters on every socket (SO_ATTACH_FILTER / SO_GET_FILTER beyond
AF_PACKET: tcp_filter, UDP, raw, ping, unix, netlink); the
rtnetlink and IP items left in BUGS.md (link rename and netns moves,
operstate/linkmode, address lifetimes, promote_secondaries,
`ip route get iif`, multipath and nexthop objects, IP options on
TCP, mq_notify SIGEV_THREAD); then an audit of the network parsers
added by the sweep (lengths, panics, copy-outs, per-user limits).

## 1. Y — tty and console core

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

## 2. H — Debian kernel interfaces

devpts and ptys (ptmx, TIOCGPTN/TIOCSPTLCK/TIOCGPTPEER, newinstance);
/proc: cmdline, stat, uptime, loadavg, filesystems, cpuinfo, swaps,
devices (with the block section), sys/kernel/{hostname, osrelease,
ostype, random/{boot_id,uuid,entropy_avail}, pid_max, cap_last_cap,
printk}, pid/{comm, cwd, root, limits, oom_score_adj}; uname release
in Linux form; harness `tools/debian-root.sh` (apt-get download,
dpkg-deb -x, fakeroot cpio) and `check-debian{,-arm}`, cached by input
hash. Tests PTY_BASIC, PROC_BASICS, DEB_SH, DEB_RCS.

## 3. I — Debian networking

ifupdown with dhclient (AF_PACKET and raw paths);
/proc/sys/net/ipv4/{conf,neigh}/*, /proc/net/{raw,icmp}; SIOCETHTOOL
where dhclient or ifup need it; Linux errnos where AF_INET6 is tried.
Test DEB_NET (DHCP on QEMU slirp, ip addr, ping, TCP fetch, DNS).

## 4. T — device topology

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

## 5. V — virtual terminals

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

## 6. J — reclaim and OOM

kswapd, priority reclaim, the slab shrinker API, the OOM killer with
oom_score_adj; shmem/tmpfs pages swap out (Linux shmem_writeout). Test: 1000 fork+exec of a dynamic binary with slab flat;
OOM kill semantics.

## 7. N — credentials and login

Interactive login on a pty (setuid/setgid exec, file capabilities,
NOSUID, PR_CAPBSET_*, ambient capabilities, and securebits are done).
Tests DEB_LOGIN (agetty autologin, bash job control), DEB_SU.
`check-debian{,-arm}` joins `make gate`.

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

## 10–13. M3, M5, S1, S2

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

## 14. E — eBPF attach points, then a JIT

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
