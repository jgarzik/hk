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
| 4 | Y — tty and console core | prerequisite of VT (7) |
| 5 | J — reclaim and OOM | long Debian runs |
| 6 | T — device topology | SCSI midlayer for AHCI, USB hubs |
| 7 | V — virtual terminals | console, keyboard, logind/Xorg ABI |
| 8 | M4 — DMA and MMIO | typed DMA for the real-hardware drivers |
| 9 | D — Dell OptiPlex 3020 bring-up | interrupt routing, xHCI, AHCI, UEFI, NIC |
| 10 | M3 — rest of the bus/DT cleanup | after the drivers settle |
| 11 | K — module loader and .ko driver split | micro-macrokernel boundary (`DESIGN.md`) |
| 12 | M5 — split functions over 150 lines | pure moves |
| 13 | S1 — idioms | small, wide |
| 14 | S2 — docs | last: describes the final code |
| 15 | E — eBPF attach points, then a JIT | extends `bpf/` (verified engine already in tree) |

Not scheduled: HADL proper (`doc/ideas/HADL-driver-architecture-research.md`:
declarative DSL, `.hkd` data packages, and native escape modules). The
active driver architecture targets unconditional `.ko` modules in a
separate driver subtree (Phase K, `DESIGN.md`); `M4` and `D`'s firmware
loading remain as general prerequisites.

## 1. X — ext4 (done)

Loadable `ext4.ko` + separate `jbd2.ko` (autoloaded via `request_module`
/ `depmod` / `/sbin/modprobe`), extents, `64bit`, `metadata_csum`,
`flex_bg`, `dir_index`, `inline_data`, JBD2 replay + write, orphan
cleanup (`s_last_orphan` + `orphan_file`), `ro <-> rw` remount, `root=`
by device/UUID/PARTUUID via standard initramfs + `switch_root`, and
Debian L6 (`DEB_DISK`) gated on x86-64 and arm64.

## 2. SD — systemd (done)

Linux new mount API (`open_tree`, `move_mount`, `fsopen`, `fsconfig`,
`fsmount`, `fspick`, `mount_setattr`, `statmount`, `listmount`),
`autofs4` filesystem + VFS `d_manage` hooks + `/dev/autofs`,
`KEYCTL_JOIN_SESSION_KEYRING`, generic `Sock` cBPF filters on
`AF_NETLINK`, open file description locks (`F_OFD_GETLK/SETLK/SETLKW`),
UTS/boot_id/file-max/threads-max sysctls and `/proc/<pid>/{comm,uid_map,gid_map,setgroups}`,
`LOOKUP_MOUNTPOINT` + Linux `__traverse_mounts` ordering + `STATX_ATTR_MOUNT_ROOT`,
`BLKGETDISKSEQ`/`BLKGETZONESZ`/`BLKGETNRZONES`, `/proc/swaps` live-partition fix,
and Debian L7 (`DEB_SYSTEMD`: full `systemd-sysv` + `udevd` + `dbus` +
`systemd-networkd` DHCP + `vfat` ESP + swap unit + `autofs4` automount +
`cgroup2` + interactive `serial-getty` login + clean `systemctl poweroff` +
host `e2fsck -fn`) gated on x86-64 and arm64.

## 3. NW — network sweep close-out (done)

cBPF and eBPF (`SO_ATTACH_FILTER` / `SO_ATTACH_BPF` / `SO_DETACH_BPF` /
`SO_GET_FILTER`, `PACKET_FANOUT_EBPF`) socket filters across all socket
families (TCP, UDP, raw, ping, Unix, netlink, packet); `dummy` and `veth`
virtual links (`RTM_NEWLINK` / `RTM_DELLINK`); live link rename
(`SIOCSIFNAME` / `IFLA_IFNAME`) and netns moves (`IFLA_NET_NS_PID` /
`IFLA_NET_NS_FD`) with `kernfs` rename/move and `"move"` uevents;
RFC 2863 operational state and link mode (`IFLA_OPERSTATE`,
`IFLA_LINKMODE`, `/sys/class/net/<dev>/link_mode`); IPv4 address
lifetimes (`IFA_CACHEINFO`, `IFA_F_DEPRECATED`, timer expiry) and
`promote_secondaries`; input route simulation (`ip route get ... iif`,
`RTA_IIF`) with `rtm_tos`/`RTA_MARK`/`RTA_UID`; IPv4 ECMP multipath
routes (`RTA_MULTIPATH`) and standalone nexthop objects
(`RTM_NEWNEXTHOP` / `DELNEXTHOP` / `GETNEXTHOP`, `RTA_NH_ID`); IPv4
`IP_OPTIONS` on TCP (`icsk_ext_hdr_len`, `tcp_v4_save_options`,
`send_reset` echo); `mq_notify(SIGEV_THREAD)` (`NETLINK_NOTIFY_COOKIE`
+ `NETLINK_USERSOCK`); and security/correctness audit of all network
parsers.

## 4. Y — tty and console core — **DONE**

`TtyDriver` ops (`install`, `ioctl` fall-through, `resize`, `init_termios`,
`set_termios`, `tiocmget`/`tiocmset`, `carrier_raised`), locked termios
(`TIOCGLCKTRMIOS`/`TIOCSLCKTRMIOS`) and `ADDRB` reset, real 16550A/PL011
hardware `set_termios` (with `uart_get_baud_rate` clamping and
`tty_termios_encode_baud_rate`) and modem control; per-port flip work on
`SYSTEM_WQ` (removing `ttyflip` and `DYN_TTYS`); `ioremap_wc` (x86 PAT WC,
arm64 Normal-NC) and bulk `IoMem` copies with `hw/gfx` and `vgacon`
migrated onto `IoMem`; `TIOCVHANGUP` and DCD carrier-loss hangup; Linux
`register_console` (`console=`/`console=null`, preferred `CON_CONSDEV` head
ordering, `console_device` for `/dev/console`, arm64 DT `stdout-path`,
per-console ring replay via `CON_PRINTBUFFER`, `earlycon`/`earlyprintk`
`CON_BOOT` consoles and `keep_bootcon`, Linux-order `console/active` and
`/proc/consoles`); `-vga std` pinned in `run-qemu.sh` and
`tools/linux-boot-tester.sh`.

## 5. J — reclaim and OOM — **DONE**

4-list LRU (`InactiveAnon`/`ActiveAnon`/`InactiveFile`/`ActiveFile`) with
PTE accessed-bit aging (including ARM64 Access Flag faults), dirty
file-page writeback from reclaim, `DEF_PRIORITY` (12..=0) scanning with
`vm.swappiness`, and background `kswapd0`; generic slab shrinker API
(`mm/shrinker.rs`) with unused-dentry LRU, slab empty-slab drain, and
`bh_lru` drain; `shmem_writeout` / `shmem_swapin` / `shmem_unuse` for
tmpfs, `MAP_SHARED|MAP_ANONYMOUS`, memfd, and SysV shm (with `noswap`
support); OOM killer (`oom_badness`, `oom_score_adj`, `/proc/<pid>/oom_score`,
`MMF_OOM_SKIP`, `OOM_LOCK`) plus cgroup v2 `memory.max` hierarchical page
charging and memcg OOM; plus BUGS.md `(J)` review fixes (swap free-slot
bitmap + cached device list, LRU batch exclusivity drain, per-child
`AnonVma` hierarchy). Verified with differential boot tests on both `hk`
and Linux (1000 dynamic fork+exec flat-slab test, cgroup OOM
`oom_score_adj` + biggest-RSS victim selection, shmem swapout/`noswap`/
`swapoff`, and LRU/`kswapd0`/`vm.swappiness` checks).

## 6. T — device topology — **DONE**

Missing intermediate subsystems built in Linux's shape:
- **T1 SCSI midlayer & `sg`**: `SCSI_BUS` (`/sys/bus/scsi`), `scsi_host`,
  `scsi_device`, `scsi_disk`, and `scsi_generic` classes, `ScsiHostDev` /
  `ScsiTarget` / `ScsiDevice` hierarchy with `INQUIRY` + `REPORT LUNS`
  scanning, synchronous `/sys/.../delete` via `kernfs_break_active_protection`,
  `sd` (`SD_DRIVER`) bound on `SCSI_BUS` with `gendisk` parented under
  `H:C:I:L/block/sdX`, `/dev/sgN` (char major 21) + `SG_IO` passthrough
  (flat, scatter-gather `sg_iovec`, and `CHECK CONDITION` sense on both
  `/dev/sgN` and `/dev/sdX`), and `usb-storage` migrated to `scsi_host_alloc`
  / `scsi_add_host` / `scsi_scan_host` with `GET MAX LUN` and automatic
  `REQUEST SENSE`.
- **T2 USB dual root hubs, `"hub"` driver, and `usbfs`**: xHCI `CAP_PROTOCOL`
  parsing into separate USB 2.0 (`usb1`, `1d6b:0002`) and USB 3.0 (`usb2`,
  `1d6b:0003`) root hubs; `"hub"` driver (`modules/usb/core/hub.rs`)
  for root and external hubs with port devices (`<hub>-portN`), `maxchild`,
  xHCI route strings / TT hub slot & port (`SlotTopology`), `B-P.P` topology
  naming, and `usb_hub_wq` hotplug; full `usbfs` (`/dev/bus/usb/BBB/DDD`, char
  major 189, nested `devtmpfs` subdirs, `"usbfs"` claim/release, sync
  `CONTROL`/`BULK`, async `SUBMITURB`/`REAPURB`/`DISCARDURB` +
  `poll(POLLOUT)`).
- **T3 AMBA bus, ARM64 DT discovery, and RTC class**: `AMBA_BUS`
  (`/sys/bus/amba`) with hardware PrimeCell PID/CID probing and
  `AMBA_ID` / `MODALIAS=amba:d%08X`; dynamic ARM64 DTB parsing for
  `pci-host-ecam-generic` (`ArchBusOps::pci_mmio()`) and enabled
  `"arm,primecell"` nodes; `PL011_DRIVER` (`uart-pl011`) and `PL031_DRIVER`
  (`rtc-pl031`) moved onto `AMBA_BUS`; `/sys/class/rtc/rtcN` and `/dev/rtcN`
  (`RTC_RD_TIME` / `RTC_SET_TIME`) wired to PL031 (arm64) and `rtc_cmos` (x86).
- **Modular kernel/driver boundary (unconditional `.ko` driver stacks)**:
  core kernel isolated in `kernel/` with versioned `#[repr(C)]` kernel/driver
  C-ABI (`kernel/module/drv_abi.rs`, `drv_exports.rs`, `drv_extra_exports.rs`)
  and `no_std` driver SDK (`modules/hk_mod/`), dynamic bus/class/driver/
  tracepoint unregistration (`ProbeGate`), open-fd/bdev/tty `ModuleOwner`
  refcounting (`-EAGAIN` on busy `rmmod`), module parameters, blk-mq, and
  opaque `HkSkb` netdev/NAPI ABI. All block (`brd`, `virtio_blk`), network
  (`e1000`, `virtio_net`), virtio (`virtio`, `virtio_pci`), SCSI (`scsi_mod`,
  `sd_mod`, `sg`), USB (`usbcore`, `xhci_hcd`, `usb_storage`, `ftdi_sio`),
  and on-disk filesystem (`vfat`, `jbd2`, `ext4`) drivers build
  unconditionally under `modules/` and autoload via standard `MODALIAS` +
  `depmod` + `/sbin/modprobe`.
- x86 `ttyS0` below the ACPI `PNP0501` device waits for ACPI namespace
  enumeration (Phase D). Verified with differential boot tests (`SYSFS_BUS_SCSI`,
  `SCSI_SG_IO`, `USB_TOPOLOGY`, `USBFS_DEVIO`, `SYSFS_BUS_AMBA`, `RTC_CLASS`,
  `MODULE_USB_SCSI_LIFECYCLE`) on both `hk` and reference Linux (x86-64 and
  arm64) with dual xHCI + external `usb-hub` + downstream `usb-storage`.

## 7. V — virtual terminals (P1–P6 done; P7–P9 remaining)

Implemented (`kernel/tty/vt/`, `kernel/gfx/{fb,fbcon}.rs`, `kernel/input/`):
- **P1–P2 VT core, parser, and `/dev/vcs*`**: `/dev/tty0` and `/dev/tty1..63`
  with `VT_CONSOLE` (`console=tty0`/`console=ttyN`), full VT102/Linux ANSI/CSI
  parser (SGR, 16-color palette, G0/G1 charsets, CP437, UTF-8, DSR/DA), and
  `/dev/vcs*`, `/dev/vcsa*`, `/dev/vcsu*` devices (char major 7).
- **P3 `vgacon` and `fbcon` renderers**: `Consw` backends for VGA text mode
  and WC linear framebuffers (`Xrgb8888`, `Xbgr8888`, `Rgb888`, `Rgb565`),
  `do_take_over_console`, panic-safe `console_flush_on_panic`, and
  `make check-gfx`.
- **P4 VT switching and modes**: `VT_ACTIVATE`/`WAITACTIVE`/`SETMODE`/
  `RELDISP`/`SETACTIVATE`/`DISALLOCATE`/`RESIZE`/`RESIZEX`/`LOCKSWITCH`/
  `WAITEVENT`/`GETCONSIZECSRPOS`, `KDSETMODE`, `TIOCLINUX` subcodes, and
  `/sys/class/tty/tty0/active` with `POLLPRI` notification.
- **P5–P6 input core, `evdev`, `uinput`, and VT keyboard**: `/sys/class/input`,
  `/dev/input/eventN` (`EVIOC*`, grab, revoke, mask, autorepeat),
  `/dev/uinput`, and the VT `kbd` handler with Linux default US keymaps,
  diacritics, function strings, all 5 keyboard modes (`K_RAW`/`K_MEDIUMRAW`/
  `K_XLATE`/`K_UNICODE`/`K_OFF`), `KD*` ioctls, LED sync, `Alt+Fn`/
  `Alt+Left`/`Alt+Right` switching, and `Ctrl+Alt+Del`.

Remaining:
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
