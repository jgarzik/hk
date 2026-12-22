# Known bugs

Unqualified kernel source paths below (e.g., `mm/frame_alloc.rs`, `hw/dma.rs`)
are relative to `kernel/`; loadable module paths start with `modules/`.

## Seen on both hk and the Linux reference

Failures that also occur when the boot tester runs on real Linux
(`check-linux*`). The cause may be the test, the environment, or a
real bug in Linux as well as hk: Linux is the reference, not
infallible, so each one is investigated, not written off.

- **IO_URING_IOPOLL_READ on Linux 7.0** (`user/boot_tester/uring/iopoll.rs`):
  -95 (EOPNOTSUPP) on Ubuntu 26.04's 7.0 kernel
  (`LINUX_RELEASE=resolute ./tools/linux-boot-tester.sh`); passes on 6.8
  and hk. Likely the boot's poll queues or the 7.0 IOPOLL rules.
- **AF_UNIX GC leaks `mixed_lowpoint` on the reference kernel**
  (`user/boot_tester/net/unix/gc.rs`): Ubuntu's 6.8 kernel carries the
  graph collector (4090fa373f0e, v6.10) without 4a4263dfeaba
  ("af_unix: Unify scc_index when finalising SCC in
  __unix_walk_scc()"), so a component with two back edges is never
  freed there; hk has the fix. The test skips that one check on the
  host; drop the skip once the reference kernels carry the fix.
- **Stale per-CPU `tcp_tw_isn` on the reference kernel**
  (`user/boot_tester/net/tcp/listen.rs`): Ubuntu's 6.8 kernel keeps the
  TIME_WAIT-derived ISN per CPU (41eecbd712b7, v6.10) without
  1bbf0ced1d9d ("tcp: fix stale per-CPU tcp_tw_isn leak enabling ISN
  prediction"): a value left by a dropped SYN makes a later SYN look
  like a TIME_WAIT takeover, so it gets that predictable ISN and never
  a SYN cookie. hk keeps the ISN with the segment, as current Linux.
  TCP_SYNCOOKIE and TCP_TW_ISN's ISN check skip on the host; drop the
  skips once the reference kernels carry the fix.
- **A send fragment is charged by its bytes, not by the block it keeps**
  (`mm/page_frag.rs`, `net/tcp/cb.rs` send_with; found by reading, not
  reproduced): a task's sockets share its 32 KiB block, so one byte
  queued on a stalled socket keeps the whole block while the rest goes
  to a socket that drains, and far more memory can be pinned than
  SO_SNDBUF and tcp_mem count. Linux accounts the same way
  (skb_copy_to_page_nocache, sk_page_frag).
- **ICMP reply counted as echo reply:** Linux icmp_reply leaves
  fl4_icmp_type 0 and the ICMP control socket is SOCK_RAW, so
  __ip_make_skb's icmp_out_count counts every reply (timestamp replies
  included) as an echo reply: Icmp OutEchoReps and IcmpMsg OutType0,
  never OutTimestampReps. hk's icmp_reply matches it (the
  `IpParams::icmp_type` override); `net/icmp_ts` tests the Linux count.
- **A forwarded packet may confirm the router's own neighbour** (found
  by reading, not reproduced): `SkBuff::dst_pending_confirm` (MSG_CONFIRM,
  TCP's forward progress) stays set when a packet crosses a veth into
  another namespace and is forwarded there, so the router takes its next
  hop's link address as confirmed on the sender's word. Linux has the
  same: skb_scrub_packet, ip_forward and sock_confirm_neigh all leave
  the bit. hk follows it.

- **busybox 1.36 udhcpc refuses some good DHCP offers**
  (`user/boot_tester/exec/busybox.rs`): a UDP checksum that computes to
  0 is sent as 0xffff (RFC 768), and udhcpc's packet socket path takes
  that for a bad one. Its transaction ID is random and kept over the
  retries, so for about one ID in 65536 it takes none of slirp's
  offers, and for as many none of its ACKs. BUSYBOX_UDHCPC runs it again
  after such a reply; drop that when the image's busybox has a fix.

## cgroup controller application gaps

**Location**: `cgroup/mod.rs`, `cgroup/cgroupfs.rs`

A task in a cgroup without a controller is charged nowhere for non-memory
controllers; Linux charges the nearest ancestor that has it (the effective
css; memory uses effective css). The no-internal-processes rule (EBUSY when
enabling in a cgroup with tasks) is not enforced. A pids charge goes back
when the task exits; Linux keeps a zombie charged until it is reaped
(pids_release from release_task).

Memory charging and cgroup OOM enforcement are implemented for user
pages (`cgroup/memory.rs` + `mm/fault.rs` + `mm/oom_kill.rs`). CPU
bandwidth, IO limits, and `cgroup.freeze` are stored (and read back)
without throttling or freezing yet, and `cpu.stat`/`io.stat` report
zeros. When they are applied, use Linux's shapes: CPU bandwidth under
the bandwidth lock (`cfs_b->lock`, an `IrqSpinlock`: the period timer),
the IO token bucket under the queue's lock (`blk-throttle`), and
freezing under `cgroup_mutex`. `io.max` takes any `MAJ:MIN`
(`cgroup/io.rs` `io_max_write`); Linux resolves it to a live whole disk
first (`blkg_conf_open_bdev`: `ENODEV` otherwise).

## Network stack gaps

**Location**: `net/`

Listed because real traffic reaches them: TCP has no delivery rate sampling (Linux
tcp_rate.c; only the rate sample's prior_delivered, for RACK's
reordering window), no CUBIC module parameters
(/sys/module/tcp_cubic/parameters: Linux's defaults are constants).
Fast Open lacks the route metric RTAX_FASTOPEN_NO_COOKIE (hk routes
carry no metrics), TCP_INFO's tcpi_fastopen_client_fail, and a
connecting socket's SYN data is bounded by one segment (Linux sends up
to the path MTU less the option space even past a small cached MSS).
A TCP connection uses the net.ipv4.tcp_* values from when its socket was
made, or from its last timer (`cfg`, `run_timers` in `net/tcp/mod.rs`);
Linux reads them at each use, on the send and ACK paths too.
There is no tcp_abort_on_overflow sysctl (tcp_check_req: a completed
handshake that finds the accept queue full is reset instead of dropped),
and no reuseport migration of requests (net.ipv4.tcp_migrate_req): a
listener that closes takes its requests and unaccepted connections
along. SO_REUSEPORT groups, UDP's and TCP's, pick by flow hash or
SO_INCOMING_CPU only: there is no SO_ATTACH_REUSEPORT_CBPF or _EBPF
(Linux reuseport_attach_prog).

r8169 takes linear skbs only, each checksummed by the stack (Linux
rtl8169_tso_csum_v2 and rtl8169_xmit_frags, with their per-chip quirks).
e1000e offers no checksum offload, scatter-gather or TSO on the 82571/2
and the PCHs (`ChipInfo::tx_offload`), as the transmit errata settings
Linux makes there are missing (TARC, IOSFPC: e1000_configure_tx,
e1000_initialize_hw_bits_82571, e1000_initialize_hw_bits_ich8lan).
virtio_net's checksum offload, TSO and USO have only run against their
unit tests: QEMU's user network offers none of them.
UDP, raw and ping sockets do not own the skbs they send (Linux
sock_alloc_send_skb; the charge is `net/wmem.rs`, which TCP and
AF_PACKET use): a closed one's frames still queued on a device do not
delay its __sk_free, so "sockets: used" drops while they are in flight.
Header prediction compares a
segment's flags without ECE and CWR (hk's header parse drops them;
Linux's pred_flags word includes them).
tcp_metrics keeps only Fast Open's cookie cache (`net/tcp/metrics.rs`):
no per-destination RTT, cwnd and reordering, no TCP_METRICS genetlink
family, no tcp_metrics timeout refresh from route metrics: new
connections start from defaults (tcp_init_metrics), and no peer is
proven for tcp_conn_request's last quarter of tcp_max_syn_backlog
without SYN cookies (tcp_peer_is_proven), so it drops every new
request there.
Of the net.ipv4.conf.* attributes (`net/inet/devconf.rs`) these are kept
and shown only: bootp_relay, tag, the IGMP knobs, disable_xfrm /
disable_policy.
IPv4 forwarding (`net/inet/forward.rs`) has no multicast routing
(ip_mr_input; mc_forwarding reads 0) and no IP_ROUTER_ALERT sockets
(ip_call_ra_chain: such packets are forwarded like others). Its limits are
Linux's defaults; of net.ipv4.route.* only flush exists (no
redirect_number / load / silence, error_cost / burst, min_pmtu,
mtu_expires, min_adv_mss, gc_*).
A frame received on lo counts as our own, already routed
(`net/ipv4.rs` loopback): Linux knows those by the route the skb
keeps, and looks up any other, such as one from a packet socket, so that
127/8 needs route_localnet and our own source address accept_local there
too.
CIPSO (`net/inet/options.rs`) is always refused (no DOI support).
IP_TRANSPARENT binds and sends from foreign addresses, but nothing
steers foreign traffic to a transparent socket (no netfilter TPROXY;
TCP resets of a transparent socket's connections are not sent
IP_REPLY_ARG_NOSRCCHECK). A UDP
socket has one receive queue (`net/udp/rxq.rs`), not Linux's
per-node producer lists (udp_prod_queue) feeding sk_receive_queue
and a reader_queue spliced from it.
MIB counters (`net/mib.rs`) of mechanisms hk lacks stay 0: MD5/AO,
forwarding and
multicast receive; Ip InDiscards counts few of Linux's sites.
UDP sends are not charged to SO_SNDBUF (Linux sk_wmem_alloc through
sock_alloc_send_skb, which blocks or fails a send past it; corked
data included), and SIOCOUTQ is 0. UDP_GRO reports the
datagrams of one UDP_SEGMENT send over lo or veth, but a device's are
not merged (no GRO); UDP_ENCAP
takes 0 and L2TP only (UDP_ENCAP_ESPINUDP needs XFRM, which hk lacks).
`IPPROTO_UDPLITE` (protocol 136) is intentionally omitted (`EPROTONOSUPPORT`);
upstream Linux 6.13+ removed UDP-Lite (`CONFIG_INET_UDPLITE`) completely.
IPv6 (`net/inet6/`, unified dual-stack `net/tcp/`, `net/udp/`, `net/inet/{raw,ping}.rs`)
covers host unicast/multicast/anycast, NDP/DAD/SLAAC, ICMPv6, FIB6/policy rules,
fragmentation/reassembly, dual-stack `AF_INET6` sockets (including TCP TIME_WAIT,
SYN cookies, backlog, Fast Open, `SO_ATTACH_FILTER`, `IPV6_RECVERR`, and hashed
`ehash`/`lhash`/`bhash` tables via `IPV6_SPECIFIC`/`IPV6_MAPPED`),
`rtnetlink`/`neigh_nl`/`sock_diag`, `/proc/net/*6`, and `net.ipv6.*` sysctls.
IPv6 multicast routing (`ip6mr`), mobile IPv6, segment routing (`IPV6_SRCRT`),
and IPsec/XFRM6 are not implemented.

The wait for an unregistered device (`rtnl.rs take_free`, OWNER_REFS)
allows one reference more than the todo list's, its owner's; a dummy or
veth made over netlink has no owner, so one reference leaked to such a
device goes unnoticed (Linux netdev_refcnt_read counts every one).

## Networking differences from Linux, found by reading

Compared side by side with Linux; none is reproduced yet. Each needs its
test first. Worst first within a group.

Devices and interrupts:

Routing:
- A table's routes are listed longest prefix first (`FibTable.entries`),
  in dumps and /proc/net/route; Linux lists them by address.
- A multipath route picks its hop by the addresses' hash alone
  (`net/inet/fib.rs`). Linux fib_select_multipath first looks for one
  whose source address is the packet's (fib_nh_saddr), leaves out those
  with a failed neighbour with fib_multipath_use_neigh, and hashes ports
  or inner headers too with fib_multipath_hash_policy (hk has neither
  sysctl).

Netlink (`net/netlink/`):
- A new link is announced before and after its flags. A veth whose peer
  is asked to be up is created (Linux: ENOTCONN, the peer being opened
  before the pair is tied, `create_veth`).

Neighbours (`net/core/neigh.rs`):
- A packet for a neighbour that just failed is an error, EHOSTUNREACH,
  to its sender (`output`, Send::Drop); Linux neigh_resolve_output drops
  it and returns 0.

Files (`fs/file.rs`):
- fs.file-max is kept and shown only: hk does not count its open files,
  so nothing fails with ENFILE (Linux alloc_empty_file, for callers
  without CAP_SYS_ADMIN), and /proc/sys/fs/file-nr is missing.

Sockets (`net/socket.rs`, `net/sock.rs`):
- fchown of a socket does not change the uid its routes are looked up
  with (Linux sockfs_setattr sets sk_uid; `Sock::out_key` takes the
  creator's fsuid).

## Memory management gaps

**Location**: `mm/`, `arch/*/paging.rs`, `ipc/shm.rs`, `fs/inode.rs`

Missing:

- No inode LRU (Linux inode_lru, prune_icache_sb): an inode put to
  zero while its superblock is active is evicted at once, so
  `iput_final` writes it back first (WB_SYNC_NONE) where Linux keeps
  it cached, dirty, for the flusher.
- Writeback (J): the periodic pass writes every dirty inode of a
  device (Linux only those dirty for vm.dirty_expire_centisecs, which
  is stored but unused); past vm.dirty_ratio the writer writes its own
  inode back synchronously instead of sleeping in balance_dirty_pages;
  the limits are fractions of all managed memory (Linux: dirtyable
  memory). No errseq: fsync reports a writeback error once, to the
  caller that ran the writeback, not to every open file.

- Reclaim (J, remaining details): 2MB transparent huge pages stay off
  the LRU until split (never reclaimed whole), and swap/file `->writepage`
  I/O is synchronous (one page per bio). (The 4-list LRU with PTE
  accessed-bit aging, dirty file writeback, priority scanning with
  `vm.swappiness`, `kswapd0`, generic slab/dcache/bh_lru shrinkers, and
  unused-dentry LRU are implemented.)
- No readahead (Linux page_cache_ra_*, ->readahead): a page is read
  by its own ->read_folio when first needed, so a vfat file has no
  mpage_readahead (`fs/pageio/mpage.rs`). ->writepage is synchronous, a page
  at a time (Linux ->writepages: mpage_writepages adds contiguous
  pages to one bio and unlocks each once added): a vfat page goes to
  the disk in a bio of its own, its writer waiting.
- File mappings: no fault-around (Linux maps up to 16 cached pages
  per read fault); filesystems without a page cache (procfs) still
  map a private copy.
- A MAP_PRIVATE file mapping's copy of a page (its write fault) is not
  an anonymous page (no rmap, no LRU; Linux makes it one): a read pin
  (`mm/gup.rs` `follow_pin`) of such a copy still shared copy-on-write
  after fork pins it shared instead of first giving the mapping its own
  (Linux gup_must_unshare).
- shmdt needs the address an attachment starts at (Linux also finds a
  piece moved by mremap); SHM_EXEC is ignored.
- exec does not check RLIMIT_AS for the new image and stack (`task/exec.rs`): Linux maps each segment with vm_mmap, whose may_expand_vm makes an image past the limit fail the exec (fatal past the point of no return); hk counts them in total_vm but runs the image.

## NUMA gaps

**Location**: `mm/numa.rs`, `mm/mempolicy.rs`, `mm/pgdat.rs`

Topology is discovered (ACPI SRAT/SLIT, DT `numa-node-id`) and
getcpu reports it; nothing else uses it. Missing (Linux
`mm/mempolicy.c`, `mm/migrate.c`):

- No shared policy: mbind on a shmem or SysV shm mapping sets only
  that VMA's `mempolicy` (Linux shmem_set_policy keeps it on the
  inode, seen by every mapping of it).
- One node (`mm/pgdat.rs`) holds all RAM: no per-node zones
  (pg_data_t) or node-aware allocation, so no policy (BIND, PREFERRED, INTERLEAVE,
  local) affects where pages come from.
- No page migration: migrate_pages, move_pages and mbind's
  MPOL_MF_MOVE move nothing (mbind counts a page off the policy's
  nodes as not moved: EIO with MPOL_MF_STRICT); move_pages query mode
  reports node 0 for every page.
- A node is one page frame span (`NumaNode.start_pfn`..`end_pfn`,
  the bounds of all its SRAT/DT ranges): with interleaved ranges
  `pfn_to_node` gives a page the first node whose span covers it
  (Linux page_to_nid: per-section node ids), so get_mempolicy's
  MPOL_F_NODE|MPOL_F_ADDR and mbind's page check see the wrong node.
- mbind with MPOL_MF_MOVE counts a misplaced page mapped by several
  processes as not moved; Linux skips it without MPOL_MF_MOVE_ALL
  (migrate_folio_add).
- Nodemasks are one `u64` (64 nodes); the gate has no multi-node QEMU
  run (by hand: `QEMU_EXTRA="-object memory-backend-ram,id=m0,size=256M
  -object memory-backend-ram,id=m1,size=256M -numa
  node,nodeid=0,memdev=m0,cpus=0-1 -numa node,nodeid=1,memdev=m1,cpus=2-3"
  make check`).

## arm64 no-map memory is mapped until the final page tables are live

**Location**: `arch/aarch64/boot.S` (`create_boot_tables`),
`arch/aarch64/kmap.rs` (`init`)

The boot tables map RAM in 1GB blocks, /reserved-memory `no-map` ranges
included, and so does the identity map each CPU starts on: until
`kmap::init` (a CPU's `drop_idmap`) it may speculatively read a secure
carve-out. Linux maps only the kernel image, the DTB and its identity
text before paging_init.

## arm64 SError, FIQ and SP_EL0 exceptions hang silently

**Location**: `arch/aarch64/vectors.S` (`unhandled_exception`)

The CPU stops in a WFI loop with nothing printed; Linux panics with the
registers and ESR (do_serror, __panic_unhandled). An SError is how real
hardware reports a bad access to a device or a secure region.

## arm64 PSCI is called by HVC only

**Location**: `arch/aarch64/power.rs`

The `method` property of the device tree's PSCI node is ignored (Linux
psci_dt_init, get_set_conduit_method). On a machine whose firmware
answers at EL3 (`method = "smc"`) the HVC is undefined, or goes to
whatever runs at EL2: the first one, in `smp::init`, can end the boot
with a kernel panic.

## CPU-time timer gaps

**Location**: `time/cpu_timer.rs`, `time/posix_timer.rs`

timer_create and clock_nanosleep take only the caller's own process
CPU clock (and its threads' for timer_create): another process's is
EINVAL (Linux runs those too, checked when that process runs).
A CPU-clock clock_nanosleep's hidden timer takes a timer id from the
process's registry (Linux posix_cpu_nsleep's timer is not hashed: the
next timer_create id does not move). rseq is ENOSYS (glibc runs
without it).

## getrusage gaps

**Location**: `kernel/task/misc.rs` (`sys_getrusage`, `put_rusage_times`)

`getrusage`, `wait4` and `waitid` report CPU times only: `ru_maxrss`,
`ru_minflt`, `ru_majflt`, `ru_inblock`, `ru_oublock`, `ru_nvcsw` and
`ru_nivcsw` are 0. The tasks count faults already; what is missing is the
sum over a process's ended threads and its reaped children (Linux
signal->min_flt, signal->cmin_flt, ..).

## AF_PACKET gaps

**Location**: `net/packet/`

Only virtio_net filters by unicast addresses besides the device's own
(PACKET_MR_UNICAST): e1000, e1000e and r8169 go promiscuous for one, as
Linux r8169 does; Linux e1000 and e1000e use their other receive address
registers.
tp_rxhash (TP_FT_REQ_FILL_RXHASH) is a jhash of the flow, not
Linux's siphash flow-dissector hash.
The fanout flow hash is a jhash of the IPv4 5-tuple, not Linux's siphash
flow dissector.
PACKET_VNET_HDR: a send longer than its gso_size is EINVAL for UFO
(VIRTIO_NET_HDR_GSO_UDP) and TCPV6, which Linux segments
(`packet::vnet::to_skb`).

## fanotify gaps

**Location**: `io/fanotify.rs`

- Events carry FAN_NOFD: read opens no file with fanotify_init's
  event_f_flags (Linux copy_event_to_user / create_fd).
- fanotify_mark keeps only the mask: FAN_MARK_IGNORED_MASK,
  FAN_MARK_IGNORE, FAN_MARK_IGNORED_SURV_MODIFY and FAN_MARK_EVICTABLE
  are accepted but have no effect (Linux fanotify_add_mark).

## vfat gaps

**Location**: `fs/vfat/mod.rs`, `fs/vfat/fatent.rs`

- FAT32 only: `vfat_fill_super` refuses FAT12/16 (Linux fat_ent_ops
  fat12_ops / fat16_ops).
- A directory whose cluster chain breaks mid-way is EIO; Linux
  fat__get_entry ends the directory there.
- No FAT attribute bits on the inode: write_inode does not write
  them (Linux fat_make_attrs, ATTR_RO from the mode, ATTR_HIDDEN etc.
  kept in MSDOS_I(inode)->i_attrs), and the first write after one is
  cleared does not set ATTR_ARCH with the times (Linux fat_write_end).
- No `sbi->s_lock` mutex around namespace operations (Linux
  vfat_create, vfat_rename etc. take it).
- A directory's i_size is 0 and its cluster count (`VfatInodeData.clusters`,
  Linux i_blocks) not kept (Linux: its chain length, fat_calc_dir_size),
  so `fat_chain_add` counts only a file's clusters (and checks them
  against its chain).
- No FSINFO: the free count and next-free hint are kept in memory
  only (Linux fat_set_state / fat_clusters_flush).

## O_DIRECT gaps

**Location**: `fs/pageio/blkdev_ops.rs`, `block/dio.rs`, `block/blkdev.rs`,
`fs/vfat/`

- Block-device and vfat O_DIRECT from kernel virtual memory (a kernel
  `IovDest` or `IovSource`) is not pinned (`get_pages`: EOPNOTSUPP)
  and takes the cached path; Linux sends bios from it (ITER_KVEC) with
  the same alignment rules. Pinned pages (Linux ITER_BVEC: io_uring's
  registered buffers) go to bios through `dio::submit_async`.

## Linux AIO gaps

**Location**: `io/aio/`

- RWF_NOWAIT on a file without nonblocking I/O (Linux: no
  FMODE_NOWAIT) fails the request's event with EOPNOTSUPP; Linux fails
  the io_submit itself (kiocb_set_rw_flags). hk has no FMODE_NOWAIT.
- IOCB_CMD_FSYNC/FDSYNC on a file without ->fsync (pipes, sockets) is
  an event of 0: `FileOps::fsync` defaults to success (fsync(2) too);
  Linux fails the io_submit with EINVAL (aio_fsync).
- The ring is one physically contiguous `SharedRegion`: a large
  io_setup (aio-max-nr's default allows 4 MiB) can fail with ENOMEM
  under fragmentation; Linux's ring is separate pages
  (`ring::AioRing`; io_uring's rings likewise).
- FSYNC/FDSYNC and poll completion work run on `SYSTEM_WQ`'s single
  worker, one at a time; Linux's system_wq runs concurrency-managed
  pools.
- An ended O_DIRECT request is released in thread context
  (`Kiocb::put_any` -> `Kioctx::defer`: the reap list, drained by the
  next io_submit/io_getevents or a delayed work item), not where its
  bios end as Linux iocb_destroy (unpinning there unless pages must be
  dirtied under their page lock: bio_check_pages_dirty; fput's
  delayed_fput for a last file reference). The file's put is safe
  there now (a `FileRef` dropped in hardirq goes to the delayed list);
  the rest of the request's release is not yet. AIO 4K QD1 (`make check BENCH=1`,
  DIO_BENCH) is unexplained and noisy: 12k..81k IOPS across boots of
  one kernel, Linux 15k..110k on the same host; with the request
  spinning on the ring rather than sleeping, about 16.5 us per request
  (submit about 3 us), sleeping adds about 5 us.

## File lock gaps

**Location**: `fs/locks.rs`, `fs/posix_lock.rs`

No leases (F_SETLEASE) and no OFD locks (F_OFD_*).

## seccomp gaps

**Location**: `seccomp/`

No user notification (SECCOMP_RET_USER_NOTIF; FLAG_NEW_LISTENER and
FLAG_WAIT_KILLABLE_RECV are EINVAL), and nothing is logged for RET_LOG
or FLAG_LOG.

## AF_UNIX gaps

**Location**: `net/unix/`

Not implemented: SO_PASSPIDFD_THREAD / SCM_PIDFD_THREAD (newer than the
v6.8 reference kernels), SO_PEERSEC (ENOPROTOOPT, as on Linux without an
LSM).

## File permission (DAC) gaps

**Location**: `fs/dac.rs`, `task/exec.rs`

Missing: immutable/append-only inodes (no IS_APPEND/IS_IMMUTABLE
EPERM).

## Before user namespaces grant capabilities

**Location**: `task/mod.rs` (`capable`), `fs/dac.rs`, `ns/mod.rs`,
`fs/mount/`, `fs/pnode.rs`, `fs/fhandle.rs`, `net/netlink/rtnetlink.rs`

Safe today only because a user namespace grants no capabilities. First:
- each `capable()` becomes Linux's `ns_capable(<owner>->user_ns)` (or
  `capable`, where Linux keeps it); sockopt_ns_capable sites take the
  socket netns's user_ns, but SO_DEBUG and SO_SNDBUFFORCE/RCVBUFFORCE
  stay init-namespace (Linux sockopt_capable).
- netlink newlink/setlink check CAP_NET_ADMIN in the target netns too
  once IFLA_NET_NS_PID/FD are implemented (`7b735ef81286`).
- creating a namespace together with CLONE_NEWUSER checks capabilities
  in the new user namespace, where the caller holds every capability
  (today any namespace but a user namespace needs the caller's own
  CAP_SYS_ADMIN, even with CLONE_NEWUSER), and /proc/<pid>/uid_map and
  gid_map become writable.
- mounts become user-namespace aware (plain `capable()` today, Linux
  ns_capable of the mount namespace's `user_ns`).
- open_by_handle_at's `may_decode_fh` (`fs/fhandle.rs`) gains Linux's
  O_DIRECTORY path for a caller with CAP_SYS_ADMIN over the file
  system's or mount namespace's user namespace (HANDLE_CHECK_PERMS,
  HANDLE_CHECK_SUBTREE with has_locked_children, EXPORT_FH_DIR_ONLY);
  today it is CAP_DAC_READ_SEARCH or EPERM.

## File handle gaps

**Location**: `fs/exportfs/mod.rs`, `fs/fhandle.rs`, `fs/vfat/`,
`cgroup/cgroupfs.rs`, `fs/pseudo/nsfs.rs`

Only tmpfs decodes handles; elsewhere name_to_handle_at encodes a file
id (AT_HANDLE_FID) and is otherwise EOPNOTSUPP. Missing export
operations, as Linux has them:
- vfat's (fat_export_ops, FILEID_FAT_*): needs ->fh_to_parent,
  ->get_parent and ->get_name, disconnected dentries (d_obtain_alias,
  DCACHE_DISCONNECTED) and reconnect_path; with ->fh_to_parent,
  AT_HANDLE_CONNECTABLE handles (now EOPNOTSUPP everywhere).
- cgroup2's (kernfs_export_ops, FILEID_KERNFS).
- nsfs's (nsfs_export_operations, FILEID_NSFS, with ->permission and
  ->open): FD_NSFS_ROOT is accepted as a mount fd, but nothing there
  decodes.
- pidfs (FD_PIDFS_ROOT is EBADF: pidfds are anonymous inodes).

## Credentials have no identity

**Location**: `task/mod.rs` (`Cred`), `fs/namei/mod.rs` (`may_linkat_empty`)

`Cred` is a value, not Linux's shared, refcounted `struct cred`. linkat
AT_EMPTY_PATH compares `f_cred` with the caller's creds by value, where
Linux compares pointers. Any commit_creds since the open, and fork's
copy_creds, gives Linux a new pointer. So an fd inherited across fork
by a same-uid child, or passed between same-cred processes, can be
linked on hk without CAP_DAC_READ_SEARCH; Linux gives ENOENT. The
capability is checked in the caller's namespace (Linux: the opener's
`user_ns`); hk has one user namespace.

## POSIX mqueue gaps

**Location**: `ipc/mqueue.rs`

There is no mqueue filesystem at all: queues live only in a kernel
table, so they cannot be listed or read as files under /dev/mqueue
(Linux mqueue_fs_type), and an mq_open descriptor does not open again
through /proc/<pid>/fd or O_EMPTYPATH (ENXIO; Linux opens the queue
through the mqueue mount).

## Resource tree gaps

**Location**: `base/resource.rs`

/proc/ioports holds the x86 legacy ranges, PCI conf1 and the 8250
ports only: no PCI host bridge windows (Linux reads the root bus's
from ACPI _CRS, which needs AML), PCI BARs, ACPI register blocks,
PNP devices or vga+. There is no iomem tree (request_mem_region) and
no /proc/iomem (System RAM, Kernel code, reserved, BARs), so
TIOCSSERIAL refuses (EINVAL) a new io_type, iomem_base, regshift or
hub6, where Linux moves the port (uart_change_port).

## sysfs gaps

**Location**: `fs/kernfs/`, `fs/kernfs/sysfs.rs`, `base/`, `block/genhd.rs`,
`net/sysfs.rs`, `hw/pci/driver.rs`

- No power/ directories (Linux dpm_sysfs_add: control, runtime_status,
  wakeup ...), no /sys/power, /sys/firmware/{acpi,dmi,efi} or
  /sys/class/dmi/id: the directories exist empty.
- Missing classes: misc, graphics/drm, pci_bus; no
  `/sys/kernel/{security,config}` mount points (hk has none of those
  filesystems).
- Topology: places differ from Linux on QEMU: COM1's ttyS0 sits below
  /sys/devices/platform/serial8250 (Linux binds 8250_pnp to the ACPI
  PNP0501 device, Phase D), RAM disks are rdN (Linux brd: ramN).
- SCSI disks: basic `scsi_device` attributes (`vendor`, `model`, `rev`,
  `type`, `scsi_level`, `state`, `queue_depth`, `timeout`, `delete`,
  `modalias`) are implemented; no `queue_ramp_up_period`, `eh_timeout`,
  `vpd_pg80`/`vpd_pg83`, or `bsg`.
- PCI: no resource/resourceN/rom/enable/numa_node/local_cpus files;
  config is 256 bytes even for PCIe functions (no extended space).
- cpu: no cpuN/topology, cache/ or online files and no MODALIAS
  (CONFIG_GENERIC_CPU_AUTOPROBE); node: no meminfo/numastat/vmstat.
- net: no queues/, phys_port_*, speed/duplex or gro files; ifalias
  is read-only (Linux ifalias_store under rtnl_trylock).
- `/sys/module/<name>/` exposes `initstate`, `refcnt`, and `holders/` for
  loaded modules and built-in drivers, without `parameters/` or `version`
  files.

## uevent gaps

- `/sys/kernel/uevent_helper` stores a path, but no helper is run per
  event (Linux call_usermodehelper; hk has no usermode helper).
- Network namespaces have no owning user namespace, so uevents go to
  every namespace; Linux sends untagged events only into namespaces
  owned by the initial user namespace (uevent_sock_list).

## TTY gaps

**Location:** `tty/`, `hw/serial.rs`, `arch/aarch64/serial.rs`.

- **Hangup gaps:** no boot test unbinds the console UART (the test output
  goes there); carrier (DCD) loss hangup is implemented for 16550A and
  PL011 (unit-tested in `tty/serial_core.rs`) because QEMU's 16550A
  loopback does not assert `MSR.DDCD`.
- **Missing:** TIOCSTI, sending a break (TCSBRK 0), packet mode,
  VLNEXT/VREPRINT/VDISCARD, ECHOPRT, IUCLC/OLCUC, IMAXBEL,
  PARMRK and parity/break input handling, hardware CTS TX throttling
  under CRTSCTS (IXOFF throttles by STOP/START; PL011 sets CR.CTSEN/RTSEN).
- **Serial ports:** ttyS1 is registered without probing COM2. The
  PL011 has no startup or
  shutdown (Linux pl011_startup/pl011_shutdown): its interrupts stay
  on while the port is down.

## Futex gaps

**Location:** `task/futex.rs`

- **FUTEX_WAKE_OP and PI futexes** are missing.
- **FUTEX2_MPOL:** MPOL_BIND and MPOL_PREFERRED_MANY policies name no
  node (Linux: their home_node; hk has no set_mempolicy_home_node).
- **FUTEX2_NUMA:** each call takes the global `NUMA_TOPOLOGY` lock for
  the node checks (Linux numa_node_id and node_possible read per-CPU
  and static state).
- **MAP_PRIVATE file mappings:** a shared futex there is keyed by
  (mm, address) from the VMA; Linux keys a page still in the page
  cache (not yet COW'd) by inode and offset, so a MAP_SHARED mapping
  of the same file wakes it.

## Mount flag gaps

**Location**: `fs/misc.rs` sys_mount/sys_umount2, `fs/mount/`

Accepted without effect: MS_SILENT, MS_MANDLOCK, MS_POSIXACL,
MS_I_VERSION, MS_LAZYTIME. Mount options are
parsed by vfat (Linux's set; long names UTF-16 in UTF-8, iso8859-1 or
cp437 only), ramfs (mode=), tmpfs and devtmpfs (see "tmpfs gaps"),
procfs (hidepid=, gid=, subset=pid; devtmpfs drops a new mount's after
parsing them, as Linux 6.15+), and cgroupfs (nsdelegate, favordynmods,
nofavordynmods, memory_localevents, memory_recursiveprot,
memory_hugetlb_accounting, pids_localevents; stored and shown in
/proc/mounts and updated on remount, though their behavioral effects
are not yet enforced).
A mount names its namespace by id (`Mount::mnt_ns`; Linux
mnt->mnt_ns points to it), so a namespace keeps no mount count:
NS_MNT_GET_INFO's nr_mounts is a walk of its tree under NAMESPACE_SEM
(Linux reads mnt_ns->nr_mounts), and there is no fs.mount-max limit
(sysctl_mount_max, count_mounts: ENOSPC).

## nullfs gaps

**Location**: `fs/nullfs.rs`, `fs/mount/tree.rs` init_mount_tree,
`fs/fsstruct.rs` KTHREAD_FS

The nullfs root (Linux 7.0), the kernel threads' private nullfs (7.3)
and its file (7.4) are in place; a user path reaches the last two only
as a cover's stand-in (Linux 7.4 __lookup_mnt). Not done: empty mount
namespaces and the nullfs that stands in for an unmounted mount. Locks
are not refused with ENOLCK (31a1fb90624d), MS_REMOUNT and umount of the root are not refused on
the internal superblock (d791606bb915), and nothing marks knullfs's
root as unmountable (e22e69c2ad88: dont_mount). Kernel code that resolves a path from a kernel thread finds nothing
(knullfs); hk has none today, and has no scoped_with_init_fs for one
that would need init's root.

## No vDSO

**Location**: `task/exec.rs`, `arch/aarch64/signal.rs`

No vDSO is mapped (no AT_SYSINFO_EHDR): libc makes real syscalls for
clock_gettime and friends. On arm64 a page holding only the signal
return trampoline stands in for the vDSO's sigtramp, shown as
[sigpage] in /proc/<pid>/maps (Linux: [vdso], [vvar]).

## ptrace request gaps

**Location**: `task/ptrace.rs`, `task/ptrace_regs.rs`

PTRACE_PEEKUSER/POKEUSER, PTRACE_GETFPREGS/SETFPREGS and, but for
NT_PRSTATUS, PTRACE_GETREGSET/SETREGSET are EINVAL (Linux arch_ptrace,
user_regset: gdb reads debug registers and FP state through them, arm64
tracers change the syscall with NT_ARM_SYSTEM_CALL).
PTRACE_SET_SYSCALL_INFO is unknown (EIO).

## NETLINK_ROUTE / SIOC* subset gaps

**Location**: `net/netlink/rtnetlink.rs`, `net/core/neigh_nl.rs`, `net/devioctl.rs`

Neighbours: nda_cacheinfo.ndm_refcnt is always 0.
Routing rules (`net/core/fib_rules.rs`): output lookups and `ip route get`
carry TOS/DSCP, SO_MARK, owner uid, protocol and ports, while TCP
segments sent without the socket lock's send path (retransmit timers,
TIME_WAIT, resets) and ICMP replies carry no mark or uid
(Linux: the connect-time flow, the skb's mark). Rule dumps of
other families beyond `AF_INET`/`AF_INET6` are EAFNOSUPPORT (Linux also
registers IPv4/IPv6 multicast-routing rule defaults). Rule changes take
RTNL (current Linux: RTNL only for the first custom rule, ops->lock
after). No FIB notifier chain (call_fib_rule_notifiers).
RTM_NEWLINK/RTM_SETLINK create `dummy` and `veth` links and apply MTU,
flags, group, alias, broadcast address, txqlen, GSO/GRO limits, rename
(`IFLA_IFNAME`), netns moves (`IFLA_NET_NS_PID`/`FD`), operational state
(`IFLA_OPERSTATE`), link mode (`IFLA_LINKMODE`), MAC address and
carrier; the NIC modules take no new MAC address (EOPNOTSUPP; Linux:
each driver's ndo_set_mac_address), and other link
kinds, master, VF, proto_down and XDP settings return EOPNOTSUPP. The GRO
limits are kept and reported but bound nothing (no GRO). IFLA_TARGET_NETNSID /
IFLA_LINK_NETNSID are EINVAL (no namespace ids).

## Ethtool, sock_diag and genetlink gaps

**Location**: `net/ethtool/`, `net/netlink/sock_diag/`, `net/netlink/genetlink.rs`

- `SIOCETHTOOL` and the `"ethtool"` generic netlink family have no
  pause, coalesce, WOL, EEE, FEC, cable test, EEPROM or register dump,
  self test, nway or message level, which Linux's e1000, e1000e and
  r8169 have in part, nor can those three's link settings and rings be
  set (`HkNetDevOps::set_link`, `set_ring` are virtio_net's only).
  virtio_net's rings keep their size (no VIRTIO_F_RING_RESET: ENOENT,
  as Linux's without it) and veth has one queue each way, where Linux's
  can have one per CPU. A link mode past the few in `LINK_MODE_NAMES` is
  an unknown bit. A device without checksum offload has no
  scatter-gather either (`net/core/features.rs fix`; Linux
  netdev_fix_features leaves it), and a feature change's RTM_NEWLINK has
  no IFLA_EVENT.
- `NETLINK_SOCK_DIAG`: no SOCK_DESTROY (EOPNOTSUPP; it must not destroy
  a child not yet accepted twice, CVE-2026-139098), no dump of bound,
  unconnected TCP sockets (TCPF_BOUND_INACTIVE), no cgroup condition or
  INET_DIAG_CGROUP_ID, no TCP-MD5 or ULP information; the delayed ACK
  timer is not told, and the INET_DIAG_SKMEMINFO fields hk does not
  count are 0. `AF_INET6` dumps support TCP6 (full RCU walk with
  `INET_DIAG_INFO`, `INET_DIAG_CONG`, `INET_DIAG_MEMINFO`, `INET_DIAG_SKMEMINFO`,
  exact `one` lookup, and TIME_WAIT/ReqSock entries), UDP6, and RAW6;
  bytecode `INET_DIAG_BC_S_COND` / `D_COND` host matching is IPv4-only.
  A dump's filter (INET_DIAG_REQ_BYTECODE, up to 64 KiB) runs on all
  sockets of one hash chain in one RCU section, which nothing
  preempts: many sockets on one UDP port hold a CPU for long (Linux:
  the same under the bucket's lock).
- `NETLINK_GENERIC`: families register at boot only: none from a module,
  none leaves, so no CTRL_CMD_NEWFAMILY, DELFAMILY or NEWMCAST_GRP
  events.

## io_uring gaps

**Location**: `io/io_uring/`

- Core uses a single unified `IoReq` (with uniform `IOSQE_FIXED_FILE`
  resolution across all file-taking opcodes including `FSYNC`,
  `FTRUNCATE`, and socket ops), a single static `OP_DEFS` opcode table,
  real `PollReg`-backed `POLL_ADD`/`POLL_REMOVE`/`ASYNC_CANCEL`
  (single-shot and `IORING_POLL_ADD_MULTI`), and real `HrTimer`-backed
  `TIMEOUT`/`TIMEOUT_REMOVE`/`ASYNC_CANCEL` (including `count` early
  completion, `IORING_TIMEOUT_ABS`, `BOOTTIME`/`REALTIME`, and
  `ETIME_SUCCESS`). Remaining gaps:
- GETEVENTS ignores io_uring_getevents_arg's min_wait_usec (Linux
  IORING_FEAT_MIN_TIMEOUT) and IORING_ENTER_ABS_TIMER (EINVAL)
- What would block goes to io-wq workers that block where Linux arms
  poll (a read of an empty pipe or socket, Linux IORING_FEAT_FAST_POLL):
  one worker per blocked request; on an O_NONBLOCK pipe or socket the
  worker's read is EAGAIN (Linux polls until it is ready). Link chains
  run in a worker, not issued inline one by one; a chain containing
  inline-chain ops (`POLL_*`/`TIMEOUT*`/`ASYNC_CANCEL`) runs in
  `io_uring_enter`
- A queued request with offset -1 does not move the file position (as
  Linux), an inline one does
- IORING_OP_TIMEOUT has no `TIMEOUT_UPDATE` or `MULTISHOT` yet
- IORING_OP_LINK_TIMEOUT returns 0 without arming a link timer yet
- Most opcodes past IORING_OP_SHUTDOWN (other than `FTRUNCATE`) are not
  handled (`EINVAL` CQEs)
- Setup flags: no SQPOLL (Linux allows it unprivileged), SUBMIT_ALL,
  COOP_TASKRUN, TASKRUN_FLAG, SINGLE_ISSUER, DEFER_TASKRUN,
  NO_SQARRAY, SQE128/CQE32, NO_MMAP, REGISTERED_FD_ONLY, R_DISABLED,
  ATTACH_WQ (EINVAL); no registered ring fds
  (IORING_ENTER_REGISTERED_RING), personalities, provided buffers,
  eventfd, buffer updates or tags (IORING_REGISTER_BUFFERS2,
  BUFFERS_UPDATE)

## Path MTU search ends early on a busy machine

TCP_MTU_PROBE (`user/boot_tester/net/tcp/mtu.rs`) fails now and then with
"mss after got 1121" on an emulated CPU: seen on x86-64 in CI and on
arm64 in `make check-stress`. The path takes 1232. The search of
`kernel/net/tcp/mtup.rs` ends at 1121 only if the probe of 1129 bytes is
judged lost (`mtup_failed`) though the path takes it. Whether it was
dropped or overtaken by the segments behind it is unknown.

The test alone, looped with the VM held to two host CPUs, passes on hk
and on Linux. Linux counts a reordering there once in a while, so
segments can overtake each other on veth there too. Next: keep the last
sends and ACKs of a connection with their CPUs, print them when such a
probe is judged lost, and look for a D-SACK (TCPDSACKRecv), which shows
that it did arrive. If it was overtaken, Linux gives up the probe as
well, and the test must allow for that.

## No Spectre v1 clamp on user-indexed tables

**Location**: `bpf/interp.rs`, `net/inet/` (fib lookup, ICMP type
tables), `io/` fd tables, ioctl and netlink type tables

The syscall lookup table (`syscall.rs`) now clamps indices with
`util::array_index_nospec` (backed by `arch::barrier::array_index_mask_nospec`),
but other user- and network-indexed tables do not yet: an index is
bounds-checked, yet a mispredicted check can read past the table
speculatively and leave a trace in the cache. The BPF interpreter running
unprivileged classic filters is the most exposed. Ranked as P15 in
`doc/res/hk-linux-cve-patterns.md`.

## Rare QEMU crash in the arm64 boot test (host CPU suspected)

**Location**: host, not hk (QEMU 8.2.2 TCG on the Core Ultra 9 285K
host, `make check-arm`)

qemu-system-aarch64 occasionally dies in the guest stage-1 page table
walk (arm_ldq_ptw in target/arm/ptw.c; once S1_ptw_translate): the
fault address differs from the pointer the faulting load holds, so the
host CPU computed a wrong address. The crashes run on CPUs 5 and 2,
the favored cores, which also lead the host's segfault count for other
programs; hk's fork/exit churn (RLIMIT_NPROC, FD_LEAK) makes QEMU walk
page tables hardest. Nothing in hk can avoid it. To do: check the BIOS
for Intel default power/turbo settings and current microcode,
stress-test CPUs 2 and 5, or keep gate QEMUs off them (taskset).

## Rare arm64 kernel instruction abort in the fault-signal tests

**Location**: unknown (CPU 0, right after `FAULT_SEGV_ACCERR`, i.e. while
`FAULT_SIGILL` runs `udf` in user mode)

One "KERNEL PANIC" from the arm64 `exceptions.rs` kernel instruction
abort handler, rare across many `make check-arm` runs (QEMU neoverse-n1
with PAN, -smp 4); its registers are not known. The panic message has
ESR, ELR, FAR, SPSR, LR, SP and the task, and the registers and the page
table entries of FAR come before it: keep the whole serial log of the
next one. What each would mean: ELR = FAR a user address with EL1 in
SPSR, an ERET with a damaged frame or a jump through a bad pointer (LR
names the caller); a kernel text or module address whose entries are
valid and executable, a stale TLB entry; one whose entries are not, a
freed or not yet executable module.

No cause was found by reading the path against Linux: exception entry
and return (IRQs masked while ELR/SPSR_EL1 are restored), the IRQ stack
switch, the PSTATE user code can set, the task switch and a dead task's
stack, the stack area's lazy flush, ASID rollover.

## tmpfs gaps

**Location**: `fs/ramfs/tmpfs.rs`, `fs/ramfs/mod.rs`, `mm/filemap.rs`

tmpfs/shmem pages (including SysV shm, memfd, and `MAP_SHARED|MAP_ANONYMOUS`)
are swap-backed via `reclaim_shmem_page`/`shmem_swapin` (respecting `noswap`
and `swapoff`). Remaining tmpfs gaps: `huge=` takes only
`never`, `mpol=` and quota options are refused (`EINVAL`), as on a Linux
without THP, NUMA or `CONFIG_TMPFS_QUOTA`. `inode32` is recorded and shown
but inode numbers do not wrap at 2^32 (Linux `shmem_reserve_inode`).
`F_SEAL_WRITE` (`mm/memfd.rs` fcntl) does not wait for or refuse pages
pinned by other references (Linux `memfd_wait_for_pins`: `EBUSY` after
waiting).

## Fault injection and debugfs gaps

**Location**: `mm/fault_inject.rs`, `fs/debugfs.rs`

- Only fail-nth injects: fault_create_debugfs_attr's generic files
  (probability, interval, times, space, verbose, verbose_ratelimit_*,
  task-filter with /proc/<pid>/make-it-fail, stacktrace-depth and the
  require/reject address filters) and the failslab= / fail_page_alloc=
  boot parameters are missing, as are failslab's cache-filter (and
  /sys/kernel/slab/<cache>/failslab) and the other fault types
  (fail_futex, fail_usercopy, fail_make_request, fail_io_timeout,
  fail_function).
- The heap's page refills (`mm::slab` `KernelPages`, `mm::vmalloc`
  `alloc`) pass `Gfp::NOFAIL`, so fail_page_alloc never fails a
  kmalloc's slab refill as in Linux: the heap also serves infallible
  allocations, whose failure panics (failslab covers its fallible
  ones).
- debugfs has no removal (debugfs_remove), no debugfs= boot option
  (debugfs_allow) or lockdown check, no automount points and only the
  bool and u32 file helpers; a u32 file formats its value on every read
  (Linux simple_attr keeps it per open for a continued read).

## tracefs gaps

**Location**: `fs/tracefs.rs`

- No instances/ directory (tracefs_create_instance_dir: mkdir/rmdir of
  trace instances), so nothing removes a tracefs entry at run time.

## fsync and freeze gaps

**Location**: `fs/inode.rs` (`touch_atime`)

- No filesystem freezing (FIFREEZE/FITHAW, sb_start_write): writers
  such as touch_atime take mount write access only.

## Buffer head gaps

**Location**: `fs/pageio/buffer.rs`, `mm/filemap.rs`

- A page truncated while one of its buffers is still referenced (the
  per-CPU LRU of another CPU, a holder) leaves its mapping with its
  buffers and its frame (Linux frees both later in shrink_folio_list,
  from the file LRU, which hk lacks: Memory management gaps).
- hk's folios are a page: a block device's soft block size above a
  page (BLKBSZSET up to 64K) gives its cache page-sized buffers, and
  bdev_getblk of such a block is EINVAL (Linux makes large folios of
  one block each, mapping_set_folio_min_order).
- No __GFP_NOFAIL: bread and bdev_getblk fail ENOMEM when the
  device-cache page or its buffers cannot be allocated
  (`getblk_slow`), where Linux's (__bread_gfp, __getblk) retry until
  they can; their callers return it.
- No buffer-head count limit (Linux buffer_heads_over_limit, which
  makes reclaim strip buffers), no page migration of buffered pages,
  no BH_Delay / BH_Unwritten / BH_Boundary users.

## renameat2 flag gaps

**Location**: `fs/ramfs/`, `fs/vfat/mod.rs`

- RENAME_WHITEOUT is EINVAL everywhere; Linux tmpfs makes whiteouts
  (shmem_whiteout).
- vfat lacks RENAME_EXCHANGE (Linux vfat_rename_exchange).

## Kernel heap (slab) gaps

**Location**: `mm/slab.rs`, `mm/heap.rs`

The heap is the slab allocator over the page allocator, so it grows
with RAM (empty slabs are drained under pressure via `SLAB_SHRINKER`);
what is missing: no slab merging, poisoning or red zones.

Objects are built fallibly (`util/kalloc.rs` try_box/try_arc, ENOMEM) and
buffers sized from outside through `kmem`; the `*_nofail` calls (boot
setup, NOFAIL paths) and plain `Vec`/`String` growth bounded by a sysctl
or a constant still panic when the heap cannot meet them. User
allocations stop at `Wmark::Low` on the fastpath (waking `kswapd0`) and
`Wmark::Min` on the slowpath, matching Linux; a large allocation in
atomic context, or of memory for a device (`heap::kzalloc`: skb heads),
has no vmalloc fallback and can still fail under heavy pressure.

exec maps PT_LOAD segments from the page cache, except a static PIE
with no interpreter (hk relocates it in the kernel, so its pages are
private copies; Linux applies no relocations at all) and the partial
last page and bss of each segment (copied).

## Deferred file release gaps

**Location**: `fs/file.rs` (`FileRef`, `fput`), `task/task_work.rs`,
`sync/waitqueue.rs` (`signal_pending_run_work`)

- Queued releases run inside futex and nanosleep sleeps when
  TIF_NOTIFY_SIGNAL is set (`signal_pending_run_work` runs task_work
  there); Linux runs TWA_RESUME work only on the return to user mode
  (and io_uring's own waits).
- Between the io_uring cancel and `exit_task_work` the task_work list
  is still open: a late io_uring callback's TIF_NOTIFY_SIGNAL can
  interrupt sleeps in that part of exit.

## Scheduler gaps (deviations from Linux)

**Location**: `task/fair.rs`, `task/percpu.rs`

- EEVDF scans a list per pick and computes the average vruntime per use
  (Linux: an rbtree augmented with min_vruntime and incremental sums,
  O(log n)); fine for short run queues.
- Slices end at tick granularity (10 ms; no hrtick), no reweight on a
  nice change of a queued task, no RUN_TO_PARITY or delayed dequeue.
- No PELT: load balancing counts tasks and wakeup placement looks for
  an idle CPU; one flat domain (no SMT/LLC/NUMA topology), no active
  balancing; rt tasks move at wakeup placement and in the balancer's
  pulls only (no push from an overloaded CPU).
- RT throttling has fixed values (950 ms of each 1 s): no
  sched_rt_runtime_us / sched_rt_period_us sysctls; no dl_server, no
  SCHED_DEADLINE (EINVAL).
- Kernel preemption is off: a long kernel path delays a woken task of
  a higher class until its next scheduling point.
- The idle loop (`idle_task_entry`) halts at once: no polling before
  the halt (TIF_POLLING_NRFLAG, haltpoll), so every remote wakeup pays
  an IPI and the exit from HLT/WFI. It also runs `yield_now` and
  `sched_balance_rq` on every pass.
- `select_idle_sibling` has no wake_affine and no recent_used_cpu: a
  woken task moves between CPUs from one wakeup to the next, and with
  it the blk-mq hardware queue its I/O goes to.

## xHCI driver gaps on real hardware

**Location**: `modules/usb/host/xhci_hcd/xhci.rs`,
`modules/usb/host/xhci_hcd/xhci_ring.rs`,
`modules/usb/storage/lib.rs`

QEMU's xHCI hides all of them.
- Only bulk and interrupt endpoints are added to the controller
  (`configure_endpoints`): isochronous and non-default control
  endpoints are skipped.
- Only 4 KiB controller pages and up to 512 scratchpad buffers.
- One interrupter, so one interrupt vector (Linux: up to one per CPU).

## Module loading and unloading gaps

**Location**: `kernel/module/loader.rs`, `kernel/module/drv_exports/`

- A module that needs a symbol of one whose init still runs fails to load
  at once (`find_symbol` sees only live modules: ENOENT). Linux
  resolve_symbol_wait waits up to 30 s for the init to end, so two
  modprobes at the same time both succeed there.
- The callbacks that free a module's data (`DropCtx`: a device's
  `drop_data`, a chardev's or a disk's `drop_ctx`) run when the last
  reference to the kernel's object goes. `Bus::unregister_dynamic` and
  `Class::unregister_dynamic` do not wait for that, so a reference that
  something else still holds after rmmod would call into freed module
  text. Linux objects pin the module of their release function, or its
  exit waits for them.

## AHCI has no error recovery

**Location**: `modules/ata/ahci/port.rs` (`port_exec_cmd`, `kick_engine`,
`port_hardreset`), `modules/ata/ata/host.rs`

- After a timeout or a fatal error the port's engine is restarted and
  that is all (`kick_engine`): the device is not reset, so one that hangs
  fails every command, each after its timeout. Linux (libata-eh) resets
  it (ahci_do_hardreset), checks with IDENTIFY that it is the same one
  (ata_dev_revalidate), sets its modes again and sends the commands again.
- A port whose engine does not stop is taken offline for good: only a
  probe (`port_hardreset`) sets `AhciPort.online`.
- Nothing follows the link: PHY and connect change interrupts start no
  reset, so a link that drops for a moment leaves the device unconfigured
  and a new one unseen (no hotplug). A command on an offline port ends as
  DID_NO_CONNECT, which sd does not retry: a write fails with EIO. Linux
  holds commands while the port is in recovery.

Planned: an error handler per port in `ata`, a work item that alone
resets. An error, a timeout or a link change records what happened and
queues it; commands wait for it, holding no HBA lock. It stops the
engine, resets with growing timeouts (`port_hardreset`), waits out a short
link drop, revalidates by IDENTIFY, and then lets the commands be sent
again or, when it gives up, removes the disk. It takes `AtaPort.state`, as
commands do.

## usb-storage writes through a shared buffer

**Location**: `modules/usb/storage/lib.rs` (`msc_execute`),
`modules/usb/core/lib.rs` (`hk_usb_bulk_msg`)

`scsi` passes the data of a write as a `*mut` made from a `&[u8]`
(`ScsiCmd::write`); both functions make a `&mut [u8]` of it, also for
the OUT direction. Nothing is written through it, but the two references
alias, which is undefined behaviour. An OUT transfer needs a `&[u8]` of
its own down to the URB.

## USB core gaps

**Location**: `modules/usb/core/lib.rs`,
`modules/usb/host/xhci_hcd/xhci.rs`,
`modules/usb/storage/lib.rs`,
`modules/usb/serial/ftdi_sio/lib.rs`

- sysfs subset: no string descriptors (`manufacturer`, `product`,
  `serial`, `configuration`, interface `interface`), no `descriptors`,
  `authorized`, `removable`, `quirks`, `urbnum`, `power/`, `ep_XX/`;
  `bConfigurationValue` is read-only (Linux: writing it sets the
  configuration).
- The configuration is always the first (Linux
  usb_choose_configuration) and is set at enumeration, not by the
  generic driver's probe; `SET_INTERFACE` is wired through `usbfs` only
  (kernel drivers stay at altsetting 0); `usbfs` lacks isochronous URBs,
  `USBDEVFS_ALLOC_STREAMS`, and `USBDEVFS_DROP_PRIVILEGES`.
- usb-storage: SCSI transparent command set over Bulk-Only Transport
  only (no CB/CBI, RBC/UFI/8070 subclasses, UAS, or unusual_devs
  quirks). Automatic `REQUEST SENSE` runs on `CHECK CONDITION`, but
  past a Bulk-Only reset there is no port reset (Linux
  `usb_stor_port_reset`, `usb_reset_device`) or SCSI error handler.
- ftdi_sio: single-port output-only driver for the FT232 (0403:6001):
  exposes `/dev/ttyUSB0` (major 188, minor 0), registers as console
  `ttyUSB0`, and applies baud rate and data format via `set_termios`,
  but has no usb-serial bus, no modem control (DTR/RTS) requests, and
  the bulk IN endpoint is never read.

## /proc/<pid>/smaps gaps

**Location**: `kernel/fs/proc/task_mmu.rs`

- A tmpfs page swapped out and no longer in the page table is not in
  `Swap` (Linux smaps_pte_hole_lookup, shmem_swap_usage).
- `LazyFree` is 0: MADV_FREE frees at once.
- `smaps_rollup` of a task without an address space reads as empty, not
  ESRCH. There is no `numa_maps` or `pagemap`.
- `/proc/vmstat` has the counters hk keeps, not all of Linux's: no
  nr_writeback, nr_mapped, nr_anon_pages, pgalloc, pgfree, pgscan,
  pgsteal, workingset or compaction lines.

## /proc/interrupts and /proc/cpuinfo

**Location**: `kernel/irq.rs` (`proc_interrupts`),
`kernel/arch/x86_64/cpuinfo.rs`, `kernel/arch/aarch64/cpuinfo.rs`

- `/proc/interrupts` has the device lines only: no architecture rows
  (x86 NMI, LOC, RES, CAL, TLB, ERR; arm64 IPI0.., Err), and a PCI
  interrupt is named by its function's address, not by the driver.
  `/proc/stat`'s `intr` line stays 0.
- `/proc/cpuinfo` describes the reading CPU for all of them (wrong on a
  machine with unlike cores). x86 has no `microcode`, `bugs` and `vmx
  flags` lines, none of Linux's own flags (constant_tsc, rep_good, ..),
  and `cpu MHz` is the TSC's frequency.

## x86 interrupt and PCI window gaps

**Location**: `arch/x86_64/ioapic.rs`, `arch/x86_64/mod.rs` (`pci_mmio`)

- Every I/O APIC line goes to the boot CPU (no affinity, no irqbalance
  interface: no /proc/irq/N/smp_affinity).
- MSI cannot name an APIC id above 255 (no interrupt remapping).
- A BAR the firmware left unassigned gets an address from a fixed
  window, not from the host bridge's `_CRS` less what is reserved (Linux
  pci_assign_unassigned_resources): it can land on the ECAM region
  (q35: 0xe0000000) or on another device's BAR.

## TLB gaps

**Location**: `arch/x86_64/tlb.rs`, `mm/tlb.rs`, `arch/aarch64/`

- x86 has no PCID and no global pages (CR4.PGE clear): every CR3 write
  drops the whole TLB, kernel entries included (Linux: PCID-tagged
  ASIDs per CPU, _PAGE_GLOBAL kernel mappings), and no lazy TLB mode
  for kernel threads (Linux switch_mm_irqs_off leaves the old mm loaded).
- No ranged or broadcast invalidation hardware: arm64 FEAT_TLBIRANGE
  (Linux __flush_tlb_range_op), AMD INVLPGB/TLBSYNC (Linux
  invlpgb_flush_user_nr_nosync) and Intel RAR; every remote flush is
  an IPI on x86 and per-page TLBI on arm64.

## ACPI power management gaps

**Location**: `hw/acpi/`, `arch/x86_64/{acpi,power}.rs`

hk has no AML interpreter: `\_S5` is found by a byte scan of the DSDT
and SSDTs for a plain `Name (_S5, Package ...)`: one returned by a
method is missed (SLP_TYP 0 is used, with a warning), and one inside
an `If` is taken whatever the condition. `_PTS` and `_TTS` are not evaluated before S5, which some
firmware needs to power off cleanly. There is no SCI handler: IRQ 9
stays masked and every fixed event and GPE is disabled at boot, so
ACPI power-button, lid and GPE events are not handled (once in ACPI
mode, a short power-button press does nothing). Only the 32-bit FADT
block fields are read (no X_ GAS forms, no hardware-reduced ACPI), and
a reset register in PCI configuration space is ignored.

## Writeback of a superblock with no block device

**Location**: `fs/pageio/fs_writeback.rs` (`__mark_inode_dirty`, `sync_inodes_sb`)

An inode dirtied on a superblock without a backing device (Linux
noop_backing_dev_info) is marked dirty but queued nowhere, and
syncfs/umount write nothing for it; its dirty mark then stays, so it
is never queued again. No such file system dirties pages for writeback
today (ramfs/tmpfs pages are unevictable or swap-backed); one that
does needs a backing device of its own, or Linux's noop wb lists with
its no-writeback skip, before it relies on sync.

## Block layer gaps

**Location**: `kernel/block/`, `modules/block/virtio_blk/lib.rs`,
`kernel/fs/pageio/blkdev_ops.rs`, `modules/fs/vfat/`

- Partition tables are parsed in 512-byte sectors: on a disk with
  larger logical blocks, GPT LBAs and MBR sector counts are misread
  (Linux scales by the logical block size). MBR: no BSD, Solaris,
  UnixWare, Minix, AIX or DM6 subpartitions. GPT: like Linux without
  the `gpt` parameter, a bad primary header is not replaced by the
  backup.
- BLKDISCARD, BLKZEROOUT, BLKSECDISCARD, BLKROTATIONAL, BLKDISCARDZEROES,
  BLKRAGET/BLKRASET, BLKFRAGET/BLKFRASET, BLKTRACE*,
  the zone, persistent reservation and BLKPG partition ioctls are
  ENOTTY. HDIO_GETGEO is ENOTTY on sd disks (Linux sd_getgeo:
  scsicam_bios_param from the MBR, else a computed CHS).
- virtio-blk: modern devices only (QEMU needs `disable-legacy=on`;
  Linux also drives transitional devices),
  capacity changes (config interrupts) are ignored, no DISCARD,
  WRITE_ZEROES, GET_ID (serial) or secure erase. The disk's queues are
  fixed at probe.
- `VpDevice::reset` (`modules/virtio/virtio_pci/lib.rs`) spins a bounded number
  of status reads and fails, where Linux vp_reset sleeps (msleep(1))
  until the status reads 0 (vp_modern_set_status, then the wait): a
  reset that does not complete makes `del_vqs` leak the rings, and
  virtio-net's remove (`virtnet_del_vqs`) its buffer pools too.
- virtio-pci remove leaves the BAR mappings (common, notify, ISR,
  device config): `IoMem` windows are copyable and never unmapped, so
  each transport rebind leaks the ioremap space of one device (Linux
  vp_modern_remove iounmaps them).
- No /proc/devices block section; the first disk
  registered decides the dynamic major (254 down, like Linux, but Linux
  usually has other dynamic majors registered first).
- Removable disks: another medium is taken only at an open while nothing
  else has the disk open (`genhd::check_media`); until then I/O to it
  fails. Linux takes it at any open (it has the holder operations below
  to shut a mounted filesystem down). No polling and no `events` files
  (disk_events), so nothing is announced before an open; a drive that is
  empty at probe gets no disk; an open with O_NONBLOCK fails without a
  medium too; a medium with another sector size is refused (the queue
  limits are fixed); the drive is not locked while open
  (scsi_set_medium_removal).
- SCSI disks: `cache_type` and the queue's `write_cache` are read-only
  (Linux cache_type_store sends a MODE SELECT or overrides the type,
  queue_wc_store turns flushes off). The mode data's write-protect bit
  keeps flushes from a disk but does not make it read-only (Linux
  sd_read_write_protect_flag).
- NVMe namespaces take FUA writes, but the driver registers its cache
  without FUA, so such a write is followed by a flush (Linux
  BLK_FEAT_FUA with a volatile write cache).
- Exclusive claims have no holder operations (Linux blk_holder_ops:
  mark_dead, sync, freeze, thaw of a mounted filesystem when its device
  goes away or is frozen), no BLK_OPEN_RESTRICT_WRITES and no
  disk-event blocking for write holders.

fallocate on a block device is EOPNOTSUPP (Linux blkdev_fallocate zeroes
or discards the range).

## Code-quality gaps, by phase

Designs that grew one commit at a time. Tag = roadmap phase
(doc/ROADMAP.md).

- **Syscalls that do not deliver** (H): inotify queues only
  IN_DELETE_SELF, IN_UNMOUNT, IN_IGNORED and IN_Q_OVERFLOW, fanotify
  nothing (the other events have no fsnotify hooks in the VFS
  operations); rename has no
  IN_MOVED_FROM/IN_MOVED_TO cookie pairing (Linux fsnotify_get_cookie).
- **Copied helpers** (J, or as touched): `current_time` in perm, procfs
  and ramfs, `current_time_secs` in ipc msg/sem/shm;
  user-timespec readers each validating (futex `read_user_timeout`,
  poll `read_ts`, mqueue, posix_timer...; Linux get_timespec64); Timespec
  types `time::Timespec`, `LinuxTimespec` (time_syscall), `SemTimespec`
  (ipc/sem); Timeval types in task/misc and time_syscall, plus
  `TimexTimeval`.
- **ID allocators** (J): PidMap, fdbits, IPC ids, and plain counters
  (bpf map ids, mqueue ids, which wrap with no collision check) move
  onto `util/ida.rs` (or an IDR), as sd, virtio-blk, virtio and
  ns/inum already do. `util/ida.rs` is one contiguous bitmap grown a
  word at a time (Linux ida: an xarray of 1 KiB chunks), so a large
  one (UNNAMED_DEV_IDA, up to 2^20 ids) copies itself under its lock
  every 64 ids and needs one large GFP_ATOMIC block.
- **procfs** (H): a file is generated whole (no seq_file records): an
  open file's reads continuing one another see one generation, where
  Linux generates record by record, so a long file's later chunks are
  as old as its first.
  `fs/proc/mod.rs` `proc_d_delete` keeps the dentries of a dead task
  cached at their last put (Linux pid_delete_dentry, the d_delete of
  pid_dentry_operations: proc_inode_is_dead); they go only when
  `proc_revalidate` or the shrinker finds them.
- **Stale comments** (as touched): "for now"/TODO markers.

## Review gaps, by phase

Tag = roadmap phase (doc/ROADMAP.md).

1. **pcp_free drains the hot end** (J). `mm/page_alloc.rs` `pcp_free`: a
   freed page is pushed at the head and a drain pops from the head;
   Linux returns the cold tail.
3. **memblock does not grow its arrays** (J). `mm/memblock.rs`: 512
   ranges per set; RAM ranges past that are dropped with a warning (as
   Linux before memblock_allow_resize), but a reservation past it still
   panics; Linux doubles the arrays then (memblock_double_array).
7. **reboot(2) in a pid namespace checks `capable`** (B4). It checks
   CAP_SYS_BOOT with `capable`, not in the namespace's user namespace
   (Linux ns_capable(pid_ns->user_ns)): a pid namespace has no owning
   user namespace yet.
8. **MM_LIFE_EXEC_CHAIN flake** (arm64 CI, TCG, NIC=e1000):
   `MM_LIFE_EXEC_CHAIN:FAIL -2`, a measured chain's child (busybox
   `env` x40 then `true`: 41 execs in one process) exited nonzero: a
   failed exec, not a leak. MM_LIFE prints the child's wait status;
   investigate when it repeats.
9. **SOCKCORE_CONNECT_REFUSED flake** (cause unknown):
   `SOCKCORE_CONNECT_REFUSED:FAIL SO_ERROR got 0` (hk arm64,
   `check-stress`): poll reported POLLOUT for a nonblocking connect to
   a just-closed loopback port, but no ECONNREFUSED was pending. The
   error is set under the socket lock with the move to CLOSED, so the
   connect left SYN_SENT by a SYN-ACK or a SYN: something answered on
   the dead port. Not a self-connect: bind(0) gives the dead port an
   odd offset, connect takes even ones while any is free. Not
   reproduced in long looped runs (with SOCKCORE_PORT_PARITY before
   each; x86 and arm64 LOCKDEP e1000, 8 CPUs, CPU spinners, TIME_WAIT
   churn); debug and LOCKDEP builds assert that a new listener owns
   its port in bhash (`TcpSock::listen`). On failure the test
   prints the poll events, TCP state, local and peer ports, the port
   range and the /proc/net/tcp lines of the dead port.

10. **TCP_ETH0_REFUSED flake** (cause unproven): `TCP_ETH0_REFUSED:FAIL
    refused got 0` (hk x86, with and without LOCKDEP): a connect
    through slirp to 10.0.2.2 port 1, refused on the host, read SO_ERROR
    0 after poll returned. Not reproduced by a thousand refused
    connects in one boot. On failure the test prints the poll events:
    without POLLERR the shutdown bits were seen before the error, with
    POLLOUT alone something answered.

12. **FORK_PGRP_SIGNAL flake** (hk x86, once in three local `check`
    runs): `FORK_PGRP_SIGNAL:FAIL got 11`: in round 1 a child forked
    before the group's SIGUSR1 showed pending in its parent did not
    get it (`user/boot_tester/signal/delivery/fork_delay.rs` `round`). The
    paths match Linux: a fork's multiprocess delay is linked under the
    parent's siglock (`signal::fork_signals_begin`), a group kill
    walks the group under TASKLIST read (`pgrp_send`), and the child
    joins the group and takes the delayed set in one TASKLIST write
    hold (`copy_process`, `install_fork_signal`). A failing round now
    prints the children that missed it and their wait statuses (0:
    SIGUSR2 came first, 2: the wait failed).

14. **FD_ALLOC_SCALE flake on Linux** (`check-linux`, under host load):
    `FD_ALLOC_SCALE:FAIL 5`: the batch of dup()s at ~33000 descriptors
    took 4x or more the batch at ~2000 on the reference Linux; uncached
    reruns pass. The ratio of two wall-clock timings
    (`user/boot_tester/io/fd/scale.rs` `batch_ns`, best of three) is
    taken minutes apart in time and absorbs host contention; interleave
    the low and high batches, or compare more tries.

15. **CPU_ACCT_USER flake** (hk arm64 under TCG, seen once, in a gate
    with another run on the host): `CPU_ACCT_USER:FAIL got 96`: of
    about 200 ms spinning in user mode, 96 counted as user time, 100
    wanted (`user/boot_tester/proc/system/cpu_acct.rs` `user`). Cause
    unproven. The split is the exact runtime scaled by the ticks of the
    process's whole life (`task/cputime.rs` `cputime_adjust`, as
    Linux), so ticks that a busy host delays or merges leave part of
    the new runtime to the old ratio, and boot_tester's life so far is
    mostly system time. To tell: print the raw tick counts, or spin in
    a fresh child.

16. **DEB_DISK apt flake on Linux** (`check-debian-arm`, L6 disk-rw,
    seen once, on the reference Linux 6.8 under TCG, with other VMs on
    the host): `apt-get update` in `tools/debian/guest-test.sh` failed
    with "Could not resolve '10.0.2.100'", the proxy's literal address,
    seconds after dhclient had bound 10.0.2.15. No name is looked up for
    a literal, so neither DNS nor the mirror is to blame; one guess is
    getaddrinfo's AI_ADDRCONFIG check finding no IPv4 address. Cause
    unknown. The test prints the addresses, the routes and getent's
    answer to the serial log when it happens.

## Namespace file gaps

**Location**: `fs/pseudo/nsfs.rs`, `ns/setns.rs`

No time namespaces (CLONE_NEWTIME, the time and time_for_children
links). No nsfs file handles (File handle gaps).

## TSC trusted without the invariant flag

**Location**: `arch/x86_64/tsc.rs`

A TSC without the invariant flag only logs a warning and stays the
clocksource. Linux marks it unstable (check_system_tsc_reliable,
mark_tsc_unstable, the clocksource watchdog) and falls back to HPET or
the ACPI PM timer, which hk lacks.

## `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)` is not enforced

**Location**: `task/misc.rs` (`prctl_tsc`), `arch/x86_64/`

`PR_SET_TSC` stores the preference and `PR_GET_TSC` reads it back, but
`CR4.TSD` is never toggled on context switch (Linux `set_tsc_mode` /
`switch_to_bitmap`), so `RDTSC` does not raise `SIGSEGV`.

## adjtimex does not steer the clock

**Location**: `time/time_syscall.rs`, `time/mod.rs`

adjtimex keeps and reports the NTP frequency (ADJ_FREQUENCY) and the
tick, but neither changes how fast the clock runs (Linux
ntp_update_frequency).

## Systemd neighbouring gaps

Non-fatal gaps observed during Debian L7 (`DEB_SYSTEMD`) bring-up that
systemd degrades around cleanly:

- **`MOUNT_ATTR_IDMAP` (`fs/mount_api.rs`)**: `mount_setattr` rejects
  `MOUNT_ATTR_IDMAP` (`EOPNOTSUPP` in `attr_set`, `EINVAL` in `attr_clr`);
  ID-mapped mounts (`userns_fd` UID/GID translation in VFS) are not
  implemented.
- **`cgroupfs` extended attributes and `cgroup.threads` (`cgroup/cgroupfs.rs`)**:
  systemd attempts `setxattr("trusted.invocation_id", ...)` and
  `user.*` xattrs on cgroup2 directories (`EOPNOTSUPP`) and probes
  `cgroup.threads` / `cgroup.type` (`ENOENT`).
- **`prctl(PR_SET_MM)` (`task/prctl.rs`)**: `PR_SET_MM` (cmd 35) returns
  `EINVAL`; systemd uses it only to update process titles for worker
  helpers (`(sd-umount)`, `(sd-remount)`, `(sd-sync)`).
- **`NETLINK_AUDIT` (`net/`)**: `NETLINK_AUDIT` returns `EPROTONOSUPPORT`
  (systemd logs to journald directly).
- **IPv6 deferred features (`net/inet6/`, `net/ipv6.rs`)**: MLDv2
  multicast routing (`MRT6`), IPsec/XFRM (`AH`/`ESP`), Mobile IPv6
  routing/home-address extension headers, and IPv6 nexthop objects
  (`RTM_NEWNEXTHOP` `AF_INET6`) are not implemented.
- **`autofs4` idle expiry (`fs/autofs/`)**: `AUTOFS_IOC_EXPIRE_MULTI` and
  `AUTOFS_DEV_IOCTL_EXPIRE` support `AUTOFS_EXP_IMMEDIATE`, while
  time-based idle-timeout expiry returns `EAGAIN` (nothing expired).
