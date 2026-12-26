# Known bugs

Unqualified kernel source paths below (e.g., `mm/alloc/frame_alloc.rs`, `hw/dma.rs`)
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
  (`mm/alloc/page_frag.rs`, `net/tcp/cb.rs` send_with; found by reading, not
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
pages (`mm/memcontrol.rs` + `mm/vma/fault.rs` + `mm/reclaim/oom_kill.rs`). CPU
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
(`net/inet/ipv4.rs` loopback): Linux knows those by the route the skb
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
IPv6 lacks multicast routing (`ip6mr`/`MRT6`), mobile IPv6, segment routing
(`IPV6_SRCRT`), IPsec/XFRM6 (`AH`/`ESP`), and `RTM_NEWNEXTHOP` for `AF_INET6`.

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

Sockets' ICMP errors (`net/tcp/mod.rs`, `net/udp/mod.rs`):
- IPV6_RECVERR stands in for IP_RECVERR when an AF_INET6 socket gets an
  ICMPv4 error or sends to a v4-mapped address (`tcp_err`, `udp_err`,
  `UdpSock::xmit`). Linux tests the IP_RECVERR bit alone there
  (tcp_v4_err, __udp4_lib_err, udp_send_skb).
- A TCP handshake's ICMPv4 error is queued for MSG_ERRQUEUE only with
  IP_RECVERR (`tcp_err`). Linux tcp_v4_err calls ip_icmp_error for
  every socket in SYN_SENT or SYN_RECV; only ipv6_icmp_error asks for
  the socket's RECVERR bit.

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
- Writeback (J): past vm.dirty_ratio the writer writes its own inode
  back synchronously instead of sleeping in balance_dirty_pages; the
  limits are fractions of all managed memory (Linux: dirtyable memory).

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
  (`mm/vma/gup.rs` `follow_pin`) of such a copy still shared copy-on-write
  after fork pins it shared instead of first giving the mapping its own
  (Linux gup_must_unshare).
- shmdt needs the address an attachment starts at (Linux also finds a
  piece moved by mremap); SHM_EXEC is ignored.
- exec does not check RLIMIT_AS for the new image and stack (`task/exec.rs`): Linux maps each segment with vm_mmap, whose may_expand_vm makes an image past the limit fail the exec (fatal past the point of no return); hk counts them in total_vm but runs the image.

## NUMA gaps

**Location**: `mm/alloc/numa.rs`, `mm/vma/mempolicy.rs`, `mm/alloc/pgdat.rs`

Topology is discovered (ACPI SRAT/SLIT, DT `numa-node-id`) and
getcpu reports it; nothing else uses it. Missing (Linux
`mm/mempolicy.c`, `mm/migrate.c`):

- No shared policy: mbind on a shmem or SysV shm mapping sets only
  that VMA's `mempolicy` (Linux shmem_set_policy keeps it on the
  inode, seen by every mapping of it).
- One node (`mm/alloc/pgdat.rs`) holds all RAM: no per-node zones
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

**Location**: `task/rusage.rs` (`sys_getrusage`, `put_rusage_times`)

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

**Location**: `modules/fs/vfat/lib.rs`, `modules/fs/vfat/fatent.rs`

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

**Location**: `fs/pageio/blkdev_ops.rs`, `block/dio.rs`,
`block/{bdev,bio,queue,gendisk,flush,request}.rs`, `modules/fs/vfat/`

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
`fs/mount/`, `fs/mount/pnode.rs`, `fs/fhandle.rs`, `net/netlink/rtnetlink/`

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

**Location**: `fs/exportfs/mod.rs`, `fs/fhandle.rs`, `modules/fs/vfat/`,
`cgroup/cgroupfs.rs`, `fs/filesystems/pseudo/nsfs.rs`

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

## `linkat(AT_EMPTY_PATH)` compares credentials by value

**Location**: `task/cred.rs` (`Cred`), `fs/namei/mod.rs` (`may_linkat_empty`)

Although `Cred` is refcounted (`Arc<Cred>`) with `prepare_creds`/
`commit_creds`, `may_linkat_empty` compares `f_cred` with the caller's creds
by value (`*file.f_cred == *c`) rather than by pointer identity, and fork's
`copy_creds` shares the `Arc<Cred>` rather than allocating a distinct object.
So an fd inherited across fork by a same-uid child, or passed between
same-cred processes, can be linked on hk without `CAP_DAC_READ_SEARCH`; Linux
gives `ENOENT`. The capability is checked in the caller's namespace (Linux:
the opener's `user_ns`); hk has one user namespace.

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

**Location**: `fs/filesystems/kernfs/`, `fs/filesystems/kernfs/sysfs.rs`,
`base/`, `block/genhd.rs`, `net/sysfs.rs`, `hw/pci/driver.rs`

- No power/ directories (Linux dpm_sysfs_add: control, runtime_status,
  wakeup ...), no /sys/power, /sys/firmware/{acpi,dmi,efi} or
  /sys/class/dmi/id: the directories exist empty.
- Missing classes: `graphics` (legacy fbdev) and `pci_bus`; no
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

**Location**: `fs/mount/syscall.rs` sys_mount/sys_umount2, `fs/mount/`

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

**Location**: `fs/filesystems/nullfs.rs`, `fs/mount/tree.rs` init_mount_tree,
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

**Location**: `net/netlink/rtnetlink/`, `net/core/neigh_nl.rs`, `net/devioctl.rs`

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

User- and network-indexed tables outside `syscall.rs` do not apply
`util::array_index_nospec`: an index is bounds-checked, yet a mispredicted
check can read past the table speculatively and leave a trace in the cache.
The BPF interpreter running unprivileged classic filters is the most exposed.
Ranked as P15 in `doc/res/hk-linux-cve-patterns.md`.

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

One "KERNEL PANIC" from the arm64 `arch/aarch64/exceptions.rs` kernel instruction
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

**Location**: `fs/filesystems/ramfs/tmpfs.rs`, `fs/filesystems/ramfs/mod.rs`,
`mm/cache/filemap.rs`

`huge=` takes only `never`; `mpol=` and quota options are refused (`EINVAL`),
as on a Linux without THP, NUMA, or `CONFIG_TMPFS_QUOTA`. `inode32` is
recorded and shown, but inode numbers do not wrap at 2^32 (Linux
`shmem_reserve_inode`). `F_SEAL_WRITE` (`mm/cache/memfd.rs` fcntl) does not
wait for or refuse pages pinned by other references (Linux
`memfd_wait_for_pins`: `EBUSY` after waiting).

## Fault injection and debugfs gaps

**Location**: `mm/alloc/fault_inject.rs`, `fs/filesystems/debugfs.rs`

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

**Location**: `fs/filesystems/tracefs.rs`

- No instances/ directory (tracefs_create_instance_dir: mkdir/rmdir of
  trace instances), so nothing removes a tracefs entry at run time.

## fsync and freeze gaps

**Location**: `fs/inode.rs` (`touch_atime`)

- No filesystem freezing (FIFREEZE/FITHAW, sb_start_write): writers
  such as touch_atime take mount write access only.

## Buffer head gaps

**Location**: `fs/pageio/buffer.rs`, `mm/cache/filemap.rs`

- A page truncated while one of its buffers is still referenced (the
  per-CPU LRU of another CPU, a holder) leaves its mapping with its
  buffers and its frame until reclaim strips them.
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

**Location**: `fs/filesystems/ramfs/`, `modules/fs/vfat/lib.rs`

- RENAME_WHITEOUT is EINVAL everywhere; Linux tmpfs makes whiteouts
  (shmem_whiteout).
- vfat lacks RENAME_EXCHANGE (Linux vfat_rename_exchange).

## Kernel heap (slab) gaps

**Location**: `mm/alloc/slab.rs`, `mm/alloc/heap.rs`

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

**Location**: `task/sched/fair.rs`, `task/sched/core.rs`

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
  reference to the kernel's object goes; Linux objects pin the module of
  their release function, or its exit waits for them.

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

**Location**: `fs/filesystems/proc/task_mmu.rs`

- A tmpfs page swapped out and no longer in the page table is not in
  `Swap` (Linux smaps_pte_hole_lookup, shmem_swap_usage).
- `LazyFree` is 0: MADV_FREE frees at once.
- There is no `numa_maps` or `pagemap`.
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

**Location**: `arch/x86_64/tlb.rs`, `mm/pgtable/tlb.rs`, `arch/aarch64/`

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
- **procfs** (H): single-show `/proc` files generate their full buffer
  on open via `SeqFile` (`fs/seq_file.rs`), so continued reads see one
  generation rather than streaming record by record.
  `fs/filesystems/proc/mod.rs` `proc_d_delete` keeps the dentries of a
  dead task cached at their last put (Linux `pid_delete_dentry`, the
  `d_delete` of `pid_dentry_operations`: `proc_inode_is_dead`); they go
  only when `proc_revalidate` or the shrinker finds them.

## Consolidation audit gaps, by phase

Found by the top-down audit of `kernel/`. Tag = consolidation phase: C1
correctness, C2 hygiene (dead code, lint suppressions, stray cfg,
comments), C3 shared helpers, C4 consolidation within one subsystem, C5
layout (file splits and moves), C6 redesign.

### C1 correctness

- **net: no net.ipv4.ip_nonlocal_bind** (C1). `Inet::nonlocal_bind`
  (`net/inet/af_inet.rs`) knows the socket's FREEBIND and TRANSPARENT
  bits only; Linux inet_can_nonlocal_bind also takes the namespace's
  sysctl, which `NetSysctl` lacks. The AF_INET bind of TCP, UDP, raw
  and ping sockets and the v4-mapped bind of AF_INET6 ones go by it.
- **net: a v4-mapped any address does not lock the bound address**
  (C1). `UdpSock`'s mapped bind (`net/udp/mod.rs`) sets `addr_lock`
  only for an IPv4 address that is not 0.0.0.0, and TCP's `bind6`
  likewise. Linux __inet6_bind sets SOCK_BINDADDR_LOCK for every
  address but `::`, `::ffff:0.0.0.0` included, so a later disconnect
  keeps the source address there and resets it here.
- **net: IPv6 options take a one-byte value** (C1). `Inet6::setsockopt`
  (`net/inet6/af_inet6.rs`) reads its boolean and integer options with
  `OptIn::int_or_byte`, which is do_ip_setsockopt's rule. Linux
  do_ipv6_setsockopt fails every option shorter than an int with
  EINVAL.
- **net: IPV6_CHECKSUM is every IPv6 socket's** (C1). `Inet6::setsockopt`
  and `getsockopt` handle it for TCP, UDP and ping sockets too. Linux
  has it in do_rawv6_setsockopt alone (ENOPROTOOPT elsewhere), and
  refuses it on an ICMPv6 raw socket (EINVAL). Move it to `RawSock`.
- **net: ICMPv6 errors reach TCP and UDP sockets only** (C1).
  `icmpv6::handle_error` (`net/inet6/icmpv6.rs`) dispatches on the
  quoted next header to `tcp6_err` and `udp6_err`: raw IPv6 and ping
  sockets get no error, and a quoted packet's extension headers are not
  skipped to reach its transport header. Linux icmpv6_notify:
  ipv6_skip_exthdr, the protocol's err_handler (icmpv6_err to ping_err
  for an echo), then raw6_icmp_error for every protocol.
- **net: ICMPv6 errors queue no payload** (C1). `Icmp6Err` carries the
  quoted ports and sequence number only, so `udp6_err` and
  `tcp::ip6_icmp_error` queue an IPV6_RECVERR message with no data.
  Linux ipv6_icmp_error queues the offending packet from its payload
  on. Hand the handlers the quoted packet, as `IcmpErr.inner` does for
  IPv4.
- **net: packet too big is learned before the socket is asked** (C1).
  `icmpv6::handle_error` updates `pmtu6` for every PKT_TOOBIG and
  raises an MTU below 1280 to 1280. Linux leaves the update to the
  protocol's handler (ip6_sk_update_pmtu after ip6_sk_accept_pmtu in
  __udp6_lib_err, tcp_v6_mtu_reduced), and __ip6_rt_update_pmtu ignores
  an MTU below IPV6_MIN_MTU.
- **fs: ramfs and tmpfs directories report nlink 1** (C1).
  `fs/filesystems/ramfs/mod.rs`: `mkdir` bumps neither the new directory
  nor its parent, `rmdir_entry` drops only the victim, a directory
  rename moves no parent count. Linux shows 2 plus subdirectories
  (ramfs_mkdir, shmem_mkdir, simple_rename), as libfs `simple_create_in`
  does here. Fix the counts; add a boot_tester st_nlink test.
- **fs: /proc numeric names accept "+1" and "01"** (C1). The /proc/<pid>
  lookup (`PdeDirIops::lookup`, `fs/filesystems/proc/pde.rs`) and the
  task, fd and fdinfo lookups (`fs/filesystems/proc/pid.rs`) use
  `str::parse`, which takes a leading sign and leading zeros; Linux
  name_to_int rejects them (ENOENT). `name_to_int` in `fs/name.rs` is
  `#[cfg(test)]`: use it in production; add a boot_tester case.
- **fs: utimensat with a NULL path differs from Linux** (C1).
  `do_utimes` (`fs/perm.rs`): a NULL pathname with AT_FDCWD is EINVAL
  (Linux reaches getname: EFAULT), and with a real fd it accepts
  AT_SYMLINK_NOFOLLOW and AT_EMPTY_PATH (Linux do_utimes_fd: EINVAL for
  any flag). Mirror do_utimes; add a boot_tester case.
- **fs: `DevId` keeps a 16-bit minor** (C1). `DevId::from_user`
  (`fs/chardev.rs`) narrows the decoded minor with `as u16`, so
  `sys_mknodat` with a larger minor aliases a low one. Linux dev_t has
  20 minor and 12 major bits (new_decode_dev). Store the Linux layout;
  no narrowing casts.
- **mm: `fault::leaf` runs direct reclaim outside PF_MEMALLOC** (C1).
  When `pte_alloc` fails, `leaf` (`mm/vma/fault.rs`) loops on
  `vmscan::try_to_free_pages` with mmap_lock read-held and no
  `memalloc_scope`, so reclaim can recurse and `rmap_walk` blocks
  instead of trylocking. Linux returns VM_FAULT_OOM (__handle_mm_fault):
  return `VmFault::Oom`; reclaim stays in `pgdat::direct_reclaim`.
- **mm: VMA and mm allocation panics on mmap, munmap and fork** (C1).
  `VmaMap::insert_vma`, `split_vma`, `dup_mm` and `MmRef::new`
  (`mm/mod.rs`) use the `*_nofail` constructors and `AnonVma::link`
  pushes to a `Vec`, where Linux returns ENOMEM (__split_vma, dup_mmap);
  `remove_range` and `split_at` ignore a failed split. Allocate fallibly
  and return ENOMEM; merge `split_at` into `split_at_checked`.
- **task: sched syscalls check arguments out of Linux's order** (C1).
  `sys_sched_rr_get_interval` (`task/sched/schedsys.rs`) fails a NULL or
  bad timespec before the pid lookup (Linux: ESRCH first, then EFAULT);
  `sys_sched_setscheduler` rejects an unknown policy before ESRCH
  (Linux: only a negative one). The RR quantum is both `RR_TIMESLICE_NS`
  and `RR_TICKS`. Reorder; add boot_tester cases.
- **task: task-list snapshots allocate infallibly** (C1).
  `GlobalTaskTable::collect` (`task/tasklist.rs`) sizes a
  `Vec::with_capacity` by the task count for proc, mount, exit, cgroup
  and OOM; `get_all_pids` (`task/current.rs`) copies every pid for
  `kill_all` (Linux kill_something_info walks under tasklist_lock).
  Reserve fallibly in `collect`; walk under RCU in `kill_all`.
- **arch: x2APIC is partly wired** (C1). `X2APIC`
  (`arch/x86_64/lapic.rs`) switches only `send_ipi` to the MSR; `eoi`,
  `id`, the timer, `send_init` and `send_sipi` use MMIO, which is off
  once firmware enables x2APIC; APIC ids pass through `u8` parameters.
  Route every LAPIC register through one accessor and carry ids as
  `u32`, or refuse x2APIC explicitly.
- **arch: x86 bring-up timing is inaccurate** (C1). `get_ticks`
  (`arch/x86_64/smp.rs`) scales the raw TSC by an assumed frequency, so
  `wait_for_ap` timeouts shrink on faster CPUs; `delay_ms` assumes a
  full-width PIT wrap although `pit::init` reloads lower; the channel-2
  gate sequence is copied in `tsc.rs` and `lapic.rs`. One
  `pit::wait_ms`; calibrate the TSC before AP bring-up and time from it.
- **printk: syslog READ actions return EINVAL for a zero length** (C1).
  `sys_syslog` (`kmsg.rs`): Linux do_syslog returns 0 for a zero length,
  rejects a negative one only in the read and level actions, and checks
  permission first; hk rejects for every action, before the permission
  check. Mirror do_syslog; add a boot_tester case.
- **boot: boot continues after the interrupt controller fails to map**
  (C1). `boot_platform_smp` (`main.rs`) prints and returns on the
  ioremap error, skipping interrupt controller, timer, timekeeper,
  random and SMP setup; the failure shows later, elsewhere. Panic there,
  as the same function does for missing platform info.
- **io: anonymous pipe read end hides POLLHUP while data is buffered**
  (C1). `PipeReadFileOps::poll` (`io/pipe.rs`) sets POLLHUP only when
  the mask is empty; Linux pipe_poll sets it whenever there are no
  writers, as `FifoFileOps::poll` does. Set it unconditionally; extend
  the pipe poll suite.
- **io: io_uring drops a deferred request without a CQE** (C1).
  `IoRing::queue_deferred` (`io/io_uring/mod.rs`) queues only if
  `iowq::Work::new` succeeds; on failure the request is dropped unposted
  and userspace waits forever. Post -ENOMEM as `punt_req` does, or embed
  the work node in `IoReq` (Linux io_kiocb).
- **io: aio panics on allocation failure** (C1). `PollIocb::new`
  (`io/aio/poll.rs`, io_submit) and `Kioctx::new` (`io/aio/ctx.rs`,
  io_setup) use `arc_nofail`. Make both fallible (`DelayedWork` has no
  `try_new`) and return ENOMEM, as `PollArm::new` in io_uring does
  (Linux aio_poll, ioctx_alloc).
- **ns: unshare ignores CLONE_FILES and CLONE_FS and validates no
  flags** (C1). `sys_unshare` (`ns/mod.rs`) acts only on the namespace
  flags and CLONE_SYSVSEM: CLONE_FILES, CLONE_FS and unknown bits return
  0 untouched, with no thread-group checks. Move it to `task/` as Linux
  ksys_unshare (check_unshare_flags, unshare_fs, unshare_fd); add
  boot_tester cases; update `doc/SYSCALLS.md`.
- **cgroup: cgroup.procs prints init-namespace pids** (C1).
  `generate_control_file_content` (`cgroup/cgroupfs.rs`) prints the raw
  `Cgroup::task_tgids`, while writes resolve in the caller's pid
  namespace. Linux cgroup_procs_show prints task_pid_vnr, so a task
  outside the reader's namespace shows as 0. Print `pid::vnr`, keeping
  the zeros; add a boot_tester case.
- **cgroup: task listing allocates infallibly, also during memcg OOM**
  (C1). `Cgroup::task_tgids` and `task_tids` (`cgroup/mod.rs`) are the
  same loop over an infallible `Vec`; `subtree_tgids` feeds
  `collect_candidates` (`mm/reclaim/oom_kill.rs`) while out of memory.
  Linux iterates (css_task_iter_start, mem_cgroup_scan_tasks). One
  fallible helper; the OOM path iterates without collecting.

### C2 hygiene

- **net: unused and test-only items** (C2). `net/skb.rs`: `SkBuff`
  `v6_or_init`, `dst_ip`, `hop_limit`, `ttl`, `traffic_class`, `tos`,
  `set_v4`, and `SkbOwnedQueue` `push`, `unlink`, `purge`;
  `SOFTNET_STARTED` (write-only); `RxQueue::enqueue`; `Family::from_u8`,
  `IpAddr::is_multicast`; `NetdevSubscriber.name`; ethtool's
  `link_mode::BIT_*`, `AUTONEG_ENABLE`, `XCVR_*`; the forwarders
  `proc_net_tcp6`/`udp6`/`raw6`. Delete.
- **net: stale docs in tcp, udp and inet** (C2). The `net/tcp/cb.rs` and
  `net/tcp/mod.rs` module docs say the control block never transmits
  (`Out::xmit` does) and reports timers through the test-only
  `next_timer`. Commit labels and migration wording in
  `net/tcp/info.rs`, `net/udp/mod.rs`, `net/udp/table.rs`,
  `net/inet/raw.rs`, on `TcpSock.inet6` and `queue_xmit_v4`;
  `net/inet/mod.rs` calls itself family-specific; `PROT_SOCK` has a
  doubled doc line; `net/inet/peer.rs` cites an invented CVE id.
- **net: misplaced and stale docs in core, netns and packet** (C2).
  `net/core/dev.rs` (the doc of `netif_rx_flush_local` sits on
  `test_backlog_lock`; `PTYPE_ALL`); `net/netns.rs` (`next_ifindex_raw`,
  module doc); `net/socket.rs` calls AF_INET6 later work; `csum_status`
  (`net/packet/rcv.rs`) promises TP_STATUS_CSUM_VALID, which nothing
  sets; `net/tcp/mod.rs`, `net/device.rs` and `net/core/neigh.rs` name
  `net::` modules that live under `net::core`; `net/sock.rs` gives
  `Sock.errq` the wrong lock type; `VethOps.peer`.
- **fs: procfs API kept alive by lint expectations** (C2).
  `fs/filesystems/proc/`: `proc_remove` has test callers only; the
  `*_in` registration variants are called by their root wrappers only;
  `mod.rs` re-exports them and the PidEntry table items under
  `expect(unused_imports)` with no outside user. Drop the re-exports,
  inline the variants, delete `proc_remove`.
- **fs: test-only and never-read items in production files** (C2). Tests
  only: `Inode::set_append`, `MmapSpec::with_flags`,
  `iterate_supers_type`, `IocDir::is_read`/`is_write`, `IoctlCmd::io`,
  `OptSpec::str`. Never read: `MmapReq.prot`, `major::BLOCK`, `DCACHE`.
  `fs/libfs.rs` holds `fs_parse_bytes` and the parser's test, which
  belong in `fs/fs_parse.rs`. Delete or move.
- **fs: stale comments** (C2). `fs/path_ref.rs` says `Path` refcounting
  goes through `Arc`; the `fs/filesystems/ramfs/mod.rs` module doc names
  a `RamfsInodeData.data` field that does not exist; the
  `fs/seq_file.rs` module doc narrates a merge and a deleted file;
  `fs/chardev.rs` cites a nonexistent tty.txt; the `fs/mount/api.rs`
  module doc.
- **mm: test-only page and frame API** (C2). No production caller: the
  `Folio` metadata accessors, `try_clone` and `get`; `OwnedFrame`
  `order`, `as_slice`, `as_mut_slice`, `zeroed`;
  `BuddyPage::compound_head_pfn`, `Page::try_as_slab`, `Page::is_tail`;
  `FrameAllocator` `alloc_huge`, `free_range`, `alloc_contig`,
  `put_refs_phys`; `Shrinker::name`. Delete them with their tests.
- **mm: test-only VMA API** (C2). No production caller: `VmaCursor`
  `start`, `prev`, `next_vma`, `move_prev`, `seek`;
  `VmaMap::cursor_first`/`cursor_last`; the `Vma` predicates
  `is_anonymous`, `is_anon_private`, `wants_hugepage`,
  `prohibits_hugepage`, `pgoff`; `Avc::address`; helpers in
  `mm/addr.rs`. `do_fault` (`mm/vma/fault.rs`) never returns `Err`.
  Delete; make `do_fault` infallible.
- **mm: safe `Zone::page` dereferences `struct page` for any pfn** (C2).
  `Zone::page` (`mm/alloc/page_alloc.rs`) indexes the page map unchecked
  and the pub `Zone` refcount and split methods trust their pfn; only
  `FrameAllocator::ours` validates. Restrict `Zone` to `pub(in
  crate::mm::alloc)`; check the span in `Zone::page` or make it an
  `unsafe fn`.
- **mm: flag words are raw `u32`** (C2). `Gfp(pub u32)`
  (`mm/alloc/page_alloc.rs`), the `AS_*` flags of `AddressSpace`
  (`mm/cache/filemap.rs`) and `KmemCache.flags` (`mm/alloc/slab.rs`),
  where STYLE asks for bitflags; `N` and `NR_EVENTS` in
  `mm/alloc/vmstat.rs` are hand-counted beside their enums. Convert;
  make the `Gfp` field private; derive the counts.
- **mm: doc comments attached to the wrong item** (C2). The doc of
  `dup_mm` sits on `vma_needs_copy` (`mm/mod.rs`), that of `sys_mmap` on
  `file_prot_ok` (`mm/vma/syscall.rs`), that of `slab_bytes` on
  `slabinfo` (`mm/alloc/slab.rs`); `Gfp::TRANSHUGE_LIGHT` has an orphan
  line, `memcontrol::try_charge_current` a doubled summary, `fault_page`
  a dangling paragraph.
- **mm: comments name missing symbols or narrate history** (C2).
  `Page::slab_rcu_head` (code: `SlabPage::rcu_head`) in slab and
  `sync/rcu.rs`; `OOM_PIPE_RESERVE` on `alloc_mark`;
  `register_memcg_slot` in `mm/memcontrol.rs`; `mm/fault.rs` in
  `arch/x86_64/interrupts.rs`; `Pgdat::zone`. `sys_mlock` says hk has no
  swap; `can_do_mlock`, `Vma::is_thp_eligible`, `KernelAlloc.init` and
  `Zone::watermark_ok` narrate provisional or earlier states. Rewrite.
- **task: `Task::comm` is an `unsafe fn` with no caller obligation**
  (C2). It reads atomic words (`task/mod.rs`); its only caller,
  `Cur::comm` (`task/current.rs`), wraps it in an `unsafe` block that
  justifies nothing. Make it safe (`doc/UNSAFE.md`).
- **sync: `add_wait_queue_once` doc contradicts `wake_common`** (C2).
  `sync/waitqueue.rs`: the doc keeps the entry registered until a wakeup
  its function accepts; `wake_common` unlinks a `WQ_ONCE` entry before
  calling the handler, so a declining handler is dropped. Latent: the
  only user (`peer_wake_connect`, `net/unix/dgram.rs`) always accepts.
  Unlink after acceptance, or fix the doc.
- **task: stale and wrong comments** (C2). `task/mod.rs`; review-finding
  references in `task/fork.rs` and `task/id.rs`; `CloneArgs::cgroup`
  (says not implemented); `try_schedule`; `task/sched/schedsys.rs`;
  `nproc_exec_check` (claims `rlimit()` takes TASKLIST);
  `get_task_rlimit` (`None` means kernel thread, not reaped);
  `current_fs`, `current_cwd`, `write_child_tid_if_needed`;
  `task/acct.rs`, `task/rusage.rs`. Rewrite to current behaviour.
- **sync, time: stale and wrong comments** (C2). `time/mod.rs`
  (`USER_HZ` documented as NTP status flags; `ClockConfig`); the
  `sync/mod.rs` module doc; `instance_lock!` (`sync/locked_by.rs`) names
  `spin::Mutex`. Rewrite to current behaviour.
- **arch: dead trait items and never-read per-CPU fields** (C2).
  `arch/mod.rs`: every method of the `PageTable` trait is under
  `expect(dead_code)` (its only use is a `SchedPageTable` bound);
  `Pte::EMPTY`, `PerCpuCommon::is_bsp`, `ticks` with `inc_ticks`, and
  aarch64 `ArchPerCpu::kernel_stack_top` are never read;
  `IrqChipOps::msi_alloc` has no generic caller. Delete them.
- **arch: PIT IRQ 0 is unmasked with no consumer** (C2).
  `arch/x86_64/mod.rs` programs the PIT as a periodic rate generator and
  unmasks IRQ 0; the arm for it in `handle_irq` is empty (the LAPIC
  timer drives the tick), and without an I/O APIC the interrupts never
  stop. Drop `pic::enable_irq(0)` and the arm; correct the
  `arch/x86_64/pit.rs` module doc.
- **arch: arm64 serial keeps unused early-print code** (C2).
  `arch/aarch64/serial.rs`: `early_print!` and `early_println!` have no
  users, `BootWriter` a single one that `printkln!` covers; `PL011_PHYS`
  is hard-coded although the device tree gives the base; `early_init`
  repeats the `serial::init` call. Delete, call `init` once, take the
  base from the DT stdout node.
- **hw: safe DMA `*_raw` functions dereference caller-supplied
  addresses** (C2). `dma_unmap_single_raw`, `dma_sync_for_cpu_raw` and
  `dma_sync_for_device_raw` (`hw/dma.rs`) run `phys_to_virt` and arch
  cache maintenance over any address and length. Make them and the unmap
  and sync methods of `DmaOps` `unsafe fn` with `# Safety`; add `//
  SAFETY:` in `module/drv_exports/dma.rs` and `net.rs`.
- **arch: `cpu.rs` round-trips pointers through integers** (C2).
  `template` and `setup_boot_area` use `addr_of!` and `(ptr as
  usize).wrapping_add(off) as *const T`, against the integer round-trip
  rule of `doc/UNSAFE.md`. Use `&raw const` and
  `byte_add`/`wrapping_byte_add`.
- **arch: stale comments in arch, boot and printk** (C2). `main.rs` (a
  relocation note, phase numbers, `boot_platform_smp`);
  `arch/aarch64/mod.rs` (`early_init`, a nonexistent `kmain_aarch64`);
  `timer::start` ("periodic" on a one-shot timer); the
  `arch/x86_64/mod.rs` header; `PtRegs::syscall_rollback`,
  `setup_rt_frame`; the `hw/pci/mod.rs` module doc; "no-op for now" arms
  in `kmsg.rs`. Rewrite.
- **io: dead poll-core surface** (C2). `PollTable.key` (`io/poll.rs`) is
  written by poll, select, aio and io_uring and read by a unit test only
  (Linux pollwake filters on it); `PollReg::register_owned` and
  `is_armed` are test-only; `POLL_IN_EVENTS`, `POLL_OUT_EVENTS` and
  `POLL_ERR_EVENTS` have no users. Filter on the key in
  `TaskWaker::wake` or delete it; delete the rest.
- **io: dead pipe buffer flags and a no-op statement** (C2).
  `io/pipe.rs`: `pipe_buf_flags::OWNED` (the value of Linux
  PIPE_BUF_FLAG_WHOLE) is set, in `fs/splice.rs` too, and never tested;
  `LRU` and `ATOMIC` are unused; `PipeBuffer::release` has a statement
  with no effect. Delete them.
- **io: invented CVE id and history in comments** (C2). `cancel_polls`
  (`io/io_uring/poll.rs`) cites a CVE id that matches nothing real; the
  `io/io_uring/req.rs` module doc narrates what it replaces;
  `gfx/mod.rs` has a "from graphics module" banner; the `io/pipe.rs`
  module doc cites a nonexistent select-poll.md.
- **ns, bpf, module, cgroup: dead branches and forwarders** (C2).
  `SUPPORTED_NS_FLAGS` equals `CLONE_NS_FLAGS`, so its check is dead;
  `BpfHashMap::update` masks BPF_F_LOCK after `update_flags_ok` rejects
  it; `hk_ts_from` and `current_loading_module` only forward;
  `ModInfo.license`/`depends` are never read;
  `CgroupRoot::get_controller` always returns `Some`. Delete.
- **util: production API that only unit tests use** (C2). `kstrtoint`,
  `Minmax::running_max`, the unsafe `RbTree::remove`, `bytes::be16`,
  `ElfExecutable.end`, `NsActive::try_new` with `active_try_inc`, and
  the classic BPF interpreter `classic::run` (`bpf/classic.rs`) with the
  production `impl Env for SeccompData` only it uses. Delete; keep the
  interpreter as a test oracle in the tests module.
- **seccomp: raw errno literal** (C2). `seccomp/check.rs` encodes ENOSYS
  as the literal -38 in the SECCOMP_RET_USER_NOTIF verdict
  (`Verdict::Ret`) and in `trace`. Derive both from
  `KernelError::NotImplemented`.
- **module: ELF `read_struct` is safe and generic over any `Copy` type**
  (C2). `read_struct<T: Copy>` (`module/elf.rs`) does `read_unaligned`
  with only a length check; `doc/UNSAFE.md` bounds byte views by the Pod
  traits. Bound it by `FromBytes` or use the `util/pod.rs` reader.
- **module, bpf, util: comments describe other code** (C2). `BpfHashMap`
  (doc says BTreeMap; it is a chained `Htab`); `module/fs_dio.rs` (a
  nonexistent `VfatAio`); `module::current_loading_module`; stray
  section numbers in `module/drv_exports/`; `util/textbuf.rs`,
  `util/kalloc.rs`. Rewrite to current behaviour.
- **ns, cgroup, ipc: comments describe other code** (C2). `ns/user.rs`
  (`from_kuid`/`from_kgid`, `UidGidExtent.lower_first`, capabilities,
  its lock field); the `cgroup/mod.rs` header (leaf-only tasks, a
  working freezer) and `Cgroup.tasks`; `ipc/mod.rs` (Mutex/RwLock for
  the spinlock `KernIpcPerm.lock`); `sys_unshare` (promises EINVAL) and
  a "Future namespaces" note in `ns/mod.rs`; `ns/uts.rs`. Rewrite.
- **tree-wide: `cfg(target_arch)` outside `arch/mod.rs`** (C2).
  `PENDING_LOOPS` in `sync/qspinlock.rs` is chosen by
  `#[cfg(target_arch)]` (Linux _Q_PENDING_LOOPS is per arch), and
  `hw/mod.rs` gates `hw::serial` on x86-64. Export `PENDING_LOOPS`
  through `arch::qspin`; the `hw/mod.rs` gate goes when the 8250 driver
  moves under `arch/x86_64/`.
- **tree-wide: host tests ignored on aarch64** (C2). Host unit tests
  carry `cfg_attr(target_arch = "aarch64", ignore)` across `kernel/`
  (fs, cgroupfs, io_uring, `task/fork.rs`) with a stale reason:
  `current_cred` is said to read a per-CPU register, but aarch64
  `try_current_cpu` returns `None` under `cfg!(test)`. Find the real
  trap under `make test-arm` and remove the attributes.
- **tree-wide: `allow` with no reason where STYLE requires `expect`**
  (C2). `#[allow(clippy::too_many_arguments)]` across `net/tcp`,
  `net/netlink/rtnetlink`, `net/inet/fib.rs`, `net/inet6/ipv6.rs`,
  `net/core/fib_rules.rs`, `fs/namei/rcu.rs`, `gfx` and
  `mm/reclaim/vmscan.rs`; `allow(clippy::mut_from_ref)` on
  `AnonVma::chain_mut`; `#[allow(dead_code)]` on `has_user_console` and
  `earlyprintk_vga` (`cmdline.rs`). Replace the long argument lists with
  parameter structs; elsewhere `expect` with a reason.
- **tree-wide: trait methods nothing calls** (C2).
  `NetDeviceOps::mac_address`, `CharDevice::name`, `Consw::name`,
  `Consw::con_clear` and `MqOps::into_any` sit under
  `expect(dead_code)`; `TtyDriver::carrier_raised` has test callers
  only. They keep `ModNetDevOps.mac`, `ModCharDev.name` and
  `EVDEV_NAMES` alive. Delete methods, impls and backing fields, or give
  `CharDevice::name` a consumer (/proc/devices).
- **tree-wide: `doc/LOCKING.md` names missing symbols** (C2). The
  timekeeper section shows `seq: AtomicU32` with
  `write_begin`/`write_end` (code: `SeqCount`) and omits `inject_offset`
  and `ntp_update`. Absent: `read_interruptible`, `write_interruptible`,
  `lock_nested`, `write_nested`, `zap_group`, `set_action`,
  `init_task_signal`, `net::sock_lock::SockLock`, `Page::slab_rcu_head`.
  `doc/UNSAFE.md` lists flat `mm/*.rs` paths.
- **tree-wide: `doc/LOCKING.md` gives wrong lock types** (C2). Spin
  locks are written `Mutex<..>` or "spin `Mutex`" where the code type is
  `sync::Spinlock` (`Tty.termios`, `Tty.ctrl`, `Tty.flow`, `CTTY_LOCK`,
  `UartPort.cfg`, `HctxRun.hold`); `Sock.errq` is an `SkbQueue` there;
  `Tctx.deferred` has no row; the printk section narrates history and
  shows a one-argument `snapshot_and_advance`. Correct them.
- **tree-wide: pub items used only in their own file** (C2). The crate
  is a binary, so no lint flags a `pub` or `pub(crate)` item whose only
  users are in its file (`syslog_read`, `LogBuf` in `kmsg.rs`;
  `UnpublishedTask` in `task/fork.rs`; `pci_write8`, `assign_bar` in
  `hw/pci/mod.rs`); the real surface of each module is hidden. Narrow
  visibility per subsystem with its cleanup, largest files first.
- **tree-wide: provisional and history comments** (C2). "for now"/TODO
  markers, review-finding and commit references, and sentences that
  narrate earlier states, beyond the per-subsystem lists above; STYLE
  wants current behaviour only. Rewrite as files are touched.

### C3 shared helpers

- **mm: page size is redefined per file** (C3). arch exports
  `PAGE_SIZE`, yet `kernel/mm` redefines it (`PAGE`, `PAGE_BYTES`,
  `FRAME_SIZE`, `PAGE_SIZE_U64`), repeats `PAGE_SHIFT`, and writes
  literal sizes and private rounding helpers. Export one
  `PAGE_SIZE`/`PAGE_SHIFT`/`PAGE_MASK` from mm with `Pfn`/`PhysAddr`
  conversions (Linux PFN_PHYS, PHYS_PFN) and align helpers.
- **time: no irq_work; `scheduler_tick` polls other subsystems' flags**
  (C3). `scheduler_tick` (`task/sched/core.rs`) calls `kmsg::tick`,
  `console::tick` and `fbcon::tick`, which poll pending flags on every
  CPU. Linux queues an irq_work (wake_up_klogd) and splits
  update_process_times from sched_tick. Add a per-CPU irq_work list
  (`doc/LOCKING.md`), convert the flags, add `update_process_times`.
- **util: ELF definitions are split across util, module and arch** (C3).
  `ELF_MAGIC` and the `EM_*` machine ids are defined in `util/elf.rs`,
  `module/elf.rs` and `arch/*/module.rs`; `module/elf.rs` has its own
  Elf64 structs; `util/elf.rs` has private byte readers beside
  `util/bytes.rs` and is the exec loader, used by `task/exec.rs` alone.
  One shared ELF uapi file; the loader moves beside `task/exec.rs`.
- **tree-wide: no shared hash helpers** (C3). Golden-ratio multiply is
  open-coded in `net/inet/ifaddr.rs`, `net/inet/raw.rs`,
  `net/inet/route.rs`, `net/tcp/metrics.rs`, `fs/icache.rs`,
  `fs/dentry.rs`, `sync/waitqueue.rs` and lockdep; FNV-1a in
  `base/core.rs`, kernfs and `bpf/map.rs`; fmix32 in `bpf/map.rs` and
  `net/inet/fib.rs`. Add `util/hash.rs` (Linux hash_32).
- **tree-wide: no util bitmap** (C3). Word-array bit scans are private
  to `task/fdbits.rs` (`next_zero`, `next_set`, `last_set`),
  `arch/aarch64/asid.rs` (`find_zero`), `mm/pgtable/ioremap.rs`
  (`find_free_range`), `util/ida.rs` and `util/cpumask.rs`; a generic
  `Bitmap<WORDS>` lives in `input/mod.rs`. Add `util/bitmap.rs` (Linux
  lib/find_bit.c) holding the input type; convert the others.
- **tree-wide: ID allocators** (C3). PidMap, fdbits, IPC ids and
  wrapping counters (bpf map ids, mqueue ids) move onto `util/ida.rs` or
  an IDR. `PidMap::alloc` probes one number per atomic `fetch_or` (Linux
  idr_alloc_cyclic). `util/ida.rs` is one contiguous bitmap (Linux: an
  xarray of chunks), so a large one (`UNNAMED_DEV_IDA`) copies itself
  under its lock as it grows and needs a large GFP_ATOMIC block.
- **tree-wide: rings are reimplemented beside `util/kfifo.rs`** (C3).
  `Kfifo` holds bytes only, for `tty/serial_core.rs` alone;
  `PendingRing` (`tty/vt/console.rs`), `FeedbackRing`
  (`input/uinput.rs`) and `VtEventRing` (`tty/vt/switch.rs`) are
  hand-rolled. Make `Kfifo` generic over `T: Copy`, as Linux kfifo, and
  replace them; `ClientRing` (`input/evdev.rs`) mirrors Linux and stays.
- **tree-wide: increment-unless-zero loop is written per refcount**
  (C3). `FileRef::inc_not_zero` (`fs/file.rs`), `get_unless_zero`
  (`fs/inode.rs`) and `mmget_not_zero` (`mm/mod.rs`) are the same
  `compare_exchange_weak` loop; none checks overflow. Linux:
  refcount_inc_not_zero. Add `util/refcount.rs` (`inc_not_zero`,
  `dec_and_test`, overflow debug-asserted).
- **tree-wide: NUL-terminated buffer helpers are written per file**
  (C3). `copy_cstr` (`net/ethtool/ioctl.rs`), `copy_str` (`ns/uts.rs`),
  `copy_str_out` (`module/drv_exports/mod.rs`), `cstr_from_array`
  (`module/mod.rs`), `cstr_at` (`module/elf.rs`), `cstr_from_buf`
  (`input/uinput.rs`), `cstr` (`arch/x86_64/multiboot2.rs`); others
  open-code the scan. Add `util/string.rs` (Linux strscpy_pad, strnlen).
- **tree-wide: user-written numbers are parsed with `str::parse`** (C3).
  `util/kstrtox.rs` implements kstrto*, but `cgroup/cgroupfs.rs`,
  `cgroup/cpu.rs`, `cgroup/io.rs`, autofs,
  `fs/filesystems/proc/opts.rs`, `ns/user.rs` and `base/bus.rs` use
  `str::parse`, which differs on prefixes and signs; `kstrtobool` lives
  in `fs/filesystems/debugfs.rs`. Use the call Linux uses at each site.
- **tree-wide: monotonic millisecond getters are copied** (C3).
  `time::current_ticks` returns milliseconds and `net::now_ms` is the
  same value; `net/inet6/icmpv6.rs` and `net/inet6/ndisc.rs` open-code
  it; `net/core/frag.rs` mixes `now_ms` with the scheduler's
  `get_ticks`; `task/rusage.rs` wraps `time::ns_to_clock_t`. Keep one
  `time::monotonic_ms`; delete the copies.
- **tree-wide: wall-clock getters are copied** (C3). `current_time` is
  private to `fs/perm.rs`, `fs/filesystems/proc/mod.rs` and
  `fs/filesystems/ramfs/mod.rs`, while much of `fs/` spells
  `TIMEKEEPER.current_time()` (Linux current_time(inode));
  `current_time_secs` is copied into `ipc/{msg,sem,shm,util}.rs` (Linux
  ktime_get_real_seconds). Add `fs::inode::current_time` and
  `time::realtime_secs`; delete the copies.
- **tree-wide: uapi constants are defined per file** (C3). Redefined in
  differing integer types: `AF_*`, `IPPROTO_*`, `ETH_P_IP`,
  `MSG_DONTWAIT` and rtnetlink attribute ids in `net/` and
  `io/io_uring/ops.rs`; `PATH_MAX`, `RENAME_*`, `XATTR_*`, `MS_*`,
  `S_IF*` in `fs/`; `CLOCK_*`, wait flags, `FD_CLOEXEC` in `time/`,
  `task/`, `io/pipe.rs`. One typed definition each, in the owning
  subsystem's uapi file; delete the copies and the casts between them.
- **tree-wide: unused uapi constants kept by lint expectations** (C2).
  Each unused Linux uapi constant carries `#[expect(dead_code, reason =
  "Linux uapi constant")]` (worst: `tty/termios.rs`, `io/fanotify.rs`,
  `gfx/ioctl.rs`, `keys/`). Delete every constant nothing references,
  with its expectation.
- **tree-wide: duplicate CPU-count and in-interrupt primitives** (C3).
  `cpu::nr_cpu_ids` (CPUs up) and `cpu::nr_possible` (CPUs with an area)
  both claim Linux nr_cpu_ids; the arch percpu files alias `NR_CPUS` as
  `MAX_CPUS`; many sites test `CurrentArch::interrupt_depth()` where
  `sync::in_interrupt` exists; `mm/alloc/pgdat.rs` copies it. Merge the
  counts; delete aliases and copy.
- **tree-wide: generated-text files use several buffer types** (C3).
  Single-shot /proc files register `fn(&mut SeqBuf)` or a
  `Vec`-returning fn (`SingleVecShow`); generators build into `SeqBuf`,
  `TextBuf`, `String` or `Vec`; `Line` and `Line6` (`net/tcp/info.rs`)
  duplicate the setwidth and pad of `SeqBuf` (Linux seq_setwidth,
  seq_pad). One `&mut SeqBuf` callback shape; delete the `Vec` form,
  `Line` and `Line6`; fold `TextBuf` onto `SeqBuf`.

### C4 consolidation within one subsystem

- **net: UDP bind-conflict rules copy `net/inet/port.rs`** (C4).
  `net/udp/table.rs` redefines `UdpBindInfo`, `bind_conflict` and the
  overlap helpers that `port::conflict` provides behind its `tcp` switch
  (Linux inet_rcv_saddr_equal); `PROT_SOCK` is defined in
  `net/inet/af_inet.rs` and `net/udp/mod.rs`. Use `port::BindInfo` and
  `port::conflict` from UDP; delete the copies.
- **net: IPv6 multicast loopback lives in UDP's send path** (C4).
  `UdpSock::send_out6` copies each datagram to `udp6_rcv` for
  IPV6_MULTICAST_LOOP, delivering inside the send (under `UdpSock.op`
  for a corked one); `ip6_output` has no loop, so raw6 and ping6
  senders get none. Linux loops back in ip6_finish_output2
  (ip6_dev_loopback_xmit) for every protocol. Move the loop into
  `ip6_output`; delete the UDP copy.
- **net: ICMPv6 has a private rate limiter** (C4). `Icmpv6Rate`
  (`net/inet6/icmpv6.rs`) has a hard-coded rate, a non-atomic update
  that concurrent CPUs can both pass, and ignores the icmp sysctls and
  per-peer limits of IPv4 (`icmp::Global`; `net/inet/peer.rs`, keyed by
  `Ipv4Addr`). Linux: icmpv6_global_allow, icmpv6_xrlim_allow. Key
  `peer.rs` by `IpAddr`, call the shared limiters, delete `Icmpv6Rate`.
- **net: `icmpv6_send` makes each caller heap-copy the offending
  packet** (C4). It takes `orig_pkt: &[u8]`, so `ip6_forward`,
  `send_param_prob`, `ip6_link_failure`, `ip6_expire` and `udp6_rcv_in`
  copy the whole skb into a `Vec` though only a prefix is quoted. IPv4's
  `icmp_send` and Linux icmp6_send take the skb. Do the same; add a
  `port_unreach6` helper.
- **net: IPv6 bind validation is copied into each protocol** (C4). IPv4
  shares `af_inet::bind_check`; the IPv6 scope-id, device,
  `ipv6_chk_addr` and privileged-port checks are written out in the
  `bind6` of TCP and UDP, `RawSock::bind` and `PingSock::bind`, and TCP
  repeats its bind commit per family. Add `af_inet6::bind_check` (Linux
  __inet6_bind) and one TCP bind commit.
- **net: TCP and UDP each implement proto memory accounting** (C4).
  `net/tcp/mem.rs` and `net/udp/mem.rs` define the same counter, per-CPU
  forward-allocation cache, limits and sysctl handlers; `udp/mem.rs`
  reaches into `tcp::mem::rsv` for net.core.mem_pcpu_rsv. Linux: struct
  proto with sk_memory_allocated_add/sub. One `ProtoMem` type
  instantiated per protocol; the reserve knob moves to net core.
- **net: IPv6 fragment ident keeps IPv4's bucket generator** (C4).
  `ipv6_select_ident` (`net/inet6/frag.rs`) keeps the `IP6_IDENTS` and
  `IP6_TSTAMPS` tables and a variant of `idents_reserve`; Linux
  __ipv6_select_ident is one non-zero random draw, which the doc cites
  wrongly. Replace the body, delete the tables, fix the doc.
- **net: `ip6_output` copies the payload to fragment** (C4).
  `ip6_output` (`net/inet6/ipv6.rs`) copies the whole payload into a
  `Vec` before `fragment_ipv6`; IPv4's fragment and Linux ip6_fragment
  take the skb. Make `fragment_ipv6` take the skb.
- **net: AF_UNIX keeps a parallel sk_wmem_alloc** (C4). `UnixSock.wmem`,
  `Wmem`, `UnixSock::wmem_wait` and `writable` (`net/unix/mod.rs`)
  re-implement `Sock.wmem_alloc`, `Charge`, `Sock::wmem_wait` and
  `Sock::writable` (`net/wmem.rs`), and the copies differ. Linux:
  sock_alloc_send_pskb, sock_wfree. Charge unix skbs through `Charge`;
  delete the copy.
- **net: `sock_setsockopt` open-codes the filter slot swap** (C4).
  SO_ATTACH_FILTER, SO_ATTACH_BPF and SO_DETACH_FILTER each repeat lock,
  EPERM if locked, replace, after a redundant unlocked `filter_locked`
  check. Add `Sock::set_filter`; move `sock_setsockopt`,
  `sock_getsockopt` and the SO_* constants from `net/socket.rs` to
  `net/sock.rs` (Linux net/core/sock.c).
- **net: netns create and ifindex allocation repeat themselves** (C4).
  `NetNamespace::create` copies `tcp_rmem`/`tcp_wmem` from init_net
  inline, then `NetSysctl::inherit` copies them again; the
  next-free-ifindex search is in both `register_device_inner` and
  `alloc_ifindex_prefer` (Linux dev_index_reserve). Drop the loop; use
  the one allocator.
- **net: netlink builder `attr::Msg` allocates infallibly** (C4).
  `attr::Msg` (`net/netlink/attr.rs`) grows a `Vec` with no failure path
  beside `NlBuf` with `nlmsg_new` (preallocated, EMSGSIZE). Its users:
  `net/ethtool/netlink.rs`, the RTM_NEWLINK fill in `rtnetlink/link.rs`,
  `fill_rt` in `rtnetlink/route.rs`. Convert them; delete `Msg`.
- **net: `NetDevice::tso_max` is keyed on the driver kind string** (C4).
  It tests `ARPHRD_LOOPBACK` or `link_kind == Some("veth")`
  (`net/device.rs`); Linux drivers set tso_max_size themselves
  (netif_set_tso_max_size). Store the limits in `NetDevice`; loopback
  and veth set theirs at setup.
- **net: neighbour tables share one global `TBL_LOCK`** (C4). ARP and ND
  share `TBL_LOCK` (`net/core/neigh.rs`; Linux tbl->lock per table) with
  no justification; `neigh.rs` docs and the order diagrams of
  `doc/LOCKING.md` say `NeighTable.lock`; the doc of `TblLocked` is
  garbled. Unify the name; then move the lock into `NeighTable` or
  justify the global, `doc/LOCKING.md` in the same commit.
- **net: init_net is a `LazyLock` and the notifier path forges an
  `RtnlGuard`** (C4). `INIT_NET_NS` (`net/netns.rs`) may first
  initialise under RTNL, so `notify_register_unpublished`
  (`net/rtnl.rs`) builds `RtnlGuard(None)` as proof. Linux creates
  init_net at a fixed boot step (net_ns_init). Create it in a boot step
  under a real RTNL hold; delete the forged guard.
- **net: hand-copied twins in neigh, rtnetlink and `ProtoOps`** (C4).
  `forced_gc`, `periodic_work` and `flush_entries` (`net/core/neigh.rs`)
  each collect notes under the lock and notify after; rtnetlink
  `lookup_doit`/`lookup_dumpit` are twins followed by `.expect`;
  `ProtoOps` pairs `set_peek_off` with `has_set_peek_off` and
  `getsockopt` with `getsockopt_in`. One helper or method each.
- **net: device naming is split and `create_veth` has its own
  allocator** (C4). `resolve_new_name` (`net/netlink/rtnetlink/link.rs`)
  rebuilds Linux dev_prep_valid_name from `dev_alloc_name` and
  `dev_valid_name`; `create_veth` adds another `%d` search because it
  names both ends before either registers (Linux veth_newlink registers
  the peer first). One `dev_get_valid_name`; register the peer first.
- **fs: ramfs rename is written per directory case** (C4).
  `RamfsInodeOps::rename_entries` handles the same-directory case and
  `do_cross_dir_rename` repeats the noreplace, exchange, type and
  emptiness checks; Linux simple_rename and simple_rename_exchange do
  not branch on it. One path taking both directory locks in order.
- **fs: chardev I/O looks up the registry on every call** (C4).
  `CharDevFileOps::dev` (`fs/file.rs`) calls `get_chardev` per call;
  `CharDevice::fops` and `prepare_file` are other routes; `filp_open`
  and `dentry_open_chrdev` (`fs/open.rs`) duplicate the open sequence
  and only the former calls `prepare_file`. Bind f_op once at open
  (Linux chrdev_open).
- **fs: `File` has parallel construction APIs** (C4).
  `File::new`/`new_anon` followed by `alloc`, and the in-place
  `File::try_alloc_with`/`try_alloc`, each spell the full field list.
  Keep the in-place constructor (Linux alloc_empty_file), convert the
  callers, delete `File::new` and `File::alloc`.
- **fs: `proc::seq` aliases `fs::seq_file`** (C4).
  `fs/filesystems/proc/mod.rs` re-exports `crate::fs::seq_file` as
  `seq`, so the same types are reached by both paths (`net/proc.rs`,
  `net/inet6/proc.rs` use the alias). Rewrite the uses; delete the
  alias.
- **fs: procfs entries are registered centrally** (C4). `proc::init`
  names the generators of other subsystems (vmstat, slab, swaps,
  partitions, irq, console, modules, ipc shm, loadavg, filesystems) and
  discards each result with `let _`. Linux subsystems register their own
  (proc_create_single_data). Let each init register, and report failure.
- **fs: ops-trait boilerplate for want of defaults** (C4).
  `InodeOps::lookup` has no default; procfs impls each forward `setattr`
  to `proc_setattr`; directory `FileOps` impls each write a `read_iter`
  returning EISDIR (Linux generic_read_dir); every `FileOps` impl writes
  `as_any` for a few downcasts. Add the defaults and a generic directory
  `read_iter`; make `Any` a supertrait of `FileOps`.
- **fs: dentry-only `lookup_path*` API beside `Path` lookups** (C4).
  `lookup_path`, `lookup_path_flags` and `lookup_path_at`
  (`fs/namei/mod.rs`) return a `DentryRef` without its mount; users:
  `lookup_bdev`, xattr get and list, `io/fanotify.rs`, `main.rs`,
  swapfile, `net/unix/mod.rs`, selftest. Convert them to the `Path`
  lookups (Linux kern_path, user_path_at); delete the old entry points.
- **fs: hand-rolled mount-option parsers beside `fs_parse`** (C4).
  `fs_parse` serves debugfs, devpts and tracefs only; procfs
  (`opts::parse`), ramfs (`root_mode`, `parse_octal`), autofs
  (`parse_autofs_opts`) and tmpfs parse by hand. Move procfs, ramfs and
  autofs onto `fs_parse` specs (Linux proc_fs_parameters,
  autofs_param_specs); tmpfs keeps its splitter.
- **fs: tracefs and debugfs duplicate their superblock plumbing** (C4).
  `fs/filesystems/tracefs.rs` and `fs/filesystems/debugfs.rs` carry
  identical `FsInfo`, option struct, `OPT_SPECS`, `parse_opts`, remount,
  `fill_super` and `kill_sb`; many filesystems hand-write the same
  `StatFs`. Add libfs helpers: a uid/gid/mode options type and
  `simple_statfs(magic)` (Linux simple_statfs).
- **fs: autofs keeps a private errno table** (C4).
  `errno_to_kernel_error` (`fs/filesystems/autofs/mod.rs`) maps the
  daemon's status through its own short table, anything else to ENOENT;
  Linux autofs_wait returns the status unchanged. Use
  `KernelError::from_errno` with an ENOENT fallback.
- **fs: paired copies in `fs/open.rs`** (C4). `console_on_rootfs` and
  `attach_dev_null` both open a /dev node and install it on the stdio
  fds; `sys_close` and `close_deferred` repeat the take-from-table and
  `filp_close` sequence (Linux close_fd, close_fd_get_file). One helper
  per pair.
- **mm: file `i_mmap` reuses `AnonVma`** (C4). `AddressSpace.i_mmap`
  (`mm/cache/filemap.rs`) is an `AnonVma` with `Avc.is_file` switching
  offset semantics, so every `AddressSpace::new` allocates an
  `Arc<AnonVmaRoot>` infallibly just to hold the rwsem. Linux embeds
  i_mmap and i_mmap_rwsem. Factor a generic rmap chain with the lock
  inline for files.
- **mm: several bitmap VA allocators, lazy purge duplicated** (C4).
  `ioremap::Alloc`, `vmalloc::Map` and `vmstack::Slots` are separate
  range allocators over kernel VA; vmalloc and vmstack each implement
  the lazy purge with their own `FLUSH` mutex and an identical `unmap`.
  Linux has one vmap-area allocator (alloc_vmap_area). Reuse
  `vmalloc::Map` with a granularity parameter and one purge helper.
- **mm: memcontrol charge slow path repeats itself** (C4).
  `try_charge_current_inner` (`mm/memcontrol.rs`) stamps the page tag
  with the same block at every success exit and repeats its retry in the
  Killed and InProgress arms; `oom_synchronize` repeats the
  `out_of_memory` match; `try_charge_hierarchy` only forwards. Add a
  stamp helper and a retry helper; inline the wrapper.
- **mm: small duplicated helpers** (C4). `fault::Area` recomputes
  `Vma::is_thp_eligible` and `index_of`; `pagefault_out_of_memory`
  repeats its kill block; `Vma::with_flags` equals `add_flags_unlinked`;
  `MAX_RECLAIM_RETRIES` is defined in pgdat and vmscan; `SIZES`
  duplicates `kmalloc_caches!`; `lru_add_file` aliases `lru_add`;
  `filemap::put_page` and `memory::put_page` differ. Keep one of each.
- **mm: kernel stacks have no per-CPU cache** (C4). Every
  `vmstack::alloc` and free takes the global `SLOTS` spinlock and maps
  or unmaps the stack; the module doc does not justify the global. Linux
  keeps cached_stacks per CPU (alloc_thread_stack_node). Performance
  only: add a small per-CPU cache of mapped stacks, with
  `doc/LOCKING.md`, or document why the global is acceptable.
- **mm: host-test seams come in different styles** (C4). vmscan
  abstracts the kernel behind `ReclaimOps`; `mm/memcontrol.rs`,
  `mm/reclaim/oom_kill.rs`, `mm/alloc/pgdat.rs` and
  `mm/alloc/page_alloc.rs` stub whole functions under `cfg(test)`, so
  host tests never run `try_charge_current`, `oom_synchronize` or
  `out_of_memory`. Inject the environment as vmscan does.
- **task: TASKLIST is read-locked to reach lock-free `Task` fields**
  (C4). `nproc_exec_check`, `kill_all`, `exec_replace_image`,
  `exit_current`, the `lookup_task_*` getters, `attach_refused` and
  `get_task_times` take the global lock, then read atomic or fixed
  fields. Read from `&Task`, with `Task::pid_alive` for liveness
  (`last_pid` needs an RCU guard); update `doc/LOCKING.md`.
- **task: several accessors for task->signal, under the name
  `cpu_group`** (C4). The `SignalStruct` of a thread group is reached
  through `Task::cpu_group`, the cloning pass-through
  `get_task_signal_struct` (`signal/group.rs`) and `TaskView::signal`.
  Rename to `Task::signal`/`set_signal` (Linux task_struct.signal);
  delete the pass-through.
- **time: `monotonic_ns` round-trips through `Timespec` and i128** (C4).
  `TimeKeeper::read` (`time/mod.rs`) divides an i128 nanosecond value
  into a `Timespec` and `monotonic_ns`/`realtime_ns` multiply it back on
  every switch, tick and wakeup; `read` and `update` take a `read_tsc`
  parameter the config already stores. Add `TimeKeeper::read_ns` as the
  core path (Linux ktime_get); drop the parameter.
- **time: timer callback context is an integer cast to a pointer** (C4).
  `TimerList::data` and `HrTimer::data` are `AtomicUsize`; callbacks in
  `time/`, `task/sched/core.rs`, `io/io_uring/timeout.rs` and
  `module/drv_exports/sync.rs` cast it back to a reference, which
  `doc/UNSAFE.md` restricts to mapping chokepoints. Store a typed owner
  pointer, or embed the timer (Linux timer_container_of).
- **time: clock ids and nanosecond constants are spelled by hand** (C4).
  `sys_timerfd_create` and `sys_timer_create` each match raw clock ids
  instead of `PosixClock::decode` plus an allowed set; task and time
  code writes the nanoseconds-per-second literal though `NSEC_PER_SEC`
  exists in `time/uapi.rs`. Use both.
- **task: redundant per-CPU scheduler accessors** (C4).
  `task/sched/core.rs`: `get_percpu_sched(cpu)` is
  `PERCPU_SCHEDS.get(cpu)` and both are used; `cpu_sched`,
  `current_percpu_sched` and `this_sched` overlap; `sleep_until_ns` is a
  thin wrapper; `KERNEL_STACK_SIZE` aliases `vmstack::THREAD_SIZE`. Keep
  one by-cpu and one this-cpu accessor (Linux cpu_rq, this_rq).
- **task: workqueue flush names are inverted versus Linux** (C4).
  `flush_workqueue` (`task/workqueue.rs`) runs pending work in the
  caller's context, for the file's own use; `flush_workqueue_sync` is
  Linux's flush_workqueue. `WQ_MEM_RECLAIM` and `WQ_UNBOUND` are passed
  but only `WQ_HIGHPRI` is read. Rename to a private `drain` and
  `flush_workqueue`; drop or implement the unread flags.
- **arch: AP bring-up tail is duplicated per arch** (C4).
  `arch/x86_64/smp.rs` and `arch/aarch64/smp.rs` repeat the same
  arch-neutral sequence: the `AP_READY` handshake, the
  `SCHEDULING_ENABLED` gate, `enable_ap_scheduling`, `ap_idle_loop`.
  Linux: bringup_cpu, secondary_start_kernel. Add `smp::secondary_start`
  and `smp::wait_online` in `smp.rs`.
- **arch: boot traits are x86-shaped** (C4). `main.rs` passes
  `LocalTimerOps::TIMER_VECTOR` back to its arch, ioremaps an
  interrupt-controller window aarch64 ignores, and builds a
  `TimekeeperOps::ClockSource` only to read a frequency;
  `ExceptionOps::init_exceptions` is empty on x86. Collapse to arch
  `irq_init`, `timer_init`, `clock_freq` (Linux init_IRQ, time_init).
- **arch: no single irq_enter/irq_exit** (C4). x86 raises interrupt
  depth per handler through `in_irq` and again in `handle_lapic_timer`;
  arm64 once in `irq_body`. `lockdep::irq_enter` is called from
  `in_irq`, `irq::Line::run`, arm64 `handle_sgi`, `hrtimer::interrupt`
  and `smp::poll`. Add generic `irq_enter`/`irq_exit` in `irq.rs` (Linux
  irq_enter_rcu), called once from `idt_dispatch` and `irq_body`.
- **arch: late BSP per-CPU setup forces checks on every preempt path**
  (C4). The control block of the boot CPU is installed from `smp::init`,
  after interrupts and printk work, so x86 loads the `PERCPU_UP` flag on
  every preempt and depth change and handlers branch on
  `try_current_cpu`/`try_this_id`. Install the block in arch early init
  before interrupts are enabled; drop `PERCPU_UP` and the fallbacks.
- **arch: x86 AP boot stack bypasses vmstack** (C4). `allocate_ap_stack`
  (`arch/x86_64/smp.rs`) takes a fixed-size frame block through the
  direct map, with no guard page and its own `AP_STACK_SIZE`; arm64 uses
  `vmstack::alloc`, which stack-overflow detection relies on. Use
  `vmstack::alloc` (the trampoline page table must map the vmalloc range
  first).
- **arch: thread registers are generic `Task` fields** (C4). `Task::tls`
  and `Task::gsbase` (`task/mod.rs`) sit beside `arch::ThreadStruct`;
  generic switch, fork and exec code handles the GS base through
  `read_user_gsbase`/`write_user_gsbase`, no-ops on arm64. Linux keeps
  both in thread_struct. Move them into each `ThreadStruct`, handled by
  arch `thread_switch`, `dup_thread` and `flush_thread`.
- **arch: boot-once values are `Relaxed` atomics** (C4). `X2APIC`,
  `LAPIC_TICKS_PER_MS` (`arch/x86_64/lapic.rs`), `TIMER_FREQ`,
  `TICKS_PER_MS` (`arch/aarch64/timer.rs`) and `DTB_PHYS`
  (`arch/aarch64/dtb.rs`) are written during single-threaded boot and
  read-only after; `TODO.md` lists the set. Introduce one write-once
  cell (`spin::Once` or a small `BootOnce<T>`) and convert the list.
- **hw: `DmaOps` is a speculative trait with a single implementor**
  (C4). `DIRECT_DMA_OPS` (`hw/dma.rs`) is installed through the global
  `DMA_OPS` by `dma_init` for an IOMMU backend that does not exist;
  `DmaConfig` holds masks that are always equal. Linux:
  kernel/dma/direct.c. Make the direct mapping functions the API, taking
  a mask; delete the trait, the global, `dma_init` and `DmaConfig`.
- **base: device model carries static and dynamic twins of each
  callback** (C4). `DeviceInfo` and `Device` (`base/core.rs`) hold
  `devnode`/`devnode_dyn`, `devtype`/`devtype_owned` and
  `attrs`/`attrs_dyn`; the static `devnode` is only ever `None`. Keep
  one field each; delete `devnode_fn`.
- **printk: console unregister and the kmsg panic-lock pattern are
  copied** (C4). `ConsoleReg::drop` (`console.rs`) re-implements
  `unregister_console`; `kmsg.rs` writes out `LOG.try_lock()` during a
  panic, `lock()` otherwise, in `next_seq`, `stats`,
  `read_console_record`, `log_text` and `push_record`. Call
  `unregister_console`; add one `log_lock` helper.
- **boot: boot parameters are handled several ways** (C4).
  `parse_cmdline` (`cmdline.rs`) is an if-chain of setters;
  `KERNEL_PARAMS` is a second list filtering what init receives;
  `trace.rs` and the module loader rescan `cmdline::saved`. The list
  lacks tp_printk, which init gets as an argument. One static table of
  name and handler (Linux __setup) for `parse_cmdline` and `init_args`.
- **io: pipe has separate `FileOps` per end and for FIFOs** (C4).
  `PipeReadFileOps`, `PipeWriteFileOps` and `FifoFileOps` (`io/pipe.rs`)
  each carry llseek, ioctl, poll, release, fasync, read and write, and
  the copies disagree. Linux has pipefifo_fops and pipeanon_fops,
  differing only in write. One pipe `FileOps` keyed on the f_mode of the
  file.
- **io: copied sequences inside io_uring** (C4). Poll disarm repeats in
  `issue_poll_add_with_tail`, `disarm_for_cancel` and
  `poll_complete_work`; `cancel_timeouts` and `cancel_tctx_timeouts`
  differ in predicate; `chain_inline` and `run_chain` duplicate the
  chain loop; the net issue paths share a scaffold. Extract
  `PollArm::disarm` (Linux io_poll_remove_entries); one helper each.
- **io: io_uring walks whole lists per CQE under the CQ lock** (C4).
  `flush_count_timeouts_locked` (`io/io_uring/timeout.rs`) rebuilds the
  whole timeout list on every non-timeout CQE, IRQs off; `IoRing.polls`
  is a vector with linear removal and a quadratic `cancel_tctx_polls`.
  Linux io_flush_timeouts stops at the first unreached entry of a sorted
  list; polls use a cancel hash. Do the same.
- **io: `io/kiocb.rs` is mostly pass-through wrappers** (C4).
  `check_rw_flags` and `resolve_flags` forward to `fs::iov` and
  `RwFlags`; `import_single`, `import_iovec` and `check_fmode` have no
  outside callers; `fmode_can_async_dio` and `fmode_can_iopoll` are
  test-only twins of `can_async_dio`/`can_iopoll`; `io/aio/kiocb.rs`
  shares the name. Call the fs helpers; test the real functions; rename.
- **io: ppoll and pselect6 open-code the temporary sigmask** (C4).
  `sys_ppoll` and `sys_pselect6` (`io/poll_sys.rs`) read the mask
  through `set_poll_sigmask` where epoll_pwait, io_getevents and
  io_uring_enter use `signal::set_user_sigmask`; `poll_finish_ts` and
  `poll_finish_tv` are one function per time type. Use
  `set_user_sigmask`; one generic write-back.
- **io: wakeup coalescing and per-task ring lists are built per user**
  (C4). aio (`PollIocb::schedule`) and io_uring
  (`PollArm::enqueue_work`) each implement the coalesced wakeup-to-work
  state machine; `Tctx` keeps separate weak-ring vectors (`polled`,
  `deferred`, `armed`) that prune differently (Linux: one tctx xarray).
  One state machine in `io/poll.rs`; one per-task ring list.
- **gfx: `GfxDriver` and `GfxError` are an extra layer over `DrmCore`**
  (C4). `GfxDriver` (`gfx/mod.rs`) has `DrmCore` as its only non-test
  implementor (drivers plug in through `ScanoutOps`); `GfxError`
  duplicates `KernelError` and loses information at conversions. Call
  `DrmCore` directly, reduce the trait to the test seam or delete it,
  use `KernelError`.
- **input: stack-avoidance debris** (C4). `input/mod.rs` has hand-rolled
  hex printers (`push_hex4_upper`, `push_hex_u64`, ..), functions pinned
  `inline(never)`, and `snapshot_caps` boxing a small struct to spare
  the stack, while the same paths call `format!`. Use `write!` with hex
  specifiers (Linux input_print_bitmap); fix a real stack limit where
  the depth comes from.
- **module: owner capture differs per registration call** (C4). Bus,
  class, driver, PCI-driver and filesystem registration find the owner
  through `current_loading_module` and the `LOADING` tid map, which
  answers only during module init; disk, chardev and tty registration
  take an explicit `HkModWeak`. Linux passes THIS_MODULE: pass the
  handle in every registration ABI call (update `doc/LOCKING.md`).
- **module: module filesystems have a registry beside the VFS one**
  (C4). `MOD_FS_LIST` (`module/fs_bridge.rs`) is scanned at mount and
  `ModuleSbData` pins the module again, though `find_filesystem`
  (`fs/superblock.rs`) finds the type and pins its owner through
  `FsTypeRef` (Linux get_fs_type). Hang the module's ops table off the
  registered type; delete `MOD_FS_LIST` and its `doc/LOCKING.md` entry.
- **module: loader duplicates privilege checks and busy-waits** (C4).
  CAP_SYS_MODULE and modules_disabled are checked in `module/syscall.rs`
  and again in `module/loader.rs`; module state is `u8` constants; a
  failed init spins on `yield_now` until the refcount drops;
  `proc_modules` returns empty on ENOMEM. Check once (Linux
  may_init_module), use an enum, wait on a waitqueue, propagate ENOMEM.
- **bpf: `BpfArrayMap` allocates a lock and a heap block per element**
  (C4). `BpfArrayMap.data` (`bpf/map.rs`) is
  `Vec<IrqSpinlock<Vec<u8>>>`, so overhead scales with max_entries
  whatever the value size. Linux array_map_alloc uses one flat value
  area. One contiguous buffer with plain element copies, or a small
  striped lock set; update `doc/LOCKING.md`.
- **bpf: fd lookup open-codes the fd-table walk** (C4).
  `get_bpf_map_from_fd` and `get_bpf_prog_info_from_fd` (`bpf/fd.rs`)
  lock the current fd table and call `get(fd)` by hand, the body of
  `fget` (`fs/io.rs`; Linux bpf_map_get uses fdget). Call `fget`.
- **ns: `NsProxy` carries a copy of the user namespace of the task**
  (C4). `NsProxy.user_ns` (`ns/mod.rs`) duplicates the one the
  credentials own; `switch_task_namespaces` updates both, and they can
  disagree if a path changes one alone. Linux struct nsproxy has none.
  Remove the field; pass the new user namespace explicitly and read it
  from the credentials.
- **ipc: helpers exist in cred and non-cred shapes** (C4). msg and sem
  use `stat_object_cred`, `obtain_for_set_or_rmid_cred` and
  `KernIpcPerm::new_with_cred`; shm the non-cred ones (`ipc/util.rs`).
  `IpcIds::update_perm` only forwards; `KernIpcPerm.deleted` is an
  atomic though lookups hold the perm lock. One shape taking the
  caller's credential; a plain `deleted` field.
- **seccomp: every filtered syscall takes the shared siglock** (C4).
  `secure_computing_in` (`seccomp/check.rs`) calls `lock_task_sighand`
  and clones the filter `Arc` per syscall, so all threads of a sandboxed
  process contend on one lock and refcount. Linux seccomp_run_filters
  reads current->seccomp.filter lock-free. Keep the filter pointer per
  task (written under siglock for TSYNC); `doc/LOCKING.md`.
- **sysctl: an entry is a product type with dummy handlers** (C4). `Ctl`
  (`sysctl.rs`) and `NetCtl` (`net/sysctl.rs`) carry numeric show/store
  plus `text: Option<Text>`: numeric entries write `text: None`, string
  entries supply fake numeric handlers (`no_ints`, `ro`). Linux:
  proc_dointvec_minmax, proc_dostring. Use an enum of `Ints` and `Text`
  handlers, with const constructors for the atomic-with-range case.
- **tree-wide: boot self-tests run under separate harnesses** (C4).
  `main.rs` runs `sync::waitqueue::run_locking_tests` (assert-panicking,
  its own banner, a test of mm's `PageGuard`) and then `selftest::start`
  (the KSELFTEST lines the gate reads); registered self-tests return
  differing shapes. Linux: lib/locking-selftest.c. Move the locking
  tests under the KSELFTEST harness; one signature for every self-test.
- **tree-wide: some init singletons are `spin::LazyLock`** (C4). Most
  globals are `spin::Once` set at a named boot phase in `main.rs`; the
  init namespaces (`INIT_NSPROXY`, `INIT_*_NS`), `CGROUP_ROOT`,
  `INIT_STRUCT_PID` and the key types are `LazyLock`, allocated on first
  dereference, outside the mirrored Linux init order and invisible to
  lockdep. Convert to `Once` set in the matching phase.
- **tree-wide: overlong functions** (C4). Led by `copy_process` and
  `publish` in `task/fork.rs`, `ip6_local_deliver` in
  `net/inet6/ipv6.rs`, `setsockopt` in `net/inet6/af_inet6.rs`,
  `compile_hdr` in `net/inet/options.rs`, `vt_console_ioctl` in
  `tty/vt/ioctl.rs`, `tty_ioctl` in `tty/ioctl.rs`,
  `issue_poll_add_with_tail` in `io/io_uring/poll.rs`,
  `autofs_dev_ioctl` in `fs/filesystems/autofs/mod.rs`. Split each.

### C5 layout

- **net: shared cmsg and error-queue helpers live in protocol modules**
  (C5). `udp::tx_cmsgs` (Linux ip_cmsg_send) and `udp::send_err` sit in
  `net/udp/mod.rs` though raw and ping call them; IPv6 error-queue
  building is `tcp::ip6_icmp_error` plus inline copies in `udp6_err` and
  `local_error6`. Move the helpers to `net/inet/af_inet.rs`; add
  `af_inet6::ipv6_icmp_error` and `ipv6_local_error`.
- **net: `net/tcp/cb.rs` mixes many topics** (C5). It holds `TcpCb`,
  config and segment types, the `Out`/`Link` transmit plumbing, the
  handshake state machine (`HandshakeState`), the out-of-order queue
  (`Ooo`), send/recv/close, window selection and memory scheduling,
  though `buf.rs`, `mem.rs` and `output.rs` exist. Split by topic, code
  unchanged: `handshake.rs`, `ofo.rs`.
- **net: the `net/core` split is partial** (C5). `net/core/` claims
  Linux net/core, yet `device.rs`, `rtnl.rs`, `netns.rs`, `skb.rs`,
  `sock.rs`, `wmem.rs`, `dgram.rs`, `gso.rs`, `csum.rs`, `sysctl.rs` and
  `devioctl.rs` sit at `net/` top level, and the device lifecycle of
  Linux dev.c is spread over several of them and `net/mod.rs`. Move the
  files into `core/`; gather the lifecycle in `core/dev.rs`.
- **net: IPv4 code lives in shared layers, IPv6 under `net/inet6/`**
  (C5). `net/proc.rs`, `net/devioctl.rs`, `net/sysctl.rs`, the addr,
  route, nexthop and netconf files of `net/netlink/rtnetlink/`, the
  `arp_event`/`ndisc_event` bodies in `net/rtnl.rs` and
  `netif_receive_skb` carry IPv4 code, against the no-single-family
  rule. Move the IPv4 handlers under `net/inet/` (Linux devinet.c);
  register per-family handlers and notifier subscribers.
- **net: misplaced types, drivers and near-empty directories** (C5).
  `net/skb.rs` defines the TCP-only `TcpSkbCb`, `SentLink` and `Sacks`;
  `net/ethtool/netlink/` and `net/skb/` hold one file each;
  `net/netns.rs` hosts the loopback driver; `net/vdev.rs` hosts
  `dev_valid_name` and the `eth_*` helpers. Move the cb types to
  `net/tcp/`, flatten both, loopback beside veth, the helpers into core.
- **fs: `fs/chardev.rs` mixes registry, mem devices and misc class**
  (C5). It holds the registry (Linux fs/char_dev.c), the mem devices
  (drivers/char/mem.c), the misc class and majors; `get_chardev`
  special-cases `tty::pty` because the registry holds no minor range.
  Keep the registry, add range registration (register_chrdev_region);
  move mem and misc devices to a char directory.
- **fs: `fs/mount/api.rs` and `mount_api.rs` split one topic** (C5).
  `fs/mount/api.rs` holds the `do_*` helpers of the new mount API,
  autofs mount open, test fixtures (`test_mnt`) and a mount test module;
  `fs/mount/mount_api.rs` its syscalls (`sys_fsopen`, `sys_move_mount`).
  Merge the helpers into the syscall file (Linux fs/namespace.c,
  fsopen.c); tests and fixtures to `mount/tests.rs`.
- **fs: fd helpers, rename locking and `open_exec` are misplaced** (C5).
  `fget`, `fd_install` and `get_unused_fd_flags` sit in `fs/io.rs`;
  `current_fd_table` and `get_nofile_limit` in `fs/syscall.rs`;
  `lock_rename` and `open_exec` in `fs/mod.rs`. Linux: fs/file.c,
  namei.c, exec.c. Move them to the fd table, namei and exec code; fold
  the one-file `fs/exportfs/` into `fs/fhandle.rs`.
- **fs: procfs and autofs files each merge several Linux files** (C5).
  `fs/filesystems/proc/mod.rs` mixes procfs core with the version,
  cpuinfo, meminfo, stat and ioports generators; `pid.rs` is Linux
  base.c, fd.c and namespaces.c; `fs/filesystems/autofs/mod.rs` holds
  waitq, root, expire, dev-ioctl and superblock code as a one-file
  directory. Split each along the Linux files.
- **mm: `mm/mod.rs` is a grab bag** (C5). The module root holds
  `memalloc_scope`, mmap hint checks, the `MM_CTLS` sysctl, `VmaMap`
  with its iterators and `VmaCursor`, `Mm`/`MmRef`/`MMLIST`, `dup_mm`
  and tests (Linux mm/vma.c, mmap.c, mm_types.h). Pure moves: `VmaMap`
  to `mm/vma/map.rs`; `Mm`, `MmRef` and `dup_mm` to `mm/mm_types.rs`.
- **mm: `mm/alloc/page.rs` mixes many concerns** (C5). It holds `Page`
  and `PageFlags`, the typed views, the page lock (`PageGuard`,
  `lock_page`), the `OwnedFrame`/`Folio`/`LockedFolio` handles,
  `clear_page`/`copy_page`, section and vmemmap init and a test harness.
  Split into `page.rs` (struct, flags, views), `folio.rs` (handles,
  lock) and `sparse.rs` (sections, vmemmap).
- **mm: `mm/vma/syscall.rs` bundles many syscall families** (C5). It
  implements mmap, munmap, brk, mlock*, mprotect, msync, mremap and
  mincore, while `mm/vma/mprotect.rs` and `mm/vma/mremap.rs` hold only
  the page-table halves. Linux has a file per family. Move each family
  beside its PTE code (`mprotect.rs`, `mremap.rs`, a new `mlock.rs`); a
  pure-move commit per family.
- **mm: `mm/cache/filemap.rs` fronts for shmem and truncate, holds
  reclaim glue** (C5). It re-exports functions of `mm/cache/shmem.rs`
  and `mm/cache/truncate.rs`, which outside callers reach as
  `filemap::*`, and hosts reclaim-only code (`classify_reclaim_folio`,
  `reclaim_writepage`, `remove_mapping`, `shrink_cache`). Drop the
  re-exports; move the reclaim helpers beside `KernelReclaimOps`.
- **mm: vm.swappiness is registered in `mm/alloc/frame_alloc.rs`** (C5).
  `VM_CTLS` (`mm/alloc/frame_alloc.rs`) registers vm/swappiness through
  pub `vmscan::swappiness`/`set_swappiness`, which exist for that table;
  other vm sysctls sit with their owners (`WB_CTLS`, `MEMFD_CTLS`,
  `MM_CTLS`). Move the entry into a vmscan-owned table; make the
  accessors private.
- **task: `task/mod.rs` is a grab bag beyond `Task`** (C5). It holds
  uapi modules (`clone_flags`, `wait_options`, `prctl_ops`, `dumpable`,
  `pf`, `tif`), the SCHED_* constants and policy helpers, `Fd`,
  `KthreadClass`, the cred cells (`TaskCred`, `CredGuard`), the
  RLIMIT_NPROC helpers and `cgroup_from_fd`. Move them to `sched/`,
  `prctl.rs`, `cred.rs`, `ucount.rs`, `fdtable.rs` and a `task/uapi.rs`.
- **task: `task/proc.rs`, `current.rs` and `fdbits.rs` are misnamed**
  (C5). `task/proc.rs` is the clone/wait/exit syscall file and holds
  `sys_sched_yield`; `task/current.rs` holds `get_all_pids` and
  `task_count`; `task/fdbits.rs` defines `FdTable`/`Fdt` and
  `task/fdtable.rs` `Files`. Linux: fork.c, exit.c, fs/file.c. Move into
  `fork.rs`, `exit.rs`, schedsys and `tasklist.rs`; merge the fd files.
- **task: `task/exec.rs` merges exec core, ELF loader and credential
  code** (C5). It holds Linux fs/exec.c logic, the binfmt_elf loader
  (`check_segments`, `load_elf_segments`, `apply_relocations`) and exec
  credentials (`exec_creds`, `mnt_may_suid`; Linux commoncap.c), with
  functions after the tests module. Split out `task/binfmt_elf.rs`;
  credentials to `cred.rs` or `cap.rs`.
- **signal: `signal/mod.rs` mixes types with fork, exec and sigaction
  code** (C5). After the signal types come the fork paths
  (`fork_signal`, `install_fork_signal`), `exec_signals` and
  `do_sigaction`, with `use` statements mid-file, a banner naming the
  wrong lock, and glob re-exports. Move the paths to `signal/fork.rs`,
  `signal/exec.rs` and `signal/syscall.rs`.
- **sync: `sync/waitqueue.rs` hosts the page wait table and signal
  checks** (C5). `PAGE_WAIT_TABLE` with `page_wait_queue` serves mm and
  fs only (Linux folio_wait_table in mm/filemap.c); `signal_pending`,
  `signal_pending_run_work` and `signal_pending_state` belong with
  `fatal_signal_pending` in `signal/send.rs` (Linux sched/signal.h).
  Move both out.
- **arch: single-arch device code is split between `hw/`, `dt/` and
  `arch/`** (C5). The x86 8250 UART is `hw/serial.rs`, with private
  `asm!` port access, while PL011 and vgacon sit under arch; ACPI is
  split between `hw/acpi/` and `arch/x86_64/acpi.rs`, device tree
  between a near-empty `dt/` and `arch/aarch64/dtb.rs`, each compiled
  dead on the other arch under a whole-module `expect(dead_code)`. Put
  each under its arch, splitting `arch/x86_64/` (past the spill size)
  into `apic/` and `acpi/`; state the rule in `DESIGN.md`.
- **hw: generic DMA, swiotlb and MMIO layers live in `hw/`** (C5).
  `hw/dma.rs`, `hw/swiotlb.rs` and `hw/mmio.rs` (`IoMem`, `IoRemap`) are
  generic infrastructure (Linux kernel/dma/, include/linux/io.h), where
  `hw/` is chip and device code; gfx and `cmdline.rs` reach into `hw`
  for them. Move dma and swiotlb under `mm/` and `mmio.rs` beside
  `mm/pgtable/ioremap.rs`; update the paths in `doc/UNSAFE.md`.
- **printk: the printk family is loose at top level** (C5). `printk.rs`,
  `console.rs` and `kmsg.rs` form one subsystem (Linux kernel/printk)
  beside a one-file `console/` directory; `selftest.rs` is the only
  parent file beside a submodule directory. Create
  `printk/{mod,console,kmsg}.rs` with the tests inside; make selftest
  `selftest/mod.rs`.
- **io: IOPOLL reaping sits in `io/io_uring/wait.rs`** (C5). `poll_add`,
  `poll_once` and `iopoll_check` (Linux io_do_iopoll in rw.c) live in
  `io/io_uring/wait.rs`. Move them beside `rw.rs` or into an
  `iopoll.rs`.
- **tty: tty core imports generic constants from serial_core** (C5).
  `tty/core.rs` and `tty/driver.rs` take `WAKEUP_CHARS`,
  `ASYNC_CLOSING_WAIT_NONE` and `SerialStruct` from `tty/serial_core.rs`
  (Linux: tty.h, the serial uapi header), so the core depends on one
  driver family; `modules/hk_mod/tty.rs` defines `WAKEUP_CHARS` again.
  Move them into the tty core or hk-abi.
- **gfx, block: near-empty and mis-split files** (C5). `gfx/dumb.rs`
  holds only `DumbBuffer`; `gfx/mod.rs` holds framebuffer types
  (`PixelFormat`, `FramebufferInfo`, `Color`) that belong in
  `gfx/fb.rs`; `block/gendisk.rs` and `block/genhd.rs` both map to Linux
  genhd.c, and partition scan and rescan live in `genhd.rs` instead of
  `block/part/` (Linux block/partitions/core.c). Fold, merge and move.
- **module: ABI glue is grouped inconsistently** (C5). fs and block glue
  sit at `module/` top level (`blk_exports.rs`, `fs_exports.rs`,
  `fs_bridge.rs`) and driver glue under `module/drv_exports/`, whose
  `sync.rs`, `dma.rs` and `chardev.rs` hold unrelated helpers;
  `fs_dio.rs` is a generic direct-I/O engine (Linux fs/direct-io.c). One
  exports subtree grouped by subsystem; `fs_dio.rs` to `fs/`.
- **tree-wide: large inline test modules** (C5). `net/udp/mod.rs`,
  `fs/inode.rs`, `fs/libfs.rs`, `fs/mount/api.rs`, `io/io_uring/mod.rs`,
  `gfx/core.rs`, `mm/reclaim/vmscan.rs`, `mm/pgtable/walker.rs` and
  `mm/alloc/page.rs` hold large inline tests; `mm/alloc/page_alloc/`
  exists for `tests.rs` alone; net tests each redefine `stmt`, `jmp` and
  `net_with_lo`. Extract to `tests` children; share builders.

### C6 redesign

- **net: several socket-address models** (C6). `TcpAddr` and `UdpAddr`
  are field-identical, each mirrored by hand into the IPv4-only
  `InetAddr` through `sync_inet_addr`; `Ping6Addr` and `Raw6State` are
  further copies (Linux: one sock_common tuple). Make `Inet.addr` one
  family-neutral tuple (raw6 and ping6 sockets gain an `Inet`); delete
  the copies and both `sync_inet_addr`; update `doc/LOCKING.md`.
- **net: `net/udp/mod.rs` carries per-family twins** (C6). The cork
  prelude, the bind commit, the connect rehash tail and skb construction
  are copied across `sendmsg4_to`/`sendmsg6`, `bind4`/`bind6`,
  `connect4`/`connect6` and `send_out`/`send_out6`. Linux keeps
  per-family sendmsg: write one cork, bind commit, connect commit and
  skb builder over the single address tuple; split the file.
- **net: IPv6 PMTU cache is one spinlock on every route lookup** (C6).
  `Pmtu6Table` (`net/inet6/route.rs`) is a per-namespace `Spinlock<Vec>`
  scanned linearly; `effective_mtu` takes it on every
  `ip6_route_output`. IPv4 reads per-nexthop exceptions (`NhExceptions`)
  under RCU (Linux rt6_exception_bucket). Store IPv6 exceptions per
  route entry; update `doc/LOCKING.md`.
- **net: ping and raw IPv6 arms are shallower copies** (C6). `PingProto`
  and `RawProto` repeat bind, connect, disconnect and getname per
  family; the IPv6 send paths lack MSG_PROBE/MSG_CONFIRM, `take_err`,
  the SO_MARK cmsg and local error; `PingSock::sendmsg6` returns
  EPROTONOSUPPORT for a non-echo type (Linux ping_common_sendmsg:
  EINVAL); `RawSock::sendmsg6` takes an IPV6_PKTINFO source address
  without the local-address check (Linux ip6_datagram_send_ctl). Write
  them once over the single address tuple.
- **net: receive queue plus rmem accounting is implemented per
  protocol** (C6). `Sock` has no receive queue or rmem, so
  `dgram::RxQueue`, `udp::rxq::UdpRxq`, `packet::rcv::PktQueue` (a near
  copy of `RxQueue`), `NlSock.rxq` and the unix queue each build their
  own. Linux keeps sk_receive_queue and sk_rmem_alloc in struct sock.
  One queue with rmem charge in `Sock`; UDP keeps its specifics.
- **net: no socket lock in `Sock`** (C6). `SockLock`
  (`net/core/sock_lock.rs`) serves TCP only; UDP, raw, ping (`op`) and
  packet (`sk_lock`) own a mutex each, and `sock_setsockopt` takes none,
  so `Sock` races are patched per option with CAS (`set_timestamp_flag`,
  `tune_rcvbuf`). Linux sk_setsockopt takes sk_lock. Give `Sock` the
  lock, fold the mutexes into it; update `doc/LOCKING.md`.
- **fs: ramfs keeps a name map per directory beside the dcache** (C6).
  ramfs dentries are persistent, yet `RamfsInodeData.children` also maps
  name to inode under its own RwSem. Linux uses the dcache for names
  (simple_lookup, dcache_readdir); tmpfs keeps only an offset map, as
  `Children.by_pos`. Drop the by-name map; `InodeOps` create and mkdir
  take no dentry, so this reshapes the VFS; update `doc/LOCKING.md`.
- **mm: `PhysAddr`/`Pfn` newtypes cover only part of mm** (C6).
  `FrameAllocator`, `Zone`, `PgTables`, rmap, lru, filemap, vmscan and
  the fault path pass raw `u64` while `Folio`, `OwnedFrame`, `PageGuard`
  and `phys_to_page` take `PhysAddr`, so call sites wrap and unwrap at
  every boundary and handles carry `*_u64` twin accessors. Convert the
  signatures in one sweep; delete the twins.
- **arch: per-CPU state has parallel mechanisms** (C6). `cpu.rs` areas
  (`percpu!`) and a per-arch static `PERCPU_ARRAY` of `ArchPerCpu`
  wrapping `PerCpuCommon`; both `arch/*/percpu.rs` repeat init, lookup,
  CPU counting and the irq_regs helpers. Point GS/TPIDR_EL1 at the
  `cpu.rs` area (Linux setup_percpu.c) and turn the `PerCpuCommon`
  fields into `percpu!` variables; this touches the asm `gs:` offsets.
- **arch: `arch/mod.rs` dispatches to arches several ways** (C6).
  Generic code reaches arch code through traits on `CurrentArch`, cfg'd
  `pub use` re-exports checked by a `const _` signature block, and
  pass-through `paging`/`tlb` modules that re-wrap `Pte` from raw `u64`.
  Keep traits only where generic code is parameterised (`UserPteOps`,
  `SchedArch`); free functions elsewhere; finish typed `Pte`.
- **io: io_uring armed requests re-implement the request lifecycle**
  (C6). An armed poll or timeout becomes a `PollArm` or `TimeoutArm`
  that copies the request identity and re-implements owner, inflight
  accounting, linked tail, completion, cancel and teardown. Linux keeps
  one io_kiocb with generic cancel matching (io_cancel_data). One shared
  armed core with poll and timeout payloads; one cancel walk.
- **gfx: the generic DRM core speaks virtio-gpu's vocabulary** (C6). The
  driver seam `ScanoutOps` (`gfx/core.rs`) is create resource, attach
  backing, set scanout, flush, with resource and scanout ids, which
  simpledrm must imitate; Linux's seam is CRTC, plane and framebuffer
  callbacks. Names mix `Gfx*` and `Drm*`. Rename the seam to KMS terms
  with resource ids private to virtio_gpu; settle on the `Drm` prefix.

## Review gaps, by phase

Tag = roadmap phase (doc/ROADMAP.md).

- **pcp_free drains the hot end** (J). `mm/alloc/page_alloc.rs` `pcp_free`: a
  freed page is pushed at the head and a drain pops from the head;
  Linux returns the cold tail.
- **memblock does not grow its arrays** (J). `mm/alloc/memblock.rs`: 512
  ranges per set; RAM ranges past that are dropped with a warning (as
  Linux before memblock_allow_resize), but a reservation past it still
  panics; Linux doubles the arrays then (memblock_double_array).
- **reboot(2) in a pid namespace checks `capable`** (B4). It checks
  CAP_SYS_BOOT with `capable`, not in the namespace's user namespace
  (Linux ns_capable(pid_ns->user_ns)): a pid namespace has no owning
  user namespace yet.
- **MM_LIFE_EXEC_CHAIN flake** (arm64 CI, TCG, NIC=e1000):
  `MM_LIFE_EXEC_CHAIN:FAIL -2`, a measured chain's child (busybox
  `env` x40 then `true`: 41 execs in one process) exited nonzero: a
  failed exec, not a leak. MM_LIFE prints the child's wait status;
  investigate when it repeats.
- **SOCKCORE_CONNECT_REFUSED flake** (cause unknown):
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
- **TCP_ETH0_REFUSED flake** (cause unproven): `TCP_ETH0_REFUSED:FAIL
  refused got 0` (hk x86, with and without LOCKDEP): a connect
  through slirp to 10.0.2.2 port 1, refused on the host, read SO_ERROR
  0 after poll returned. Not reproduced by a thousand refused
  connects in one boot. On failure the test prints the poll events:
  without POLLERR the shutdown bits were seen before the error, with
  POLLOUT alone something answered.
- **FORK_PGRP_SIGNAL flake** (hk x86, once in three local `check`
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
- **FD_ALLOC_SCALE flake on Linux** (`check-linux`, under host load):
  `FD_ALLOC_SCALE:FAIL 5`: the batch of dup()s at ~33000 descriptors
  took 4x or more the batch at ~2000 on the reference Linux; uncached
  reruns pass. The ratio of two wall-clock timings
  (`user/boot_tester/io/fd/scale.rs` `batch_ns`, best of three) is
  taken minutes apart in time and absorbs host contention; interleave
  the low and high batches, or compare more tries.
- **CPU_ACCT_USER flake** (hk arm64 under TCG, seen once, in a gate
  with another run on the host): `CPU_ACCT_USER:FAIL got 96`: of
  about 200 ms spinning in user mode, 96 counted as user time, 100
  wanted (`user/boot_tester/proc/system/cpu_acct.rs` `user`). Cause
  unproven. The split is the exact runtime scaled by the ticks of the
  process's whole life (`task/sched/cputime.rs` `cputime_adjust`, as
  Linux), so ticks that a busy host delays or merges leave part of
  the new runtime to the old ratio, and boot_tester's life so far is
  mostly system time. To tell: print the raw tick counts, or spin in
  a fresh child.
- **DEB_DISK apt flake on Linux** (`check-debian-arm`, L6 disk-rw,
  seen once, on the reference Linux 6.8 under TCG, with other VMs on
  the host): `apt-get update` in `tools/debian/guest-test.sh` failed
  with "Could not resolve '10.0.2.100'", the proxy's literal address,
  seconds after dhclient had bound 10.0.2.15. No name is looked up for
  a literal, so neither DNS nor the mirror is to blame; one guess is
  getaddrinfo's AI_ADDRCONFIG check finding no IPv4 address. Cause
  unknown. The test prints the addresses, the routes and getent's
  answer to the serial log when it happens.

## Namespace file gaps

**Location**: `fs/filesystems/pseudo/nsfs.rs`, `ns/setns.rs`

No time namespaces (CLONE_NEWTIME, the time and time_for_children
links). No nsfs file handles (File handle gaps).

## TSC trusted without the invariant flag

**Location**: `arch/x86_64/tsc.rs`

A TSC without the invariant flag only logs a warning and stays the
clocksource. Linux marks it unstable (check_system_tsc_reliable,
mark_tsc_unstable, the clocksource watchdog) and falls back to HPET or
the ACPI PM timer, which hk lacks.

## `prctl(PR_SET_TSC, PR_TSC_SIGSEGV)` is not enforced

**Location**: `task/prctl.rs` (`prctl_tsc`), `arch/x86_64/`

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

- **`MOUNT_ATTR_IDMAP` (`fs/mount/mount_api.rs`)**: `mount_setattr` rejects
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
- **`autofs4` idle expiry (`fs/filesystems/autofs/`)**: `AUTOFS_IOC_EXPIRE_MULTI` and
  `AUTOFS_DEV_IOCTL_EXPIRE` support `AUTOFS_EXP_IMMEDIATE`, while
  time-based idle-timeout expiry returns `EAGAIN` (nothing expired).
