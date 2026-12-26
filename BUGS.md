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
carry no metrics), TCP_INFO's tcpi_fastopen_client_fail and the
TCPI_OPT_SYN_DATA and TCPI_OPT_TFO_CHILD bits of tcpi_options
(`net/tcp/info.rs`; the state is `SynData::Acked` and the passive role
of `HandshakeState`, `net/tcp/cb.rs`), and a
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
There is no net.ipv4.ip_unprivileged_port_start sysctl: ports below the
constant `PROT_SOCK` need CAP_NET_BIND_SERVICE (`net/inet/af_inet.rs`,
with copies of the constant in `net/udp/mod.rs` and `net/sysctl.rs`).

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
There is no net.ipv4.ip_nonlocal_bind: `Inet::nonlocal_bind`
(`net/inet/af_inet.rs`) knows the socket's FREEBIND and TRANSPARENT
bits only (Linux inet_can_nonlocal_bind also takes the namespace's
sysctl, which `NetSysctl` lacks). The AF_INET bind of TCP, UDP, raw
and ping sockets and the v4-mapped bind of AF_INET6 ones go by it.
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

IPv6 socket options (`net/inet6/af_inet6.rs`):
- IPV6_MINHOPCOUNT, IPV6_UNICAST_IF, IPV6_MULTICAST_ALL and
  IPV6_AUTOFLOWLABEL are checked and not kept (`Inet6::setsockopt`):
  no packet is dropped for its hop count (Linux min_hopcount in
  tcp_v6_rcv and tcp_v6_err), no route goes by the interface (Linux
  ucast_oif), and IPV6_MULTICAST_ALL always reads 1, turned off or
  not; the others cannot be read.
- IPV6_RECVPKTINFO and IPV6_2292PKTINFO are one flag, and so are
  IPV6_RECVHOPLIMIT and IPV6_2292HOPLIMIT (`rx_flag`). Linux keeps
  them apart (rxopt.bits.rxinfo and rxoinfo) and each asks for the
  control message of its own number.
- IPV6_UNICAST_HOPS that was never set reads 64 (`Inet6::getsockopt`);
  Linux reads the connected route's hop limit, then the namespace's
  conf/all/hop_limit.
- IPV6_MTU cannot be set (Linux frag_size, which caps what a send
  fragments to).

ICMPv6 (`net/inet6/icmpv6.rs`):
- An error of a type hk does not know (below 128, not 1 to 4) is
  dropped (`icmpv6_rcv`); Linux hands it to the quoted packet's
  protocol like the others (icmpv6_notify, "error of unknown type"),
  where icmpv6_err_convert makes it EPROTO.
- A redirect updates the target's neighbour entry and nothing else
  (`ndisc::recv_redirect`): no route to the destination changes and
  no socket hears of it. Linux ndisc_redirect_rcv hands it to
  icmpv6_notify, where the protocols' handlers redirect the route
  (ip6_sk_redirect in tcp_v6_err, __udp6_lib_err and rawv6_err,
  ip6_redirect in icmpv6_err).

Neighbour discovery (`net/inet6/ndisc.rs`):
- A neighbour advertisement, a router advertisement and a redirect
  take a link-layer address option of any length (`LlOpt.mac` in
  `recv_na`, `recv_ra`, `recv_redirect`). Linux ndisc_opt_addr_data
  takes one of the device's address length only: ndisc_recv_na and
  rt6_do_redirect drop the message, ndisc_router_discovery stops there,
  before the prefixes and the MTU.
- A solicitation for duplicate address detection carries no nonce
  (`ndisc_send_ns`), and `recv_ns` reads none: one of our own that a
  device loops back fails the address. Linux sends one (RFC 7527) and
  ignores a solicitation with the nonce of its own (ndisc_recv_ns).
- A tentative address another node has is flagged and nothing more
  (`dad_failure`). Linux addrconf_dad_failure deletes one that is not
  permanent (a temporary one is made anew), announces the failure
  (RTM_NEWADDR), and with accept_dad 2 turns IPv6 off on the device
  when its EUI-64 link-local address failed.

Raw IPv6 sockets (`net/inet/raw.rs`):
- A socket with IPV6_CHECKSUM set, an ICMPv6 one always, is given
  packets whose checksum is wrong (`raw6_rcv`); Linux rawv6_rcv and
  rawv6_recvmsg verify it there and drop them.
- A checksum that comes out as zero for a UDP packet is sent as zero
  (`sendmsg6`); Linux rawv6_push_pending_frames sends 0xffff.

Scoped IPv6 addresses (`lscope` and `rscope` of `TcpAddr`, `UdpAddr`,
`Raw6State` and `Ping6Addr`):
- A bind or connect to a link-local address keeps its scope in the
  protocol's own address state and leaves the socket's device
  (`Sock::bound_dev_if`) alone. Linux keeps no scope: both set
  sk_bound_dev_if (__inet6_bind, ping_check_bind_addr,
  __ip6_datagram_connect, tcp_v6_connect), which SO_BINDTOIFINDEX and
  SO_BINDTODEVICE then read, getsockname and getpeername take
  sin6_scope_id from (ipv6_iface_scope_id), and a datagram disconnect
  clears (__udp_disconnect). In hk the two options read no device, a
  socket that disconnects keeps its bound scope, and a UDP, raw or
  ping socket bound to a link-local address sends to an unscoped
  link-local one with no device to go out of (`sendmsg6`). One device
  per socket belongs with the single address tuple (C6, several
  socket-address models).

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

## arm64 cannot be entered at EL2

**Location**: `arch/aarch64/boot.S`

The boot code assumes it is entered at EL1 (QEMU `-kernel` without
`virtualization=on`, a guest of KVM). Entered at EL2, as most firmware
on real machines does, nothing sets up HCR_EL2 and drops to EL1 (Linux
head.S init_kernel_el): the EL1 system registers the boot code writes
are not those in effect, and the boot fails.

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
## Process accounting, kcmp and capget gaps

- **acct(2) records** (`task/acct.rs`, `write_record`, `get_task_info`):
  `ac_mem` and `ac_tty` are 0. Linux fill_ac writes the process's
  virtual size (acct_collect) and its controlling terminal's device
  number.
- **kcmp(KCMP_EPOLL_TFD)** (`task/kcmp.rs`, `sys_kcmp`) is EOPNOTSUPP;
  Linux kcmp_epoll_target compares the file an epoll instance watches
  for a descriptor with a file of the other task.
- **capget of another process** (`task/cred.rs`, `sys_capget`) is ESRCH
  for any pid but the caller's; Linux cap_get_target_pid reads the
  named task's capabilities under RCU.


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
TP_STATUS_CSUM_VALID is never set (`csum_status`, `net/packet/rcv.rs`):
`Summed` (`net/csum.rs`) has no state for a checksum the device
verified (Linux CHECKSUM_UNNECESSARY, skb_csum_unnecessary in
tpacket_rcv and packet_recvmsg's PACKET_AUXDATA).

## fanotify gaps

**Location**: `io/fanotify.rs`

- Events carry FAN_NOFD: read opens no file with fanotify_init's
  event_f_flags (Linux copy_event_to_user / create_fd).
- fanotify_mark keeps only the mask: FAN_MARK_IGNORED_MASK,
  FAN_MARK_IGNORE, FAN_MARK_IGNORED_SURV_MODIFY and FAN_MARK_EVICTABLE
  are accepted but have no effect (Linux fanotify_add_mark).
- A FAN_MARK_MOUNT mark is keyed by the mount's superblock, as a
  FAN_MARK_FILESYSTEM mark is (`fanotify_mark`); Linux marks the mount
  (do_fanotify_mark: FSNOTIFY_OBJ_TYPE_VFSMOUNT).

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

No leases (F_SETLEASE).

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

## SysV IPC gaps

**Location**: `ipc/`

- No `kernel.shm_rmid_forced`, and none of the other `kernel.shm*`,
  `kernel.msg*` and `kernel.sem` sysctl files: the limits are
  `IpcNamespace`'s fixed defaults, and segments behave as with
  shm_rmid_forced 0. So there is no exit_shm either: Linux lists the
  segments a task created (`sysvshm.shm_clist`), orphans them when it
  exits or unshares its IPC namespace, and with the sysctl set
  destroys an orphan once nothing is attached (exit_shm,
  shm_destroy_orphaned).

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

**Location:** `tty/`, `arch/x86_64/serial.rs`, `arch/aarch64/serial.rs`.

- **Hangup gaps:** no boot test unbinds the console UART (the test output
  goes there); carrier (DCD) loss hangup is implemented for 16550A and
  PL011 (unit-tested in `tty/serial_core.rs`) because QEMU's 16550A
  loopback does not assert `MSR.DDCD`.
- **Missing:** an open that waits for carrier (Linux
  tty_port_block_til_ready, without CLOCAL and O_NONBLOCK), TIOCSTI,
  sending a break (TCSBRK 0), packet mode,
  VLNEXT/VREPRINT/VDISCARD, ECHOPRT, IUCLC/OLCUC, IMAXBEL,
  PARMRK and parity/break input handling, hardware CTS TX throttling
  under CRTSCTS (IXOFF throttles by STOP/START; PL011 sets CR.CTSEN/RTSEN).
- **Serial ports:** ttyS1 is registered without probing COM2. The
  PL011 has no startup or
  shutdown (Linux pl011_startup/pl011_shutdown): its interrupts stay
  on while the port is down.
- **VT setterm sequences:** the Linux-private `CSI ... ]` sequences
  (`tty/vt/parse.rs`; Linux setterm_command: underline and half-bright
  colours, bell pitch and duration, blank interval, VESA power-down,
  bring a console to the front) are accepted and ignored.
- **Console font:** `FONT_8X16_DATA` (`gfx/font.rs`), fbcon's font until
  user space loads one, has the PC glyphs for 0x00-0x7F only: above that
  it has a horizontal line at 0x80, block elements at 0xB0-0xB4 and
  0xDB-0xDF, and blank glyphs. The VT maps Unicode to font positions
  through the CP437 table (`default_unimap_pairs`,
  `tty/vt/consolemap.rs`), so accented letters and box-drawing
  characters draw blank or as the wrong block on a framebuffer console.
  Linux's built-in font_vga_8x16 (lib/fonts/font_8x16.c) has all of
  CP437. Fill in the upper half; hk is MIT-licensed and that file is
  GPL-2.0, so the glyph data needs a source whose licence allows it.

## DRM gaps

**Location:** `gfx/`.

- **No KMS properties:** `DRM_IOCTL_MODE_GETCONNECTOR`
  (`handle_getconnector`, `gfx/ioctl.rs`) reports `count_props` 0, and
  there is no GETPROPERTY, OBJ_GETPROPERTIES or SETPROPERTY ioctl
  (Linux drm_mode_getconnector, drm_mode_object.c): no DPMS or EDID
  property for userspace.

## Futex gaps

**Location:** `task/futex.rs`

- **FUTEX_WAKE_OP and PI futexes** are missing.
- **get_robust_list of another task** is ESRCH (`sys_get_robust_list`;
  Linux: any thread's list head, with PTRACE_MODE_READ_REALCREDS
  access to it).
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

## `iopl(3)` grants no port access

`sys_iopl` (`arch/x86_64/process.rs`) records the level in
`ThreadStruct` (`iopl_emul`), which only `sys_iopl` reads back: the TSS
has no I/O bitmap (`iomap_base` past its end, `arch/x86_64/cpu.rs`), so
a user `in` or `out` still faults after a successful `iopl(3)`, and
`sys_ioperm`'s ENOSYS points callers at it. Linux emulates the level
through the TSS I/O bitmap (tss_update_io_bitmap: every port allowed for
a level 3 task). Give a level 3 task an all-ports bitmap at context
switch.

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
- A link chain is never held back: `IoRing::submit_sqe` sends it to
  `chain` before the drain check, so a chain behind a pending
  IOSQE_IO_DRAIN request runs at once and IOSQE_IO_DRAIN on a member is
  ignored (Linux io_drain_req defers the whole link and counts its
  members, io_linked_nr). An armed IORING_OP_TIMEOUT is not counted in
  `IoRing.inflight`, so a drain does not wait for it (Linux: the drain
  waits for every request still allocated, nr_req_allocated).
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
setup, NOFAIL paths) and plain `Vec`, `String` and `BTreeMap` growth
bounded by a sysctl or a constant (the VMA map's nodes, by
vm.max_map_count) still panic when the heap cannot meet them. User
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
- Device numbers cross the module ABI narrower than the kernel keeps
  them: `hk_register_chardev`, `hk_disk_add`, `hk_tty_create` and
  `HkDeviceCreateArgs` (`abi/syms.rs`, `abi/drv.rs`) carry major and
  minor as `u16`, and `hk_inode_new` takes rdev as a raw `u64`
  (`module/fs_exports.rs`: `DevId::from_user`), where
  `fs::chardev::DevId` is Linux's dev_t (12-bit major, 20-bit minor).
  `module/drv_exports/` converts with `DevId::try_new`, so a module
  cannot name a minor past 65535 (Linux: any of the 20 bits). Pass
  dev_t (major and minor as `u32`) at the next ABI revision.
- `hk_dma_unmap_single`, `hk_dma_sync_for_cpu` and
  `hk_dma_sync_for_device` are declared `safe fn` in the module ABI
  (`abi/syms.rs`), though each has a memory-safety precondition (the
  range is a live `hk_dma_map_single` mapping): the kernel's exports
  (`module/drv_exports/dma.rs`) call the `unsafe` `hw::dma` functions on
  the driver's word. Declare them `unsafe fn`, as `hk_dma_map_single`
  is, at the next ABI revision.
- The `SpinLock` doc of `modules/hk_mod/sync.rs` calls the kernel's
  `sync::Spinlock` a "spin Mutex"; `Mutex` is the sleeping lock.
- `hk_register_chardev` takes a device name (`name`, `name_len`) that
  the kernel checks for UTF-8 and then drops: nothing reads a
  character device's name. Remove the two arguments from the ABI
  (`abi/`, `kernel/module/drv_exports/chardev.rs`, the callers in
  `modules/`).
- `make test` builds each module's host tests with dead-code,
  unused-import and unused-extern-crate warnings (`modules/net/e1000`,
  `modules/virtio`, `modules/fs/ext4`, `modules/input` and others):
  items only the module build uses are compiled into the test build
  without their users.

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
- x2APIC mode (`arch/x86_64/lapic.rs`) runs only under KVM, where the
  boot test covers it. Untested: x2APIC that firmware enabled on bare
  metal, which `choose_x2apic` switches back to xAPIC (`x2apic_disable`)
  or keeps when firmware locked it (`x2apic_locked`). Not done: KVM's
  extended MSI destination ids (Linux kvm_msi_ext_dest_id, APIC ids up
  to 32767); a CPU above 255 is not started.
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
- ioprio_set(IOPRIO_WHO_USER) sets nothing and reports success, and
  ioprio_get(IOPRIO_WHO_USER) reports the default (`block/ioprio.rs`);
  Linux walks every thread of the user (for_each_process_thread with
  uid_eq), ESRCH if there is none.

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

- **mm: the system OOM killer runs from the page fault** (C1).
  `pagefault_out_of_memory` (`mm/vma/fault.rs`) calls
  `out_of_memory(OomScope::System)` for every `VmFault::Oom` of a user
  fault, and the page allocator's `slowpath` (`mm/alloc/pgdat.rs`) gives
  up after reclaim without killing. Linux kills from the allocator
  (__alloc_pages_may_oom, under oom_lock, then retries) and its
  pagefault_out_of_memory only settles a memcg OOM and returns, so the
  fault retries. Here a fault that fails for a reason other than
  exhaustion (an injected failure) kills a task, and a kernel allocation
  never starts a kill. Move the kill into the slowpath; reduce
  `pagefault_out_of_memory` to Linux's.
- **mm: the VMA map's nodes allocate infallibly** (C1).
  `VmaMap.vmas` (`mm/mod.rs`) is a `BTreeMap`: `insert_commit`,
  `split_vma` and `dup_mm` insert after their fallible steps, and a node
  that cannot be allocated panics; `VmaMap::take_vmas` (exit_mmap, which
  cannot fail) collects into a `Vec` the same way. Linux preallocates
  the tree's nodes before it changes it (vma_iter_prealloc) and frees an
  address space without allocating. Keep the VMAs in a tree with
  preallocated or intrusive nodes.
- **mm: a MAP_FIXED mapping that fails loses what it replaced** (C1).
  `mmap_choose_addr` (`mm/vma/syscall.rs`) unmaps the old range before
  `do_mmap` allocates the new VMA, its `AnonVma` and its writable hold;
  `sys_shmat` (`ipc/shm.rs`, SHM_REMAP) and `mremap_move_range`
  (MREMAP_FIXED) do the same. ENOMEM after that returns with the range
  empty. Linux detaches the old VMAs and puts them back when the new
  mapping fails (vms_gather_munmap_vmas, vms_abort_munmap_vmas). Make
  the new VMA with `insert_prepare` before the unmap.
- **net: `recv_ns` learns the sender before the target is known to be
  ours** (C1). `recv_ns` (`net/inet6/ndisc.rs`) creates or updates the
  sender's neighbour entry from the source link-layer option before
  `find_addr(target)`, so solicitations for addresses we do not own fill
  the cache; Linux ndisc_recv_ns touches it only once the target matched
  a local, proxied or anycast address. The solicited advertisement
  always sets Override; Linux only for a solicitation sent to a
  multicast address (`inc`). Move the update after the target and DAD
  checks, beside the reply; set Override as Linux. Same function as the
  DAD destination entry: fix them together.
- **net: `recv_na` differs from ndisc_recv_na** (C1). `recv_na`
  (`net/inet6/ndisc.rs`) updates without `upd::WEAK_OVERRIDE`, so an
  advertisement with Override clear and another link-layer address
  leaves a REACHABLE entry as it is (RFC 4861 7.2.5: STALE). It creates
  an entry for an untracked advertisement whenever accept_untracked_na
  is set and a target option is present, REACHABLE if solicited; Linux
  requires forwarding, for mode 2 a sender in a configured prefix, and
  forces STALE. An advertisement for a non-tentative address of ours
  still updates the cache; Linux returns. Follow ndisc_recv_na in each.
- **net: ndisc picks its source addresses differently** (C1). With no
  usable source `ndisc_solicit` (`net/inet6/ndisc.rs`) sends the
  solicitation from `::`, which its target takes for a DAD probe and
  answers by defending the address to all nodes; Linux ndisc_send_ns
  sends nothing when ipv6_get_lladdr fails. `ndisc_send_na` and
  `ndisc_send_na_routed` take the source from `ipv6_dev_get_saddr`;
  Linux ndisc_send_na uses the solicited address when it is ours. Do
  both as Linux.
- **net: SLAAC does not enforce max_addresses** (C1). `apply_ra_rtnl`
  (`net/inet6/ndisc.rs`) adds an address, its routes and a DAD work for
  every new prefix option; nothing reads `ci::MAX_ADDRESSES`
  (`net/inet6/devconf.rs`), and `recv_ra` queues a work item per
  advertisement, so a host on the link grows the address list, the FIB
  and the work queue without bound. Linux addrconf_prefix_rcv_add_addr
  creates only while ipv6_count_addresses is below max_addresses (0: no
  limit). Count and skip; coalesce the pending RA work per device.
- **net: IPv6 kernel routes on different devices replace each other**
  (C1). `Fib6Entry::same_key` (`net/inet6/fib.rs`) compares prefix,
  source prefix and metric, not device or gateway, and
  `Fib6::add_ifaddr`, `add_multicast_route` and `apply_ra_rtnl`
  (`net/inet6/ndisc.rs`) insert with NLM_F_REPLACE: the fe80::/64 and
  ff00::/8 routes of two devices, a prefix on two links and two default
  routers on a link displace each other, and the survivor's device going
  down removes the route for all. Linux keeps siblings unless device and
  gateway both match (rt6_duplicate_nexthop), and its internal adds
  never replace. Match on device and gateway too; make the internal adds
  create-only; the RA paths find the entry of their device and gateway
  and refresh its lifetime (rt6_get_dflt_router,
  addrconf_get_prefix_route), which `expires_ms` does not allow yet.
- **net: fib6 insert defaults the metric, unlinks before it allocates,
  keeps expired routes** (C1). `Fib6::insert` (`net/inet6/fib.rs`) turns
  metric 0 into 1024, so the local /128 routes of `add_ifaddr` show 1024
  (Linux 0: only inet6_rtm_newroute defaults it, as `newroute6` does).
  `Fib6Table::insert` unlinks the replaced entry before the fallible
  allocation of the new one: ENOMEM loses the route. Expired entries
  (`Fib6Entry::is_dead`) leave only by `flush_where` when the device
  goes down (Linux fib6_run_gc). Drop the default from `Fib6::insert`;
  allocate first; reap expired entries from periodic work under RTNL.
- **net: IPv6 forwarding takes an unspecified or link-local source**
  (C1). `ip6_route_input` (`net/inet6/route.rs`) and `ip6_forward`
  (`net/inet6/ipv6.rs`) forward a packet whose source is `::` and drop
  one with a link-local source silently. Linux ip6_forward, where the
  packet leaves by another device than it came in on, drops the first
  ("security critical") and answers the second with destination
  unreachable, ICMPV6_NOT_NEIGHBOUR. Do the same on the forward path.
- **net: RTM_NEWADDR takes an IPv6 valid lifetime of zero** (C1).
  `newaddr6` (`net/inet6/rtnetlink.rs`) rejects only a preferred
  lifetime above the valid one, so IFA_CACHEINFO with valid 0 makes an
  address that expires at once, or with NLM_F_REPLACE expires an
  existing one (`set_lifetime`). Linux inet6_rtm_newaddr returns EINVAL.
  Reject it before RTNL is taken.
- **net: TCP_MAXSEG accepts values above MAX_TCP_WINDOW** (C1).
  `set_tcp_opt` (`net/tcp/ops.rs`) takes 88 to 65535; Linux
  tcp_sock_set_maxseg returns EINVAL above MAX_TCP_WINDOW (32767). Bound
  it by a named constant.
- **net: a negative msg_namelen is refused with a NULL msg_name** (C1).
  `MsgHdr::read` (`net/msg.rs`) tests `namelen < 0` before it zeroes the
  length of a NULL name; Linux __copy_msghdr zeroes first, so sendmsg
  and recvmsg with a NULL name and a negative length succeed there and
  are EINVAL here. Swap the two.
- **net: a non-blocking unix accept after SHUT_RD is EINVAL** (C1).
  `accept` (`net/unix/stream.rs`) tests `rcv_shut` before the wait;
  Linux __skb_recv_datagram returns EAGAIN for an empty queue with no
  timeout, and only the blocking wait sees RCV_SHUTDOWN (unix_accept:
  EINVAL). Return EAGAIN for a zero timeout first.
- **net: a SOCK_DGRAM packet send may be a link header longer than Linux
  allows** (C1). `PacketSock::sendmsg` (`net/packet/mod.rs`) caps every
  socket type at mtu + ETH_HLEN + VLAN_HLEN and computes `reserve`
  later, so a DGRAM send with protocol 0x8100 (`extra_vlan_allowed`)
  goes out though it is past the MTU by more than a VLAN tag. Linux
  packet_snd caps at mtu + reserve + VLAN_HLEN, reserve 0 for
  SOCK_DGRAM: EMSGSIZE. Compute `reserve` first and use it in the cap.
- **net: a SOCK_PACKET send returns the transmit error** (C1).
  `PacketSock::sendmsg_spkt` (`net/packet/spkt.rs`) propagates the
  result of `dev_queue_xmit`; Linux packet_sendmsg_spkt ignores it and
  returns the length. Discard it.
- **net: fanout delivery walks the group list by index with the lock
  dropped** (C1). `fanout::deliver` (`net/packet/fanout.rs`) takes
  `PacketTable.fanouts` for read once per index; a group removed
  meanwhile (`retain`) shifts the later ones down, so one is skipped and
  misses the frame, uncounted. Linux walks the ptype list under RCU
  (dev_add_pack, __dev_remove_pack), where a removal hides no other
  hook. Keep the groups on an `RcuList`, as `PacketTable.sklist`
  (`net/packet/rcv.rs`); update `doc/LOCKING.md`.
- **net: a netlink bind drops the generic netlink groups it may not
  join** (C1). `NlSock::bind` (`net/netlink/mod.rs`) binds, then joins
  only the groups `NlProto::owns` accepts. Linux netlink_bind calls the
  protocol's bind for each group first (genl_bind: ENOENT) and fails
  with nothing joined and the socket unbound, as NETLINK_ADD_MEMBERSHIP
  does here (`membership`). Check every requested group before the
  socket is inserted.
- **net: RTM_DELLINK follows IFLA_NET_NS_PID/FD and has other errnos**
  (C1). `dellink` (`net/netlink/rtnetlink/link.rs`) resolves a namespace
  from the attributes (`link_get_net`) and deletes the device there;
  Linux rtnl_dellink refuses them (rtnl_ensure_unique_netns,
  netns_id_only: EOPNOTSUPP). No index, name or group is ENODEV (Linux
  EINVAL); a negative index is EINVAL (Linux goes on to the name).
  Follow rtnl_dellink's selector order and errnos.
- **net: FIB rule add and delete check differently** (C1).
  `FibRules::newrule_req` (`net/core/fib_rules.rs`) refuses an unknown
  action with EINVAL; Linux fib_newrule stores the rule and the lookup
  fails with EINVAL (fib4_rule_action). `delrule_req` skips the
  backward-goto check of `nl2rule_locked` (Linux fib_nl2rule_locked:
  EINVAL), and `rule_matches` compares the goto target, which Linux
  rule_find does not. Drop the action check and the target comparison,
  return EINVAL from the lookup for an unknown action, run the goto
  check in delete too.
- **net: a fragment is a duplicate only within one stored piece** (C1).
  `FragState::place` (`net/core/frag.rs`) calls a fragment a duplicate
  when it lies in one piece (`OverlapPolicy::SubsetDup`, IPv4) or equals
  one (`ExactDupOnly`, IPv6); any other overlap kills the queue, so a
  datagram retransmitted with other fragment sizes is lost. Linux
  inet_frag_queue_insert returns IPFRAG_DUP for a fragment inside a run,
  in both families, and keeps the queue. Keep run lengths as Linux
  (frag_run_len: a run grows by tail appends only); one policy.
- **net: socket paths allocate infallibly by user-given sizes** (C1).
  `NlSock::send` (`net/netlink/mod.rs`) copies the message with
  `to_vec`, and again for a group (`mc_snapshot`); `MsgHdr::control_in`
  and `addr_in` (`net/msg.rs`), `read_fprog` (`net/core/filter.rs`),
  `FpList::all_files` and `dup` (`net/unix/scm.rs`), `bind_abstract` and
  `bsd_name` (`net/unix/mod.rs`) use `vec!`, `to_vec` or `collect`,
  which panic where `doc/STYLE.md` asks for a fallible path. Linux
  returns ENOBUFS (netlink_sendmsg) or ENOMEM (scm_fp_copy,
  sk_attach_filter). Use `kmem::try_vec` and `try_to_vec`: netlink,
  control messages and filters first, the address copies are bounded by
  the kernel.
- **fs: create and rename take any lookup error for an absent name**
  (C1). `create_entry` (`fs/namei/mod.rs`) tests
  `lookup_one(..).is_ok()` and `rename_locked` (`fs/link.rs`) uses
  `.ok()`, dropping ENAMETOOLONG and the ENOENT of a dead directory:
  mkdir, mknod, symlink, link, an AF_UNIX bind and a rename target
  succeed on ramfs with a name past NAME_MAX (never found again, so its
  parent never empties) and inside a removed directory. Linux
  lookup_one_qstr_excl returns the error (filename_create,
  __start_renaming). Check `name_ok` and `is_dead` first, as
  `simple_create` (`fs/libfs.rs`) does; treat only a negative answer as
  absent.
- **fs: O_TRUNC truncates before the open can fail** (C1). `filp_open`
  (`fs/open.rs`) runs `notify_change` to size 0 before the `File` is
  allocated and before `dentry_open_in_place` calls ->open and checks
  O_DIRECT, so an open that then fails has emptied the file. Linux
  do_open calls vfs_open, then handle_truncate. Truncate after
  `dentry_open_in_place` succeeds, still under write access; release the
  file if the truncate fails.
- **fs: a filesystem mounted again on its own root stacks** (C1).
  `attach` (`fs/mount/tree.rs`) checks `check_mnt` only before `graft`.
  Linux do_add_mount returns EBUSY when the new mount's superblock is
  the one mounted there and the mountpoint is that mount's root, so a
  second mount of sysfs, debugfs or tracefs (one superblock each) or of
  the same block device on the same point fails there. Add the check.
- **fs: `/proc/<pid>/cmdline` and `environ` stop at 128 KiB** (C1).
  `read_remote` (`fs/filesystems/proc/array.rs`) clamps both to
  `ARGS_MAX`, and its comment says exec caps the strings there; exec
  (`task/exec.rs`) allows `MAX_ARG_STRLEN` per string and a quarter of
  the stack limit in all. Linux get_mm_cmdline and environ_read have no
  total cap. Read the range a page at a time into the reader's window;
  correct the comment.
- **fs: getdents on a removed directory lists entries** (C1).
  `File::readdir` (`fs/file.rs`) calls `f_op.readdir` whatever the
  inode's state (`is_dead` only skips the atime update), so ramfs emits
  "." and ".." for a removed directory. Linux iterate_dir returns ENOENT
  for IS_DEADDIR without calling the filesystem. Return ENOENT there,
  under the shared lock.
- **fs: tee, sendfile and vmsplice miss argument checks** (C1). In
  `fs/splice.rs`: `sys_tee` takes unknown flags (Linux EINVAL, before
  the zero-length return); `do_sendfile` and `do_sendfile_to_file`
  append to an O_APPEND file (Linux do_splice_direct: EINVAL);
  `sys_vmsplice` calls `lock_room` before it knows the iovec is empty,
  so a zero-byte call blocks on a full pipe or gets EPIPE (Linux returns
  0). Add the checks.
- **fs: FIONBIO rewrites all status flags from an unlocked read** (C1).
  `sys_ioctl` (`fs/ioctl.rs`) reads `get_flags`, then
  `File::set_status_flags` replaces every F_SETFL bit from that value: a
  concurrent F_SETFL on the open file is lost. Linux ioctl_fionbio flips
  O_NONBLOCK alone under f_lock, as `File::swap_nonblock` does. Call it.
- **fs: a kernfs attribute write over a page is E2BIG** (C1).
  `KernfsFops::write_any` (`fs/filesystems/kernfs/vfs.rs`) returns E2BIG
  past `ATTR_MAX` for every attribute. Linux kernfs_fop_write_iter does
  that only for files with atomic_write_len (cgroup); a sysfs write is
  clipped to PAGE_SIZE and reported short. Clip unless the attribute
  declares an atomic length.
- **fs: a cross-directory rename does not lock the moved directory**
  (C1). `rename_locked` (`fs/link.rs`) holds the parents, the
  non-directories (`lock_two_nondirs`) and a replaced directory. Linux
  vfs_rename also takes the moved directory's i_rwsem when the parents
  differ, and the target directory's on RENAME_EXCHANGE, as ".." changes
  (lock_old_subdir, lock_new_subdir): `vfat_update_dotdot_de`
  (`modules/fs/vfat/namei.rs`) rewrites the moved directory's ".."
  without the lock every other change to that directory holds. Take them
  after `lock_rename`, directories before non-directories; record the
  order in `doc/LOCKING.md` 3.3.
- **fs: a map `BufferHead` has the safe methods of a page buffer** (C1).
  `BufferHead::new_map` (`fs/pageio/buffer.rs`) builds the by-value
  buffer of a get_block call with no folio and a null ring pointer; the
  safe `read_data` and `write_data` then copy through frame 0, `ring`
  dereferences null and `get_bh` returns a `BhRef` with no lifetime to a
  stack value (`doc/UNSAFE.md` rule 4). No caller does. Linux map_bh
  fills a buffer read for its state and block number only. Give
  get_block a `MapBh` type of its own (state, block, size, bdev); that
  changes `GetBlock` for page-buffer callers and modules.
- **fs: RCU readers get a whole `&Inode` after teardown dropped its
  fields** (C1). `destroy_inode` (`fs/inode.rs`) drops `i_data`, `sb`,
  `i_pipe`, `fsnotify`, `i_flctx` and `i_wb` at once and leaves only the
  memory to the grace period (Linux i_callback), yet
  `Dentry::d_inode_rcu` (`fs/dentry.rs`) and `filemap::folio_mapping`
  (`mm/cache/filemap.rs`) are safe and return `&Inode` and
  `&AddressSpace`, on which the safe `superblock()` and `i_mapping()`
  read dropped fields (`doc/UNSAFE.md` rule 4); a doc comment alone
  restricts the callers, which comply. Return views limited to the
  fields with no drop glue; RCU-mode `permission` and `get_link` take
  the view.
- **mm: brk ignores mlockall; mlock locks special mappings** (C1).
  `brk_grow` (`mm/vma/syscall.rs`) extends the heap by `set_end` or a
  new VMA without `def_flags`, counting `add_total_vm` only: MCL_FUTURE
  does not cover the heap, a locked heap grows with no locked_vm, no
  RLIMIT_MEMLOCK check and no populate, and a later shrink subtracts
  pages never added (`munmap_locked`). Linux: check_brk_limits,
  do_brk_flags. `mlock_fixup`, `mmap_apply_lock_flags` and
  `sys_mlockall` lock and count `VmFlags::SPECIAL` mappings, which Linux
  skips (vma_supports_mlock). In brk check `memlock_ok` (EAGAIN keeps
  the break), add `def_flags`, count and populate; skip special VMAs.
- **mm: exec's pages and fork's copies of pinned pages are not charged**
  (C1). `copy_page_range` (`mm/vma/memory.rs`) and exec's `user_frame`
  (`task/exec.rs`: image pages, the stack, the sigpage) call
  `alloc_user` where every other user page comes from
  `alloc_user_charged` (`mm/vma/fault.rs`): such pages carry no memcg,
  so memory.current and memory.max miss them and memcg reclaim cannot
  take them. Linux charges both (folio_prealloc; exec's pages come by
  the fault path). Use `alloc_user_charged(ChargeKind::Anon)`; a failed
  charge is ENOMEM.
- **mm: mincore reports mapped pages only** (C1). `mincore_chunk`
  (`mm/vma/syscall.rs`) takes residency from `memory::resident`: present
  PTEs and huge PMDs. Linux also reports a file page that is in the page
  cache though unmapped (__mincore_unmapped_range, mincore_page) and a
  swap entry whose page is in the swap cache (mincore_swap), and answers
  "all resident" to a caller who neither owns nor may write the file
  (can_do_mincore). Look both caches up for absent entries; add
  can_do_mincore.
- **mm: mlockall changes def_flags before the limit check and returns
  EAGAIN** (C1). `sys_mlockall` (`mm/vma/syscall.rs`) clears and sets
  `def_flags` before it tests RLIMIT_MEMLOCK, against locked_vm plus the
  pages to lock, and fails with EAGAIN having changed the mm. Linux
  tests total_vm against the limit first (MCL_CURRENT, no CAP_IPC_LOCK)
  and returns ENOMEM with nothing changed. Do the same.
- **mm: madvise returns ENOMEM for a failed split** (C1). `update_flags`
  (`mm/vma/madvise.rs`) passes the ENOMEM of `split_at_checked` (map
  count, allocation) on through `vma_advise`. Linux madvise_vma_behavior
  turns it into EAGAIN: ENOMEM from madvise means addresses that are not
  mapped. Map it on the flag-update path.
- **mm: swapoff gives up with ENOMEM after a fixed number of passes**
  (C1). `try_to_unuse` (`mm/reclaim/swap/swap_state.rs`) runs a bounded
  loop, then returns ENOMEM, and stops early for a fatal signal only.
  Linux try_to_unuse retries without bound (an mm it could not pin frees
  its swap in exit_mmap) and returns EINTR for any pending signal. Loop
  until the area is unused, rescheduling between passes; the bound also
  hides any leaked swap count, which would then be an interruptible
  hang.
- **mm: swapon ignores the header's bad-page list** (C1). `parse_header`
  (`mm/reclaim/swap/swapfile.rs`) checks magic, version and last page;
  nothing reads `nr_badpages`. Linux read_swap_header returns EINVAL for
  a regular file that lists bad pages and for a count above
  MAX_SWAP_BADPAGES, and setup_swap_map marks each listed slot of a
  device unusable. Do both, in `parse_header` and `SwapMap::new`.
- **mm: swapon turns every lookup error into ENOENT** (C1). `sys_swapon`
  (`mm/reclaim/swap/swapfile.rs`) maps the error of `path_lookup` to
  ENOENT, hiding ENOTDIR, EACCES, ELOOP and ENAMETOOLONG; Linux returns
  file_open_name's error. Propagate it.
- **mm: a forced remote access cannot fault in a PROT_NONE page** (C1).
  `remote_vma` (`mm/vma/remote.rs`) admits a forced access (ptrace,
  /proc/pid/mem) to any VMA, but `fault_in` brings an absent page in by
  `handle_mm_fault`, whose `find_area` (`mm/vma/fault.rs`) applies the
  VMA's protection: EFAULT. Linux faults it in under FOLL_FORCE
  (check_vma_flags, given VM_MAYREAD). Give the fault path a forced mode
  for `remote.rs` alone.
- **mm: vm.dirty_writeback_centisecs 0 runs the flusher every tick**
  (C1). `interval` (`mm/cache/writeback.rs`) clamps 0 to one centisecond
  and `wb_workfn` re-arms while younger dirty data remains. Linux takes
  0 as periodic writeback off (wb_workfn, wb_check_old_data_flush). At 0
  do not re-arm and skip the old-data pass.
- **mm: `XArray::store` trusts node pointers from a safe closure** (C1).
  `XArray::store` (`mm/cache/xarray.rs`) is a safe pub fn that links,
  and later frees, whatever `NonNull<Node>` its `alloc` closure returns;
  `Preload::take` is pub too, so safe code can hand one node in twice
  (`doc/UNSAFE.md` rule 4). Linux nodes come from the xa_state's own
  preallocation (xas_nomem). Take `Option<&mut Preload>`, or a node
  handle only `xarray.rs` can make.
- **mm: a page's mapping word becomes a reference with no page reference
  proven** (C1). `Page::get_anon_vma` (`mm/alloc/page.rs`) is safe and
  takes an `Arc` count from the mapping word; with no reference on the
  page a racing free drops that count first (`put_mapping`) and slab
  reuses the word. `rmap_walk` (`mm/vma/rmap.rs`) and
  `filemap::folio_mapping` (`mm/cache/filemap.rs`) are safe, take a
  physical address and say "the caller holds a reference" in prose
  (`doc/UNSAFE.md` rule 4). Linux folio_get_anon_vma takes rcu_read_lock
  and atomic_inc_not_zero. Take `&Folio` or `&FolioLock` as the proof,
  or make them `unsafe fn`.
- **mm: safe functions free or unref through a raw pointer or integer**
  (C1). `slab::kfree` and `KmemCache::free` (`mm/alloc/slab.rs`) are
  safe pub fns that free any `*mut u8`; `put_mapping`
  (`mm/alloc/page.rs`) drops an `Arc` count at any odd word; `SlabPages`
  is a safe trait whose results unsafe code trusts (`doc/UNSAFE.md` rule
  4; `heap::kfree` above them is an `unsafe fn`). Make the fns
  `unsafe fn` with `# Safety` and the trait an `unsafe trait`.
- **task: `schedule` loses a pending NEED_RESCHED when it does not
  switch** (C1). `schedule` (`task/sched/core.rs`) clears
  TIF_NEED_RESCHED before it takes the run-queue lock and returns early
  when a wakeup already made the task RUNNING, so a `resched_curr`
  request made before that (a higher-class wakee, stopper work, a
  used-up slice) is lost and a SCHED_FIFO task runs on until it blocks
  or is throttled. Linux __schedule clears it after pick_next_task,
  under the rq lock. Clear it under the lock on the switching path only;
  on the early return leave it set, or pick (`yield_cpu`).
- **task: exit does not signal a newly orphaned, stopped process group**
  (C1). `exit_notify` and `reparent_children` (`task/exit.rs`) have no
  kill_orphaned_pgrp step; `pgrp_orphaned` (`task/pgrp.rs`) serves
  `stop::stop_applies` alone, so jobs stopped under an exiting shell
  stay stopped. Linux exit_notify and reparent_leader send SIGHUP, then
  SIGCONT, to a group the exit orphans that has a stopped member. Port
  kill_orphaned_pgrp, under TASKLIST.
- **task: waitid reports si_uid 0 for exited and trapped children**
  (C1). `chld_info` (`task/proc.rs`) hard-codes uid 0 for the zombie and
  CLD_TRAPPED reports of `waitid_try_collect`; only the job-control
  report passes the uid. Linux wait_task_zombie and wait_task_stopped
  give the child's real uid as the caller's user namespace sees it. Pass
  it in.
- **task: wait4 of INT_MIN is ECHILD** (C1). `sys_wait4`
  (`task/proc.rs`) hands `i32::MIN` to `wait_target`; Linux kernel_wait4
  returns ESRCH first. Add the test.
- **task: futex argument checks differ** (C1). In `task/futex.rs`:
  `futex_wake` returns 0 for a count of zero or less before it validates
  the key (Linux futex_wake validates, then wakes one waiter);
  `sys_futex` honours FUTEX_CLOCK_REALTIME on every command (Linux
  do_futex: ENOSYS but for WAIT_BITSET, WAIT_REQUEUE_PI and LOCK_PI2);
  `sys_futex_waitv` rejects a bad clockid with a NULL timeout (Linux
  checks it only with one). Follow Linux in each.
- **task: PTRACE_LISTEN unfreezes the tracee without the SIGKILL
  wakeup** (C1). A SIGKILL sent while `ptrace_check_attach` holds the
  tracee frozen is left to the unfreeze (`signal_wake_up` ends the stop
  only of a task not frozen); `ptrace_listen` (`task/ptrace.rs`) clears
  PTRACE_FROZEN itself and disarms the `Frozen` guard, whose drop makes
  that check, so the tracee sleeps on with SIGKILL pending. Linux runs
  ptrace_unfreeze_traced after every request. Repeat the guard's
  `fatal_pending` check (end the stop, wake) inside `ptrace_listen`'s
  siglock section.
- **task: ptrace attach and seize accept what Linux refuses** (C1).
  `ptrace_attach` and `ptrace_seize` (`task/ptrace.rs`) attach to a
  zombie (Linux ptrace_attach: EPERM for a task with exit_state).
  `ptrace_seize` returns EINVAL for unknown options before it looks the
  task up (Linux: ESRCH first, then EIO) and ignores a non-zero addr
  (EIO); `sys_ptrace` cuts the options to 32 bits. Look the task up
  first; EIO for addr or unknown bits of the whole word; EPERM for a
  zombie, tested under TASKLIST's write lock.
- **task: a vfork parent waits unkillably** (C1). `do_clone`
  (`task/fork.rs`) waits for the child with an uninterruptible
  `Completion::wait`, as the completion is on its stack
  (`signal_vfork_done` relies on that): the parent ignores SIGKILL until
  the child execs or exits. Linux wait_for_vfork_done waits killably,
  then clears child->vfork_done under task_lock, which
  complete_vfork_done takes too. Do the same, with a lock both sides
  take.
- **task: setreuid and setresuid leave fsuid alone unless an effective
  id is given** (C1). `apply_resuid` and `apply_resgid` (`task/cred.rs`)
  set fsuid or fsgid only with an effective id, so after setfsuid a
  `setresuid(r, -1, -1)` keeps the old fsuid. Linux __sys_setreuid,
  __sys_setresuid and the gid twins set fsuid = euid whenever they pass
  the no-change return. Set it unconditionally there.
- **task: a failed clone TID write prints to the kernel log** (C1).
  `do_clone` and `install_clone_tid_ptrs` (`task/fork.rs`) and
  `write_child_tid_if_needed` (`task/sched/core.rs`) call `printkln!`,
  with no rate limit, when the user's parent_tid or child_tid pointer
  cannot be written: any user can flood the log. Linux kernel_clone and
  schedule_tail ignore put_user's result. Delete the prints.
- **task: getgroups builds its reply with an infallible allocation**
  (C1). `sys_getgroups` (`task/id.rs`) collects the group list into a
  `Vec` inside `with_current_cred`; its size follows an earlier
  setgroups, up to NGROUPS_MAX entries, and a failed allocation panics
  where `sys_setgroups` uses `try_vec`. Linux groups_to_user copies from
  the list. Copy from the slice, or from a `try_vec` buffer.
- **task: `OwnCell::replace`'s contract is not established** (C1).
  `OwnCell::replace` (`task/mod.rs`) needs no reference from `get` to be
  live, but the safe `TaskLock::set_mm`, `set_files`, `set_fs`,
  `set_nsproxy`, `set_sysvsem` and `set_mempolicy` vouch only for the
  lock and the owner rule, and the `# Safety` of `Task::mm`, `files` and
  `fs` never tells the owner to end its borrow first (`doc/UNSAFE.md`
  rules 3 and 4). `OwnCell<T>` is `Sync` for `T: Send` though owner and
  lock holders share `&T` (rule 5). Add the borrow clause to the
  accessors, or return clones only; cite it at the setters; bound the
  impl by `T: Send + Sync`.
- **task: `task_ref` and `current_pt_regs` assume how the `Task` was
  made** (C1). `task_ref` (`task/tasklist.rs`) takes an `Arc` count on
  any `&Task` but `INIT_TASK`, yet `Task::boot` (`task/mod.rs`) is a pub
  const fn and tests build tasks on the stack. `current_pt_regs`
  (`task/current.rs`) is safe and returns a `&'static UserFrame` below
  `kstack_top`: live stack for a kernel thread, and `INIT_TASK`'s
  `kstack_top` is 0 (`doc/UNSAFE.md` rule 4). Keep `Task::boot` to the
  static and an `Arc`-returning test helper; assert in `current_pt_regs`
  (`PF_KTHREAD` or `kstack_top`).
- **signal: SA_RESETHAND is accepted and never honoured** (C1).
  sigaction stores `sa_flags` as given and `signal/` has no SA_RESETHAND
  (SA_ONESHOT) constant: the handler stays installed after a delivery.
  Linux get_signal resets it to SIG_DFL under siglock. Add the constant;
  reset the action in `get_signal_to_deliver` (`signal/deliver.rs`),
  before the frame is built.
- **signal: init's signal protection ignores ptrace** (C1). `drops`
  (`signal/send.rs`) applies `init_ignores` to a traced task too, so a
  traced init's SIG_DFL signals never reach the tracer and
  PTRACE_ATTACH's SIGSTOP to init is dropped: the attach never stops.
  Linux sig_ignored returns false for a traced task (SIGKILL apart)
  before sig_task_ignored. `send_task_in` clears SIGNAL_UNKILLABLE for a
  forced signal with no ptrace test (Linux force_sig_info_to_task:
  `!t->ptrace` or the exit variant). Skip `init_ignores` for a traced
  target; test ptrace before `clear_unkillable`.
- **sync: the safe `WaitQueue` link API has unchecked preconditions**
  (C1). `add_wait_queue` and `prepare_to_wait` (`sync/waitqueue.rs`)
  keep a raw queue pointer in the entry, which `WaitEntry::drop`
  dereferences, while `WaitQueue::drop` only debug-asserts that it is
  empty. `WaitQueue::link` tests `is_queued` under its own lock, then
  writes the `flags` cell and pushes with no `Link::claim`, and
  `WaitEntry` is `Sync`: two queues can link one entry at once. A
  func-less entry holds a raw `current()` pointer and is `Send`
  (`doc/UNSAFE.md` rules 4 and 5). Linux has __wake_up_pollfree for a
  queue that dies first. Claim the entry (a compare-and-swap of `wq`)
  before linking; detach or assert in `WaitQueue::drop`; hold a task
  reference, or keep func-less entries to stack pins.
- **time: timerfd and clock_gettime errnos for a wrong fd and a bad
  pointer** (C1). In `time/time_syscall.rs`: `sys_timerfd_settime` and
  `sys_timerfd_gettime` return EBADF for a file that is not a timerfd
  (Linux do_timerfd_settime, do_timerfd_gettime: EINVAL);
  `sys_timerfd_gettime` and `sys_clock_gettime` test the user pointer
  (`user_ok`) before they resolve the fd or the clock, so with both bad
  they return EFAULT (Linux: EBADF or EINVAL). Return EINVAL; resolve
  first.
- **time: a HARD timer's self-delete check compares task ids** (C1).
  `TimerBase::run` (`time/timer.rs`) records `current_tid()` as the
  runner and `TimerList::del_timer_sync_count` skips its wait for a
  caller with that id. On a HARD base the runner is the task the tick
  interrupted, and every idle task has tid 0: a delete from interrupt
  context on one idle CPU does not wait for a callback running on
  another. No kernel caller does that; `hk_timer_new`
  (`module/drv_exports/sync.rs`) opens it to modules. Linux
  __timer_delete_sync has no self exemption. For a HARD base compare its
  CPU with this one; keep the tid test for the SOFT base.
- **arch: asm blocks clobber inputs through `lateout` and undeclared
  registers** (C1). `psci_cpu_on` (`arch/aarch64/power.rs`) declares
  `lateout("x0")`, which may share its register with an input, and
  writes x0 before it reads the inputs; `load_gdt_raw`
  (`arch/x86_64/cpu.rs`) writes its `lateout` `tmp` before it reads
  `ds`; `shutdown` and `reboot` write x0 and issue `hvc` with no
  register declared, under `nomem` (`doc/UNSAFE.md` rule 10). Linux
  __arm_smccc_hvc takes its arguments in x0-x3. Bind the PSCI arguments
  to fixed registers (`inout("x0")`), make `tmp` an `out`, declare x0-x3
  clobbered and drop `nomem`.
- **arch: safe setters install pointers the kernel later dereferences**
  (C1). `set_gs_base` (`arch/x86_64/percpu.rs`), `set_kernel_stack`
  (`arch/x86_64/cpu.rs`), `PerCpuOps::set_current_task_ptr` and
  `PerCpuCommon::set_curr` (the word `current()` turns into `&Task`,
  `task/current.rs`) and `UserPteOps::free_table_frame` (`arch/mod.rs`)
  are safe fns of an integer that is later dereferenced or freed; their
  SAFETY comments state the caller's duties (`doc/UNSAFE.md` rules 3 and
  4). aarch64's `set_tpidr_el1` is an `unsafe fn`. Make each an
  `unsafe fn` with `# Safety`, or private to its caller; keep `curr` as
  an `AtomicPtr<Task>`.
- **arch: port I/O is a safe fn to any port, also in the module ABI**
  (C1). `outb`, `outw`, `outl` and the reads (`arch/x86_64/io.rs`) are
  safe pub fns, and `abi/syms.rs` declares `hk_ioport_inb` and
  `hk_ioport_outb` (`module/drv_exports/dma.rs`) `safe fn`, though a
  write to the PCI conf1 ports reaches BARs and bus mastering
  (`doc/UNSAFE.md` rule 4); MMIO needs the `unsafe` `IoMem::new`. Linux
  claims a port range first (__request_region). Add a port-range type
  with an `unsafe` constructor and safe methods; make the raw fns and
  the ABI symbols `unsafe`. The callers are spread over pic, serial,
  vgacon and acpi.
- **arch: integers are cast to pointers with `as` outside rule 7's
  chokepoints** (C1). `doc/UNSAFE.md` rule 7 keeps integer-to-pointer
  conversion to `phys_to_virt`, `ioremap` and `cpu::PerCpu::at`.
  `current` (`task/current.rs`), `sync/lockdep.rs`,
  `arch/aarch64/percpu.rs` (TPIDR_EL1) and x86's `fpu.rs`, `context.rs`
  and `interrupts.rs` cast the current-task word, kernel stack tops,
  frame pointers and save areas with `as` and dereference them. `as`
  exposes provenance, so this is conformance, not UB. Keep typed
  pointers where the value is one (`AtomicPtr<Task>`, `*mut u64` stack
  tops) and add the true register and stack boundaries to rule 7. The
  timer-data cast has its own entry (C4).
- **hw: swiotlb `unmap` and the syncs are safe but copy on the caller's
  word** (C1). `swiotlb::map` (`hw/swiotlb.rs`) is `unsafe`, but
  `unmap`, `sync_for_cpu` and `sync_for_device` are safe pub fns: for
  any address they look up the slot's recorded buffer (`orig_of` proves
  only that the slot is mapped) and copy to or from it, so a stale
  address after the slot's reuse writes another mapper's buffer
  (`doc/UNSAFE.md` rule 4). Their only callers are the `unsafe`
  `DirectDmaOps` methods (`hw/dma.rs`). Make them and the `Pool` methods
  `unsafe fn` under the `DmaOps` contract.
- **io: io_uring CLOSE ignores file_index** (C1). `prep_close`
  (`io/io_uring/ops.rs`) keeps `sqe.fd` only and refuses
  IOSQE_FIXED_FILE, so liburing's close_direct (fd 0, file_index the
  slot plus one) closes the task's fd 0 and leaves the slot that
  `Submit::fixed_install` filled. Linux io_close_prep rejects the unused
  fields and an fd given with a file_slot, and io_close removes the
  fixed slot. Do the same.
- **io: io_uring preps accept SQE fields and flags nothing implements**
  (C1). `SQE_VALID_FLAGS` (`io/io_uring/req.rs`) includes
  IOSQE_BUFFER_SELECT with no provided buffers (Linux io_init_req:
  EOPNOTSUPP for an opcode without buffer_select); `prep_accept` ignores
  file_index, the ioprio flags, len and buf_index, `prep_send` and
  `prep_recv` the ioprio flags (Linux io_accept_prep: EINVAL);
  `prep_async_cancel` reads the ALL flag alone, so FD, ANY and OP act as
  a user_data match (Linux io_async_cancel_prep: EINVAL for unknown
  flags). Validate per opcode until each feature exists; compare the
  field checks of `prep_poll_add` and `prep_timeout` with Linux's too.
- **io: IORING_FEAT_SUBMIT_STABLE is set but user memory is read after
  submit returns** (C1). `FEATURES` (`io/io_uring/mod.rs`) has the bit,
  yet `issue_statx` (path), `issue_connect` (sockaddr), `issue_sendmsg`
  and `issue_recvmsg` (msghdr, iovecs) in `io/io_uring/ops.rs` read user
  memory at issue: in a worker, for an IOSQE_ASYNC or linked request,
  after io_uring_enter returned. Linux copies at prep (io_statx_prep,
  io_connect_prep, io_sendmsg_prep; accept's addrlen is read at issue
  there too). Copy at prep, or drop the bit.
- **io: any thread's exit cancels its armed io_uring polls and
  timeouts** (C1). `Tctx::cancel` (`io/io_uring/tctx.rs`) runs
  `cancel_deferred` and `cancel_armed` whatever its argument, and
  `task/exit.rs` calls `task_cancel(false)` for every thread: a thread
  that arms a poll and exits gets ECANCELED. Linux
  io_uring_cancel_generic cancels only tracked (inflight) requests at a
  plain thread exit, all of them at exec and group exit. Honour the
  argument; that needs a completion path for requests whose submitter
  has exited (Linux fallback work).
- **io: ASYNC_CANCEL does not find requests on io-wq** (C1).
  `issue_async_cancel` (`io/io_uring/ops.rs`) searches armed polls and
  timeouts (`cancel_polls`, `cancel_timeouts`); what would block waits
  in an io-wq worker (io_uring gaps), so a pending recv, read or accept
  is ENOENT and keeps running. Linux io_try_cancel dequeues pending work
  with ECANCELED and signals a running worker (io_wq_cancel_cb). Add a
  match-and-cancel to `io/io_uring/iowq.rs`; call it from
  `issue_async_cancel` and `Tctx::cancel`.
- **io: io_uring file registration stops at 32768 and skips
  RLIMIT_NOFILE** (C1). `read_user_fds` (`io/io_uring/mod.rs`) caps at
  `IORING_MAX_FIXED_FILES`, 1 << 15, with no rlimit test. Linux
  io_sqe_files_register allows 1 << 20 and returns EMFILE past
  RLIMIT_NOFILE. Raise the constant; add the test.
- **io: timerfd, pidfd, signalfd and fanotify files are opened
  O_RDONLY** (C1). `create_timerfd` (`time/timerfd.rs`), `pidfd_file`
  (`task/pidfd.rs`), `io/signalfd.rs` and `io/fanotify.rs` start their
  file flags from O_RDONLY; Linux opens them O_RDWR (timerfd_create,
  pidfs_alloc_file, do_signalfd4, fanotify_init), which F_GETFL and
  fdinfo show. Use O_RDWR; a write to one with no write op must stay
  EINVAL, not EBADF.
- **tty: a session leader's exit hangs up a pty** (C1).
  `disassociate_ctty` (`tty/jobctrl.rs`) calls `Tty::hangup` for any tty
  on exit. Linux does that for non-pty drivers only
  (tty_vhangup_session); for a pty it sends SIGHUP to the foreground
  group, with SIGCONT only when not exiting, and the tty stays usable.
  Here the processes that outlive the leader on a pty slave get EIO, and
  the session the hangup's SIGHUP and SIGCONT. Branch on the driver type
  as Linux.
- **tty: N_TTY takes NUL for a disabled START or STOP; EOL2 and ECHONL
  differ** (C1). `flow_ctrl` (`tty/n_tty.rs`) compares each byte under
  IXON with `c_cc[VSTART]` and `c_cc[VSTOP]` with no test for 0, the
  disabled value, so with stop undefined an input NUL stops output and
  is swallowed (Linux n_tty_set_termios clears __DISABLED_CHAR from
  char_map). `canon_char` ends a line on VEOL2 without IEXTEN and echoes
  the EOL characters under ECHONL alone (Linux n_tty_receive_char_canon:
  IEXTEN; ECHO). Fix each test.
- **tty: a non-blocking N_TTY read and poll miss input still in the flip
  buffer** (C1). `read` (`tty/n_tty.rs`) returns EAGAIN and `poll_in`
  reports nothing while bytes the peer wrote wait for the flip work;
  only the `other_closed` path flushes, and nothing in N_TTY calls
  `flip::flush_work` (`tty/flip.rs`). Linux n_tty_read and n_tty_poll
  call tty_buffer_flush_work first, so a write then a non-blocking read
  on a pty pair always sees the data. Flush in `read`, no lock held,
  before the checks; give poll a sleepable flush step.
- **tty: `VtTtyDriver::resize` holds the leaf `VC_TABLE` across
  `default_size`** (C1). The `VC_TABLE.lock()` guard in the `if let`
  scrutinee of `VtTtyDriver::resize` (`tty/vt/mod.rs`) lives through the
  block, where `default_size` takes `FB_CON.state` (`gfx/fbcon.rs`) or
  `VGA_CON.state` (`arch/x86_64/vgacon.rs`), though `doc/LOCKING.md` 3.9
  lists `VC_TABLE` as a leaf. No path takes them the other way round.
  Clone the `Arc<Vc>` into a `let` first, as the function's second
  section does.
- **tty: VT ioctls hand-roll byte-slice casts** (C1).
  `con_get_uniscrnmap` and `con_set_uniscrnmap` (`tty/vt/font.rs`) and
  the diacritic-table copies of `tty/vt/keyboard.rs` build byte slices
  with `from_raw_parts` over `[u16; 256]`, `KbDiacr` and `KbDiacrUc`
  (both `pod!`, `tty/vt/keymap.rs`), where `pod::slice_bytes` and
  `slice_bytes_mut` do it safely (`doc/UNSAFE.md` rule 2). Use them.
- **block: a GPT is rejected when the protective MBR's size differs from
  the disk's** (C1). `pmbr_valid` (`block/part/efi.rs`) wants the 0xEE
  record's size to be 0xFFFFFFFF or the disk size less one, and
  `msdos_partition` (`block/part/msdos.rs`) declines 0xEE tables, so an
  image copied to or grown on a larger disk shows no partitions. Linux
  is_pmbr_valid only logs the mismatch. Accept any size; update the unit
  test.
- **seccomp: a NULL filter program is EINVAL** (C1).
  `set_seccomp_filter` (`seccomp/syscall.rs`) returns EINVAL for a NULL
  sock_fprog and checks no_new_privs and CAP_SYS_ADMIN (EACCES) before
  it copies. Linux seccomp_prepare_user_filter copies first (EFAULT),
  then seccomp_prepare_filter checks the length (EINVAL), then the
  privilege; a probe with a NULL program expects EFAULT. Follow that
  order.
- **keys: add_key never updates or replaces an existing key** (C1).
  `sys_add_key` (`keys/syscall.rs`) always allocates a key and links it;
  `Key::keyring_add` (`keys/key.rs`) dedups by serial only, so a
  repeated add_key of one name returns new serials, leaves the old keys
  linked and uses up the user's quota (EDQUOT). Linux
  __key_create_or_update updates the key of that type and description in
  the keyring (find_key_to_update), or __key_link displaces it. Do so
  under the keyring's write lock.
- **keys: keyctl revoke, invalidate, search and chown differ** (C1).
  `keyctl_revoke` and `keyctl_invalidate` (`keys/keyctl.rs`) need
  SETATTR; Linux keyctl_revoke_key needs WRITE, else SETATTR, and
  keyctl_invalidate_key SEARCH. `keyctl_search` and `sys_request_key`
  (`keys/syscall.rs`) succeed though the destination keyring did not
  resolve or link (Linux returns the error). `Key::chown`
  (`keys/key.rs`) leaves the quota charged to the old owner
  (`quota_uid`; Linux keyctl_chown_key moves it). Follow Linux in each.
- **ipc: the first SysV IPC id is index 1** (C1). `IpcIdsInner::new`
  (`ipc/util.rs`) starts `last_idx` at 0 and `IpcIds::alloc_id` searches
  from `last_idx + 1`, so index 0 is used only after a wrap. Linux
  ipc_init_ids starts last_idx at -1: the first shmget, semget or msgget
  returns id 0. Represent "none given yet"; keep the seq-on-wrap rule;
  fix the unit test.
- **module: loader helpers dereference raw pointers from safe fns**
  (C1). `set_err` (`module/mod.rs`) is a safe fn that writes through its
  `*mut i32`; `KernelSymbol` (`abi/module.rs`) has pub raw fields and a
  safe `name_str` that runs `CStr::from_ptr` on `name` (`doc/UNSAFE.md`
  rule 4), and `extract_module_exports` (`module/elf.rs`) calls it on
  `__ksymtab` entries unchecked. Make `set_err` `unsafe`; make the
  fields private or `name_str` `unsafe`. Bounding `name` to the module's
  regions is hardening past Linux (verify_exported_symbols trusts it).
- **module: ABI output buffers become `&mut` slices over uninitialized
  memory** (C1). `hk_copy_from_user` (`module/drv_exports/sync.rs`),
  `hk_get_random_bytes` (`module/drv_exports/mod.rs`),
  `hk_iov_src_copy_from` (`module/drv_exports/chardev.rs`), `hk_bh_read`
  (`module/blk_exports.rs`) and `hk_bio_fill_segs`
  (`module/drv_exports/blk.rs`) ask for a "writable" pointer and build a
  `&mut` slice over it; `copy_val_from_user`
  (`modules/hk_mod/uaccess.rs`) passes `MaybeUninit::uninit()`, so a
  reference to uninitialized bytes is formed (`doc/UNSAFE.md` rule 3:
  the `# Safety` text lacks the precondition). Require initialized
  memory and zero it in the wrapper, or write through raw pointers.
- **module: handles made from `&T` are turned back into `Arc`** (C1).
  `ModBusOps::matches` and `uevent`, `call_devnode`
  (`module/drv_exports/dev.rs`) and `ModNetDevOps::open`
  (`module/drv_exports/net.rs`) hand modules `ptr::from_ref` of a
  `&Device`, `&Driver` or `&NetDevice`; `hk_device_get`,
  `device_arc_borrow`, `driver_arc_borrow` and `hk_netif_receive_skb`
  then run `Arc::increment_strong_count` or `Arc::from_raw` on such a
  handle (`tramp_matches`, `modules/hk_mod/dev.rs`), reaching the counts
  outside the reference's provenance (`doc/UNSAFE.md` rule 7). Linux:
  ArcBorrow. Give the `BusOps`, `ClassOps` and `NetDeviceOps` methods
  `&Arc<T>` and pass `Arc::as_ptr`, as `probe` does.
- **util: `WeakList` pushes are safe but rely on the item's `Drop`**
  (C1). `WeakEntry::get` (`util/list.rs`) returns `&Item` from a list
  that holds only a `Weak`; that is sound only if every item unlinks
  itself under the list's lock first thing in its `Drop`, a contract
  `push_back` and `push_front` (safe, for any `Adapter`) keep in prose
  (`doc/UNSAFE.md` rule 4). Users: `fs/superblock.rs`,
  `net/unix/mod.rs`, `module/fs_bridge.rs`. Make the pushes `unsafe fn`,
  or bound the item by an `unsafe trait` with that contract.

### C2 hygiene
- **mm: `Gfp` and the `AS_*` flags are raw `u32`** (C2). `Gfp(pub u32)`
  (`mm/alloc/page_alloc.rs`; `util/kalloc.rs` reads and builds the raw
  word) and the `AS_*` flags of `AddressSpace` (`mm/cache/filemap.rs`;
  set by ramfs, tested by `/proc/<pid>/smaps`), where STYLE asks for
  bitflags. Convert; make the `Gfp` field private.
- **fs: the `fs/posix_lock.rs` module doc says POSIX locks go on exec**
  (C2). The header says locks "ARE released on exec()" and belong to
  (inode, PID) pairs; the owner is the descriptor table
  (`current_owner`), so they survive exec and go when that table closes
  the file, as Linux (locks_remove_posix). Correct the doc.
- **doc: `doc/LOCKING.md` section 2 misstates the IrqSpinlock rules**
  (C2). Key Rule 1 calls IrqSpinlock innermost, then says to acquire it
  first, while the order list nests IrqSpinlocks under Spinlocks. "Why
  IrqSpinlock → TASKLIST is Safe" argues from the local CPU alone; it
  holds only for an IrqSpinlock never taken in hardirq (`FOwner.st`,
  `io/fasync.rs`). Cross-CPU Calls says TASKLIST is taken under
  run-queue locks, which 3.1 denies. The code is right. State lockdep's
  rule (no IRQ-unsafe lock under a lock taken in hardirq), name the
  hardirq-never condition, delete the run-queue claim.

### C3 shared helpers
- **cgroup: `io.max` has a device-number type of its own** (C3).
  `cgroup/io.rs` defines `DevId = u64` with `make_dev` and
  `dev_major_minor` (major in the high half) beside
  `fs::chardev::DevId`, Linux's dev_t, so `MAJ:MIN` values past the
  dev_t widths are stored as given. Key the limits by
  `fs::chardev::DevId` (`try_new`: EINVAL, as Linux's lookup of the
  disk fails).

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
  (C4). `nproc_exec_check`, `exec_replace_image`,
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
  outside callers; `io/aio/kiocb.rs` shares the name. Call the fs
  helpers; rename.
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
- **arch/aarch64: ASID slots are inline per-CPU arrays** (C4).
  `AsidAlloc.active` is a `[ActiveSlot; NR_CPUS]` (cache-line padded)
  and `Inner.reserved` and `flush_pending` are `[_; NR_CPUS]`, against
  rule 11 of `doc/LOCKING.md` 5.4 (per-CPU data lives in the per-CPU
  areas). Linux: `DEFINE_PER_CPU(atomic64_t, active_asids)` and
  `reserved_asids`. Move them to `percpu!` variables.
- **arch: arm64 PL011 base is hard-coded** (C4).
  `arch/aarch64/serial.rs`: `PL011_PHYS` is QEMU virt's address, used
  for the boot console and to recognize the port in TIOCSSERIAL,
  although the device tree gives the base (Linux earlycon from
  /chosen/stdout-path, of_setup_earlycon). Take the base from the DT
  stdout node; the console is set up before the device tree is read, so
  this reorders early boot.
- **task: every exit scans the task table for tracees** (C4).
  `exit_ptrace` (`task/ptrace.rs`) walks every task under TASKLIST's
  read lock to learn whether the exiting one traces any, and
  `detach_live` rescans under the write lock per tracee. Linux keeps a
  per-tracer list (ptrace_link) and exit_ptrace tests list_empty. Keep a
  per-tracer list or count, maintained by `set_tracer` under TASKLIST's
  write lock.
- **ipc: sempid is stored translated; msg and shm translate at read**
  (C4). `sys_semtimedop`, `semctl_setval`, `semctl_setall` and
  `exit_sem` (`ipc/sem.rs`) store `pid::vnr` of the caller in
  `PerSem.pid`, and GETPID (`semctl_get_single`) returns it as is, so a
  reader in another pid namespace sees the writer's number;
  `fill_msqid64_ds` and `fill_shmid64_ds` keep the global pid and
  translate when read, as Linux does with struct pid (ipc_update_pid;
  GETPID: pid_vnr). Store the global tgid in `PerSem.pid` and
  `SemQueue.pid`; translate in `semctl_get_single`.
- **util: `RcuList::replace` leaves the replaced entry looking listed**
  (C4). `RcuList::unlink` (`util/rculist.rs`) poisons the removed link's
  `prev` (`unhash`) so writers see it gone at once; `replace` relinks
  the neighbours only, and the old entry's `Link::is_listed` stays true
  until its grace-period reset, which would mislead a caller that gates
  the unsafe `remove` on it. Linux list_replace_rcu ends with
  `old->prev = LIST_POISON2`. Unhash in `replace`; add a host test.
  `net/inet/fib.rs` is the caller.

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
  `sys_sched_yield`; `task/current.rs` holds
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
  `arch/`** (C5). ACPI is split between `hw/acpi/` and
  `arch/x86_64/acpi.rs`, device tree between a near-empty `dt/` and
  `arch/aarch64/dtb.rs`, each compiled dead on the other arch under a
  whole-module `expect(dead_code)`; the x86 8250 UART
  (`arch/x86_64/serial.rs`) has `asm!` port access of its own beside
  the arch's port I/O helpers. Put each under its arch, splitting
  `arch/x86_64/` (past the spill size) into `apic/` and `acpi/`; state
  the rule in `DESIGN.md`.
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
- **tree-wide: pub items used only in their own file** (C5). The crate
  is a binary, so no lint flags a `pub` or `pub(crate)` item whose only
  users are in its file (`syslog_read`, `LogBuf` in `kmsg.rs`;
  `UnpublishedTask` in `task/fork.rs`; `pci_write8`, `assign_bar` in
  `hw/pci/mod.rs`); the real surface of each module is hidden. Narrow
  visibility per subsystem once its files have their final places (after
  the splits and moves of this phase), largest files first.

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
- **io: io_uring allocates the io-wq work item when a request is
  queued** (C6). `iowq::Work::slot` (`io/io_uring/iowq.rs`) is a second
  allocation per queued request or chain, so `IoRing::queue_iowq`,
  `chain`, `ArmedTail::prepare` and `IoReq::dio_reissue` can end a
  request with ENOMEM after it was accepted. Linux embeds io_wq_work in
  io_kiocb (req->work): queueing cannot fail. Box the request once with
  its work link, with the armed-request core above.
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
- **tcp orphan-cache host unit test flake** (`make test`, a minority
  of runs): `net::tcp::mem::tests::orphan_cache_from_timer` fails one
  of its `ORPHAN_CACHE` comparisons, off by one. The test reads the
  global orphan count and its cache (`net/tcp/mem.rs` `orphans`,
  `ORPHAN_CACHE`) while other tests, which run in parallel threads,
  orphan and free TCP sockets (`net/tcp/mod.rs`: `mem::Orphan`). Give
  the test counters of its own, or keep the tests that touch them
  from running at once.
- **DEB_DISK apt flake on Linux** (`check-debian-arm`, L6 disk-rw,
  seen once, on the reference Linux 6.8 under TCG, with other VMs on
  the host): `apt-get update` in `tools/debian/guest-test.sh` failed
  with "Could not resolve '10.0.2.100'", the proxy's literal address,
  seconds after dhclient had bound 10.0.2.15. No name is looked up for
  a literal, so neither DNS nor the mirror is to blame; one guess is
  getaddrinfo's AI_ADDRCONFIG check finding no IPv4 address. Cause
  unknown. The test prints the addresses, the routes and getent's
  answer to the serial log when it happens.

## No console log level

**Location**: `kmsg.rs` (`sys_syslog`), `console.rs`

Every record goes to the console whatever its level. syslog(2)'s
SYSLOG_ACTION_CONSOLE_OFF, CONSOLE_ON and CONSOLE_LEVEL check their
arguments and return 0 with no effect, and the `loglevel=` and `quiet`
boot parameters change nothing (Linux console_loglevel).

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
