//! ICMP echo ("ping") sockets: socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
//! (Linux net/ipv4/ping.c)
//!
//! Creation is allowed only to tasks whose effective group is in
//! net.ipv4.ping_group_range (default "1 0": nobody, root included; no
//! CAP_NET_RAW bypass). The local "port" is the echo identifier: bind
//! picks it (0 = next free from a rover), the kernel writes it into
//! every request, and echo replies are demultiplexed by it (plus bound
//! address and device). recvmsg returns the ICMP header and payload;
//! ICMP errors about our requests are reported like UDP (IP_RECVERR).
//!
//! ## Locking (thread context only)
//!
//! `PingSock.op` (socket lock, sleeping `sync::Mutex` as Linux lock_sock:
//! bind/connect/autobind, socket calls only) -> `PING_TABLE.lock` (spin,
//! Linux ping_table.lock, one for every namespace: identifier search and
//! insert, removal, chain writes) -> `Inet.addr`; `RxQueue` and `Sock.errq` are
//! separate leaves. Receive and error lookups walk a chain under RCU,
//! take a reference to the match under the guard and queue after
//! dropping it. A socket's table reference is released a grace period
//! after it leaves (Linux SOCK_RCU_FREE), possibly in `rcuc/N`: its
//! drop takes no sleeping lock.

use crate::mm::page_alloc::Gfp;
use crate::util::kalloc::try_arc_cyclic;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::UniqueOwner;
use crate::sync::rcu::RcuPuts;
use crate::sync::spin::Mutex;
use crate::util::rcuhlist::{HNode, RcuHList};

use crate::net::af_inet::{self, Inet, RxInfo, SOL_IP};
use crate::net::dgram::{self, RxQueue};
use crate::net::icmp::{IcmpErr, icmp_type};
use crate::net::inet::fib::RouteType;
use crate::net::inet::route;
use crate::net::ipv4::{self, IPPROTO_ICMP, Ipv4Addr, ip_checksum};
use crate::net::msg::{MSG_CONFIRM, MSG_ERRQUEUE, MSG_OOB, MSG_PROBE, MSG_TRUNC, RecvMsg, SendMsg};
use crate::net::skb::SkBuff;
use crate::net::sock::{SHUTDOWN_MASK, Sock, sf};
use crate::net::socket::{
    AF_INET, AF_UNSPEC, OptIn, OptOut, ProtoOps, SOCK_DGRAM, SOL_SOCKET, shut_bits,
};
use crate::net::{NetNamespace, udp};
use crate::util::error::KernelError;

/// ICMP header length (struct icmphdr)
const HDR: usize = 8;

/// Per-socket state protected by [`PingSock::op`] (Linux `lock_sock`).
struct PingOp {
    hashed: bool,
}

/// A ping socket
pub struct PingSock {
    sk: Sock,
    pub inet: Inet,
    /// Socket lock (Linux lock_sock, which sleeps)
    op: crate::sync::Mutex<PingOp>,
    connected: AtomicBool,
    rxq: RxQueue,
    me: Weak<PingSock>,
    /// Link on its identifier chain (Linux sk_node)
    node: HNode,
    /// Its table reference's release after a grace period (Linux
    /// SOCK_RCU_FREE's rcu head)
    rcu: RcuPuts,
}

/// Linux ping_init_sock: the effective group or a supplementary group
/// must be in ping_group_range
fn group_ok(net: &NetNamespace) -> bool {
    let (lo, hi) = net.sysctl.ping_group();
    let c = crate::task::current_cred();
    let ok = |g: u32| lo <= g && g <= hi;
    ok(c.egid) || c.groups.as_slice().iter().any(|&g| ok(g))
}

/// socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
pub fn create() -> Result<Arc<dyn ProtoOps>, KernelError> {
    let net = crate::net::current_net_ns();
    if !group_ok(&net) {
        return Err(KernelError::PermissionDenied);
    }
    // INET_PROTOSW_REUSE: identifiers are shared unless a socket clears
    // SO_REUSEADDR
    let sk = Sock::new(net, AF_INET, SOCK_DGRAM, i32::from(IPPROTO_ICMP));
    sk.set_flag(sf::REUSEADDR, true);
    Ok(try_arc_cyclic(|me| PingSock {
        sk,
        inet: Inet::default(),
        op: crate::sync::Mutex::new(PingOp { hashed: false }),
        connected: AtomicBool::new(false),
        rxq: RxQueue::default(),
        me: me.clone(),
        node: HNode::new(),
        rcu: RcuPuts::new(),
    })?)
}

impl PingSock {
    fn arc(&self) -> Arc<PingSock> {
        self.me.upgrade().expect("ping socket alive")
    }

    /// Claim echo identifier `ident` (0 = pick); caller holds `op`
    fn get_port(&self, op: &mut PingOp, ident: u16) -> Result<u16, KernelError> {
        let id = ping_get_port(&self.arc(), ident)?;
        op.hashed = true;
        Ok(id)
    }

    /// Linux inet_autobind (EAGAIN when no identifier is free)
    fn autobind(&self) -> Result<(), KernelError> {
        let mut g = self.op.lock();
        self.autobind_locked(&mut g)
    }

    /// `autobind` with `op` held
    fn autobind_locked(&self, op: &mut PingOp) -> Result<(), KernelError> {
        if self.inet.get().sport != 0 {
            return Ok(());
        }
        let id = self.get_port(op, 0).map_err(|_| KernelError::WouldBlock)?;
        self.inet.addr.lock().sport = id;
        Ok(())
    }

    fn unhash_locked(&self, op: &mut PingOp) {
        if core::mem::take(&mut op.hashed) {
            ping_unhash(self, self.inet.get().sport);
        }
    }

    /// Linux __udp_disconnect (ping uses it too)
    fn disconnect(&self) {
        let mut g = self.op.lock();
        self.connected.store(false, Ordering::Release);
        self.sk.set_bound_dev_if(0);
        let unhash = {
            let mut a = self.inet.addr.lock();
            a.daddr = Ipv4Addr::default();
            a.dport = 0;
            if !a.addr_lock {
                a.rcv_saddr = Ipv4Addr::default();
                a.saddr = Ipv4Addr::default();
            }
            !a.port_lock
        };
        if unhash {
            self.unhash_locked(&mut g);
            self.inet.addr.lock().sport = 0;
        }
    }

    /// Output route checked for broadcast permission
    fn route(
        &self,
        daddr: Ipv4Addr,
        saddr: Ipv4Addr,
        oif: u32,
        tos: u8,
        mark: u32,
    ) -> Result<route::Rtable, KernelError> {
        // Linux ping_v4_sendmsg's flowi4_init_output: the socket's
        // protocol, no ports
        let proto = u8::try_from(self.sk.protocol).unwrap_or(0);
        let mut k = self.sk.out_key(proto, 0, 0);
        (k.tos, k.mark) = (tos & 0xfc, mark);
        k.anysrc = self.inet.anysrc();
        let rt = route::output_key(&self.sk.net, daddr, saddr, oif, &k)
            .inspect_err(|e| self.sk.net.mib.route_err(e))?;
        if rt.rtype == RouteType::Broadcast && !self.sk.flag(sf::BROADCAST) {
            return Err(KernelError::PermissionDenied);
        }
        Ok(rt)
    }

    /// Destination of a send (Linux ping_v4_sendmsg; no port)
    fn dest(&self, m: &SendMsg<'_>) -> Result<Ipv4Addr, KernelError> {
        match &m.addr {
            Some(a) => Ok(af_inet::sin_parse(a, false)?.0),
            None if self.connected.load(Ordering::Acquire) => Ok(self.inet.get().daddr),
            None => Err(KernelError::DestAddrRequired),
        }
    }

    /// The echo request: the user's type/code/sequence, our identifier,
    /// a fresh checksum
    fn build(&self, user: &[u8], ident: u16) -> Result<alloc::boxed::Box<SkBuff>, KernelError> {
        let mut skb =
            SkBuff::alloc_tx(user.len(), Gfp::KERNEL).ok_or(KernelError::NoBufferSpace)?;
        skb.put_slice(user).ok_or(KernelError::NoBufferSpace)?;
        let h = skb.head_mut().ok_or(KernelError::NoBufferSpace)?;
        h[2] = 0;
        h[3] = 0;
        h[4..6].copy_from_slice(&ident.to_be_bytes());
        let c = ip_checksum(h);
        h[2..4].copy_from_slice(&c.to_be_bytes());
        Ok(skb)
    }
}

/// Bind address check (Linux ping_check_bind_addr): EINVAL if short,
/// EAFNOSUPPORT unless AF_INET (or AF_UNSPEC with INADDR_ANY),
/// EADDRNOTAVAIL for multicast, broadcast or non-local addresses
fn check_bind_addr(sk: &Sock, inet: &Inet, a: &[u8]) -> Result<(Ipv4Addr, u16), KernelError> {
    if a.len() < af_inet::SIN_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let fam = af_inet::sa_family(a)?;
    let (addr, port) = af_inet::sin_parse(a, true)?;
    if fam == AF_UNSPEC && !addr.is_unspecified() {
        return Err(KernelError::AddressFamilyNotSupported);
    }
    if addr.is_unspecified() {
        return Ok((addr, port));
    }
    match sk.net.fib.addr_type(addr) {
        RouteType::Multicast | RouteType::Broadcast => Err(KernelError::AddressNotAvailable),
        RouteType::Local => Ok((addr, port)),
        _ if inet.nonlocal_bind() => Ok((addr, port)),
        _ => Err(KernelError::AddressNotAvailable),
    }
}

impl ProtoOps for PingSock {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn sk(&self) -> &Sock {
        &self.sk
    }

    fn release(&self) {
        {
            let mut g = self.op.lock();
            self.unhash_locked(&mut g);
        }
        self.sk.set_shutdown(SHUTDOWN_MASK);
        self.rxq.clear();
        self.sk.purge_err();
        // Linux sk_common_release's sock_put: the last reference
        self.sk.free();
    }

    /// Linux ping_bind
    fn bind(&self, a: &[u8]) -> Result<(), KernelError> {
        let (addr, ident) = check_bind_addr(&self.sk, &self.inet, a)?;
        let mut g = self.op.lock();
        if self.inet.get().sport != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Address before the identifier table entry (Linux inet_bind)
        self.inet.set_saddrs(addr, addr);
        let id = match self.get_port(&mut g, ident) {
            Ok(id) => id,
            Err(e) => {
                self.inet
                    .set_saddrs(Ipv4Addr::default(), Ipv4Addr::default());
                return Err(e);
            }
        };
        let mut s = self.inet.addr.lock();
        s.sport = id;
        s.daddr = Ipv4Addr::default();
        s.dport = 0;
        s.addr_lock = !addr.is_unspecified();
        s.port_lock = ident != 0;
        drop(s);
        self.connected.store(false, Ordering::Release);
        Ok(())
    }

    /// Linux inet_dgram_connect + __ip4_datagram_connect
    fn connect(&self, a: &[u8], _nonblock: bool) -> Result<(), KernelError> {
        if af_inet::sa_family(a)? == AF_UNSPEC {
            self.disconnect();
            return Ok(());
        }
        let (daddr, dport) = af_inet::sin_parse(a, false)?;
        let mut g = self.op.lock();
        self.autobind_locked(&mut g)?;
        let rt = self.route(
            daddr,
            self.inet.get().saddr,
            self.sk.bound_dev_if(),
            self.inet.tos(),
            self.sk.mark.load(Ordering::Relaxed),
        )?;
        let mut s = self.inet.addr.lock();
        if s.saddr.is_unspecified() {
            s.saddr = rt.saddr;
        }
        if s.rcv_saddr.is_unspecified() {
            s.rcv_saddr = rt.saddr;
        }
        s.daddr = rt.daddr;
        s.dport = dport;
        drop(s);
        self.connected.store(true, Ordering::Release);
        Ok(())
    }

    fn getname(&self, peer: bool) -> Result<Vec<u8>, KernelError> {
        if peer {
            // Load `connected` (Acquire) BEFORE `inet.get()` so peer address
            // fields stored before `connected.store(true, Release)` are visible.
            if !self.connected.load(Ordering::Acquire) {
                return Err(KernelError::NotConnected);
            }
            let a = self.inet.get();
            if a.dport == 0 {
                return Err(KernelError::NotConnected);
            }
            return Ok(af_inet::sin_bytes(a.daddr, a.dport));
        }
        let a = self.inet.get();
        let addr = if a.rcv_saddr.is_unspecified() {
            a.saddr
        } else {
            a.rcv_saddr
        };
        Ok(af_inet::sin_bytes(addr, a.sport))
    }

    fn poll(&self) -> u16 {
        dgram::poll(&self.sk, self.rxq.readable())
    }

    fn shutdown(&self, how: i32) -> Result<(), KernelError> {
        self.sk.set_shutdown(shut_bits(how)?);
        if !self.connected.load(Ordering::Acquire) {
            return Err(KernelError::NotConnected);
        }
        Ok(())
    }

    fn setsockopt(&self, level: i32, opt: i32, v: OptIn) -> Option<Result<(), KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_IP => Some(self.inet.setsockopt(&self.sk, opt, v)),
            _ => Some(Err(KernelError::NoProtocolOption)),
        }
    }

    fn getsockopt(&self, level: i32, opt: i32) -> Option<Result<OptOut, KernelError>> {
        match level {
            SOL_SOCKET => None,
            SOL_IP => Some(self.inet.getsockopt(opt)),
            _ => Some(Err(KernelError::OperationNotSupported)),
        }
    }

    /// Linux ping_v4_sendmsg (after inet_sendmsg's autobind)
    fn sendmsg(&self, m: &mut SendMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        self.autobind()?;
        let len = m.data.len();
        if len > 0xffff {
            return Err(KernelError::MessageTooLong);
        }
        if len < HDR {
            return Err(KernelError::InvalidArgument);
        }
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        let user = m.data.take(len)?;
        if user[0] != icmp_type::ECHO || user[1] != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let daddr = self.dest(m)?;
        let c = udp::tx_cmsgs(&self.sk, &m.control)?;
        let a = self.inet.get();
        let oif = if c.oif != 0 {
            c.oif
        } else {
            self.sk.bound_dev_if()
        };
        let saddr = if c.saddr.is_unspecified() {
            a.saddr
        } else {
            c.saddr
        };
        // Linux ping_v4_sendmsg: a source route goes to its first hop
        let opt = c.opt(&self.inet, daddr);
        let hop = ipv4::TxOpt::first_hop(&opt, daddr);
        let tos = c.tos.unwrap_or_else(|| self.inet.tos());
        let rt = self.route(hop, saddr, oif, tos, c.sockc.mark)?;
        // Linux ping_v4_sendmsg's do_confirm (len is never 0); then
        // ip_append_data sends nothing for a probe
        if flags & MSG_PROBE != 0 {
            if flags & MSG_CONFIRM != 0 {
                route::confirm_neigh(&rt, hop);
            }
            return Ok(len);
        }
        if let Some(e) = self.sk.take_err() {
            return Err(e);
        }
        // Linux ip_append_data's error path, then ip_send_skb's
        let mut skb = self
            .build(&user, a.sport)
            .inspect_err(|_| self.sk.net.mib.out_discard())?;
        skb.saddr = Some(rt.saddr);
        skb.daddr = Some(rt.daddr);
        (skb.mark, skb.priority) = (c.sockc.mark, c.sockc.priority);
        let mut p = self.inet.params();
        p.tos = c.tos.unwrap_or(p.tos);
        p.ttl = c.ttl.unwrap_or(p.ttl);
        p.confirm = flags & MSG_CONFIRM != 0;
        p.opt = opt;
        let mtu = p.err_mtu(p.mtu(&rt));
        match ipv4::ip_send_rt(&self.sk.net, &rt, skb, IPPROTO_ICMP, p) {
            Err(KernelError::MessageTooLong) => {
                let e = KernelError::MessageTooLong;
                af_inet::ip_local_error(&self.sk, &self.inet, e, rt.daddr, a.dport, mtu);
                Err(e)
            }
            r => r
                .inspect_err(|_| self.sk.net.mib.out_discard())
                .map(|()| len),
        }
    }

    /// Linux ping_recvmsg: ICMP header + payload, source address with
    /// port 0
    fn recvmsg(&self, m: &mut RecvMsg<'_>, flags: i32) -> Result<usize, KernelError> {
        if flags & MSG_OOB != 0 {
            return Err(KernelError::OperationNotSupported);
        }
        if flags & MSG_ERRQUEUE != 0 {
            return af_inet::ip_recv_error(&self.sk, &self.inet, m);
        }
        let Some(d) = self.rxq.recv(&self.sk, flags)? else {
            return Ok(0);
        };
        // Linux ping_recvmsg returns what it copied, MSG_TRUNC or not
        dgram::deliver(&self.sk, &self.inet, m, &d, flags & !MSG_TRUNC)
    }
}

// ============================================================================
// Identifier table (per namespace)
// ============================================================================

/// Chains of the identifier table (Linux PING_HTABLE_SIZE)
const PING_HTABLE_SIZE: usize = 64;

crate::hadapter!(PingNode, PingSock, node);
crate::rcu_puts!(PingSock, rcu);

/// The data of the ping table's lock (Linux ping_table.lock): the proof
/// its holder writes the chains
///
/// # Invariants
/// One value exists, in [`PING_TABLE`].
pub struct PingLocked(());

// SAFETY: one value exists (type invariant), reachable only through the
// table's lock
unsafe impl UniqueOwner for PingLocked {}

/// Bound ping sockets of every namespace, hashed by echo identifier
/// and namespace (Linux struct ping_table: hlist chains read under RCU,
/// changed under the table lock)
struct PingTable {
    hash: [RcuHList<PingNode, PingLocked>; PING_HTABLE_SIZE],
    /// Linux ping_table.lock: an identifier search and the insert it
    /// decides are one step; removals too
    lock: Mutex<PingLocked>,
}

static PING_TABLE: PingTable = PingTable {
    hash: [const { RcuHList::new() }; PING_HTABLE_SIZE],
    lock: Mutex::new(PingLocked(())),
};

/// A namespace's part of the ping table (Linux net->ipv4.ping_port_rover)
pub struct PingNet {
    /// Last identifier handed out, protected by `PING_TABLE.lock`
    rover: crate::sync::LockedBy<u16, PingLocked>,
}

impl Default for PingNet {
    fn default() -> Self {
        Self {
            rover: crate::sync::LockedBy::new(0),
        }
    }
}

/// `/proc/net/icmp` of `net` (Linux ping_v4_seq_show /
/// ping_v4_format_sock): its bound ping sockets by chain, the echo
/// identifier as the local port, addresses as raw network-order hex,
/// state ESTABLISHED (1) when connected, else CLOSE (7), lines padded
/// to 127 columns; the pointer column 0 (kptr_restrict); generated
/// under RCU into a buffer that never grows
pub fn proc_net_icmp(net: &NetNamespace) -> Vec<u8> {
    use core::fmt::Write;
    crate::fs::proc::seq::generate(|m| {
        m.setwidth(127);
        let _ = write!(
            m,
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
        );
        m.pad('\n');
        let raw = |a: crate::net::Ipv4Addr| u32::from_ne_bytes(a.to_be_bytes());
        let g = crate::sync::rcu::read_lock();
        for (i, head) in PING_TABLE.hash.iter().enumerate() {
            for s in head.iter(&g).filter(|s| s.sk.net.id == net.id) {
                let a = s.inet.get();
                let st = if s.connected.load(Ordering::Acquire) {
                    1
                } else {
                    7
                };
                m.setwidth(127);
                let _ = write!(
                    m,
                    "{:5}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} {:02X}:{:08X} {:08X} {:5} {:8} {} {} {:016x} {}",
                    i,
                    raw(a.rcv_saddr),
                    a.sport,
                    raw(a.daddr),
                    a.dport,
                    st,
                    0,
                    s.rxq.rmem(),
                    0,
                    0,
                    0,
                    s.sk.cred.euid,
                    0,
                    s.sk.ino.load(Ordering::Relaxed),
                    2,
                    0,
                    s.sk.drops.load(Ordering::Relaxed)
                );
                m.pad('\n');
            }
        }
    })
}

/// Linux ping_hashslot: the identifier plus the namespace's random mix
fn slot(net: &NetNamespace, ident: u16) -> &'static RcuHList<PingNode, PingLocked> {
    let mix = net.hash_mix as usize;
    &PING_TABLE.hash[usize::from(ident).wrapping_add(mix) % PING_HTABLE_SIZE]
}

/// Some socket of `net` other than `s` on its chain holds `ident` and
/// they may not share it (shared only when both set SO_REUSEADDR)
fn busy(o: &PingLocked, net: &NetNamespace, ident: u16, s: Option<&PingSock>) -> bool {
    slot(net, ident).iter_locked(o).any(|x| {
        let mine = s.is_some_and(|s| core::ptr::eq(x.item(), s));
        let shared = s.is_some_and(|s| s.sk.flag(sf::REUSEADDR) && x.sk.flag(sf::REUSEADDR));
        x.sk.net.id == net.id && !mine && x.inet.get().sport == ident && !shared
    })
}

/// Hash `s` under `ident` (0 = the next unused one after its
/// namespace's rover) and set it as its identifier, all under the table
/// lock (Linux ping_get_port); EADDRINUSE if taken or none is free
fn ping_get_port(s: &Arc<PingSock>, ident: u16) -> Result<u16, KernelError> {
    let net = &*s.sk.net;
    let mut o = PING_TABLE.lock.lock();
    let id = if ident == 0 {
        let start = *net.ping.rover.access(&o);
        let id = (1..=u16::MAX)
            .map(|i| start.wrapping_add(i))
            .find(|&p| p != 0 && !busy(&o, net, p, None))
            .ok_or(KernelError::AddressInUse)?;
        *net.ping.rover.access_mut(&mut o) = id;
        id
    } else {
        if busy(&o, net, ident, Some(s)) {
            return Err(KernelError::AddressInUse);
        }
        ident
    };
    s.inet.addr.lock().sport = id;
    if !s.node.is_hashed() {
        slot(net, id).add_head(s.clone(), &mut o);
    }
    Ok(id)
}

/// Linux ping_unhash: off its chain; the table's reference goes after
/// a grace period (Linux SOCK_RCU_FREE)
fn ping_unhash(s: &PingSock, ident: u16) {
    let gone = slot(&s.sk.net, ident).del_init(s, &mut PING_TABLE.lock.lock());
    if let Some(g) = gone {
        g.defer_put();
    }
}

/// Socket of `net` for identifier `ident` of a packet to `daddr`
/// received on `dif` (Linux ping_lookup: the first match, under RCU),
/// with a reference taken under the guard (sock_hold)
fn ping_lookup(net: &NetNamespace, ident: u16, daddr: Ipv4Addr, dif: u32) -> Option<Arc<PingSock>> {
    let g = crate::sync::rcu::read_lock();
    let s = slot(net, ident).iter_ref(&g).find(|s| {
        let a = s.inet.get();
        let dev = s.sk.bound_dev_if();
        s.sk.net.id == net.id
            && a.sport == ident
            && (a.rcv_saddr.is_unspecified() || a.rcv_saddr == daddr)
            && (dev == 0 || dev == dif)
    })?;
    Some(s.get())
}

/// An echo reply arrived (Linux ping_rcv; the skb starts at the ICMP
/// message)
pub fn ping_rcv(net: &NetNamespace, skb: &SkBuff) {
    let Some(ident) = skb.view().be16(4) else {
        return;
    };
    let dif = skb.dev.as_ref().map_or(0, |d| d.ifindex());
    let Some(s) = ping_lookup(net, ident, skb.daddr.unwrap_or_default(), dif) else {
        return;
    };
    let info = RxInfo::of(net, skb);
    // A clone that cannot be allocated drops the reply (Linux ping_rcv:
    // skb_clone(GFP_ATOMIC) failure)
    if let Some(mut c) = skb.clone_arc_gfp(Gfp::ATOMIC) {
        let raw = Arc::get_mut(&mut c).expect("ping_rcv: unshared skb");
        if !s.sk.filter_trim_cap(raw, 1, 0x0800) {
            return;
        }
        dgram::prepare(raw, info, 0);
        let _ = s.rxq.enqueue_arc(&s.sk, c);
    }
}

/// An ICMP error about one of our echo requests (Linux ping_err)
pub fn ping_err(net: &NetNamespace, e: &IcmpErr<'_>) {
    let l4 = e.l4();
    if l4[0] != icmp_type::ECHO || l4[1] != 0 {
        return;
    }
    let ident = u16::from_be_bytes([l4[4], l4[5]]);
    let Some(s) = ping_lookup(net, ident, e.rx.daddr, e.rx.ifindex) else {
        return;
    };
    s.inet.update_route(&s.sk, e);
    // Source quench and redirects are no errors, but ping wants to see
    // them
    let r = if e.ty == icmp_type::SOURCE_QUENCH || e.redirect() {
        Some((KernelError::RemoteIo, false))
    } else {
        e.errno(s.inet.pmtudisc())
    };
    let Some((err, hard)) = r else {
        return;
    };
    if s.inet.flag(af_inet::ipf::RECVERR) {
        af_inet::ip_icmp_error(&s.sk, e, err, 0, l4);
    } else if !hard || !s.connected.load(Ordering::Acquire) {
        return;
    }
    s.sk.set_err(err);
}
