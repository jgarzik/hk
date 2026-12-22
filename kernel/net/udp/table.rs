//! The unified dual-stack UDP socket table (Linux `udp_table`: hash by
//! local port, hash2 by local address and port, hash4 by a connected
//! socket's four-tuple; `net/ipv4/udp.c`, `net/ipv6/udp.c`).
//!
//! Every namespace and both `AF_INET` and `AF_INET6` share one table, sized
//! from memory at boot. A bound socket is on its port's `hash` slot (Linux
//! `sk_node`) and on its `(address, port)` `hash2` slot (Linux
//! `udp_portaddr_node`), each slot counting its sockets. Dual-stack
//! `AF_INET6` sockets bound to `::` or `::ffff:a.b.c.d` hash into the same
//! `hash2` bucket as `0.0.0.0` or `a.b.c.d`, so IPv4 receive lookups find
//! both `AF_INET` and `!IPV6_V6ONLY` `AF_INET6` sockets in one pass. A
//! connected socket is on its four-tuple's `hash4` slot too (Linux
//! `udp_lrpa_node`), counted on its `hash2` slot (Linux `hash4_cnt`), so
//! thousands of connected sockets on one address and port are told apart by
//! one lookup.
//!
//! ## Locking
//!
//! A `hash` slot's lock (Linux `hslot->lock`) -> a `hash2` slot's lock
//! (Linux `hslot2->lock`; one at a time, under its socket's port slot)
//! or a `hash4` slot's (Linux `hslot4->lock`; likewise, never with a
//! `hash2` slot) and `REUSEPORT_LOCK` (under the port slot, never with a
//! `hash2` slot) -> `UdpSock.addr`. Lookups walk slots under
//! `rcu::read_lock` once each, as Linux walks its hlists: a socket moved
//! meanwhile may lead a walk into another chain, which the port slot
//! fallback covers; a `hash4` walk that ends at another slot's marker
//! starts over. Slot counts change under their slot's lock; receive reads
//! them unlocked (Linux `hslot->count > 10`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::UdpSock;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::sock_reuseport;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::port::{self, Flow, Parity};
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::mib::*;
use crate::net::skb::SkBuff;
use crate::net::sock::sf;
use crate::net::uapi::Family;
use crate::net::{IpAddr, NetNamespace};
use crate::sync::rcu::RcuReadGuard;
use crate::util::error::KernelError;
use crate::util::hlist_nulls::{NullsGuard, NullsHead};

crate::nulls_adapter!(pub(super) UdpHash, UdpSock, link);
crate::nulls_adapter!(pub(super) UdpHash2, UdpSock, link2);
crate::nulls_adapter!(UdpHash4, UdpSock, link4);
crate::rcu_puts!(UdpSock, rcu);

/// A slot (Linux `struct udp_hslot`): its chain, lock, and count
pub(super) struct Slot<A: crate::util::hlist_nulls::NullsAdapter> {
    pub(super) head: NullsHead<A>,
    /// Sockets on it (Linux `count`): changed under its lock, read
    /// unlocked by lookups choosing a table
    count: AtomicU32,
    /// On a `hash2` slot, its sockets that are on `hash4` too (Linux
    /// `hash4_cnt`): changed under its lock, read unlocked
    hash4_cnt: AtomicU32,
}

impl<A: crate::util::hlist_nulls::NullsAdapter> Slot<A> {
    fn count(&self) -> u32 {
        self.count.load(Ordering::Relaxed)
    }

    /// Count `d` more sockets, the slot locked
    fn count_add(&self, _g: &NullsGuard<'_, A>, d: i32) {
        let n = self.count.load(Ordering::Relaxed).wrapping_add_signed(d);
        self.count.store(n, Ordering::Relaxed);
    }

    /// Linux `udp_has_hash4`
    fn has_hash4(&self) -> bool {
        self.hash4_cnt.load(Ordering::Relaxed) != 0
    }

    /// Linux `udp_hash4_inc`, `udp_hash4_dec`, under the slot's lock
    fn hash4_add(&self, d: i32) {
        let _g = self.head.lock();
        let n = self.hash4_cnt.load(Ordering::Relaxed);
        self.hash4_cnt
            .store(n.wrapping_add_signed(d), Ordering::Relaxed);
    }
}

/// Linux `udp_table`
struct Table {
    hash: Box<[Slot<UdpHash>]>,
    hash2: Box<[Slot<UdpHash2>]>,
    hash4: Box<[Slot<UdpHash4>]>,
    mask: usize,
}

static UDP_TABLE: spin::Once<Table> = spin::Once::new();

/// `n` empty slots, the lock class the caller's
#[track_caller]
fn slots<A: crate::util::hlist_nulls::NullsAdapter>(n: usize) -> Box<[Slot<A>]> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).expect("udp: hash table");
    for i in 0..n {
        v.push(Slot {
            head: NullsHead::new(i),
            count: AtomicU32::new(0),
            hash4_cnt: AtomicU32::new(0),
        });
    }
    v.into_boxed_slice()
}

/// Size the table from memory (Linux `udp_table_init`:
/// `alloc_large_system_hash` with one slot per 2 MiB, a power of two
/// between `UDP_HTABLE_SIZE_MIN` and 64 Ki slots; `hash2` and `hash4` as
/// many)
pub fn init() {
    let n = (crate::FRAME_ALLOCATOR.buffer_pages() >> 9)
        .next_power_of_two()
        .clamp(256, 1 << 16);
    UDP_TABLE.call_once(|| Table {
        hash: slots(n),
        hash2: slots(n),
        hash4: slots(n),
        mask: n - 1,
    });
}

fn table() -> &'static Table {
    UDP_TABLE.get().expect("udp table not initialized")
}

/// The port slots, for `/proc/net/udp`, `/proc/net/udp6`, and `sock_diag`
pub(super) fn hash_slots() -> &'static [Slot<UdpHash>] {
    &table().hash
}

/// Linux `udp_hashslot` (`udp_hashfn`: the port plus the namespace's
/// random mix, masked)
fn hslot(net: &NetNamespace, port: u16) -> &'static Slot<UdpHash> {
    let t = table();
    &t.hash[usize::from(port).wrapping_add(net.hash_mix as usize) & t.mask]
}

/// Linux `udp_hashslot2`: the namespace is mixed into `hash` already
fn hslot2(hash: u32) -> &'static Slot<UdpHash2> {
    let t = table();
    &t.hash2[hash as usize & t.mask]
}

/// Linux `udp_hashslot4`: the namespace is mixed into `hash` already
fn hslot4(hash: u32) -> &'static Slot<UdpHash4> {
    let t = table();
    &t.hash4[hash as usize & t.mask]
}

/// Fold an IPv6 address into 32 bits (Linux `ipv6_addr_hash`).
#[inline]
pub(super) fn v6_fold(a: Ipv6Addr) -> u32 {
    let [w0, w1, w2, w3] = a.words_be();
    w0 ^ w1 ^ w2 ^ w3
}

/// Family-aware `(addr, port)` hash (Linux `ipv4_portaddr_hash` /
/// `ipv6_portaddr_hash`), mapping `::` and `::ffff:a.b.c.d` to the exact same
/// bucket as `0.0.0.0` and `a.b.c.d` so dual-stack lookups find both families
/// on one `hash2` chain.
pub(super) fn portaddr_hash(net: &NetNamespace, addr: IpAddr, port: u16) -> u32 {
    let w = match addr {
        IpAddr::V4(v4) => v4.0,
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                0
            } else if let Some(v4) = v6.to_ipv4_mapped() {
                v4.0
            } else {
                v6_fold(v6)
            }
        }
    };
    crate::util::jhash::jhash_1word(w, net.hash_mix) ^ u32::from(port)
}

/// What a UDP socket looks like to the dual-stack bind conflict rules.
#[derive(Clone, Copy, Debug)]
pub(super) struct UdpBindInfo {
    pub family: Family,
    /// Bound receive address: `V4(...)` for `Family::Inet`, `V6(...)` for
    /// `Family::Inet6` (including `::` and `::ffff:a.b.c.d`).
    pub addr: IpAddr,
    pub v6only: bool,
    pub dev: u32,
    pub reuse: bool,
    pub reuseport: bool,
    pub uid: u32,
}

impl UdpBindInfo {
    /// True if this bind covers a wildcard address (`0.0.0.0`, `::`, or
    /// `::ffff:0.0.0.0`), which cannot use the two-bucket `hash2` shortcut.
    fn is_wildcard(&self) -> bool {
        match self.addr {
            IpAddr::V4(v4) => v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(Ipv4Addr::is_unspecified)
            }
        }
    }
}

/// Linux dual-stack address overlap (`ipv6_rcv_saddr_equal` with
/// `match_wildcard = true`).
fn addr_overlap(a: &UdpBindInfo, b: &UdpBindInfo) -> bool {
    match (a.addr, b.addr) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) => a4 == b4 || a4.is_unspecified() || b4.is_unspecified(),
        (IpAddr::V6(a6), IpAddr::V6(b6)) => {
            if a6 == b6 {
                return true;
            }
            if let (Some(a4), Some(b4)) = (a6.to_ipv4_mapped(), b6.to_ipv4_mapped()) {
                return a4 == b4 || a4.is_unspecified() || b4.is_unspecified();
            }
            if a6.is_unspecified() {
                return if b6.is_ipv4_mapped() { !a.v6only } else { true };
            }
            if b6.is_unspecified() {
                return if a6.is_ipv4_mapped() { !b.v6only } else { true };
            }
            false
        }
        (IpAddr::V4(v4), IpAddr::V6(v6)) => v4_v6_overlap(v4, v6, b.v6only),
        (IpAddr::V6(v6), IpAddr::V4(v4)) => v4_v6_overlap(v4, v6, a.v6only),
    }
}

/// Overlap between an `AF_INET` socket bound to `v4` and an `AF_INET6` socket
/// bound to `v6` with `v6only`.
fn v4_v6_overlap(v4: Ipv4Addr, v6: Ipv6Addr, v6only: bool) -> bool {
    if v6only {
        return false;
    }
    if v6.is_unspecified() {
        return true;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return mapped == v4 || mapped.is_unspecified() || v4.is_unspecified();
    }
    false
}

fn dev_overlap(a: u32, b: u32) -> bool {
    a == 0 || b == 0 || a == b
}

/// Dual-stack UDP bind conflict check (Linux `udp_lib_lport_inuse` /
/// `ipv6_rcv_saddr_equal`): shared when both set `SO_REUSEADDR`, or both set
/// `SO_REUSEPORT` with the same owner UID.
pub(super) fn bind_conflict(new: &UdpBindInfo, old: &UdpBindInfo) -> bool {
    if !dev_overlap(new.dev, old.dev) || !addr_overlap(new, old) {
        return false;
    }
    let reuse = new.reuse && old.reuse;
    let reuseport = new.reuseport && old.reuseport && new.uid == old.uid;
    !(reuse || reuseport)
}

/// `o` (another socket of `net` on `port`) conflicts with `info`.
fn conflicts(o: &UdpSock, net: u64, port: u16, info: &UdpBindInfo) -> bool {
    if o.sk.net.id != net {
        return false;
    }
    let (sport, rcv_saddr) = {
        let a = o.addr.lock();
        (a.sport, a.rcv_saddr)
    };
    sport == port && bind_conflict(info, &o.bind_info(rcv_saddr))
}

/// Another socket on `port` conflicts with `info` (Linux
/// `udp_lib_lport_inuse`), the port slot locked
fn inuse(g: &NullsGuard<'_, UdpHash>, net: u64, port: u16, info: &UdpBindInfo) -> bool {
    g.find(|o| conflicts(o, net, port, info)).is_some()
}

/// As `inuse`, over a `hash2` slot (Linux `udp_lib_lport_inuse2`: the port
/// slot stays locked, so no socket on `port` comes or goes)
fn inuse2(s2: &Slot<UdpHash2>, net: u64, port: u16, info: &UdpBindInfo) -> bool {
    let g = s2.head.lock();
    g.find(|o| conflicts(o, net, port, info)).is_some()
}

/// The port is taken (Linux `udp_lib_get_port`'s check for a given port):
/// a long port slot defers to the two `hash2` slots of the address and of
/// wildcard (`0.0.0.0` / `::`), unless the address's is longer still.
fn port_taken(
    s: &UdpSock,
    g: &NullsGuard<'_, UdpHash>,
    hs: &Slot<UdpHash>,
    p: u16,
    info: &UdpBindInfo,
) -> bool {
    let net = &*s.sk.net;
    // Linux inet_use_hash2_on_bind
    if !info.is_wildcard() && hs.count() > 10 {
        let t = table();
        let slot2 = portaddr_hash(net, info.addr, p) as usize & t.mask;
        // `::` and `0.0.0.0` and `::ffff:0.0.0.0` all share this bucket.
        let null2 = portaddr_hash(net, IpAddr::V4(Ipv4Addr::default()), p) as usize & t.mask;
        let s2 = &t.hash2[slot2];
        if hs.count() >= s2.count() {
            return inuse2(s2, net.id, p, info)
                || (null2 != slot2 && inuse2(&t.hash2[null2], net.id, p, info));
        }
    }
    inuse(g, net.id, p, info)
}

/// Hash `s` on `port` (0 = an ephemeral port) and set the port, all
/// under the port slot's lock, joining or starting a `SO_REUSEPORT` group
/// (Linux `udp_lib_get_port`, `udp_reuseport_add_sock`): `EADDRINUSE` on a
/// conflict, when the range is exhausted, or when the group cannot grow.
pub(super) fn get_port(
    s: &Arc<UdpSock>,
    op: &mut super::UdpOp,
    info: &UdpBindInfo,
    port: u16,
    flow: Flow,
) -> Result<u16, KernelError> {
    let net = &*s.sk.net;
    let mut take = |p: u16| -> Option<Result<u16, KernelError>> {
        let hs = hslot(net, p);
        let mut g = hs.head.lock();
        if port_taken(s, &g, hs, p, info) {
            return None;
        }
        if s.sk.flag(sf::REUSEPORT) && reuseport_add(&g, s, p, info).is_err() {
            return Some(Err(KernelError::AddressInUse));
        }
        s.addr.lock().sport = p;
        let h2 = portaddr_hash(net, info.addr, p);
        op.portaddr_hash = h2;
        g.add_head_rcu(s.clone());
        hs.count_add(&g, 1);
        let s2 = hslot2(h2);
        let mut g2 = s2.head.lock();
        g2.add_head_rcu(s.clone());
        s2.count_add(&g2, 1);
        Some(Ok(p))
    };
    if port != 0 {
        return take(port).unwrap_or(Err(KernelError::AddressInUse));
    }
    let mut r = None;
    let range = net.port_range.get();
    port::ephemeral(range, flow, Parity::Any, |p| {
        r = take(p);
        r.is_some()
    });
    r.unwrap_or(Err(KernelError::AddressInUse))
}

/// Join the group of a socket on `port` with the same family, `v6only`,
/// owner, device, and address, or start one (Linux `udp_reuseport_add_sock`).
fn reuseport_add(
    g: &NullsGuard<'_, UdpHash>,
    s: &Arc<UdpSock>,
    port: u16,
    info: &UdpBindInfo,
) -> Result<(), KernelError> {
    let net = s.sk.net.id;
    let peer = g.find(|o| {
        o.sk.net.id == net
            && o.family == info.family
            && o.v6only() == info.v6only
            && o.sk.flag(sf::REUSEPORT)
            && o.sk.cred.euid.raw() == info.uid
            && o.sk.bound_dev_if() == info.dev
            && {
                let a = o.addr.lock();
                a.sport == port && a.rcv_saddr == info.addr
            }
    });
    let mut o = sock_reuseport::lock();
    match peer {
        Some(p) => s.reuse.add(s, &p.reuse, &mut o),
        None => s.reuse.alloc(s, &mut o),
    }
}

/// Linux `udp_lib_unhash`: off both slots and out of its group, the port
/// cleared; the tables' references go after a grace period. False if it
/// was not hashed.
pub(super) fn unhash(s: &UdpSock, op: &mut super::UdpOp) -> bool {
    let net = &*s.sk.net;
    let sport = s.addr.lock().sport;
    let hs = hslot(net, sport);
    let mut g = hs.head.lock();
    if !s.reuse.is_none() {
        s.reuse.detach(s, &mut sock_reuseport::lock());
    }
    let Some(u) = g.del_rcu(s) else {
        return false;
    };
    hs.count_add(&g, -1);
    s.addr.lock().sport = 0;
    unhash4(s, op, &g);
    let s2 = hslot2(op.portaddr_hash);
    let mut g2 = s2.head.lock();
    let u2 = g2.del_rcu(s);
    if u2.is_some() {
        s2.count_add(&g2, -1);
    }
    drop(g2);
    drop(g);
    u.defer();
    if let Some(u2) = u2 {
        u2.defer();
    }
    true
}

/// Linux `udp_lib_rehash`: the bound address changed (connect, disconnect),
/// so move to its new `hash2` slot, leaving any reuseport group; the socket
/// lock held.
pub(super) fn rehash(s: &UdpSock, op: &mut super::UdpOp) {
    if !s.link.is_hashed() {
        return;
    }
    let net = &*s.sk.net;
    let (rcv_saddr, sport) = {
        let a = s.addr.lock();
        (a.rcv_saddr, a.sport)
    };
    let new = portaddr_hash(net, rcv_saddr, sport);
    let old = op.portaddr_hash;
    let (s2, n2) = (hslot2(old), hslot2(new));
    if !core::ptr::eq(s2, n2) || !s.reuse.is_none() {
        let hs = hslot(net, sport);
        let _g = hs.head.lock();
        if !s.reuse.is_none() {
            s.reuse.detach(s, &mut sock_reuseport::lock());
        }
        if !core::ptr::eq(s2, n2) {
            let mut g2 = s2.head.lock();
            let u = g2.del_rcu(s);
            if u.is_some() {
                s2.count_add(&g2, -1);
            }
            drop(g2);
            if let Some(u) = u {
                let mut g2 = n2.head.lock();
                u.rehash(&mut g2);
                n2.count_add(&g2, 1);
            }
        }
    }
    op.portaddr_hash = new;
}

/// Off `hash4`, if on it, the port slot locked (Linux `udp_unhash4`)
fn unhash4(s: &UdpSock, op: &mut super::UdpOp, _g: &NullsGuard<'_, UdpHash>) {
    if !s.link4.is_hashed() {
        return;
    }
    let s4 = hslot4(op.lrpa_hash);
    let mut g4 = s4.head.lock();
    let u = g4.del_rcu(s);
    if u.is_some() {
        s4.count_add(&g4, -1);
    }
    drop(g4);
    if let Some(u) = u {
        hslot2(op.portaddr_hash).hash4_add(-1);
        u.defer();
    }
}

/// A connected socket loses its peer (or is about to change its local
/// address): off `hash4` while its addresses and `op.portaddr_hash` still
/// name it (Linux `udp_unhash4_on_disconnect`); the socket lock held.
pub(super) fn unhash4_on_disconnect(s: &UdpSock, op: &mut super::UdpOp) {
    if s.link4.is_hashed() {
        let sport = s.addr.lock().sport;
        let g = hslot(&s.sk.net, sport).head.lock();
        unhash4(s, op, &g);
    }
}

/// `s` connected, or connected elsewhere: on its four-tuple's `hash4`
/// slot, out of its reuseport group (Linux `udp4_hash4` / `udp6_hash4`,
/// `udp_lib_hash4`); the socket lock held. Its `hash2` slot is current.
pub(super) fn hash4(s: &UdpSock, op: &mut super::UdpOp) {
    let net = &*s.sk.net;
    let a = *s.addr.lock();
    if !s.link.is_hashed() || a.dport == 0 {
        return;
    }
    // Compute four-tuple hash as a datagram from the peer asks for it.
    let new = match (a.rcv_saddr, a.daddr) {
        (IpAddr::V4(l), IpAddr::V4(r)) if !l.is_unspecified() && !r.is_unspecified() => flow_hash4(
            net,
            &Key4 {
                saddr: r,
                sport: a.dport,
                daddr: l,
                dport: a.sport,
                dif: 0,
            },
        ),
        (IpAddr::V6(l), IpAddr::V6(r)) if !l.is_unspecified() && !r.is_unspecified() => {
            match (l.to_ipv4_mapped(), r.to_ipv4_mapped()) {
                (Some(l4), Some(r4)) if !l4.is_unspecified() && !r4.is_unspecified() => flow_hash4(
                    net,
                    &Key4 {
                        saddr: r4,
                        sport: a.dport,
                        daddr: l4,
                        dport: a.sport,
                        dif: 0,
                    },
                ),
                (None, None) => flow_hash6(
                    net,
                    &Key6 {
                        saddr: r,
                        sport: a.dport,
                        daddr: l,
                        dport: a.sport,
                        dif: 0,
                    },
                ),
                _ => return,
            }
        }
        _ => return,
    };
    let old = op.lrpa_hash;
    let moved = s.link4.is_hashed();
    if moved && old == new {
        return;
    }
    let _g = hslot(net, a.sport).head.lock();
    op.lrpa_hash = new;
    let (s4, n4) = (hslot4(old), hslot4(new));
    if moved {
        if !core::ptr::eq(s4, n4) {
            move4(s, s4, n4);
        }
        return;
    }
    if !s.reuse.is_none() {
        s.reuse.detach(s, &mut sock_reuseport::lock());
    }
    let mut g4 = n4.head.lock();
    g4.add_head_rcu(s.arc());
    n4.count_add(&g4, 1);
    drop(g4);
    hslot2(op.portaddr_hash).hash4_add(1);
}

/// From `hash4` slot `from` to `to`, its port slot locked (Linux
/// `udp_rehash4`)
fn move4(s: &UdpSock, from: &Slot<UdpHash4>, to: &Slot<UdpHash4>) {
    let mut g = from.head.lock();
    let u = g.del_rcu(s);
    if u.is_some() {
        from.count_add(&g, -1);
    }
    drop(g);
    if let Some(u) = u {
        let mut g = to.head.lock();
        u.rehash(&mut g);
        to.count_add(&g, 1);
    }
}

/// A received IPv4 datagram's addressing
#[derive(Clone, Copy)]
pub(super) struct Key4 {
    pub(super) saddr: Ipv4Addr,
    pub(super) sport: u16,
    pub(super) daddr: Ipv4Addr,
    pub(super) dport: u16,
    pub(super) dif: u32,
}

/// A received IPv6 datagram's addressing
#[derive(Clone, Copy)]
pub(super) struct Key6 {
    pub(super) saddr: Ipv6Addr,
    pub(super) sport: u16,
    pub(super) daddr: Ipv6Addr,
    pub(super) dport: u16,
    pub(super) dif: u32,
}

/// Linux `compute_score` for an incoming IPv4 packet (`exact_bucket`:
/// `Some(daddr)` in `hash2` lookup, `None` in `hash` port-slot fallback):
/// matches `Family::Inet` sockets AND `!v6only` `Family::Inet6` sockets
/// bound to `::` or `::ffff:daddr`. `-1` = no match.
fn score4(s: &UdpSock, net: &NetNamespace, k: &Key4, exact_bucket: Option<Ipv4Addr>) -> i32 {
    if s.sk.net.id != net.id {
        return -1;
    }
    if s.family == Family::Inet6 && s.v6only() {
        return -1;
    }
    let a = *s.addr.lock();
    if a.sport != k.dport {
        return -1;
    }
    let laddr4 = match a.rcv_saddr {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) if v6.is_unspecified() => Ipv4Addr(0),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4,
            None => return -1,
        },
    };
    let mut sc = match exact_bucket {
        Some(want) => {
            if laddr4 != want {
                return -1;
            }
            if want.is_unspecified() { 2 } else { 4 }
        }
        None => {
            if !laddr4.is_unspecified() {
                if laddr4 != k.daddr {
                    return -1;
                }
                4
            } else {
                2
            }
        }
    };
    // Linux compute_score: PF_INET scores higher than dual-stack PF_INET6 on a tie.
    if s.family == Family::Inet {
        sc += 1;
    }
    match a.daddr {
        IpAddr::V4(v4) if !v4.is_unspecified() => {
            if v4 != k.saddr {
                return -1;
            }
            sc += 4;
        }
        IpAddr::V6(v6) if !v6.is_unspecified() => {
            if v6.to_ipv4_mapped() != Some(k.saddr) {
                return -1;
            }
            sc += 4;
        }
        _ => {}
    }
    if a.dport != 0 {
        if a.dport != k.sport {
            return -1;
        }
        sc += 4;
    }
    let dev = s.sk.bound_dev_if();
    if dev != 0 {
        if dev != k.dif {
            return -1;
        }
        sc += 4;
    }
    sc + i32::from(s.sk.on_incoming_cpu())
}

/// Linux `compute_score` (IPv6) for an incoming IPv6 packet: matches
/// `Family::Inet6` sockets only. `-1` = no match.
fn score6(s: &UdpSock, net: &NetNamespace, k: &Key6, exact_bucket: Option<Ipv6Addr>) -> i32 {
    if s.sk.net.id != net.id || s.family != Family::Inet6 {
        return -1;
    }
    let a = *s.addr.lock();
    if a.sport != k.dport {
        return -1;
    }
    let IpAddr::V6(laddr) = a.rcv_saddr else {
        return -1;
    };
    let mut sc = match exact_bucket {
        Some(want) => {
            if laddr != want {
                return -1;
            }
            if want.is_unspecified() { 2 } else { 4 }
        }
        None => {
            if !laddr.is_unspecified() {
                if laddr != k.daddr {
                    return -1;
                }
                4
            } else {
                2
            }
        }
    };
    if a.lscope != 0 && k.dif != 0 && a.lscope != k.dif {
        return -1;
    }
    if let IpAddr::V6(raddr) = a.daddr
        && !raddr.is_unspecified()
    {
        if raddr != k.saddr {
            return -1;
        }
        if a.rscope != 0 && k.dif != 0 && a.rscope != k.dif {
            return -1;
        }
        sc += 4;
    }
    if a.dport != 0 {
        if a.dport != k.sport {
            return -1;
        }
        sc += 4;
    }
    let dev = s.sk.bound_dev_if();
    if dev != 0 {
        if dev != k.dif {
            return -1;
        }
        sc += 4;
    }
    sc + i32::from(s.sk.on_incoming_cpu())
}

/// Linux `udp_ehashfn` (IPv4): keyed hash of the 4-tuple for reuseport and `hash4`.
fn flow_hash4(net: &NetNamespace, k: &Key4) -> u32 {
    port::secure_hash(
        0x7564_7065_6861,
        &[
            net.id,
            (u64::from(k.saddr.0) << 32) | u64::from(k.daddr.0),
            (u64::from(k.sport) << 16) | u64::from(k.dport),
        ],
    ) as u32
}

/// Linux `udp6_ehashfn`: keyed hash of the IPv6 4-tuple for reuseport and `hash4`.
fn flow_hash6(net: &NetNamespace, k: &Key6) -> u32 {
    let s = k.saddr.words_be();
    let d = k.daddr.words_be();
    port::secure_hash(
        0x7564_7036_6861,
        &[
            net.id,
            (u64::from(s[0]) << 32) | u64::from(s[1]),
            (u64::from(s[2]) << 32) | u64::from(s[3]),
            (u64::from(d[0]) << 32) | u64::from(d[1]),
            (u64::from(d[2]) << 32) | u64::from(d[3]),
            (u64::from(k.sport) << 16) | u64::from(k.dport),
        ],
    ) as u32
}

/// Connected IPv4 / dual-stack IPv4-mapped socket on `hash4` (Linux `udp4_lib_lookup4`).
fn lookup4_v4<'a>(net: &NetNamespace, k: &Key4, g: &'a RcuReadGuard) -> Option<&'a UdpSock> {
    let found = |s: &UdpSock| {
        if s.sk.net.id != net.id {
            return false;
        }
        if s.family == Family::Inet6 && s.v6only() {
            return false;
        }
        let dev = s.sk.bound_dev_if();
        if dev != 0 && dev != k.dif {
            return false;
        }
        let a = *s.addr.lock();
        a.sport == k.dport
            && a.dport == k.sport
            && match (a.rcv_saddr, a.daddr) {
                (IpAddr::V4(l), IpAddr::V4(r)) => l == k.daddr && r == k.saddr,
                (IpAddr::V6(l), IpAddr::V6(r)) => {
                    l.to_ipv4_mapped() == Some(k.daddr) && r.to_ipv4_mapped() == Some(k.saddr)
                }
                _ => false,
            }
    };
    let s4 = hslot4(flow_hash4(net, k));
    s4.head.find_rcu(g, found).map(|e| e.get())
}

/// Connected IPv6 socket on `hash4` (Linux `udp6_lib_lookup4`).
fn lookup4_v6<'a>(net: &NetNamespace, k: &Key6, g: &'a RcuReadGuard) -> Option<&'a UdpSock> {
    let found = |s: &UdpSock| {
        if s.sk.net.id != net.id || s.family != Family::Inet6 {
            return false;
        }
        let dev = s.sk.bound_dev_if();
        if dev != 0 && dev != k.dif {
            return false;
        }
        let a = *s.addr.lock();
        if a.lscope != 0 && k.dif != 0 && a.lscope != k.dif {
            return false;
        }
        if a.rscope != 0 && k.dif != 0 && a.rscope != k.dif {
            return false;
        }
        a.sport == k.dport
            && a.dport == k.sport
            && a.rcv_saddr == IpAddr::V6(k.daddr)
            && a.daddr == IpAddr::V6(k.saddr)
    };
    let s4 = hslot4(flow_hash6(net, k));
    s4.head.find_rcu(g, found).map(|e| e.get())
}

/// Best socket on a `hash2` slot for IPv4 local address `daddr` (Linux
/// `udp4_lib_lookup2`).
fn lookup2_v4<'a>(
    net: &NetNamespace,
    k: &Key4,
    daddr: Ipv4Addr,
    s2: &'a Slot<UdpHash2>,
    g: &'a RcuReadGuard,
) -> Option<&'a UdpSock> {
    let mut result: Option<&UdpSock> = None;
    let mut badness = 0;
    for e in s2.head.iter_rcu(g) {
        let s = e.get();
        let sc = score4(s, net, k, Some(daddr));
        if sc <= badness {
            continue;
        }
        badness = sc;
        if s.connected.load(Ordering::Acquire) || !s.sk.flag(sf::REUSEPORT) {
            result = Some(s);
            continue;
        }
        let est = |m: &UdpSock| m.connected.load(Ordering::Acquire);
        let Some((r, conns)) = s.reuse.select(flow_hash4(net, k), g, est) else {
            result = Some(s);
            continue;
        };
        if !conns && s.family == Family::Inet {
            return Some(r);
        }
        result = Some(r);
        badness = badness.max(score4(r, net, k, Some(daddr)));
    }
    result
}

/// Best socket on a `hash2` slot for IPv6 local address `daddr` (Linux
/// `udp6_lib_lookup2`).
fn lookup2_v6<'a>(
    net: &NetNamespace,
    k: &Key6,
    daddr: Ipv6Addr,
    s2: &'a Slot<UdpHash2>,
    g: &'a RcuReadGuard,
) -> Option<&'a UdpSock> {
    let mut result: Option<&UdpSock> = None;
    let mut badness = 0;
    for e in s2.head.iter_rcu(g) {
        let s = e.get();
        let sc = score6(s, net, k, Some(daddr));
        if sc <= badness {
            continue;
        }
        badness = sc;
        if s.connected.load(Ordering::Acquire) || !s.sk.flag(sf::REUSEPORT) {
            result = Some(s);
            continue;
        }
        let est = |m: &UdpSock| m.connected.load(Ordering::Acquire);
        let Some((r, conns)) = s.reuse.select(flow_hash6(net, k), g, est) else {
            result = Some(s);
            continue;
        };
        if !conns {
            return Some(r);
        }
        result = Some(r);
        badness = badness.max(score6(r, net, k, Some(daddr)));
    }
    result
}

/// Best socket on the port slot for IPv4 (Linux `udp4_lib_lookup1`).
fn lookup1_v4<'a>(net: &NetNamespace, k: &Key4, g: &'a RcuReadGuard) -> Option<&'a UdpSock> {
    let mut result = None;
    let mut badness = 0;
    for e in hslot(net, k.dport).head.iter_rcu(g) {
        let sc = score4(e.get(), net, k, None);
        if sc > badness {
            result = Some(e.get());
            badness = sc;
        }
    }
    result
}

/// Best socket on the port slot for IPv6 (Linux `udp6_lib_lookup1`).
fn lookup1_v6<'a>(net: &NetNamespace, k: &Key6, g: &'a RcuReadGuard) -> Option<&'a UdpSock> {
    let mut result = None;
    let mut badness = 0;
    for e in hslot(net, k.dport).head.iter_rcu(g) {
        let sc = score6(e.get(), net, k, None);
        if sc > badness {
            result = Some(e.get());
            badness = sc;
        }
    }
    result
}

/// Socket for an IPv4 unicast datagram or ICMPv4 error (Linux
/// `__udp4_lib_lookup`): matches `AF_INET` and dual-stack `AF_INET6`
/// (`!IPV6_V6ONLY`) sockets.
pub(super) fn lookup4(net: &NetNamespace, k: &Key4) -> Option<Arc<UdpSock>> {
    let g = crate::sync::rcu::read_lock();
    let s2 = hslot2(portaddr_hash(net, IpAddr::V4(k.daddr), k.dport));
    let r = if s2.has_hash4() {
        lookup4_v4(net, k, &g)
    } else {
        None
    };
    let r = r
        .or_else(|| lookup2_v4(net, k, k.daddr, s2, &g))
        .or_else(|| {
            let any = Ipv4Addr::default();
            lookup2_v4(
                net,
                k,
                any,
                hslot2(portaddr_hash(net, IpAddr::V4(any), k.dport)),
                &g,
            )
        })
        .or_else(|| lookup1_v4(net, k, &g));
    r.and_then(|s| s.me.upgrade())
}

/// Socket for an IPv6 unicast datagram or ICMPv6 error (Linux
/// `__udp6_lib_lookup`): matches `AF_INET6` sockets only.
pub(super) fn lookup6(net: &NetNamespace, k: &Key6) -> Option<Arc<UdpSock>> {
    let g = crate::sync::rcu::read_lock();
    let s2 = hslot2(portaddr_hash(net, IpAddr::V6(k.daddr), k.dport));
    let r = if s2.has_hash4() {
        lookup4_v6(net, k, &g)
    } else {
        None
    };
    let r = r
        .or_else(|| lookup2_v6(net, k, k.daddr, s2, &g))
        .or_else(|| {
            let any = Ipv6Addr::UNSPECIFIED;
            lookup2_v6(
                net,
                k,
                any,
                hslot2(portaddr_hash(net, IpAddr::V6(any), k.dport)),
                &g,
            )
        })
        .or_else(|| lookup1_v6(net, k, &g));
    r.and_then(|s| s.me.upgrade())
}

/// Linux `__udp_is_mcast_sock`: IPv4 broadcast/multicast receivers
/// (including `!v6only` `AF_INET6` sockets).
fn mcast_match4(s: &UdpSock, net: &NetNamespace, k: &Key4) -> bool {
    if s.sk.net.id != net.id {
        return false;
    }
    if s.family == Family::Inet6 && s.v6only() {
        return false;
    }
    let dev = s.sk.bound_dev_if();
    if dev != 0 && dev != k.dif {
        return false;
    }
    let a = *s.addr.lock();
    if a.sport != k.dport {
        return false;
    }
    if a.dport != 0 && a.dport != k.sport {
        return false;
    }
    let laddr_ok = match a.rcv_saddr {
        IpAddr::V4(v4) => v4.is_unspecified() || v4 == k.daddr,
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_unspecified() || v4 == k.daddr)
        }
    };
    if !laddr_ok {
        return false;
    }
    match a.daddr {
        IpAddr::V4(v4) => v4.is_unspecified() || v4 == k.saddr,
        IpAddr::V6(v6) => v6.is_unspecified() || v6.to_ipv4_mapped() == Some(k.saddr),
    }
}

/// Linux `__udp6_is_mcast_sock`: IPv6 multicast receivers (`AF_INET6` only).
fn mcast_match6(s: &UdpSock, net: &NetNamespace, k: &Key6) -> bool {
    if s.sk.net.id != net.id || s.family != Family::Inet6 {
        return false;
    }
    let dev = s.sk.bound_dev_if();
    if dev != 0 && dev != k.dif {
        return false;
    }
    let a = *s.addr.lock();
    if a.sport != k.dport {
        return false;
    }
    if a.lscope != 0 && k.dif != 0 && a.lscope != k.dif {
        return false;
    }
    if a.dport != 0 && a.dport != k.sport {
        return false;
    }
    let IpAddr::V6(laddr) = a.rcv_saddr else {
        return false;
    };
    if !laddr.is_unspecified() && laddr != k.daddr {
        return false;
    }
    if let IpAddr::V6(raddr) = a.daddr
        && !raddr.is_unspecified()
    {
        if raddr != k.saddr {
            return false;
        }
        if a.rscope != 0 && k.dif != 0 && a.rscope != k.dif {
            return false;
        }
    }
    true
}

/// `s`, if it matches IPv4 multicast/broadcast, becomes `first` or gets a clone of `skb`.
fn mcast_one4<'a>(
    net: &NetNamespace,
    k: &Key4,
    skb: &SkBuff,
    first: &mut Option<&'a UdpSock>,
    s: &'a UdpSock,
) {
    if !mcast_match4(s, net, k) {
        return;
    }
    if first.is_none() {
        *first = Some(s);
        return;
    }
    match skb.clone_gfp(Gfp::ATOMIC) {
        Some(c) => super::queue_rcv(net, s, c, false),
        None => {
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            net.mib.udp.inc(UDP_MIB_RCVBUFERRORS);
            net.mib.udp.inc(UDP_MIB_INERRORS);
        }
    }
}

/// `s`, if it matches IPv6 multicast, validates `zero_csum` (`UDP_NO_CHECK6_RX`)
/// and becomes `first` or gets a clone of `skb`.
fn mcast_one6<'a>(
    net: &NetNamespace,
    k: &Key6,
    skb: &SkBuff,
    zero_csum: bool,
    first: &mut Option<&'a UdpSock>,
    csum_err: &mut bool,
    s: &'a UdpSock,
) {
    if !mcast_match6(s, net, k) {
        return;
    }
    if zero_csum && !s.uflag(super::uf::NO_CHECK6_RX) {
        net.mib.udp6.inc(UDP_MIB_CSUMERRORS);
        net.mib.udp6.inc(UDP_MIB_INERRORS);
        *csum_err = true;
        return;
    }
    if first.is_none() {
        *first = Some(s);
        return;
    }
    match skb.clone_gfp(Gfp::ATOMIC) {
        Some(c) => super::queue_rcv(net, s, c, true),
        None => {
            s.sk.drops.fetch_add(1, Ordering::Relaxed);
            net.mib.udp6.inc(UDP_MIB_RCVBUFERRORS);
            net.mib.udp6.inc(UDP_MIB_INERRORS);
        }
    }
}

/// A broadcast or multicast IPv4 datagram to every matching socket (Linux
/// `__udp4_lib_mcast_deliver`).
pub(super) fn mcast_deliver4(net: &NetNamespace, skb: SkBuff, k: &Key4) {
    let g = crate::sync::rcu::read_lock();
    let mut first: Option<&UdpSock> = None;
    let hs = hslot(net, k.dport);
    if hs.count() > 10 {
        let t = table();
        let any = portaddr_hash(net, IpAddr::V4(Ipv4Addr::default()), k.dport) as usize & t.mask;
        let h2 = portaddr_hash(net, IpAddr::V4(k.daddr), k.dport) as usize & t.mask;
        for e in t.hash2[h2].head.iter_rcu(&g) {
            mcast_one4(net, k, &skb, &mut first, e.get());
        }
        if h2 != any {
            for e in t.hash2[any].head.iter_rcu(&g) {
                mcast_one4(net, k, &skb, &mut first, e.get());
            }
        }
    } else {
        for e in hs.head.iter_rcu(&g) {
            mcast_one4(net, k, &skb, &mut first, e.get());
        }
    }
    match first {
        Some(s) => super::queue_rcv(net, s, skb, false),
        None => net.mib.udp.inc(UDP_MIB_IGNOREDMULTI),
    }
}

/// A multicast IPv6 datagram to every matching `AF_INET6` socket (Linux
/// `__udp6_lib_mcast_deliver`).
pub(super) fn mcast_deliver6(net: &NetNamespace, skb: SkBuff, k: &Key6, zero_csum: bool) {
    let g = crate::sync::rcu::read_lock();
    let mut first: Option<&UdpSock> = None;
    let mut csum_err = false;
    let hs = hslot(net, k.dport);
    if hs.count() > 10 {
        let t = table();
        let any = portaddr_hash(net, IpAddr::V6(Ipv6Addr::UNSPECIFIED), k.dport) as usize & t.mask;
        let h2 = portaddr_hash(net, IpAddr::V6(k.daddr), k.dport) as usize & t.mask;
        for e in t.hash2[h2].head.iter_rcu(&g) {
            mcast_one6(net, k, &skb, zero_csum, &mut first, &mut csum_err, e.get());
        }
        if h2 != any {
            for e in t.hash2[any].head.iter_rcu(&g) {
                mcast_one6(net, k, &skb, zero_csum, &mut first, &mut csum_err, e.get());
            }
        }
    } else {
        for e in hs.head.iter_rcu(&g) {
            mcast_one6(net, k, &skb, zero_csum, &mut first, &mut csum_err, e.get());
        }
    }
    match first {
        Some(s) => super::queue_rcv(net, s, skb, true),
        None if zero_csum => {
            if !csum_err {
                net.mib.udp6.inc(UDP_MIB_CSUMERRORS);
                net.mib.udp6.inc(UDP_MIB_INERRORS);
            }
        }
        None => net.mib.udp6.inc(UDP_MIB_IGNOREDMULTI),
    }
}
