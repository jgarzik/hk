//! Long-lived IPv4/IPv6 peer state (Linux net/ipv4/inetpeer.c)
//!
//! One [`InetPeer`] per remote address a namespace has heard from
//! (Linux struct inet_peer in net->ipv4.peers): the IP identifier
//! counter of fragments received from it (`rid`, for ipfrag_max_dist)
//! and the rate limits of ICMP/ICMPv6 errors and redirects sent to it. Peers are
//! created on demand and collected once unreferenced and old enough (Linux
//! inet_peer_gc: a time to live falling from 10 to 2 minutes as the table
//! nears its threshold, 0 past it).
//!
//! The collector looks at the entries a locked lookup passes on its
//! way down the tree (Linux lookup()'s gc_stack, at most PEER_MAX_GC),
//! as Linux. The tree is ordered by a keyed hash of the address: by the
//! address itself, a sender of spoofed packets could choose whom its
//! lookups pass, and have a peer collected to reset its rate limit.
//!
//! Locking: `InetPeerBase.tree` (spin, thread only: softnet's
//! reassembly, senders of ICMP) is a leaf; the node and the peer are allocated
//! GFP_ATOMIC before it is taken. Deviation: Linux looks up under a
//! seqlock without the lock first; hk always takes it.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering::Relaxed};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::uapi::IpAddr;
use crate::sync::Spinlock;
use crate::util::kalloc::try_arc_gfp;
use crate::util::rbtree::{RbTree, RbTreeNodeReservation};

/// Candidates the collector looks at per insert (Linux PEER_MAX_GC)
const PEER_MAX_GC: usize = 32;
/// Time to live under load and usually, ms (Linux inet_peer_minttl,
/// inet_peer_maxttl)
const MINTTL: u64 = 120_000;
const MAXTTL: u64 = 600_000;

/// Burst allowance in multiples of the rate (XRLIM_BURST_FACTOR)
const XRLIM_BURST: u64 = 6;

/// Redirects a host is sent before it counts as deaf to them; the time
/// after the first, doubled each time; the quiet that forgets it all, ms
/// (Linux ip_rt_redirect_number, _load, _silence)
pub const REDIRECT_NUMBER: u32 = 9;
const REDIRECT_LOAD: u64 = 20;
const REDIRECT_SILENCE: u64 = REDIRECT_LOAD << (REDIRECT_NUMBER + 1);
/// Credit an unreachable costs, and the most there is, ms (Linux
/// ip_rt_error_cost, ip_rt_error_burst)
const ERROR_COST: u64 = 1000;
const ERROR_BURST: u64 = 5 * ERROR_COST;

/// May a host be told of a better way now?
#[derive(Debug, PartialEq, Eq)]
pub enum RedirectLimit {
    /// Yes, for the n-th time in a row
    Send(u32),
    Wait,
}

/// Where a peer is in the tree: by SipHash under a key made at boot,
/// then by address (Linux inetpeer_entry_cmp)
type Key = (u64, IpAddr);

const EMPTY_KEY: Key = (0, IpAddr::V4(Ipv4Addr(0)));

/// Linux inetpeer_addr_hash
fn key(addr: IpAddr) -> Key {
    const SEED: u64 = 0x696e_6574_7065_6572;
    let h = match addr {
        IpAddr::V4(a) => crate::net::inet::port::secure_hash(SEED, &[u64::from(a.0)]),
        IpAddr::V6(a) => {
            let lo = u64::from_ne_bytes([
                a.0[0], a.0[1], a.0[2], a.0[3], a.0[4], a.0[5], a.0[6], a.0[7],
            ]);
            let hi = u64::from_ne_bytes([
                a.0[8], a.0[9], a.0[10], a.0[11], a.0[12], a.0[13], a.0[14], a.0[15],
            ]);
            crate::net::inet::port::secure_hash(SEED, &[lo, hi])
        }
    };
    (h, addr)
}

/// A remote address's state (Linux struct inet_peer)
pub struct InetPeer {
    /// Fragments received from it (Linux rid)
    pub rid: AtomicU32,
    /// Credit to send it ICMP, and when that last grew, ms (Linux
    /// rate_tokens, rate_last: as there, two CPUs at once may both
    /// spend the same credit)
    rate_tokens: AtomicU64,
    rate_last: AtomicI64,
    /// Redirects sent to it in a row (Linux n_redirects)
    n_redirects: AtomicU32,
    /// Last looked up, ms (Linux dtime)
    dtime: AtomicU64,
}

/// The clock as a signed count: a peer's times may be before the boot
fn ms(now: u64) -> i64 {
    now.cast_signed()
}

/// ms from `last` to `now`, 0 if another CPU was there later
fn since(last: i64, now: u64) -> u64 {
    u64::try_from(ms(now) - last).unwrap_or(0)
}

impl InetPeer {
    /// New at `now`, with a full burst (Linux inet_getpeer: rate_last
    /// 60 s back, which in the first minute is before the boot)
    fn new(now: u64) -> Self {
        Self {
            rid: AtomicU32::new(0),
            rate_tokens: AtomicU64::new(0),
            rate_last: AtomicI64::new(ms(now) - 60_000),
            n_redirects: AtomicU32::new(0),
            dtime: AtomicU64::new(now),
        }
    }

    /// May another ICMP packet go to it at `now`, one per `timeout` ms
    /// after a burst? (Linux inet_peer_xrlim_allow)
    pub fn xrlim_allow(&self, now: u64, timeout: u64) -> bool {
        let old = self.rate_tokens.load(Relaxed);
        let mut tokens = old;
        let delta = since(self.rate_last.load(Relaxed), now);
        if delta != 0 {
            self.rate_last.store(ms(now), Relaxed);
            tokens = (tokens + delta).min(XRLIM_BURST * timeout);
        }
        let ok = tokens >= timeout;
        if ok {
            tokens -= timeout;
        }
        if tokens != old {
            self.rate_tokens.store(tokens, Relaxed);
        }
        ok
    }

    /// May it be sent a redirect at `now`? (Linux ip_rt_send_redirect:
    /// at doubling intervals, REDIRECT_NUMBER times, then not before it
    /// has sent nothing to redirect for REDIRECT_SILENCE)
    pub fn redirect_allow(&self, now: u64) -> RedirectLimit {
        let last = self.rate_last.load(Relaxed);
        if since(last, now) > REDIRECT_SILENCE {
            self.rate_tokens.store(0, Relaxed);
            self.n_redirects.store(0, Relaxed);
        }
        let n = self.n_redirects.load(Relaxed);
        if n >= REDIRECT_NUMBER {
            // The last packet to redirect seen, not the last redirect
            self.rate_last.store(ms(now), Relaxed);
            return RedirectLimit::Wait;
        }
        if n != 0 && since(last, now) <= REDIRECT_LOAD << n {
            return RedirectLimit::Wait;
        }
        self.rate_last.store(ms(now), Relaxed);
        self.n_redirects.store(n + 1, Relaxed);
        RedirectLimit::Send(n + 1)
    }

    /// May it be told at `now` that a destination is unreachable? (Linux
    /// ip_error: one a second after a burst of five)
    pub fn error_allow(&self, now: u64) -> bool {
        let delta = since(self.rate_last.swap(ms(now), Relaxed), now);
        let tokens = (self.rate_tokens.load(Relaxed) + delta).min(ERROR_BURST);
        let ok = tokens >= ERROR_COST;
        let left = if ok { tokens - ERROR_COST } else { tokens };
        self.rate_tokens.store(left, Relaxed);
        ok
    }
}

/// A namespace's peers (Linux struct inet_peer_base)
pub struct InetPeerBase {
    tree: Spinlock<RbTree<Key, Arc<InetPeer>>>,
}

impl Default for InetPeerBase {
    fn default() -> Self {
        Self {
            tree: Spinlock::new(RbTree::new()),
        }
    }
}

/// Entries at which the collector turns aggressive (Linux
/// inet_peer_threshold: 1% of memory, 4096..65664)
fn threshold() -> usize {
    let pages = crate::FRAME_ALLOCATOR.buffer_pages();
    // 64-byte cache-aligned entries in 1% of the memory
    (pages * crate::mm::PAGE_SIZE as usize / (100 * 64)).clamp(4096, 65536 + 128)
}

/// Linux inet_peer_gc's time to live with `total` entries, in its
/// integer order: (maxttl - minttl) / HZ * total / threshold * HZ
fn ttl(total: usize, thresh: usize) -> u64 {
    if total >= thresh {
        return 0;
    }
    MAXTTL - (MAXTTL - MINTTL) / 1000 * total as u64 / thresh as u64 * 1000
}

/// The collector's candidates: the entries a locked lookup passed
/// (Linux lookup()'s gc_stack)
struct GcStack {
    keys: [Key; PEER_MAX_GC],
    n: usize,
}

impl GcStack {
    fn push(&mut self, k: Key) {
        if self.n < PEER_MAX_GC {
            self.keys[self.n] = k;
            self.n += 1;
        }
    }
}

impl InetPeerBase {
    /// The peer of `addr`, made if there is none (Linux inet_getpeer
    /// with a reference); None without memory
    pub fn get(&self, addr: IpAddr) -> Option<Arc<InetPeer>> {
        self.get_at(addr, crate::time::monotonic_ms(), threshold())
    }

    /// [`get`](Self::get) at `now` (ms) with collector threshold
    /// `thresh`
    fn get_at(&self, addr: IpAddr, now: u64, thresh: usize) -> Option<Arc<InetPeer>> {
        let k = key(addr);
        if let Some(p) = self.tree.lock().get(&k) {
            p.dtime.store(now, Relaxed);
            return Some(p.clone());
        }
        // Linux allocates under the lock, GFP_ATOMIC; hk before it
        let node = RbTreeNodeReservation::new_gfp(Gfp::ATOMIC).ok()?;
        let p = try_arc_gfp(InetPeer::new(now), Gfp::ATOMIC).ok()?;
        let mut t = self.tree.lock();
        let mut gc = GcStack {
            keys: [EMPTY_KEY; PEER_MAX_GC],
            n: 0,
        };
        let found = t
            .get_mut_visiting(&k, |k, _| gc.push(*k))
            .map(|o| o.clone());
        let p = match found {
            Some(o) => {
                o.dtime.store(now, Relaxed);
                o
            }
            None => {
                drop(t.insert(node.into_node(k, p.clone())));
                p
            }
        };
        let gone = Self::gc(&mut t, &gc, now, thresh);
        drop(t);
        drop(gone);
        Some(p)
    }

    /// Linux inet_peer_gc: of the candidates, those unreferenced and
    /// unused for the time to live leave; their nodes come back to free
    /// after the unlock
    fn gc(
        t: &mut RbTree<Key, Arc<InetPeer>>,
        gc: &GcStack,
        now: u64,
        thresh: usize,
    ) -> [Option<PeerNode>; PEER_MAX_GC] {
        let ttl = ttl(t.len(), thresh);
        let dead = |k: &Key| {
            t.get(k).is_some_and(|p| {
                let age = now.saturating_sub(p.dtime.load(Relaxed));
                age >= ttl && Arc::strong_count(p) == 1
            })
        };
        let mut keys = [EMPTY_KEY; PEER_MAX_GC];
        let mut n = 0;
        for k in gc.keys[..gc.n].iter().filter(|k| dead(k)) {
            keys[n] = *k;
            n += 1;
        }
        core::array::from_fn(|i| if i < n { t.remove_node(&keys[i]) } else { None })
    }
}

type PeerNode = crate::util::rbtree::RbTreeNode<Key, Arc<InetPeer>>;

#[cfg(test)]
mod tests {
    use super::*;

    /// A source spraying ascending addresses, every old peer expired:
    /// the collector keeps the table near its threshold (Linux
    /// inet_getpeer gathers its candidates on the lookup path, both
    /// sides of the key)
    #[test]
    fn ascending_keys_stay_bounded() {
        let b = InetPeerBase::default();
        let thresh = 64;
        for i in 0..20_000u32 {
            let now = u64::from(i) * MAXTTL;
            drop(b.get_at(IpAddr::V4(Ipv4Addr(i)), now, thresh));
        }
        let n = b.tree.lock().len();
        assert!(n <= 2 * thresh, "{n} peers");
    }

    /// Lookups of the addresses around a peer's do not make the
    /// collector take it, the table being full: which entries a lookup
    /// passes cannot be told from the addresses
    #[test]
    fn neighbours_do_not_evict() {
        let b = InetPeerBase::default();
        let thresh = 1024;
        let victim = IpAddr::V4(Ipv4Addr(0xc000_0280));
        for i in 0..thresh as u32 {
            drop(b.get_at(
                IpAddr::V4(Ipv4Addr(0x0a00_0000 + i * 0x3_0001)),
                0,
                usize::MAX,
            ));
        }
        let spent = b.get_at(victim, 0, usize::MAX).unwrap();
        while spent.xrlim_allow(0, 1000) {}
        drop(spent);
        for i in 1..9 {
            drop(b.get_at(IpAddr::V4(Ipv4Addr(0xc000_0280 - i)), 1, thresh));
            drop(b.get_at(IpAddr::V4(Ipv4Addr(0xc000_0280 + i)), 1, thresh));
        }
        assert!(b.tree.lock().get(&key(victim)).is_some());
        // Nor is its credit back
        assert!(!b.get_at(victim, 1, thresh).unwrap().xrlim_allow(1, 1000));
    }

    /// IPv6 peers share the same tree, hashing, and burst limit as IPv4 peers
    #[test]
    fn ipv6_peers_and_burst() {
        use crate::net::inet6::ipv6::Ipv6Addr;

        let b = InetPeerBase::default();
        let a = IpAddr::V6(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]));
        let c = IpAddr::V6(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]));
        let pa = b.get_at(a, 10_000, 64).unwrap();
        let pc = b.get_at(c, 10_000, 64).unwrap();
        assert!(!Arc::ptr_eq(&pa, &pc));
        assert!(Arc::ptr_eq(&pa, &b.get_at(a, 10_001, 64).unwrap()));
        let sent = (0..10).filter(|_| pa.xrlim_allow(10_000, 1000)).count();
        assert_eq!(sent as u64, XRLIM_BURST);
        assert!(pc.xrlim_allow(10_000, 1000));
    }

    #[test]
    fn rate_burst_then_rate() {
        let p = InetPeer::new(100_000);
        let sent = (0..20).filter(|_| p.xrlim_allow(100_000, 1000)).count();
        assert_eq!(sent, 6);
        assert!(!p.xrlim_allow(100_500, 1000));
        assert!(p.xrlim_allow(101_000, 1000));
        assert!(!p.xrlim_allow(101_001, 1000));
    }

    #[test]
    fn ttl_falls_with_load() {
        assert_eq!(ttl(0, 4096), 600_000);
        assert_eq!(ttl(2048, 4096), 360_000);
        assert_eq!(ttl(4096, 4096), 0);
    }

    /// A peer met just after boot has its full burst too
    #[test]
    fn first_minute() {
        for boot in [0, 1, 3000, 59_999, 60_000, 1 << 40] {
            let p = InetPeer::new(boot);
            let n = (0..10).filter(|_| p.xrlim_allow(boot, 1000)).count();
            assert_eq!(n as u64, XRLIM_BURST, "{boot}");
        }
    }

    /// Redirects at doubling intervals, nine in a row, then silence
    /// until the host has been quiet
    #[test]
    fn redirects() {
        let p = InetPeer::new(100_000);
        let mut now = 100_000;
        for n in 1..=REDIRECT_NUMBER {
            assert_eq!(p.redirect_allow(now), RedirectLimit::Send(n));
            now += REDIRECT_LOAD << n;
            assert_eq!(p.redirect_allow(now), RedirectLimit::Wait, "{n}");
            now += 1;
        }
        // Deaf: every packet starts the wait anew
        assert_eq!(p.redirect_allow(now), RedirectLimit::Wait);
        for _ in 0..3 {
            now += REDIRECT_SILENCE;
            assert_eq!(p.redirect_allow(now), RedirectLimit::Wait);
        }
        now += REDIRECT_SILENCE + 1;
        assert_eq!(p.redirect_allow(now), RedirectLimit::Send(1));
    }

    /// A burst of five errors, then one a second
    #[test]
    fn errors() {
        let p = InetPeer::new(100_000);
        for _ in 0..5 {
            assert!(p.error_allow(100_000));
        }
        assert!(!p.error_allow(100_999));
        assert!(p.error_allow(101_000));
        assert!(!p.error_allow(101_001));
    }
}
