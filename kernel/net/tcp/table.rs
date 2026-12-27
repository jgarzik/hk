//! The TCP socket tables (Linux struct inet_hashinfo tcp_hashinfo:
//! inet_hashtables.c, inet_connection_sock.c, inet_timewait_sock.c)
//!
//! One set of tables for every network namespace, as Linux: an entry
//! matches a lookup only in its own namespace (net_eq). A namespace's
//! [`TcpTables`] is its handle on them (`NetNamespace.tcp`).
//!
//! - `ehash`: four-tuple -> connection (SYN_SENT to the synchronized
//!   states), a listener's request or TIME_WAIT entry; tuples are
//!   unique. One
//!   hlist_nulls RCU chain per bucket holds them all (Linux:
//!   sock_common heads each kind), each through an [`Eh`] node naming its
//!   namespace, tuple and owner; a socket entering TIME_WAIT is
//!   replaced by its entry under the bucket's one lock.
//! - `lhash`: listeners by (namespace, local port), an hlist_nulls RCU
//!   chain per bucket (Linux lhash2; address and device scored). Those
//!   with SO_REUSEPORT at one address form a group (`TcpSock.reuse`),
//!   whose member a flow hash picks.
//! - `bhash`: bind buckets (Linux inet_bind_bucket) by (namespace,
//!   local port) holding the port's owners (bound, listening, connected
//!   and TIME_WAIT sockets; a listener's child from its handshake's
//!   completion, never as a request) for the bind conflict rules; an
//!   owner that came from bind()/listen() (`by_bind`, Linux
//!   tb->fastreuse >= 0) keeps connect()'s ephemeral port selection off
//!   its port, while ports chosen by connect() are shared by different
//!   four-tuples (Linux __inet_hash_connect). A bucket is allocated
//!   GFP_ATOMIC under its chain's lock (Linux inet_bind_bucket_create)
//!   and freed with its last owner.
//!
//! ## Locking
//!
//! Lookups (`lookup`, `listener`, /proc/net/tcp) walk the ehash and
//! lhash chains under `rcu::read_lock` with no lock and take a
//! reference to what they find, re-checking its key after (Linux
//! __inet_lookup_established: refcount_inc_not_zero and the key
//! recheck); a chain's reference to an entry taken off is dropped a
//! grace period later (`NullsUnlinked::defer`, `rcu::put_rcu`), so a
//! reader never sees a freed entry (Linux: the hash's sock_hold plus
//! SLAB_TYPESAFE_BY_RCU). Writers take the chain's bucket lock (spin,
//! thread context; Linux inet_ehash_lockp, ilb2->lock). Order: bhash
//! chain -> bind bucket owners -> ehash bucket; `Inet.addr`
//! of candidates is read under the bhash locks and under RCU, and a
//! TIME_WAIT entry's `inner` under a bhash chain (`check_established`);
//! lhash bucket -> `REUSEPORT_LOCK`.
//! Socket locks (`TcpSock.lock`, owner or slock) are never taken under a
//! table lock (callers may hold their own).

use crate::net::mib::{INUSE_TCP, INUSE_TCP6, INUSE_TW, LINUX_MIB_TIMEWAITRECYCLED};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::sync::Spinlock;

use super::TcpSock;
use super::output::Tuple;
use super::reqsk::ReqSock;
use super::timewait::{Reuse, TimeWait};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::sock::sf;
use crate::net::core::sock_reuseport;
use crate::net::inet::ipv4::{IPPROTO_TCP, Ipv4Addr};
use crate::net::inet::port::{self, BindInfo, Flow, Parity};
use crate::net::inet6::ipv6::Ipv6Addr;
use crate::net::uapi::{AF_INET, AF_INET6, Family};
use crate::net::{IpAddr, NetNamespace};
use crate::sync::rcu::RcuPuts;
use crate::util::error::KernelError;
use crate::util::hlist_nulls::{NullsGuard, NullsHead, NullsLink};
use crate::util::kalloc::try_arc_gfp;
use crate::util::list::{ArcList, Link};

crate::nulls_adapter!(pub(super) EhLink, Eh, link);
crate::rcu_puts!(Eh, rcu);
crate::nulls_adapter!(pub(super) SkLhash, TcpSock, lh_link);
crate::adapter!(pub(super) SkBind, TcpSock, bind_link);
crate::adapter!(pub(super) TwBind, TimeWait, bind_link);
crate::adapter!(BucketLink, BindBucket, link);

/// An ehash entry found by a lookup
#[derive(Clone)]
pub enum Ent {
    Sk(Arc<TcpSock>),
    Tw(Arc<TimeWait>),
    /// A listener's request (Linux TCP_NEW_SYN_RECV)
    Req(Arc<ReqSock>),
}

/// A TIME_WAIT entry whose tuple a connection took, and what it takes
/// over with it
type Reused = Option<(Arc<TimeWait>, Reuse)>;

/// An ehash entry (Linux the hash part of struct sock_common: skc_net,
/// the four-tuple, skc_nulls_node), with a reference to what it hashes.
/// Made before any table lock by whoever hashes it; its key is set
/// before each insert. The entry keeps its owner alive while hashed;
/// the owner holds it to unhash it, and the chain's reference goes a
/// grace period after (`NullsUnlinked::defer`).
pub struct Eh {
    link: NullsLink,
    net: usize,
    key: EhKey,
    ent: Ent,
    rcu: RcuPuts,
}

impl Eh {
    /// An unhashed entry of `net` for `ent`, allocated with `gfp`
    pub fn new(net: &NetNamespace, ent: Ent, gfp: Gfp) -> Result<Arc<Self>, KernelError> {
        try_arc_gfp(
            Self {
                link: NullsLink::new(),
                net: net_id(net),
                key: EhKey::new(),
                ent,
                rcu: RcuPuts::new(),
            },
            gfp,
        )
    }

    /// It is the entry of the request `r`
    fn is_req(&self, r: &ReqSock) -> bool {
        matches!(&self.ent, Ent::Req(q) if core::ptr::eq(Arc::as_ptr(q), r))
    }

    /// Publish `t` as this entry's ehash key before inserting into a bucket.
    /// For native IPv6 `Ent::Sk`, the full 32-byte address pair is stored on
    /// `TcpSock.eh_v6` before the `Release` store of `key.ports`; `Ent::Tw`
    /// and `Ent::Req` already hold their immutable `tuple`.
    fn set_key(&self, t: &Tuple) {
        let t = t.canonical();
        let (fam, word, ports) = EhKey::encode(&t);
        if fam == AF_INET6 as u8 {
            let (IpAddr::V6(l), IpAddr::V6(r)) = (t.laddr, t.raddr) else {
                unreachable!()
            };
            match &self.ent {
                Ent::Sk(sk) => {
                    for (slot, val) in sk.eh_v6.iter().zip(encode_v6_words(l, r)) {
                        slot.store(val, Ordering::Relaxed);
                    }
                }
                Ent::Tw(tw) => debug_assert_eq!(tw.tuple.canonical(), t),
                Ent::Req(req) => debug_assert_eq!(req.tuple.canonical(), t),
            }
        }
        self.key.set_raw(fam, word, ports);
    }

    /// True if this entry is hashed under `t` (lockless RCU or bucket lock).
    fn matches(&self, t: &Tuple) -> bool {
        let t = t.canonical();
        let (fam, word, ports) = EhKey::encode(&t);
        if !self.key.matches_raw(fam, word, ports) {
            return false;
        }
        if fam != AF_INET6 as u8 {
            return true;
        }
        let (IpAddr::V6(l), IpAddr::V6(r)) = (t.laddr, t.raddr) else {
            return false;
        };
        match &self.ent {
            Ent::Sk(sk) => {
                let want = encode_v6_words(l, r);
                sk.eh_v6
                    .iter()
                    .zip(want)
                    .all(|(slot, w)| slot.load(Ordering::Relaxed) == w)
            }
            Ent::Tw(tw) => {
                let twt = tw.tuple.canonical();
                twt.laddr == t.laddr && twt.raddr == t.raddr
            }
            Ent::Req(req) => {
                let rt = req.tuple.canonical();
                rt.laddr == t.laddr && rt.raddr == t.raddr
            }
        }
    }

    /// The tuple it was last hashed under
    fn tuple(&self) -> Tuple {
        let (fam, word, lport, rport) = self.key.get_raw();
        if fam == AF_INET6 as u8 {
            match &self.ent {
                Ent::Sk(sk) => {
                    let w = [
                        sk.eh_v6[0].load(Ordering::Relaxed),
                        sk.eh_v6[1].load(Ordering::Relaxed),
                        sk.eh_v6[2].load(Ordering::Relaxed),
                        sk.eh_v6[3].load(Ordering::Relaxed),
                    ];
                    let (l, r) = decode_v6_words(w);
                    Tuple::v6(l, lport, r, rport)
                }
                Ent::Tw(tw) => tw.tuple.canonical(),
                Ent::Req(req) => req.tuple.canonical(),
            }
        } else {
            Tuple::v4(
                Ipv4Addr((word >> 32) as u32),
                lport,
                Ipv4Addr(word as u32),
                rport,
            )
        }
    }
}

/// A port's owners (Linux inet_bind_bucket)
struct BindBucket {
    link: Link,
    /// The namespace (its address: Linux ib_net) and the port
    net: usize,
    port: u16,
    /// Linux tb->owners (sockets) and the TIME_WAIT entries that took
    /// their place; a leaf under the chain lock
    owners: Spinlock<Owners>,
}

#[derive(Default)]
struct Owners {
    sk: ArcList<SkBind>,
    tw: ArcList<TwBind>,
}

impl Owners {
    fn is_empty(&self) -> bool {
        self.sk.is_empty() && self.tw.is_empty()
    }

    /// No owner but `me` conflicts with `info` (Linux
    /// inet_csk_bind_conflict)
    fn free_for(&self, me: &TcpSock, info: &BindInfo) -> bool {
        let sk = self
            .sk
            .iter()
            .filter(|o| !core::ptr::eq(*o, me))
            .all(|o| !port::conflict(info, &o.bind_info(o.addr().rcv_saddr), true));
        sk && self.tw.iter().all(|o| !port::conflict(info, &o.bind, true))
    }

    /// Only connect() uses the port (Linux tb->fastreuse == -1)
    fn connect_only(&self) -> bool {
        self.sk.iter().all(|o| !o.by_bind.load(Ordering::Relaxed))
            && self.tw.iter().all(|o| !o.by_bind)
    }
}

/// The tables (Linux struct inet_hashinfo)
struct Hashinfo {
    /// Connections, requests, and TIME_WAIT entries, one chain per
    /// bucket
    ehash: Box<[NullsHead<EhLink>]>,
    lhash: Box<[NullsHead<SkLhash>]>,
    bhash: Box<[Spinlock<ArcList<BucketLink>>]>,
}

static HASHINFO: spin::Once<Hashinfo> = spin::Once::new();

/// Listener buckets (Linux INET_LHTABLE_SIZE)
const LHASH: usize = 256;

/// Size the tables from memory (Linux tcp_init: alloc_large_system_hash
/// for ehash and bhash, one bucket per 16 pages of buffer memory, a
/// power of two between 1 Ki and 1 Mi buckets)
pub fn init() {
    let n = (crate::FRAME_ALLOCATOR.buffer_pages() / 16)
        .next_power_of_two()
        .clamp(1 << 10, 1 << 20);
    let mut bhash = alloc::vec::Vec::new();
    bhash.resize_with(n, || Spinlock::new(ArcList::new()));
    super::mem::set_max_orphans(n);
    super::netns::set_max_tw_default(n);
    HASHINFO.call_once(|| Hashinfo {
        ehash: NullsHead::table(n).expect("tcp: ehash"),
        lhash: NullsHead::table(LHASH).expect("tcp: lhash"),
        bhash: bhash.into_boxed_slice(),
    });
    // Linux tcp_metrics_init
    super::metrics::init();
    // Linux tcp_sk_init(init_net) -> tcp_set_hashinfo, after tcp_init
    // sized the table: the initial namespace was made before it
    crate::net::core::netns::init_net_ns()
        .sysctl
        .tcp_max_syn_backlog
        .store(max_syn_backlog(), Ordering::Relaxed);
}

/// A namespace's initial tcp_max_syn_backlog (Linux tcp_set_hashinfo:
/// max(128, ehash entries / 128), of the one table every namespace
/// shares; 128 before it is sized)
pub fn max_syn_backlog() -> i32 {
    HASHINFO
        .get()
        .map_or(128, |h| (h.ehash.len() / 128).max(128) as i32)
}

fn hi() -> &'static Hashinfo {
    HASHINFO.get().expect("tcp tables not initialized")
}

/// The chains of lhash (`table` 0) or ehash
pub(super) fn slots(table: usize) -> usize {
    if table == 0 {
        hi().lhash.len()
    } else {
        hi().ehash.len()
    }
}

/// Fold an `IpAddr` to a 32-bit address word for `port::Flow` ephemeral-port
/// hashing (IPv4 and `::ffff:a.b.c.d` use their IPv4 address; native IPv6
/// XOR-folds its four 32-bit words).
fn flow_addr(a: IpAddr) -> Ipv4Addr {
    match a {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or_else(|| {
            let [w0, w1, w2, w3] = v6.words_be();
            Ipv4Addr(w0 ^ w1 ^ w2 ^ w3)
        }),
    }
}

/// Linux inet_ehashfn / inet6_ehashfn: a keyed hash of the namespace and
/// canonical four-tuple (IPv4-mapped tuples canonicalize to IPv4).
fn ehashfn(net: usize, t: &Tuple) -> u64 {
    let t = t.canonical();
    let ports = (u64::from(t.lport) << 16) | u64::from(t.rport);
    match (t.laddr, t.raddr) {
        (IpAddr::V4(l), IpAddr::V4(r)) => {
            let w = [net as u64, (u64::from(l.0) << 32) | u64::from(r.0), ports];
            port::secure_hash(0x7463_7065_6861, &w)
        }
        (IpAddr::V6(l), IpAddr::V6(r)) => {
            let lb = l.octets();
            let rb = r.octets();
            let w = [
                net as u64,
                u64::from_be_bytes([lb[0], lb[1], lb[2], lb[3], lb[4], lb[5], lb[6], lb[7]]),
                u64::from_be_bytes([lb[8], lb[9], lb[10], lb[11], lb[12], lb[13], lb[14], lb[15]]),
                u64::from_be_bytes([rb[0], rb[1], rb[2], rb[3], rb[4], rb[5], rb[6], rb[7]]),
                u64::from_be_bytes([rb[8], rb[9], rb[10], rb[11], rb[12], rb[13], rb[14], rb[15]]),
                ports,
            ];
            port::secure_hash(0x7463_7036_6568, &w)
        }
        _ => port::secure_hash(0x7463_7065_6861, &[net as u64, ports]),
    }
}

/// Linux inet_bhashfn / ipv4_portaddr_hash: namespace and port
fn porthash(net: usize, port: u16) -> u64 {
    port::secure_hash(0x7463_7062_6861, &[net as u64, u64::from(port)])
}

fn encode_v6_words(l: Ipv6Addr, r: Ipv6Addr) -> [u64; 4] {
    let lb = l.octets();
    let rb = r.octets();
    [
        u64::from_be_bytes([lb[0], lb[1], lb[2], lb[3], lb[4], lb[5], lb[6], lb[7]]),
        u64::from_be_bytes([lb[8], lb[9], lb[10], lb[11], lb[12], lb[13], lb[14], lb[15]]),
        u64::from_be_bytes([rb[0], rb[1], rb[2], rb[3], rb[4], rb[5], rb[6], rb[7]]),
        u64::from_be_bytes([rb[8], rb[9], rb[10], rb[11], rb[12], rb[13], rb[14], rb[15]]),
    ]
}

fn decode_v6_words(w: [u64; 4]) -> (Ipv6Addr, Ipv6Addr) {
    let mut lb = [0u8; 16];
    let mut rb = [0u8; 16];
    lb[0..8].copy_from_slice(&w[0].to_be_bytes());
    lb[8..16].copy_from_slice(&w[1].to_be_bytes());
    rb[0..8].copy_from_slice(&w[2].to_be_bytes());
    rb[8..16].copy_from_slice(&w[3].to_be_bytes());
    (Ipv6Addr::from_bytes(lb), Ipv6Addr::from_bytes(rb))
}

fn v6_addr_digest(w: &[u64; 4]) -> u64 {
    let mut h = w[0].wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17)
        ^ w[1].wrapping_mul(0xbf58_476d_1ce4_e5b9).rotate_left(31)
        ^ w[2].wrapping_mul(0x94d0_49bb_1331_11eb).rotate_left(47)
        ^ w[3].wrapping_mul(0xd6e8_feb8_6659_fd93);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^ (h >> 27)
}

/// An entry's compact 16-byte ehash key (Linux `sk_portpair` / `sk_addrpair`),
/// written before hashing and read by lockless lookups. For IPv4 `addrs` holds
/// `(laddr << 32) | raddr` directly; for native IPv6 it holds a 64-bit digest
/// of `(laddr, raddr)` and `Eh::matches` verifies the exact 32-byte address
/// pair on `Eh.ent` only on a 96-bit `(ports, digest)` hit.
pub(super) struct EhKey {
    addrs: core::sync::atomic::AtomicU64,
    ports: core::sync::atomic::AtomicU32,
    family: core::sync::atomic::AtomicU8,
}

impl EhKey {
    pub(super) const fn new() -> Self {
        Self {
            addrs: core::sync::atomic::AtomicU64::new(0),
            ports: core::sync::atomic::AtomicU32::new(0),
            family: core::sync::atomic::AtomicU8::new(0),
        }
    }

    fn set_raw(&self, fam: u8, word: u64, ports: u32) {
        self.family.store(fam, Ordering::Relaxed);
        self.addrs.store(word, Ordering::Relaxed);
        self.ports.store(ports, Ordering::Release);
    }

    fn matches_raw(&self, fam: u8, word: u64, ports: u32) -> bool {
        self.ports.load(Ordering::Acquire) == ports
            && self.family.load(Ordering::Relaxed) == fam
            && self.addrs.load(Ordering::Relaxed) == word
    }

    fn get_raw(&self) -> (u8, u64, u16, u16) {
        let p = self.ports.load(Ordering::Acquire);
        let fam = self.family.load(Ordering::Relaxed);
        let word = self.addrs.load(Ordering::Relaxed);
        (fam, word, (p >> 16) as u16, p as u16)
    }

    fn encode(t: &Tuple) -> (u8, u64, u32) {
        let ports = (u32::from(t.lport) << 16) | u32::from(t.rport);
        match (t.laddr, t.raddr) {
            (IpAddr::V6(l), IpAddr::V6(r)) => (
                AF_INET6 as u8,
                v6_addr_digest(&encode_v6_words(l, r)),
                ports,
            ),
            (IpAddr::V4(l), IpAddr::V4(r)) => (
                AF_INET as u8,
                (u64::from(l.0) << 32) | u64::from(r.0),
                ports,
            ),
            _ => (0, 0, ports),
        }
    }
}

/// A namespace's handle on the TCP tables: its address is the
/// namespace's identity in them (Linux net_eq)
#[derive(Default)]
pub struct TcpTables {
    /// The namespace's Fast Open keys (Linux net->ipv4.tcp_fastopen_ctx,
    /// replaced whole: tcp_fastopen_reset_cipher); leaf
    fastopen_ctx: Spinlock<Option<super::fastopen::Ctx>>,
    /// Active Fast Open paused (Linux tfo_active_disable_stamp, ms, and
    /// tfo_active_disable_times)
    pub tfo_disable_stamp: core::sync::atomic::AtomicU64,
    pub tfo_disable_times: core::sync::atomic::AtomicU32,
}

impl TcpTables {
    /// Linux tcp_fastopen_init_key_once: a random primary key unless
    /// the namespace has keys
    pub fn fastopen_init_key_once(&self) {
        let mut g = self.fastopen_ctx.lock();
        if g.is_none() {
            *g = Some(super::fastopen::Ctx::random());
        }
    }

    /// The namespace's keys
    pub fn fastopen_ctx(&self) -> Option<super::fastopen::Ctx> {
        *self.fastopen_ctx.lock()
    }

    /// Replace the namespace's keys (Linux tcp_fastopen_reset_cipher
    /// with no socket)
    pub fn fastopen_reset(&self, c: super::fastopen::Ctx) {
        *self.fastopen_ctx.lock() = Some(c);
    }
}

/// End every TIME_WAIT entry of the namespaces `nets` going (Linux
/// tcp_twsk_purge from cleanup_net, one walk for the batch): they hold
/// no active reference, so a namespace goes without waiting out their
/// 2MSL. A lookup that followed a moved entry walks its bucket again
/// (`find_rcu`).
pub fn twsk_purge(nets: &[Arc<NetNamespace>]) {
    let theirs = |e: &Eh| matches!(e.ent, Ent::Tw(_)) && nets.iter().any(|n| e.net == net_id(n));
    for b in hi().ehash.iter() {
        loop {
            let tw = {
                let g = crate::sync::rcu::read_lock();
                b.find_rcu(&g, |e| theirs(e))
                    .and_then(|e| match &e.get().ent {
                        Ent::Tw(tw) => Some(tw.clone()),
                        Ent::Sk(_) | Ent::Req(_) => None,
                    })
            };
            let Some(tw) = tw else { break };
            tw.kill();
        }
    }
}

/// Count `s` in or out of its namespace's TCP / TCP6 inuse counter, once each
/// way (Linux `sock_prot_inuse_add` at hash and unhash).
pub fn tcp_inuse(s: &TcpSock, up: bool) {
    if s.inuse.swap(up, Ordering::Relaxed) != up {
        let idx = match s.sk_family {
            Family::Inet6 => INUSE_TCP6,
            Family::Inet | Family::Unspec => INUSE_TCP,
        };
        s.sk.net.mib.inuse_add(idx, up);
    }
}

/// The namespace an entry is in, as the tables name it
fn net_id(net: &NetNamespace) -> usize {
    core::ptr::from_ref(&net.tcp).addr()
}

impl TcpTables {
    fn id(&self) -> usize {
        core::ptr::from_ref(self).addr()
    }

    fn ehead(&self, t: &Tuple) -> &'static NullsHead<EhLink> {
        let h = hi();
        &h.ehash[(ehashfn(self.id(), t) as usize) & (h.ehash.len() - 1)]
    }

    fn lhead(&self, port: u16) -> &'static NullsHead<SkLhash> {
        let h = hi();
        &h.lhash[(porthash(self.id(), port) as usize) & (LHASH - 1)]
    }

    fn bchain(&self, port: u16) -> &'static Spinlock<ArcList<BucketLink>> {
        let h = hi();
        &h.bhash[(porthash(self.id(), port) as usize) & (h.bhash.len() - 1)]
    }

    fn mine_sk(&self, s: &TcpSock) -> bool {
        net_id(&s.sk.net) == self.id()
    }

    /// `e` is this namespace's entry for `t`
    fn is(&self, e: &Eh, t: &Tuple) -> bool {
        e.net == self.id() && e.matches(t)
    }

    /// Run `f` on `port`'s bucket of this namespace, made (GFP_ATOMIC,
    /// Linux inet_bind_bucket_create) if `make` and there is none;
    /// None without a bucket or memory
    fn with_bucket<R>(
        &self,
        chain: &mut ArcList<BucketLink>,
        port: u16,
        make: bool,
        f: impl FnOnce(&BindBucket) -> R,
    ) -> Option<R> {
        let id = self.id();
        if let Some(b) = chain.iter().find(|b| b.net == id && b.port == port) {
            return Some(f(b));
        }
        if !make {
            return None;
        }
        let b = try_arc_gfp(
            BindBucket {
                link: Link::new(),
                net: id,
                port,
                owners: Spinlock::new(Owners::default()),
            },
            Gfp::ATOMIC,
        )
        .ok()?;
        let r = f(&b);
        chain.push_back(b);
        Some(r)
    }

    /// Drop `port`'s bucket once it has no owner (Linux
    /// inet_bind_bucket_destroy)
    fn prune(&self, chain: &mut ArcList<BucketLink>, port: u16) {
        let id = self.id();
        let gone =
            chain.remove_first(|b| b.net == id && b.port == port && b.owners.lock().is_empty());
        drop(gone);
    }

    /// Add `s` to `port`'s owners in a held chain; false without memory
    fn own(
        &self,
        chain: &mut ArcList<BucketLink>,
        s: &Arc<TcpSock>,
        port: u16,
        by_bind: bool,
    ) -> bool {
        s.by_bind.store(by_bind, Ordering::Relaxed);
        self.with_bucket(chain, port, true, |b| {
            b.owners.lock().sk.push_back(s.clone())
        })
        .is_some()
    }

    /// Claim `port` for `s` (0: an unused port of the local range) after
    /// the conflict rules (Linux inet_csk_get_port)
    pub fn bind(
        &self,
        s: &Arc<TcpSock>,
        info: &BindInfo,
        port: u16,
        range: (u16, u16),
    ) -> Result<u16, KernelError> {
        if port != 0 {
            let mut c = self.bchain(port).lock();
            let free = self
                .with_bucket(&mut c, port, false, |b| b.owners.lock().free_for(s, info))
                .unwrap_or(true);
            if !free {
                return Err(KernelError::AddressInUse);
            }
            if !self.own(&mut c, s, port, true) {
                return Err(KernelError::NoBufferSpace);
            }
            return Ok(port);
        }
        let flow = Flow {
            proto: IPPROTO_TCP,
            saddr: flow_addr(info.addr),
            ..Default::default()
        };
        // Each candidate checked and claimed under its own chain lock
        // (Linux inet_csk_find_open_port)
        let claim = |p: u16| {
            let mut c = self.bchain(p).lock();
            self.with_bucket(&mut c, p, false, |_| ()).is_none() && self.own(&mut c, s, p, true)
        };
        port::bind_halves(range, info.reuse)
            .into_iter()
            .find_map(|r| port::ephemeral(r, flow, Parity::Bind, claim))
            .ok_or(KernelError::AddressInUse)
    }

    /// May `s`, owning `port`, listen (SO_REUSEADDR does not share with
    /// a listener)?
    pub fn can_listen(&self, s: &Arc<TcpSock>, info: &BindInfo, port: u16) -> bool {
        let mut i = *info;
        i.listen = true;
        let mut c = self.bchain(port).lock();
        self.with_bucket(&mut c, port, false, |b| b.owners.lock().free_for(s, &i))
            .unwrap_or(true)
    }

    /// A child completing its handshake shares its listener's port
    /// (Linux __inet_inherit_port); false without memory
    pub fn inherit(&self, child: &Arc<TcpSock>, port: u16) -> bool {
        let mut c = self.bchain(port).lock();
        self.own(&mut c, child, port, true)
    }

    /// `s` is an owner of `port`
    pub fn owns(&self, port: u16, s: &Arc<TcpSock>) -> bool {
        let mut c = self.bchain(port).lock();
        self.with_bucket(&mut c, port, false, |b| {
            b.owners
                .lock()
                .sk
                .iter()
                .any(|o| core::ptr::eq(o, Arc::as_ptr(s)))
        })
        .unwrap_or(false)
    }

    /// `s` releases `port` (Linux inet_put_port)
    pub fn unbind(&self, s: &Arc<TcpSock>, port: u16) {
        let mut c = self.bchain(port).lock();
        let gone = self.with_bucket(&mut c, port, false, |b| {
            b.owners
                .lock()
                .sk
                .remove_first(|o| core::ptr::eq(o, Arc::as_ptr(s)))
        });
        self.prune(&mut c, port);
        drop(c);
        drop(gone);
    }

    /// Hash `eh` (`s`'s entry) under `t` for connect() if no connection
    /// of this namespace has the tuple, nor a TIME_WAIT entry that may
    /// not be reused (Linux __inet_check_established, under the ehash
    /// bucket lock). A reused entry is replaced under that lock and
    /// returned with what the connection takes over; the caller `kill`s
    /// it with no table lock held. Linux asks tcp_twsk_unique under the
    /// bucket lock, reading the entry's fields without a lock of its
    /// own; here they are read under `TimeWait.inner` before, the
    /// bucket then looked at again. None: the tuple is taken
    fn check_established(
        &self,
        t: &Tuple,
        eh: &Arc<Eh>,
        s: &TcpSock,
        bound: bool,
    ) -> Option<Reused> {
        let mut reuse: Reused = None;
        loop {
            let mut g = self.ehead(t).lock();
            let old = g.find(|x| self.is(x, t));
            let tw = match old.as_ref().map(|e| &e.ent) {
                Some(Ent::Sk(_) | Ent::Req(_)) => return None,
                Some(Ent::Tw(w)) => Some(w),
                None => None,
            };
            if let Some(w) = tw
                && !reuse.as_ref().is_some_and(|(r, _)| Arc::ptr_eq(r, w))
            {
                let w = w.clone();
                drop(g);
                let r = w.unique(bound, crate::time::monotonic_ms())?;
                reuse = Some((w, r));
                continue;
            }
            eh.set_key(t);
            g.add_head_rcu(eh.clone());
            tcp_inuse(s, true);
            let Some(old) = old else {
                // The entry ended meanwhile: nothing is taken over
                return Some(None);
            };
            if let Some(u) = g.del_rcu(&old) {
                u.defer();
                s.sk.net.mib.inuse_add(INUSE_TW, false);
                s.sk.net.mib.net.inc(LINUX_MIB_TIMEWAITRECYCLED);
            }
            return Some(reuse);
        }
    }

    /// Hash `s` under `t` for connect(): with `t.lport` 0 pick an
    /// ephemeral port first (RFC 6056 offset; a port is usable if only
    /// connect() uses it and the four-tuple is free; Linux
    /// __inet_hash_connect, the bhash bucket lock held across the
    /// ehash insert). EADDRNOTAVAIL if the tuple of a bound port is
    /// taken or no port is left. With the tuple comes what a reused
    /// TIME_WAIT entry left.
    pub fn connect(
        &self,
        s: &Arc<TcpSock>,
        eh: &Arc<Eh>,
        mut t: Tuple,
        range: (u16, u16),
    ) -> Result<(Tuple, Option<Reuse>), KernelError> {
        // Linux inet_twsk_deschedule_put, with the table locks dropped
        let end = |r: Reused| {
            r.map(|(tw, u)| {
                tw.kill();
                u
            })
        };
        t = t.canonical();
        if t.lport != 0 {
            let r = self
                .check_established(&t, eh, s, true)
                .ok_or(KernelError::AddressNotAvailable)?;
            return Ok((t, end(r)));
        }
        let mut reuse = None;
        let flow = Flow {
            proto: IPPROTO_TCP,
            saddr: flow_addr(t.laddr),
            daddr: flow_addr(t.raddr),
            dport: t.rport,
        };
        let claim = |p: u16| {
            let tp = Tuple { lport: p, ..t };
            let mut c = self.bchain(p).lock();
            let usable = self
                .with_bucket(&mut c, p, false, |b| b.owners.lock().connect_only())
                .unwrap_or(true);
            if !usable {
                return false;
            }
            let Some(r) = self.check_established(&tp, eh, s, false) else {
                return false;
            };
            let owned = self.own(&mut c, s, p, false);
            drop(c);
            let r = end(r);
            if !owned {
                self.unhash(eh, s);
                return false;
            }
            reuse = r;
            true
        };
        t.lport = port::ephemeral(range, flow, Parity::Connect, claim)
            .ok_or(KernelError::AddressNotAvailable)?;
        Ok((t, reuse))
    }

    /// Insert a request, or a Fast Open child, through its entry `eh`;
    /// false if `t` is taken (Linux inet_ehash_insert)
    pub fn hash(&self, t: Tuple, eh: &Arc<Eh>) -> bool {
        let mut g = self.ehead(&t).lock();
        if g.find(|x| self.is(x, &t)).is_some() {
            return false;
        }
        eh.set_key(&t);
        g.add_head_rcu(eh.clone());
        true
    }

    /// Insert the child `s` through `eh` in place of its request `req`,
    /// under the bucket's one lock so a segment finds one of them; false
    /// if another took the request out, or without one (a SYN cookie's)
    /// if `t` is taken (Linux inet_ehash_nolisten)
    pub(super) fn hash_child(
        &self,
        t: Tuple,
        eh: &Arc<Eh>,
        req: Option<&ReqSock>,
        s: &TcpSock,
    ) -> bool {
        let mut g = self.ehead(&t).lock();
        let old = g.find(|x| self.is(x, &t));
        let ok = match (&old, req) {
            (Some(o), Some(r)) => o.is_req(r),
            (None, None) => true,
            _ => false,
        };
        if !ok {
            return false;
        }
        eh.set_key(&t);
        g.add_head_rcu(eh.clone());
        tcp_inuse(s, true);
        if let Some(u) = old.and_then(|o| g.del_rcu(&o)) {
            u.defer();
        }
        true
    }

    /// Take the request `r` out (Linux reqsk_queue_unlink); false if it
    /// was out already
    pub(super) fn unhash_req(&self, r: &ReqSock) -> bool {
        let mut g = self.ehead(&r.tuple).lock();
        let Some(u) = g.find(|x| x.is_req(r)).and_then(|e| g.del_rcu(&e)) else {
            return false;
        };
        u.defer();
        true
    }

    /// Remove `s`'s entry `eh` (Linux inet_unhash): the chain's
    /// reference goes a grace period later
    pub fn unhash(&self, eh: &Eh, s: &TcpSock) {
        let mut g = self.ehead(&eh.tuple()).lock();
        if let Some(u) = g.del_rcu(eh) {
            u.defer();
            tcp_inuse(s, false);
        }
    }

    /// The connection or TIME_WAIT entry for a segment's tuple, found
    /// under RCU (Linux __inet_lookup_established), its key checked
    /// again once referenced (an entry may be rehashed under another
    /// tuple meanwhile: a connect() trying ports)
    pub fn lookup(&self, t: &Tuple) -> Option<Ent> {
        let g = crate::sync::rcu::read_lock();
        let head = self.ehead(t);
        loop {
            let e = head.find_rcu(&g, |x| self.is(x, t))?;
            let ent = e.get().ent.clone();
            if e.get().matches(t) {
                return Some(ent);
            }
        }
    }

    /// `s` entered TIME_WAIT: `tw` replaces it in ehash (its entry
    /// `tw_eh` for `s`'s `eh`, hashed first under the bucket's one lock,
    /// so a lookup finds one of them) and as port owner (Linux
    /// inet_twsk_hashdance)
    pub fn tw_hashdance(
        &self,
        s: &Arc<TcpSock>,
        eh: Option<Arc<Eh>>,
        tw: &Arc<TimeWait>,
        tw_eh: &Arc<Eh>,
    ) {
        let port = tw.tuple.lport;
        let mut c = self.bchain(port).lock();
        let _ = self.with_bucket(&mut c, port, false, |b| {
            let mut o = b.owners.lock();
            if o.sk
                .remove_first(|x| core::ptr::eq(x, Arc::as_ptr(s)))
                .is_some()
            {
                o.tw.push_back(tw.clone());
            }
        });
        drop(c);
        let mib = &s.sk.net.mib;
        tw_eh.set_key(&tw.tuple);
        let mut g = self.ehead(&tw.tuple).lock();
        g.add_head_rcu(tw_eh.clone());
        mib.inuse_add(INUSE_TW, true);
        if let Some(u) = eh.and_then(|e| g.del_rcu(&e)) {
            u.defer();
            // Linux inet_twsk_hashdance: the socket leaves
            tcp_inuse(s, false);
        }
    }

    /// A TIME_WAIT entry ends (2MSL, RST, or a new SYN took its tuple);
    /// `eh` is its ehash entry, if it still had it
    pub fn tw_unhash(&self, tw: &Arc<TimeWait>, eh: Option<Arc<Eh>>) {
        let port = tw.tuple.lport;
        let mut c = self.bchain(port).lock();
        let gone = self.with_bucket(&mut c, port, false, |b| {
            b.owners
                .lock()
                .tw
                .remove_first(|x| core::ptr::eq(x, Arc::as_ptr(tw)))
        });
        self.prune(&mut c, port);
        drop(c);
        drop(gone);
        let Some(eh) = eh else { return };
        let mut g = self.ehead(&tw.tuple).lock();
        if let Some(u) = g.del_rcu(&eh) {
            u.defer();
            tw.net().mib.inuse_add(INUSE_TW, false);
        }
    }

    /// Hash the listener `s`, joining or starting a group if it has
    /// SO_REUSEPORT (Linux inet_hash into lhash2); fails if the group
    /// has no memory
    pub fn listen_add(&self, s: &Arc<TcpSock>) -> Result<(), KernelError> {
        let mut g = self.lhead(s.addr().sport).lock();
        if s.sk.flag(sf::REUSEPORT) {
            self.reuseport_add(&g, s)?;
        }
        g.add_head_rcu(s.clone());
        tcp_inuse(s, true);
        Ok(())
    }

    /// Join the group of a listener with the same family, `v6only`, owner,
    /// device, address, scope, and port, or start one (Linux
    /// inet_reuseport_add_sock)
    fn reuseport_add(
        &self,
        g: &NullsGuard<'_, SkLhash>,
        s: &Arc<TcpSock>,
    ) -> Result<(), KernelError> {
        let a = s.addr();
        let v6only = s.v6only();
        let peer = g.find(|o| {
            let b = o.addr();
            self.mine_sk(o)
                && o.sk_family == s.sk_family
                && o.v6only() == v6only
                && (b.sport, b.rcv_saddr, b.lscope) == (a.sport, a.rcv_saddr, a.lscope)
                && o.sk.flag(sf::REUSEPORT)
                && o.sk.cred.euid == s.sk.cred.euid
                && o.sk.bound_dev_if() == s.sk.bound_dev_if()
        });
        let mut o = sock_reuseport::lock();
        match peer {
            Some(p) => s.reuse.add(s, &p.reuse, &mut o),
            None => s.reuse.alloc(s, &mut o),
        }
    }

    /// Unhash a listener (Linux inet_unhash), out of its group first
    pub fn listen_del(&self, port: u16, s: &Arc<TcpSock>) {
        let mut g: NullsGuard<'_, SkLhash> = self.lhead(port).lock();
        if !s.reuse.is_none() {
            s.reuse.detach(s, &mut sock_reuseport::lock());
        }
        if let Some(u) = g.del_rcu(s) {
            u.defer();
            tcp_inuse(s, false);
        }
    }

    /// Listener for a segment of `t`, received on `dif` (Linux
    /// `__inet_lookup_listener` / `__inet6_lookup_listener` under RCU):
    /// supports IPv4 packets matching both `AF_INET` and `!v6only` `AF_INET6`
    /// wildcard/`::ffff:` listeners, and IPv6 packets matching `AF_INET6`
    /// listeners; specific address wins over wildcard, device-bound beats
    /// unbound, and `AF_INET` breaks ties over dual-stack `AF_INET6`.
    pub fn listener(&self, t: &Tuple, dif: u32) -> Option<Arc<TcpSock>> {
        let t = t.canonical();
        // Linux compute_score for IPv4 and IPv6 listeners.
        let score = |s: &TcpSock| -> i32 {
            if !self.mine_sk(s) {
                return 0;
            }
            let a = s.addr();
            if a.sport != t.lport {
                return 0;
            }
            let dev = s.sk.bound_dev_if();
            if dev != 0 && dev != dif {
                return 0;
            }
            match t.laddr {
                IpAddr::V4(daddr4) => {
                    if s.sk_family == Family::Inet6 && s.v6only() {
                        return 0;
                    }
                    let l4 = match a.rcv_saddr {
                        IpAddr::V4(v4) => v4,
                        IpAddr::V6(v6) if v6.is_unspecified() => Ipv4Addr(0),
                        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                            Some(v4) => v4,
                            None => return 0,
                        },
                    };
                    let mut sc = if !l4.is_unspecified() {
                        if l4 != daddr4 {
                            return 0;
                        }
                        17
                    } else {
                        1
                    };
                    if dev != 0 {
                        sc += 4;
                    }
                    if s.sk_family == Family::Inet {
                        sc += 2;
                    }
                    sc + i32::from(s.sk.on_incoming_cpu())
                }
                IpAddr::V6(daddr6) => {
                    if s.sk_family != Family::Inet6 {
                        return 0;
                    }
                    let IpAddr::V6(l6) = a.rcv_saddr else {
                        return 0;
                    };
                    let mut sc = if !l6.is_unspecified() {
                        if l6 != daddr6 {
                            return 0;
                        }
                        if l6.needs_scope_id() && a.lscope != 0 && a.lscope != dif {
                            return 0;
                        }
                        17
                    } else {
                        1
                    };
                    if dev != 0 || a.lscope != 0 {
                        sc += 4;
                    }
                    sc + i32::from(s.sk.on_incoming_cpu())
                }
            }
        };
        let head = self.lhead(t.lport);
        let g = crate::sync::rcu::read_lock();
        loop {
            // One pass, each listener scored once: a bind or
            // SO_BINDTODEVICE racing this lookup cannot make a second
            // look miss the winner; a higher-score specific listener later
            // in the chain beats an earlier wildcard SO_REUSEPORT group.
            let mut best: Option<(i32, Arc<TcpSock>)> = None;
            let mut it = head.iter_rcu(&g);
            for e in it.by_ref() {
                let s = e.get();
                let sc = score(s);
                if sc <= best.as_ref().map_or(0, |b| b.0) {
                    continue;
                }
                // A listener leaves its group before it can connect
                let hash = || ehashfn(self.id(), &t) as u32;
                let chosen = if s.sk.flag(sf::REUSEPORT)
                    && let Some((r, _)) = s.reuse.select(hash(), &g, |_| false)
                {
                    r.arc()
                } else {
                    e.arc()
                };
                best = Some((sc, chosen));
            }
            if it.ended_at() == Some(head.nulls()) {
                return best.map(|b| b.1);
            }
        }
    }

    /// Call `f` on this namespace's listeners of lhash chain `i` until
    /// it returns false
    pub(super) fn listeners_on(
        &self,
        g: &crate::sync::rcu::RcuReadGuard,
        i: usize,
        f: &mut dyn FnMut(&TcpSock) -> bool,
    ) {
        hi().lhash[i]
            .iter_rcu(g)
            .map(|e| e.get())
            .filter(|s| self.mine_sk(s))
            .all(f);
    }

    /// Call `f` on this namespace's entries of ehash chain `i` until it
    /// returns false
    pub(super) fn entries_on(
        &self,
        g: &crate::sync::rcu::RcuReadGuard,
        i: usize,
        f: &mut dyn FnMut(&Ent) -> bool,
    ) {
        hi().ehash[i]
            .iter_rcu(g)
            .map(|e| e.get())
            .filter(|e| e.net == self.id())
            .all(|e| f(&e.ent));
    }

    /// Walk this namespace's listeners, then its connections, requests
    /// and TIME_WAIT entries, under `g` (Linux /proc/net/tcp order:
    /// listening hash, then established hash); entries moving meanwhile
    /// may be missed or seen twice, as Linux's seq walk
    pub fn walk_rcu(
        &self,
        g: &crate::sync::rcu::RcuReadGuard,
        mut ls: impl FnMut(&TcpSock),
        mut es: impl FnMut(&TcpSock),
        mut tws: impl FnMut(&TimeWait),
        mut rs: impl FnMut(&ReqSock),
    ) {
        let h = hi();
        for b in h.lhash.iter() {
            b.iter_rcu(g)
                .filter(|e| self.mine_sk(e.get()))
                .for_each(|e| ls(e.get()));
        }
        for b in h.ehash.iter() {
            for e in b
                .iter_rcu(g)
                .map(|e| e.get())
                .filter(|e| e.net == self.id())
            {
                match &e.ent {
                    Ent::Sk(s) => es(s),
                    Ent::Tw(t) => tws(t),
                    Ent::Req(r) => rs(r),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::core::sock::Sock;
    use crate::net::inet6::af_inet6::{Inet6, ip6f};
    use crate::net::socket::{AF_INET, AF_INET6, SOCK_STREAM};
    use crate::net::tcp::af_ops::IPV4_SPECIFIC;
    use crate::net::uapi::SOL_TCP as PROTO_TCP;

    fn make_sk(net: &crate::net::NetRef, family: Family, v6only: bool) -> Arc<TcpSock> {
        let af = match family {
            Family::Inet6 => AF_INET6,
            Family::Inet | Family::Unspec => AF_INET,
        };
        let sk = Sock::new(net.clone(), af, SOCK_STREAM, PROTO_TCP);
        let inet6 = if family == Family::Inet6 {
            let i6 = Inet6::new(net);
            i6.set_flag(ip6f::V6ONLY, v6only);
            Some(i6)
        } else {
            None
        };
        TcpSock::new_in(sk, family, inet6, &IPV4_SPECIFIC).unwrap()
    }

    fn set_bound_addr(s: &TcpSock, addr: IpAddr, port: u16, scope: u32) {
        let snap = {
            let mut a = s.addr.lock();
            a.rcv_saddr = addr;
            a.saddr = addr;
            a.sport = port;
            a.lscope = scope;
            *a
        };
        s.sync_inet_addr(&snap);
    }

    /// Dual-stack `bhash` bind conflicts across `V4`, `V6`, `::`, `::ffff:`,
    /// `v6only`, `SO_REUSEADDR`, and `SO_REUSEPORT`.
    #[test]
    fn bhash_dual_stack_conflicts() {
        init();
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let range = (40000, 40999);
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);
        let other4 = Ipv4Addr::new(10, 0, 0, 1);
        let port = 18080;

        // Bind AF_INET6 dual-stack wildcard `[::]:18080`.
        let s6_dual = make_sk(&net, Family::Inet6, false);
        set_bound_addr(&s6_dual, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, 0);
        assert_eq!(
            net.tcp
                .bind(
                    &s6_dual,
                    &s6_dual.bind_info(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                    port,
                    range
                )
                .unwrap(),
            port
        );
        set_bound_addr(&s6_dual, IpAddr::V6(Ipv6Addr::UNSPECIFIED), port, 0);

        // IPv4 wildcard and specific IPv4 both conflict with dual-stack `[::]`.
        let s4_any = make_sk(&net, Family::Inet, false);
        assert_eq!(
            net.tcp.bind(
                &s4_any,
                &s4_any.bind_info(IpAddr::V4(Ipv4Addr::default())),
                port,
                range
            ),
            Err(KernelError::AddressInUse)
        );
        let s4_lo = make_sk(&net, Family::Inet, false);
        assert_eq!(
            net.tcp
                .bind(&s4_lo, &s4_lo.bind_info(IpAddr::V4(lo4)), port, range),
            Err(KernelError::AddressInUse)
        );

        // `::ffff:127.0.0.1` also conflicts with dual-stack `[::]`.
        let s6_mapped = make_sk(&net, Family::Inet6, false);
        assert_eq!(
            net.tcp.bind(
                &s6_mapped,
                &s6_mapped.bind_info(IpAddr::V6(Ipv6Addr::from_ipv4_mapped(lo4))),
                port,
                range
            ),
            Err(KernelError::AddressInUse)
        );
        net.tcp.unbind(&s6_dual, port);

        // Bind AF_INET6 `IPV6_V6ONLY` `[::]:18080`: IPv4 wildcard and
        // `::ffff:127.0.0.1` do NOT conflict, while pure `::1` DOES conflict.
        let s6_only = make_sk(&net, Family::Inet6, true);
        set_bound_addr(&s6_only, IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, 0);
        assert_eq!(
            net.tcp
                .bind(
                    &s6_only,
                    &s6_only.bind_info(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                    port,
                    range
                )
                .unwrap(),
            port
        );
        set_bound_addr(&s6_only, IpAddr::V6(Ipv6Addr::UNSPECIFIED), port, 0);

        // Pure IPv6 `::1` conflicts with `IPV6_V6ONLY` `[::]`.
        let s6_lo = make_sk(&net, Family::Inet6, true);
        assert_eq!(
            net.tcp.bind(
                &s6_lo,
                &s6_lo.bind_info(IpAddr::V6(Ipv6Addr::LOOPBACK)),
                port,
                range
            ),
            Err(KernelError::AddressInUse)
        );

        // Specific IPv4 `127.0.0.1` succeeds alongside `IPV6_V6ONLY` `[::]`.
        set_bound_addr(&s4_lo, IpAddr::V4(lo4), 0, 0);
        assert_eq!(
            net.tcp
                .bind(&s4_lo, &s4_lo.bind_info(IpAddr::V4(lo4)), port, range)
                .unwrap(),
            port
        );
        set_bound_addr(&s4_lo, IpAddr::V4(lo4), port, 0);

        // `::ffff:127.0.0.1` conflicts with `127.0.0.1`, while `::ffff:10.0.0.1`
        // does not conflict with either `127.0.0.1` or `IPV6_V6ONLY` `[::]`.
        assert_eq!(
            net.tcp.bind(
                &s6_mapped,
                &s6_mapped.bind_info(IpAddr::V6(Ipv6Addr::from_ipv4_mapped(lo4))),
                port,
                range
            ),
            Err(KernelError::AddressInUse)
        );
        let mapped_other = IpAddr::V6(Ipv6Addr::from_ipv4_mapped(other4));
        set_bound_addr(&s6_mapped, mapped_other, 0, 0);
        assert_eq!(
            net.tcp
                .bind(&s6_mapped, &s6_mapped.bind_info(mapped_other), port, range)
                .unwrap(),
            port
        );
        set_bound_addr(&s6_mapped, mapped_other, port, 0);

        // `SO_REUSEADDR` shares non-listening binds, but `can_listen` rejects
        // sharing with an existing listener unless `SO_REUSEPORT` is set.
        s4_lo.sk.set_flag(sf::REUSEADDR, true);
        s4_lo.sk.set_flag(sf::ACCEPTCONN, true);
        let s4_lo2 = make_sk(&net, Family::Inet, false);
        s4_lo2.sk.set_flag(sf::REUSEADDR, true);
        assert_eq!(
            net.tcp
                .bind(&s4_lo2, &s4_lo2.bind_info(IpAddr::V4(lo4)), port, range),
            Err(KernelError::AddressInUse)
        );
        s4_lo.sk.set_flag(sf::REUSEPORT, true);
        s4_lo2.sk.set_flag(sf::REUSEPORT, true);
        assert_eq!(
            net.tcp
                .bind(&s4_lo2, &s4_lo2.bind_info(IpAddr::V4(lo4)), port, range)
                .unwrap(),
            port
        );
        assert!(
            net.tcp
                .can_listen(&s4_lo2, &s4_lo2.bind_info(IpAddr::V4(lo4)), port)
        );

        net.tcp.unbind(&s4_lo2, port);
        net.tcp.unbind(&s6_mapped, port);
        net.tcp.unbind(&s4_lo, port);
        net.tcp.unbind(&s6_only, port);
    }

    /// Dual-stack `lhash` listener lookup: IPv4 packets match `AF_INET` and
    /// `!v6only` `AF_INET6` (`::` and `::ffff:`) listeners, never `v6only`
    /// listeners; specific beats wildcard; `AF_INET` breaks ties over dual-stack
    /// `AF_INET6`; IPv6 packets match `AF_INET6` only.
    #[test]
    fn lhash_dual_stack_lookup() {
        init();
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let port = 18081;
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);
        let peer4 = Ipv4Addr::new(127, 0, 0, 2);
        let t_v4 = Tuple::v4(lo4, port, peer4, 50000);
        let t_v6 = Tuple::v6(Ipv6Addr::LOOPBACK, port, Ipv6Addr::LOOPBACK, 50001);

        // `IPV6_V6ONLY` `[::]` matches IPv6 packets, never IPv4 packets.
        let l6_only = make_sk(&net, Family::Inet6, true);
        set_bound_addr(&l6_only, IpAddr::V6(Ipv6Addr::UNSPECIFIED), port, 0);
        net.tcp.listen_add(&l6_only).unwrap();
        assert!(net.tcp.listener(&t_v4, 1).is_none());
        let hit = net.tcp.listener(&t_v6, 1).unwrap();
        assert!(Arc::ptr_eq(&hit, &l6_only));
        net.tcp.listen_del(port, &l6_only);

        // Dual-stack `[::]` (`!v6only`) matches BOTH IPv4 and IPv6 packets.
        let l6_dual = make_sk(&net, Family::Inet6, false);
        set_bound_addr(&l6_dual, IpAddr::V6(Ipv6Addr::UNSPECIFIED), port, 0);
        net.tcp.listen_add(&l6_dual).unwrap();
        assert!(Arc::ptr_eq(&net.tcp.listener(&t_v4, 1).unwrap(), &l6_dual));
        assert!(Arc::ptr_eq(&net.tcp.listener(&t_v6, 1).unwrap(), &l6_dual));

        // Adding a specific `::ffff:127.0.0.1` listener wins over wildcard `[::]`
        // for IPv4 `127.0.0.1`, while `[::]` still serves IPv6 `::1`.
        let l6_mapped = make_sk(&net, Family::Inet6, false);
        set_bound_addr(
            &l6_mapped,
            IpAddr::V6(Ipv6Addr::from_ipv4_mapped(lo4)),
            port,
            0,
        );
        net.tcp.listen_add(&l6_mapped).unwrap();
        assert!(Arc::ptr_eq(
            &net.tcp.listener(&t_v4, 1).unwrap(),
            &l6_mapped
        ));
        assert!(Arc::ptr_eq(&net.tcp.listener(&t_v6, 1).unwrap(), &l6_dual));

        // Adding a specific `AF_INET` `127.0.0.1` listener beats `::ffff:127.0.0.1`
        // on tie (Linux `compute_score` PF_INET bonus).
        let l4_spec = make_sk(&net, Family::Inet, false);
        set_bound_addr(&l4_spec, IpAddr::V4(lo4), port, 0);
        net.tcp.listen_add(&l4_spec).unwrap();
        assert!(Arc::ptr_eq(&net.tcp.listener(&t_v4, 1).unwrap(), &l4_spec));

        // IPv6 packets still never match the `AF_INET` listener.
        assert!(Arc::ptr_eq(&net.tcp.listener(&t_v6, 1).unwrap(), &l6_dual));

        net.tcp.listen_del(port, &l4_spec);
        net.tcp.listen_del(port, &l6_mapped);
        net.tcp.listen_del(port, &l6_dual);
    }

    /// Dual-stack `ehash` lookup: IPv4, IPv6, and IPv4-mapped `::ffff:` tuples
    /// canonicalize cleanly and never collide across families.
    #[test]
    fn ehash_dual_stack_lookup() {
        init();
        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let lo4 = Ipv4Addr::new(127, 0, 0, 1);
        let peer4 = Ipv4Addr::new(127, 0, 0, 2);
        let t_v4 = Tuple::v4(lo4, 18082, peer4, 51000);
        let t_mapped = Tuple::v6(
            Ipv6Addr::from_ipv4_mapped(lo4),
            18082,
            Ipv6Addr::from_ipv4_mapped(peer4),
            51000,
        );
        let t_v6 = Tuple::v6(Ipv6Addr::LOOPBACK, 18082, Ipv6Addr::LOOPBACK, 51000);

        let s4 = make_sk(&net, Family::Inet, false);
        let eh4 = Eh::new(&net, Ent::Sk(Arc::clone(&s4)), Gfp::KERNEL).unwrap();
        assert!(net.tcp.hash(t_v4, &eh4));

        // Duplicate insert via `::ffff:` mapped tuple is rejected because it
        // canonicalizes to the same IPv4 4-tuple.
        let s_dup = make_sk(&net, Family::Inet6, false);
        let eh_dup = Eh::new(&net, Ent::Sk(Arc::clone(&s_dup)), Gfp::KERNEL).unwrap();
        assert!(!net.tcp.hash(t_mapped, &eh_dup));

        // Lookup via both `V4` and `::ffff:` finds `s4`.
        assert!(matches!(net.tcp.lookup(&t_v4), Some(Ent::Sk(ref sk)) if Arc::ptr_eq(sk, &s4)));
        assert!(matches!(net.tcp.lookup(&t_mapped), Some(Ent::Sk(ref sk)) if Arc::ptr_eq(sk, &s4)));

        // Native IPv6 4-tuple on the same ports hashes independently.
        let s6 = make_sk(&net, Family::Inet6, false);
        let eh6 = Eh::new(&net, Ent::Sk(Arc::clone(&s6)), Gfp::KERNEL).unwrap();
        assert!(net.tcp.hash(t_v6, &eh6));
        assert!(matches!(net.tcp.lookup(&t_v6), Some(Ent::Sk(ref sk)) if Arc::ptr_eq(sk, &s6)));
        assert!(matches!(net.tcp.lookup(&t_v4), Some(Ent::Sk(ref sk)) if Arc::ptr_eq(sk, &s4)));

        net.tcp.unhash(&eh4, &s4);
        net.tcp.unhash(&eh6, &s6);
        assert!(net.tcp.lookup(&t_v4).is_none());
        assert!(net.tcp.lookup(&t_v6).is_none());
    }
}
