//! Generic keyed IP fragment reassembly engine (Linux `net/ipv4/inet_fragment.c`)
//!
//! Family-agnostic hashed, timer-backed, zero-copy datagram reassembly shared
//! by IPv4 (`net/inet/frag.rs`) and IPv6 (`net/inet6/frag.rs`).
//!
//! Each family owns a [`FragCache<K, M>`] (Linux `struct inet_frags` + bucket
//! table) keyed by a family-specific `K: Eq + Hash + Copy + Send + Sync + 'static`
//! (IPv4 `(saddr, daddr, id, proto, user)`, IPv6 `(saddr, daddr, id)`) and
//! family-specific per-queue metadata `M` (IPv4 peer/rid, IPv6 unfragmentable
//! header offsets & upper nexthdr).
//!
//! Each network namespace owns a per-family [`FqDir`] (Linux `struct fqdir`)
//! tracking active queues, charged memory (sum of queued `SkBuff::truesize()`),
//! and teardown state (`dead`).
//!
//! ## Bounds
//! - **Memory:** every queued `SkBuff` is charged its `truesize()` to the
//!   namespace's [`FqDir`]. Above `high_thresh` new fragments are dropped
//!   (Linux `inet_frag_find`).
//! - **Expiry:** every queue owns a SOFT [`ArcTimer`] (Linux `q->timer`) armed
//!   on creation so an incomplete datagram expires on time even if no other
//!   fragment ever arrives, invoking the family's `on_expire` callback (ICMP /
//!   ICMPv6 Time Exceeded when fragment 0 arrived).
//! - **Overlap:** fragments are stored zero-copy, at most [`MAX_FRAGS`], as
//!   Linux inet_frag_queue_insert stores them: in runs, each fragment of a
//!   run at the end of the one before. An intrusive [`SkbTree`] holds the
//!   first fragment of each run by payload offset; the rest are on a list.
//!   A fragment that continues the last run is appended without a look at
//!   the tree; any other costs one descent, `O(log runs)`, however long the
//!   runs are. Overlaps kill the entire queue, and a fragment that lies
//!   within a run is dropped as a duplicate, the same for IPv4 and IPv6.
//! - **Hash flooding:** buckets are indexed by SipHash-2-4 keyed by a boot-time
//!   CSPRNG secret, family domain separator, and per-namespace `hash_mix`.
//!
//! ## Locking (thread context only; see `doc/LOCKING.md`)
//!
//! Lookups walk a bucket under `rcu::read_lock` and take an `Arc` reference.
//! Insertion allocates the queue `Gfp::ATOMIC` outside locks, then locks
//! `FragQueue.st` -> bucket `NullsHead` lock to insert (or adopt a racing
//! queue) and arms the `ArcTimer` before releasing `st` (Linux
//! `inet_frag_create`). Killing a queue (`FragCache::kill`, Linux
//! `inet_frag_kill`) unhashes under `st` (order: `FragQueue.st` -> bucket
//! lock, `ArcTimer::stop` -> timer base) and returns the dead [`FragState`] so
//! assembly, ICMP/ICMPv6 error replies, and `SkBuff` drops all run after `st`
//! is released. At namespace exit, [`FragCache::net_exit`] marks `dead` and
//! kills every queue belonging to the namespace one at a time (dropping the
//! bucket lock before taking `q.st`).

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::skb::{SkBuff, SkbCb, SkbHead, SkbTree};
use crate::sync::rcu::{HasRcuPuts, RcuPuts};
use crate::sync::{Spinlock, SpinlockGuard};
use crate::time::timer::ArcTimer;
use crate::util::hlist_nulls::{NullsAdapter, NullsHead, NullsLink};
use crate::util::kalloc::try_arc_gfp;
use crate::util::siphash::SipHasher;

/// Maximum fragments per reassembly queue (a 64 KiB datagram over the minimum
/// 68-byte IPv4 MTU needs 1366).
pub const MAX_FRAGS: usize = 2048;

/// Where a queued fragment's payload lies (Linux `FRAG_CB`'s
/// `ip_defrag_offset`): payload bytes `[off, end)` of the datagram, after its
/// own `hlen`-byte header prefix in the skb (IPv4 header length, or IPv6
/// unfragmentable headers + 8-byte fragment header).
#[derive(Clone, Copy, Debug, Default)]
pub struct FragCb {
    pub off: u32,
    pub end: u32,
    pub hlen: u32,
    /// On the first fragment of a run that is not the last: where the
    /// run ends (Linux frag_run_len, as an end). The last run's end is
    /// the queue's (`Tail`).
    run_end: u32,
}

/// The last run (Linux `q->last_run_head` and `q->fragments_tail`):
/// where its first fragment starts and its last one ends
#[derive(Clone, Copy)]
struct Tail {
    off: u32,
    end: u32,
}

/// Where a new fragment goes (Linux inet_frag_queue_insert)
enum Place {
    /// At the end of the last run (fragrun_append_to_last)
    Append(Tail),
    /// Beyond the last run, or the first of all: a new last run
    /// (fragrun_create)
    Last,
    /// Before the last run's end, clear of every run: a run of its own,
    /// which never grows
    Alone,
}

/// A fragment on the tree was looked at to place a new one. The host
/// tests count these, so that the work of an insert stays bounded.
#[cfg(not(test))]
fn visit() {}

#[cfg(test)]
fn visit() {
    tests::VISITS.with(|v| v.set(v.get() + 1));
}

/// The tree's order: by payload offset
fn before(a: &SkBuff, b: &SkBuff) -> bool {
    visit();
    frag_cb(a).off < frag_cb(b).off
}

/// Extract [`FragCb`] from a queued fragment `SkBuff`.
pub fn frag_cb(skb: &SkBuff) -> FragCb {
    match skb.cb {
        SkbCb::Frag(c) => c,
        _ => FragCb::default(),
    }
}

/// Result of adding a fragment to [`FragState`].
#[derive(Debug, PartialEq, Eq)]
pub enum Ins {
    /// Stored; datagram not complete yet.
    More,
    /// Duplicate fragment: this fragment is dropped, the queue is kept.
    Dup,
    /// Corrupt, empty, inconsistent, or oversized: drop the whole queue.
    Kill,
    /// Overlapping a stored piece: drop the whole queue (Linux
    /// `IPFRAG_OVERLAP`, counted in `ReasmOverlaps`).
    Overlap,
    /// All pieces present and contiguous `[0, len)`.
    Done,
}

/// Per-fragment parameters for [`FragState::insert`].
#[derive(Clone, Copy, Debug)]
pub struct FragInsert {
    /// Byte offset inside `skb` where this fragment's payload starts.
    pub hlen: usize,
    /// Payload byte offset in the reassembled datagram.
    pub off: usize,
    /// More Fragments flag.
    pub more: bool,
    /// Truncate non-final `end` down to a multiple of 8 (IPv4: `true`, IPv6: `false`).
    pub trim_non_final: bool,
    /// Maximum total size (`first_overhead + payload_len <= max_len`).
    pub max_len: usize,
    /// Header bytes of this fragment counted against `max_len` when `off == 0`
    /// (IPv4: `ihl`; IPv6: `unfrag_len - IPV6_HLEN`).
    pub first_overhead: usize,
    /// Conservative minimum overhead assumed before fragment 0 arrives
    /// (IPv4: `IP_HLEN_MIN`; IPv6: `0`).
    pub min_first_overhead: usize,
    /// ECN bitmask from [`ecn_bit`].
    pub ecn: u8,
}

/// The ECN field of IPv4 TOS / IPv6 Traffic Class as one bit of a set:
/// Not-ECT `1`, ECT(1) `2`, ECT(0) `4`, CE `8` (Linux `IPFRAG_ECN_*`).
pub fn ecn_bit(tos_or_tclass: u8) -> u8 {
    1 << (tos_or_tclass & 3)
}

/// What the set of fragments' [`ecn_bit`]s adds to the reassembled header's ECN
/// field: CE (`3`) if one had CE among ECT fragments; `None` if Not-ECT is
/// mixed with any ECT/CE value (RFC 3168 section 5.3; Linux `ip_frag_ecn_table`).
pub fn reasm_ecn(set: u8) -> Option<u8> {
    const NOT_ECT: u8 = 1;
    const CE: u8 = 8;
    if set & NOT_ECT != 0 && set != NOT_ECT {
        return None;
    }
    Some(if set & CE != 0 && set != CE { 3 } else { 0 })
}

/// A queue's fragments, lengths, and family metadata (protected by `FragQueue.st`).
pub struct FragState<M> {
    /// The first fragment of each run, by payload offset (Linux
    /// `q->rb_fragments`). A run is fragments that came one after the
    /// other, each at the end of the one before.
    heads: SkbTree,
    /// The runs' other fragments as they came (Linux
    /// `FRAG_CB(skb)->next_frag`). Only the last run grows, so these
    /// are in payload order too.
    rest: SkbHead<Box<SkBuff>>,
    /// The last run, None with no fragment
    tail: Option<Tail>,
    /// Total payload length (exact once `last_in` is true).
    pub len: usize,
    /// Contiguous/non-overlapping payload bytes received so far.
    pub meat: usize,
    /// Final fragment (`!more`) has arrived (Linux `INET_FRAG_LAST_IN`).
    pub last_in: bool,
    /// First fragment (`off == 0`) has arrived (Linux `INET_FRAG_FIRST_IN`).
    pub first_in: bool,
    /// Header length (`hlen`) of the first fragment once `first_in` is true.
    pub first_hlen: usize,
    /// Overhead of the first fragment counted against `max_len`.
    first_overhead: Option<usize>,
    /// Bytes charged to the namespace (`skb.truesize()` sum).
    pub mem: usize,
    /// Union of [`ecn_bit`] across all accepted fragments (Linux `qp->ecn`).
    pub ecn: u8,
    /// Queue has been killed/completed: no further fragments (Linux `INET_FRAG_COMPLETE`).
    pub complete: bool,
    /// Input device ifindex of the latest accepted fragment (Linux `qp->iif`).
    pub iif: u32,
    /// Family-specific mutable queue metadata.
    pub meta: M,
}

impl<M: Default> Default for FragState<M> {
    fn default() -> Self {
        Self {
            heads: SkbTree::default(),
            rest: SkbHead::default(),
            tail: None,
            len: 0,
            meat: 0,
            last_in: false,
            first_in: false,
            first_hlen: 0,
            first_overhead: None,
            mem: 0,
            ecn: 0,
            complete: false,
            iif: 0,
            meta: M::default(),
        }
    }
}

impl<M> FragState<M> {
    /// Queue fragment `skb`, zero-copy, according to `p`
    /// (Linux `inet_frag_queue_insert` / `ip_frag_queue`). A dropped fragment
    /// is freed by this method.
    pub fn insert(&mut self, mut skb: Box<SkBuff>, p: FragInsert) -> Ins {
        let Some(payload_len) = skb.len().checked_sub(p.hlen) else {
            return Ins::Kill;
        };
        let Some(mut end) = p.off.checked_add(payload_len) else {
            return Ins::Kill;
        };
        let mut new_last_in = self.last_in;
        let mut new_len = self.len;
        if !p.more {
            if end < new_len || (new_last_in && end != new_len) {
                return Ins::Kill;
            }
            new_last_in = true;
            new_len = end;
        } else {
            if p.trim_non_final {
                end &= !7;
            }
            if end > new_len {
                if new_last_in {
                    return Ins::Kill;
                }
                new_len = end;
            }
        }
        // Check maximum datagram/payload length against first-fragment overhead
        // (Ping of Death / RFC 8200 16-bit payload length bound).
        let overhead = if p.off == 0 {
            p.first_overhead
        } else {
            self.first_overhead.unwrap_or(p.min_first_overhead)
        };
        if end <= p.off || overhead.saturating_add(new_len) > p.max_len {
            return Ins::Kill;
        }
        let (off32, end32) = (p.off as u32, end as u32);
        let place = match self.place(off32, end32) {
            Ok(place) => place,
            Err(dup_or_overlap) => return dup_or_overlap,
        };
        if self.heads.len() + self.rest.len() >= MAX_FRAGS {
            return Ins::Kill;
        }
        self.last_in = new_last_in;
        self.len = new_len;
        // Release device reference while queued (Linux keeps ifindex in qp->iif).
        skb.dev = None;
        skb.cb = SkbCb::Frag(FragCb {
            off: off32,
            end: end32,
            hlen: p.hlen as u32,
            run_end: end32,
        });
        // Charge full buffer truesize so tiny fragments in large skbs cannot
        // bypass memory limits (Linux `add_frag_mem_limit(fqdir, skb->truesize)`).
        self.mem += skb.truesize();
        self.link(
            skb,
            place,
            Tail {
                off: off32,
                end: end32,
            },
        );
        self.meat += end - p.off;
        self.ecn |= p.ecn;
        if p.off == 0 {
            self.first_in = true;
            self.first_hlen = p.hlen;
            self.first_overhead = Some(p.first_overhead);
        }
        if self.done() { Ins::Done } else { Ins::More }
    }

    /// Where `[off, end)` goes among the runs (Linux
    /// inet_frag_queue_insert, for IPv4 and IPv6 alike). What reaches
    /// past the last run is settled against that run alone ("the
    /// common case: skb goes to the end"); anything else by one descent
    /// of the tree, which holds a fragment for each run, not for each
    /// fragment. A fragment all within one run is a duplicate
    /// ([`Ins::Dup`]: dropped, the queue kept); one partly within a run
    /// overlaps ([`Ins::Overlap`]: the queue is killed).
    fn place(&mut self, off: u32, end: u32) -> Result<Place, Ins> {
        let Some(t) = self.tail else {
            return Ok(Place::Last);
        };
        if t.end < end {
            return match off.cmp(&t.end) {
                core::cmp::Ordering::Less => Err(Ins::Overlap),
                core::cmp::Ordering::Equal => Ok(Place::Append(t)),
                core::cmp::Ordering::Greater => Ok(Place::Last),
            };
        }
        // The run that starts at or before it, then the one after
        let c = self.heads.cursor_floor_mut(|h| {
            visit();
            frag_cb(h).off <= off
        });
        if let Some(h) = c.current().map(frag_cb) {
            let run_end = if h.off == t.off { t.end } else { h.run_end };
            if off < run_end {
                return Err(if end <= run_end {
                    Ins::Dup
                } else {
                    Ins::Overlap
                });
            }
        }
        match c.peek_next().map(frag_cb) {
            Some(n) if n.off < end => Err(Ins::Overlap),
            _ => Ok(Place::Alone),
        }
    }

    /// Put `skb`, the fragment `at`, in its `place`
    fn link(&mut self, skb: Box<SkBuff>, place: Place, at: Tail) {
        match place {
            Place::Append(t) => {
                self.tail = Some(Tail { end: at.end, ..t });
                self.rest.push_back(skb);
            }
            Place::Last => {
                // The run that was last grows no more: its end goes to
                // its first fragment, the tree's last
                if let Some(t) = self.tail {
                    self.heads.cursor_back_mut().with_current_mut(|h| {
                        if let SkbCb::Frag(c) = &mut h.cb {
                            c.run_end = t.end;
                        }
                    });
                }
                self.tail = Some(at);
                self.heads.insert_by(skb, before);
            }
            Place::Alone => self.heads.insert_by(skb, before),
        }
    }

    /// No fragment is queued
    pub fn is_empty(&self) -> bool {
        self.heads.is_empty()
    }

    /// The fragment with the lowest payload offset
    pub fn first(&self) -> Option<&SkBuff> {
        self.heads.first()
    }

    /// The fragments by payload offset: each run's first from the tree,
    /// its others from the list (Linux inet_frag_reasm_finish's walk)
    pub fn frags(&self) -> impl Iterator<Item = &SkBuff> {
        let mut heads = self.heads.iter().peekable();
        let mut rest = self.rest.iter().peekable();
        core::iter::from_fn(move || {
            let h = heads.peek().map(|s| frag_cb(s).off);
            let r = rest.peek().map(|s| frag_cb(s).off);
            match (h, r) {
                (Some(h), Some(r)) if r < h => rest.next(),
                (Some(_), _) => heads.next(),
                (None, _) => rest.next(),
            }
        })
    }

    /// True once fragment 0, the final fragment, and every byte in `[0, len)`
    /// have arrived.
    pub fn done(&self) -> bool {
        self.last_in && self.first_in && self.meat == self.len
    }
}

/// One datagram being reassembled (Linux `struct inet_frag_queue`).
pub struct FragQueue<K, M> {
    pub key: K,
    /// Bucket index in its family's [`FragCache`] (valid even after netns exit).
    bkt: usize,
    /// Owning network namespace (Linux `q->fqdir->net`).
    net: Weak<NetNamespace>,
    /// Protected fragment state, lengths, and family metadata (Linux `q->lock`).
    st: Spinlock<FragState<M>>,
    /// Intrusive hash-chain link (Linux `q->node`).
    link: NullsLink,
    /// Per-queue expiry timer (Linux `q->timer`).
    timer: ArcTimer<Self>,
    /// Deferred RCU unlinking drop state.
    rcu: RcuPuts,
}

impl<K, M> FragQueue<K, M> {
    /// Lock this queue's [`FragState`].
    #[track_caller]
    pub fn lock(&self) -> SpinlockGuard<'_, FragState<M>> {
        self.st.lock()
    }
}

/// Intrusive hash adapter for [`FragQueue<K, M>`].
pub struct FragHash<K, M>(PhantomData<fn() -> (K, M)>);

// SAFETY: `link`, `link_ptr`, and `item` name `FragQueue::link` via `offset_of!`.
unsafe impl<K, M> NullsAdapter for FragHash<K, M> {
    type Item = FragQueue<K, M>;

    fn link(item: &Self::Item) -> &NullsLink {
        &item.link
    }

    unsafe fn link_ptr(item: *const Self::Item) -> *const NullsLink {
        // SAFETY: caller guarantees `item` points to a live `FragQueue<K, M>`;
        // a place projection, no reference
        unsafe { &raw const (*item).link }
    }

    unsafe fn item(link: *const NullsLink) -> *const Self::Item {
        // SAFETY: caller guarantees `link` points to the `link` field of a live `FragQueue<K, M>`.
        unsafe {
            link.cast::<u8>()
                .sub(core::mem::offset_of!(FragQueue<K, M>, link))
                .cast::<Self::Item>()
        }
    }
}

// SAFETY: `rcu` is a dedicated `RcuPuts` field of `FragQueue<K, M>`.
unsafe impl<K, M> HasRcuPuts for FragQueue<K, M> {
    fn rcu_puts(&self) -> &RcuPuts {
        &self.rcu
    }
}

/// Per-namespace reassembly accounting (Linux `struct fqdir`'s memory charge,
/// queue count, and teardown flag).
#[derive(Default)]
pub struct FqDir {
    mem: AtomicUsize,
    queues: AtomicUsize,
    /// Namespace is exiting: reject new queues (Linux `fqdir->dead`).
    dead: AtomicBool,
}

impl FqDir {
    /// Active queues and charged memory bytes (for `/proc/net/sockstat{,6}`).
    pub fn usage(&self) -> (usize, usize) {
        (
            self.queues.load(Ordering::Relaxed),
            self.mem.load(Ordering::Relaxed),
        )
    }

    /// Charge `bytes` of queued `SkBuff::truesize()` to this namespace.
    pub fn add_mem(&self, bytes: usize) {
        if bytes != 0 {
            self.mem.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// Release `bytes` previously charged to this namespace.
    pub fn sub_mem(&self, bytes: usize) {
        if bytes != 0 {
            self.mem.fetch_sub(bytes, Ordering::Relaxed);
        }
    }
}

/// Boot-time CSPRNG SipHash key shared across fragment caches (domain-separated
/// per family).
#[cfg(not(test))]
static FRAG_SECRET: spin::Once<[u64; 2]> = spin::Once::new();

#[cfg(test)]
fn frag_secret() -> [u64; 2] {
    [0x6672_6167_7365_6331, 0x6672_6167_7365_6332]
}

#[cfg(not(test))]
fn frag_secret() -> [u64; 2] {
    *FRAG_SECRET.call_once(|| {
        let r = || {
            (u64::from(crate::random::get_random_u32()) << 32)
                | u64::from(crate::random::get_random_u32())
                | 1
        };
        [r(), r()]
    })
}

type FragBuckets<K, M> = Box<[NullsHead<FragHash<K, M>>]>;

/// Global per-family fragment hash table and expiry dispatch (Linux
/// `struct inet_frags` + bucket array).
pub struct FragCache<K, M>
where
    K: Eq + Hash + Copy + Send + Sync + 'static,
    M: Default + Send + 'static,
{
    table: spin::Once<FragBuckets<K, M>>,
    domain: u64,
    on_expire: fn(Arc<FragQueue<K, M>>),
}

impl<K, M> FragCache<K, M>
where
    K: Eq + Hash + Copy + Send + Sync + 'static,
    M: Default + Send + 'static,
{
    /// Declare a static per-family fragment cache with SipHash `domain`
    /// separator and per-queue expiry callback `on_expire`.
    pub const fn new(domain: u64, on_expire: fn(Arc<FragQueue<K, M>>)) -> Self {
        Self {
            table: spin::Once::new(),
            domain,
            on_expire,
        }
    }

    /// Allocate the hash table (one bucket per 2 MiB of RAM, clamped to
    /// `256..=65536`). Idempotent (`spin::Once`).
    #[track_caller]
    pub fn init(&self) {
        let n = (crate::FRAME_ALLOCATOR.buffer_pages() >> 9)
            .next_power_of_two()
            .clamp(256, 1 << 16);
        self.table
            .call_once(|| NullsHead::table(n).expect("frag: hash table"));
    }

    fn table(&self) -> &[NullsHead<FragHash<K, M>>] {
        self.table.get().expect("frag table not initialized")
    }

    /// Keyed SipHash-2-4 bucket index mixing family domain, namespace
    /// `hash_mix`, and `key`.
    fn bucket_index(&self, net: &NetNamespace, key: &K) -> usize {
        let secret = frag_secret();
        let mut h = SipHasher::new([secret[0] ^ self.domain, secret[1]]);
        net.hash_mix.hash(&mut h);
        key.hash(&mut h);
        h.finish() as usize & (self.table().len() - 1)
    }

    /// Look up the queue for `(net, key)` under RCU, or allocate and insert a
    /// new one (`Gfp::ATOMIC`) armed for `timeout_ms` if `dir.mem <= high_thresh`
    /// and `!dir.dead` (Linux `inet_frag_find` / `inet_frag_create`).
    ///
    /// `init_meta` runs outside all queue/bucket locks only on cache miss.
    #[track_caller]
    pub fn find_or_create(
        &self,
        dir: &FqDir,
        net: &Arc<NetNamespace>,
        key: &K,
        high_thresh: usize,
        timeout_ms: u64,
        init_meta: impl FnOnce() -> M,
    ) -> Option<Arc<FragQueue<K, M>>> {
        if dir.mem.load(Ordering::Relaxed) > high_thresh || dir.dead.load(Ordering::Relaxed) {
            return None;
        }
        let bkt = self.bucket_index(net, key);
        let head = &self.table()[bkt];
        let mine = |q: &FragQueue<K, M>| q.key == *key && q.net.as_ptr() == Arc::as_ptr(net);
        {
            let g = crate::sync::rcu::read_lock();
            if let Some(q) = head.find_rcu(&g, mine) {
                return Some(q.arc());
            }
        }
        let meta = init_meta();
        let q = try_arc_gfp(
            FragQueue {
                key: *key,
                bkt,
                net: Arc::downgrade(net),
                st: Spinlock::new(FragState {
                    meta,
                    ..Default::default()
                }),
                link: NullsLink::new(),
                timer: ArcTimer::new(self.on_expire),
                rcu: RcuPuts::new(),
            },
            Gfp::ATOMIC,
        )
        .ok()?;
        // Findable first, then armed, both under `q.st`: any concurrent lookup
        // waits on `q.st` until the timer is armed so a kill always stops it
        // and no expiry races insertion (Linux `inet_frag_create`).
        let st = q.st.lock();
        let mut b = head.lock();
        if let Some(old) = b.find(mine) {
            return Some(old);
        }
        // Increment queue count then check `dead`; `net_exit` sets `dead` then
        // reads `queues` (SeqCst pair) so a queue skipped by `net_exit` can
        // never be inserted.
        dir.queues.fetch_add(1, Ordering::SeqCst);
        if dir.dead.load(Ordering::SeqCst) {
            dir.queues.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        b.add_head_rcu(q.clone());
        drop(b);
        let at = crate::time::monotonic_ms().saturating_add(timeout_ms.max(1));
        q.timer.reset(&q, at.saturating_mul(1_000_000));
        drop(st);
        Some(q)
    }

    /// Restart `q` with empty fragments while keeping it hashed and re-arming
    /// its expiry timer for `timeout_ms` (Linux `ip_frag_reinit`:
    /// `mod_timer_pending`). Returns the previous [`FragState`] for the caller
    /// to drop after releasing `q.st`, or `None` if its timer already fired.
    pub fn reinit(
        &self,
        dir: &FqDir,
        q: &Arc<FragQueue<K, M>>,
        st: &mut FragState<M>,
        timeout_ms: u64,
        keep_meta: impl FnOnce(&mut M) -> M,
    ) -> Option<FragState<M>> {
        if !q.timer.pending() {
            return None;
        }
        let at = crate::time::monotonic_ms().saturating_add(timeout_ms.max(1));
        q.timer.reset(q, at.saturating_mul(1_000_000));
        dir.sub_mem(st.mem);
        let meta = keep_meta(&mut st.meta);
        let old = core::mem::replace(
            st,
            FragState {
                meta,
                ..Default::default()
            },
        );
        Some(old)
    }

    /// Kill `q` with `q.st` held (Linux `inet_frag_kill`): mark complete, stop
    /// its timer, unhash it (deferring the table's RCU drop), return its memory
    /// and queue charge to `dir`, and return its fragments/metadata for use or
    /// drop after `q.st` is released.
    pub fn kill(&self, dir: &FqDir, q: &FragQueue<K, M>, st: &mut FragState<M>) -> FragState<M> {
        if self.unhash(q, st) {
            dir.queues.fetch_sub(1, Ordering::Relaxed);
        }
        dir.sub_mem(st.mem);
        core::mem::replace(
            st,
            FragState {
                complete: true,
                ..Default::default()
            },
        )
    }

    /// Mark `q` complete, stop its timer, and remove it from its hash bucket
    /// (`q.st` held). Returns whether it was hashed.
    fn unhash(&self, q: &FragQueue<K, M>, st: &mut FragState<M>) -> bool {
        st.complete = true;
        q.timer.stop();
        let gone = self.table()[q.bkt].lock().del_rcu(q);
        gone.map(|g| g.defer()).is_some()
    }

    /// Handle timer expiry for `q` (called by a family's `on_expire` callback):
    /// kills `q`, releases `q.st`, and returns `Some((net, dead))` if `q` was
    /// still live in a live namespace so the caller can update MIBs and send
    /// ICMP/ICMPv6 Time Exceeded outside all locks.
    pub fn expire(
        &self,
        q: &FragQueue<K, M>,
        dir_of: impl FnOnce(&NetNamespace) -> &FqDir,
    ) -> Option<(Arc<NetNamespace>, FragState<M>)> {
        let Some(net) = q.net.upgrade() else {
            // Namespace is gone: unhash and free fragments outside `q.st`.
            let mut st = q.st.lock();
            self.unhash(q, &mut st);
            let dead = core::mem::take(&mut *st);
            drop(st);
            drop(dead);
            return None;
        };
        let mut st = q.st.lock();
        if st.complete {
            return None;
        }
        let dead = self.kill(dir_of(&net), q, &mut st);
        drop(st);
        Some((net, dead))
    }

    /// Namespace teardown (Linux `fqdir_pre_exit` + `fqdir_exit`): reject new
    /// queues and immediately kill and disarm every queue belonging to `net`.
    pub fn net_exit(&self, dir: &FqDir, net: &NetNamespace) {
        dir.dead.store(true, Ordering::SeqCst);
        if dir.queues.load(Ordering::SeqCst) == 0 {
            return;
        }
        let Some(tbl) = self.table.get() else {
            return;
        };
        let mine = |q: &FragQueue<K, M>| core::ptr::eq(q.net.as_ptr(), net);
        for b in tbl {
            // One at a time: `q.st` orders before the bucket lock.
            loop {
                let q = b.lock().find(mine);
                let Some(q) = q else { break };
                let mut st = q.st.lock();
                if !st.complete {
                    let dead = self.kill(dir, &q, &mut st);
                    drop(st);
                    drop(dead);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    struct TestKey(u32);

    #[derive(Default)]
    struct TestMeta {
        tag: u32,
    }

    static EXPIRED_COUNT: AtomicUsize = AtomicUsize::new(0);
    static EXPIRED_TAG: AtomicUsize = AtomicUsize::new(0);
    static TEST_DIR: FqDir = FqDir {
        mem: AtomicUsize::new(0),
        queues: AtomicUsize::new(0),
        dead: AtomicBool::new(false),
    };
    static TEST_CACHE: FragCache<TestKey, TestMeta> =
        FragCache::new(0x7465_7374_6672_6167, test_expire);

    fn test_expire(q: Arc<FragQueue<TestKey, TestMeta>>) {
        let Some((_net, dead)) = TEST_CACHE.expire(&q, |_| &TEST_DIR) else {
            return;
        };
        EXPIRED_TAG.store(dead.meta.tag as usize, Ordering::SeqCst);
        EXPIRED_COUNT.fetch_add(1, Ordering::SeqCst);
    }

    fn make_skb(hdr: usize, payload: usize, fill: u8) -> Box<SkBuff> {
        let mut s = SkBuff::alloc(0, hdr + payload, Gfp::KERNEL).unwrap();
        s.put_slice(&alloc::vec![0u8; hdr]).unwrap();
        s.put_slice(&alloc::vec![fill; payload]).unwrap();
        s
    }

    /// Put a fragment of `len` payload bytes at `off` into `s`
    fn put(s: &mut FragState<()>, off: usize, len: usize) -> Ins {
        let p = FragInsert {
            hlen: 20,
            off,
            more: true,
            trim_non_final: false,
            max_len: 65535,
            first_overhead: 20,
            min_first_overhead: 20,
            ecn: ecn_bit(0),
        };
        s.insert(make_skb(20, len, 1), p)
    }

    std::thread_local! {
        /// How many fragments on the tree this thread's inserts looked at
        pub(super) static VISITS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    /// The visits `f` makes
    fn visits(f: impl FnOnce()) -> usize {
        let before = VISITS.with(core::cell::Cell::get);
        f();
        VISITS.with(core::cell::Cell::get) - before
    }

    /// The work of an insert is bounded by the runs, not the fragments
    /// (FragmentSmack, CVE-2018-5391): a queue of many small fragments
    /// costs its sender's next fragment no walk along them
    #[test]
    fn an_insert_looks_at_few_fragments() {
        const N: usize = 1024;
        // In order: one run, and the tree is never searched
        let mut s = FragState::<()>::default();
        let n = visits(|| {
            for i in 0..N {
                assert_eq!(put(&mut s, i * 8, 8), Ins::More);
            }
        });
        assert_eq!(n, 0);
        assert_eq!((s.heads.len(), s.rest.len()), (1, N - 1));
        // A duplicate in the middle of that run, and an overlap: the
        // one fragment that stands for the run
        assert_eq!(visits(|| assert_eq!(put(&mut s, 800, 160), Ins::Dup)), 1);
        let mut o = FragState::<()>::default();
        assert_eq!(put(&mut o, 0, 8), Ins::More);
        assert_eq!(put(&mut o, 8, 8), Ins::More);
        assert_eq!(put(&mut o, 32, 8), Ins::More);
        assert!(visits(|| assert_eq!(put(&mut o, 8, 16), Ins::Overlap)) <= 2);

        // In reverse order every fragment is a run: an insert descends
        // the tree to place it and again to link it, and a red-black
        // tree of N is at most 2 log2(N + 1) high
        let bound = 4 * (N.ilog2() as usize + 1);
        let mut s = FragState::<()>::default();
        for i in (0..N).rev() {
            let n = visits(|| assert_eq!(put(&mut s, i * 16, 8), Ins::More));
            assert!(n <= bound, "{n} visits with {} runs", s.heads.len());
        }
        assert_eq!((s.heads.len(), s.rest.len()), (N, 0));
        let n = visits(|| assert_eq!(put(&mut s, 800, 8), Ins::Dup));
        assert!(n <= bound, "{n} visits for a duplicate");
        // The gaps between them, in order: none joins a run, since
        // only the last run grows
        for i in 0..N - 1 {
            let n = visits(|| assert_eq!(put(&mut s, i * 16 + 8, 8), Ins::More));
            assert!(n <= bound, "{n} visits with {} runs", s.heads.len());
        }
        assert_eq!(s.heads.len(), 2 * N - 1);
    }

    /// The fragments come back by offset whatever way they came
    #[test]
    fn fragments_are_walked_in_payload_order() {
        let mut s = FragState::<()>::default();
        for off in [0, 8, 40, 48, 32, 16, 56, 72, 64] {
            assert_eq!(put(&mut s, off, 8), Ins::More);
        }
        // Runs: 0..16, 16..24, 32..40, 40..64, 64..72, 72..80
        assert_eq!((s.heads.len(), s.rest.len()), (6, 3));
        let offs: alloc::vec::Vec<u32> = s.frags().map(|f| frag_cb(f).off).collect();
        assert_eq!(offs, [0, 8, 16, 32, 40, 48, 56, 64, 72]);
        assert_eq!(s.first().map(|f| frag_cb(f).off), Some(0));
        // Within the run that was last before the last
        assert_eq!(put(&mut s, 48, 16), Ins::Dup);
        assert_eq!(put(&mut s, 56, 16), Ins::Overlap);
        assert_eq!(put(&mut s, 24, 8), Ins::More);
        assert_eq!(s.meat, 80);
    }

    #[test]
    fn a_duplicate_lies_within_a_run() {
        // Two fragments, the second put at the first's end: one run
        let mut s = FragState::<()>::default();
        assert_eq!(put(&mut s, 0, 8), Ins::More);
        assert_eq!(put(&mut s, 8, 8), Ins::More);
        assert_eq!(put(&mut s, 0, 8), Ins::Dup);
        assert_eq!(put(&mut s, 4, 8), Ins::Dup);
        assert_eq!(put(&mut s, 0, 16), Ins::Dup);
        assert_eq!(put(&mut s, 12, 4), Ins::Dup);
        // Beyond the run's end, or into it from before a gap
        assert_eq!(put(&mut s, 12, 8), Ins::Overlap);
        assert_eq!(put(&mut s, 24, 8), Ins::More);
        assert_eq!(put(&mut s, 16, 12), Ins::Overlap);
        assert_eq!(put(&mut s, 16, 8), Ins::More);
        assert_eq!(s.meat, 32);
    }

    #[test]
    fn a_fragment_put_before_the_tail_is_a_run_of_its_own() {
        // Linux inet_frag_queue_insert: runs grow at the tail only
        let mut s = FragState::<()>::default();
        assert_eq!(put(&mut s, 8, 8), Ins::More);
        assert_eq!(put(&mut s, 0, 8), Ins::More);
        assert_eq!(put(&mut s, 2, 4), Ins::Dup);
        assert_eq!(put(&mut s, 10, 6), Ins::Dup);
        assert_eq!(put(&mut s, 4, 8), Ins::Overlap);
        assert_eq!(put(&mut s, 0, 16), Ins::Overlap);
        // What follows the tail joins the tail's run, not the first
        assert_eq!(put(&mut s, 16, 8), Ins::More);
        assert_eq!(put(&mut s, 12, 12), Ins::Dup);
    }

    #[test]
    fn expiry_timer_fires_and_net_exit_cancels() {
        let _guard = crate::time::timer::TEST_SOFT_TIMER_LOCK.lock().unwrap();
        crate::time::timer::init_cpu(0);
        crate::net::core::netns::net_ns_init();
        TEST_CACHE.init();
        TEST_DIR.dead.store(false, Ordering::SeqCst);
        EXPIRED_COUNT.store(0, Ordering::SeqCst);
        EXPIRED_TAG.store(0, Ordering::SeqCst);

        let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
        let q = TEST_CACHE
            .find_or_create(&TEST_DIR, net.passive(), &TestKey(1), 4 << 20, 10, || {
                TestMeta { tag: 0x55aa }
            })
            .unwrap();
        {
            let mut st = q.lock();
            let skb = make_skb(20, 16, 7);
            let ts = skb.truesize();
            let ins = st.insert(
                skb,
                FragInsert {
                    hlen: 20,
                    off: 0,
                    more: true,
                    trim_non_final: false,
                    max_len: 65535,
                    first_overhead: 0,
                    min_first_overhead: 0,
                    ecn: ecn_bit(0),
                },
            );
            assert_eq!(ins, Ins::More);
            TEST_DIR.add_mem(ts);
            assert_eq!(TEST_DIR.usage(), (1, ts));
        }
        drop(q);

        // Advance timer wheel past 10 ms with NO arriving fragments: expiry must fire!
        let now_ticks = crate::task::sched::get_ticks().saturating_add(10);
        let now_ns = crate::time::monotonic_ns().saturating_add(100_000_000);
        let ran = crate::time::timer::run_soft_at_for_test(0, now_ticks, now_ns);
        assert!(ran >= 1, "expected expiry timer to fire");
        assert_eq!(EXPIRED_COUNT.load(Ordering::SeqCst), 1);
        assert_eq!(EXPIRED_TAG.load(Ordering::SeqCst), 0x55aa);
        assert_eq!(TEST_DIR.usage(), (0, 0));

        // Now queue another fragment and run net_exit: timer must be cancelled cleanly.
        let q2 = TEST_CACHE
            .find_or_create(&TEST_DIR, net.passive(), &TestKey(2), 4 << 20, 10, || {
                TestMeta { tag: 0xbeef }
            })
            .unwrap();
        {
            let mut st = q2.lock();
            let skb = make_skb(20, 16, 9);
            let ts = skb.truesize();
            assert_eq!(
                st.insert(
                    skb,
                    FragInsert {
                        hlen: 20,
                        off: 0,
                        more: true,
                        trim_non_final: false,
                        max_len: 65535,
                        first_overhead: 0,
                        min_first_overhead: 0,
                        ecn: ecn_bit(0),
                    },
                ),
                Ins::More
            );
            TEST_DIR.add_mem(ts);
        }
        drop(q2);
        assert_eq!(TEST_DIR.usage().0, 1);

        TEST_CACHE.net_exit(&TEST_DIR, net.passive());
        assert_eq!(TEST_DIR.usage(), (0, 0));
        // Running the timer wheel must NOT fire the cancelled queue.
        let _ = crate::time::timer::run_soft_at_for_test(0, now_ticks + 20, now_ns + 200_000_000);
        assert_eq!(EXPIRED_COUNT.load(Ordering::SeqCst), 1);
        // Reset TEST_DIR.dead for any future re-runs.
        TEST_DIR.dead.store(false, Ordering::SeqCst);
    }
}
