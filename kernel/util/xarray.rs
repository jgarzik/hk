//! A radix tree of 64-bit entries by index, with marks, free-slot tracking,
//! and lockless RCU lookup (Linux `lib/xarray.c`).
//!
//! Nodes have 64 slots (6 index bits, Linux `XA_CHUNK_SHIFT`) and the tree is
//! as tall as its largest index needs: an entry at index 0 alone is held in
//! the root itself with no node, a tree of indexes below 64 is one node, below
//! 4096 two levels, and so on up to the full 64 bits. Nodes are retired as
//! they empty and the tree shrinks back when only index 0 is left.
//!
//! # Entry encoding (Linux `include/linux/xarray.h`)
//! - `0`: empty slot.
//! - `(entry & 3) == 2`: internal entry — either a child [`Node`] pointer
//!   (`entry > 4096`, tagged with `NODE_TAG`) or `RETRY_ENTRY` (installed into
//!   slot 0 of a top node being collapsed by `shrink`, telling RCU readers to
//!   restart from `head`).
//! - Any other nonzero value (`(entry & 3) != 2`): caller entry (aligned
//!   pointer with low 2 bits `0`, or value entry with bit 0 set).
//!
//! # Marks & `XA_FLAGS_TRACK_FREE`
//! Each entry carries three marks (`MARKS = 3`; Linux `XA_MARK_0..2`).
//! - On a normal tree (`XArray::new`), marks belong only to present entries
//!   (`MARK_DIRTY`, `MARK_WRITEBACK` for the page cache).
//! - On an allocating tree (`XArray::new_alloc`, Linux `XA_FLAGS_TRACK_FREE`),
//!   `MARK_FREE` (`0`) is also carried by empty slots and kept up the tree so
//!   [`XArray::find_free`] finds the lowest free index in O(height). Storing a
//!   nonzero entry preserves `MARK_FREE` until the caller clears it (IDA keeps
//!   `MARK_FREE` set while a chunk still has free bits; IDR clears it
//!   immediately on allocation); erasing an entry sets `MARK_FREE` and
//!   propagates it upward.
//!
//! # Locking & RCU
//! The tree has no lock of its own: its owner serializes writers under one
//! (`xa_lock`). Stores allocate nothing under the lock — nodes come from a
//! [`Preload`] filled before taking the lock (`store_nomem` / `xas_nomem`) and
//! node availability is checked upfront before mutating the tree, so a failed
//! store never mutates or frees nodes. Erasing returns a [`FreedNodes`] batch
//! (`erase_retire`) so callers holding an `IrqSpinlock` or supporting lockless
//! [`XArray::load_rcu`] readers can free nodes after dropping the lock (or
//! defer them via [`FreedNodes::defer_rcu`]).

use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::rcu::{RcuHead, RcuReadGuard, call_rcu_box};

/// Index bits per level (`XA_CHUNK_SHIFT`).
const SHIFT: u32 = 6;

/// Slots per node (`XA_CHUNK_SIZE`).
const SLOTS: usize = 1 << SHIFT;

/// Marks an entry can carry (`XA_MARK_0..2`).
pub const MARKS: usize = 3;

/// Page cache marks (Linux `PAGECACHE_TAG_DIRTY`, `PAGECACHE_TAG_WRITEBACK`).
pub const MARK_DIRTY: usize = 0;
pub const MARK_WRITEBACK: usize = 1;

/// Free-slot tracking mark on an allocating tree (`XArray::new_alloc`, Linux
/// `XA_FREE_MARK = XA_MARK_0`).
pub const MARK_FREE: usize = 0;

/// Most levels a 64-bit index needs (ceil(64 / 6) = 11).
const MAX_LEVELS: usize = 64usize.div_ceil(SHIFT as usize);

/// Tag in the low 2 bits identifying an internal entry (node pointer or
/// `RETRY_ENTRY`; Linux `XA_INTERNAL_ENTRY` / `xa_mk_node`).
const NODE_TAG: u64 = 2;

/// Lowest valid heap address for a tagged node pointer; internal entries at
/// or below this are special markers (`RETRY_ENTRY`).
const MAX_INTERNAL_SPECIAL: u64 = 4096;

/// Installed into slot 0 of a top node being removed by `shrink()` so
/// concurrent RCU readers restart from `head` (Linux `XA_RETRY_ENTRY`).
const RETRY_ENTRY: u64 = (256 << 2) | NODE_TAG;

/// True if `entry` is a tagged internal [`Node`] pointer.
#[inline]
const fn is_node(entry: u64) -> bool {
    (entry & 3) == NODE_TAG && entry > MAX_INTERNAL_SPECIAL
}

/// Tag a [`Node`] pointer as an internal slot entry (Linux `xa_mk_node`).
#[inline]
fn mk_node(ptr: *mut Node) -> u64 {
    let addr = ptr as u64;
    debug_assert!(addr > MAX_INTERNAL_SPECIAL && (addr & 3) == 0);
    addr | NODE_TAG
}

/// Untag an internal [`Node`] pointer (Linux `xa_to_node`).
#[inline]
fn untag_node(entry: u64) -> *mut Node {
    debug_assert!(is_node(entry));
    crate::util::addr::word::<Node>(entry & !3)
}

/// Writer-only metadata of a [`Node`] (serialized by the tree's owner lock).
///
/// Kept inside `UnsafeCell<NodeMeta>` so published nodes are only ever
/// borrowed as `&Node` (never `&mut Node`) while concurrent [`XArray::load_rcu`]
/// readers load `shift` and `slots`.
struct NodeMeta {
    /// Its parent (null: the root node; reused as the intrusive next link
    /// while owned by [`Preload`] or [`FreedNodes`]).
    parent: *mut Node,
    /// Its slot in the parent.
    offset: u8,
    /// Nonzero slots.
    count: u8,
    /// Per mark, the slots having it (an entry, or an empty slot for
    /// `MARK_FREE` on an allocating tree) or a marked descendant below.
    marks: [u64; MARKS],
}

/// One radix-tree node (Linux `struct xa_node`).
pub struct Node {
    /// Index shift of this node's slots: `0` for a leaf, `6` for level 2, ...,
    /// `60` for level 11. Immutable once published to RCU readers.
    shift: u8,
    /// Entries (`shift == 0`) or tagged child nodes (`ptr | NODE_TAG`), `0`
    /// when empty, or `RETRY_ENTRY` when retired by `shrink`.
    slots: [AtomicU64; SLOTS],
    /// Writer-only metadata (never read by [`XArray::load_rcu`]).
    meta: UnsafeCell<NodeMeta>,
    /// Intrusive RCU callback head for [`FreedNodes::defer_rcu`].
    rcu: RcuHead,
}

// SAFETY: A `Node` is only transferred across CPUs when retired into
// `call_rcu_box` after being unlinked from the tree; once unlinked, no
// writer accesses `meta` and RCU readers only load `shift` and `slots`.
unsafe impl Send for Node {}

#[cfg(test)]
impl Drop for Node {
    fn drop(&mut self) {
        tests::LIVE.with(|l| l.set(l.get() - 1));
    }
}

/// Allocate a fresh empty node from the heap, returning `None` on OOM (Linux
/// `xas_nomem`: `kmem_cache_alloc_lru`).
fn node_alloc() -> Option<NonNull<Node>> {
    let n = crate::util::kalloc::try_box_with(|| Node {
        shift: 0,
        slots: [const { AtomicU64::new(0) }; SLOTS],
        meta: UnsafeCell::new(NodeMeta {
            parent: core::ptr::null_mut(),
            offset: 0,
            count: 0,
            marks: [0; MARKS],
        }),
        rcu: RcuHead::new(),
    })
    .ok()?;
    #[cfg(test)]
    tests::LIVE.with(|l| l.set(l.get() + 1));
    Some(NonNull::from(Box::leak(n)))
}

fn node_free(n: NonNull<Node>) {
    // SAFETY: the box `node_alloc` leaked, given up by the tree, preload, or
    // `FreedNodes` batch that owned it.
    drop(unsafe { Box::from_raw(n.as_ptr()) });
}

/// The most nodes one store links (or one erase + shrink retires): a tree
/// holding a lone entry at index 0 grows by `MAX_LEVELS` levels, then gets a
/// node at each level below the top on the way down to `u64::MAX`.
const PRELOAD_NODES: usize = 2 * MAX_LEVELS - 1;

/// Nodes allocated before taking the tree's lock (Linux `xas_nomem` /
/// `radix_tree_preload`); any unused nodes are freed on drop.
///
/// Linked intrusively through `NodeMeta::parent` so a `Preload` is 16 bytes
/// on the stack and can hold any count (e.g. across multi-level PID
/// namespace allocation).
pub struct Preload {
    head: *mut Node,
    count: usize,
}

impl Preload {
    /// An empty preload holding zero nodes (allocates nothing).
    pub const fn empty() -> Self {
        Self {
            head: core::ptr::null_mut(),
            count: 0,
        }
    }

    /// Allocate a preload holding enough nodes for any single store; `None`
    /// on OOM.
    pub fn new() -> Option<Self> {
        let mut p = Self::empty();
        p.reserve(PRELOAD_NODES).then_some(p)
    }

    /// Ensure at least `n` unused nodes are preloaded; returns `false` on OOM
    /// (keeping any nodes already allocated until drop).
    pub fn reserve(&mut self, n: usize) -> bool {
        while self.count < n {
            let Some(node) = node_alloc() else {
                return false;
            };
            // SAFETY: `node` was just allocated and is uniquely owned by `self`.
            unsafe {
                (*(*node.as_ptr()).meta.get()).parent = self.head;
            }
            self.head = node.as_ptr();
            self.count += 1;
        }
        true
    }

    /// Count how many unused nodes remain in this preload.
    pub fn available(&self) -> usize {
        self.count
    }

    /// Take one node for the tree; the tree owns it from here.
    fn take(&mut self) -> Option<NonNull<Node>> {
        let ptr = NonNull::new(self.head)?;
        // SAFETY: `ptr` is uniquely owned by `self`.
        let next = unsafe {
            let m = &mut *(*ptr.as_ptr()).meta.get();
            let next = m.parent;
            m.parent = core::ptr::null_mut();
            next
        };
        self.head = next;
        self.count -= 1;
        Some(ptr)
    }
}

impl Drop for Preload {
    fn drop(&mut self) {
        while let Some(n) = self.take() {
            node_free(n);
        }
    }
}

/// Batch of nodes unlinked by [`XArray::erase_retire`] so the caller can drop
/// the tree's lock before freeing them (or defer them via RCU).
///
/// Linked intrusively through `NodeMeta::parent` (8 bytes on the stack,
/// unbounded capacity across multi-level retirements). Dropping a
/// `FreedNodes` frees any remaining nodes immediately.
pub struct FreedNodes {
    head: *mut Node,
}

impl FreedNodes {
    /// An empty retirement batch.
    pub const fn new() -> Self {
        Self {
            head: core::ptr::null_mut(),
        }
    }

    fn push(&mut self, n: NonNull<Node>) {
        // SAFETY: `n` was just unlinked from the tree and is now owned by
        // `self`; RCU readers never touch `meta`.
        unsafe {
            (*(*n.as_ptr()).meta.get()).parent = self.head;
        }
        self.head = n.as_ptr();
    }

    /// Defer freeing every retired node until after an RCU grace period
    /// (Linux `xa_node_free` via `call_rcu`). Must be called after dropping
    /// any leaf lock that cannot nest with `rcu::call_rcu`.
    pub fn defer_rcu(mut self) {
        let mut cur = self.head;
        self.head = core::ptr::null_mut();
        while !cur.is_null() {
            // SAFETY: `cur` is an unlinked `Box<Node>` owned by `self`; RCU
            // readers never touch `meta`.
            let next = unsafe {
                let m = &mut *(*cur).meta.get();
                let next = m.parent;
                m.parent = core::ptr::null_mut();
                next
            };
            // SAFETY: `cur` is an unlinked `Box<Node>` leaked by `node_alloc`
            // whose embedded `rcu` head is idle and stays valid until
            // `call_rcu_box` drops the `Box<Node>`.
            unsafe {
                let h = core::ptr::addr_of!((*cur).rcu);
                call_rcu_box(h, NonNull::new_unchecked(cur));
            }
            cur = next;
        }
    }
}

impl Drop for FreedNodes {
    fn drop(&mut self) {
        let mut cur = self.head;
        self.head = core::ptr::null_mut();
        while !cur.is_null() {
            // SAFETY: `cur` is an unlinked `Box<Node>` owned by `self`.
            let next = unsafe { (*(*cur).meta.get()).parent };
            // SAFETY: `cur` is an unlinked `Box<Node>` owned by `self`.
            node_free(unsafe { NonNull::new_unchecked(cur) });
            cur = next;
        }
    }
}

/// Store `val` at `idx` in the tree that `lock` locks, allocating no node
/// under the lock (Linux `xa_store`'s `__xas_nomem`): the first try uses only
/// the nodes the tree already has; when one is missing, the lock is dropped,
/// a preload is allocated (may sleep/reclaim) and the store is retried once.
/// `check` runs under the lock before each try and may refuse. Returns the
/// old entry, or `nomem` if the preload fails or the retry still falls short.
pub fn store_nomem<G, E>(
    lock: impl FnMut() -> G,
    idx: u64,
    val: u64,
    check: impl FnMut(&XArray) -> Result<(), E>,
    nomem: E,
) -> Result<u64, E>
where
    G: core::ops::DerefMut<Target = XArray>,
    E: Copy,
{
    store_nomem_locked(lock, idx, val, check, nomem).map(|(old, _)| old)
}

/// [`store_nomem`] returning the lock still held after the store, for state
/// kept under the same lock (Linux `__filemap_add_folio`: `nrpages` under
/// `xa_lock`).
pub fn store_nomem_locked<G, E>(
    mut lock: impl FnMut() -> G,
    idx: u64,
    val: u64,
    mut check: impl FnMut(&XArray) -> Result<(), E>,
    nomem: E,
) -> Result<(u64, G), E>
where
    G: core::ops::DerefMut<Target = XArray>,
    E: Copy,
{
    let mut pre: Option<Preload> = None;
    loop {
        let mut t = lock();
        check(&t)?;
        if let Some(old) = t.store(idx, val, pre.as_mut()) {
            return Ok((old, t));
        }
        drop(t);
        if pre.is_some() {
            return Err(nomem);
        }
        pre = Some(Preload::new().ok_or(nomem)?);
    }
}

/// Writer-only metadata of an [`XArray`], kept inside `UnsafeCell` so
/// RCU-shared wrappers (e.g. [`crate::util::idr::RcuIdr`]) never form
/// `&mut XArray` while concurrent [`XArray::load_rcu`] readers load `head`.
struct XaMeta {
    /// Levels of nodes (`0`: no node).
    height: u8,
    /// Marks of slot 0 when `height == 0` (on a `track_free` tree, bit
    /// `MARK_FREE` is set while slot 0 is empty or still has free capacity).
    head_marks: u8,
    /// Linux `XA_FLAGS_TRACK_FREE`: `MARK_FREE` (`0`) is set on empty slots
    /// and propagated up the tree for O(height) [`XArray::find_free`].
    track_free: bool,
}

/// A radix tree of 64-bit entries by index (Linux `struct xarray`).
pub struct XArray {
    /// The root: the entry at index 0 when `height == 0`, else the tagged top
    /// [`Node`] pointer (`ptr | NODE_TAG`), or `0` when empty.
    head: AtomicU64,
    /// Writer-only metadata (serialized by the tree's owner lock).
    meta: UnsafeCell<XaMeta>,
}

// SAFETY: All safe `&self` methods on `XArray` are strictly read-only; every
// mutating method either requires `&mut self` or is `unsafe fn *_locked`
// requiring the caller's lock to serialize writers.
unsafe impl Sync for XArray {}

/// Shared reference to a live [`Node`] from its tagged slot entry.
///
/// # Safety
/// `entry` is a tagged pointer (`is_node(entry)`) to a live node kept alive
/// by either the tree's writer lock or an active [`RcuReadGuard`].
#[inline]
unsafe fn node_ref<'a>(entry: u64) -> &'a Node {
    // SAFETY: per caller contract.
    unsafe { &*untag_node(entry).cast_const() }
}

/// Exclusive reference to a live [`Node`]'s writer-only metadata.
///
/// # Safety
/// `node` is a live node of a tree whose writer lock is exclusively held by
/// the caller, and no other `&mut NodeMeta` to the same node exists.
#[inline]
#[allow(clippy::mut_from_ref)]
unsafe fn node_meta_mut(node: &Node) -> &mut NodeMeta {
    // SAFETY: per caller contract; RCU readers never access `Node::meta`.
    unsafe { &mut *node.meta.get() }
}

/// Shared reference to a live [`Node`]'s writer-only metadata.
///
/// # Safety
/// `node` is a live node of a tree whose writer lock is held by the caller.
#[inline]
unsafe fn node_meta_ref(node: &Node) -> &NodeMeta {
    // SAFETY: per caller contract; writers are excluded while the lock is held.
    unsafe { &*node.meta.get() }
}

/// Indexes a tree of `height` levels holds (`1 << (6 * height)`).
#[inline]
const fn span(height: u8) -> u128 {
    1u128 << (SHIFT * height as u32)
}

/// Minimum height (`1..=MAX_LEVELS`) required to hold `idx` in a node tree.
#[inline]
const fn height_for(idx: u64) -> u8 {
    let mut h: u8 = 1;
    while (h as usize) < MAX_LEVELS && (idx as u128) >= span(h) {
        h += 1;
    }
    h
}

/// Number of valid slots in a node at `shift` (`16` at `shift == 60`, `64`
/// otherwise, avoiding `u64` shift overflow on index reconstruction).
#[inline]
const fn valid_slots(shift: u32) -> usize {
    if shift + SHIFT > 64 {
        1usize << (64 - shift)
    } else {
        SLOTS
    }
}

/// Slot of `idx` in a node at `level` (`1` = leaf node, `shift = 0`).
#[inline]
const fn slot_of(idx: u64, level: u8) -> usize {
    ((idx >> (SHIFT * (level as u32 - 1))) as usize) & (SLOTS - 1)
}

impl XArray {
    /// Create an empty XArray without free-slot tracking (page cache, swap cache).
    pub const fn new() -> Self {
        Self {
            head: AtomicU64::new(0),
            meta: UnsafeCell::new(XaMeta {
                height: 0,
                head_marks: 0,
                track_free: false,
            }),
        }
    }

    /// Create an empty allocating XArray with `XA_FLAGS_TRACK_FREE` (IDA, IDR).
    pub const fn new_alloc() -> Self {
        Self {
            head: AtomicU64::new(0),
            meta: UnsafeCell::new(XaMeta {
                height: 0,
                head_marks: 1 << MARK_FREE,
                track_free: true,
            }),
        }
    }

    /// Shared access to writer-only metadata.
    ///
    /// # Safety
    /// Caller holds the tree's writer lock (or `&self` on a non-RCU tree).
    #[inline]
    unsafe fn meta_ref(&self) -> &XaMeta {
        // SAFETY: per caller contract.
        unsafe { &*self.meta.get() }
    }

    /// Exclusive access to writer-only metadata without forming `&mut XArray`.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree (no other writer or
    /// metadata reader is active).
    #[inline]
    #[allow(clippy::mut_from_ref)]
    unsafe fn meta_mut(&self) -> &mut XaMeta {
        // SAFETY: per caller contract; concurrent `load_rcu` never accesses `meta`.
        unsafe { &mut *self.meta.get() }
    }

    #[cfg(test)]
    fn height(&self) -> u8 {
        // SAFETY: `&self` on a test-owned tree with no concurrent writers.
        unsafe { self.meta_ref() }.height
    }

    /// True if the tree holds no entry (and no node).
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Relaxed) == 0
    }

    /// Initialize a freshly taken node for `shift` (`0` for leaf, `6 * (level - 1)`).
    fn init_node(&self, ptr: NonNull<Node>, shift: u8, track_free: bool) -> *mut Node {
        let p = ptr.as_ptr();
        // SAFETY: `ptr` was just popped from `Preload` and is uniquely owned
        // (not yet published to RCU readers).
        let n = unsafe { &mut *p };
        n.shift = shift;
        for s in &n.slots {
            s.store(0, Ordering::Relaxed);
        }
        let m = n.meta.get_mut();
        m.parent = core::ptr::null_mut();
        m.offset = 0;
        m.count = 0;
        m.marks = [0; MARKS];
        if track_free {
            m.marks[MARK_FREE] = u64::MAX;
        }
        p
    }

    /// The leaf node (tagged entry) holding `idx` and its slot, if the path exists.
    ///
    /// # Safety
    /// Caller holds the tree's lock (excludes concurrent writers).
    unsafe fn leaf_locked(&self, idx: u64) -> Option<(u64, usize)> {
        // SAFETY: per caller contract.
        let height = unsafe { self.meta_ref() }.height;
        if height == 0 || u128::from(idx) >= span(height) {
            return None;
        }
        let mut n = self.head.load(Ordering::Relaxed);
        for level in (2..=height).rev() {
            // SAFETY: live node of this tree under the writer lock.
            n = unsafe { node_ref(n) }.slots[slot_of(idx, level)].load(Ordering::Relaxed);
            if n == 0 {
                return None;
            }
        }
        Some((n, slot_of(idx, 1)))
    }

    /// The entry at `idx` (`0`: none; Linux `xa_load`, under `xa_lock`).
    pub fn load(&self, idx: u64) -> u64 {
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        unsafe { self.load_locked(idx) }
    }

    /// Like [`XArray::load`], for RCU-shared wrappers holding the writer lock.
    ///
    /// # Safety
    /// Caller holds the tree's writer lock (excludes concurrent writers).
    pub(crate) unsafe fn load_locked(&self, idx: u64) -> u64 {
        let head = self.head.load(Ordering::Relaxed);
        // SAFETY: per caller contract.
        if unsafe { self.meta_ref() }.height == 0 {
            return if idx == 0 { head } else { 0 };
        }
        // SAFETY: per caller contract.
        unsafe { self.leaf_locked(idx) }.map_or(0, |(n, s)| {
            // SAFETY: live node of this tree under the writer lock.
            unsafe { node_ref(n) }.slots[s].load(Ordering::Relaxed)
        })
    }

    /// Lockless RCU lookup of `idx` (`0`: none; Linux `xa_load` under
    /// `rcu_read_lock`).
    ///
    /// Safe concurrently with writers that retire nodes through
    /// [`XArray::erase_retire`] + [`FreedNodes::defer_rcu`].
    pub fn load_rcu(&self, idx: u64, _g: &RcuReadGuard) -> u64 {
        'retry: loop {
            let entry = self.head.load(Ordering::Acquire);
            if entry == RETRY_ENTRY {
                continue 'retry;
            }
            if !is_node(entry) {
                return if idx == 0 { entry } else { 0 };
            }
            // SAFETY: `entry` is a live RCU-protected top node kept alive for `_g`.
            let mut cur = unsafe { node_ref(entry) };
            let top_shift = u32::from(cur.shift);
            if top_shift + SHIFT < 64 && (idx >> (top_shift + SHIFT)) != 0 {
                return 0;
            }
            loop {
                let shift = u32::from(cur.shift);
                let slot = ((idx >> shift) as usize) & (SLOTS - 1);
                let next = cur.slots[slot].load(Ordering::Acquire);
                if next == RETRY_ENTRY {
                    continue 'retry;
                }
                if shift == 0 {
                    return next;
                }
                if !is_node(next) {
                    return 0;
                }
                // SAFETY: `next` is a live RCU-protected child node kept alive for `_g`.
                cur = unsafe { node_ref(next) };
            }
        }
    }

    /// Exact number of fresh nodes required to store at `idx` without mutating
    /// the tree.
    ///
    /// # Safety
    /// Caller holds the tree's writer lock (excludes concurrent writers).
    pub(crate) unsafe fn nodes_needed_locked(&self, idx: u64) -> usize {
        let head = self.head.load(Ordering::Relaxed);
        // SAFETY: per caller contract.
        let height = unsafe { self.meta_ref() }.height;
        if height == 0 && idx == 0 {
            return 0;
        }
        let target_h = height_for(idx);
        if head == 0 {
            return target_h as usize;
        }
        if target_h > height {
            let grow = (target_h - height) as usize;
            // At level `target_h`, `slot_of(idx, target_h) > 0` because
            // `idx >= span(target_h - 1)`, so all `target_h - 1` levels below
            // the new top are empty.
            return grow + (target_h as usize - 1);
        }
        // No grow needed: walk existing levels down to the first empty slot.
        let mut n = head;
        for level in (2..=height).rev() {
            // SAFETY: live node of this tree under the writer lock.
            let next = unsafe { node_ref(n) }.slots[slot_of(idx, level)].load(Ordering::Relaxed);
            if next == 0 {
                return (level - 1) as usize;
            }
            n = next;
        }
        0
    }

    /// Grow by one level: the current root becomes slot 0 of a new top node.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree.
    unsafe fn grow_locked(&self, top: NonNull<Node>) {
        let (old_height, old_head_marks, track_free) = {
            // SAFETY: per caller contract.
            let m = unsafe { self.meta_ref() };
            (m.height, m.head_marks, m.track_free)
        };
        let new_shift = old_height * SHIFT as u8;
        let tp = self.init_node(top, new_shift, track_free);
        // SAFETY: `tp` is uniquely owned and not yet published.
        let t = unsafe { &mut *tp };
        let tm = t.meta.get_mut();
        let old_head = self.head.load(Ordering::Relaxed);
        if old_head != 0 {
            t.slots[0].store(old_head, Ordering::Relaxed);
            tm.count = 1;
            if old_height == 0 {
                for m in 0..MARKS {
                    let bit = u64::from((old_head_marks >> m) & 1);
                    if track_free && m == MARK_FREE {
                        // Slots 1..63 are empty (free); slot 0 keeps its mark.
                        if bit == 0 {
                            tm.marks[MARK_FREE] &= !1;
                        }
                    } else {
                        tm.marks[m] = bit;
                    }
                }
            } else {
                // SAFETY: `old_head` is a live node of this tree under exclusive writer access.
                let old_meta = unsafe { node_meta_mut(node_ref(old_head)) };
                old_meta.parent = tp;
                old_meta.offset = 0;
                for m in 0..MARKS {
                    let has = old_meta.marks[m] != 0;
                    if track_free && m == MARK_FREE {
                        if !has {
                            tm.marks[MARK_FREE] &= !1;
                        }
                    } else {
                        tm.marks[m] = u64::from(has);
                    }
                }
            }
        }
        // Release pairs with `load_rcu`'s Acquire load of `self.head`.
        self.head.store(mk_node(tp), Ordering::Release);
        // SAFETY: per caller contract.
        let meta = unsafe { self.meta_mut() };
        meta.height = old_height + 1;
        meta.head_marks = if track_free { 1 << MARK_FREE } else { 0 };
    }

    /// True if `store(idx, _, pre)` has all nodes it needs and will succeed
    /// without mutating anything on failure.
    pub fn can_store(&self, idx: u64, pre: Option<&Preload>) -> bool {
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        let needed = unsafe { self.nodes_needed_locked(idx) };
        needed <= pre.map_or(0, Preload::available)
    }

    /// Store `val` (nonzero, not an internal tag: `(val & 3) != 2`) at `idx`
    /// (Linux `xa_store`), taking any needed nodes from `pre`.
    ///
    /// Returns `Some(old)` on success, or `None` if a needed node was missing
    /// (leaving the tree completely unmodified). Existing marks on `idx` (and
    /// `MARK_FREE` on an allocating tree) are preserved.
    pub fn store(&mut self, idx: u64, val: u64, pre: Option<&mut Preload>) -> Option<u64> {
        // SAFETY: `&mut self` grants exclusive writer access.
        unsafe { self.store_locked(idx, val, pre) }
    }

    /// Like [`XArray::store`], for RCU-shared wrappers holding exclusive
    /// writer access without forming `&mut XArray`.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree.
    pub(crate) unsafe fn store_locked(
        &self,
        idx: u64,
        val: u64,
        mut pre: Option<&mut Preload>,
    ) -> Option<u64> {
        debug_assert!(val != 0 && (val & 3) != NODE_TAG);
        // SAFETY: per caller contract.
        let needed = unsafe { self.nodes_needed_locked(idx) };
        if needed > pre.as_deref().map_or(0, Preload::available) {
            return None;
        }
        // SAFETY: per caller contract.
        let track_free = unsafe { self.meta_ref() }.track_free;
        // SAFETY: per caller contract.
        if unsafe { self.meta_ref() }.height == 0 && idx == 0 {
            let old = self.head.load(Ordering::Relaxed);
            self.head.store(val, Ordering::Release);
            return Some(old);
        }
        if self.head.load(Ordering::Relaxed) == 0 {
            let h = height_for(idx);
            let top = pre.as_mut()?.take()?;
            let tp = self.init_node(top, (h - 1) * SHIFT as u8, track_free);
            self.head.store(mk_node(tp), Ordering::Release);
            // SAFETY: per caller contract.
            unsafe { self.meta_mut() }.height = h;
        }
        // SAFETY: per caller contract.
        while u128::from(idx) >= span(unsafe { self.meta_ref() }.height) {
            let t = pre.as_mut()?.take()?;
            // SAFETY: per caller contract.
            unsafe { self.grow_locked(t) };
        }
        // SAFETY: per caller contract.
        let height = unsafe { self.meta_ref() }.height;
        let mut n = self.head.load(Ordering::Relaxed);
        for level in (2..=height).rev() {
            let s = slot_of(idx, level);
            // SAFETY: live node of this tree under exclusive writer access.
            let pn = unsafe { node_ref(n) };
            let next = pn.slots[s].load(Ordering::Relaxed);
            if next == 0 {
                let c = pre.as_mut()?.take()?;
                let cp = self.init_node(c, (level - 2) * SHIFT as u8, track_free);
                // SAFETY: `cp` is uniquely owned and not yet published.
                let cn_meta = unsafe { &mut *(*cp).meta.get() };
                cn_meta.parent = untag_node(n);
                cn_meta.offset = s as u8;
                let tagged = mk_node(cp);
                // Release pairs with `load_rcu`'s Acquire load of `pn.slots[s]`.
                pn.slots[s].store(tagged, Ordering::Release);
                // SAFETY: `pn` is a live node under exclusive writer access.
                unsafe { node_meta_mut(pn) }.count += 1;
                n = tagged;
            } else {
                n = next;
            }
        }
        // SAFETY: live leaf node of this tree under exclusive writer access.
        let leaf = unsafe { node_ref(n) };
        let s = slot_of(idx, 1);
        let old = leaf.slots[s].load(Ordering::Relaxed);
        leaf.slots[s].store(val, Ordering::Release);
        if old == 0 {
            // SAFETY: `leaf` is a live node under exclusive writer access.
            unsafe { node_meta_mut(leaf) }.count += 1;
        }
        Some(old)
    }

    /// Clear `idx` (Linux `xa_erase`), freeing retired nodes immediately.
    ///
    /// On a normal tree, clears all marks on `idx`. On a `track_free` tree,
    /// clears marks `1..MARKS` and sets `MARK_FREE` up to the root.
    pub fn erase(&mut self, idx: u64) -> u64 {
        let (old, retired) = self.erase_retire(idx);
        drop(retired);
        old
    }

    /// Like [`XArray::erase`], but returns any emptied/shrunk nodes in a
    /// [`FreedNodes`] batch so the caller can drop its lock before freeing or
    /// call [`FreedNodes::defer_rcu`] for lockless RCU readers.
    pub fn erase_retire(&mut self, idx: u64) -> (u64, FreedNodes) {
        let mut retired = FreedNodes::new();
        // SAFETY: `&mut self` grants exclusive writer access.
        let old = unsafe { self.erase_retire_into_locked(idx, &mut retired) };
        (old, retired)
    }

    /// Erase `idx` under exclusive writer access, appending any retired nodes
    /// onto `retired`.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree.
    pub(crate) unsafe fn erase_retire_into_locked(
        &self,
        idx: u64,
        retired: &mut FreedNodes,
    ) -> u64 {
        let (height, track_free) = {
            // SAFETY: per caller contract.
            let m = unsafe { self.meta_ref() };
            (m.height, m.track_free)
        };
        if height == 0 {
            if idx != 0 {
                return 0;
            }
            let old = self.head.load(Ordering::Relaxed);
            self.head.store(0, Ordering::Release);
            // SAFETY: per caller contract.
            unsafe { self.meta_mut() }.head_marks = if track_free { 1 << MARK_FREE } else { 0 };
            return old;
        }
        // SAFETY: per caller contract.
        let Some((leaf_entry, s)) = (unsafe { self.leaf_locked(idx) }) else {
            return 0;
        };
        // SAFETY: live leaf node under exclusive writer access.
        let leaf = unsafe { node_ref(leaf_entry) };
        let old = leaf.slots[s].load(Ordering::Relaxed);
        if old == 0 {
            return 0;
        }
        leaf.slots[s].store(0, Ordering::Release);
        {
            // SAFETY: live leaf node under exclusive writer access.
            let lm = unsafe { node_meta_mut(leaf) };
            for m in 0..MARKS {
                if track_free && m == MARK_FREE {
                    lm.marks[MARK_FREE] |= 1 << s;
                } else {
                    lm.marks[m] &= !(1 << s);
                }
            }
            lm.count -= 1;
        }
        let mut cur_ptr: *mut Node = untag_node(leaf_entry);
        loop {
            // SAFETY: live node under exclusive writer access; read metadata
            // and end borrow before `retired.push` reuses `cur.meta.parent`.
            let (parent, o, unlinked) = unsafe {
                let cm = node_meta_ref(&*cur_ptr.cast_const());
                (cm.parent, cm.offset as usize, cm.count == 0)
            };
            if parent.is_null() {
                break;
            }
            // SAFETY: `parent` is a live ancestor of `cur` under exclusive writer access.
            let p = unsafe { &*parent.cast_const() };
            if unlinked {
                p.slots[o].store(0, Ordering::Release);
                // SAFETY: `p` is a live node under exclusive writer access.
                unsafe { node_meta_mut(p) }.count -= 1;
                // SAFETY: `cur_ptr` was just unlinked from `p.slots[o]`.
                retired.push(unsafe { NonNull::new_unchecked(cur_ptr) });
            }
            for m in 0..MARKS {
                if track_free && m == MARK_FREE {
                    // Either `cur` was unlinked (empty subtree -> free) or its
                    // `MARK_FREE` bit was set above, so `p`'s slot `o` is free.
                    // SAFETY: `p` is a live node under exclusive writer access.
                    unsafe { node_meta_mut(p) }.marks[MARK_FREE] |= 1 << o;
                } else {
                    let child_entry = p.slots[o].load(Ordering::Relaxed);
                    // SAFETY: if nonzero, `child_entry` is a live child node
                    // under exclusive writer access.
                    let child_empty = child_entry == 0
                        || unsafe { node_meta_ref(node_ref(child_entry)) }.marks[m] == 0;
                    if child_empty {
                        // SAFETY: `p` is a live node under exclusive writer access.
                        unsafe { node_meta_mut(p) }.marks[m] &= !(1 << o);
                    }
                }
            }
            cur_ptr = parent;
        }
        // SAFETY: per caller contract.
        unsafe { self.shrink_locked(retired) };
        old
    }

    /// Collapse top nodes that only hold slot 0 (Linux `xas_shrink`); an empty
    /// tree retires its last node. Installs `RETRY_ENTRY` into `top.slots[0]`
    /// after updating `self.head` so concurrent `load_rcu` readers restart.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree.
    unsafe fn shrink_locked(&self, retired: &mut FreedNodes) {
        // SAFETY: per caller contract.
        let track_free = unsafe { self.meta_ref() }.track_free;
        loop {
            // SAFETY: per caller contract.
            let height = unsafe { self.meta_ref() }.height;
            if height == 0 {
                return;
            }
            let top_entry = self.head.load(Ordering::Relaxed);
            let top_ptr = untag_node(top_entry);
            // SAFETY: live root node under exclusive writer access.
            let top = unsafe { &*top_ptr.cast_const() };
            let (count, marks) = {
                // SAFETY: live root node under exclusive writer access.
                let tm = unsafe { node_meta_ref(top) };
                (tm.count, tm.marks)
            };
            if count == 0 {
                self.head.store(0, Ordering::Release);
                // SAFETY: per caller contract.
                let meta = unsafe { self.meta_mut() };
                meta.height = 0;
                meta.head_marks = if track_free { 1 << MARK_FREE } else { 0 };
                // SAFETY: `top_ptr` is unlinked from `self.head`.
                retired.push(unsafe { NonNull::new_unchecked(top_ptr) });
                return;
            }
            let child = top.slots[0].load(Ordering::Relaxed);
            if count != 1 || child == 0 {
                return;
            }
            let next_height = height - 1;
            if next_height == 0 {
                // SAFETY: per caller contract.
                unsafe { self.meta_mut() }.head_marks =
                    (0..MARKS).fold(0, |a, m| a | (((marks[m] & 1) as u8) << m));
            } else {
                // SAFETY: `child` is a live child node under exclusive writer access.
                unsafe { node_meta_mut(node_ref(child)) }.parent = core::ptr::null_mut();
            }
            // Publish the new `head` first, then poison `top.slots[0]` with
            // `RETRY_ENTRY` so RCU readers that still hold `top` retry from
            // `self.head` (Linux `xas_shrink`).
            self.head.store(child, Ordering::Release);
            // SAFETY: per caller contract.
            unsafe { self.meta_mut() }.height = next_height;
            top.slots[0].store(RETRY_ENTRY, Ordering::Release);
            // SAFETY: `top_ptr` is unlinked from `self.head`.
            retired.push(unsafe { NonNull::new_unchecked(top_ptr) });
        }
    }

    /// Set mark `m` on the entry at `idx` (Linux `xa_set_mark`); no effect if
    /// there is no entry at `idx` (on a `track_free` tree, empty slots already
    /// carry `MARK_FREE`).
    pub fn set_mark(&mut self, idx: u64, m: usize) {
        // SAFETY: `&mut self` grants exclusive writer access.
        let height = unsafe { self.meta_ref() }.height;
        if height == 0 {
            if idx == 0 && self.head.load(Ordering::Relaxed) != 0 {
                // SAFETY: `&mut self` grants exclusive writer access.
                unsafe { self.meta_mut() }.head_marks |= 1 << m;
            }
            return;
        }
        // SAFETY: `&mut self` grants exclusive writer access.
        let Some((n, s)) = (unsafe { self.leaf_locked(idx) }) else {
            return;
        };
        // SAFETY: live node under exclusive writer access.
        if unsafe { node_ref(n) }.slots[s].load(Ordering::Relaxed) == 0 {
            return;
        }
        let mut cur_ptr = untag_node(n);
        let mut s = s;
        loop {
            // SAFETY: live node under exclusive writer access.
            let nm = unsafe { node_meta_mut(&*cur_ptr.cast_const()) };
            if nm.marks[m] & (1 << s) != 0 {
                return;
            }
            nm.marks[m] |= 1 << s;
            if nm.parent.is_null() {
                return;
            }
            s = nm.offset as usize;
            cur_ptr = nm.parent;
        }
    }

    /// Clear mark `m` of the entry at `idx` (Linux `xa_clear_mark`).
    pub fn clear_mark(&mut self, idx: u64, m: usize) {
        // SAFETY: `&mut self` grants exclusive writer access.
        unsafe { self.clear_mark_locked(idx, m) };
    }

    /// Like [`XArray::clear_mark`], for RCU-shared wrappers holding exclusive
    /// writer access without forming `&mut XArray`.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree.
    pub(crate) unsafe fn clear_mark_locked(&self, idx: u64, m: usize) {
        // SAFETY: per caller contract.
        let height = unsafe { self.meta_ref() }.height;
        if height == 0 {
            if idx == 0 {
                // SAFETY: per caller contract.
                unsafe { self.meta_mut() }.head_marks &= !(1 << m);
            }
            return;
        }
        // SAFETY: per caller contract.
        let Some((n, s)) = (unsafe { self.leaf_locked(idx) }) else {
            return;
        };
        let mut cur_ptr = untag_node(n);
        let mut s = s;
        loop {
            // SAFETY: live node under exclusive writer access.
            let nm = unsafe { node_meta_mut(&*cur_ptr.cast_const()) };
            nm.marks[m] &= !(1 << s);
            if nm.marks[m] != 0 || nm.parent.is_null() {
                return;
            }
            s = nm.offset as usize;
            cur_ptr = nm.parent;
        }
    }

    /// True if the entry at `idx` has mark `m` (Linux `xa_get_mark`).
    pub fn get_mark(&self, idx: u64, m: usize) -> bool {
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        let meta = unsafe { self.meta_ref() };
        if meta.height == 0 {
            let present = self.head.load(Ordering::Relaxed) != 0;
            return idx == 0 && present && meta.head_marks & (1 << m) != 0;
        }
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        unsafe { self.leaf_locked(idx) }.is_some_and(|(n, s)| {
            // SAFETY: live node of this tree (`&self`).
            let node = unsafe { node_ref(n) };
            // SAFETY: writer lock held (`&self`).
            let nm = unsafe { node_meta_ref(node) };
            node.slots[s].load(Ordering::Relaxed) != 0 && nm.marks[m] & (1 << s) != 0
        })
    }

    /// True if any entry has mark `m` (Linux `xa_marked`).
    pub fn marked(&self, m: usize) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        let meta = unsafe { self.meta_ref() };
        match meta.height {
            0 => head != 0 && meta.head_marks & (1 << m) != 0,
            // SAFETY: live root node of this tree (`&self`).
            _ => unsafe { node_meta_ref(node_ref(head)) }.marks[m] != 0,
        }
    }

    /// The first entry with index in `[from, to]`, having mark `m` if given
    /// (Linux `xa_find` / `xa_find_marked`): `(index, entry)`.
    pub fn find(&self, from: u64, to: u64, m: Option<usize>) -> Option<(u64, u64)> {
        let head = self.head.load(Ordering::Relaxed);
        if head == 0 || from > to {
            return None;
        }
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        let meta = unsafe { self.meta_ref() };
        if meta.height == 0 {
            let ok = m.is_none_or(|m| meta.head_marks & (1 << m) != 0);
            return (from == 0 && ok).then_some((0, head));
        }
        if u128::from(from) >= span(meta.height) {
            return None;
        }
        // SAFETY: live root node of this tree (`&self`).
        unsafe { find_in(node_ref(head), meta.height, 0, from, to, m) }
    }

    /// Lowest index in `[from, max]` with `MARK_FREE` set (empty slot, or an
    /// occupied slot whose `MARK_FREE` bit is still set, e.g. a non-full IDA
    /// bitmap chunk). Runs in O(height) on a `track_free` tree
    /// (`XArray::new_alloc`).
    pub fn find_free(&self, from: u64, max: u64) -> Option<u64> {
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        unsafe { self.find_free_locked(from, max) }
    }

    /// Like [`XArray::find_free`], for RCU-shared wrappers holding the writer lock.
    ///
    /// # Safety
    /// Caller holds the tree's writer lock (excludes concurrent writers).
    pub(crate) unsafe fn find_free_locked(&self, from: u64, max: u64) -> Option<u64> {
        // SAFETY: per caller contract.
        let meta = unsafe { self.meta_ref() };
        debug_assert!(meta.track_free, "find_free requires XArray::new_alloc()");
        if from > max {
            return None;
        }
        let head = self.head.load(Ordering::Relaxed);
        if meta.height == 0 {
            if from == 0 {
                if head == 0 || (meta.head_marks & (1 << MARK_FREE)) != 0 {
                    return Some(0);
                }
                return (max >= 1).then_some(1);
            }
            return Some(from);
        }
        let tree_span = span(meta.height);
        if u128::from(from) >= tree_span {
            return Some(from);
        }
        // SAFETY: live root node under the writer lock.
        if let Some(hit) = unsafe { find_free_in(node_ref(head), meta.height, 0, from, max) } {
            return Some(hit);
        }
        // No free slot below `tree_span`; the first slot beyond the tree is
        // implicitly empty and free if it fits in `max`.
        (tree_span <= u128::from(max)).then_some(tree_span as u64)
    }

    /// Highest occupied index in the tree, or `None` if empty (O(height)).
    pub fn last_occupied(&self) -> Option<u64> {
        let head = self.head.load(Ordering::Relaxed);
        if head == 0 {
            return None;
        }
        // SAFETY: `&self` on a locked non-RCU tree excludes writers.
        let height = unsafe { self.meta_ref() }.height;
        if height == 0 {
            return Some(0);
        }
        let mut idx = 0u64;
        // SAFETY: live root node of this tree (`&self`).
        let mut cur = unsafe { node_ref(head) };
        for level in (1..=height).rev() {
            let shift = SHIFT * (u32::from(level) - 1);
            let max_s = valid_slots(shift);
            let mut found = None;
            for s in (0..max_s).rev() {
                let e = cur.slots[s].load(Ordering::Relaxed);
                if e != 0 {
                    found = Some((s, e));
                    break;
                }
            }
            let (s, e) = found?;
            idx |= (s as u64) << shift;
            if level > 1 {
                // SAFETY: live child node of this tree (`&self`).
                cur = unsafe { node_ref(e) };
            }
        }
        Some(idx)
    }

    /// `f(index, entry)` for each entry with index in `[from, to]`, in order
    /// (Linux `xa_for_each_range`).
    #[cfg(test)]
    pub fn for_each(&self, from: u64, to: u64, f: &mut dyn FnMut(u64, u64)) {
        let mut at = from;
        while let Some((i, e)) = self.find(at, to, None) {
            f(i, e);
            match i.checked_add(1) {
                Some(n) => at = n,
                None => return,
            }
        }
    }

    /// Erase every entry with index in `[from, to]`, handing each to `f`.
    #[cfg(test)]
    pub fn erase_range(&mut self, from: u64, to: u64, f: &mut dyn FnMut(u64, u64)) {
        let mut at = from;
        while let Some((i, e)) = self.find(at, to, None) {
            self.erase(i);
            f(i, e);
            match i.checked_add(1) {
                Some(n) => at = n,
                None => return,
            }
        }
    }

    /// Free every node, handing each entry to `f` (Linux `xa_destroy`).
    pub fn destroy(&mut self, f: &mut dyn FnMut(u64)) {
        let head = self.head.swap(0, Ordering::Relaxed);
        let meta = self.meta.get_mut();
        let h = core::mem::take(&mut meta.height);
        meta.head_marks = if meta.track_free { 1 << MARK_FREE } else { 0 };
        if head == 0 {
            return;
        }
        if h == 0 {
            f(head);
        } else {
            destroy(head, h, f);
        }
    }
}

impl Drop for XArray {
    fn drop(&mut self) {
        if self.meta.get_mut().height != 0 {
            self.destroy(&mut |_| {});
        }
    }
}

/// First entry in `[from, to]` below `n` at `level`, whose first index is `base`.
///
/// # Safety
/// Caller holds the tree's lock (excludes concurrent writers).
unsafe fn find_in(
    n: &Node,
    level: u8,
    base: u64,
    from: u64,
    to: u64,
    m: Option<usize>,
) -> Option<(u64, u64)> {
    let shift = SHIFT * (u32::from(level) - 1);
    let max_s = valid_slots(shift);
    let first = if from > base {
        ((from - base) >> shift) as usize
    } else {
        0
    };
    // SAFETY: per caller contract.
    let nm = unsafe { node_meta_ref(n) };
    for (s, slot) in n.slots.iter().enumerate().take(max_s).skip(first) {
        let lo = base + ((s as u64) << shift);
        if lo > to {
            return None;
        }
        let e = slot.load(Ordering::Relaxed);
        if e == 0 || m.is_some_and(|m| nm.marks[m] & (1 << s) == 0) {
            continue;
        }
        if level == 1 {
            return Some((lo, e));
        }
        // SAFETY: live child node under the tree's lock.
        if let Some(r) = unsafe { find_in(node_ref(e), level - 1, lo, from.max(lo), to, m) } {
            return Some(r);
        }
    }
    None
}

/// Lowest index in `[from, max]` with `MARK_FREE` set below `n` at `level`.
///
/// # Safety
/// Caller holds the tree's lock (excludes concurrent writers).
unsafe fn find_free_in(n: &Node, level: u8, base: u64, from: u64, max: u64) -> Option<u64> {
    let shift = SHIFT * (u32::from(level) - 1);
    let max_s = valid_slots(shift);
    let first = if from > base {
        ((from - base) >> shift) as usize
    } else {
        0
    };
    if first >= max_s {
        return None;
    }
    let valid_mask = if max_s == SLOTS {
        u64::MAX
    } else {
        (1u64 << max_s) - 1
    };
    // SAFETY: per caller contract.
    let nm = unsafe { node_meta_ref(n) };
    let mut mask = nm.marks[MARK_FREE] & valid_mask & (!0u64 << first);
    while mask != 0 {
        let s = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let lo = base + ((s as u64) << shift);
        if lo > max {
            return None;
        }
        let e = n.slots[s].load(Ordering::Relaxed);
        if e == 0 {
            return Some(from.max(lo));
        }
        if level == 1 {
            return Some(lo);
        }
        // SAFETY: live child node under the tree's lock.
        if let Some(hit) = unsafe { find_free_in(node_ref(e), level - 1, lo, from.max(lo), max) } {
            return Some(hit);
        }
    }
    None
}

/// Free node `n` at `level` and everything below it.
fn destroy(n: u64, level: u8, f: &mut dyn FnMut(u64)) {
    let ptr = untag_node(n);
    // SAFETY: node of the tree being destroyed (`&mut self`).
    let node = unsafe { &mut *ptr };
    for slot in &node.slots {
        let e = slot.load(Ordering::Relaxed);
        if e != 0 {
            if level == 1 {
                f(e);
            } else {
                destroy(e, level - 1, f);
            }
        }
    }
    // SAFETY: `ptr` is a live node owned by the destroyed tree.
    node_free(unsafe { NonNull::new_unchecked(ptr) });
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    std::thread_local! {
        /// Nodes allocated and not freed on this thread.
        pub static LIVE: core::cell::Cell<isize> = const { core::cell::Cell::new(0) };
    }

    fn live() -> isize {
        LIVE.with(|l| l.get())
    }

    /// Encode a non-internal test value (odd value entry, `(v << 1) | 1`).
    fn mk_val(v: u64) -> u64 {
        (v << 1) | 1
    }

    /// Store with a fresh preload: the store has every node it needs.
    fn put(xa: &mut XArray, idx: u64, val: u64) -> Option<u64> {
        let mut p = Preload::new().unwrap();
        xa.store(idx, val, Some(&mut p))
    }

    /// A node is a heap allocation that can fail (Linux `xas_nomem`'s
    /// `kmem_cache_alloc_lru`, failslab included): the preload fails with it
    /// and keeps none of the nodes it had.
    #[test]
    fn preload_fails_with_its_node() {
        use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
        for nth in [1, PRELOAD_NODES as u32] {
            set_fail_nth(nth);
            assert!(Preload::new().is_none(), "node {nth} did not fail");
            assert_eq!(fail_nth(), 0);
            assert_eq!(live(), 0);
        }
        drop(Preload::new().unwrap());
        assert_eq!(live(), 0);
    }

    #[test]
    fn matches_a_map_and_frees_every_node() {
        let mut xa = XArray::new();
        let mut model: BTreeMap<u64, (u64, u8)> = BTreeMap::new();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for step in 0..20000u64 {
            let r = rnd();
            // Clustered indexes plus the occasional huge one.
            let idx = match r % 4 {
                0 => r >> 60,
                1 => (r >> 20) % 5000,
                2 => (r >> 8) % (1 << 20),
                _ => r >> (r % 64),
            };
            match (r >> 40) % 6 {
                0 | 1 => {
                    let v = mk_val(step + 1);
                    let old = put(&mut xa, idx, v).unwrap();
                    let m = model.insert(idx, (v, 0));
                    assert_eq!(old, m.map_or(0, |x| x.0));
                    if let Some((_, marks)) = m {
                        model.get_mut(&idx).unwrap().1 = marks;
                    }
                }
                2 => {
                    assert_eq!(xa.erase(idx), model.remove(&idx).map_or(0, |x| x.0));
                }
                3 => {
                    let mk = (r >> 50) as usize % MARKS;
                    xa.set_mark(idx, mk);
                    if let Some(e) = model.get_mut(&idx) {
                        e.1 |= 1 << mk;
                    }
                }
                4 => {
                    let mk = (r >> 50) as usize % MARKS;
                    xa.clear_mark(idx, mk);
                    if let Some(e) = model.get_mut(&idx) {
                        e.1 &= !(1 << mk);
                    }
                }
                _ => {
                    // A failing store changes nothing.
                    let before = live();
                    if xa.store(idx, 1, None).is_none() {
                        assert_eq!(live(), before);
                        assert_eq!(xa.load(idx), model.get(&idx).map_or(0, |x| x.0));
                    } else {
                        model.entry(idx).or_insert((1, 0)).0 = 1;
                    }
                }
            }
            if step % 500 == 0 {
                let from = rnd();
                for mk in [None, Some(0), Some(1), Some(2)] {
                    let want = model
                        .range(from..)
                        .find(|(_, (_, m))| mk.is_none_or(|k| m & (1 << k) != 0))
                        .map(|(&i, &(v, _))| (i, v));
                    assert_eq!(xa.find(from, u64::MAX, mk), want);
                    let any = model
                        .values()
                        .any(|(_, m)| mk.is_none_or(|k| m & (1 << k) != 0));
                    if let Some(k) = mk {
                        assert_eq!(xa.marked(k), any);
                    }
                }
                let g = crate::sync::rcu::read_lock();
                for (&i, &(v, m)) in model.iter().take(50) {
                    assert_eq!(xa.load(i), v);
                    assert_eq!(xa.load_rcu(i, &g), v);
                    for k in 0..MARKS {
                        assert_eq!(xa.get_mark(i, k), m & (1 << k) != 0);
                    }
                }
                assert_eq!(xa.last_occupied(), model.keys().next_back().copied());
            }
        }
        let keys: Vec<u64> = model.keys().copied().collect();
        for k in keys {
            xa.erase(k);
        }
        assert!(xa.is_empty());
        assert_eq!(xa.last_occupied(), None);
        assert_eq!(live(), 0);
    }

    #[test]
    fn store_load_erase() {
        let mut xa = XArray::new();
        assert!(xa.is_empty());
        assert_eq!(xa.load(5), 0);
        let idxs = [0, 1, 63, 64, 511, 512, 1 << 20, 1 << 40, u64::MAX];
        for idx in idxs {
            assert_eq!(put(&mut xa, idx, idx | (1 << 63) | 1), Some(0));
        }
        let g = crate::sync::rcu::read_lock();
        for idx in idxs {
            let want = idx | (1 << 63) | 1;
            assert_eq!(xa.load(idx), want);
            assert_eq!(xa.load_rcu(idx, &g), want);
        }
        drop(g);
        assert_eq!(put(&mut xa, 1, 99), Some(1 | (1 << 63)));
        assert_eq!(xa.load(2), 0);
        assert_eq!(xa.erase(512), 512 | (1 << 63) | 1);
        assert_eq!(xa.erase(512), 0);
        let mut seen = Vec::new();
        xa.destroy(&mut |e| seen.push(e));
        assert_eq!(seen.len(), idxs.len() - 1);
        assert!(xa.is_empty());
        assert_eq!(live(), 0);
    }

    #[test]
    fn lone_index_zero_needs_no_node() {
        let mut xa = XArray::new();
        assert_eq!(xa.store(0, 7, None), Some(0));
        assert_eq!(xa.load(0), 7);
        xa.set_mark(0, MARK_DIRTY);
        assert!(xa.get_mark(0, MARK_DIRTY));
        // Growing keeps index 0 and its mark.
        put(&mut xa, 100, 9);
        assert_eq!(xa.load(0), 7);
        assert!(xa.get_mark(0, MARK_DIRTY));
        assert!(!xa.get_mark(100, MARK_DIRTY));
        // Erasing the rest shrinks back to no node.
        xa.erase(100);
        assert_eq!(xa.height(), 0);
        assert!(xa.get_mark(0, MARK_DIRTY));
        assert_eq!(xa.erase(0), 7);
        assert!(xa.is_empty());
        assert_eq!(live(), 0);
    }

    #[test]
    fn failed_node_allocation_changes_nothing() {
        let mut xa = XArray::new();
        assert_eq!(xa.store(3, 1, None), None);
        assert!(xa.is_empty());
        put(&mut xa, 3, 1);
        assert_eq!(xa.store(1 << 30, 5, None), None);
        assert_eq!(xa.load(3), 1);
        assert_eq!(xa.height(), 1);
        // A preload a node short also changes nothing (and keeps its unused
        // node intact until dropped).
        let mut few = Preload::empty();
        assert!(few.reserve(1));
        let before = live();
        assert_eq!(xa.store(1 << 30, 5, Some(&mut few)), None);
        assert_eq!(live(), before);
        drop(few);
        assert_eq!(live(), before - 1);
        assert_eq!(xa.height(), 1);
        xa.destroy(&mut |_| {});
        assert_eq!(live(), 0);
    }

    #[test]
    fn marks_propagate_and_find() {
        let mut xa = XArray::new();
        for idx in [10u64, 600, 1 << 18, 5 << 18] {
            put(&mut xa, idx, mk_val(idx));
        }
        assert!(!xa.marked(MARK_DIRTY));
        xa.set_mark(600, MARK_DIRTY);
        xa.set_mark(5 << 18, MARK_DIRTY);
        assert!(xa.marked(MARK_DIRTY));
        assert_eq!(
            xa.find(0, u64::MAX, Some(MARK_DIRTY)),
            Some((600, mk_val(600)))
        );
        assert_eq!(
            xa.find(601, u64::MAX, Some(MARK_DIRTY)),
            Some((5 << 18, mk_val(5 << 18)))
        );
        assert_eq!(xa.find(601, (5 << 18) - 1, Some(MARK_DIRTY)), None);
        assert_eq!(xa.find(11, u64::MAX, None), Some((600, mk_val(600))));
        xa.clear_mark(600, MARK_DIRTY);
        xa.erase(5 << 18);
        assert!(!xa.marked(MARK_DIRTY));
        xa.destroy(&mut |_| {});
        assert_eq!(live(), 0);
    }

    #[test]
    fn for_each_and_erase_range() {
        let mut xa = XArray::new();
        for idx in [10u64, 600, 1 << 18, 5 << 18] {
            put(&mut xa, idx, mk_val(idx));
        }
        let mut seen = Vec::new();
        xa.for_each(11, 5 << 18, &mut |i, _| seen.push(i));
        assert_eq!(seen, [600, 1 << 18, 5 << 18]);
        seen.clear();
        xa.erase_range(11, (5 << 18) - 1, &mut |i, _| seen.push(i));
        assert_eq!(seen, [600, 1 << 18]);
        assert_eq!(xa.load(10), mk_val(10));
        assert_eq!(xa.load(600), 0);
        xa.erase(10);
        xa.erase(5 << 18);
        assert!(xa.is_empty());
        assert_eq!(live(), 0);
    }

    #[test]
    fn preload_covers_any_store_and_max_retire() {
        let mut xa = XArray::new();
        let mut p = Preload::new().unwrap();
        assert_eq!(xa.store(u64::MAX, 1, Some(&mut p)), Some(0));
        drop(p);
        let (old, retired) = xa.erase_retire(u64::MAX);
        assert_eq!(old, 1);
        retired.defer_rcu();
        assert!(xa.is_empty());
        assert_eq!(live(), 0);

        // Worst case: lone entry at 0, then store u64::MAX (uses all 21 nodes),
        // then erase u64::MAX (retires all 21 nodes back to height 0).
        assert_eq!(xa.store(0, 7, None), Some(0));
        let mut p = Preload::new().unwrap();
        assert_eq!(xa.store(u64::MAX, 1, Some(&mut p)), Some(0));
        assert!(p.take().is_none());
        drop(p);
        assert_eq!((xa.load(0), xa.load(u64::MAX)), (7, 1));
        assert_eq!(xa.last_occupied(), Some(u64::MAX));
        let (old, retired) = xa.erase_retire(u64::MAX);
        assert_eq!(old, 1);
        assert_eq!(xa.height(), 0);
        retired.defer_rcu();
        assert_eq!(xa.load(0), 7);
        assert_eq!(xa.last_occupied(), Some(0));
        assert_eq!(xa.erase(0), 7);
        assert!(xa.is_empty());
        assert_eq!(live(), 0);
    }

    /// `XA_FLAGS_TRACK_FREE`: `find_free` finds empty slots and still-free
    /// occupied slots in O(height), across grow/shrink, full subtrees, and
    /// range bounds.
    #[test]
    fn track_free_find_free_across_levels() {
        let mut xa = XArray::new_alloc();
        assert_eq!(xa.find_free(0, 10), Some(0));
        assert_eq!(xa.find_free(5, 10), Some(5));
        assert_eq!(xa.find_free(11, 10), None);

        // Store at 0 without clearing MARK_FREE (IDA non-full chunk): 0 stays free.
        assert_eq!(xa.store(0, mk_val(1), None), Some(0));
        assert_eq!(xa.find_free(0, 0), Some(0));
        assert_eq!(xa.find_free(1, 10), Some(1));

        // Clear MARK_FREE on 0 (full / IDR occupied): 0 is no longer free.
        xa.clear_mark(0, MARK_FREE);
        assert_eq!(xa.find_free(0, 0), None);
        assert_eq!(xa.find_free(0, 1), Some(1));

        // Fill slots 0..130 (spanning 3 leaf nodes across height 2).
        for i in 1..130u64 {
            assert_eq!(xa.find_free(0, 200), Some(i));
            put(&mut xa, i, mk_val(i + 1)).unwrap();
            xa.clear_mark(i, MARK_FREE);
        }
        assert_eq!(xa.find_free(0, 129), None);
        assert_eq!(xa.find_free(0, 130), Some(130));
        assert_eq!(xa.find_free(64, 129), None);
        assert_eq!(xa.find_free(64, 200), Some(130));

        // Mark slot 70 free (IDA chunk becomes non-full) and erase slot 3.
        xa.set_mark(70, MARK_FREE);
        assert_eq!(xa.find_free(0, 200), Some(70));
        assert_eq!(xa.find_free(71, 200), Some(130));
        assert_eq!(xa.erase(3), mk_val(4));
        assert_eq!(xa.find_free(0, 200), Some(3));
        assert_eq!(xa.find_free(4, 200), Some(70));

        // Erase 1..130 -> shrinks back to height 0 preserving slot 0's !MARK_FREE.
        for i in 1..130u64 {
            xa.erase(i);
        }
        assert_eq!(xa.height(), 0);
        assert_eq!(xa.find_free(0, 0), None);
        assert_eq!(xa.find_free(0, 1), Some(1));

        // Erase 0 -> empty tree, slot 0 free again.
        assert_eq!(xa.erase(0), mk_val(1));
        assert_eq!(xa.find_free(0, 0), Some(0));
        assert!(xa.is_empty());
        assert_eq!(live(), 0);
    }

    /// `find_free` at `u64::MAX` and across the top level (`shift == 60`).
    #[test]
    fn track_free_near_u64_max() {
        let mut xa = XArray::new_alloc();
        put(&mut xa, u64::MAX, mk_val(1)).unwrap();
        xa.clear_mark(u64::MAX, MARK_FREE);
        assert_eq!(xa.find_free(u64::MAX, u64::MAX), None);
        assert_eq!(xa.find_free(u64::MAX - 1, u64::MAX), Some(u64::MAX - 1));
        assert_eq!(xa.find_free(0, u64::MAX), Some(0));
        assert_eq!(xa.erase(u64::MAX), mk_val(1));
        assert_eq!(xa.find_free(u64::MAX, u64::MAX), Some(u64::MAX));
        assert!(xa.is_empty());
        assert_eq!(live(), 0);
    }
}
