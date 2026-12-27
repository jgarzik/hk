//! RCU-protected hash chains (Linux include/linux/rculist.h, the
//! hlist_*_rcu half: hlist_add_head_rcu, hlist_del_init_rcu,
//! hlist_for_each_entry_rcu)
//!
//! An [`RcuHList`] is one hash chain: a head pointer to the first
//! [`HNode`], each node with `next` and `pprev` (the address of the
//! pointer that points at it: the head's `first` or the previous node's
//! `next`), so unlinking needs no walk. The chain owns a strong
//! reference to each entry (Linux sk_add_node_rcu's sock_hold).
//! Readers walk it under an [`RcuReadGuard`] with no lock (Acquire loads
//! of `next`, Linux rcu_dereference). A chain has no lock of its own:
//! its writers prove they hold the lock that owns it by borrowing that
//! lock's unique data (`sync::UniqueOwner`), as Linux leaves chain
//! writes to the table's lock (ping_table.lock, tbl->lock,
//! fnhe_lock), so a table of chains costs one pointer each.
//!
//! Removal is Linux hlist_del_init_rcu: the node keeps `next` for a
//! reader standing on it and is free for a new insert at once (`pprev`
//! null), so an entry can leave its chain and join another at once
//! (disconnect, then bind again; a hash table growing). A reader
//! standing on it may then follow it into its new chain: lookups
//! recheck their key on every entry, as Linux's do. Each node records
//! the chain it is on (the chain's id, not its address: a chain may be
//! moved, so the first node's `pprev` names the head symbolically), so a
//! removal proves membership in O(1). An insert claims the node first,
//! atomically, so two chains under different locks cannot both link it.
//! The chain's reference comes back as an [`RcuHRef`], released a grace
//! period later (Linux SOCK_RCU_FREE, kfree_rcu: the entry's memory
//! outlives every reader that may stand on it), never at once.
//!
//! # The deferred release contract (doc/UNSAFE.md)
//!
//! An entry's last reference may be the one an [`RcuHRef`] releases in
//! `rcuc/N` with preemption off: the entry's `Drop` (and every drop it
//! causes) must not sleep and allocates only with a GFP named.

use alloc::sync::Arc;
use core::marker::PhantomData;
use core::ptr::null_mut;
use core::sync::atomic::{
    AtomicPtr, AtomicUsize, Ordering::Acquire, Ordering::Relaxed, Ordering::Release,
};

use crate::sync::UniqueOwner;
use crate::sync::rcu::{HasRcuHead, HasRcuPuts, RcuReadGuard, kfree_rcu, put_rcu};
use crate::util::rculist::RcuRef;

/// The `pprev` of a chain's first node: its head's `first`, named
/// symbolically so the chain may move (never a pointer's address)
const HEAD: *mut AtomicPtr<HNode> = core::ptr::without_provenance_mut(1);

/// The `pprev` of a node one insert has claimed, before it is linked
/// (never a pointer's address)
const CLAIMED: *mut AtomicPtr<HNode> = core::ptr::without_provenance_mut(2);

/// Chain ids handed out (0: none yet)
static NEXT_CHAIN: AtomicUsize = AtomicUsize::new(1);

/// A chain link embedded in an entry (Linux struct hlist_node)
///
/// # Invariants
/// `pprev` is null exactly when the node is on no chain and no insert
/// claimed it (Linux hlist_unhashed); `CLAIMED` while one insert owns
/// it; `HEAD` when it is first on its chain; otherwise the address of
/// the previous node's `next`. `chain` is the id of the chain it is on
/// (0: none). Linked or unlinked only under the lock owning that chain.
pub struct HNode {
    next: AtomicPtr<HNode>,
    pprev: AtomicPtr<AtomicPtr<HNode>>,
    /// The chain it is on, so removal checks membership
    chain: AtomicUsize,
}

impl HNode {
    pub const fn new() -> Self {
        Self {
            next: AtomicPtr::new(null_mut()),
            pprev: AtomicPtr::new(null_mut()),
            chain: AtomicUsize::new(0),
        }
    }

    /// Claim an unhashed node for an insert: false if it is hashed or
    /// being hashed (two chains under different locks cannot both win;
    /// Acquire pairs with the Release that unhashed it)
    fn claim(&self) -> bool {
        self.pprev
            .compare_exchange(null_mut(), CLAIMED, Acquire, Relaxed)
            .is_ok()
    }

    /// On a chain now (Linux !hlist_unhashed): a hint unless the
    /// chain's lock is held
    pub fn is_hashed(&self) -> bool {
        !self.pprev.load(Relaxed).is_null()
    }
}

impl Default for HNode {
    fn default() -> Self {
        Self::new()
    }
}

/// Maps a chain's entries to their [`HNode`] and back
///
/// # Safety
/// `node`, `node_ptr`, and `item` name the same field:
/// `item(node_ptr(x)) == x`, and `node_ptr` and `item` only offset the
/// pointer they are given (no reference is formed), so each result reaches
/// what its argument reached.
pub unsafe trait HAdapter {
    type Item;
    fn node(item: &Self::Item) -> &HNode;
    /// The node of the item at `item`: what a chain stores, so the pointer
    /// [`HAdapter::item`] steps back to is the one it was given
    ///
    /// # Safety
    /// `item` points to a live `Item`.
    unsafe fn node_ptr(item: *const Self::Item) -> *const HNode;
    /// # Safety
    /// `node` is the node of a live `Item`.
    unsafe fn item(node: *const HNode) -> *const Self::Item;
}

/// `hadapter!(vis Name, Type, field)`: an [`HAdapter`] for `Type.field`
#[macro_export]
macro_rules! hadapter {
    ($vis:vis $name:ident, $t:ty, $field:ident) => {
        $vis struct $name;
        // SAFETY: offset_of! gives the field's place in the item
        unsafe impl $crate::util::rcuhlist::HAdapter for $name {
            type Item = $t;
            fn node(item: &$t) -> &$crate::util::rcuhlist::HNode {
                &item.$field
            }
            unsafe fn node_ptr(item: *const $t) -> *const $crate::util::rcuhlist::HNode {
                // SAFETY: the caller passes a live item; a place projection, no reference
                unsafe { &raw const (*item).$field }
            }
            unsafe fn item(node: *const $crate::util::rcuhlist::HNode) -> *const $t {
                // SAFETY: the caller passes a node inside a live item
                unsafe { node.cast::<u8>().sub(core::mem::offset_of!($t, $field)).cast::<$t>() }
            }
        }
    };
}

/// Marks a chain as belonging to `O`'s lock, without owning an `O`
type Owned<O> = fn(&O);

/// One RCU hash chain of `Arc<A::Item>` (Linux hlist_head with the _rcu
/// operations) whose writers hold the lock that owns `O`, passing its
/// one value, borrowed mutably, as proof
///
/// # Invariants
/// From `first` through `next` are the nodes of the live items on the
/// chain, each inserted with `Arc::into_raw` (the chain's reference),
/// with `pprev` `HEAD` for the first and the previous node's `next`
/// otherwise, and `chain` this chain's `id` (nonzero once any node was
/// linked, unique). Nodes change only under a mutable borrow of the one
/// `O`. A node taken off keeps its item allocated until a grace period
/// after that (`RcuHRef`).
pub struct RcuHList<A: HAdapter, O: UniqueOwner> {
    first: AtomicPtr<HNode>,
    /// Given at the first insert (0: none yet)
    id: AtomicUsize,
    _owns: PhantomData<(Arc<A::Item>, Owned<O>)>,
}

// SAFETY: it holds `Arc<Item>`s and hands out `&Item` to any thread
unsafe impl<A: HAdapter, O: UniqueOwner> Send for RcuHList<A, O> where A::Item: Send + Sync {}
// SAFETY: as above; writers serialize on `O`'s lock, readers only load
unsafe impl<A: HAdapter, O: UniqueOwner> Sync for RcuHList<A, O> where A::Item: Send + Sync {}

impl<A: HAdapter, O: UniqueOwner> Default for RcuHList<A, O> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: HAdapter, O: UniqueOwner> RcuHList<A, O> {
    pub const fn new() -> Self {
        Self {
            first: AtomicPtr::new(null_mut()),
            id: AtomicUsize::new(0),
            _owns: PhantomData,
        }
    }

    /// This chain's id, given now if it has none (`O`'s lock held)
    fn id(&self, _o: &O) -> usize {
        let id = self.id.load(Relaxed);
        if id != 0 {
            return id;
        }
        let id = NEXT_CHAIN.fetch_add(1, Relaxed);
        self.id.store(id, Relaxed);
        id
    }

    /// # Safety
    /// `item` points to a live `A::Item`.
    unsafe fn np(item: *const A::Item) -> *mut HNode {
        // SAFETY: caller guarantees `item` points to a live `A::Item`
        unsafe { A::node_ptr(item) }.cast_mut()
    }

    /// The entries, first to last, valid while `g` is held (Linux
    /// hlist_for_each_entry_rcu): one added meanwhile may or may not be
    /// seen, one removed may still be, or lead into another chain
    pub fn iter<'a>(&'a self, _g: &'a RcuReadGuard) -> RcuHIter<'a, A> {
        RcuHIter {
            cur: self.first.load(Acquire),
            _l: PhantomData,
        }
    }

    /// The entries as [`RcuRef`]s, valid while `g` is held
    pub fn iter_ref<'a>(&'a self, g: &'a RcuReadGuard) -> RcuHRefIter<'a, A> {
        RcuHRefIter(self.iter(g))
    }

    /// The entries as their writer sees them, its lock held (`_o`):
    /// none can leave meanwhile (Linux sk_for_each under the table
    /// lock)
    pub fn iter_locked<'a>(&'a self, _o: &'a O) -> RcuHRefIter<'a, A> {
        RcuHRefIter(RcuHIter {
            cur: self.first.load(Relaxed),
            _l: PhantomData,
        })
    }

    /// Link `item` first (Linux hlist_add_head_rcu); panics if it is on
    /// a chain, or being linked into one
    pub fn add_head(&self, item: Arc<A::Item>, o: &mut O) {
        assert!(A::node(&item).claim(), "RcuHList: item already hashed");
        // INVARIANT: claimed above; linked first holding the into_raw reference
        let raw = Arc::into_raw(item);
        // SAFETY: `raw` came from `Arc::into_raw` and its node was just claimed
        unsafe { self.link_claimed(raw, o) };
    }

    /// Link `item`'s already-claimed node first. The caller says what keeps
    /// the item allocated and must pass a pointer with the provenance `unlink`
    /// should return.
    ///
    /// # Safety
    /// `item` points to a live `A::Item` whose node was just claimed for this
    /// insert and remains allocated while linked and for a grace period after.
    unsafe fn link_claimed(&self, item: *const A::Item, o: &mut O) {
        let id = self.id(o);
        let first = self.first.load(Relaxed);
        // SAFETY: `item` is live (caller); place projection preserves provenance
        let np = unsafe { Self::np(item) };
        // SAFETY: `np` was just claimed for this insert and belongs exclusively
        // to this writer under `O`'s lock
        unsafe {
            // A reader standing on `np` (it was on a chain) sees `first`
            // initialized
            (*np).next.store(first, Release);
            // INVARIANT: claimed above; first once published
            (*np).pprev.store(HEAD, Relaxed);
            (*np).chain.store(id, Relaxed);
            // Published after its fields (rcu_assign_pointer)
            self.first.store(np, Release);
            // SAFETY: `first` is a node of this chain (type invariant), its
            // fields changed only under `O`'s lock (`_o`)
            if let Some(f) = first.as_ref() {
                f.pprev.store((&raw const (*np).next).cast_mut(), Relaxed);
            }
        }
    }

    /// Unlink `item` (Linux hlist_del_init_rcu): its node is free for a
    /// new insert at once and keeps `next` for readers on it; the
    /// chain's reference comes back, to release after a grace period.
    /// None if it is not on this chain.
    #[must_use]
    pub fn del_init(&self, item: &A::Item, o: &mut O) -> Option<RcuHRef<A>> {
        let raw = self.unlink(item, o)?;
        // SAFETY: `raw` was stepped back from the chain's stored `np`, which
        // came from `Arc::into_raw` in `add_head`
        let arc = unsafe { Arc::from_raw(raw) };
        Some(RcuHRef(Some(arc), PhantomData))
    }

    /// Unlink `item`'s node, keeping `next` for readers on it; returns the
    /// stored item pointer (with the provenance passed to `link_claimed`), or
    /// `None` if it is not on this chain
    fn unlink(&self, item: &A::Item, _o: &mut O) -> Option<*const A::Item> {
        let n = A::node(item);
        let id = self.id.load(Relaxed);
        // `chain` is set and cleared under the lock of the chain it
        // names: held for this one, so it cannot become `id` meanwhile
        if id == 0 || n.chain.load(Relaxed) != id {
            return None;
        }
        let next = n.next.load(Relaxed);
        let pprev = n.pprev.load(Relaxed);
        // Recover the stored `*mut HNode` before overwriting `first`/`*pprev`
        // so the returned item pointer keeps the original `Arc::into_raw`
        // provenance.
        let cur = if pprev == HEAD {
            let cur = self.first.load(Relaxed);
            self.first.store(next, Release);
            cur
        } else {
            // SAFETY: on this chain (its id says so, under `O`'s lock)
            // and not first: `pprev` is a live node's `next`
            unsafe {
                let cur = (*pprev).load(Relaxed);
                (*pprev).store(next, Release);
                cur
            }
        };
        // SAFETY: `next` is a live node of this chain or null
        if let Some(nx) = unsafe { next.as_ref() } {
            nx.pprev.store(pprev, Relaxed);
        }
        // INVARIANT: off the chain, `next` kept for readers on it;
        // Release pairs with the next insert's claim
        n.chain.store(0, Relaxed);
        n.pprev.store(null_mut(), Release);
        // SAFETY: `cur` is the stored node of `item` on this chain
        Some(unsafe { A::item(cur) })
    }

    /// Unlink the first entry `f` accepts (a walk, then
    /// [`del_init`](Self::del_init))
    #[must_use]
    pub fn remove_first(
        &self,
        mut f: impl FnMut(&A::Item) -> bool,
        o: &mut O,
    ) -> Option<RcuHRef<A>> {
        let p = self
            .iter_locked(o)
            .find(|e| f(e))
            .map(|e| core::ptr::from_ref(e.item()))?;
        // SAFETY: an entry of this chain, which holds a reference to it
        // while `O`'s lock is held (no writer can run meanwhile)
        self.del_init(unsafe { &*p }, o)
    }

    /// Move every entry, with its reference, to the head of the chain
    /// `to` picks for it, with no grace period in between (Linux
    /// neigh_hash_grow: hlist_del_rcu, then hlist_add_head_rcu of the
    /// same node into the new table). A reader standing on a moved
    /// entry walks on into its new chain: it may miss entries, but
    /// every node it reaches is live. Panics if `to` picks this chain.
    pub fn move_all<'b>(&self, mut to: impl FnMut(&A::Item) -> &'b Self, o: &mut O)
    where
        Self: 'b,
    {
        loop {
            let cur = self.first.load(Relaxed);
            if cur.is_null() {
                return;
            }
            // SAFETY: the first node of this chain, live (invariant;
            // `O`'s lock held), its reference moved below
            let item = unsafe { &*A::item(cur) };
            let dst = to(item);
            assert!(!core::ptr::eq(dst, self), "RcuHList: moved to itself");
            // The chain's reference moves with the node
            let a = self
                .del_init(item, o)
                .expect("RcuHList: first not on chain");
            dst.add_head(a.into_arc(), o);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.first.load(Relaxed).is_null()
    }
}

impl<A: HAdapter, O: UniqueOwner> Drop for RcuHList<A, O> {
    fn drop(&mut self) {
        let mut cur = *self.first.get_mut();
        // SAFETY: no reader or writer borrows the chain (`&mut`): its
        // nodes are live entries holding the chain's references
        while let Some(n) = unsafe { cur.as_ref() } {
            let next = n.next.load(Relaxed);
            n.chain.store(0, Relaxed);
            n.pprev.store(null_mut(), Release);
            // SAFETY: the chain's into_raw reference, taken back once
            drop(unsafe { Arc::from_raw(A::item(cur)) });
            cur = next;
        }
    }
}

/// An RCU hash chain that owns nothing (Linux pid->tasks[type]: bare
/// hlist nodes of tasks, which outlive their links by their own rule):
/// [`RcuHList`]'s links without its references
///
/// # Invariants
/// As [`RcuHList`]'s, but an entry holds no chain reference: each was
/// linked under [`add_head`](Self::add_head)'s contract, so it stays
/// allocated while linked and for a grace period after it is unlinked.
pub struct RcuHListBare<A: HAdapter, O: UniqueOwner> {
    /// Never dropped as an `RcuHList` (it holds no references)
    c: core::mem::ManuallyDrop<RcuHList<A, O>>,
}

impl<A: HAdapter, O: UniqueOwner> RcuHListBare<A, O> {
    pub const fn new() -> Self {
        Self {
            c: core::mem::ManuallyDrop::new(RcuHList::new()),
        }
    }

    /// The entries, valid while `g` is held (Linux
    /// hlist_for_each_entry_rcu); as [`RcuHList::iter`]
    pub fn iter<'a>(&'a self, g: &'a RcuReadGuard) -> RcuHIter<'a, A> {
        self.c.iter(g)
    }

    /// The entries as their writer sees them, its lock held
    pub fn iter_locked<'a>(&'a self, _o: &'a O) -> RcuHIter<'a, A> {
        RcuHIter {
            cur: self.c.first.load(Relaxed),
            _l: PhantomData,
        }
    }

    /// Link `item` first (Linux hlist_add_head_rcu), no reference
    /// taken; panics if it is on a chain or being linked into one
    ///
    /// # Safety
    /// `item` stays allocated while it is on this chain and for a grace
    /// period after it leaves it ([`del_init`](Self::del_init) before
    /// its memory can be freed, and that free deferred a grace period:
    /// a task, unlinked under TASKLIST at release and freed a grace
    /// period after it leaves the task list, as `RcuPtr`'s targets).
    pub unsafe fn add_head(&self, item: &A::Item, o: &mut O) {
        assert!(A::node(item).claim(), "RcuHList: item already hashed");
        // INVARIANT: the caller keeps it allocated as required; `RcuHListBare`
        // never passes the pointer back to `Arc::from_raw`.
        // SAFETY: `item` is live and its node was just claimed
        unsafe { self.c.link_claimed(core::ptr::from_ref(item), o) };
    }

    /// Unlink `item` (Linux hlist_del_init_rcu): readers on it go on;
    /// false if it is not on this chain
    pub fn del_init(&self, item: &A::Item, o: &mut O) -> bool {
        self.c.unlink(item, o).is_some()
    }

    pub fn is_empty(&self) -> bool {
        self.c.is_empty()
    }
}

impl<A: HAdapter, O: UniqueOwner> Default for RcuHListBare<A, O> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: HAdapter, O: UniqueOwner> Drop for RcuHListBare<A, O> {
    /// Entries left on it are unlinked, nothing released (the chain
    /// owns none)
    fn drop(&mut self) {
        let mut cur = *self.c.first.get_mut();
        // SAFETY: no reader or writer borrows the chain (`&mut`); its
        // nodes are of entries still allocated (type invariant)
        while let Some(n) = unsafe { cur.as_ref() } {
            let next = n.next.load(Relaxed);
            n.chain.store(0, Relaxed);
            n.pprev.store(null_mut(), Release);
            cur = next;
        }
    }
}

/// Iterator over an [`RcuHList`] under a read guard (or its writers'
/// lock)
pub struct RcuHIter<'a, A: HAdapter> {
    cur: *mut HNode,
    _l: PhantomData<&'a A::Item>,
}

impl<A: HAdapter> RcuHIter<'_, A> {
    /// Advance and return the raw item pointer stepped directly from the
    /// chain's stored `HNode` without forming `&A::Item`.
    fn next_ptr(&mut self) -> Option<*const A::Item> {
        // SAFETY: a node reached from a chain under the guard: its item
        // stays allocated until a grace period after it left any chain
        let n = unsafe { self.cur.as_ref() }?;
        // SAFETY: as above
        let ptr = unsafe { A::item(self.cur) };
        self.cur = n.next.load(Acquire);
        Some(ptr)
    }
}

impl<'a, A: HAdapter> Iterator for RcuHIter<'a, A> {
    type Item = &'a A::Item;
    fn next(&mut self) -> Option<&'a A::Item> {
        // SAFETY: item stays allocated for `'a` (guard or writers' lock)
        self.next_ptr().map(|p| unsafe { &*p })
    }
}

/// An [`RcuHIter`] handing out [`RcuRef`]s
pub struct RcuHRefIter<'a, A: HAdapter>(RcuHIter<'a, A>);

impl<'a, A: HAdapter> Iterator for RcuHRefIter<'a, A> {
    type Item = RcuRef<'a, A::Item>;
    fn next(&mut self) -> Option<Self::Item> {
        // SAFETY: an entry of a chain reached under its guard (or its
        // writers' lock), stepped directly from the stored `Arc::into_raw` node
        self.0.next_ptr().map(|p| unsafe { RcuRef::new(p) })
    }
}

/// A chain's reference to an entry it no longer holds: released after
/// a grace period, as readers may still stand on the entry (Linux
/// SOCK_RCU_FREE). Dropping it waits for the grace period
/// (synchronize_rcu: thread context only); `defer` and `defer_put` do
/// not wait.
#[must_use]
pub struct RcuHRef<A: HAdapter>(Option<Arc<A::Item>>, PhantomData<A>);

impl<A: HAdapter> RcuHRef<A> {
    /// The entry
    pub fn item(&self) -> &A::Item {
        self.0.as_deref().expect("RcuHRef: taken")
    }

    /// The reference, for a chain it moves to with no grace period
    /// (readers on it walk on into that chain)
    fn into_arc(mut self) -> Arc<A::Item> {
        self.0.take().expect("RcuHRef: taken")
    }
}

impl<A: HAdapter> RcuHRef<A>
where
    A::Item: HasRcuHead + Send + Sync + 'static,
{
    /// Release the reference after a grace period without waiting
    /// (Linux kfree_rcu): any context. Its drop runs in `rcuc/N` (the
    /// module's contract). For an entry that leaves a chain once; one
    /// that may leave again before its first release ran uses
    /// [`defer_put`](Self::defer_put).
    pub fn defer(mut self) {
        if let Some(a) = self.0.take() {
            kfree_rcu(a);
        }
    }
}

impl<A: HAdapter> RcuHRef<A>
where
    A::Item: HasRcuPuts + Send + Sync + 'static,
{
    /// As [`defer`](Self::defer), for an entry that may leave chains
    /// again within one grace period (a socket unhashed, rehashed and
    /// unhashed: Linux SOCK_RCU_FREE's __sk_destruct): `put_rcu` counts
    /// each release.
    pub fn defer_put(mut self) {
        if let Some(a) = self.0.take() {
            put_rcu(a);
        }
    }
}

impl<A: HAdapter> Drop for RcuHRef<A> {
    fn drop(&mut self) {
        if let Some(a) = self.0.take() {
            crate::sync::rcu::synchronize();
            drop(a);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::rcu::{RcuPuts, read_lock};
    use alloc::vec::Vec;

    struct Item {
        v: u32,
        node: HNode,
        puts: RcuPuts,
    }

    crate::hadapter!(ItemNode, Item, node);
    crate::rcu_puts!(Item, puts);

    /// The test's lock data
    struct Own;
    // SAFETY: each test makes one, used only by itself
    unsafe impl UniqueOwner for Own {}

    type Chain = RcuHList<ItemNode, Own>;

    fn item(v: u32) -> Arc<Item> {
        crate::util::kalloc::arc_nofail(Item {
            v,
            node: HNode::new(),
            puts: RcuPuts::new(),
        })
    }

    fn values(l: &Chain) -> Vec<u32> {
        let g = read_lock();
        l.iter(&g).map(|i| i.v).collect()
    }

    /// Head insertion order; removal from the front, middle and end
    #[test]
    fn add_head_and_del() {
        let mut o = Own;
        let l = Chain::new();
        let it: Vec<_> = (1..=4).map(item).collect();
        for i in &it {
            l.add_head(i.clone(), &mut o);
        }
        assert_eq!(values(&l), [4, 3, 2, 1]);
        drop(l.del_init(&it[2], &mut o));
        assert_eq!(values(&l), [4, 2, 1]);
        drop(l.del_init(&it[3], &mut o));
        drop(l.del_init(&it[0], &mut o));
        assert_eq!(values(&l), [2]);
        assert!(!it[0].node.is_hashed());
        assert_eq!(Arc::strong_count(&it[0]), 1);
        drop(l.remove_first(|i| i.v == 2, &mut o));
        assert!(l.is_empty());
    }

    /// A node can join another chain at once (hlist_del_init_rcu), and
    /// a removal from a chain it is not on does nothing
    #[test]
    fn readd_and_membership() {
        let mut o = Own;
        let a = Chain::new();
        let b = Chain::new();
        let x = item(7);
        a.add_head(x.clone(), &mut o);
        assert!(b.del_init(&x, &mut o).is_none());
        let gone = a.del_init(&x, &mut o).unwrap();
        b.add_head(x.clone(), &mut o);
        assert_eq!(values(&b), [7]);
        assert!(a.is_empty());
        // Both references held: the chain's and the one leaving
        assert_eq!(Arc::strong_count(&x), 3);
        drop(gone);
        assert_eq!(Arc::strong_count(&x), 2);
        drop(b);
        assert_eq!(Arc::strong_count(&x), 1);
        assert!(!x.node.is_hashed());
    }

    /// A reader on a removed entry walks on; a reference taken under the
    /// guard outlives the chain's
    #[test]
    fn reader_walks_past_removed() {
        let mut o = Own;
        let l = Chain::new();
        let it: Vec<_> = (1..=3).map(item).collect();
        for i in &it {
            l.add_head(i.clone(), &mut o);
        }
        let g = read_lock();
        let mut r = l.iter_ref(&g);
        let held = r.next().unwrap().get();
        let gone = l.del_init(&it[2], &mut o).unwrap();
        let gone2 = l.del_init(&it[1], &mut o).unwrap();
        assert_eq!(r.map(|i| i.v).collect::<Vec<_>>(), [2, 1]);
        drop(g);
        drop((gone, gone2));
        assert_eq!(held.v, 3);
        assert_eq!(values(&l), [1]);
    }

    /// Every entry moves, references and all, to the chain picked
    #[test]
    fn move_all_moves() {
        let mut o = Own;
        let (a, odd, even) = (Chain::new(), Chain::new(), Chain::new());
        let it: Vec<_> = (1..=4).map(item).collect();
        for i in &it {
            a.add_head(i.clone(), &mut o);
        }
        a.move_all(|i| if i.v % 2 == 1 { &odd } else { &even }, &mut o);
        assert!(a.is_empty());
        assert_eq!(values(&odd), [1, 3]);
        assert_eq!(values(&even), [2, 4]);
        assert!(it.iter().all(|i| Arc::strong_count(i) == 2));
        assert!(odd.del_init(&it[1], &mut o).is_none());
    }

    /// A rehash moves entries between chains at once; a reader standing
    /// on one walks on into its new chain
    #[test]
    fn move_all_reader() {
        let mut o = Own;
        let old = Chain::new();
        let new = [Chain::new(), Chain::new()];
        for v in 1..=4 {
            old.add_head(item(v), &mut o);
        }
        new[1].add_head(item(9), &mut o);
        let g = read_lock();
        let mut it = old.iter(&g);
        assert_eq!(it.next().map(|i| i.v), Some(4));
        old.move_all(|i| &new[(i.v % 2) as usize], &mut o);
        // The reader had read 4 and stood at 3, which moved to the odd
        // chain: it walks on there
        assert_eq!(it.map(|i| i.v).collect::<Vec<_>>(), [3, 9]);
        drop(g);
        assert_eq!(values(&new[0]), [2, 4]);
        assert_eq!(values(&new[1]), [1, 3, 9]);
    }

    /// A chain holding entries may move (its first node names the head
    /// symbolically): removal and insertion still work on it
    #[test]
    fn chain_moves() {
        let mut o = Own;
        let (x, y) = (item(1), item(2));
        let a = Chain::new();
        a.add_head(x.clone(), &mut o);
        let b = a;
        b.add_head(y.clone(), &mut o);
        assert_eq!(values(&b), [2, 1]);
        drop(b.del_init(&x, &mut o).expect("x on the moved chain"));
        drop(b.del_init(&y, &mut o).expect("y on the moved chain"));
        assert!(b.is_empty());
        assert_eq!(Arc::strong_count(&x), 1);
    }

    /// An entry on one chain cannot be linked into another
    #[test]
    #[should_panic(expected = "already hashed")]
    fn second_chain_panics() {
        let mut o = Own;
        let (a, b) = (Chain::new(), Chain::new());
        let x = item(1);
        a.add_head(x.clone(), &mut o);
        b.add_head(x, &mut o);
    }

    /// The writer walk sees every entry
    #[test]
    fn writer_walk() {
        let mut o = Own;
        let l = Chain::new();
        for v in 1..=3 {
            l.add_head(item(v), &mut o);
        }
        let seen: Vec<_> = l.iter_locked(&o).map(|i| i.v).collect();
        assert_eq!(seen, [3, 2, 1]);
    }

    #[test]
    #[should_panic(expected = "already hashed")]
    fn double_add_panics() {
        let mut o = Own;
        let l = Chain::new();
        let x = item(1);
        l.add_head(x.clone(), &mut o);
        l.add_head(x, &mut o);
    }
}
