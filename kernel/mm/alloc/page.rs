//! struct page: the descriptor of every physical page frame
//!
//! Every pfn of a RAM section has a 64-byte [`Page`] at `VMEMMAP_START +
//! pfn * 64` (Linux SPARSEMEM_VMEMMAP): the array is virtually contiguous
//! and backed only for the 128MB sections that hold RAM, with frames
//! memblock gives at boot (never the heap). A page records its flags
//! (anonymous, buddy, compound head/tail, slab, ...), its reference and
//! map counts, its mapping (anon_vma or slab cache) and list links used
//! by whoever owns it (buddy free lists, per-CPU lists, slab lists).
//!
//! Pages not handed to the page allocator (reserved by memblock, holes
//! inside a section) carry [`PageFlags::RESERVED`] and are never freed.
//!
//! Overloaded / union-like fields on [`Page`] are private to this module
//! and accessed through owner-typed views ([`BuddyPage`], [`SlabPage`],
//! [`LruPage`], [`PgtablePage`]) or page-cache / [`Folio`](super::folio::Folio) accessors so
//! callers cannot accidentally touch buddy/slab metadata on a page-cache
//! folio or vice versa.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

use super::sparse::phys_to_page;
use crate::mm::addr::PhysAddr;
use crate::mm::vma::anon_vma::AnonVma;
use crate::sync::qspinlock::QSpinLock;
use crate::sync::rcu::RcuHead;

// Page flags (typed bitflags stored atomically for lock-free access)

bitflags::bitflags! {
    /// Descriptor flags for a physical page frame (stored atomically in [`Page`]).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PageFlags: u32 {
        /// Page is locked (I/O in progress; Linux `PG_locked`)
        const LOCKED = 1 << 0;
        /// Page has been modified (Linux `PG_dirty`)
        const DIRTY = 1 << 1;
        /// Page is on an LRU list (Linux `PG_lru`)
        const LRU = 1 << 2;
        /// Page is on an active LRU list (recently accessed; Linux `PG_active`)
        const ACTIVE = 1 << 3;
        /// Page is anonymous (not file-backed)
        const ANON = 1 << 4;
        /// Page is in swap cache (Linux `PG_swapcache`)
        const SWAPCACHE = 1 << 5;
        /// Page cannot be evicted (mlocked; Linux `PG_unevictable`)
        const UNEVICTABLE = 1 << 6;
        /// Page is being written back (Linux `PG_writeback`)
        const WRITEBACK = 1 << 7;
        /// Never handed to the page allocator (boot memory, holes; Linux `PG_reserved`)
        const RESERVED = 1 << 8;
        /// Head of a free block on a buddy free list (`order` is its order)
        const BUDDY = 1 << 9;
        /// First page of a compound page (`order` is its order; Linux `PG_head`)
        const HEAD = 1 << 10;
        /// Other page of a compound page (`private` is the head's pfn)
        const TAIL = 1 << 11;
        /// Page (head) of a slab (Linux `PG_slab`)
        const SLAB = 1 << 12;
        /// A page-cache page's data is valid (Linux `PG_uptodate`)
        const UPTODATE = 1 << 13;
        /// A page of a private mapping that one PTE maps and no one shares
        /// copy-on-write (Linux `PG_anon_exclusive`): a write fault or mprotect
        /// may make it writable in place whatever its count (pins). Set when the
        /// mapping gets the page as its own (a fresh fault page, a copy-on-write
        /// copy or reuse, an exclusive swap-in, a pin of a writable entry);
        /// cleared when fork shares it and when reclaim unmaps it; the free
        /// resets it.
        const ANON_EXCL = 1 << 14;
        /// A page-cache page's `private` holds data of its filesystem (Linux
        /// `PG_private`: buffer heads), which holds a page reference
        /// (`filemap::folio_attach_private`)
        const PRIVATE = 1 << 15;
        /// Page was recently accessed (Linux `PG_referenced`, second-chance LRU aging)
        const REFERENCED = 1 << 16;
        /// Page is backed by swap (anonymous or tmpfs/shmem; Linux `PG_swapbacked`).
        /// Places the page on the anonymous LRU (`InactiveAnon`/`ActiveAnon`) even
        /// when its `mapping` points to a shmem `AddressSpace` rather than `AnonVma`.
        const SWAPBACKED = 1 << 17;
        /// Internal LRU-membership tag: set/cleared ONLY under `LRUVEC.lock` by
        /// `Lruvec::add`/`del` so `del` always unlinks from the exact list `add`
        /// linked the page onto, regardless of any subsequent flag changes.
        const LRU_ANON = 1 << 18;
    }
}

// struct page

/// Descriptor of one physical page frame (Linux struct page, 64 bytes).
///
/// All fields are private and accessed through typed flag/metadata methods or
/// owner-specific views ([`BuddyPage`], [`SlabPage`], [`LruPage`],
/// [`PgtablePage`], [`Folio`](super::folio::Folio)).
#[repr(C, align(64))]
pub struct Page {
    /// Page flags (atomic for lock-free flag checks)
    flags: AtomicU32,
    /// Buddy block or compound page order (`0..=MAX_ORDER`)
    order: AtomicU16,
    /// Owning memcg charge tag: bits 0..14 = memcg slot id (0 = uncharged),
    /// bits 14..16 = ChargeKind (Anon/File/Shmem/Kernel)
    memcg_id: AtomicU16,
    /// References (Linux `_refcount`): 0 = free
    refcount: AtomicU32,
    /// User page table entries mapping the page (Linux `_mapcount`; `rmap`)
    mapcount: AtomicU32,
    /// Anonymous: `AnonVma` pointer with the low bit set, holding one
    /// reference; file cache: `AddressSpace` key (even); slab: its cache
    mapping: AtomicU64,
    /// Index within the mapping (virtual page for anonymous pages, page offset
    /// for page-cache pages)
    index: AtomicU64,
    /// List links, pfn + 1 (0 = none), owned by the list holder's lock.
    /// `next` through `ptl`: a slab's head page waiting for its
    /// grace-period free holds its `RcuHead` there instead
    /// ([`SlabPage::rcu_head`])
    next: AtomicU64,
    prev: AtomicU64,
    /// Compound tail: the head's pfn; slab: first free object;
    /// page cache with `PageFlags::PRIVATE`: its filesystem's data (buffer heads);
    /// swap cache with `PageFlags::SWAPCACHE`: raw `SwapEntry`;
    /// PMD page-table page: deposited PTE-table list head
    private: AtomicU64,
    /// Slab: objects in use
    inuse: AtomicU32,
    /// Page-table page: its split PTE lock (Linux ptdesc ptl; `mm::pgtable::ptl`)
    ptl: QSpinLock,
}

const _: () = assert!(core::mem::size_of::<Page>() == 64);

/// Where a slab's head page keeps its `RcuHead`: over `next`, `prev`,
/// `private`, `inuse` and `ptl`, which end the page with no padding
/// (Linux struct slab: rcu_head in a union with slab_list, freelist and
/// counters)
const SLAB_RCU: usize = core::mem::offset_of!(Page, next);
const _: () = {
    use core::mem::{align_of, offset_of, size_of};
    assert!(offset_of!(Page, prev) == SLAB_RCU + 8);
    assert!(offset_of!(Page, private) == SLAB_RCU + 16);
    assert!(offset_of!(Page, inuse) == SLAB_RCU + 24);
    assert!(offset_of!(Page, ptl) == SLAB_RCU + 28);
    assert!(SLAB_RCU + 32 == size_of::<Page>());
    assert!(size_of::<RcuHead>() <= 32);
    assert!(SLAB_RCU.is_multiple_of(align_of::<RcuHead>()));
};

impl Page {
    /// A reserved page with nothing else set
    pub const fn new() -> Self {
        Self {
            flags: AtomicU32::new(PageFlags::RESERVED.bits()),
            order: AtomicU16::new(0),
            memcg_id: AtomicU16::new(0),
            refcount: AtomicU32::new(0),
            mapcount: AtomicU32::new(0),
            mapping: AtomicU64::new(0),
            index: AtomicU64::new(0),
            next: AtomicU64::new(0),
            prev: AtomicU64::new(0),
            private: AtomicU64::new(0),
            inuse: AtomicU32::new(0),
            ptl: QSpinLock::new(),
        }
    }

    // Typed atomic flag operations

    /// Snapshot the page's flags with `Acquire` ordering.
    #[inline]
    pub fn flags(&self) -> PageFlags {
        PageFlags::from_bits_truncate(self.flags.load(Ordering::Acquire))
    }

    /// Snapshot the page's flags with `Relaxed` ordering.
    #[inline]
    pub fn flags_relaxed(&self) -> PageFlags {
        PageFlags::from_bits_truncate(self.flags.load(Ordering::Relaxed))
    }

    /// Return `true` if all bits in `flag` are set (`Acquire`).
    #[inline]
    pub fn has_flag(&self, flag: PageFlags) -> bool {
        self.flags().contains(flag)
    }

    /// Return `true` if any bit in `flags` is set (`Acquire`).
    #[inline]
    pub fn has_any_flag(&self, flags: PageFlags) -> bool {
        self.flags().intersects(flags)
    }

    /// Atomically set every bit in `flag` (`Release`).
    #[inline]
    pub fn set_flag(&self, flag: PageFlags) {
        self.flags.fetch_or(flag.bits(), Ordering::Release);
    }

    /// Atomically clear every bit in `flag` (`Release`).
    #[inline]
    pub fn clear_flag(&self, flag: PageFlags) {
        self.flags.fetch_and(!flag.bits(), Ordering::Release);
    }

    /// Atomically set `flag` (`AcqRel`) and return `true` if any bit in `flag`
    /// was already set.
    #[inline]
    pub fn test_and_set_flag(&self, flag: PageFlags) -> bool {
        self.flags.fetch_or(flag.bits(), Ordering::AcqRel) & flag.bits() != 0
    }

    /// Atomically clear `flag` (`AcqRel`) and return `true` if any bit in `flag`
    /// was previously set.
    #[inline]
    pub fn test_and_clear_flag(&self, flag: PageFlags) -> bool {
        self.flags.fetch_and(!flag.bits(), Ordering::AcqRel) & flag.bits() != 0
    }

    // Flag predicates

    #[inline]
    fn has_relaxed(&self, flag: PageFlags) -> bool {
        self.flags_relaxed().contains(flag)
    }

    /// Check if page is anonymous
    #[inline]
    pub fn is_anon(&self) -> bool {
        self.has_relaxed(PageFlags::ANON)
    }

    /// Check if page is locked
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.has_relaxed(PageFlags::LOCKED)
    }

    /// Check if page is unevictable (mlocked)
    #[cfg(test)]
    #[inline]
    fn is_unevictable(&self) -> bool {
        self.has_relaxed(PageFlags::UNEVICTABLE)
    }

    /// Check if page is on LRU list
    #[inline]
    pub fn is_on_lru(&self) -> bool {
        self.has_relaxed(PageFlags::LRU)
    }

    /// Check if page is on active LRU list
    #[inline]
    pub fn is_active(&self) -> bool {
        self.has_relaxed(PageFlags::ACTIVE)
    }

    /// Check if page was recently referenced (`PageFlags::REFERENCED`)
    #[inline]
    pub fn is_referenced(&self) -> bool {
        self.has_relaxed(PageFlags::REFERENCED)
    }

    /// Set `PageFlags::REFERENCED`
    #[inline]
    pub fn set_referenced(&self) {
        self.set_flag(PageFlags::REFERENCED);
    }

    /// Atomically test and clear `PageFlags::REFERENCED` (Linux `folio_test_clear_referenced`)
    #[inline]
    pub fn test_clear_referenced(&self) -> bool {
        self.test_and_clear_flag(PageFlags::REFERENCED)
    }

    /// Check if page is dirty (`Acquire`)
    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.has_flag(PageFlags::DIRTY)
    }

    /// Check if page data is uptodate (`Acquire`)
    #[inline]
    pub fn is_uptodate(&self) -> bool {
        self.has_flag(PageFlags::UPTODATE)
    }

    /// Check if page is under writeback (`Acquire`)
    #[inline]
    pub fn is_writeback(&self) -> bool {
        self.has_flag(PageFlags::WRITEBACK)
    }

    /// Check if page carries filesystem private data (`PageFlags::PRIVATE`, `Acquire`)
    #[inline]
    pub fn has_private(&self) -> bool {
        self.has_flag(PageFlags::PRIVATE)
    }

    /// Check if page is swap-backed (anon or shmem/tmpfs)
    #[inline]
    pub fn is_swapbacked(&self) -> bool {
        self.has_relaxed(PageFlags::SWAPBACKED)
    }

    /// Check if page is in swap cache
    #[inline]
    pub fn is_swapcache(&self) -> bool {
        self.has_relaxed(PageFlags::SWAPCACHE)
    }

    /// Never handed to the page allocator
    #[inline]
    pub fn is_reserved(&self) -> bool {
        self.has_relaxed(PageFlags::RESERVED)
    }

    /// Check if page heads a free buddy block
    #[inline]
    fn is_buddy(&self) -> bool {
        self.has_relaxed(PageFlags::BUDDY)
    }

    /// Check if page heads a compound page
    #[inline]
    pub fn is_head(&self) -> bool {
        self.has_relaxed(PageFlags::HEAD)
    }

    /// Check if page heads a slab
    #[inline]
    fn is_slab(&self) -> bool {
        self.has_relaxed(PageFlags::SLAB)
    }

    /// The private mapping that maps it owns it alone (Linux `PageAnonExclusive`)
    #[inline]
    pub fn anon_exclusive(&self) -> bool {
        self.has_relaxed(PageFlags::ANON_EXCL)
    }

    /// Its private mapping owns it alone (Linux `SetPageAnonExclusive`)
    #[inline]
    pub fn set_anon_exclusive(&self) {
        self.set_flag(PageFlags::ANON_EXCL);
    }

    /// Its private mapping may write it in place whatever its count:
    /// owned alone and not in the swap cache (a cached page is a clean
    /// copy of its slot, written back only if `PageFlags::DIRTY`: it becomes
    /// writable only once out of the cache)
    #[inline]
    pub fn reusable(&self) -> bool {
        self.anon_exclusive() && !self.is_swapcache()
    }

    /// Try to lock the page (set `PageFlags::LOCKED` if not already set).
    /// Returns `true` if the lock was acquired.
    #[inline]
    pub fn try_lock(&self) -> bool {
        let old = self
            .flags
            .fetch_or(PageFlags::LOCKED.bits(), Ordering::Acquire);
        old & PageFlags::LOCKED.bits() == 0
    }

    /// Unlock the page (`PageFlags::LOCKED`).
    #[inline]
    pub fn unlock(&self) {
        self.flags
            .fetch_and(!PageFlags::LOCKED.bits(), Ordering::Release);
    }

    // Compound order, refcount, mapcount, memcg

    /// Compound page order (`0` for order-0 / non-head pages).
    #[inline]
    pub fn compound_order(&self) -> u32 {
        if self.is_head() {
            u32::from(self.order.load(Ordering::Relaxed))
        } else {
            0
        }
    }

    /// Current reference count (`Acquire`).
    #[inline]
    pub fn refcount(&self) -> u32 {
        self.refcount.load(Ordering::Acquire)
    }

    /// Atomically transition `refcount` from `expected` to `new` (`AcqRel`),
    /// returning `true` on success (Linux `folio_ref_freeze`).
    #[inline]
    pub fn try_freeze_refcount(&self, expected: u32, new: u32) -> bool {
        self.refcount
            .compare_exchange(expected, new, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    /// Get current mapcount
    #[inline]
    pub fn mapcount(&self) -> u32 {
        self.mapcount.load(Ordering::Relaxed)
    }

    /// Increment mapcount (when a new PTE maps this page)
    #[inline]
    pub fn inc_mapcount(&self) {
        self.mapcount.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement mapcount (never below 0) and return the new value
    #[inline]
    pub fn dec_mapcount(&self) -> u32 {
        let mut c = self.mapcount.load(Ordering::Relaxed);
        #[cfg(all(feature = "mmcheck", not(test)))]
        assert!(c != 0, "mmcheck: page unmapped more often than mapped");
        loop {
            let n = c.saturating_sub(1);
            match self
                .mapcount
                .compare_exchange_weak(c, n, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return n,
                Err(cur) => c = cur,
            }
        }
    }

    /// Set mapcount directly (used when splitting a 2 MiB THP into 512 4 KiB
    /// pages or in host unit tests).
    #[inline]
    pub(crate) fn set_mapcount(&self, count: u32) {
        self.mapcount.store(count, Ordering::Relaxed);
    }

    /// Owning memcg charge tag (`(kind << 14) | slot_id`; `0` = uncharged).
    #[inline]
    pub fn memcg_id(&self) -> u16 {
        self.memcg_id.load(Ordering::Relaxed)
    }

    /// Set the owning memcg charge tag (`Release`).
    #[inline]
    pub fn set_memcg_id(&self, tag: u16) {
        self.memcg_id.store(tag, Ordering::Release);
    }

    // Page-cache / anonymous / swap metadata accessors

    /// Linear index within the mapping (page offset for page-cache pages,
    /// linear VMA page index for anonymous pages).
    #[inline]
    pub fn index(&self) -> u64 {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::index on buddy or slab page"
        );
        self.index.load(Ordering::Relaxed)
    }

    /// Set the linear index within the mapping.
    #[inline]
    pub fn set_index(&self, index: u64) {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::set_index on buddy or slab page"
        );
        self.index.store(index, Ordering::Relaxed);
    }

    /// Raw page-cache `AddressSpace` mapping key (`Acquire`). Returns `0` if
    /// unmapped; callers distinguishing anon/slab check flags or bit 0.
    #[inline]
    pub fn mapping_key(&self) -> u64 {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::mapping_key on buddy or slab page"
        );
        self.mapping.load(Ordering::Acquire)
    }

    /// Install a page-cache `AddressSpace` mapping key (`Release`).
    #[inline]
    pub fn set_mapping_key(&self, key: u64) {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::set_mapping_key on buddy or slab page"
        );
        debug_assert_eq!(key & 1, 0, "file mapping key must have low bit clear");
        self.mapping.store(key, Ordering::Release);
    }

    /// Clear a page-cache `AddressSpace` mapping key (`Release`).
    #[inline]
    pub fn clear_mapping_key(&self) {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::clear_mapping_key on buddy or slab page"
        );
        self.mapping.store(0, Ordering::Release);
    }

    /// Page-cache filesystem private data, if `PageFlags::PRIVATE` is set.
    #[inline]
    pub fn private_data(&self) -> Option<u64> {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::private_data on buddy or slab page"
        );
        self.has_private()
            .then(|| self.private.load(Ordering::Acquire))
    }

    /// Store filesystem private data and publish `PageFlags::PRIVATE`
    /// (`Release`; caller owns the reference count update).
    #[inline]
    pub fn attach_private_data(&self, data: u64) {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::attach_private_data on buddy or slab page"
        );
        debug_assert!(!self.has_private());
        self.private.store(data, Ordering::Release);
        self.flags
            .fetch_or(PageFlags::PRIVATE.bits(), Ordering::Release);
    }

    /// Atomically clear `PageFlags::PRIVATE` and take the stored private data,
    /// returning `None` if `PageFlags::PRIVATE` was not set.
    #[inline]
    pub fn detach_private_data(&self) -> Option<u64> {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::detach_private_data on buddy or slab page"
        );
        if !self.test_and_clear_flag(PageFlags::PRIVATE) {
            return None;
        }
        Some(self.private.swap(0, Ordering::AcqRel))
    }

    /// Raw swap-cache entry word stored in `private` (`PageFlags::SWAPCACHE`).
    #[inline]
    pub fn swap_private(&self) -> u64 {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::swap_private on buddy or slab page"
        );
        self.private.load(Ordering::Relaxed)
    }

    /// Store the raw swap-cache entry word in `private`.
    #[inline]
    pub fn set_swap_private(&self, raw: u64) {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::set_swap_private on buddy or slab page"
        );
        self.private.store(raw, Ordering::Relaxed);
    }

    /// Clear the swap-cache entry word in `private`.
    #[inline]
    pub fn clear_swap_private(&self) {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::clear_swap_private on buddy or slab page"
        );
        self.private.store(0, Ordering::Relaxed);
    }

    // Anonymous page mapping

    /// Set this page as anonymous with the given `anon_vma`; the page holds a
    /// reference on it until `clear_mapping` / `free_prepare`. Uses CAS from 0
    /// so an already-installed `AnonVma` is never overwritten/dropped while
    /// concurrent `get_anon_vma()` readers load `mapping` lock-free.
    pub fn set_anon_mapping(&self, anon_vma: &Arc<AnonVma>) {
        let av = anon_vma.clone();
        let ptr = Arc::as_ptr(&av) as u64 | 1;
        self.set_flag(PageFlags::ANON);
        if self
            .mapping
            .compare_exchange(0, ptr, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // The page's reference now, until `take_anon` gets the word
            core::mem::forget(av);
        }
    }

    /// Get the `anon_vma` for this anonymous page.
    ///
    /// Returns `None` if this is not an anonymous page or has no mapping.
    /// The returned `Arc` is a new reference (increments refcount).
    ///
    /// # Safety
    /// The page is not freed meanwhile: the caller holds a reference
    /// on it, or the lock of a page table that maps it. (A free takes
    /// the page's own `anon_vma` reference away, `free_prepare`, and
    /// the count this would add to may then be freed memory.)
    pub unsafe fn get_anon_vma(&self) -> Option<Arc<AnonVma>> {
        if !self.is_anon() {
            return None;
        }
        let ptr = self.mapping.load(Ordering::Acquire);
        if ptr & 1 == 0 || ptr & !1 == 0 {
            return None;
        }
        let raw = crate::util::addr::word::<AnonVma>(ptr & !1).cast_const();
        // SAFETY: the page holds a reference (`set_anon_mapping`) and
        // keeps it while it is not freed (the caller's contract); this
        // takes another for the caller
        unsafe {
            Arc::increment_strong_count(raw);
            Some(Arc::from_raw(raw))
        }
    }

    /// Clear the mapping, dropping the page's `anon_vma` reference
    #[cfg(test)]
    fn clear_mapping(&self) {
        let old = self.mapping.swap(0, Ordering::AcqRel);
        self.clear_flag(PageFlags::ANON);
        // SAFETY: the word just swapped out of this page's `mapping`
        drop(unsafe { take_anon(old) });
    }

    /// Detach the mapping, flags and counts of a page about to be freed;
    /// the page's `anon_vma` reference, if it had one, is returned to
    /// be dropped once no allocator lock is held (the drop may free the
    /// `AnonVma`)
    #[must_use = "the page's anon_vma reference is dropped outside allocator locks"]
    pub fn free_prepare(&self) -> Option<Arc<AnonVma>> {
        let old = self.mapping.swap(0, Ordering::AcqRel);
        self.flags.store(0, Ordering::Relaxed);
        // Linux free_page_is_bad
        #[cfg(all(feature = "mmcheck", not(test)))]
        assert!(self.mapcount() == 0, "mmcheck: mapped page freed");
        self.mapcount.store(0, Ordering::Relaxed);
        self.index.store(0, Ordering::Relaxed);
        // SAFETY: the word just swapped out of this page's `mapping`
        unsafe { take_anon(old) }
    }

    // Owner-typed views over overloaded union-like fields

    /// Buddy / page-allocator view of this page descriptor.
    #[inline]
    pub(in crate::mm::alloc) fn as_buddy(&self) -> BuddyPage<'_> {
        BuddyPage(self)
    }

    /// Initialize this page descriptor as the head of a slab belonging to
    /// `cache_ptr` with free-object list `freelist`, returning a [`SlabPage`]
    /// view.
    #[inline]
    pub(in crate::mm::alloc) fn init_slab(
        &self,
        cache_ptr: usize,
        freelist: usize,
    ) -> SlabPage<'_> {
        debug_assert!(!self.is_buddy(), "Page::init_slab on a buddy page");
        self.private.store(freelist as u64, Ordering::Relaxed);
        self.inuse.store(0, Ordering::Relaxed);
        self.mapping.store(cache_ptr as u64, Ordering::Relaxed);
        self.set_flag(PageFlags::SLAB);
        SlabPage(self)
    }

    /// Slab-allocator view of a slab head page (debug-asserts `PageFlags::SLAB`).
    #[inline]
    pub(in crate::mm::alloc) fn as_slab(&self) -> SlabPage<'_> {
        debug_assert!(
            self.is_slab(),
            "Page::as_slab on non-slab page (flags={:?})",
            self.flags_relaxed()
        );
        SlabPage(self)
    }

    /// LRU-list view of a reclaimable page (debug-asserts not buddy or slab).
    #[inline]
    pub(crate) fn as_lru(&self) -> LruPage<'_> {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::as_lru on buddy or slab page"
        );
        LruPage(self)
    }

    /// Page-table page view (split PTE lock and THP deposited-table links;
    /// debug-asserts not buddy or slab).
    #[inline]
    pub(crate) fn as_pgtable(&self) -> PgtablePage<'_> {
        debug_assert!(
            !self.is_buddy() && !self.is_slab(),
            "Page::as_pgtable on buddy or slab page"
        );
        PgtablePage(self)
    }

    // Host-test helpers

    #[cfg(test)]
    #[inline]
    pub(crate) fn store_flags_for_test(&self, flags: PageFlags) {
        self.flags.store(flags.bits(), Ordering::Relaxed);
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn set_refcount_for_test(&self, count: u32) {
        self.refcount.store(count, Ordering::Relaxed);
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn dec_refcount_for_test(&self) -> u32 {
        self.refcount.fetch_sub(1, Ordering::AcqRel)
    }
}

// Typed views over union-like Page metadata

/// Buddy / page-allocator view of a [`Page`]: owns `order`, buddy/PCP `next` &
/// `prev` links, compound head/tail metadata, and allocator refcount/memcg
/// teardown.
#[derive(Clone, Copy)]
pub(in crate::mm::alloc) struct BuddyPage<'a>(&'a Page);

impl<'a> BuddyPage<'a> {
    /// True if this page heads a free buddy block (`PageFlags::BUDDY` is the
    /// sole flag set).
    #[inline]
    pub(in crate::mm::alloc) fn is_free_buddy(self) -> bool {
        self.0.flags_relaxed() == PageFlags::BUDDY
    }

    /// Buddy block or compound head order (`0..=MAX_ORDER`).
    #[inline]
    pub(in crate::mm::alloc) fn order(self) -> u32 {
        u32::from(self.0.order.load(Ordering::Relaxed))
    }

    /// Next link (pfn + 1, `0` = none) on a buddy free list or per-CPU list.
    #[inline]
    pub(in crate::mm::alloc) fn next(self) -> u64 {
        self.0.next.load(Ordering::Relaxed)
    }

    /// Set the next link (pfn + 1, `0` = none).
    #[inline]
    pub(in crate::mm::alloc) fn set_next(self, val: u64) {
        self.0.next.store(val, Ordering::Relaxed);
    }

    /// Previous link (pfn + 1, `0` = none) on a buddy free list.
    #[inline]
    pub(in crate::mm::alloc) fn prev(self) -> u64 {
        self.0.prev.load(Ordering::Relaxed)
    }

    /// Set the previous link (pfn + 1, `0` = none).
    #[inline]
    pub(in crate::mm::alloc) fn set_prev(self, val: u64) {
        self.0.prev.store(val, Ordering::Relaxed);
    }

    /// Mark this page as the head of a free buddy block of `order`.
    #[inline]
    pub(in crate::mm::alloc) fn mark_buddy(self, order: u32) {
        self.0.order.store(order as u16, Ordering::Relaxed);
        self.0
            .flags
            .store(PageFlags::BUDDY.bits(), Ordering::Relaxed);
    }

    /// Remove buddy membership on dequeue from a buddy free list.
    #[inline]
    pub(in crate::mm::alloc) fn clear_buddy(self) {
        debug_assert!(self.is_free_buddy(), "BuddyPage::clear_buddy on non-buddy");
        self.0.flags.store(0, Ordering::Relaxed);
    }

    /// Mark this page as the head of a compound allocation of `order`.
    #[inline]
    pub(in crate::mm::alloc) fn mark_compound_head(self, order: u32) {
        self.0.order.store(order as u16, Ordering::Relaxed);
        self.0
            .flags
            .store(PageFlags::HEAD.bits(), Ordering::Relaxed);
    }

    /// Clear compound head state when splitting a compound page.
    #[inline]
    pub(in crate::mm::alloc) fn clear_compound_head(self) {
        self.0.clear_flag(PageFlags::HEAD);
        self.0.order.store(0, Ordering::Relaxed);
    }

    /// Mark this page as a tail of the compound page headed at `head_pfn`.
    #[inline]
    pub(in crate::mm::alloc) fn mark_compound_tail(self, head_pfn: u64) {
        self.0.private.store(head_pfn, Ordering::Relaxed);
        self.0
            .flags
            .store(PageFlags::TAIL.bits(), Ordering::Relaxed);
    }

    /// Reset a compound tail page during `Zone::split`, installing
    /// `inherit_flags`, `refcount`, and `memcg_id` from the head.
    #[inline]
    pub(in crate::mm::alloc) fn split_tail(
        self,
        inherit_flags: PageFlags,
        refcount: u32,
        memcg_id: u16,
    ) {
        self.0.flags.store(inherit_flags.bits(), Ordering::Relaxed);
        self.0.private.store(0, Ordering::Relaxed);
        self.0.refcount.store(refcount, Ordering::Relaxed);
        self.0.memcg_id.store(memcg_id, Ordering::Relaxed);
    }

    /// Clear `private` when releasing a page back to the buddy/PCP lists.
    #[inline]
    pub(in crate::mm::alloc) fn clear_private(self) {
        self.0.private.store(0, Ordering::Relaxed);
    }

    /// Clear `PageFlags::RESERVED` and zero `refcount` when handing boot RAM
    /// to the buddy allocator.
    #[inline]
    pub(in crate::mm::alloc) fn release_reserved(self) {
        self.0
            .flags
            .fetch_and(!PageFlags::RESERVED.bits(), Ordering::Relaxed);
        self.0.refcount.store(0, Ordering::Relaxed);
    }

    /// Direct reference to the page's atomic refcount for `Zone` refcount ops.
    #[inline]
    pub(in crate::mm::alloc) fn refcount_atomic(self) -> &'a AtomicU32 {
        &self.0.refcount
    }

    /// Atomically swap the page's memcg charge tag (`AcqRel`).
    #[inline]
    pub(in crate::mm::alloc) fn swap_memcg_id(self, tag: u16) -> u16 {
        self.0.memcg_id.swap(tag, Ordering::AcqRel)
    }
}

/// Slab-allocator view of a slab head [`Page`]: owns `mapping` (`*const
/// KmemCache`), `private` (freelist head), `inuse` (active object count),
/// `next`/`prev` (partial/empty list links), and the unioned `RcuHead`.
#[derive(Clone, Copy)]
pub(in crate::mm::alloc) struct SlabPage<'a>(&'a Page);

impl<'a> SlabPage<'a> {
    /// Owning `KmemCache` pointer stored in `mapping`.
    #[inline]
    pub(in crate::mm::alloc) fn cache_ptr(self) -> usize {
        self.0.mapping.load(Ordering::Relaxed) as usize
    }

    /// Head of the slab's free-object singly linked list.
    #[inline]
    pub(in crate::mm::alloc) fn freelist(self) -> usize {
        self.0.private.load(Ordering::Relaxed) as usize
    }

    /// Update the head of the slab's free-object list.
    #[inline]
    pub(in crate::mm::alloc) fn set_freelist(self, head: usize) {
        self.0.private.store(head as u64, Ordering::Relaxed);
    }

    /// Number of objects currently allocated out of this slab.
    #[inline]
    pub(in crate::mm::alloc) fn inuse(self) -> u32 {
        self.0.inuse.load(Ordering::Relaxed)
    }

    /// Update the number of objects currently allocated out of this slab.
    #[inline]
    pub(in crate::mm::alloc) fn set_inuse(self, count: u32) {
        self.0.inuse.store(count, Ordering::Relaxed);
    }

    /// Next slab base address on the partial or empty list (`0` = none).
    #[inline]
    pub(in crate::mm::alloc) fn next(self) -> usize {
        self.0.next.load(Ordering::Relaxed) as usize
    }

    /// Set the next slab base address on the partial or empty list.
    #[inline]
    pub(in crate::mm::alloc) fn set_next(self, base: usize) {
        self.0.next.store(base as u64, Ordering::Relaxed);
    }

    /// Previous slab base address on the partial or empty list (`0` = none).
    #[inline]
    pub(in crate::mm::alloc) fn prev(self) -> usize {
        self.0.prev.load(Ordering::Relaxed) as usize
    }

    /// Set the previous slab base address on the partial or empty list.
    #[inline]
    pub(in crate::mm::alloc) fn set_prev(self, base: usize) {
        self.0.prev.store(base as u64, Ordering::Relaxed);
    }

    /// A fresh `RcuHead` over a slab head page's list links, free list
    /// and counts (`next` through `ptl`, see `SLAB_RCU`), for the slab's
    /// grace-period free (Linux `free_slab`'s `call_rcu(&slab->rcu_head)`).
    ///
    /// # Safety
    /// - The page heads a slab that is on no list and has no object in
    ///   use, owned by the caller alone.
    /// - Nothing reads or writes `next`, `prev`, `private`, `inuse` or
    ///   `ptl` until [`SlabPage::rcu_end`].
    #[inline]
    pub(in crate::mm::alloc) unsafe fn rcu_head(self) -> &'a RcuHead {
        let p = core::ptr::from_ref(self.0)
            .cast::<u8>()
            .wrapping_add(SLAB_RCU)
            .cast::<RcuHead>()
            .cast_mut();
        // SAFETY: inside this page and aligned (SLAB_RCU's asserts); its
        // bytes are atomics, writable through a shared borrow, no one
        // else's until `rcu_end` (the caller's contract)
        unsafe { p.write(RcuHead::new()) };
        // SAFETY: written just now; every byte of a head is initialized
        // (RcuHead's invariant), so the fields read again later are
        // plain words
        unsafe { &*p }
    }

    /// Restore the fields under a slab's `RcuHead` to zero (the struct page
    /// of a free page; `ptl` an unlocked PTE lock) once its callback runs
    /// (Linux `rcu_free_slab`).
    ///
    /// # Safety
    /// The head from [`SlabPage::rcu_head`] is on no RCU list (its callback
    /// runs) and is never used again.
    #[inline]
    pub(in crate::mm::alloc) unsafe fn rcu_end(self) {
        self.0.next.store(0, Ordering::Relaxed);
        self.0.prev.store(0, Ordering::Relaxed);
        self.0.private.store(0, Ordering::Relaxed);
        self.0.inuse.store(0, Ordering::Relaxed);
        // SAFETY: a slab page's, which no one locks; its bytes held the
        // `RcuHead` until now
        unsafe { self.0.ptl.reset() };
    }

    /// Clear slab metadata and `PageFlags::SLAB` before returning the block to
    /// the page allocator.
    #[inline]
    pub(in crate::mm::alloc) fn deinit(self) {
        self.0.clear_flag(PageFlags::SLAB);
        self.0.mapping.store(0, Ordering::Relaxed);
        self.0.private.store(0, Ordering::Relaxed);
        self.0.inuse.store(0, Ordering::Relaxed);
    }
}

/// LRU-list view of a reclaimable [`Page`]: owns the `next`/`prev` LRU list
/// links and LRU membership flags under `LRUVEC.lock`.
#[derive(Clone, Copy)]
pub(crate) struct LruPage<'a>(&'a Page);

impl<'a> LruPage<'a> {
    /// Next pfn + 1 (`0` = none) on the LRU list.
    #[inline]
    pub(crate) fn next(self) -> u64 {
        self.0.next.load(Ordering::Relaxed)
    }

    /// Set the next pfn + 1 on the LRU list.
    #[inline]
    pub(crate) fn set_next(self, val: u64) {
        self.0.next.store(val, Ordering::Relaxed);
    }

    /// Previous pfn + 1 (`0` = none) on the LRU list.
    #[inline]
    pub(crate) fn prev(self) -> u64 {
        self.0.prev.load(Ordering::Relaxed)
    }

    /// Set the previous pfn + 1 on the LRU list.
    #[inline]
    pub(crate) fn set_prev(self, val: u64) {
        self.0.prev.store(val, Ordering::Relaxed);
    }

    /// Clear both LRU list links.
    #[inline]
    pub(crate) fn clear_links(self) {
        self.0.next.store(0, Ordering::Relaxed);
        self.0.prev.store(0, Ordering::Relaxed);
    }

    /// Internal LRU-anon tag (`PageFlags::LRU_ANON`, valid under `LRUVEC.lock`).
    #[inline]
    pub(crate) fn is_lru_anon(self) -> bool {
        self.0.has_relaxed(PageFlags::LRU_ANON)
    }

    /// Set `PageFlags::LRU` and update `PageFlags::LRU_ANON` / `PageFlags::ACTIVE`.
    #[inline]
    pub(crate) fn mark_on_lru(self, anon: bool, active: bool) {
        self.0.set_flag(PageFlags::LRU);
        if anon {
            self.0.set_flag(PageFlags::LRU_ANON);
        } else {
            self.0.clear_flag(PageFlags::LRU_ANON);
        }
        if active {
            self.0.set_flag(PageFlags::ACTIVE);
        } else {
            self.0.clear_flag(PageFlags::ACTIVE);
        }
    }

    /// Clear all LRU membership flags (`LRU | ACTIVE | LRU_ANON`).
    #[inline]
    pub(crate) fn clear_lru_flags(self) {
        self.0
            .clear_flag(PageFlags::LRU | PageFlags::ACTIVE | PageFlags::LRU_ANON);
    }
}

/// Page-table page view of a [`Page`]: owns the split PTE lock (`ptl`)
/// and table list links (`private` heads a PMD page's deposited PTE tables,
/// `next` links a deposited or a detached table).
#[derive(Clone, Copy)]
pub(crate) struct PgtablePage<'a>(&'a Page);

impl<'a> PgtablePage<'a> {
    /// Split PTE spin lock (Linux `ptdesc::ptl`).
    #[inline]
    pub(crate) fn ptl(self) -> &'a QSpinLock {
        &self.0.ptl
    }

    /// Head of the deposited PTE-table list stored on a PMD page (`pfn + 1`, `0` = none).
    #[inline]
    pub(crate) fn deposit_head(self) -> u64 {
        self.0.private.load(Ordering::Relaxed)
    }

    /// Update the deposited PTE-table list head on a PMD page.
    #[inline]
    pub(crate) fn set_deposit_head(self, val: u64) {
        self.0.private.store(val, Ordering::Relaxed);
    }

    /// Atomically take and clear the deposited PTE-table list head on a PMD page.
    #[inline]
    pub(crate) fn take_deposit_head(self) -> u64 {
        self.0.private.swap(0, Ordering::Relaxed)
    }

    /// Set the next link (`pfn + 1`) of a table on a list: deposited, or
    /// detached and waiting to be freed (`pgtable::TableList`).
    #[inline]
    pub(crate) fn set_next_table(self, val: u64) {
        self.0.next.store(val, Ordering::Relaxed);
    }

    /// Take and clear the next link of a table on a list.
    #[inline]
    pub(crate) fn take_next_table(self) -> u64 {
        self.0.next.swap(0, Ordering::Relaxed)
    }
}

/// The page at `phys` is a private mapping's own, writable in place
/// whatever its count ([`Page::reusable`]; Linux `PageAnonExclusive`)
pub fn reusable(phys: PhysAddr) -> bool {
    phys_to_page(phys).is_some_and(|p| p.reusable())
}

/// The `anon_vma` reference a mapping word taken off a page carries:
/// None for a word that is not an anonymous mapping
///
/// # Safety
/// `word` was swapped out of a page's `mapping`, so the reference an
/// anonymous page holds (`Page::set_anon_mapping`) is the caller's to
/// take, once.
unsafe fn take_anon(word: u64) -> Option<Arc<AnonVma>> {
    if word & 1 == 0 || word & !1 == 0 {
        return None;
    }
    // SAFETY: `set_anon_mapping` stored `Arc::as_ptr() | 1` and left
    // its reference with the page; the swap took it off (the caller's
    // contract)
    Some(unsafe { Arc::from_raw(crate::util::addr::word::<AnonVma>(word & !1).cast_const()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_page_descriptor_flags() {
        let page = Page::new();
        assert!(page.is_reserved());
        assert_eq!(page.flags(), PageFlags::RESERVED);
        page.clear_flag(PageFlags::RESERVED);
        assert_eq!(page.flags(), PageFlags::empty());

        assert!(!page.is_anon());
        assert!(!page.is_locked());
        assert!(!page.is_unevictable());

        page.set_flag(PageFlags::ANON);
        assert!(page.is_anon());
        assert!(page.has_flag(PageFlags::ANON));

        page.set_flag(PageFlags::LOCKED | PageFlags::DIRTY);
        assert!(page.is_locked());
        assert!(page.is_dirty());
        assert!(page.has_flag(PageFlags::ANON | PageFlags::DIRTY));
        assert!(page.has_any_flag(PageFlags::WRITEBACK | PageFlags::DIRTY));
        assert!(!page.has_any_flag(PageFlags::WRITEBACK | PageFlags::SLAB));

        // test_and_set / test_and_clear atomic transitions
        assert!(page.test_and_set_flag(PageFlags::DIRTY));
        assert!(!page.test_and_set_flag(PageFlags::UPTODATE));
        assert!(page.is_uptodate());
        assert!(page.test_and_clear_flag(PageFlags::UPTODATE));
        assert!(!page.test_and_clear_flag(PageFlags::UPTODATE));
        assert!(!page.is_uptodate());

        page.clear_flag(PageFlags::LOCKED);
        assert!(!page.is_locked());
        assert!(page.is_anon());
    }

    #[test]
    fn test_page_descriptor_mapcount() {
        let page = Page::new();

        assert_eq!(page.mapcount(), 0);

        page.inc_mapcount();
        assert_eq!(page.mapcount(), 1);

        page.inc_mapcount();
        assert_eq!(page.mapcount(), 2);

        assert_eq!(page.dec_mapcount(), 1);
        assert_eq!(page.dec_mapcount(), 0);
        // Never below zero
        assert_eq!(page.dec_mapcount(), 0);
        assert_eq!(page.mapcount(), 0);
    }

    #[test]
    fn test_page_descriptor_try_lock() {
        let page = Page::new();

        // First lock should succeed
        assert!(page.try_lock());
        assert!(page.is_locked());

        // Second lock should fail
        assert!(!page.try_lock());

        // Unlock
        page.unlock();
        assert!(!page.is_locked());

        // Can lock again
        assert!(page.try_lock());
    }

    #[test]
    fn anon_mapping_holds_a_reference() {
        let av = AnonVma::new().unwrap();
        let page = Page::new();
        page.set_anon_mapping(&av);
        assert_eq!(Arc::strong_count(&av), 2);
        // SAFETY: the test's own page, never freed
        let got = unsafe { page.get_anon_vma() }.unwrap();
        assert!(Arc::ptr_eq(&got, &av));
        drop(got);
        // Re-setting releases the old reference
        page.set_anon_mapping(&av);
        assert_eq!(Arc::strong_count(&av), 2);
        page.clear_mapping();
        assert_eq!(Arc::strong_count(&av), 1);
        assert!(!page.is_anon());
        page.clear_mapping();
        assert_eq!(Arc::strong_count(&av), 1);
    }

    #[test]
    fn anon_exclusive_until_freed() {
        let page = Page::new();
        assert!(!page.anon_exclusive());
        page.set_anon_exclusive();
        assert!(page.anon_exclusive());
        page.clear_flag(PageFlags::ANON_EXCL);
        assert!(!page.anon_exclusive());
        page.set_anon_exclusive();
        drop(page.free_prepare());
        assert!(!page.anon_exclusive());
    }

    #[test]
    fn free_prepare_resets() {
        let av = AnonVma::new().unwrap();
        let page = Page::new();
        page.clear_flag(PageFlags::RESERVED);
        page.set_anon_mapping(&av);
        page.inc_mapcount();
        page.set_index(42);
        let m = page.free_prepare();
        assert_eq!(page.flags(), PageFlags::empty());
        assert_eq!(page.mapcount(), 0);
        assert_eq!(page.index(), 0);
        assert_eq!(Arc::strong_count(&av), 2);
        assert!(m.is_some_and(|m| Arc::ptr_eq(&m, &av)));
        assert_eq!(Arc::strong_count(&av), 1);
    }

    #[test]
    fn typed_views_buddy_slab_lru_pgtable() {
        // BuddyPage view: order, links, compound head/tail
        let p = Page::new();
        let b = p.as_buddy();
        b.release_reserved();
        assert!(!p.is_reserved());
        b.set_next(11);
        b.set_prev(7);
        b.mark_buddy(3);
        assert!(b.is_free_buddy());
        assert_eq!(b.order(), 3);
        assert_eq!(b.next(), 11);
        assert_eq!(b.prev(), 7);
        b.clear_buddy();
        assert!(!b.is_free_buddy());

        b.mark_compound_head(2);
        assert!(p.is_head());
        assert_eq!(p.compound_order(), 2);
        b.clear_compound_head();
        assert!(!p.is_head());
        assert_eq!(p.compound_order(), 0);

        b.mark_compound_tail(0x100);
        assert_eq!(p.flags_relaxed(), PageFlags::TAIL);
        b.split_tail(PageFlags::SWAPBACKED, 2, 0x4001);
        assert!(!p.flags_relaxed().contains(PageFlags::TAIL));
        assert!(p.is_swapbacked());
        assert_eq!(p.refcount(), 2);
        assert_eq!(p.memcg_id(), 0x4001);
        p.set_memcg_id(0x8002);
        assert_eq!(p.memcg_id(), 0x8002);

        // SlabPage view: freelist, inuse, links, cache ptr
        let sp = Page::new();
        sp.clear_flag(PageFlags::RESERVED);
        assert!(!sp.is_slab());
        let slab = sp.init_slab(0xDEAD_BEE0, 0xCAFE_0000);
        assert!(sp.is_slab());
        assert_eq!(slab.cache_ptr(), 0xDEAD_BEE0);
        assert_eq!(slab.freelist(), 0xCAFE_0000);
        assert_eq!(slab.inuse(), 0);
        slab.set_freelist(0xCAFE_0040);
        slab.set_inuse(5);
        slab.set_next(0x1000);
        slab.set_prev(0x2000);
        assert_eq!(slab.freelist(), 0xCAFE_0040);
        assert_eq!(slab.inuse(), 5);
        assert_eq!(slab.next(), 0x1000);
        assert_eq!(slab.prev(), 0x2000);
        slab.deinit();
        assert!(!sp.is_slab());

        // LruPage view: links and LRU flags
        let lp = Page::new();
        lp.clear_flag(PageFlags::RESERVED);
        let lru = lp.as_lru();
        lru.set_next(5);
        lru.set_prev(3);
        lru.mark_on_lru(true, true);
        assert!(lp.is_on_lru());
        assert!(lp.is_active());
        assert!(lru.is_lru_anon());
        assert_eq!((lru.next(), lru.prev()), (5, 3));
        lru.clear_links();
        lru.clear_lru_flags();
        assert!(!lp.is_on_lru());
        assert!(!lp.is_active());
        assert!(!lru.is_lru_anon());
        assert_eq!((lru.next(), lru.prev()), (0, 0));

        // PgtablePage view: ptl and deposit list
        let tp = Page::new();
        tp.clear_flag(PageFlags::RESERVED);
        let pt = tp.as_pgtable();
        assert!(!pt.ptl().is_locked());
        pt.set_deposit_head(42);
        assert_eq!(pt.deposit_head(), 42);
        assert_eq!(pt.take_deposit_head(), 42);
        assert_eq!(pt.deposit_head(), 0);
        pt.set_next_table(99);
        assert_eq!(pt.take_next_table(), 99);
        assert_eq!(pt.take_next_table(), 0);
    }
}
