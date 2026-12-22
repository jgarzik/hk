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
//! [`LruPage`], [`PgtablePage`]) or page-cache / [`Folio`] accessors so
//! callers cannot accidentally touch buddy/slab metadata on a page-cache
//! folio or vice versa.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

use crate::mm::addr::{Pfn, PhysAddr};
use crate::mm::vma::anon_vma::AnonVma;
use crate::sync::rcu::RcuHead;

// ============================================================================
// Page flags (typed bitflags stored atomically for lock-free access)
// ============================================================================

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

/// Page frame size shift (`1 << 12 == 4096`)
pub const PAGE_SHIFT: u32 = 12;

// ============================================================================
// struct page
// ============================================================================

/// Descriptor of one physical page frame (Linux struct page, 64 bytes).
///
/// All fields are private and accessed through typed flag/metadata methods or
/// owner-specific views ([`BuddyPage`], [`SlabPage`], [`LruPage`],
/// [`PgtablePage`], [`Folio`]).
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
    ptl: AtomicU32,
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
            ptl: AtomicU32::new(0),
        }
    }

    // ========================================================================
    // Typed atomic flag operations
    // ========================================================================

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

    // ========================================================================
    // Flag predicates
    // ========================================================================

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
    pub fn is_unevictable(&self) -> bool {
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
    pub fn is_buddy(&self) -> bool {
        self.has_relaxed(PageFlags::BUDDY)
    }

    /// Check if page heads a compound page
    #[inline]
    pub fn is_head(&self) -> bool {
        self.has_relaxed(PageFlags::HEAD)
    }

    /// Check if page is a tail of a compound page
    #[cfg_attr(not(test), expect(dead_code, reason = "compound page query API"))]
    #[inline]
    pub fn is_tail(&self) -> bool {
        self.has_relaxed(PageFlags::TAIL)
    }

    /// Check if page heads a slab
    #[inline]
    pub fn is_slab(&self) -> bool {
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

    // ========================================================================
    // Compound order, refcount, mapcount, memcg
    // ========================================================================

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

    // ========================================================================
    // Page-cache / anonymous / swap metadata accessors
    // ========================================================================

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

    // ========================================================================
    // Anonymous page mapping
    // ========================================================================

    /// Set this page as anonymous with the given `anon_vma`; the page holds a
    /// reference on it until `clear_mapping` / `free_prepare`. Uses CAS from 0
    /// so an already-installed `AnonVma` is never overwritten/dropped while
    /// concurrent `get_anon_vma()` readers load `mapping` lock-free.
    pub fn set_anon_mapping(&self, anon_vma: &Arc<AnonVma>) {
        let ptr = Arc::into_raw(anon_vma.clone()) as u64 | 1;
        self.set_flag(PageFlags::ANON);
        if self
            .mapping
            .compare_exchange(0, ptr, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            put_mapping(ptr);
        }
    }

    /// Get the `anon_vma` for this anonymous page.
    ///
    /// Returns `None` if this is not an anonymous page or has no mapping.
    /// The returned `Arc` is a new reference (increments refcount).
    pub fn get_anon_vma(&self) -> Option<Arc<AnonVma>> {
        if !self.is_anon() {
            return None;
        }
        let ptr = self.mapping.load(Ordering::Acquire);
        if ptr & 1 == 0 || ptr & !1 == 0 {
            return None;
        }
        let raw = (ptr & !1) as *const AnonVma;
        // SAFETY: the page holds a reference (`set_anon_mapping`); this
        // takes another for the caller
        unsafe {
            Arc::increment_strong_count(raw);
            Some(Arc::from_raw(raw))
        }
    }

    /// Clear the mapping, dropping the page's `anon_vma` reference
    #[cfg(test)]
    pub fn clear_mapping(&self) {
        let old = self.mapping.swap(0, Ordering::AcqRel);
        self.clear_flag(PageFlags::ANON);
        put_mapping(old);
    }

    /// Detach the mapping, flags and counts of a page about to be freed;
    /// the returned mapping word goes to `put_mapping` once no allocator
    /// lock is held (it may free an `AnonVma`)
    pub fn free_prepare(&self) -> u64 {
        let old = self.mapping.swap(0, Ordering::AcqRel);
        self.flags.store(0, Ordering::Relaxed);
        // Linux free_page_is_bad
        #[cfg(all(feature = "mmcheck", not(test)))]
        assert!(self.mapcount() == 0, "mmcheck: mapped page freed");
        self.mapcount.store(0, Ordering::Relaxed);
        self.index.store(0, Ordering::Relaxed);
        old
    }

    // ========================================================================
    // Owner-typed views over overloaded union-like fields
    // ========================================================================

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

    /// Checked slab-allocator view: returns `Some` iff `PageFlags::SLAB` is set.
    #[cfg_attr(not(test), expect(dead_code, reason = "checked slab view helper"))]
    #[inline]
    pub(in crate::mm::alloc) fn try_as_slab(&self) -> Option<SlabPage<'_>> {
        self.is_slab().then_some(SlabPage(self))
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

    // ========================================================================
    // Host-test helpers
    // ========================================================================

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

// ============================================================================
// Typed views over union-like Page metadata
// ============================================================================

/// Buddy / page-allocator view of a [`Page`]: owns `order`, buddy/PCP `next` &
/// `prev` links, compound head/tail metadata, and allocator refcount/memcg
/// teardown.
#[derive(Clone, Copy)]
pub(in crate::mm::alloc) struct BuddyPage<'a>(&'a Page);

impl<'a> BuddyPage<'a> {
    /// Underlying `Page` reference.
    #[cfg_attr(not(test), expect(dead_code, reason = "BuddyPage accessor"))]
    #[inline]
    pub(in crate::mm::alloc) fn page(self) -> &'a Page {
        self.0
    }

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

    /// Head pfn stored in a compound tail page (debug-asserts `PageFlags::TAIL`).
    #[cfg_attr(not(test), expect(dead_code, reason = "compound tail query API"))]
    #[inline]
    pub(in crate::mm::alloc) fn compound_head_pfn(self) -> u64 {
        debug_assert!(self.0.is_tail(), "BuddyPage::compound_head_pfn on non-tail");
        self.0.private.load(Ordering::Relaxed)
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
    /// Underlying `Page` reference.
    #[cfg_attr(not(test), expect(dead_code, reason = "SlabPage accessor"))]
    #[inline]
    pub(in crate::mm::alloc) fn page(self) -> &'a Page {
        self.0
    }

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
        self.0.ptl.store(0, Ordering::Relaxed);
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

/// Page-table page view of a [`Page`]: owns the split PTE lock word (`ptl`)
/// and THP deposited PTE-table list links (`private` head on PMD page, `next`
/// link on deposited PTE pages).
#[derive(Clone, Copy)]
pub(crate) struct PgtablePage<'a>(&'a Page);

impl<'a> PgtablePage<'a> {
    /// Split PTE spinlock word (Linux `ptdesc::ptl`).
    #[inline]
    pub(crate) fn ptl(self) -> &'a AtomicU32 {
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

    /// Set the next link (`pfn + 1`) on a deposited PTE-table page.
    #[inline]
    pub(crate) fn set_deposit_next(self, val: u64) {
        self.0.next.store(val, Ordering::Relaxed);
    }

    /// Atomically take and clear the next link on a deposited PTE-table page.
    #[inline]
    pub(crate) fn take_deposit_next(self) -> u64 {
        self.0.next.swap(0, Ordering::Relaxed)
    }
}

// ============================================================================
// Page lock (Linux folio_lock: PageFlags::LOCKED, hashed wait queues)
// ============================================================================

/// Lock the page at `phys` (Linux `folio_lock`), sleeping while another
/// task holds it. A sleeping lock: thread context, no spinlock held;
/// order: `mmap_lock` -> page lock -> `AnonVma` lock -> PTE lock. The
/// caller holds a reference on the page.
#[track_caller]
pub fn lock_page(phys: PhysAddr) {
    crate::sync::might_sleep();
    let Some(pg) = phys_to_page(phys) else {
        return;
    };
    while !pg.try_lock() {
        crate::sync::waitqueue::page_wait_queue(phys.as_u64()).wait_event(|| !pg.is_locked());
    }
}

/// Wait until no one holds the page at `phys` locked (Linux
/// `folio_wait_locked`): a read's end, which unlocks it. Thread context,
/// no spinlock held; the caller holds a reference on the page.
#[track_caller]
pub fn wait_on_page_locked(phys: PhysAddr) {
    crate::sync::might_sleep();
    let Some(pg) = phys_to_page(phys) else {
        return;
    };
    crate::sync::waitqueue::page_wait_queue(phys.as_u64()).wait_event(|| !pg.is_locked());
}

/// The page at `phys` is a private mapping's own, writable in place
/// whatever its count ([`Page::reusable`]; Linux `PageAnonExclusive`)
pub fn reusable(phys: PhysAddr) -> bool {
    phys_to_page(phys).is_some_and(|p| p.reusable())
}

/// Unlock the page at `phys` and wake its waiters (Linux `folio_unlock`)
pub fn unlock_page(phys: PhysAddr) {
    if let Some(pg) = phys_to_page(phys) {
        pg.unlock();
        crate::sync::waitqueue::page_wait_queue(phys.as_u64()).wake_all();
    }
}

/// Lock the page at `phys` if no one holds it (Linux `folio_trylock`):
/// never sleeps, so it may be taken under a spinlock
pub fn trylock_page(phys: PhysAddr) -> bool {
    phys_to_page(phys).is_some_and(|pg| pg.try_lock())
}

/// RAII guard holding `PageFlags::LOCKED` on a physical page frame (Linux
/// `folio_lock` / `folio_unlock`). Dropping the guard unlocks the page and
/// wakes waiters.
#[must_use = "dropping a PageGuard immediately unlocks the page"]
pub struct PageGuard {
    phys: PhysAddr,
    armed: bool,
    _not_send: core::marker::PhantomData<*const ()>,
}

impl PageGuard {
    /// Lock the page at `phys` and return an RAII guard (Linux `folio_lock`).
    #[track_caller]
    pub fn lock(phys: PhysAddr) -> Self {
        lock_page(phys);
        Self {
            phys,
            armed: true,
            _not_send: core::marker::PhantomData,
        }
    }

    /// Try to lock the page at `phys` without sleeping (Linux `folio_trylock`).
    pub fn try_lock(phys: PhysAddr) -> Option<Self> {
        trylock_page(phys).then(|| Self {
            phys,
            armed: true,
            _not_send: core::marker::PhantomData,
        })
    }

    /// Wrap a page frame whose `PageFlags::LOCKED` bit the caller has already
    /// acquired.
    ///
    /// # Safety
    /// The caller must hold `PageFlags::LOCKED` on `phys` (a valid RAM frame)
    /// and transfer exclusive ownership of that lock to this guard.
    #[inline]
    pub unsafe fn from_locked(phys: PhysAddr) -> Self {
        Self {
            phys,
            armed: true,
            _not_send: core::marker::PhantomData,
        }
    }

    /// Physical address of the locked page frame.
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Physical address of the locked page frame as a raw `u64`.
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.phys.as_u64()
    }

    /// Transfer ownership of `PageFlags::LOCKED` (e.g., to a caller expecting a
    /// locked page or an async bio completion) without unlocking on drop.
    #[inline]
    pub fn disarm(mut self) {
        self.armed = false;
    }

    /// Unlock a refcount-frozen page immediately before `free_frozen` without
    /// waking waiters (no other holder can exist once the refcount is frozen).
    #[inline]
    pub fn unlock_frozen(mut self) {
        self.armed = false;
        if let Some(pg) = phys_to_page(self.phys) {
            pg.unlock();
        }
    }
}

impl Drop for PageGuard {
    fn drop(&mut self) {
        if self.armed {
            unlock_page(self.phys);
        }
    }
}

// ============================================================================
// OwnedFrame & Folio RAII handles
// ============================================================================

/// Direct-map virtual pointer for a physical frame address.
///
/// In host tests with an active [`test_mem::TestMemGuard`], maps into the
/// test's backing RAM buffer so `as_slice`/`as_mut_slice`/`zeroed`/`Gfp::ZERO`
/// work end-to-end without touching kernel virtual addresses.
#[inline]
pub(in crate::mm::alloc) fn frame_virt_ptr(phys: PhysAddr) -> *mut u8 {
    #[cfg(test)]
    if let Some(p) = test_mem::frame_virt_ptr(phys) {
        return p;
    }
    crate::arch::phys_to_virt(phys.as_u64())
}

/// Uniquely-owned physical RAM allocation (`2^order` contiguous 4 KiB frames,
/// defaulting to a single 4 KiB frame for `order == 0`) allocated from
/// `FRAME_ALLOCATOR`.
///
/// Unlike [`Folio`] (which shares a refcounted page-cache/user frame), an
/// `OwnedFrame` holds the sole reference and exclusive access to its bytes
/// (no concurrent mappings or aliases exist). Dropping it frees the frame(s)
/// back to `FRAME_ALLOCATOR`.
///
/// # Invariants
/// - `phys` is aligned to `4096 << order` and refers to a live RAM allocation
///   of `2^order` contiguous frames from `FRAME_ALLOCATOR`.
/// - While `OwnedFrame` is alive, no other reference or mapping aliases its
///   bytes.
#[must_use]
pub struct OwnedFrame {
    phys: PhysAddr,
    order: u32,
}

impl OwnedFrame {
    /// Wrap a newly allocated, uniquely-owned single 4 KiB RAM frame.
    ///
    /// # Safety
    /// - `phys` must be a page-aligned valid RAM frame allocated from
    ///   `FRAME_ALLOCATOR` with refcount 1 and no aliases or mappings.
    /// - Ownership of the frame is transferred to `OwnedFrame`, which will
    ///   call `FRAME_ALLOCATOR.free` on drop.
    #[inline]
    pub unsafe fn from_raw(phys: PhysAddr) -> Self {
        // SAFETY: caller contract for order-0 frame.
        unsafe { Self::from_raw_order(phys, 0) }
    }

    /// Wrap a newly allocated, uniquely-owned single 4 KiB RAM frame given as
    /// a raw `u64` physical address (explicit handoff from hardware/PTEs).
    ///
    /// # Safety
    /// Same as [`OwnedFrame::from_raw`].
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub unsafe fn from_raw_u64(phys: u64) -> Self {
        // SAFETY: caller contract.
        unsafe { Self::from_raw(PhysAddr::new(phys)) }
    }

    /// Wrap a newly allocated, uniquely-owned contiguous block of `2^order`
    /// RAM frames.
    ///
    /// # Safety
    /// - `order <= MAX_ORDER`.
    /// - `phys` must be aligned to `4096 << order` and refer to a live
    ///   contiguous block of `2^order` RAM frames allocated from
    ///   `FRAME_ALLOCATOR::alloc_pages(order, ..)` with refcount 1 and no
    ///   aliases or mappings.
    /// - Ownership is transferred to `OwnedFrame`, which will release the
    ///   block on drop.
    #[inline]
    pub unsafe fn from_raw_order(phys: PhysAddr, order: u32) -> Self {
        debug_assert!(
            order <= crate::mm::alloc::page_alloc::MAX_ORDER,
            "OwnedFrame::from_raw_order: order {order} exceeds MAX_ORDER"
        );
        let align_mask = (crate::mm::PAGE_SIZE << order) - 1;
        debug_assert_eq!(
            phys.as_u64() & align_mask,
            0,
            "OwnedFrame::from_raw_order: unaligned phys"
        );
        debug_assert!(
            phys_to_page(phys).is_some(),
            "OwnedFrame::from_raw_order: invalid phys"
        );
        Self { phys, order }
    }

    /// Physical address of the first frame in this allocation.
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Physical address as a raw `u64`.
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.phys.as_u64()
    }

    /// Buddy order of this allocation (`0` = 4 KiB single frame).
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn order(&self) -> u32 {
        self.order
    }

    /// Total byte length of this allocation (`4096 << order`).
    #[inline]
    pub fn size(&self) -> usize {
        1usize << (PAGE_SHIFT + self.order)
    }

    /// Shared view of the frame(s)' bytes through the direct map.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: type invariant guarantees `phys` is a live, direct-mapped
        // RAM block of `self.size()` bytes with no concurrent writers while
        // `&self` is borrowed (uses `from_raw_parts` so concurrent shared
        // `&OwnedFrame` readers never materialize aliasing `&mut [u8]`).
        unsafe { core::slice::from_raw_parts(frame_virt_ptr(self.phys).cast_const(), self.size()) }
    }

    /// Alias for [`OwnedFrame::as_bytes`].
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.as_bytes()
    }

    /// Exclusive mutable view of the frame(s)' bytes through the direct map.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: type invariant guarantees `phys` is a live, exclusively owned
        // RAM block of `self.size()` bytes and `&mut self` proves unique access.
        unsafe { core::slice::from_raw_parts_mut(frame_virt_ptr(self.phys), self.size()) }
    }

    /// Alias for [`OwnedFrame::as_bytes_mut`].
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.as_bytes_mut()
    }

    /// Zero all bytes of the allocation.
    #[inline]
    pub fn clear(&mut self) {
        self.as_bytes_mut().fill(0);
    }

    /// Zero all bytes and return `self` (fluent constructor helper).
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn zeroed(mut self) -> Self {
        self.clear();
        self
    }

    /// Consume the handle without freeing and return the physical address.
    #[inline]
    pub fn into_raw(self) -> PhysAddr {
        let this = core::mem::ManuallyDrop::new(self);
        this.phys
    }

    /// Consume the handle without freeing and return the physical address as `u64`.
    #[inline]
    pub fn into_raw_u64(self) -> u64 {
        self.into_raw().as_u64()
    }
}

impl Drop for OwnedFrame {
    #[inline]
    fn drop(&mut self) {
        #[cfg(test)]
        if test_mem::free_pages(self.phys.as_u64(), self.order) {
            return;
        }
        if self.order == 0 {
            crate::FRAME_ALLOCATOR.free(self.phys.as_u64());
        } else {
            crate::FRAME_ALLOCATOR.free_pages(self.phys.as_u64(), self.order);
        }
    }
}

/// Owned reference to a live, pinned, writable user/page-cache RAM frame or
/// compound folio (Linux `struct folio` refcount). Dropping releases one
/// reference via `FRAME_ALLOCATOR.decref`.
///
/// Because a `Folio` can only be constructed for a live, writable user or
/// page-cache frame (never slab, page-table, kernel data, or non-vmemmap
/// addresses), locking it yields a [`FolioLock`] / [`LockedFolio`] whose
/// `zero_range` / `zero_all` / `zero_from` methods are safe.
#[must_use = "dropping a Folio immediately releases its page reference"]
pub struct Folio {
    phys: PhysAddr,
}

impl Folio {
    /// Wrap a physical address whose caller transfers one owned
    /// `FRAME_ALLOCATOR` reference on a live, writable user/page-cache frame.
    ///
    /// # Safety
    /// - `phys` must be a page-aligned valid RAM frame
    ///   (`phys_to_page(phys).is_some()`) dedicated to user or page-cache data
    ///   (never kernel slab/page tables).
    /// - The caller transfers one owned reference count that `Drop` will
    ///   release via `FRAME_ALLOCATOR.decref`.
    #[inline]
    pub unsafe fn from_raw(phys: PhysAddr) -> Self {
        debug_assert_eq!(
            phys.as_u64() & (crate::mm::PAGE_SIZE - 1),
            0,
            "Folio::from_raw: unaligned phys"
        );
        debug_assert!(
            phys_to_page(phys).is_some(),
            "Folio::from_raw: invalid phys"
        );
        Self { phys }
    }

    /// Physical address of this folio frame.
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Physical address of this folio frame as a raw `u64`.
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.phys.as_u64()
    }

    /// Head [`Page`] descriptor of this folio.
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn page(&self) -> &'static Page {
        phys_to_page(self.phys).expect("Folio invariant: valid RAM frame")
    }

    /// Typed page flags of this folio (`Acquire`).
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn flags(&self) -> PageFlags {
        self.page().flags()
    }

    /// Compound order of this folio (`0` for a 4 KiB base page).
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn order(&self) -> u32 {
        self.page().compound_order()
    }

    /// Number of 4 KiB base pages in this folio (`1 << order`).
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn nr_pages(&self) -> usize {
        1usize << self.order()
    }

    /// Current reference count (`Acquire`).
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn refcount(&self) -> u32 {
        self.page().refcount()
    }

    /// Current user PTE mapcount.
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn mapcount(&self) -> u32 {
        self.page().mapcount()
    }

    /// Raw page-cache `AddressSpace` mapping key (`0` if unmapped).
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn mapping(&self) -> u64 {
        self.page().mapping_key()
    }

    /// Page index within the folio's mapping.
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn index(&self) -> u64 {
        self.page().index()
    }

    /// Filesystem private data attached to this folio, if `PageFlags::PRIVATE`
    /// is set.
    #[cfg_attr(not(test), expect(dead_code, reason = "Folio metadata view API"))]
    #[inline]
    pub fn private(&self) -> Option<u64> {
        self.page().private_data()
    }

    /// Take an additional reference on this folio, returning a new owned
    /// [`Folio`] handle (Linux `folio_get`), or `None` if the reference count
    /// could not be incremented.
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn try_clone(&self) -> Option<Self> {
        #[cfg(test)]
        let ok = test_mem::incref(self.phys.as_u64())
            .unwrap_or_else(|| crate::FRAME_ALLOCATOR.incref(self.phys.as_u64()));
        #[cfg(not(test))]
        let ok = crate::FRAME_ALLOCATOR.incref(self.phys.as_u64());
        // SAFETY: `self` is a valid `Folio` and `incref` just acquired one
        // additional owned reference.
        ok.then(|| unsafe { Self::from_raw(self.phys) })
    }

    /// Alias for [`Folio::try_clone`] (Linux `folio_get`).
    #[cfg_attr(not(test), expect(dead_code, reason = "Commit 4.5b caller migration"))]
    #[inline]
    pub fn get(&self) -> Option<Self> {
        self.try_clone()
    }

    /// Consume this `Folio` and transfer its owned reference count (e.g., to a
    /// PTE or `free_frozen`) without calling `decref`.
    #[inline]
    pub fn into_raw(self) -> PhysAddr {
        let phys = self.phys;
        core::mem::forget(self);
        phys
    }

    /// Consume this `Folio` and transfer its owned reference count as a `u64`.
    #[inline]
    pub fn into_raw_u64(self) -> u64 {
        self.into_raw().as_u64()
    }

    /// Copy bytes out of `[off, off + dst.len())` using volatile reads, sound
    /// even if a userspace mapping concurrently writes to the folio.
    #[inline]
    pub fn copy_out(&self, off: usize, dst: &mut [u8]) {
        assert!(
            off.checked_add(dst.len())
                .is_some_and(|end| end <= 1 << PAGE_SHIFT),
            "Folio::copy_out out of bounds: off={off} len={}",
            dst.len()
        );
        // SAFETY: `self` owns a live reference to a page-aligned RAM frame
        // (type invariant), and `[off, off + dst.len())` is in bounds.
        unsafe { copy_from_frame_racy(dst, self.phys, off) };
    }

    /// Lock this folio (`PageFlags::LOCKED`) while borrowing its reference.
    #[track_caller]
    #[inline]
    pub fn lock(&self) -> FolioLock<'_> {
        FolioLock {
            guard: PageGuard::lock(self.phys),
            _folio: core::marker::PhantomData,
        }
    }

    /// Lock this folio (`PageFlags::LOCKED`), returning a [`LockedFolio`] that
    /// owns both the lock and the reference (unlocking before `decref` on drop).
    #[track_caller]
    #[inline]
    pub fn lock_owned(self) -> LockedFolio {
        let lock = FolioLock {
            guard: PageGuard::lock(self.phys),
            _folio: core::marker::PhantomData,
        };
        LockedFolio { lock, folio: self }
    }

    /// Try to lock this folio (`PageFlags::LOCKED`) without sleeping; returns
    /// `Err(self)` on contention so the caller retains the reference.
    #[inline]
    pub fn try_lock_owned(self) -> Result<LockedFolio, Self> {
        match PageGuard::try_lock(self.phys) {
            Some(guard) => Ok(LockedFolio {
                lock: FolioLock {
                    guard,
                    _folio: core::marker::PhantomData,
                },
                folio: self,
            }),
            None => Err(self),
        }
    }
}

impl Drop for Folio {
    fn drop(&mut self) {
        #[cfg(test)]
        if test_mem::decref(self.phys.as_u64()) {
            return;
        }
        crate::FRAME_ALLOCATOR.decref(self.phys.as_u64());
    }
}

/// Guard holding `PageFlags::LOCKED` on a live, pinned user/page-cache [`Folio`].
///
/// Proves both exclusive `PageFlags::LOCKED` ownership and a writable
/// user/page-cache RAM frame, so [`Self::zero_range`], [`Self::zero_all`], and
/// [`Self::zero_from`] are safe.
#[must_use = "dropping a FolioLock immediately unlocks the page"]
pub struct FolioLock<'a> {
    guard: PageGuard,
    _folio: core::marker::PhantomData<&'a Folio>,
}

impl<'a> FolioLock<'a> {
    /// Wrap an existing `PageGuard` known to lock a live, pinned user or
    /// page-cache frame (e.g., an isolated page under reclaim).
    ///
    /// # Safety
    /// The guarded frame must be a page-aligned, live, pinned user/page-cache
    /// RAM frame meant to be written (never slab, page-table, or unmapped
    /// memory) for the entire lifetime `'a`.
    #[inline]
    pub unsafe fn from_locked_guard(guard: PageGuard) -> Self {
        debug_assert_eq!(
            guard.phys_u64() & (crate::mm::PAGE_SIZE - 1),
            0,
            "FolioLock::from_locked_guard: unaligned phys"
        );
        Self {
            guard,
            _folio: core::marker::PhantomData,
        }
    }

    /// Physical address of the locked folio frame.
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.guard.phys()
    }

    /// Physical address of the locked folio frame as a raw `u64`.
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.guard.phys_u64()
    }

    /// Zero `[off, off + len)` of this locked folio using volatile stores
    /// (safe even while user mappings may read the page; Linux
    /// `folio_zero_range`). Panics if the range exceeds `PAGE_SIZE`.
    #[inline]
    pub fn zero_range(&self, off: usize, len: usize) {
        assert!(
            off.checked_add(len)
                .is_some_and(|end| end <= 1 << PAGE_SHIFT),
            "FolioLock::zero_range out of bounds: off={off} len={len}"
        );
        if len == 0 {
            return;
        }
        // SAFETY: `FolioLock` proves both `PageFlags::LOCKED` and a pinned,
        // writable user/page-cache RAM frame (`Folio` invariant), and
        // `[off, off + len)` was bounds-checked against `PAGE_SIZE`.
        unsafe { zero_frame_racy(self.guard.phys(), off, len) };
    }

    /// Zero this entire locked folio (`[0, PAGE_SIZE)`).
    #[inline]
    pub fn zero_all(&self) {
        self.zero_range(0, 1 << PAGE_SHIFT);
    }

    /// Zero `[from, PAGE_SIZE)` of this locked folio.
    #[inline]
    pub fn zero_from(&self, from: usize) {
        assert!(
            from <= 1 << PAGE_SHIFT,
            "FolioLock::zero_from out of bounds: from={from}"
        );
        self.zero_range(from, (1 << PAGE_SHIFT) - from);
    }

    /// Copy `src` into `[off, off + src.len())` of this locked folio using
    /// volatile writes, sound even if mapped in userspace.
    #[inline]
    pub fn copy_in(&self, off: usize, src: &[u8]) {
        assert!(
            off.checked_add(src.len())
                .is_some_and(|end| end <= 1 << PAGE_SHIFT),
            "FolioLock::copy_in out of bounds: off={off} len={}",
            src.len()
        );
        // SAFETY: `self` holds `PageFlags::LOCKED` on a live, page-aligned
        // user/page-cache RAM frame (type invariant), and `[off, off + src.len())`
        // is in bounds.
        unsafe { copy_to_frame_racy(self.guard.phys(), off, src) };
    }

    /// Direct-map virtual pointer to the start of this locked folio frame
    /// (for C-ABI module callbacks such as `read_inline_page`).
    #[inline]
    pub fn virt_mut_ptr(&self) -> *mut u8 {
        frame_virt_ptr(self.guard.phys())
    }

    /// Transfer ownership of `PageFlags::LOCKED` (e.g., to an async bio
    /// completion) without unlocking on drop.
    #[inline]
    pub fn disarm(self) {
        self.guard.disarm();
    }

    /// Unlock a refcount-frozen page immediately before `free_frozen` without
    /// waking waiters.
    #[inline]
    pub fn unlock_frozen(self) {
        self.guard.unlock_frozen();
    }
}

/// Owned, locked [`Folio`]: holds both `PageFlags::LOCKED` and one
/// `FRAME_ALLOCATOR` reference. Dropping unlocks `PageFlags::LOCKED` **first**
/// and releases the page reference **second**.
#[must_use = "dropping a LockedFolio unlocks and releases the folio"]
pub struct LockedFolio {
    // Field order is load-bearing: `lock` drops before `folio`.
    lock: FolioLock<'static>,
    folio: Folio,
}

impl LockedFolio {
    /// Wrap a physical address whose caller transfers both one owned
    /// `FRAME_ALLOCATOR` reference and exclusive `PageFlags::LOCKED` ownership
    /// on a live, writable user/page-cache RAM frame.
    ///
    /// # Safety
    /// Same as [`Folio::from_raw`], plus the caller must already hold
    /// `PageFlags::LOCKED` on `phys` and transfer ownership of that lock here.
    #[inline]
    pub unsafe fn from_locked_raw(phys: PhysAddr) -> Self {
        // SAFETY: caller contract.
        let folio = unsafe { Folio::from_raw(phys) };
        // SAFETY: caller contract.
        let guard = unsafe { PageGuard::from_locked(phys) };
        Self {
            lock: FolioLock {
                guard,
                _folio: core::marker::PhantomData,
            },
            folio,
        }
    }

    /// Physical address of this locked folio frame as a raw `u64`.
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.folio.phys_u64()
    }

    /// Borrow the locked folio proof (`&FolioLock<'_>`).
    #[inline]
    pub fn as_lock(&self) -> &FolioLock<'_> {
        &self.lock
    }

    /// Zero `[off, off + len)` of this locked folio (Linux `folio_zero_range`).
    #[inline]
    pub fn zero_range(&self, off: usize, len: usize) {
        self.lock.zero_range(off, len);
    }

    /// Zero this entire locked folio (`[0, PAGE_SIZE)`).
    #[inline]
    pub fn zero_all(&self) {
        self.lock.zero_all();
    }

    /// Zero `[from, PAGE_SIZE)` of this locked folio.
    #[inline]
    pub fn zero_from(&self, from: usize) {
        self.lock.zero_from(from);
    }

    /// Copy `src` into `[off, off + src.len())` of this locked folio.
    #[inline]
    pub fn copy_in(&self, off: usize, src: &[u8]) {
        self.lock.copy_in(off, src);
    }

    /// Unlock `PageFlags::LOCKED` and return the still-referenced [`Folio`].
    #[inline]
    pub fn unlock(self) -> Folio {
        let Self { lock, folio } = self;
        drop(lock);
        folio
    }

    /// Pass ownership of `PageFlags::LOCKED` (as a [`FolioLock`] scoped to
    /// `&folio`) to `f` (e.g., `Aops::read_folio`), returning the
    /// still-referenced [`Folio`] and `f`'s result.
    #[inline]
    pub fn consume_lock<R>(self, f: impl FnOnce(FolioLock<'_>) -> R) -> (Folio, R) {
        let Self { lock, folio } = self;
        let r = f(lock);
        (folio, r)
    }

    /// Transfer the owned `FRAME_ALLOCATOR` reference (e.g., to a newly
    /// installed PTE) while returning the armed [`PageGuard`] so the caller
    /// can keep `PageFlags::LOCKED` held across PTE installation.
    #[inline]
    pub fn into_raw_and_guard(self) -> (u64, PageGuard) {
        let Self { lock, folio } = self;
        (folio.into_raw_u64(), lock.guard)
    }
}

// ============================================================================
// Page contents (Linux clear_page, copy_page, kmap_local_page)
// ============================================================================

/// The bytes of the 4KB page frame at `phys`, through the direct map
///
/// # Safety
/// `phys` is a RAM frame the caller may access for `'a`: it owns it,
/// holds its page lock, or keeps it referenced while no one else writes
/// it; and no other reference to its bytes is alive meanwhile.
#[inline]
unsafe fn frame_bytes<'a>(phys: PhysAddr) -> &'a mut [u8] {
    // SAFETY: a direct-mapped RAM frame; exclusivity is the caller's
    unsafe { core::slice::from_raw_parts_mut(frame_virt_ptr(phys), 1 << PAGE_SHIFT) }
}

/// Zero the page frame at `phys` (Linux `clear_page`)
///
/// # Safety
/// `phys` is a direct-mapped RAM frame the caller has exclusive write access to
/// for this call, with no other live references to its bytes.
#[inline]
pub unsafe fn clear_page(phys: PhysAddr) {
    // SAFETY: the caller's contract
    unsafe { frame_bytes(phys) }.fill(0);
}

/// Copy the page frame `src` to `dst` (Linux `copy_page`)
///
/// # Safety
/// `dst` is a direct-mapped RAM frame with exclusive write access; `src` is a
/// different live RAM frame that no one writes meanwhile.
#[inline]
pub unsafe fn copy_page(dst: PhysAddr, src: PhysAddr) {
    debug_assert_ne!(dst, src);
    // SAFETY: the caller's contract; `src` is read-only and disjoint from `dst`
    let src_bytes =
        unsafe { core::slice::from_raw_parts(frame_virt_ptr(src).cast_const(), 1 << PAGE_SHIFT) };
    // SAFETY: the caller's contract; `dst` is exclusively owned and disjoint from `src`
    unsafe { frame_bytes(dst) }.copy_from_slice(src_bytes);
}

/// Copy the page frame `src`, which another party (user space, a
/// device) may write meanwhile, to `dst` (Linux `copy_user_highpage` of a
/// shared kernel page): word by word with volatile reads, so a racing
/// write gives some mix of old and new bytes, never undefined behavior
///
/// # Safety
/// `dst` is a direct-mapped RAM frame with exclusive write access; `src` is a
/// different RAM frame that stays allocated meanwhile.
pub unsafe fn copy_page_racy(dst: PhysAddr, src: PhysAddr) {
    debug_assert_ne!(dst, src);
    let words = (1usize << PAGE_SHIFT) / 8;
    let s = frame_virt_ptr(src).cast::<u64>();
    let d = frame_virt_ptr(dst).cast::<u64>();
    for i in 0..words {
        // SAFETY: word `i` of two allocated RAM frames (the caller's
        // contract), page-aligned; `dst` is the caller's alone
        unsafe { d.add(i).write(s.add(i).read_volatile()) };
    }
}

/// Copy `src` to byte `off` of the frame `phys`, which user space may
/// access meanwhile (a pinned user page): volatile byte stores, so a
/// racing access sees some mix of old and new bytes, never undefined
/// behavior (Linux `copy_to_page` over a kmap)
///
/// # Safety
/// `phys` is a RAM frame kept allocated meanwhile (pinned) and meant to
/// be written (no kernel data); `[off, off + src.len())` lies in it.
pub unsafe fn copy_to_frame_racy(phys: PhysAddr, off: usize, src: &[u8]) {
    debug_assert!(off + src.len() <= 1 << PAGE_SHIFT);
    let d = frame_virt_ptr(phys).wrapping_add(off);
    for (i, &b) in src.iter().enumerate() {
        // SAFETY: byte `off + i` of the frame, in it (the caller's
        // contract); volatile: another party may access it
        unsafe { d.add(i).write_volatile(b) };
    }
}

/// Zero `len` bytes of the frame `phys` at `off`, which a mapping may
/// access meanwhile (Linux `folio_zero_range`, `memzero_page`): volatile
/// byte stores, as `copy_to_frame_racy`
///
/// # Safety
/// `phys` is a RAM frame kept allocated meanwhile (a page-cache page
/// locked or under its locked buffer's I/O, a pinned page) and meant
/// to be written (no kernel data); `[off, off + len)` lies in it.
pub unsafe fn zero_frame_racy(phys: PhysAddr, off: usize, len: usize) {
    const Z: [u8; 64] = [0; 64];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(Z.len());
        // SAFETY: the frame and range are the caller's (contract above)
        unsafe { copy_to_frame_racy(phys, off + done, &Z[..n]) };
        done += n;
    }
}

/// Fill `dst` from byte `off` of the frame `phys`, which user space may
/// write meanwhile: volatile byte loads (as `copy_to_frame_racy`)
///
/// # Safety
/// `phys` is a RAM frame kept allocated meanwhile (pinned);
/// `[off, off + dst.len())` lies in it.
pub unsafe fn copy_from_frame_racy(dst: &mut [u8], phys: PhysAddr, off: usize) {
    debug_assert!(off + dst.len() <= 1 << PAGE_SHIFT);
    let s = frame_virt_ptr(phys).wrapping_add(off);
    for (i, b) in dst.iter_mut().enumerate() {
        // SAFETY: byte `off + i` of the frame, in it (the caller's
        // contract)
        *b = unsafe { s.add(i).read_volatile() };
    }
}

/// Release a mapping word taken off a page: an `anon_vma` reference
pub fn put_mapping(word: u64) {
    if word & 1 != 0 && word & !1 != 0 {
        // SAFETY: anonymous mappings hold one reference (`set_anon_mapping`)
        unsafe { Arc::decrement_strong_count((word & !1) as *const AnonVma) };
    }
}

// ============================================================================
// vmemmap
// ============================================================================

/// Pfns per memory section (128MB, Linux `SECTION_SIZE_BITS` 27)
pub const SECTION_PFNS: u64 = 1 << (27 - PAGE_SHIFT);

/// Physical address bits the memory map covers (Linux x86-64
/// `MAX_PHYSMEM_BITS` 46)
const MAX_PHYS_BITS: u32 = 46;

const NR_SECTIONS: usize = 1 << (MAX_PHYS_BITS - 27);

/// Sections whose struct pages are mapped (set at boot, read lock-free)
static SECTIONS: [AtomicU64; NR_SECTIONS / 64] = [const { AtomicU64::new(0) }; NR_SECTIONS / 64];

/// Last pfn + 1 the memory map covers
pub const MAX_PFN: u64 = 1 << (MAX_PHYS_BITS - PAGE_SHIFT);

/// The pfn has a struct page (Linux `pfn_valid`)
#[inline]
pub fn pfn_valid(pfn: Pfn) -> bool {
    let sec = (pfn.as_u64() / SECTION_PFNS) as usize;
    sec < NR_SECTIONS && SECTIONS[sec / 64].load(Ordering::Acquire) & (1 << (sec % 64)) != 0
}

/// The struct page of `pfn`, which must be valid (checked: one bitmap
/// test keeps this safe fn from reading unmapped memory)
#[inline]
pub fn pfn_to_page(pfn: Pfn) -> &'static Page {
    assert!(pfn_valid(pfn), "pfn_to_page: invalid pfn {pfn:#x}");
    // SAFETY: the memory map of a valid pfn's section is mapped for good
    unsafe { &*((crate::arch::paging::VMEMMAP_START + pfn.as_u64() * 64) as *const Page) }
}

/// The pfn of a struct page of the memory map (Linux `page_to_pfn`)
#[inline]
pub fn page_to_pfn(pg: &Page) -> Pfn {
    Pfn::new((core::ptr::from_ref(pg) as u64 - crate::arch::paging::VMEMMAP_START) / 64)
}

/// The struct page of the frame at `phys`, if it has one
#[inline]
pub fn phys_to_page(phys: PhysAddr) -> Option<&'static Page> {
    #[cfg(test)]
    if let Some(pg) = test_mem::phys_to_page(phys) {
        return Some(pg);
    }
    let pfn = phys.pfn();
    pfn_valid(pfn).then(|| pfn_to_page(pfn))
}

/// Bytes of one section's struct pages: one 2MB block
const SECTION_MAP: u64 = SECTION_PFNS * 64;
const _: () = assert!(SECTION_MAP == 2 << 20 && core::mem::size_of::<Page>() == 64);

/// Fill the `len` bytes of fresh boot memory at `pa` with struct pages
fn init_pages(pa: u64, len: u64) {
    let p = crate::arch::phys_to_virt(pa).cast::<Page>();
    for i in 0..(len as usize / core::mem::size_of::<Page>()) {
        // SAFETY: fresh memory for that many struct pages
        unsafe { p.add(i).write(Page::new()) };
    }
}

/// A zeroed boot frame for the memory map's page tables
fn zeroed_frame() -> u64 {
    let pa = crate::mm::alloc::memblock::alloc(4096, 4096);
    // SAFETY: a fresh memblock frame, reached through the direct map
    unsafe { core::ptr::write_bytes(crate::arch::phys_to_virt(pa), 0, 4096) };
    pa
}

/// The first section after `after` (from 0 for None) that holds RAM of
/// the sorted `ranges` (Linux `for_each_present_section_nr`)
fn next_section(ranges: &[crate::mm::alloc::memblock::Range], after: Option<u64>) -> Option<u64> {
    let from = after.map_or(0, |s| s + 1);
    ranges.iter().find_map(|r| {
        let first = (r.base >> PAGE_SHIFT) / SECTION_PFNS;
        let last = (r.end >> PAGE_SHIFT).min(MAX_PFN).div_ceil(SECTION_PFNS);
        let sec = first.max(from);
        (sec < last).then_some(sec)
    })
}

/// The next RAM section of memblock after `after` (the lock is dropped
/// before the caller allocates from memblock)
fn next_ram_section(after: Option<u64>) -> Option<u64> {
    next_section(
        crate::mm::alloc::memblock::MEMBLOCK.lock().memory.ranges(),
        after,
    )
}

/// Map and initialize the struct pages of every section holding RAM
/// (Linux `sparse_init` + `memmap_init`): every page starts reserved; the
/// page allocator frees what memblock left free. Boot CPU, before SMP
/// and before memblock's free ranges are handed out.
pub fn vmemmap_init() {
    let mut cur = None;
    while let Some(sec) = next_ram_section(cur) {
        cur = Some(sec);
        let va = crate::arch::paging::VMEMMAP_START + sec * SECTION_MAP;
        // One 2MB block per section if memblock has one, else 4KB pages
        // (Linux vmemmap_populate_hugepages, falling back to
        // vmemmap_populate_basepages)
        let block = crate::mm::alloc::memblock::MEMBLOCK
            .lock()
            .alloc(SECTION_MAP, SECTION_MAP);
        if let Some(pa) = block {
            init_pages(pa, SECTION_MAP);
            // SAFETY: boot CPU, before SMP; the vmemmap range is unused
            unsafe { crate::mm::pgtable::swapper::map_pmd(va, pa, &mut zeroed_frame) };
        } else {
            for off in (0..SECTION_MAP).step_by(4096) {
                let pa = crate::mm::alloc::memblock::alloc(4096, 4096);
                init_pages(pa, 4096);
                // SAFETY: as above
                unsafe { crate::mm::pgtable::swapper::map_page(va + off, pa, &mut zeroed_frame) };
            }
        }
        let s = sec as usize;
        SECTIONS[s / 64].fetch_or(1 << (s % 64), Ordering::Release);
    }
}

// ============================================================================
// Host-test RAM / vmemmap / FrameAllocator harness
// ============================================================================

#[cfg(test)]
pub(in crate::mm::alloc) mod test_mem {
    use super::*;
    use crate::mm::alloc::frame_alloc::FrameAllocator;
    use core::cell::RefCell;

    struct ActiveCtx {
        alloc: *const FrameAllocator,
        pages: *const Page,
        ram: *mut u8,
        base_phys: u64,
        nr_pages: usize,
    }

    std::thread_local! {
        static CTX: RefCell<Option<ActiveCtx>> = const { RefCell::new(None) };
    }

    /// Scoped host-test RAM + vmemmap + [`FrameAllocator`] harness so
    /// [`OwnedFrame`], [`Folio`], [`phys_to_page`], and [`frame_virt_ptr`]
    /// work end-to-end in host unit tests without kernel direct mappings.
    pub(crate) struct TestMemGuard {
        alloc: alloc::boxed::Box<FrameAllocator>,
        _pages: alloc::vec::Vec<Page>,
        _ram: alloc::vec::Vec<u8>,
    }

    impl TestMemGuard {
        pub(crate) fn new(base_phys: u64, nr_pages: usize) -> Self {
            assert_eq!(base_phys & ((1 << PAGE_SHIFT) - 1), 0);
            let pages: alloc::vec::Vec<Page> = (0..nr_pages).map(|_| Page::new()).collect();
            let mut ram = alloc::vec![0xA5u8; nr_pages << PAGE_SHIFT];
            let alloc = alloc::boxed::Box::new(FrameAllocator::new_test());
            let base_pfn = base_phys >> PAGE_SHIFT;
            let map = (pages.as_ptr() as usize).wrapping_sub(base_pfn as usize * 64);
            alloc.init_at(map, base_phys, (nr_pages as u64) << PAGE_SHIFT);
            // Keep frame 0 reserved (like `frame_alloc::tests::fa`)
            alloc.free_range(
                base_phys + (1 << PAGE_SHIFT),
                base_phys + ((nr_pages as u64) << PAGE_SHIFT),
            );
            alloc.init_done();
            alloc.clear_wmarks_for_test();

            let ctx = ActiveCtx {
                alloc: core::ptr::from_ref(&*alloc),
                pages: pages.as_ptr(),
                ram: ram.as_mut_ptr(),
                base_phys,
                nr_pages,
            };
            CTX.with(|c| {
                assert!(c.borrow().is_none(), "nested TestMemGuard not supported");
                *c.borrow_mut() = Some(ctx);
            });
            Self {
                alloc,
                _pages: pages,
                _ram: ram,
            }
        }

        pub(crate) fn alloc(&self) -> &FrameAllocator {
            &self.alloc
        }
    }

    impl Drop for TestMemGuard {
        fn drop(&mut self) {
            CTX.with(|c| {
                *c.borrow_mut() = None;
            });
        }
    }

    pub(super) fn phys_to_page(phys: PhysAddr) -> Option<&'static Page> {
        CTX.with(|c| {
            let borrow = c.borrow();
            let ctx = borrow.as_ref()?;
            let off = phys.as_u64().checked_sub(ctx.base_phys)?;
            let idx = (off >> PAGE_SHIFT) as usize;
            if idx >= ctx.nr_pages {
                return None;
            }
            // SAFETY: `ctx.pages` points into the live `Vec<Page>` owned by the
            // active `TestMemGuard` on this thread; tests never retain `&Page`
            // past the guard's scope.
            Some(unsafe { &*ctx.pages.add(idx) })
        })
    }

    pub(super) fn frame_virt_ptr(phys: PhysAddr) -> Option<*mut u8> {
        CTX.with(|c| {
            let borrow = c.borrow();
            let ctx = borrow.as_ref()?;
            let off = phys.as_u64().checked_sub(ctx.base_phys)?;
            let byte_off = off as usize;
            if byte_off >= (ctx.nr_pages << PAGE_SHIFT) {
                return None;
            }
            // SAFETY: `byte_off < ctx.nr_pages << PAGE_SHIFT`, within `_ram`.
            Some(unsafe { ctx.ram.add(byte_off) })
        })
    }

    pub(super) fn free_pages(phys: u64, order: u32) -> bool {
        CTX.with(|c| {
            let borrow = c.borrow();
            let Some(ctx) = borrow.as_ref() else {
                return false;
            };
            // SAFETY: `ctx.alloc` points to the live boxed `FrameAllocator`
            // owned by the active `TestMemGuard` on this thread.
            let a = unsafe { &*ctx.alloc };
            if order == 0 {
                a.free(phys);
            } else {
                a.free_pages(phys, order);
            }
            true
        })
    }

    pub(super) fn decref(phys: u64) -> bool {
        CTX.with(|c| {
            let borrow = c.borrow();
            let Some(ctx) = borrow.as_ref() else {
                return false;
            };
            // SAFETY: `ctx.alloc` points to the live boxed `FrameAllocator`
            // owned by the active `TestMemGuard` on this thread.
            let a = unsafe { &*ctx.alloc };
            a.decref(phys);
            true
        })
    }

    pub(super) fn incref(phys: u64) -> Option<bool> {
        CTX.with(|c| {
            let borrow = c.borrow();
            let ctx = borrow.as_ref()?;
            // SAFETY: `ctx.alloc` points to the live boxed `FrameAllocator`
            // owned by the active `TestMemGuard` on this thread.
            let a = unsafe { &*ctx.alloc };
            Some(a.incref(phys))
        })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page_alloc::Gfp;

    /// Every RAM section is visited once, ascending, however many there
    /// are (40GB: 320 sections; a fixed 256-entry list panicked)
    #[test]
    fn sections_of_large_memory() {
        use crate::mm::alloc::memblock::Range;
        const GB: u64 = 1 << 30;
        let ranges = [
            Range {
                base: 0x1000,
                end: 0x9f000,
            },
            Range {
                base: 1 << 20,
                end: 3 * GB,
            },
            Range {
                base: 4 * GB,
                end: 41 * GB + 4096,
            },
        ];
        let mut secs = Vec::new();
        let mut cur = None;
        while let Some(s) = next_section(&ranges, cur) {
            secs.push(s);
            cur = Some(s);
        }
        // 0..24 (3GB), 32..328 (4GB..41GB) and the page past 41GB
        let want: Vec<u64> = (0..24).chain(32..329).collect();
        assert_eq!(secs, want);
    }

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
        let got = page.get_anon_vma().unwrap();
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
        put_mapping(page.free_prepare());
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
        put_mapping(m);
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
        assert!(p.is_tail());
        assert_eq!(b.compound_head_pfn(), 0x100);
        b.split_tail(PageFlags::SWAPBACKED, 2, 0x4001);
        assert!(!p.is_tail());
        assert!(p.is_swapbacked());
        assert_eq!(p.refcount(), 2);
        assert_eq!(p.memcg_id(), 0x4001);
        p.set_memcg_id(0x8002);
        assert_eq!(p.memcg_id(), 0x8002);

        // SlabPage view: checked access, freelist, inuse, links, cache ptr
        let sp = Page::new();
        sp.clear_flag(PageFlags::RESERVED);
        assert!(sp.try_as_slab().is_none());
        let slab = sp.init_slab(0xDEAD_BEE0, 0xCAFE_0000);
        assert!(sp.is_slab());
        assert!(sp.try_as_slab().is_some());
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
        assert!(sp.try_as_slab().is_none());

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
        assert_eq!(pt.ptl().load(Ordering::Relaxed), 0);
        pt.set_deposit_head(42);
        assert_eq!(pt.deposit_head(), 42);
        assert_eq!(pt.take_deposit_head(), 42);
        assert_eq!(pt.deposit_head(), 0);
        pt.set_deposit_next(99);
        assert_eq!(pt.take_deposit_next(), 99);
        assert_eq!(pt.take_deposit_next(), 0);
    }

    #[test]
    fn owned_frame_raii_lifecycle_and_orders() {
        const BASE: u64 = 0x4020_0000;
        let guard = test_mem::TestMemGuard::new(BASE, 64);
        let fa = guard.alloc();
        let initial_free = fa.free_frames();
        assert_eq!(initial_free, 63);

        // Single 4 KiB frame: alloc, mutate via slice, zeroed(), RAII drop
        {
            let mut f = fa.alloc_frame().expect("alloc_frame");
            assert_eq!(f.order(), 0);
            assert_eq!(f.size(), 4096);
            assert_eq!(fa.free_frames(), initial_free - 1);
            assert_eq!(f.as_slice()[0], 0xA5);
            f.as_mut_slice()[0] = 0x42;
            assert_eq!(f.as_slice()[0], 0x42);
            let f = f.zeroed();
            assert!(f.as_slice().iter().all(|&b| b == 0));
        }
        assert_eq!(fa.free_frames(), initial_free);

        // alloc_zeroed_frame zeroes backing RAM automatically
        {
            let f = fa.alloc_zeroed_frame().expect("alloc_zeroed_frame");
            assert!(f.as_slice().iter().all(|&b| b == 0));
            assert_eq!(fa.free_frames(), initial_free - 1);
        }
        assert_eq!(fa.free_frames(), initial_free);

        // Explicit ownership handoff: into_raw_u64() -> from_raw_u64()
        let raw_phys = {
            let f = fa.alloc_frame_gfp(Gfp::KERNEL).expect("alloc_frame_gfp");
            let p = f.phys();
            assert_eq!(p.as_u64(), f.phys_u64());
            f.into_raw_u64()
        };
        assert_eq!(fa.free_frames(), initial_free - 1);
        {
            // SAFETY: `raw_phys` came from `OwnedFrame::into_raw_u64()` above.
            let reclaimed = unsafe { OwnedFrame::from_raw_u64(raw_phys) };
            assert_eq!(reclaimed.phys_u64(), raw_phys);
        }
        assert_eq!(fa.free_frames(), initial_free);

        // Multi-page order-2 allocation (4 contiguous frames = 16 KiB)
        {
            let mut blk = fa.alloc_order(2, Gfp::KERNEL).expect("alloc_order(2)");
            assert_eq!(blk.order(), 2);
            assert_eq!(blk.size(), 4 * 4096);
            assert_eq!(blk.phys_u64() & (4 * 4096 - 1), 0);
            assert_eq!(fa.free_frames(), initial_free - 4);
            blk.as_mut_slice()[16383] = 0x77;
            assert_eq!(blk.as_slice()[16383], 0x77);
        }
        assert_eq!(fa.free_frames(), initial_free);
    }

    #[test]
    fn folio_raii_metadata_and_compound_clone() {
        const BASE: u64 = 0x4020_0000;
        let guard = test_mem::TestMemGuard::new(BASE, 64);
        let fa = guard.alloc();
        let initial_free = fa.free_frames();

        // Order-0 folio: metadata accessors + try_clone/get refcounting
        {
            let folio = fa.alloc_folio(0, Gfp::KERNEL).expect("alloc_folio(0)");
            assert_eq!(folio.order(), 0);
            assert_eq!(folio.nr_pages(), 1);
            assert_eq!(folio.refcount(), 1);
            assert_eq!(folio.mapcount(), 0);

            let pg = folio.page();
            pg.set_mapping_key(0x1000_2000);
            pg.set_index(77);
            pg.attach_private_data(0xBEEF);
            assert_eq!(folio.mapping(), 0x1000_2000);
            assert_eq!(folio.index(), 77);
            assert_eq!(folio.private(), Some(0xBEEF));
            assert!(folio.flags().contains(PageFlags::PRIVATE));
            assert_eq!(pg.detach_private_data(), Some(0xBEEF));
            assert_eq!(folio.private(), None);
            pg.clear_mapping_key();
            assert_eq!(folio.mapping(), 0);

            let clone = folio.try_clone().expect("try_clone");
            assert_eq!(clone.phys(), folio.phys());
            assert_eq!(folio.refcount(), 2);
            let clone2 = folio.get().expect("get");
            assert_eq!(folio.refcount(), 3);
            drop(clone2);
            assert_eq!(folio.refcount(), 2);
            drop(clone);
            assert_eq!(folio.refcount(), 1);
        }
        assert_eq!(fa.free_frames(), initial_free);

        // Compound order-2 folio (4 pages, Gfp::COMP set automatically)
        {
            let compound = fa.alloc_folio(2, Gfp::KERNEL).expect("alloc_folio(2)");
            assert_eq!(compound.order(), 2);
            assert_eq!(compound.nr_pages(), 4);
            assert!(compound.flags().contains(PageFlags::HEAD));
            assert_eq!(compound.refcount(), 1);
            assert_eq!(fa.free_frames(), initial_free - 4);

            let extra = compound.get().expect("compound get");
            assert_eq!(compound.refcount(), 2);
            drop(compound);
            assert_eq!(fa.free_frames(), initial_free - 4);
            drop(extra);
        }
        assert_eq!(fa.free_frames(), initial_free);
    }

    #[test]
    fn no_struct_page_without_memory_map() {
        assert!(!pfn_valid(Pfn::new(MAX_PFN)));
        assert!(phys_to_page(PhysAddr::new(0x1000)).is_none());
    }
}
