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
//! inside a section) carry `PG_RESERVED` and are never freed.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

use crate::mm::addr::{Pfn, PhysAddr};
use crate::mm::anon_vma::AnonVma;
use crate::sync::rcu::RcuHead;

// ============================================================================
// Page flags (stored in atomic for lock-free access)
// ============================================================================

/// Page is locked (I/O in progress)
pub const PG_LOCKED: u32 = 1 << 0;

/// Page has been modified
pub const PG_DIRTY: u32 = 1 << 1;

/// Page is on LRU list
pub const PG_LRU: u32 = 1 << 2;

/// Page is on active list (recently accessed)
pub const PG_ACTIVE: u32 = 1 << 3;

/// Page is anonymous (not file-backed)
pub const PG_ANON: u32 = 1 << 4;

/// Page is in swap cache
pub const PG_SWAPCACHE: u32 = 1 << 5;

/// Page cannot be evicted (mlocked)
pub const PG_UNEVICTABLE: u32 = 1 << 6;

/// Page is being written back
pub const PG_WRITEBACK: u32 = 1 << 7;

/// Never handed to the page allocator (boot memory, holes)
pub const PG_RESERVED: u32 = 1 << 8;

/// Head of a free block on a buddy free list (`order` is its order)
pub const PG_BUDDY: u32 = 1 << 9;

/// First page of a compound page (`order` is its order)
pub const PG_HEAD: u32 = 1 << 10;

/// Other page of a compound page (`private` is the head's pfn)
pub const PG_TAIL: u32 = 1 << 11;

/// Page (head) of a slab
pub const PG_SLAB: u32 = 1 << 12;

/// A page-cache page's data is valid (Linux PG_uptodate)
pub const PG_UPTODATE: u32 = 1 << 13;

/// A page of a private mapping that one PTE maps and no one shares
/// copy-on-write (Linux PG_anon_exclusive): a write fault or mprotect
/// may make it writable in place whatever its count (pins). Set when the
/// mapping gets the page as its own (a fresh fault page, a copy-on-write
/// copy or reuse, an exclusive swap-in, a pin of a writable entry);
/// cleared when fork shares it and when reclaim unmaps it; the free
/// resets it.
pub const PG_ANON_EXCL: u32 = 1 << 14;

/// A page-cache page's `private` holds data of its filesystem (Linux
/// PG_private: buffer heads), which holds a page reference
/// (`filemap::folio_attach_private`)
pub const PG_PRIVATE: u32 = 1 << 15;

/// Page was recently accessed (Linux PG_referenced, second-chance LRU aging)
pub const PG_REFERENCED: u32 = 1 << 16;

/// Page is backed by swap (anonymous or tmpfs/shmem; Linux PG_swapbacked).
/// Places the page on the anonymous LRU (`InactiveAnon`/`ActiveAnon`) even
/// when its `mapping` points to a shmem `AddressSpace` rather than `AnonVma`.
pub const PG_SWAPBACKED: u32 = 1 << 17;

/// Internal LRU-membership tag: set/cleared ONLY under `LRUVEC.lock` by
/// `Lruvec::add`/`del` so `del` always unlinks from the exact list `add`
/// linked the page onto, regardless of any subsequent flag changes.
pub const PG_LRU_ANON: u32 = 1 << 18;

/// Page frame size
pub const PAGE_SHIFT: u32 = 12;

// ============================================================================
// struct page
// ============================================================================

/// Descriptor of one physical page frame (Linux struct page, 64 bytes)
#[repr(C, align(64))]
pub struct Page {
    /// Page flags (atomic for lock-free flag checks)
    pub flags: AtomicU32,
    /// Buddy block or compound page order (0..=MAX_ORDER)
    pub order: AtomicU16,
    /// Owning memcg charge tag: bits 0..14 = memcg slot id (0 = uncharged),
    /// bits 14..16 = ChargeKind (Anon/File/Shmem/Kernel)
    pub memcg_id: AtomicU16,
    /// References (Linux _refcount): 0 = free
    pub refcount: AtomicU32,
    /// User page table entries mapping the page (Linux _mapcount; `rmap`)
    pub mapcount: AtomicU32,
    /// Anonymous: AnonVma pointer with the low bit set, holding one
    /// reference; slab: its cache
    pub mapping: AtomicU64,
    /// Index within the mapping (virtual page for anonymous pages)
    pub index: AtomicU64,
    /// List links, pfn + 1 (0 = none), owned by the list holder's lock.
    /// `next` through `ptl`: a slab's head page waiting for its
    /// grace-period free holds its `RcuHead` there instead
    /// ([`Page::slab_rcu_head`])
    pub next: AtomicU64,
    pub prev: AtomicU64,
    /// Compound tail: the head's pfn; slab: first free object;
    /// page cache with PG_PRIVATE: its filesystem's data (buffer heads)
    pub private: AtomicU64,
    /// Slab: objects in use
    pub inuse: AtomicU32,
    /// Page-table page: its split PTE lock (Linux ptdesc ptl; `mm::ptl`)
    pub ptl: AtomicU32,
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
            flags: AtomicU32::new(PG_RESERVED),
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
    // Flag accessors
    // ========================================================================

    #[inline]
    fn has(&self, flag: u32) -> bool {
        self.flags.load(Ordering::Relaxed) & flag != 0
    }

    /// Check if page is anonymous
    #[inline]
    pub fn is_anon(&self) -> bool {
        self.has(PG_ANON)
    }

    /// Check if page is locked
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.has(PG_LOCKED)
    }

    /// Check if page is unevictable (mlocked)
    #[inline]
    pub fn is_unevictable(&self) -> bool {
        self.has(PG_UNEVICTABLE)
    }

    /// Check if page is on LRU list
    #[inline]
    pub fn is_on_lru(&self) -> bool {
        self.has(PG_LRU)
    }

    /// Check if page is on active LRU list
    #[inline]
    pub fn is_active(&self) -> bool {
        self.has(PG_ACTIVE)
    }

    /// Check if page was recently referenced (PG_REFERENCED)
    #[inline]
    pub fn is_referenced(&self) -> bool {
        self.has(PG_REFERENCED)
    }

    /// Set PG_REFERENCED
    #[inline]
    pub fn set_referenced(&self) {
        self.set_flag(PG_REFERENCED);
    }

    /// Atomically test and clear PG_REFERENCED (Linux folio_test_clear_referenced)
    #[inline]
    pub fn test_clear_referenced(&self) -> bool {
        self.flags.fetch_and(!PG_REFERENCED, Ordering::AcqRel) & PG_REFERENCED != 0
    }

    /// Check if page is dirty
    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.has(PG_DIRTY)
    }

    /// Check if page is swap-backed (anon or shmem/tmpfs)
    #[inline]
    pub fn is_swapbacked(&self) -> bool {
        self.has(PG_SWAPBACKED)
    }

    /// Check if page is in swap cache
    #[inline]
    pub fn is_swapcache(&self) -> bool {
        self.has(PG_SWAPCACHE)
    }

    /// Never handed to the page allocator
    #[inline]
    pub fn is_reserved(&self) -> bool {
        self.has(PG_RESERVED)
    }

    /// The private mapping that maps it owns it alone (Linux
    /// PageAnonExclusive)
    #[inline]
    pub fn anon_exclusive(&self) -> bool {
        self.has(PG_ANON_EXCL)
    }

    /// Its private mapping owns it alone (Linux SetPageAnonExclusive)
    #[inline]
    pub fn set_anon_exclusive(&self) {
        self.set_flag(PG_ANON_EXCL);
    }

    /// Its private mapping may write it in place whatever its count:
    /// owned alone and not in the swap cache (a cached page is a clean
    /// copy of its slot, written back only if PG_DIRTY: it becomes
    /// writable only once out of the cache)
    #[inline]
    pub fn reusable(&self) -> bool {
        self.anon_exclusive() && !self.is_swapcache()
    }

    // ========================================================================
    // Flag modifiers
    // ========================================================================

    /// Set a flag
    #[inline]
    pub fn set_flag(&self, flag: u32) {
        self.flags.fetch_or(flag, Ordering::Relaxed);
    }

    /// Clear a flag
    #[inline]
    pub fn clear_flag(&self, flag: u32) {
        self.flags.fetch_and(!flag, Ordering::Relaxed);
    }

    /// Try to lock the page (set PG_LOCKED if not already set)
    /// Returns true if lock was acquired
    #[inline]
    pub fn try_lock(&self) -> bool {
        let old = self.flags.fetch_or(PG_LOCKED, Ordering::Acquire);
        old & PG_LOCKED == 0
    }

    /// Unlock the page
    #[inline]
    pub fn unlock(&self) {
        self.flags.fetch_and(!PG_LOCKED, Ordering::Release);
    }

    // ========================================================================
    // Mapcount operations
    // ========================================================================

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

    // ========================================================================
    // Anonymous page mapping
    // ========================================================================

    /// Set this page as anonymous with the given anon_vma; the page holds a
    /// reference on it until `clear_mapping` / `free_prepare`. Uses CAS from 0
    /// so an already-installed `AnonVma` is never overwritten/dropped while
    /// concurrent `get_anon_vma()` readers load `mapping` lock-free.
    pub fn set_anon_mapping(&self, anon_vma: &Arc<AnonVma>) {
        let ptr = Arc::into_raw(anon_vma.clone()) as u64 | 1;
        self.set_flag(PG_ANON);
        if self
            .mapping
            .compare_exchange(0, ptr, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            put_mapping(ptr);
        }
    }

    /// Get the anon_vma for this anonymous page
    ///
    /// Returns None if this is not an anonymous page or has no mapping.
    /// The returned Arc is a new reference (increments refcount).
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

    /// Clear the mapping, dropping the page's anon_vma reference
    #[cfg(test)]
    pub fn clear_mapping(&self) {
        let old = self.mapping.swap(0, Ordering::AcqRel);
        self.clear_flag(PG_ANON);
        put_mapping(old);
    }

    /// Detach the mapping, flags and counts of a page about to be freed;
    /// the returned mapping word goes to `put_mapping` once no allocator
    /// lock is held (it may free an AnonVma)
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
    // Slab RCU head (Linux struct slab's rcu_head union)
    // ========================================================================

    /// A fresh `RcuHead` over a slab head page's list links, free list
    /// and counts (`next` through `ptl`, see `SLAB_RCU`), for the slab's
    /// grace-period free (Linux free_slab's call_rcu(&slab->rcu_head))
    ///
    /// # Safety
    /// - The page heads a slab that is on no list and has no object in
    ///   use, owned by the caller alone.
    /// - Nothing reads or writes `next`, `prev`, `private`, `inuse` or
    ///   `ptl` until [`Page::slab_rcu_end`].
    #[inline]
    pub unsafe fn slab_rcu_head(&self) -> &RcuHead {
        let p = core::ptr::from_ref(self)
            .cast::<u8>()
            .wrapping_add(SLAB_RCU)
            .cast::<RcuHead>()
            .cast_mut();
        // SAFETY: inside this page and aligned (SLAB_RCU's asserts); its
        // bytes are atomics, writable through a shared borrow, no one
        // else's until `slab_rcu_end` (the caller's contract)
        unsafe { p.write(RcuHead::new()) };
        // SAFETY: written just now; every byte of a head is initialized
        // (RcuHead's invariant), so the fields read again later are
        // plain words
        unsafe { &*p }
    }

    /// The fields under a slab's `RcuHead` back, zeroed (the struct page
    /// of a free page; `ptl` an unlocked PTE lock), once its callback
    /// runs (Linux rcu_free_slab)
    ///
    /// # Safety
    /// The head from [`Page::slab_rcu_head`] is on no RCU list (its
    /// callback runs) and is never used again.
    #[inline]
    pub unsafe fn slab_rcu_end(&self) {
        self.next.store(0, Ordering::Relaxed);
        self.prev.store(0, Ordering::Relaxed);
        self.private.store(0, Ordering::Relaxed);
        self.inuse.store(0, Ordering::Relaxed);
        self.ptl.store(0, Ordering::Relaxed);
    }
}

// ============================================================================
// Page lock (Linux folio_lock: PG_locked, hashed wait queues)
// ============================================================================

/// Lock the page at `phys` (Linux folio_lock), sleeping while another
/// task holds it. A sleeping lock: thread context, no spinlock held;
/// order: mmap_lock -> page lock -> AnonVma lock -> PTE lock. The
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
/// folio_wait_locked): a read's end, which unlocks it. Thread context,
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
/// whatever its count ([`Page::reusable`]; Linux PageAnonExclusive)
pub fn reusable(phys: PhysAddr) -> bool {
    phys_to_page(phys).is_some_and(|p| p.reusable())
}

/// Unlock the page at `phys` and wake its waiters (Linux folio_unlock)
pub fn unlock_page(phys: PhysAddr) {
    if let Some(pg) = phys_to_page(phys) {
        pg.unlock();
        crate::sync::waitqueue::page_wait_queue(phys.as_u64()).wake_all();
    }
}

/// Lock the page at `phys` if no one holds it (Linux folio_trylock):
/// never sleeps, so it may be taken under a spinlock
pub fn trylock_page(phys: PhysAddr) -> bool {
    phys_to_page(phys).is_some_and(|pg| pg.try_lock())
}

/// RAII guard holding `PG_locked` on a physical page frame (Linux `folio_lock`
/// / `folio_unlock`). Dropping the guard unlocks the page and wakes waiters.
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

    /// Wrap a page frame whose `PG_locked` bit the caller has already acquired.
    ///
    /// # Safety
    /// The caller must hold `PG_locked` on `phys` (a valid RAM frame) and
    /// transfer exclusive ownership of that lock to this guard.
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

    /// Transfer ownership of `PG_locked` (e.g., to a caller expecting a locked
    /// page or an async bio completion) without unlocking on drop.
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

/// Uniquely-owned 4 KiB physical RAM frame allocated from `FRAME_ALLOCATOR`.
///
/// Unlike [`Folio`] (which shares a refcounted page-cache frame), an
/// `OwnedFrame` holds the sole reference and exclusive access to its bytes
/// (no concurrent mappings or aliases exist). Dropping it frees the frame back
/// to `FRAME_ALLOCATOR`.
///
/// # Invariants
/// - `phys` is page-aligned and refers to a live RAM frame allocated from
///   `FRAME_ALLOCATOR`.
/// - While `OwnedFrame` is alive, no other reference or mapping aliases its
///   bytes.
#[must_use]
pub struct OwnedFrame {
    phys: PhysAddr,
}

impl OwnedFrame {
    /// Wrap a newly allocated, uniquely-owned RAM frame.
    ///
    /// # Safety
    /// - `phys` must be a page-aligned valid RAM frame allocated from
    ///   `FRAME_ALLOCATOR` with refcount 1 and no aliases or mappings.
    /// - Ownership of the frame is transferred to `OwnedFrame`, which will
    ///   call `FRAME_ALLOCATOR.free` on drop.
    #[inline]
    pub unsafe fn from_raw(phys: PhysAddr) -> Self {
        debug_assert_eq!(
            phys.as_u64() & (crate::mm::PAGE_SIZE - 1),
            0,
            "OwnedFrame::from_raw: unaligned phys"
        );
        debug_assert!(
            phys_to_page(phys).is_some(),
            "OwnedFrame::from_raw: invalid phys"
        );
        Self { phys }
    }

    /// Physical address of this frame.
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Physical address of this frame as a raw `u64`.
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.phys.as_u64()
    }

    /// Shared view of the frame's 4 KiB bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: type invariant guarantees `phys` is a live, direct-mapped
        // RAM frame with no concurrent writers while `&self` is borrowed
        // (uses `from_raw_parts` so concurrent shared `&OwnedFrame` readers
        // never materialize aliasing `&mut [u8]`).
        unsafe {
            core::slice::from_raw_parts(
                crate::arch::phys_to_virt(self.phys.as_u64()).cast_const(),
                1 << PAGE_SHIFT,
            )
        }
    }

    /// Exclusive mutable view of the frame's 4 KiB bytes.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: type invariant guarantees `phys` is a live, exclusively owned
        // RAM frame and `&mut self` proves unique access.
        unsafe { frame_bytes(self.phys) }
    }

    /// Zero the entire 4 KiB frame.
    #[inline]
    pub fn clear(&mut self) {
        self.as_bytes_mut().fill(0);
    }

    /// Consume the handle without freeing and return the raw physical address.
    #[inline]
    pub fn into_raw(self) -> PhysAddr {
        let this = core::mem::ManuallyDrop::new(self);
        this.phys
    }

    /// Consume the handle without freeing and return the raw physical address
    /// as `u64`.
    #[inline]
    pub fn into_raw_u64(self) -> u64 {
        self.into_raw().as_u64()
    }
}

impl Drop for OwnedFrame {
    #[inline]
    fn drop(&mut self) {
        crate::FRAME_ALLOCATOR.free(self.phys.as_u64());
    }
}

/// Owned reference to a live, pinned, writable user/page-cache RAM frame
/// (Linux `struct folio` refcount). Dropping releases one reference via
/// `FRAME_ALLOCATOR.decref`.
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

    /// Lock this folio (`PG_locked`) while borrowing its reference.
    #[track_caller]
    #[inline]
    pub fn lock(&self) -> FolioLock<'_> {
        FolioLock {
            guard: PageGuard::lock(self.phys),
            _folio: core::marker::PhantomData,
        }
    }

    /// Try to lock this folio (`PG_locked`) without sleeping while borrowing
    /// its reference.
    #[inline]
    pub fn try_lock(&self) -> Option<FolioLock<'_>> {
        PageGuard::try_lock(self.phys).map(|guard| FolioLock {
            guard,
            _folio: core::marker::PhantomData,
        })
    }

    /// Lock this folio (`PG_locked`), returning a [`LockedFolio`] that owns
    /// both the lock and the reference (unlocking before `decref` on drop).
    #[track_caller]
    #[inline]
    pub fn lock_owned(self) -> LockedFolio {
        let lock = FolioLock {
            guard: PageGuard::lock(self.phys),
            _folio: core::marker::PhantomData,
        };
        LockedFolio { lock, folio: self }
    }

    /// Try to lock this folio (`PG_locked`) without sleeping; returns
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
        crate::FRAME_ALLOCATOR.decref(self.phys.as_u64());
    }
}

/// Guard holding `PG_locked` on a live, pinned user/page-cache [`Folio`].
///
/// Proves both exclusive `PG_locked` ownership and a writable user/page-cache
/// RAM frame, so [`Self::zero_range`], [`Self::zero_all`], and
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
        // SAFETY: `FolioLock` proves both `PG_locked` and a pinned, writable
        // user/page-cache RAM frame (`Folio` invariant), and `[off, off + len)`
        // was bounds-checked against `PAGE_SIZE`.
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
        // SAFETY: `self` holds `PG_locked` on a live, page-aligned user/page-cache
        // RAM frame (type invariant), and `[off, off + src.len())` is in bounds.
        unsafe { copy_to_frame_racy(self.guard.phys(), off, src) };
    }

    /// Direct-map virtual pointer to the start of this locked folio frame
    /// (for C-ABI module callbacks such as `read_inline_page`).
    #[inline]
    pub fn virt_mut_ptr(&self) -> *mut u8 {
        crate::arch::phys_to_virt(self.guard.phys_u64())
    }

    /// Transfer ownership of `PG_locked` (e.g., to an async bio completion)
    /// without unlocking on drop.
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

/// Owned, locked [`Folio`]: holds both `PG_locked` and one `FRAME_ALLOCATOR`
/// reference. Dropping unlocks `PG_locked` **first** and releases the page
/// reference **second**.
#[must_use = "dropping a LockedFolio unlocks and releases the folio"]
pub struct LockedFolio {
    // Field order is load-bearing: `lock` drops before `folio`.
    lock: FolioLock<'static>,
    folio: Folio,
}

impl LockedFolio {
    /// Wrap a physical address whose caller transfers both one owned
    /// `FRAME_ALLOCATOR` reference and exclusive `PG_locked` ownership on a
    /// live, writable user/page-cache RAM frame.
    ///
    /// # Safety
    /// Same as [`Folio::from_raw`], plus the caller must already hold
    /// `PG_locked` on `phys` and transfer ownership of that lock here.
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

    /// Physical address of this locked folio frame.
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.folio.phys()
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

    /// Unlock `PG_locked` and return the still-referenced [`Folio`].
    #[inline]
    pub fn unlock(self) -> Folio {
        let Self { lock, folio } = self;
        drop(lock);
        folio
    }

    /// Pass ownership of `PG_locked` (as a [`FolioLock`] scoped to `&folio`)
    /// to `f` (e.g., `Aops::read_folio`), returning the still-referenced
    /// [`Folio`] and `f`'s result.
    #[inline]
    pub fn consume_lock<R>(self, f: impl FnOnce(FolioLock<'_>) -> R) -> (Folio, R) {
        let Self { lock, folio } = self;
        let r = f(lock);
        (folio, r)
    }

    /// Transfer the owned `FRAME_ALLOCATOR` reference (e.g., to a newly
    /// installed PTE) while returning the armed [`PageGuard`] so the caller
    /// can keep `PG_locked` held across PTE installation.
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
    unsafe {
        core::slice::from_raw_parts_mut(crate::arch::phys_to_virt(phys.as_u64()), 1 << PAGE_SHIFT)
    }
}

/// Zero the page frame at `phys` (Linux clear_page)
///
/// # Safety
/// `phys` is a direct-mapped RAM frame the caller has exclusive write access to
/// for this call, with no other live references to its bytes.
#[inline]
pub unsafe fn clear_page(phys: PhysAddr) {
    // SAFETY: the caller's contract
    unsafe { frame_bytes(phys) }.fill(0);
}

/// Copy the page frame `src` to `dst` (Linux copy_page)
///
/// # Safety
/// `dst` is a direct-mapped RAM frame with exclusive write access; `src` is a
/// different live RAM frame that no one writes meanwhile.
#[inline]
pub unsafe fn copy_page(dst: PhysAddr, src: PhysAddr) {
    debug_assert_ne!(dst, src);
    // SAFETY: the caller's contract; `src` is read-only and disjoint from `dst`
    let src_bytes = unsafe {
        core::slice::from_raw_parts(
            crate::arch::phys_to_virt(src.as_u64()).cast_const(),
            1 << PAGE_SHIFT,
        )
    };
    // SAFETY: the caller's contract; `dst` is exclusively owned and disjoint from `src`
    unsafe { frame_bytes(dst) }.copy_from_slice(src_bytes);
}

/// Copy the page frame `src`, which another party (user space, a
/// device) may write meanwhile, to `dst` (Linux copy_user_highpage of a
/// shared kernel page): word by word with volatile reads, so a racing
/// write gives some mix of old and new bytes, never undefined behavior
///
/// # Safety
/// `dst` is a direct-mapped RAM frame with exclusive write access; `src` is a
/// different RAM frame that stays allocated meanwhile.
pub unsafe fn copy_page_racy(dst: PhysAddr, src: PhysAddr) {
    debug_assert_ne!(dst, src);
    let words = (1usize << PAGE_SHIFT) / 8;
    let s = crate::arch::phys_to_virt(src.as_u64()).cast::<u64>();
    let d = crate::arch::phys_to_virt(dst.as_u64()).cast::<u64>();
    for i in 0..words {
        // SAFETY: word `i` of two allocated RAM frames (the caller's
        // contract), page-aligned; `dst` is the caller's alone
        unsafe { d.add(i).write(s.add(i).read_volatile()) };
    }
}

/// Copy `src` to byte `off` of the frame `phys`, which user space may
/// access meanwhile (a pinned user page): volatile byte stores, so a
/// racing access sees some mix of old and new bytes, never undefined
/// behavior (Linux copy_to_page over a kmap)
///
/// # Safety
/// `phys` is a RAM frame kept allocated meanwhile (pinned) and meant to
/// be written (no kernel data); [off, off + src.len()) lies in it.
pub unsafe fn copy_to_frame_racy(phys: PhysAddr, off: usize, src: &[u8]) {
    debug_assert!(off + src.len() <= 1 << PAGE_SHIFT);
    let d = crate::arch::phys_to_virt(phys.as_u64()).wrapping_add(off);
    for (i, &b) in src.iter().enumerate() {
        // SAFETY: byte `off + i` of the frame, in it (the caller's
        // contract); volatile: another party may access it
        unsafe { d.add(i).write_volatile(b) };
    }
}

/// Zero `len` bytes of the frame `phys` at `off`, which a mapping may
/// access meanwhile (Linux folio_zero_range, memzero_page): volatile
/// byte stores, as `copy_to_frame_racy`
///
/// # Safety
/// `phys` is a RAM frame kept allocated meanwhile (a page-cache page
/// locked or under its locked buffer's I/O, a pinned page) and meant
/// to be written (no kernel data); [off, off + len) lies in it.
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
/// [off, off + dst.len()) lies in it.
pub unsafe fn copy_from_frame_racy(dst: &mut [u8], phys: PhysAddr, off: usize) {
    debug_assert!(off + dst.len() <= 1 << PAGE_SHIFT);
    let s = crate::arch::phys_to_virt(phys.as_u64()).wrapping_add(off);
    for (i, b) in dst.iter_mut().enumerate() {
        // SAFETY: byte `off + i` of the frame, in it (the caller's
        // contract)
        *b = unsafe { s.add(i).read_volatile() };
    }
}

/// Release a mapping word taken off a page: an anon_vma reference
pub fn put_mapping(word: u64) {
    if word & 1 != 0 && word & !1 != 0 {
        // SAFETY: anonymous mappings hold one reference (`set_anon_mapping`)
        unsafe { Arc::decrement_strong_count((word & !1) as *const AnonVma) };
    }
}

// ============================================================================
// vmemmap
// ============================================================================

/// Pfns per memory section (128MB, Linux SECTION_SIZE_BITS 27)
pub const SECTION_PFNS: u64 = 1 << (27 - PAGE_SHIFT);

/// Physical address bits the memory map covers (Linux x86-64
/// MAX_PHYSMEM_BITS 46)
const MAX_PHYS_BITS: u32 = 46;

const NR_SECTIONS: usize = 1 << (MAX_PHYS_BITS - 27);

/// Sections whose struct pages are mapped (set at boot, read lock-free)
static SECTIONS: [AtomicU64; NR_SECTIONS / 64] = [const { AtomicU64::new(0) }; NR_SECTIONS / 64];

/// Last pfn + 1 the memory map covers
pub const MAX_PFN: u64 = 1 << (MAX_PHYS_BITS - PAGE_SHIFT);

/// The pfn has a struct page (Linux pfn_valid)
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

/// The pfn of a struct page of the memory map (Linux page_to_pfn)
#[inline]
pub fn page_to_pfn(pg: &Page) -> Pfn {
    Pfn::new((core::ptr::from_ref(pg) as u64 - crate::arch::paging::VMEMMAP_START) / 64)
}

/// The struct page of the frame at `phys`, if it has one
#[inline]
pub fn phys_to_page(phys: PhysAddr) -> Option<&'static Page> {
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
    let pa = crate::mm::memblock::alloc(4096, 4096);
    // SAFETY: a fresh memblock frame, reached through the direct map
    unsafe { core::ptr::write_bytes(crate::arch::phys_to_virt(pa), 0, 4096) };
    pa
}

/// The first section after `after` (from 0 for None) that holds RAM of
/// the sorted `ranges` (Linux for_each_present_section_nr)
fn next_section(ranges: &[crate::mm::memblock::Range], after: Option<u64>) -> Option<u64> {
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
    next_section(crate::mm::memblock::MEMBLOCK.lock().memory.ranges(), after)
}

/// Map and initialize the struct pages of every section holding RAM
/// (Linux sparse_init + memmap_init): every page starts reserved; the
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
        let block = crate::mm::memblock::MEMBLOCK
            .lock()
            .alloc(SECTION_MAP, SECTION_MAP);
        if let Some(pa) = block {
            init_pages(pa, SECTION_MAP);
            // SAFETY: boot CPU, before SMP; the vmemmap range is unused
            unsafe { crate::mm::swapper::map_pmd(va, pa, &mut zeroed_frame) };
        } else {
            for off in (0..SECTION_MAP).step_by(4096) {
                let pa = crate::mm::memblock::alloc(4096, 4096);
                init_pages(pa, 4096);
                // SAFETY: as above
                unsafe { crate::mm::swapper::map_page(va + off, pa, &mut zeroed_frame) };
            }
        }
        let s = sec as usize;
        SECTIONS[s / 64].fetch_or(1 << (s % 64), Ordering::Release);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Every RAM section is visited once, ascending, however many there
    /// are (40GB: 320 sections; a fixed 256-entry list panicked)
    #[test]
    fn sections_of_large_memory() {
        use crate::mm::memblock::Range;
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
        page.clear_flag(PG_RESERVED);

        assert!(!page.is_anon());
        assert!(!page.is_locked());
        assert!(!page.is_unevictable());

        page.set_flag(PG_ANON);
        assert!(page.is_anon());

        page.set_flag(PG_LOCKED);
        assert!(page.is_locked());

        page.clear_flag(PG_LOCKED);
        assert!(!page.is_locked());
        assert!(page.is_anon()); // Still set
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
        page.clear_flag(PG_ANON_EXCL);
        assert!(!page.anon_exclusive());
        page.set_anon_exclusive();
        put_mapping(page.free_prepare());
        assert!(!page.anon_exclusive());
    }

    #[test]
    fn free_prepare_resets() {
        let av = AnonVma::new().unwrap();
        let page = Page::new();
        page.set_anon_mapping(&av);
        page.inc_mapcount();
        page.index.store(42, Ordering::Relaxed);
        let m = page.free_prepare();
        assert_eq!(page.flags.load(Ordering::Relaxed), 0);
        assert_eq!(page.mapcount(), 0);
        assert_eq!(page.index.load(Ordering::Relaxed), 0);
        assert_eq!(Arc::strong_count(&av), 2);
        put_mapping(m);
        assert_eq!(Arc::strong_count(&av), 1);
    }

    #[test]
    fn no_struct_page_without_memory_map() {
        assert!(!pfn_valid(Pfn::new(MAX_PFN)));
        assert!(phys_to_page(PhysAddr::new(0x1000)).is_none());
    }
}
