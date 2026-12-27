//! Page wait hash table (`page_wait_queue`), page lock (`PageGuard`),
//! uniquely-owned frames (`OwnedFrame`), refcounted folios (`Folio`,
//! `FolioLock`, `LockedFolio`), and direct-map page-content helpers
//! (`clear_page`, `copy_page`, racy volatile copies)
//! (Linux `include/linux/pagemap.h`, `mm/filemap.c`, `arch/*/lib/copy_page*`).

use super::sparse::phys_to_page;
use crate::mm::addr::PhysAddr;
use crate::mm::{PAGE_MASK, PAGE_SHIFT};
use crate::sync::waitqueue::WaitQueue;
use crate::util::hash::hash_64;

// Page Wait Table (Linux folio_wait_table in mm/filemap.c)

/// Number of buckets in the page wait hash table
const PAGE_WAIT_TABLE_BITS: u32 = 8;
const PAGE_WAIT_TABLE_SIZE: usize = 1 << PAGE_WAIT_TABLE_BITS;

/// Global page wait hash table
///
/// Like Linux's `folio_wait_table`, this provides a fixed number of wait queues
/// for page locking. Pages hash to a bucket to find their wait queue.
/// This is more memory-efficient than per-page wait queues.
static PAGE_WAIT_TABLE: [WaitQueue; PAGE_WAIT_TABLE_SIZE] =
    [const { WaitQueue::new() }; PAGE_WAIT_TABLE_SIZE];

/// Get the wait queue for a page address
///
/// The bucket is the address's hash (Linux folio_waitqueue: hash_ptr of
/// the folio).
pub fn page_wait_queue(page_addr: u64) -> &'static WaitQueue {
    &PAGE_WAIT_TABLE[hash_64(page_addr, PAGE_WAIT_TABLE_BITS) as usize]
}

// Page lock (Linux folio_lock: PageFlags::LOCKED, hashed wait queues)

/// Lock the page at `phys` (Linux `folio_lock`), sleeping while another
/// task holds it. A sleeping lock: thread context, no spinlock held;
/// order: `mmap_lock` -> page lock -> `AnonVma` lock -> PTE lock. The
/// caller holds a reference on the page.
#[track_caller]
fn lock_page(phys: PhysAddr) {
    crate::sync::might_sleep();
    let Some(pg) = phys_to_page(phys) else {
        return;
    };
    while !pg.try_lock() {
        page_wait_queue(phys.as_u64()).wait_event(|| !pg.is_locked());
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
    page_wait_queue(phys.as_u64()).wait_event(|| !pg.is_locked());
}

/// Unlock the page at `phys` and wake its waiters (Linux `folio_unlock`)
pub fn unlock_page(phys: PhysAddr) {
    if let Some(pg) = phys_to_page(phys) {
        pg.unlock();
        page_wait_queue(phys.as_u64()).wake_all();
    }
}

/// Lock the page at `phys` if no one holds it (Linux `folio_trylock`):
/// never sleeps, so it may be taken under a spinlock
fn trylock_page(phys: PhysAddr) -> bool {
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

// OwnedFrame & Folio RAII handles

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
    #[inline]
    pub fn phys(&self) -> PhysAddr {
        self.phys
    }

    /// Physical address as a raw `u64`.
    #[inline]
    pub fn phys_u64(&self) -> u64 {
        self.phys.as_u64()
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

    /// Exclusive mutable view of the frame(s)' bytes through the direct map.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: type invariant guarantees `phys` is a live, exclusively owned
        // RAM block of `self.size()` bytes and `&mut self` proves unique access.
        unsafe { core::slice::from_raw_parts_mut(frame_virt_ptr(self.phys), self.size()) }
    }

    /// Zero all bytes of the allocation.
    #[inline]
    pub fn clear(&mut self) {
        self.as_bytes_mut().fill(0);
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
            phys.as_u64() & !PAGE_MASK,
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
            guard.phys_u64() & !PAGE_MASK,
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

// Page contents (Linux clear_page, copy_page, kmap_local_page)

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

// Host-test RAM / vmemmap / FrameAllocator harness

#[cfg(test)]
pub(in crate::mm::alloc) mod test_mem {
    use super::*;
    use crate::mm::alloc::frame_alloc::FrameAllocator;
    use crate::mm::alloc::page::Page;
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
    pub(super) struct TestMemGuard {
        alloc: alloc::boxed::Box<FrameAllocator>,
        _pages: alloc::vec::Vec<Page>,
        _ram: alloc::vec::Vec<u8>,
    }

    impl TestMemGuard {
        pub(super) fn new(base_phys: u64, nr_pages: usize) -> Self {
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

        pub(super) fn alloc(&self) -> &FrameAllocator {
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

    pub(in crate::mm::alloc) fn phys_to_page(phys: PhysAddr) -> Option<&'static Page> {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::page::PageFlags;
    use crate::mm::alloc::page_alloc::Gfp;

    #[test]
    fn owned_frame_raii_lifecycle_and_orders() {
        const BASE: u64 = 0x4020_0000;
        let guard = test_mem::TestMemGuard::new(BASE, 64);
        let fa = guard.alloc();
        let initial_free = fa.free_frames();
        assert_eq!(initial_free, 63);

        // Single 4 KiB frame: alloc, mutate via slice, clear(), RAII drop
        {
            let mut f = fa.alloc_frame().expect("alloc_frame");
            assert_eq!(f.size(), 4096);
            assert_eq!(fa.free_frames(), initial_free - 1);
            assert_eq!(f.as_bytes()[0], 0xA5);
            f.as_bytes_mut()[0] = 0x42;
            assert_eq!(f.as_bytes()[0], 0x42);
            f.clear();
            assert!(f.as_bytes().iter().all(|&b| b == 0));
        }
        assert_eq!(fa.free_frames(), initial_free);

        // alloc_zeroed_frame zeroes backing RAM automatically
        {
            let f = fa.alloc_zeroed_frame().expect("alloc_zeroed_frame");
            assert!(f.as_bytes().iter().all(|&b| b == 0));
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
            assert_eq!(blk.size(), 4 * 4096);
            assert_eq!(blk.phys_u64() & (4 * 4096 - 1), 0);
            assert_eq!(fa.free_frames(), initial_free - 4);
            blk.as_bytes_mut()[16383] = 0x77;
            assert_eq!(blk.as_bytes()[16383], 0x77);
        }
        assert_eq!(fa.free_frames(), initial_free);
    }

    #[test]
    fn folio_raii_releases_its_reference() {
        const BASE: u64 = 0x4020_0000;
        let guard = test_mem::TestMemGuard::new(BASE, 64);
        let fa = guard.alloc();
        let initial_free = fa.free_frames();

        // Order-0 folio: one reference, released on drop
        {
            let folio = fa.alloc_folio(0, Gfp::KERNEL).expect("alloc_folio(0)");
            let pg = phys_to_page(folio.phys()).expect("page");
            assert_eq!(pg.compound_order(), 0);
            assert_eq!(pg.refcount(), 1);
            assert_eq!(fa.free_frames(), initial_free - 1);
        }
        assert_eq!(fa.free_frames(), initial_free);

        // Compound order-2 folio (4 pages, Gfp::COMP set automatically)
        {
            let compound = fa.alloc_folio(2, Gfp::KERNEL).expect("alloc_folio(2)");
            let pg = phys_to_page(compound.phys()).expect("page");
            assert_eq!(pg.compound_order(), 2);
            assert!(pg.flags().contains(PageFlags::HEAD));
            assert_eq!(pg.refcount(), 1);
            assert_eq!(fa.free_frames(), initial_free - 4);
        }
        assert_eq!(fa.free_frames(), initial_free);
    }
}
