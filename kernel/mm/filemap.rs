//! The page cache of one file (Linux mm/filemap.c, mm/truncate.c,
//! include/linux/pagemap.h)
//!
//! Every inode has an [`AddressSpace`] (Linux `inode->i_data`): its
//! cached pages by page index in an [`XArray`] (`i_pages`). A cached
//! page is an ordinary page frame (order 0: a folio is one page here)
//! whose `struct page` records the mapping (`Page.mapping`, the
//! AddressSpace address, low bit clear) and its index; the cache holds
//! one reference on it. `PG_uptodate` says its data is valid, the page
//! lock (`PG_locked`) serializes filling, writing into and removing it.
//!
//! The filesystem supplies the I/O through [`Aops`] (Linux
//! address_space_operations): `read_folio` fills a locked page; writes
//! go through `write_begin`/`write_end`.
//!
//! Locking (doc/LOCKING.md): `AddressSpace.i_pages` is a spin lock
//! (Linux xa_lock), a leaf apart from the heap (index nodes) and page
//! reference counts; thread context only (I/O completion is waited for
//! in the submitting thread, so nothing touches it in an interrupt).
//! Order: i_rwsem -> invalidate_lock (mmap_lock -> it in a fault) ->
//! page lock -> i_private_lock -> i_pages. A lookup
//! takes its page reference under `i_pages` (get_page_unless_zero), so
//! a page removed meanwhile is never returned. A page is inserted and
//! removed locked; removal happens under the page lock and `i_pages`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use spin::Once;

use super::PhysAddr;
use super::anon_vma::AnonVma;
use super::fault::VmFault;
use super::page::{
    PG_ANON, PG_DIRTY, PG_LOCKED, PG_PRIVATE, PG_SLAB, PG_SWAPBACKED, PG_UPTODATE, PG_WRITEBACK,
    Page, PageGuard, phys_to_page,
};
use super::swap::swap_entry::SwapEntry;
use super::xarray::{MARK_DIRTY, MARK_WRITEBACK, XArray};
use crate::FRAME_ALLOCATOR;
use crate::fs::inode::{Inode, InodeRef};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::sync::spin::Mutex;
use crate::util::error::KernelError;

/// Page size
pub const PAGE_SIZE: usize = 4096;

/// The mapping's pages never leave memory (Linux AS_UNEVICTABLE: ramfs,
/// `noswap` tmpfs)
pub const AS_UNEVICTABLE: u32 = 1 << 0;

/// The mapping is tmpfs / shmem and can swap its pages out into `i_pages`
/// swap entries (Linux `shmem_mapping`)
pub const AS_SHMEM: u32 = 1 << 1;

/// Encode a `SwapEntry` as an `i_pages` XArray value (bit 0 = 1; physical
/// page addresses are 4 KiB-aligned so bit 0 is always 0).
#[inline]
fn xa_mk_swap(e: SwapEntry) -> u64 {
    debug_assert!(e.is_valid());
    (e.raw() << 1) | 1
}

/// True if an `i_pages` XArray entry encodes a swapped-out shmem page
#[inline]
fn xa_is_swap(v: u64) -> bool {
    v & 1 != 0
}

/// Decode a swap entry stored in `i_pages`
#[inline]
fn xa_to_swap(v: u64) -> SwapEntry {
    debug_assert!(xa_is_swap(v));
    SwapEntry::from_raw(v >> 1)
}

/// Filesystem I/O of a mapping (Linux address_space_operations)
pub trait Aops: Sync {
    /// Start filling the locked, not uptodate `page`, index `index` of
    /// `inode` (Linux ->read_folio): ownership of the `PageGuard` transfers
    /// here so the page is unlocked when the read ends (on drop or by an
    /// async bio completion after `disarm`). Callers wait for the unlock
    /// (`filemap_read_folio`).
    fn read_folio(&self, inode: &Inode, page: PageGuard, index: u64) -> Result<(), KernelError>;

    /// The locked page with a reference that a write of `len` bytes at
    /// `pos` (within one page) goes to (Linux ->write_begin); default
    /// simple_write_begin
    fn write_begin(&self, inode: &Inode, pos: u64, len: usize) -> Result<PageGuard, KernelError> {
        simple_write_begin(inode, pos, len)
    }

    /// `copied` of the `len` bytes asked at `pos` were copied into
    /// `page` (Linux ->write_end; `copied` may be short, even 0):
    /// extend i_size, dirty and release the page. Returns the bytes
    /// accepted, which the caller steps the source back to. Default
    /// simple_write_end.
    fn write_end(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
        copied: usize,
        page: PageGuard,
    ) -> usize {
        simple_write_end(inode, pos, len, copied, page)
    }

    /// Write the locked, dirty `page`, index `index`, to the backing
    /// store (Linux ->writepage, synchronous); the page stays locked.
    /// Default: no backing store (EIO).
    fn writepage(&self, inode: &Inode, page: &PageGuard, index: u64) -> Result<(), KernelError> {
        let _ = (inode, page, index);
        Err(KernelError::Io)
    }

    /// The device block holding file block `block`, 0 for none (Linux
    /// ->bmap, through which swapon maps a swap file's pages to the
    /// disk: generic_swapfile_activate); the caller holds i_rwsem.
    /// Default: no ->bmap (Linux bmap(): EINVAL, so swapon is EINVAL).
    fn bmap(&self, inode: &Inode, block: u64) -> Result<u64, KernelError> {
        let _ = (inode, block);
        Err(KernelError::InvalidArgument)
    }

    /// The page for a write of `len` bytes at `pos` without waiting
    /// (Linux ->write_begin with FGP_NOWAIT): EAGAIN where that would
    /// wait for a page lock or a read; default `grab_nowait`
    /// (simple_write_begin's page)
    fn write_begin_nowait(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
    ) -> Result<PageGuard, KernelError> {
        grab_nowait(inode, pos, len)
    }

    /// Dirty the page (Linux ->dirty_folio); default `filemap::dirty_folio`
    fn dirty_folio(&self, m: &AddressSpace, phys: u64) {
        dirty_folio(m, phys);
    }

    /// Bytes [offset, offset + len) of the locked `page`, which has
    /// private data, are being truncated (Linux ->invalidate_folio):
    /// the private data must stop referring to them, and goes if the
    /// whole page does. Default: nothing (no private data).
    fn invalidate_folio(&self, m: &AddressSpace, page: &PageGuard, offset: usize, len: usize) {
        let _ = (m, page, offset, len);
    }

    /// Release the private data of the locked page `phys`, so the page
    /// can leave the cache (Linux ->release_folio); false if it is in
    /// use. Default: the page's buffers (Linux filemap_release_folio
    /// without ->release_folio: try_to_free_buffers).
    fn release_folio(&self, m: &AddressSpace, phys: u64) -> bool {
        crate::fs::pageio::buffer::try_to_free_buffers(Some(m), phys)
    }

    /// Pages get dirty (false: Linux noop_dirty_folio, a mapping with
    /// no backing store, e.g. ramfs, never writes back)
    fn can_dirty(&self) -> bool {
        true
    }
}

/// Block accounting of a mapping's file system (Linux tmpfs
/// shmem_inode_acct_blocks / shmem_inode_unacct_blocks): a page is
/// charged before it enters the cache (ENOSPC when the file system is
/// full) and released when it leaves. Called with the page locked and
/// no spin lock held; must not sleep.
pub trait PageAcct: Send + Sync {
    /// Take `pages` blocks (NoSpace when short)
    fn charge(&self, pages: u64) -> Result<(), KernelError>;
    /// Give `pages` blocks back
    fn uncharge(&self, pages: u64);
}

/// A mapping with no I/O: pages read as zeros (a new inode before its
/// filesystem sets its operations)
struct NoAops;

impl Aops for NoAops {
    fn read_folio(&self, _inode: &Inode, page: PageGuard, _index: u64) -> Result<(), KernelError> {
        // SAFETY: `page` is a pinned, locked page-cache frame owned by the mapping.
        unsafe { page.zero_all() };
        set_uptodate(page.phys_u64());
        Ok(())
    }
}

static NO_AOPS: NoAops = NoAops;

/// The page cache of one file (Linux struct address_space)
pub struct AddressSpace {
    /// Cached pages by index (Linux i_pages; its lock is the xa_lock)
    i_pages: Mutex<XArray>,
    /// Resident RAM pages in `i_pages`
    nrpages: AtomicU64,
    /// Swapped-out shmem entries in `i_pages` (Linux shmem_inode_info.swapped)
    swapped: AtomicU64,
    /// AS_* flags
    flags: AtomicU32,
    /// The filesystem's I/O
    a_ops: Once<&'static dyn Aops>,
    /// Where its pages are charged (tmpfs; none: not counted)
    acct: Once<alloc::sync::Arc<dyn PageAcct>>,
    /// F_SEAL_* of a tmpfs file (Linux shmem_inode_info.seals, kept
    /// here so a write reaches them in one load; 0 elsewhere): changed
    /// under the inode's i_rwsem, read lock-free
    pub seals: AtomicU32,
    /// Shared mappings that may write (VM_SHARED with VM_MAYWRITE), or
    /// below 0 while F_SEAL_WRITE denies them (Linux i_mmap_writable)
    writable: core::sync::atomic::AtomicI64,
    /// Every VMA mapping the file (Linux i_mmap + i_mmap_rwsem; the
    /// same chain type as an anon_vma's): written under the mmap_lock
    /// held for writing, read by truncate and the reverse map
    pub i_mmap: AnonVma,
    /// The inode it belongs to, for page dirtying to mark it dirty
    /// (Linux mapping->host; set with the aops by `set_aops`): null, or
    /// the inode whose `i_data` this is, set before any page is cached
    host: core::sync::atomic::AtomicPtr<Inode>,
    /// Writeback errors, reported once to each open file by fsync
    /// (Linux mapping->wb_err)
    pub wb_err: crate::util::errseq::ErrSeq,
    /// Its pages' private data (buffer heads) attached, freed and
    /// dirtied against each other (Linux i_private_lock): spin, thread
    /// context; page lock -> it -> `i_pages`
    pub i_private_lock: Mutex<()>,
    /// Keeps pages from being created and filled while the mapping's
    /// geometry changes (Linux invalidate_lock): read held by a read or
    /// fault that must fill a page (`read_page`), written by
    /// `set_blocksize` across its write-back and drop; i_rwsem ->
    /// it, mmap_lock -> it, it -> page lock
    pub invalidate_lock: crate::sync::RwSem<()>,
    /// Last page index marked accessed by `filemap_read` (Linux `file_ra_state`
    /// `prev_pos` / `pos_same_folio`): prevents repeated small reads within
    /// the same 4 KiB page from promoting one-time streams to `ActiveFile`.
    last_read_index: AtomicU64,
}

impl AddressSpace {
    pub fn new() -> Self {
        Self {
            i_pages: Mutex::new(XArray::new()),
            nrpages: AtomicU64::new(0),
            swapped: AtomicU64::new(0),
            flags: AtomicU32::new(0),
            a_ops: Once::new(),
            acct: Once::new(),
            seals: AtomicU32::new(0),
            writable: core::sync::atomic::AtomicI64::new(0),
            i_mmap: AnonVma::default(),
            host: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            wb_err: crate::util::errseq::ErrSeq::new(),
            i_private_lock: Mutex::new(()),
            invalidate_lock: crate::sync::RwSem::new(()),
            last_read_index: AtomicU64::new(u64::MAX),
        }
    }

    /// Set the filesystem's operations and, for a mapping whose pages
    /// get dirty, the inode it belongs to (once, before any page is
    /// cached; Linux inode->i_mapping->a_ops, mapping->host)
    pub fn set_aops(&self, a: &'static dyn Aops, host: Option<&InodeRef>) {
        self.a_ops.call_once(|| a);
        if let Some(h) = host {
            // INVARIANT: the host's own mapping (Linux inode->i_data)
            assert!(
                core::ptr::eq(&raw const *h.i_mapping(), self),
                "filemap: a host's own mapping"
            );
            self.host
                .store(InodeRef::as_ptr(h).cast_mut(), Ordering::Release);
        }
    }

    /// The inode it belongs to (Linux mapping->host), if one was set:
    /// borrowed with the mapping, which is part of it
    fn host(&self) -> Option<&Inode> {
        let p = self.host.load(Ordering::Acquire);
        // SAFETY: null or the inode this mapping is the `i_data` of
        // (`set_aops`), so its memory outlives this borrow of the mapping
        (!p.is_null()).then(|| unsafe { &*p })
    }

    /// A `Weak` of its inode's superblock (keeps the memory, not the
    /// superblock)
    pub fn host_sb(&self) -> Option<alloc::sync::Weak<crate::fs::superblock::SuperBlock>> {
        self.host()?.superblock().map(alloc::sync::Arc::downgrade)
    }

    /// The device number of its inode, if a device's (a block device's
    /// cache): read with the mapping borrowed
    pub fn host_rdev(&self) -> Option<crate::fs::chardev::DevId> {
        self.host()
            .map(|i| i.rdev)
            .filter(|d| *d != crate::fs::chardev::DevId::null())
    }

    pub fn aops(&self) -> &'static dyn Aops {
        self.a_ops.get().copied().unwrap_or(&NO_AOPS)
    }

    /// Charge its pages to `a` (once, before any page is cached)
    pub fn set_acct(&self, a: alloc::sync::Arc<dyn PageAcct>) {
        self.acct.call_once(|| a);
    }

    /// Its pages are charged to a file system (a tmpfs file)
    pub fn charged(&self) -> bool {
        self.acct.get().is_some()
    }

    fn charge(&self) -> Result<(), KernelError> {
        self.acct.get().map_or(Ok(()), |a| a.charge(1))
    }

    fn uncharge(&self, pages: u64) {
        if let Some(a) = self.acct.get()
            && pages != 0
        {
            a.uncharge(pages);
        }
    }

    /// A new shared writable mapping may be made (Linux
    /// mapping_map_writable): EPERM while denied
    pub fn map_writable(&self) -> Result<(), KernelError> {
        self.writable
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n >= 0).then_some(n + 1)
            })
            .map(|_| ())
            .map_err(|_| KernelError::NotPermitted)
    }

    /// One more shared writable mapping of an existing one (a split,
    /// fork; Linux mapping_allow_writable)
    pub fn allow_writable(&self) {
        self.writable.fetch_add(1, Ordering::AcqRel);
    }

    /// One shared writable mapping fewer (Linux mapping_unmap_writable)
    pub fn unmap_writable(&self) {
        self.writable.fetch_sub(1, Ordering::AcqRel);
    }

    /// Deny new shared writable mappings for good (F_SEAL_WRITE; Linux
    /// mapping_deny_writable): EBUSY while there is one
    pub fn deny_writable(&self) -> Result<(), KernelError> {
        self.writable
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n <= 0).then_some(n - 1)
            })
            .map(|_| ())
            .map_err(|_| KernelError::Busy)
    }

    /// Undo a `deny_writable` (Linux mapping_allow_writable after a
    /// failed seal)
    pub fn undeny_writable(&self) {
        self.writable.fetch_add(1, Ordering::AcqRel);
    }

    pub fn set_flags(&self, f: u32) {
        self.flags.fetch_or(f, Ordering::Relaxed);
    }

    pub fn has_flag(&self, f: u32) -> bool {
        self.flags.load(Ordering::Relaxed) & f != 0
    }

    /// Pages cached (Linux mapping->nrpages)
    pub fn nrpages(&self) -> u64 {
        self.nrpages.load(Ordering::Relaxed)
    }

    /// Shmem pages currently swapped out (Linux shmem_inode_info.swapped)
    pub fn swapped(&self) -> u64 {
        self.swapped.load(Ordering::Relaxed)
    }

    fn key(&self) -> u64 {
        core::ptr::from_ref::<Self>(self) as u64
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        truncate_final(self);
    }
}

use super::vmstat::{Item, add as vm_add, read as vm_read};

/// `d` pages entered (or left) the cache of `m`
fn count_file(m: &AddressSpace, d: i64) {
    vm_add(Item::FilePages, d);
    if m.has_flag(AS_UNEVICTABLE) {
        vm_add(Item::Unevictable, d);
    }
    if m.acct.get().is_some() {
        vm_add(Item::Shmem, d);
    }
}

/// tmpfs and shared memory pages (Linux NR_SHMEM): /proc/meminfo Shmem
pub fn nr_shmem() -> u64 {
    vm_read(Item::Shmem)
}

/// Page-cache pages (Linux NR_FILE_PAGES)
pub fn nr_file_pages() -> u64 {
    vm_read(Item::FilePages)
}

/// Page-cache pages that never leave memory (ramfs; Linux Unevictable)
pub fn nr_unevictable() -> u64 {
    vm_read(Item::Unevictable)
}

fn count_dirty(d: i64) {
    vm_add(Item::FileDirty, d);
    if d > 0 {
        // Linux account_page_dirtied: this_cpu_inc(bdp_ratelimits)
        super::writeback::dirtied(d);
    }
}

/// Dirty page-cache pages (Linux global_node_page_state(NR_FILE_DIRTY))
pub fn nr_dirty() -> u64 {
    vm_read(Item::FileDirty)
}

/// Set the page's dirty bit; true if it was set already (Linux
/// folio_test_set_dirty)
pub fn test_set_page_dirty(phys: u64) -> bool {
    page(phys).flags.fetch_or(PG_DIRTY, Ordering::AcqRel) & PG_DIRTY != 0
}

/// The page's dirty bit (Linux folio_test_dirty)
pub fn page_dirty(phys: u64) -> bool {
    page(phys).flags.load(Ordering::Acquire) & PG_DIRTY != 0
}

/// A page of `m` just got its dirty bit: count it and set its DIRTY
/// mark, if it is still in `m` (Linux __folio_mark_dirty, under the
/// i_pages lock)
pub fn account_dirtied(m: &AddressSpace, phys: u64) {
    let pg = page(phys);
    if pg.mapping.load(Ordering::Acquire) != m.key() {
        return;
    }
    let mut pages = m.i_pages.lock();
    if pg.mapping.load(Ordering::Acquire) == m.key() {
        count_dirty(1);
        pages.set_mark(pg.index.load(Ordering::Relaxed), MARK_DIRTY);
    }
}

/// Clear the dirty bit of a page of `m` whose data needs no writing
/// any more (Linux folio_cancel_dirty)
pub fn cancel_dirty(m: &AddressSpace, phys: u64) {
    let pg = page(phys);
    if pg.mapping.load(Ordering::Acquire) == m.key() {
        test_clear_dirty(pg);
    }
}

/// Clear the page's dirty bit; true (and uncounted) if it was set
fn test_clear_dirty(pg: &Page) -> bool {
    let was = pg.flags.fetch_and(!PG_DIRTY, Ordering::AcqRel) & PG_DIRTY != 0;
    if was {
        count_dirty(-1);
    }
    was
}

fn page(phys: u64) -> &'static Page {
    phys_to_page(PhysAddr::new(phys)).expect("page cache frame outside RAM")
}

/// The page is uptodate (Linux folio_test_uptodate)
pub fn uptodate(phys: u64) -> bool {
    page(phys).flags.load(Ordering::Acquire) & PG_UPTODATE != 0
}

/// Mark the (locked) page uptodate (Linux folio_mark_uptodate): its
/// data is published before the flag
pub fn set_uptodate(phys: u64) {
    page(phys).flags.fetch_or(PG_UPTODATE, Ordering::Release);
}

/// The page's private data, if it has some (Linux folio_get_private
/// under folio_test_private)
pub fn folio_private(phys: u64) -> Option<u64> {
    let pg = page(phys);
    (pg.flags.load(Ordering::Acquire) & PG_PRIVATE != 0).then(|| pg.private.load(Ordering::Acquire))
}

/// Hang `data` on the locked page, which takes a reference for it
/// (Linux folio_attach_private)
pub fn folio_attach_private(phys: u64, data: u64) {
    let pg = page(phys);
    debug_assert!(pg.flags.load(Ordering::Relaxed) & PG_PRIVATE == 0);
    FRAME_ALLOCATOR.incref(phys);
    pg.private.store(data, Ordering::Release);
    pg.flags.fetch_or(PG_PRIVATE, Ordering::Release);
}

/// Take the locked page's private data off, with its reference (Linux
/// folio_detach_private); the data
pub fn folio_detach_private(phys: u64) -> u64 {
    let pg = page(phys);
    if pg.flags.fetch_and(!PG_PRIVATE, Ordering::AcqRel) & PG_PRIVATE == 0 {
        return 0;
    }
    let data = pg.private.swap(0, Ordering::AcqRel);
    put_page(phys);
    data
}

/// The page is under writeback (Linux folio_test_writeback)
pub fn writeback(phys: u64) -> bool {
    page(phys).flags.load(Ordering::Acquire) & PG_WRITEBACK != 0
}

/// Set or clear the page's writeback flag (Linux
/// folio_start_writeback / folio_end_writeback's flag); any context
pub fn set_writeback(phys: u64, on: bool) {
    let f = &page(phys).flags;
    if on {
        f.fetch_or(PG_WRITEBACK, Ordering::Release);
    } else {
        f.fetch_and(!PG_WRITEBACK, Ordering::Release);
    }
}

/// Byte offset of the page in its file (Linux folio_pos)
pub fn folio_pos(phys: u64) -> u64 {
    page(phys).index.load(Ordering::Relaxed) * PAGE_SIZE as u64
}

/// The page-cache mapping the page is in, if any (Linux
/// folio->mapping), for the guard's life: a mapping is part of an
/// inode, whose memory is freed a grace period after its teardown, and
/// the teardown takes every page out first. As Linux, a caller that
/// changes the mapping keeps the page from being truncated meanwhile.
pub fn folio_mapping(phys: u64, _rcu: &crate::sync::rcu::RcuReadGuard) -> Option<&AddressSpace> {
    let pg = page(phys);
    if pg.flags.load(Ordering::Acquire) & (PG_ANON | PG_SLAB) != 0 {
        return None;
    }
    let key = pg.mapping.load(Ordering::Acquire);
    if key == 0 || key & 1 != 0 {
        return None;
    }
    // SAFETY: a page-cache page's mapping word is its AddressSpace's
    // address (`insert`), cleared before the inode holding it is torn
    // down; read under the guard, the inode's memory outlives it
    // (freed by RCU, `i_callback`)
    Some(unsafe { &*(key as *const AddressSpace) })
}

/// Result of looking up one index in `AddressSpace.i_pages`
enum Lookup {
    /// No entry at this index (hole)
    None,
    /// Resident physical page (refcount incremented)
    Page(u64),
    /// Swapped-out shmem entry
    Swap(SwapEntry),
}

/// Look up `index` in `m.i_pages` without sleeping
fn lookup_entry(m: &AddressSpace, index: u64) -> Lookup {
    let pages = m.i_pages.lock();
    let v = pages.load(index);
    if v == 0 {
        Lookup::None
    } else if xa_is_swap(v) {
        Lookup::Swap(xa_to_swap(v))
    } else if FRAME_ALLOCATOR.incref(v) {
        Lookup::Page(v)
    } else {
        Lookup::None
    }
}

/// The first cached resident page with index in [from, last], with a reference
/// (skips swapped-out shmem entries)
pub fn find_get_range(m: &AddressSpace, from: u64, last: u64) -> Option<(u64, u64)> {
    let mut at = from;
    while at <= last {
        let pages = m.i_pages.lock();
        let (idx, v) = pages.find(at, last, None)?;
        if !xa_is_swap(v) && FRAME_ALLOCATOR.incref(v) {
            return Some((idx, v));
        }
        drop(pages);
        at = idx.checked_add(1)?;
    }
    None
}

/// Release the locked page's private data so it can leave the cache
/// (Linux filemap_release_folio): true if it has none left; never
/// while under writeback
pub fn filemap_release_folio(m: &AddressSpace, phys: u64) -> bool {
    if folio_private(phys).is_none() {
        return true;
    }
    if writeback(phys) {
        return false;
    }
    m.aops().release_folio(m, phys)
}

/// Bytes [offset, offset + len) of the locked page are truncated
/// (Linux folio_invalidate)
fn folio_invalidate(m: &AddressSpace, page: &PageGuard, offset: usize, len: usize) {
    m.aops().invalidate_folio(m, page, offset, len);
}

/// Truncate the locked `guard` out of `m` (Linux
/// truncate_inode_folio: truncate_cleanup_folio, then
/// filemap_remove_folio): its private data invalidated whole first; a
/// page whose data stays busy leaves the cache with it
fn truncate_folio(m: &AddressSpace, guard: &PageGuard) {
    let phys = guard.phys_u64();
    if page(phys).mapping.load(Ordering::Acquire) != m.key() {
        return;
    }
    if folio_private(phys).is_some() {
        folio_invalidate(m, guard, 0, PAGE_SIZE);
    }
    remove(m, phys);
}

/// Drop a page reference (Linux folio_put)
pub fn put_page(phys: u64) {
    FRAME_ALLOCATOR.decref(phys);
}

/// The cached resident page at `index` with a reference (Linux
/// filemap_get_folio), or None (returns None for swapped-out shmem entries)
pub fn find_get(m: &AddressSpace, index: u64) -> Option<u64> {
    match lookup_entry(m, index) {
        Lookup::Page(p) => Some(p),
        Lookup::None | Lookup::Swap(_) => None,
    }
}

/// Swap in a shmem page whose swap entry `e` sits at `m.i_pages[index]`
/// (Linux `shmem_swapin_folio`).
///
/// Inserts a locked, not-yet-uptodate frame into `i_pages` before starting
/// swap I/O so concurrent readers/faults wait on the page lock instead of
/// issuing duplicate swap reads. On success, returns `Ok(Some(guard))` with
/// a reference, or `Ok(None)` if the slot changed before we installed the
/// frame (caller should retry).
fn shmem_swapin(
    m: &AddressSpace,
    index: u64,
    e: SwapEntry,
) -> Result<Option<PageGuard>, KernelError> {
    let kind = if m.has_flag(AS_SHMEM) {
        crate::cgroup::memory::ChargeKind::Shmem
    } else {
        crate::cgroup::memory::ChargeKind::File
    };
    let phys = crate::mm::fault::alloc_user_charged(kind).ok_or(KernelError::OutOfMemory)?;
    let pg = page(phys);
    pg.flags
        .fetch_or(PG_LOCKED | PG_SWAPBACKED, Ordering::Acquire);
    pg.index.store(index, Ordering::Relaxed);
    pg.mapping.store(m.key(), Ordering::Release);
    FRAME_ALLOCATOR.incref(phys);

    let installed = {
        let mut pages = m.i_pages.lock();
        if pages.load(index) == xa_mk_swap(e) {
            let old = pages.store(index, phys, &mut || None);
            debug_assert_eq!(old, Some(xa_mk_swap(e)));
            crate::sync::Sole::sole_add(&m.nrpages, 1);
            crate::sync::Sole::sole_add(&m.swapped, u64::MAX);
            true
        } else {
            false
        }
    };
    if !installed {
        pg.mapping.store(0, Ordering::Release);
        pg.flags
            .fetch_and(!(PG_LOCKED | PG_SWAPBACKED), Ordering::Release);
        // Drop cache ref + our alloc ref
        put_page(phys);
        put_page(phys);
        return Ok(None);
    }

    // SAFETY: `PG_LOCKED` was set on `phys` above and published in `i_pages`.
    let guard = unsafe { PageGuard::from_locked(PhysAddr::new(phys)) };

    // Read the page from swap with only the page lock held (I/O sleeps).
    if super::swap::swapfile::swap_read_page(e, phys).is_err() {
        let restored = {
            let mut pages = m.i_pages.lock();
            if pg.mapping.load(Ordering::Acquire) == m.key() {
                let old = pages.store(index, xa_mk_swap(e), &mut || None);
                debug_assert_eq!(old, Some(phys));
                pg.mapping.store(0, Ordering::Release);
                crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
                crate::sync::Sole::sole_add(&m.swapped, 1);
                true
            } else {
                false
            }
        };
        drop(guard);
        if restored {
            put_page(phys);
        }
        put_page(phys);
        return Err(KernelError::Io);
    }

    set_uptodate(phys);
    count_file(m, 1);
    super::swap::lru::lru_add(phys);
    // Free the swap slot now that the data is safely resident in RAM
    super::swap::swapfile::swap_free(e);
    Ok(Some(guard))
}

/// Like `find_get`, but transparently swaps in a swapped-out shmem page
/// (returning an unlocked uptodate page with a reference, or `None` for a hole);
/// `swapped` is set if it was swapped out.
fn find_get_or_swapin(
    m: &AddressSpace,
    index: u64,
    swapped: &mut bool,
) -> Result<Option<u64>, KernelError> {
    loop {
        match lookup_entry(m, index) {
            Lookup::None => return Ok(None),
            Lookup::Page(p) => return Ok(Some(p)),
            Lookup::Swap(e) => {
                *swapped = true;
                let _inv = m.invalidate_lock.read();
                if let Some(guard) = shmem_swapin(m, index, e)? {
                    let p = guard.phys_u64();
                    drop(guard);
                    return Ok(Some(p));
                }
            }
        }
    }
}

/// Insert the locked page `phys` at `index` (Linux filemap_add_folio),
/// charged to the mapping's file system first (NoSpace); the cache
/// takes a reference. AlreadyExists if a page is there.
fn add(m: &AddressSpace, phys: u64, index: u64) -> Result<(), KernelError> {
    m.charge()?;
    let r = insert(m, phys, index);
    if r.is_err() {
        m.uncharge(1);
    }
    r
}

/// The insertion of `add`, its block charged
fn insert(m: &AddressSpace, phys: u64, index: u64) -> Result<(), KernelError> {
    let pg = page(phys);
    pg.index.store(index, Ordering::Relaxed);
    pg.mapping.store(m.key(), Ordering::Release);
    if m.has_flag(AS_SHMEM) {
        pg.set_flag(PG_SWAPBACKED);
    }
    FRAME_ALLOCATOR.incref(phys);
    // Nothing allocated under the spin lock (Linux xas_nomem)
    let stored = super::xarray::store_nomem_locked(
        || m.i_pages.lock(),
        index,
        phys,
        |pages| {
            if pages.load(index) != 0 {
                Err(KernelError::AlreadyExists)
            } else {
                Ok(())
            }
        },
        KernelError::OutOfMemory,
    );
    match stored {
        Ok((_, pages)) => {
            // Under the i_pages lock, read lock-free (Linux nrpages under
            // the xa_lock, READ_ONCE): a load and a store
            crate::sync::Sole::sole_add(&m.nrpages, 1);
            drop(pages);
            count_file(m, 1);
            if !m.has_flag(AS_UNEVICTABLE) {
                super::swap::lru::lru_add_file(phys);
            }
            Ok(())
        }
        Err(e) => {
            pg.mapping.store(0, Ordering::Release);
            pg.clear_flag(PG_SWAPBACKED);
            put_page(phys);
            Err(e)
        }
    }
}

/// The page at `index`, locked, with a reference, created (not
/// uptodate) if absent (Linux __filemap_get_folio FGP_LOCK|FGP_CREAT)
pub fn grab(m: &AddressSpace, index: u64) -> Result<PageGuard, KernelError> {
    loop {
        match lookup_entry(m, index) {
            Lookup::Page(phys) => {
                let guard = PageGuard::lock(PhysAddr::new(phys));
                if page(phys).mapping.load(Ordering::Acquire) == m.key() {
                    return Ok(guard);
                }
                // Removed while we waited for the lock (truncate)
                drop(guard);
                put_page(phys);
            }
            Lookup::Swap(e) => {
                if let Some(guard) = shmem_swapin(m, index, e)? {
                    return Ok(guard);
                }
            }
            Lookup::None => {
                if let Some(guard) = add_new(m, index)? {
                    return Ok(guard);
                }
            }
        }
    }
}

/// A new page at `index`, locked, not uptodate, with a reference
/// (Linux filemap_alloc_folio + filemap_add_folio); None if one is
/// there already (Linux EEXIST)
fn add_new(m: &AddressSpace, index: u64) -> Result<Option<PageGuard>, KernelError> {
    let kind = if m.has_flag(AS_SHMEM) {
        crate::cgroup::memory::ChargeKind::Shmem
    } else {
        crate::cgroup::memory::ChargeKind::File
    };
    let phys = crate::mm::fault::alloc_user_charged(kind).ok_or(KernelError::OutOfMemory)?;
    let pg = page(phys);
    pg.flags.fetch_or(PG_LOCKED, Ordering::Acquire);
    match add(m, phys, index) {
        // SAFETY: `PG_LOCKED` was set on `phys` above and published in `i_pages`.
        Ok(()) => Ok(Some(unsafe { PageGuard::from_locked(PhysAddr::new(phys)) })),
        Err(e) => {
            pg.flags.fetch_and(!PG_LOCKED, Ordering::Release);
            put_page(phys);
            match e {
                KernelError::AlreadyExists => Ok(None),
                e => Err(e),
            }
        }
    }
}

/// Fill the locked `page` through ->read_folio and wait for the read to
/// end (Linux filemap_read_folio): Ok if it is uptodate then, EIO if
/// not. The page comes back unlocked either way; a failed one stays
/// cached, not uptodate, for a later read to retry: it may hold dirty
/// buffers a write left (a block device page written in part)
fn filemap_read_folio(inode: &Inode, page: PageGuard, index: u64) -> Result<(), KernelError> {
    let pa = page.phys();
    inode.i_mapping().aops().read_folio(inode, page, index)?;
    super::page::wait_on_page_locked(pa);
    if uptodate(pa.as_u64()) {
        Ok(())
    } else {
        Err(KernelError::Io)
    }
}

/// The page at `index` of `inode`, uptodate, unlocked, with a
/// reference (Linux read_mapping_folio -> do_read_cache_folio); one it
/// must create or fill is, under the mapping's invalidate_lock read
/// (Linux filemap_create_folio, filemap_update_page, filemap_fault)
pub fn read_page(inode: &Inode, index: u64) -> Result<u64, KernelError> {
    read_page_major(inode, index, &mut false)
}

/// `read_page`, `major` as in `fault`
fn read_page_major(inode: &Inode, index: u64, major: &mut bool) -> Result<u64, KernelError> {
    let m = inode.i_mapping();
    loop {
        let Some(phys) = find_get_or_swapin(m, index, major)? else {
            // A hole in a tmpfs file is a new page, nothing is read
            *major |= !m.has_flag(AS_SHMEM);
            let _inv = m.invalidate_lock.read();
            let Some(guard) = add_new(m, index)? else {
                continue;
            };
            let phys = guard.phys_u64();
            return read_done(phys, filemap_read_folio(inode, guard, index));
        };
        if uptodate(phys) {
            return Ok(phys);
        }
        let inv = m.invalidate_lock.read();
        let Some(guard) = PageGuard::try_lock(PhysAddr::new(phys)) else {
            // A read in flight: wait for it, then look again (Linux
            // filemap_update_page: folio_put_wait_locked with the
            // invalidate_lock dropped)
            drop(inv);
            super::page::wait_on_page_locked(PhysAddr::new(phys));
            put_page(phys);
            continue;
        };
        // Truncated from the mapping meanwhile
        if page(phys).mapping.load(Ordering::Acquire) != m.key() {
            drop(guard);
            put_page(phys);
            continue;
        }
        // Someone else locked and filled the page in a very small window
        if uptodate(phys) {
            drop(guard);
            return Ok(phys);
        }
        let r = filemap_read_folio(inode, guard, index);
        drop(inv);
        return read_done(phys, r);
    }
}

/// `read_page`'s result for the page `phys` its read `r` filled: the
/// page (truncated meanwhile or not: its data stays valid, as Linux
/// returns it), or the error with the reference dropped
fn read_done(phys: u64, r: Result<(), KernelError>) -> Result<u64, KernelError> {
    r.map(|()| phys).inspect_err(|_| put_page(phys))
}

/// Remove the locked page `phys` from `m` (Linux
/// __filemap_remove_folio + the cache's reference)
pub fn remove(m: &AddressSpace, phys: u64) {
    let pg = page(phys);
    if pg.mapping.load(Ordering::Acquire) != m.key() {
        return;
    }
    let index = pg.index.load(Ordering::Relaxed);
    {
        let mut pages = m.i_pages.lock();
        let old = pages.erase(index);
        debug_assert_eq!(old, phys);
        pg.mapping.store(0, Ordering::Release);
        // Under the i_pages lock (Linux page_cache_delete: nrpages -= nr)
        crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
    }
    test_clear_dirty(pg);
    count_file(m, -1);
    m.uncharge(1);
    put_page(phys);
}

/// Remove the pages from index `from` on (Linux
/// truncate_inode_pages_range): each is locked first, so a writer or
/// reader holding it finishes
pub fn truncate_from(m: &AddressSpace, from: u64) {
    truncate_pages(m, from, u64::MAX);
}

/// Remove the pages (and swapped-out shmem entries) with index in
/// `[from, last]`, as `truncate_from`
fn truncate_pages(m: &AddressSpace, from: u64, last: u64) {
    let mut at = from;
    while at <= last {
        enum Found {
            Page(u64, u64),
            Swap(u64, SwapEntry),
        }
        let next = {
            let mut pages = m.i_pages.lock();
            match pages.find(at, last, None) {
                Some((index, v)) if xa_is_swap(v) => {
                    let old = pages.erase(index);
                    debug_assert_eq!(old, v);
                    crate::sync::Sole::sole_add(&m.swapped, u64::MAX);
                    Some(Found::Swap(index, xa_to_swap(v)))
                }
                Some((index, p)) if FRAME_ALLOCATOR.incref(p) => Some(Found::Page(index, p)),
                Some((index, _)) => {
                    // Page refcount already 0 (being freed); advance past it
                    drop(pages);
                    match index.checked_add(1) {
                        Some(i) => {
                            at = i;
                            continue;
                        }
                        None => return,
                    }
                }
                None => None,
            }
        };
        let index = match next {
            Some(Found::Swap(index, e)) => {
                super::swap::swapfile::swap_free(e);
                m.uncharge(1);
                index
            }
            Some(Found::Page(index, phys)) => {
                let guard = PageGuard::lock(PhysAddr::new(phys));
                let still_ours = page(phys).mapping.load(Ordering::Acquire) == m.key();
                if still_ours {
                    truncate_folio(m, &guard);
                }
                drop(guard);
                put_page(phys);
                if !still_ours {
                    // A racing shmem_swapin failure may have restored a swap
                    // entry at `index`: re-check `index` rather than skipping it.
                    at = index;
                    continue;
                }
                index
            }
            None => return,
        };
        match index.checked_add(1) {
            Some(i) => at = i,
            None => return,
        }
    }
}

/// Drop every page of a mapping nobody else can reach any more (Linux
/// truncate_inode_pages_final, from eviction): every page locked and
/// truncated, as Linux, so a holder of a page's lock
/// (`folio_mark_dirty_lock`) keeps the mapping and its inode until it
/// unlocks. A page whose buffers stay busy (a reference held elsewhere)
/// leaves with them. Nothing adds a page meanwhile (no reference is
/// left): the tree is empty after, and its nodes go.
fn truncate_final(m: &AddressSpace) {
    truncate_pages(m, 0, u64::MAX);
    debug_assert_eq!(m.nrpages(), 0, "filemap: a page added in teardown");
    debug_assert_eq!(m.swapped(), 0, "filemap: a swap entry left in teardown");
    count_file(m, -(m.nrpages() as i64));
    m.uncharge(m.nrpages() + m.swapped());
    // Drain any residual swap entries without heap allocation under i_pages.lock()
    let mut next = 0u64;
    let mut done = false;
    while !done {
        let swap = {
            let mut pages = m.i_pages.lock();
            let mut found = None;
            while let Some((idx, v)) = pages.find(next, u64::MAX, None) {
                if idx == u64::MAX {
                    done = true;
                } else {
                    next = idx + 1;
                }
                if xa_is_swap(v) {
                    pages.erase(idx);
                    found = Some(xa_to_swap(v));
                    break;
                }
                if done {
                    break;
                }
            }
            found
        };
        match swap {
            Some(e) => {
                let _ = super::swap::swapfile::swap_free(e);
            }
            None => break,
        }
    }
    {
        let mut pages = m.i_pages.lock();
        pages.destroy(&mut |v| {
            if !xa_is_swap(v) {
                let pg = page(v);
                pg.mapping.store(0, Ordering::Release);
                test_clear_dirty(pg);
                put_page(v);
            }
        });
    }
    m.nrpages.store(0, Ordering::Relaxed);
    m.swapped.store(0, Ordering::Relaxed);
}

/// Set the page's dirty bit and the mapping's DIRTY mark, and mark its
/// inode dirty (Linux folio_mark_dirty: ->dirty_folio, whose
/// __folio_mark_dirty calls __mark_inode_dirty(I_DIRTY_PAGES)). Under
/// the page lock, the page in `m` or truncated from it.
pub fn dirty_page(m: &AddressSpace, phys: u64) {
    if !m.aops().can_dirty() {
        return;
    }
    m.aops().dirty_folio(m, phys);
    mark_host_dirty(m);
}

/// The generic dirtying (Linux filemap_dirty_folio): PG_dirty and the
/// DIRTY mark, counted
pub fn dirty_folio(m: &AddressSpace, phys: u64) {
    if !test_set_page_dirty(phys) {
        account_dirtied(m, phys);
    }
}

/// Mark the mapping's inode dirty for its pages (Linux
/// __mark_inode_dirty(mapping->host, I_DIRTY_PAGES)), borrowed with the
/// mapping, no reference taken: one being freed is skipped there
fn mark_host_dirty(m: &AddressSpace) {
    if let Some(inode) = m.host() {
        crate::fs::pageio::fs_writeback::mark_inode_dirty_pages(inode);
    }
}

/// Dirty the page at `phys` under its lock (Linux folio_mark_dirty_lock,
/// as unpin_user_pages_dirty_lock calls it for a page not yet dirty): a
/// page-cache page through its mapping (`dirty_page`), which the lock
/// keeps (removal from a cache takes the page lock, and an inode's
/// teardown truncates every page under it before the mapping goes); a
/// page in no mapping (anonymous, or truncated meanwhile) gets its
/// dirty bit only (Linux noop_dirty_folio). Thread context; the caller
/// holds a reference on the page.
pub fn folio_mark_dirty_lock(phys: u64) {
    if page_dirty(phys) {
        return;
    }
    let _guard = PageGuard::lock(PhysAddr::new(phys));
    // SAFETY: locked here until after the borrow's last use
    match unsafe { locked_mapping(phys) } {
        Some(m) => dirty_page(m, phys),
        None => {
            test_set_page_dirty(phys);
        }
    }
}

/// The page-cache mapping of the locked page at `phys` (Linux
/// folio->mapping under the folio lock)
///
/// # Safety
/// The caller holds the page's lock as long as the borrow lives.
unsafe fn locked_mapping<'a>(phys: u64) -> Option<&'a AddressSpace> {
    let pg = page(phys);
    if pg.flags.load(Ordering::Acquire) & (PG_ANON | PG_SLAB) != 0 {
        return None;
    }
    let key = pg.mapping.load(Ordering::Acquire);
    if key == 0 || key & 1 != 0 {
        return None;
    }
    // SAFETY: a page-cache page's mapping word is its AddressSpace's
    // address (`insert`); it is cleared only under the page lock
    // (`remove`, `truncate_final`'s truncation, an insert undone on a
    // page its inserter locked), and the inode holding the mapping is
    // torn down only after `truncate_final` locked every page, so the
    // mapping lives while the caller holds this page's lock (its
    // contract)
    Some(unsafe { &*(key as *const AddressSpace) })
}

/// The mapping's host inode borrowed directly (no `InodeRef` grab/drop;
/// safe in atomic/RCU contexts such as `mark_buffer_dirty`).
pub fn host_inode(m: &AddressSpace) -> Option<&Inode> {
    m.host()
}

/// A reference on the mapping's inode, unless it has none or its last
/// went
pub fn host_igrab(m: &AddressSpace) -> Option<InodeRef> {
    m.host().and_then(Inode::igrab)
}

/// Write-protect every writable PTE mapping page `index` (`phys`) of
/// `m` (Linux folio_mkclean through i_mmap), so the next write through
/// a shared mapping faults and dirties the page again. Sleeps (the
/// chain); takes each PTE lock.
fn mkclean(m: &AddressSpace, index: u64, phys: u64) {
    use crate::arch::paging;
    let chain = m.i_mmap.read();
    for (avc, tables) in chain.entries() {
        let (Some(addr), Some(mm)) = (avc.address(index), avc.mm.upgrade()) else {
            continue;
        };
        let Some(ptep) = tables.pte(addr) else {
            continue;
        };
        let t = ptep.lock();
        let e = t.entry(addr);
        // The MMU may set accessed/dirty meanwhile (under the PTE lock
        // only it changes the entry): a compare-exchange keeps those
        // bits, where a load then store could drop a dirty bit set by a
        // write racing the clean (as mprotect's change_pte)
        let mut pte = e.load(Ordering::Acquire);
        let cleaned = loop {
            if !(paging::pte_present(pte)
                && paging::pte_addr(pte) == phys
                && paging::pte_write(pte))
            {
                break false;
            }
            match e.compare_exchange(
                pte,
                paging::pte_wrprotect(pte),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break true,
                Err(now) => pte = now,
            }
        };
        if cleaned {
            super::tlb::flush_tlb_page(&mm, addr);
        }
    }
}

/// Record a writeback error of `inode`'s pages on its mapping and its
/// filesystem, for fsync and syncfs to report (Linux mapping_set_error:
/// wb_err and s_wb_err)
pub fn mapping_set_error(inode: &Inode, e: KernelError) {
    inode.i_mapping().wb_err.set(e);
    if let Some(sb) = inode.superblock() {
        sb.s_wb_err.set(e);
    }
}

/// `mapping_set_error` from any context, taking no reference: the
/// mapping's `wb_err` and its inode's superblock's `s_wb_err` (Linux
/// mapping_set_error from a bio completion)
///
/// # Safety
/// The mapping's inode has not dropped its superblock (its teardown is
/// not past `destroy_inode` dropping its `i_data`, before its
/// superblock): the caller holds a reference, or a locked buffer of a
/// page still in the mapping (the teardown's truncate waits for every
/// buffer's lock, `discard_buffer`, before `i_data` is gone).
pub unsafe fn mapping_set_error_raw(m: &AddressSpace, e: KernelError) {
    m.wb_err.set(e);
    if let Some(sb) = m.host().and_then(Inode::superblock) {
        sb.s_wb_err.set(e);
    }
}

/// The pages over a direct write could not be dropped after it (Linux
/// dio_warn_stale_pagecache): the mapping's writeback error is EIO,
/// which the next fsync of each open file reports, and a warning
pub fn dio_warn_stale_pagecache(inode: &Inode) {
    inode.i_mapping().wb_err.set(KernelError::Io);
    crate::printkln!(
        "Page cache invalidation failure on direct I/O.  Possible data corruption due to collision with buffered I/O!"
    );
}

/// Write every dirty page of `inode` and wait (Linux
/// filemap_write_and_wait, synchronous I/O): each is locked, its dirty
/// bit and mark cleared, then written. The first error is returned
/// after the others were tried, and each is recorded on the mapping
/// (`mapping_set_error`); a page that failed stays clean (the data is
/// in the page still, as Linux).
pub fn write_and_wait(inode: &Inode) -> Result<(), KernelError> {
    write_range(inode, 0, u64::MAX)
}

/// `write_and_wait` of the pages with index in [first, last] (Linux
/// filemap_write_and_wait_range)
pub fn write_range(inode: &Inode, first: u64, last: u64) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    let mut err = Ok(());
    let mut at = first;
    loop {
        let next = {
            let pages = m.i_pages.lock();
            pages
                .find(at, last, Some(MARK_DIRTY))
                .filter(|&(_, p)| !xa_is_swap(p) && FRAME_ALLOCATOR.incref(p))
        };
        let Some((index, phys)) = next else {
            break;
        };
        let guard = PageGuard::lock(PhysAddr::new(phys));
        let pg = page(phys);
        if pg.mapping.load(Ordering::Acquire) == m.key() {
            // Under writeback while it is written (Linux
            // folio_start_writeback): a concurrent write_range of the
            // same pages, which no longer finds it dirty, waits for it
            {
                let mut pages = m.i_pages.lock();
                pages.clear_mark(index, MARK_DIRTY);
                pages.set_mark(index, MARK_WRITEBACK);
            }
            // Write-protected first: a write through a mapping after
            // this faults and dirties the page again (folio_mkclean)
            mkclean(m, index, phys);
            if test_clear_dirty(pg)
                && let Err(e) = m.aops().writepage(inode, &guard, index)
            {
                mapping_set_error(inode, e);
                if err.is_ok() {
                    err = Err(e);
                }
            }
            m.i_pages.lock().clear_mark(index, MARK_WRITEBACK);
        }
        drop(guard);
        put_page(phys);
        match index.checked_add(1) {
            Some(n) => at = n,
            None => break,
        }
    }
    wait_writeback(m, first, last);
    err
}

/// Write back the dirty pages holding bytes [start, end] of `inode` and
/// wait (Linux filemap_write_and_wait_range): nothing to do in an empty
/// mapping
pub fn write_and_wait_range(inode: &Inode, start: u64, end: u64) -> Result<(), KernelError> {
    if end < start || inode.i_mapping().nrpages() == 0 {
        return Ok(());
    }
    let p = PAGE_SIZE as u64;
    write_range(inode, start / p, end / p)
}

/// Write back the dirty pages of `file`'s mapping holding bytes
/// [start, end] and wait, then report its writeback error since the
/// file last looked, once; the first error (Linux
/// file_write_and_wait_range)
pub fn file_write_and_wait_range(
    file: &crate::fs::file::File,
    start: u64,
    end: u64,
) -> Result<(), KernelError> {
    if end < start {
        return Ok(());
    }
    let r = match file.mapping_inode() {
        Some(host) => write_and_wait_range(&host, start, end),
        None => Ok(()),
    };
    r.and(file.check_and_advance_wb_err())
}

/// Some page of `m` has mark `mark` (Linux mapping_tagged)
pub fn mapping_tagged(m: &AddressSpace, mark: usize) -> bool {
    m.i_pages.lock().marked(mark)
}

/// A page is cached for bytes [start, end] (Linux
/// filemap_range_has_page)
pub fn range_has_page(m: &AddressSpace, start: u64, end: u64) -> bool {
    let p = PAGE_SIZE as u64;
    end >= start && m.i_pages.lock().find(start / p, end / p, None).is_some()
}

/// A page for bytes [start, end] is dirty, locked or under writeback:
/// direct I/O there would first wait for it (Linux
/// filemap_range_needs_writeback). The flags are read without a
/// reference (a racing change is a stale answer, as Linux under RCU).
pub fn range_needs_writeback(m: &AddressSpace, start: u64, end: u64) -> bool {
    if end < start || m.nrpages() == 0 {
        return false;
    }
    let (first, last) = (start / PAGE_SIZE as u64, end / PAGE_SIZE as u64);
    {
        let pages = m.i_pages.lock();
        if !pages.marked(MARK_DIRTY) && !pages.marked(MARK_WRITEBACK) {
            return false;
        }
    }
    let mut at = first;
    loop {
        let next = {
            let pages = m.i_pages.lock();
            pages
                .find(at, last, None)
                .map(|(i, phys)| (i, phys, pages.get_mark(i, MARK_WRITEBACK)))
        };
        let Some((index, phys, wb)) = next else {
            return false;
        };
        if !xa_is_swap(phys)
            && (wb || page(phys).flags.load(Ordering::Acquire) & (PG_DIRTY | PG_LOCKED) != 0)
        {
            return true;
        }
        match index.checked_add(1) {
            Some(n) => at = n,
            None => return false,
        }
    }
}

/// Drop the pages of `inode` with index in [first, last], unmapping them
/// from every mapping first (Linux invalidate_inode_pages2_range): EBUSY
/// if one could not go, the others still do. Sleeps (page locks).
pub fn invalidate_pages2(inode: &Inode, first: u64, last: u64) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    if m.nrpages() == 0 {
        return Ok(());
    }
    let (mut ret, mut unmapped, mut at) = (Ok(()), false, first);
    while at <= last {
        let Some((index, phys)) = find_get_range(m, at, last) else {
            break;
        };
        // A mapped file: the rest of the range is unmapped at once first
        // (Linux: at the first mapped folio)
        if !unmapped && !m.i_mmap.is_empty() {
            unmap_pages(m, index, last);
            unmapped = true;
        }
        let guard = PageGuard::lock(PhysAddr::new(phys));
        if page(phys).mapping.load(Ordering::Acquire) == m.key()
            && let Err(e) = unmap_invalidate(m, phys, index)
        {
            ret = Err(e);
        }
        drop(guard);
        put_page(phys);
        match index.checked_add(1) {
            Some(n) => at = n,
            None => break,
        }
    }
    ret
}

/// Drop the locked page `phys`, index `index` of `m`, unmapped first
/// (Linux folio_unmap_invalidate): EBUSY if its private data stays (a
/// dirty or busy buffer) or it is dirty (no ->launder_folio). Unmapped
/// again under the page lock: a fault maps a file page under it, so
/// none can have mapped it since.
fn unmap_invalidate(m: &AddressSpace, phys: u64, index: u64) -> Result<(), KernelError> {
    if !m.i_mmap.is_empty() {
        unmap_pages(m, index, index);
    }
    if !filemap_release_folio(m, phys) || page_dirty(phys) {
        return Err(KernelError::Busy);
    }
    remove(m, phys);
    Ok(())
}

/// Wait for the pages with index in [first, last] that another thread
/// is writing back (Linux filemap_fdatawait_range): it holds each one's
/// page lock across the write
fn wait_writeback(m: &AddressSpace, first: u64, last: u64) {
    let mut at = first;
    loop {
        let next = {
            let pages = m.i_pages.lock();
            pages
                .find(at, last, Some(MARK_WRITEBACK))
                .filter(|&(_, p)| !xa_is_swap(p) && FRAME_ALLOCATOR.incref(p))
        };
        let Some((index, phys)) = next else {
            return;
        };
        let _guard = PageGuard::lock(PhysAddr::new(phys));
        drop(_guard);
        put_page(phys);
        match index.checked_add(1) {
            Some(n) => at = n,
            None => return,
        }
    }
}

/// Drop the clean, unmapped, unused pages of `inode` with index in
/// [first, last] (Linux invalidate_mapping_pages: best effort; dirty,
/// locked, mapped or otherwise referenced pages stay)
pub fn invalidate_clean(inode: &Inode, first: u64, last: u64) -> u64 {
    let m = inode.i_mapping();
    // The cache is the only copy of an unevictable or shmem mapping's data
    // (ramfs and tmpfs/shmem have no backing filesystem to re-read from)
    if m.has_flag(AS_UNEVICTABLE | AS_SHMEM) {
        return 0;
    }
    let mut freed = 0;
    let mut at = first;
    while at <= last {
        let Some((index, phys)) = find_get_range(m, at, last) else {
            return freed;
        };
        if let Some(_guard) = PageGuard::try_lock(PhysAddr::new(phys))
            && evict_folio(m, phys)
        {
            freed += 1;
        }
        put_page(phys);
        match index.checked_add(1) {
            Some(n) => at = n,
            None => return freed,
        }
    }
    freed
}

/// Drop the locked page `phys` of `m` if clean and used by nobody
/// else (Linux mapping_evict_folio): its private data released first
fn evict_folio(m: &AddressSpace, phys: u64) -> bool {
    let pg = page(phys);
    if pg.mapping.load(Ordering::Acquire) != m.key()
        || pg.flags.load(Ordering::Acquire) & (PG_DIRTY | PG_WRITEBACK) != 0
    {
        return false;
    }
    // The cache's reference, ours, and the private data's: no PTE or
    // user holds it
    let private = u32::from(folio_private(phys).is_some());
    if FRAME_ALLOCATOR.refcount(phys) > 2 + private {
        return false;
    }
    if !filemap_release_folio(m, phys) {
        return false;
    }
    // Atomically verify mapping, clean state, and freeze the cache's reference
    // (`2 -> 1`, leaving the caller's reference for `put_page`) under
    // `i_pages.lock()` (Linux `__remove_mapping`), closing any race with
    // concurrent `find_get`.
    let index = pg.index.load(Ordering::Relaxed);
    let evicted = {
        let mut pages = m.i_pages.lock();
        if pg.mapping.load(Ordering::Acquire) == m.key()
            && !page_dirty(phys)
            && !writeback(phys)
            && pg
                .refcount
                .compare_exchange(2, 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let old = pages.erase(index);
            debug_assert_eq!(old, phys);
            pg.mapping.store(0, Ordering::Release);
            crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
            true
        } else {
            false
        }
    };
    if !evicted {
        return false;
    }
    count_file(m, -1);
    m.uncharge(1);
    true
}

/// Drop every page of `inode` (Linux kill_bdev / truncate_inode_pages
/// from 0), after `write_and_wait` if they must reach the disk
pub fn invalidate(inode: &Inode) {
    // Unmapped first and again after (Linux truncate_inode_pages unmaps
    // a mapped folio): no mapping keeps an orphaned page whose writes
    // would reach nothing
    unmap_mapping_range(inode.i_mapping(), 0);
    truncate_from(inode.i_mapping(), 0);
    unmap_mapping_range(inode.i_mapping(), 0);
}

/// Linux simple_write_begin: the page, locked; one not uptodate (a
/// mapping with no backing store: a page not cached is a hole) has the
/// bytes outside the write zeroed, and simple_write_end marks it
/// uptodate
pub fn simple_write_begin(inode: &Inode, pos: u64, len: usize) -> Result<PageGuard, KernelError> {
    let page = grab(inode.i_mapping(), pos / PAGE_SIZE as u64)?;
    if !uptodate(page.phys_u64()) && len != PAGE_SIZE {
        let from = (pos % PAGE_SIZE as u64) as usize;
        // SAFETY: `page` is a pinned, locked page-cache frame from `grab`.
        unsafe {
            page.zero_range(0, from);
            page.zero_from(from + len);
        }
    }
    Ok(page)
}

/// Linux simple_write_end: a page that was not read in (a whole-page
/// write) has the part a short copy left zeroed and is uptodate; extend
/// i_size, dirty, unlock
pub fn simple_write_end(
    inode: &Inode,
    pos: u64,
    len: usize,
    copied: usize,
    page: PageGuard,
) -> usize {
    let phys = page.phys_u64();
    if !uptodate(phys) {
        if copied < len {
            let from = (pos % PAGE_SIZE as u64) as usize;
            // SAFETY: `page` is a pinned, locked page-cache frame from `write_begin`.
            unsafe { page.zero_range(from + copied, len - copied) };
        }
        set_uptodate(phys);
    }
    let end = pos + copied as u64;
    if end > inode.get_size() {
        inode.set_size(end);
    }
    dirty_page(inode.i_mapping(), phys);
    drop(page);
    put_page(phys);
    copied
}

/// Data already moved wins over a later error
fn short(done: usize, e: KernelError) -> Result<usize, KernelError> {
    if done > 0 { Ok(done) } else { Err(e) }
}

/// Read file data at `pos` into `buf` (Linux filemap_read): up to EOF
pub fn read(inode: &Inode, buf: &mut [u8], pos: u64) -> Result<usize, KernelError> {
    read_iter(inode, &mut IovDest::kernel(buf), pos)
}

/// Read file data at `pos` into `to` up to EOF (Linux filemap_read):
/// page by page, each uptodate and held by a reference, not locked,
/// while it is copied out
pub fn read_iter(inode: &Inode, to: &mut IovDest<'_>, pos: u64) -> Result<usize, KernelError> {
    read_with(inode, to, pos, &|i| read_page(inode, i).map(Some))
}

/// `read_iter` that waits for no I/O (Linux filemap_read with
/// IOCB_NOWAIT): only cached, uptodate pages are copied; EAGAIN at the
/// first other one if nothing was read
pub fn read_iter_nowait(
    inode: &Inode,
    to: &mut IovDest<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    read_with(inode, to, pos, &|i| match find_get(inode.i_mapping(), i) {
        Some(p) if uptodate(p) => Ok(Some(p)),
        Some(p) => {
            put_page(p);
            Err(KernelError::WouldBlock)
        }
        None => Err(KernelError::WouldBlock),
    })
}

/// `read_iter` of a file whose cache is its only copy (Linux
/// shmem_file_read_iter, SGP_READ): a page not cached is a hole, read
/// as zeros without adding one
pub fn read_iter_holes(
    inode: &Inode,
    to: &mut IovDest<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    read_with(
        inode,
        to,
        pos,
        &|i| match find_get_or_swapin(inode.i_mapping(), i, &mut false)? {
            None => Ok(None),
            Some(p) if uptodate(p) => Ok(Some(p)),
            Some(p) => {
                put_page(p);
                read_page(inode, i).map(Some)
            }
        },
    )
}

/// The loop of `read_iter`: `get` gives each page uptodate with a
/// reference, or None for zeros
fn read_with(
    inode: &Inode,
    to: &mut IovDest<'_>,
    pos: u64,
    get: &dyn Fn(u64) -> Result<Option<u64>, KernelError>,
) -> Result<usize, KernelError> {
    let mut done = 0;
    while !to.is_empty() {
        let at = pos + done as u64;
        if at >= inode.get_size() {
            break;
        }
        let index = at / PAGE_SIZE as u64;
        let page = match get(index) {
            Ok(p) => p,
            Err(e) => return short(done, e),
        };
        // i_size again after the page was read (a truncate may have
        // raced the read)
        let size = inode.get_size();
        let off = (at % PAGE_SIZE as u64) as usize;
        let n = (PAGE_SIZE - off)
            .min(to.len())
            .min(size.saturating_sub(at) as usize);
        let r = match page {
            Some(phys) => {
                // Mark accessed at most once per distinct page index (Linux
                // filemap_read `pos_same_folio`) so small sequential reads
                // within one page do not promote streamed data to ActiveFile.
                // Check with a plain load first to avoid a locked `swap` RMW
                // on repeated reads of the same page.
                if n > 0 {
                    let last = &inode.i_mapping().last_read_index;
                    if last.load(Ordering::Relaxed) != index {
                        last.store(index, Ordering::Relaxed);
                        super::swap::lru::mark_page_accessed(phys);
                    }
                }
                // SAFETY: an uptodate page with our reference, no
                // reference to it held; writers hold its lock, a racing
                // one gives torn data as on Linux
                let r = unsafe { to.copy_from_page(phys, off, n) };
                put_page(phys);
                r
            }
            None => to.zero(n),
        };
        match r {
            Ok(c) if c == n && n > 0 => done += c,
            Ok(c) => return Ok(done + c),
            Err(e) => return short(done, e),
        }
    }
    Ok(done)
}

/// Write `buf` at `pos` through the page cache; see [`write_iter`]
pub fn perform_write(inode: &Inode, buf: &[u8], pos: u64) -> Result<usize, KernelError> {
    write_iter(inode, &mut IovSource::kernel(buf), pos)
}

/// Write `from` at `pos` through the page cache (Linux
/// generic_perform_write); the caller holds i_rwsem. Each page's source
/// bytes are faulted in before the page is locked and copied with
/// faults disabled under the lock (a fault there could need that very
/// page); a rejected copy is retried, for just the bytes it got if
/// some. A failure after some bytes reports those; a source that
/// cannot be faulted in is EFAULT.
pub fn write_iter(inode: &Inode, from: &mut IovSource<'_>, pos: u64) -> Result<usize, KernelError> {
    let a = inode.i_mapping().aops();
    write_with(inode, from, pos, &|at, n| a.write_begin(inode, at, n))
}

/// `write_iter` that waits for nothing (Linux generic_perform_write
/// with IOCB_NOWAIT: FGP_NOWAIT pages): a page another holds locked,
/// or one a partial write would first have to read, ends it with
/// EAGAIN (the bytes before it written), through ->write_begin_nowait:
/// block devices (an O_DIRECT write's buffered rest).
pub fn write_iter_nowait(
    inode: &Inode,
    from: &mut IovSource<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    let a = inode.i_mapping().aops();
    write_with(inode, from, pos, &|at, n| {
        a.write_begin_nowait(inode, at, n)
    })
}

/// simple_write_begin's page for a write of `n` bytes at `at`, without
/// waiting: EAGAIN where that would wait for a page lock or a read
pub fn grab_nowait(inode: &Inode, at: u64, n: usize) -> Result<PageGuard, KernelError> {
    let m = inode.i_mapping();
    let index = at / PAGE_SIZE as u64;
    let whole = n == PAGE_SIZE || index * PAGE_SIZE as u64 >= inode.get_size();
    let Some(phys) = find_get(m, index) else {
        if !whole {
            return Err(KernelError::WouldBlock);
        }
        return simple_write_begin(inode, at, n);
    };
    let Some(guard) = PageGuard::try_lock(PhysAddr::new(phys)) else {
        put_page(phys);
        return Err(KernelError::WouldBlock);
    };
    if page(phys).mapping.load(Ordering::Acquire) != m.key() || !(whole || uptodate(phys)) {
        drop(guard);
        put_page(phys);
        return Err(KernelError::WouldBlock);
    }
    if !uptodate(phys) && index * PAGE_SIZE as u64 >= inode.get_size() {
        // SAFETY: `guard` is a pinned, locked page-cache frame looked up in `m`.
        unsafe { guard.zero_all() };
        set_uptodate(phys);
    }
    Ok(guard)
}

/// The loop of `write_iter`: `begin` gives each page locked, with a
/// reference (Linux ->write_begin)
fn write_with(
    inode: &Inode,
    from: &mut IovSource<'_>,
    pos: u64,
    begin: &dyn Fn(u64, usize) -> Result<PageGuard, KernelError>,
) -> Result<usize, KernelError> {
    let a = inode.i_mapping().aops();
    let mut done = 0;
    let mut limit = PAGE_SIZE;
    while !from.is_empty() {
        let at = pos + done as u64;
        let off = (at % PAGE_SIZE as u64) as usize;
        let n = (PAGE_SIZE - off).min(from.len()).min(limit);
        if from.fault_in(n) == n {
            return short(done, KernelError::BadAddress);
        }
        let page = match begin(at, n) {
            Ok(p) => p,
            Err(e) => return short(done, e),
        };
        match copy_page(inode, a, from, page, at, n) {
            Ok(w) => {
                done += w;
                limit = PAGE_SIZE;
            }
            Err(0) => {}
            Err(c) => limit = c,
        }
        // After each page, so a short write still lands (an exiting
        // task's acct record), but a copy the source keeps refusing
        // cannot hold i_rwsem forever (Linux generic_perform_write)
        if crate::signal::fatal_signal_pending() {
            return short(done, KernelError::Interrupted);
        }
    }
    Ok(done)
}

/// Copy up to `n` bytes of `from` into the locked `page` for a write at
/// `at`, then ->write_end, which releases it (Linux
/// generic_perform_write); the bytes accepted. The source steps back
/// over what ->write_end did not take; none taken (a copy that came up
/// empty, or short into a page that was not read in: Linux
/// block_write_end) is an error with the bytes the copy got, to retry
/// with just those.
fn copy_page(
    inode: &Inode,
    a: &dyn Aops,
    from: &mut IovSource<'_>,
    page: PageGuard,
    at: u64,
    n: usize,
) -> Result<usize, usize> {
    let off = (at % PAGE_SIZE as u64) as usize;
    // SAFETY: the locked page with our reference, no reference to it
    // held
    let c = unsafe { from.copy_to_page_nofault(page.phys_u64(), off, n) };
    let status = a.write_end(inode, at, n, c, page);
    from.revert(c - status);
    if status == 0 {
        return Err(c);
    }
    Ok(status)
}

/// Unmap the file's pages from index `from` on in every mapping of it
/// (Linux unmap_mapping_range with even_cows: private copies too, so
/// they go SIGBUS with the file). The chain held for reading keeps each
/// VMA's page tables (an unmap unlinks the VMA first). Sleeps.
pub fn unmap_mapping_range(m: &AddressSpace, from: u64) {
    unmap_pages(m, from, u64::MAX);
}

/// `unmap_mapping_range` of the pages with index in [from, last]
pub fn unmap_pages(m: &AddressSpace, from: u64, last: u64) {
    let chain = m.i_mmap.read();
    for (avc, t) in chain.entries() {
        let pages = (avc.end - avc.start) / PAGE_SIZE as u64;
        if avc.pgoff + pages <= from || avc.pgoff > last {
            continue;
        }
        let Some(mm) = avc.mm.upgrade() else {
            continue;
        };
        let page_addr = |i: u64| {
            avc.start
                .saturating_add(i.saturating_sub(avc.pgoff).saturating_mul(PAGE_SIZE as u64))
        };
        let start = page_addr(from);
        let end = page_addr(last.saturating_add(1)).min(avc.end);
        let mut tlb = super::gather::Gather::new(&mm);
        super::memory::zap_range(&mut tlb, t, start, end);
    }
}

/// Set i_size and drop the cache beyond it (Linux truncate_setsize):
/// `truncate_pagecache` when it shrinks. The caller holds i_rwsem.
pub fn truncate_setsize(inode: &Inode, size: u64) {
    let old = inode.get_size();
    inode.set_size(size);
    if size < old {
        truncate_pagecache(inode, size);
    }
}

/// Drop the cache beyond byte `size` (Linux truncate_pagecache):
/// mappings of the pages past it are zapped (before and after, catching
/// a fault that raced), the pages removed, and the partial last page
/// zeroed past it. The caller holds i_rwsem.
pub fn truncate_pagecache(inode: &Inode, size: u64) {
    let m = inode.i_mapping();
    let from = size.div_ceil(PAGE_SIZE as u64);
    unmap_mapping_range(m, from);
    truncate_from(m, from);
    unmap_mapping_range(m, from);
    let off = (size % PAGE_SIZE as u64) as usize;
    if off != 0
        && let Ok(Some(phys)) = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
            find_get_or_swapin(m, size / PAGE_SIZE as u64, &mut false)
        })
    {
        let guard = PageGuard::lock(PhysAddr::new(phys));
        if uptodate(phys) {
            // SAFETY: `guard` is a pinned, locked page-cache frame from `m`.
            unsafe { guard.zero_from(off) };
        }
        // Linux truncate_inode_partial_folio: the private data past the
        // size goes too
        if page(phys).mapping.load(Ordering::Acquire) == m.key() && folio_private(phys).is_some() {
            folio_invalidate(m, &guard, off, PAGE_SIZE - off);
        }
        drop(guard);
        put_page(phys);
    }
}

/// Zero bytes [start, end) of a file whose cache is its only copy
/// (Linux shmem_truncate_range for a punched hole, with
/// truncate_pagecache_range): whole pages are unmapped and dropped (they
/// read back as zeroes), the partial pages at either edge zeroed in
/// place. The caller holds i_rwsem.
pub fn punch_range(inode: &Inode, start: u64, end: u64) {
    if start >= end {
        return;
    }
    let m = inode.i_mapping();
    let ps = PAGE_SIZE as u64;
    let (first, past) = (start.div_ceil(ps), end / ps);
    if first < past {
        unmap_pages(m, first, past - 1);
        truncate_pages(m, first, past - 1);
        unmap_pages(m, first, past - 1);
    }
    let zero = |index: u64, from: u64, to: u64| {
        if let Ok(Some(phys)) = crate::mm::memalloc_scope(crate::task::pf::MEMALLOC, || {
            find_get_or_swapin(m, index, &mut false)
        }) {
            let guard = PageGuard::lock(PhysAddr::new(phys));
            if uptodate(phys) {
                // SAFETY: `guard` is a pinned, locked page-cache frame from `m`.
                unsafe { guard.zero_range(from as usize, (to - from) as usize) };
            }
            drop(guard);
            put_page(phys);
        }
    };
    let (si, ei) = (start / ps, end / ps);
    if si == ei {
        zero(si, start % ps, end % ps);
        return;
    }
    if !start.is_multiple_of(ps) {
        zero(si, start % ps, ps);
    }
    if !end.is_multiple_of(ps) {
        zero(ei, 0, end % ps);
    }
}

/// Allocate the pages of bytes [start, end) of a file whose cache is
/// its only copy (Linux shmem_fallocate, SGP_FALLOC): each new page is
/// charged and cached locked, then left unlocked and not uptodate (it
/// reads as zeros: `read_folio` fills it), so a failure can remove just
/// those again; a page left so by an earlier fallocate is zeroed and
/// made uptodate now, so that undo cannot take it. A fatal signal stops
/// it (EINTR). The caller holds i_rwsem.
pub fn falloc_range(inode: &Inode, start: u64, end: u64) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    let ps = PAGE_SIZE as u64;
    let (first, past) = (start / ps, end.div_ceil(ps));
    for index in first..past {
        let r = if crate::signal::fatal_signal_pending() {
            Err(KernelError::Interrupted)
        } else {
            falloc_page(m, index)
        };
        if let Err(e) = r {
            if index > first {
                undo_falloc(m, first, index - 1);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// One page of `falloc_range`
fn falloc_page(m: &AddressSpace, index: u64) -> Result<(), KernelError> {
    let old = match lookup_entry(m, index) {
        Lookup::Swap(_) => return Ok(()),
        Lookup::Page(p) => Some(p),
        Lookup::None => None,
    };
    let guard = match old {
        Some(p) => PageGuard::lock(PhysAddr::new(p)),
        None => grab(m, index)?,
    };
    let phys = guard.phys_u64();
    if old.is_some() && !uptodate(phys) {
        // SAFETY: `guard` is a pinned, locked page-cache frame from `m`.
        unsafe { guard.zero_all() };
        set_uptodate(phys);
    }
    drop(guard);
    put_page(phys);
    Ok(())
}

/// Remove the pages with index in [first, last] that are not uptodate:
/// those a failed `falloc_range` added (Linux shmem_undo_range,
/// unfalloc)
fn undo_falloc(m: &AddressSpace, first: u64, last: u64) {
    for index in first..=last {
        if let Some(phys) = find_get(m, index) {
            let guard = PageGuard::lock(PhysAddr::new(phys));
            if !uptodate(phys) {
                remove(m, phys);
            }
            drop(guard);
            put_page(phys);
        }
    }
}

/// The page at `index` for a mapping's fault (Linux filemap_fault):
/// uptodate, LOCKED, with a reference for the PTE; past EOF or a read
/// error is SIGBUS. The size is checked again under the page lock and
/// the caller maps the page before unlocking it, so a truncate (which
/// sets the size, then removes pages under their lock, then unmaps)
/// never leaves a mapping of a page past EOF.
/// `major` is set if the page has to be read: from the file, or a
/// tmpfs page from swap (Linux VM_FAULT_MAJOR).
pub fn fault(inode: &Inode, index: u64, major: &mut bool) -> Result<PageGuard, VmFault> {
    let past = |i: &Inode| index >= i.get_size().div_ceil(PAGE_SIZE as u64);
    if past(inode) {
        return Err(VmFault::Bus);
    }
    // Linux vmf_error: ENOMEM is OOM, anything else (a full tmpfs's
    // ENOSPC) SIGBUS
    let err = |e| match e {
        KernelError::OutOfMemory => VmFault::Oom,
        _ => VmFault::Bus,
    };
    loop {
        let phys = read_page_major(inode, index, major).map_err(err)?;
        let guard = PageGuard::lock(PhysAddr::new(phys));
        if page(phys).mapping.load(Ordering::Acquire) != inode.i_mapping().key() {
            // Truncated meanwhile
            drop(guard);
            put_page(phys);
            if past(inode) {
                return Err(VmFault::Bus);
            }
            continue;
        }
        if past(inode) {
            drop(guard);
            put_page(phys);
            return Err(VmFault::Bus);
        }
        return Ok(guard);
    }
}

/// `f` on each inode that may hold reclaimable cache (every
/// superblock's, the block devices' on the bdev superblock) until it
/// returns false; no allocation. `reclaim`: skip a superblock whose
/// s_umount is not free at once (reclaim may run under one)
fn for_each_cache_inode(reclaim: bool, f: &mut dyn FnMut(&Inode) -> bool) {
    use crate::fs::superblock::{iterate_supers, iterate_supers_trylock};
    let mut more = true;
    let each = |sb: &alloc::sync::Arc<crate::fs::superblock::SuperBlock>| {
        more = more
            && crate::fs::inode::for_each_sb_inode(sb, &mut |i| {
                i.i_mapping().nrpages() == 0 || f(i)
            });
    };
    if reclaim {
        iterate_supers_trylock(each);
    } else {
        iterate_supers(each);
    }
}

/// Outcome of attempting to reclaim one isolated page-cache page
pub enum FileReclaim {
    /// Page was removed from the page cache and freed
    Freed,
    /// Page stays in memory (`active`: promote to `ActiveFile`, else `InactiveFile`)
    Keep { active: bool },
}

/// Test whether an isolated active file page was recently referenced (used by
/// `vmscan::shrink_active_list` for `ActiveFile`). Locks the page via trylock
/// to safely read its `AddressSpace`.
pub fn active_file_referenced(phys: u64) -> bool {
    let Some(_guard) = PageGuard::try_lock(PhysAddr::new(phys)) else {
        return true;
    };
    let pg = page(phys);
    // Match Linux shrink_active_list: clear PTE young bits and PG_REFERENCED;
    // keep active ONLY unevictable, VM_LOCKED, or referenced executable file
    // code pages (VM_EXEC && !AS_SHMEM). All other active pages demote to
    // inactive so active lists actually drain under memory pressure.
    let _ = pg.test_clear_referenced();
    // SAFETY: page lock is held across the borrow of `m`.
    match unsafe { locked_mapping(phys) } {
        Some(m) => {
            if m.has_flag(AS_UNEVICTABLE) {
                true
            } else {
                let index = pg.index.load(Ordering::Relaxed);
                let (refs, locked, exec) = super::rmap::folio_referenced_file(m, index, phys);
                locked || (!m.has_flag(AS_SHMEM) && refs > 0 && exec)
            }
        }
        None => false,
    }
}

/// Reclaim one isolated file page from `InactiveFile` (Linux
/// `shrink_folio_list` file branch): checks PTE/page references, unmaps via
/// `i_mmap`, writes back dirty pages via `Aops::writepage` when `io` is true,
/// strips private buffer heads via `filemap_release_folio`, and freezes/frees
/// the page atomically under `i_pages.lock()`.
pub fn reclaim_file_page(phys: u64, io: bool) -> FileReclaim {
    // Declare `inode` and `umount` before `guard` so Rust always unlocks
    // `PG_locked` before releasing `s_umount` or running `iput` (`inode` drop).
    let inode;
    let _umount;
    let Some(guard) = PageGuard::try_lock(PhysAddr::new(phys)) else {
        return FileReclaim::Keep { active: false };
    };
    if super::gup::maybe_dma_pinned(phys) {
        return FileReclaim::Keep { active: true };
    }
    // Never swap out a `!PG_UPTODATE` page (e.g. an unzeroed `fallocate`
    // placeholder), or subsequent `shmem_swapin()` would mark stale RAM uptodate.
    if !uptodate(phys) {
        return FileReclaim::Keep { active: false };
    }
    let pg = page(phys);
    // SAFETY: page lock is held; we release it only after last use of `m`.
    let Some(m_ptr) = (unsafe { locked_mapping(phys) }).map(core::ptr::from_ref) else {
        return FileReclaim::Keep { active: false };
    };
    // SAFETY: `m_ptr` points to the page's `AddressSpace`, kept live while
    // `phys` is locked (and pinned by `inode` below).
    let m = unsafe { &*m_ptr };
    if m.has_flag(AS_UNEVICTABLE | AS_SHMEM) {
        return FileReclaim::Keep { active: true };
    }
    if writeback(phys) {
        return FileReclaim::Keep { active: false };
    }
    inode = match host_igrab(m) {
        Some(i) => i,
        None => return FileReclaim::Keep { active: false },
    };
    let sb = inode.superblock();
    _umount = match sb {
        Some(s) => match crate::fs::superblock::super_trylock_shared(s) {
            Some(g) => Some(g),
            None => return FileReclaim::Keep { active: false },
        },
        None => None,
    };

    let m = inode.i_mapping();
    let index = pg.index.load(Ordering::Relaxed);
    let (refs, locked, _exec) = super::rmap::folio_referenced_file(m, index, phys);
    match super::rmap::check_references(pg, refs, locked) {
        super::rmap::FolioRef::Activate => return FileReclaim::Keep { active: true },
        super::rmap::FolioRef::Keep => return FileReclaim::Keep { active: false },
        super::rmap::FolioRef::Reclaim => {}
    }

    if !super::rmap::try_to_unmap_file(m, index, phys) {
        return FileReclaim::Keep { active: true };
    }

    // Dirty file page writeback from reclaim (Linux shrink_folio_list):
    // ONLY kswapd may call filesystem ->writepage from reclaim; direct reclaim
    // from arbitrary callers never issues FS writeback (avoids self-deadlock on
    // filesystem locks and deep stack recursion).
    if page_dirty(phys) {
        #[cfg(not(test))]
        let is_kswapd = crate::task::percpu::current().has_flag(crate::task::pf::KSWAPD);
        #[cfg(test)]
        let is_kswapd = true;
        if !io || !is_kswapd || !m.aops().can_dirty() {
            return FileReclaim::Keep { active: true };
        }
        {
            let mut pages = m.i_pages.lock();
            pages.clear_mark(index, MARK_DIRTY);
            pages.set_mark(index, MARK_WRITEBACK);
        }
        // `try_to_unmap_file()` already unmapped every PTE under the page lock,
        // so no blocking `mkclean()` (`i_mmap.read()`) is needed here.
        let write_res = if test_clear_dirty(pg) {
            m.aops().writepage(&inode, &guard, index)
        } else {
            Ok(())
        };
        m.i_pages.lock().clear_mark(index, MARK_WRITEBACK);
        if let Err(e) = write_res {
            mapping_set_error(&inode, e);
            return FileReclaim::Keep { active: true };
        }
    }

    // Strip attached buffer heads / private data before evicting
    if !filemap_release_folio(m, phys) {
        return FileReclaim::Keep { active: false };
    }

    // Freeze refcount from 2 (cache + isolation) -> 0 under i_pages.lock()
    // (Linux __remove_mapping)
    let frozen = {
        let mut pages = m.i_pages.lock();
        if pg.mapping.load(Ordering::Acquire) == m.key()
            && !page_dirty(phys)
            && !writeback(phys)
            && pg
                .refcount
                .compare_exchange(2, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let old = pages.erase(index);
            debug_assert_eq!(old, phys);
            pg.mapping.store(0, Ordering::Release);
            crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
            true
        } else {
            false
        }
    };

    if frozen {
        count_file(m, -1);
        m.uncharge(1);
        guard.unlock_frozen();
        FRAME_ALLOCATOR.free_frozen(phys);
        FileReclaim::Freed
    } else {
        FileReclaim::Keep { active: false }
    }
}

/// Swap out one isolated tmpfs/shmem page (Linux `shmem_writeout`):
/// checks references, unmaps PTEs via `i_mmap`, allocates a swap slot, writes
/// the page to swap, freezes refcount `2 -> 0` under `i_pages.lock()`, and
/// replaces the XArray entry with `xa_mk_swap(e)` (keeping tmpfs `used_blocks`
/// charged while swapped).
pub fn reclaim_shmem_page(phys: u64, io: bool, ignore_references: bool) -> FileReclaim {
    if !io {
        return FileReclaim::Keep { active: false };
    }
    // Declare `inode` before `guard` so `PG_locked` always unlocks before `iput`.
    let inode;
    let Some(guard) = PageGuard::try_lock(PhysAddr::new(phys)) else {
        return FileReclaim::Keep { active: false };
    };
    if super::gup::maybe_dma_pinned(phys) {
        return FileReclaim::Keep { active: true };
    }
    // Never swap out a `!PG_UPTODATE` page (e.g. an unzeroed `fallocate`
    // placeholder), or subsequent `shmem_swapin()` would mark stale RAM uptodate.
    if !uptodate(phys) {
        return FileReclaim::Keep { active: false };
    }
    let pg = page(phys);
    // SAFETY: page lock is held; we release it only after last use of `m`.
    let Some(m_ptr) = (unsafe { locked_mapping(phys) }).map(core::ptr::from_ref) else {
        return FileReclaim::Keep { active: false };
    };
    // SAFETY: `m_ptr` points to the page's `AddressSpace`, kept live while
    // `phys` is locked (and pinned by `inode` below).
    let m = unsafe { &*m_ptr };
    if !m.has_flag(AS_SHMEM) || m.has_flag(AS_UNEVICTABLE) {
        return FileReclaim::Keep { active: true };
    }
    inode = match host_igrab(m) {
        Some(i) => i,
        None => return FileReclaim::Keep { active: false },
    };
    let m = inode.i_mapping();
    let index = pg.index.load(Ordering::Relaxed);

    if !ignore_references {
        let (refs, locked, _exec) = super::rmap::folio_referenced_file(m, index, phys);
        match super::rmap::check_references(pg, refs, locked) {
            super::rmap::FolioRef::Activate => return FileReclaim::Keep { active: true },
            super::rmap::FolioRef::Keep => return FileReclaim::Keep { active: false },
            super::rmap::FolioRef::Reclaim => {}
        }
    }

    if !super::rmap::try_to_unmap_file(m, index, phys) {
        return FileReclaim::Keep { active: true };
    }

    // Fast-fail before allocating swap / doing I/O if another reader holds a ref
    if pg.refcount.load(Ordering::Acquire) > 2 {
        return FileReclaim::Keep { active: false };
    }

    let Some(e) = super::swap::swapfile::get_swap_page() else {
        return FileReclaim::Keep { active: false };
    };

    if super::swap::swapfile::swap_write_page(e, phys).is_err() {
        super::swap::swapfile::swapcache_clear(e);
        return FileReclaim::Keep { active: false };
    }

    // Take the shmem XArray's swap-slot reference (count becomes SWAP_HAS_CACHE | 1)
    // before installing `xa_mk_swap(e)`. Keeping SWAP_HAS_CACHE across the
    // `i_pages` lock ensures that even if a racing `shmem_swapin` frees count 1
    // immediately, our `swapcache_clear(e)` drops the slot cleanly to 0.
    if !super::swap::swapfile::swap_duplicate(e) {
        super::swap::swapfile::swapcache_clear(e);
        return FileReclaim::Keep { active: false };
    }

    let frozen = {
        let mut pages = m.i_pages.lock();
        if pg.mapping.load(Ordering::Acquire) == m.key()
            && pages.load(index) == phys
            && pg
                .refcount
                .compare_exchange(2, 0, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            let old = pages.store(index, xa_mk_swap(e), &mut || None);
            debug_assert_eq!(old, Some(phys));
            pg.mapping.store(0, Ordering::Release);
            crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
            crate::sync::Sole::sole_add(&m.swapped, 1);
            true
        } else {
            false
        }
    };

    if frozen {
        super::swap::swapfile::swapcache_clear(e);
        // Swapped shmem pages leave RAM (NR_FILE_PAGES / NR_SHMEM decrease),
        // while tmpfs `used_blocks` remains charged until truncated/evicted.
        count_file(m, -1);
        guard.unlock_frozen();
        FRAME_ALLOCATOR.free_frozen(phys);
        FileReclaim::Freed
    } else {
        super::swap::swapfile::swap_free(e);
        super::swap::swapfile::swapcache_clear(e);
        FileReclaim::Keep { active: false }
    }
}

/// `swapoff`: swap back in every shmem page residing on swap device `ty`
/// (Linux `shmem_unuse`).
pub fn unuse_shmem(ty: u8) -> Result<(), KernelError> {
    let mut err: Result<(), KernelError> = Ok(());
    crate::fs::superblock::iterate_supers(|sb| {
        if err.is_err() {
            return;
        }
        crate::fs::inode::for_each_sb_inode(sb, &mut |inode| {
            let m = inode.i_mapping();
            if m.swapped() == 0 {
                return true;
            }
            if let Err(e) = unuse_shmem_mapping(m, ty) {
                err = Err(e);
                return false;
            }
            true
        });
    });
    err
}

fn unuse_shmem_mapping(m: &AddressSpace, ty: u8) -> Result<(), KernelError> {
    let mut at = 0u64;
    loop {
        if crate::signal::fatal_signal_pending() {
            return Err(KernelError::Interrupted);
        }
        let found = {
            let pages = m.i_pages.lock();
            pages.find(at, u64::MAX, None)
        };
        let Some((index, v)) = found else {
            return Ok(());
        };
        if xa_is_swap(v) {
            let e = xa_to_swap(v);
            if e.swap_type() == ty {
                let _inv = m.invalidate_lock.read();
                if let Some(guard) = shmem_swapin(m, index, e)? {
                    let phys = guard.phys_u64();
                    drop(guard);
                    put_page(phys);
                }
            }
        }
        match index.checked_add(1) {
            Some(next) => at = next,
            None => return Ok(()),
        }
    }
}

/// Drop up to `nr` clean, unmapped page-cache pages (fallback helper)
pub fn shrink_cache(nr: usize) -> usize {
    let mut freed = 0;
    for_each_cache_inode(true, &mut |inode| {
        freed += invalidate_clean(inode, 0, u64::MAX) as usize;
        freed < nr
    });
    freed
}

/// vm.drop_caches 1 (Linux drop_pagecache_sb over every superblock):
/// drop every clean, unmapped page-cache page
pub fn drop_pagecache() {
    for_each_cache_inode(false, &mut |inode| {
        invalidate_clean(inode, 0, u64::MAX);
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xa_swap_encoding_roundtrips_and_disjoint_from_phys() {
        for ty in [0u8, 1, 7, 31] {
            for off in [1u64, 42, 0x12345, (1u64 << 32) - 1] {
                let e = SwapEntry::new(ty, off);
                let enc = xa_mk_swap(e);
                assert_ne!(enc, 0);
                assert!(xa_is_swap(enc));
                let dec = xa_to_swap(enc);
                assert_eq!(dec.swap_type(), ty);
                assert_eq!(dec.offset(), off);
            }
        }
        // Physical page addresses are 4 KiB-aligned, so bit 0 is always 0
        for pfn in [1u64, 16, 0x10_0000] {
            assert!(!xa_is_swap(pfn << 12));
        }
    }
}
