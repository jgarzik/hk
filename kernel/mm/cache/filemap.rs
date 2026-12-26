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

use super::shmem::{find_get_or_swapin, shmem_swapin, xa_is_swap, xa_to_swap};
use super::truncate::truncate_final;
use super::xarray::{MARK_DIRTY, MARK_WRITEBACK, XArray};
use crate::FRAME_ALLOCATOR;
use crate::fs::inode::{Inode, InodeRef};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::mm::PhysAddr;
use crate::mm::alloc::page::{
    Folio, FolioLock, LockedFolio, Page, PageFlags, PageGuard, phys_to_page,
};
use crate::mm::reclaim::swap::swap_entry::SwapEntry;
use crate::mm::vma::anon_vma::AnonVma;
use crate::mm::vma::fault::VmFault;
use crate::sync::Spinlock;
use crate::util::error::KernelError;

pub use super::shmem::{falloc_range, shmem_pageout, unuse_shmem};
pub use super::truncate::{
    invalidate, invalidate_clean, invalidate_pages2, punch_range, truncate_pagecache,
    truncate_setsize, unmap_mapping_range,
};

/// Page size
pub const PAGE_SIZE: usize = 4096;

bitflags::bitflags! {
    /// A mapping's flags (Linux enum mapping_flags, AS_*)
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct AsFlags: u32 {
        /// The mapping's pages never leave memory (Linux
        /// AS_UNEVICTABLE: ramfs, `noswap` tmpfs)
        const UNEVICTABLE = 1 << 0;
        /// The mapping is tmpfs / shmem and can swap its pages out into
        /// `i_pages` swap entries (Linux `shmem_mapping`)
        const SHMEM = 1 << 1;
    }
}

/// Filesystem I/O of a mapping (Linux address_space_operations)
pub trait Aops: Sync {
    /// Start filling the locked, not uptodate `page`, index `index` of
    /// `inode` (Linux ->read_folio): ownership of the `FolioLock` transfers
    /// here so the page is unlocked when the read ends (on drop or by an
    /// async bio completion after `disarm`). Callers wait for the unlock
    /// (`filemap_read_folio`).
    fn read_folio(&self, inode: &Inode, page: FolioLock<'_>, index: u64)
    -> Result<(), KernelError>;

    /// The locked folio with a reference that a write of `len` bytes at
    /// `pos` (within one page) goes to (Linux ->write_begin); default
    /// simple_write_begin
    fn write_begin(&self, inode: &Inode, pos: u64, len: usize) -> Result<LockedFolio, KernelError> {
        simple_write_begin(inode, pos, len)
    }

    /// `copied` of the `len` bytes asked at `pos` were copied into
    /// `page` (Linux ->write_end; `copied` may be short, even 0):
    /// extend i_size, dirty and release the folio. Returns the bytes
    /// accepted, which the caller steps the source back to. Default
    /// simple_write_end.
    fn write_end(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
        copied: usize,
        page: LockedFolio,
    ) -> usize {
        simple_write_end(inode, pos, len, copied, page)
    }

    /// Write the locked, dirty `page`, index `index`, to the backing
    /// store (Linux ->writepage, synchronous); the page stays locked.
    /// Default: no backing store (EIO).
    fn writepage(
        &self,
        inode: &Inode,
        page: &FolioLock<'_>,
        index: u64,
    ) -> Result<(), KernelError> {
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

    /// The locked folio for a write of `len` bytes at `pos` without waiting
    /// (Linux ->write_begin with FGP_NOWAIT): EAGAIN where that would
    /// wait for a page lock or a read; default `grab_nowait`
    /// (simple_write_begin's page)
    fn write_begin_nowait(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
    ) -> Result<LockedFolio, KernelError> {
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
    fn invalidate_folio(&self, m: &AddressSpace, page: &FolioLock<'_>, offset: usize, len: usize) {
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
    fn read_folio(
        &self,
        _inode: &Inode,
        page: FolioLock<'_>,
        _index: u64,
    ) -> Result<(), KernelError> {
        page.zero_all();
        set_uptodate(page.phys_u64());
        Ok(())
    }
}

static NO_AOPS: NoAops = NoAops;

/// The page cache of one file (Linux struct address_space)
pub struct AddressSpace {
    /// Cached pages by index (Linux i_pages; its lock is the xa_lock)
    pub(super) i_pages: Spinlock<XArray>,
    /// Resident RAM pages in `i_pages`
    pub(super) nrpages: AtomicU64,
    /// Swapped-out shmem entries in `i_pages` (Linux shmem_inode_info.swapped)
    pub(super) swapped: AtomicU64,
    /// Its [`AsFlags`], set once at the inode's making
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
    pub i_private_lock: Spinlock<()>,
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
            i_pages: Spinlock::new(XArray::new()),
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
            i_private_lock: Spinlock::new(()),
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

    pub(super) fn uncharge(&self, pages: u64) {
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

    pub fn set_flags(&self, f: AsFlags) {
        self.flags.fetch_or(f.bits(), Ordering::Relaxed);
    }

    /// Any of `f` is set
    pub fn has_flag(&self, f: AsFlags) -> bool {
        AsFlags::from_bits_truncate(self.flags.load(Ordering::Relaxed)).intersects(f)
    }

    /// Pages cached (Linux mapping->nrpages)
    pub fn nrpages(&self) -> u64 {
        self.nrpages.load(Ordering::Relaxed)
    }

    /// Shmem pages currently swapped out (Linux shmem_inode_info.swapped)
    pub fn swapped(&self) -> u64 {
        self.swapped.load(Ordering::Relaxed)
    }

    pub(super) fn key(&self) -> u64 {
        core::ptr::from_ref::<Self>(self) as u64
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        truncate_final(self);
    }
}

use crate::mm::alloc::vmstat::{Item, add as vm_add, read as vm_read};

/// `d` pages entered (or left) the cache of `m`
pub(super) fn count_file(m: &AddressSpace, d: i64) {
    vm_add(Item::FilePages, d);
    if m.has_flag(AsFlags::UNEVICTABLE) {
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
    page(phys).test_and_set_flag(PageFlags::DIRTY)
}

/// The page's dirty bit (Linux folio_test_dirty)
pub fn page_dirty(phys: u64) -> bool {
    page(phys).is_dirty()
}

/// A page of `m` just got its dirty bit: count it and set its DIRTY
/// mark, if it is still in `m` (Linux __folio_mark_dirty, under the
/// i_pages lock)
pub fn account_dirtied(m: &AddressSpace, phys: u64) {
    let pg = page(phys);
    if pg.mapping_key() != m.key() {
        return;
    }
    let mut pages = m.i_pages.lock();
    if pg.mapping_key() == m.key() {
        count_dirty(1);
        pages.set_mark(pg.index(), MARK_DIRTY);
    }
}

/// Clear the dirty bit of a page of `m` whose data needs no writing
/// any more (Linux folio_cancel_dirty)
pub fn cancel_dirty(m: &AddressSpace, phys: u64) {
    let pg = page(phys);
    if pg.mapping_key() == m.key() {
        test_clear_dirty(pg);
    }
}

/// Clear the page's dirty bit; true (and uncounted) if it was set
pub(super) fn test_clear_dirty(pg: &Page) -> bool {
    let was = pg.test_and_clear_flag(PageFlags::DIRTY);
    if was {
        count_dirty(-1);
    }
    was
}

pub(super) fn page(phys: u64) -> &'static Page {
    phys_to_page(PhysAddr::new(phys)).expect("page cache frame outside RAM")
}

/// The page is uptodate (Linux folio_test_uptodate)
pub fn uptodate(phys: u64) -> bool {
    page(phys).is_uptodate()
}

/// Mark the (locked) page uptodate (Linux folio_mark_uptodate): its
/// data is published before the flag
pub fn set_uptodate(phys: u64) {
    page(phys).set_flag(PageFlags::UPTODATE);
}

/// The page's private data, if it has some (Linux folio_get_private
/// under folio_test_private)
pub fn folio_private(phys: u64) -> Option<u64> {
    page(phys).private_data()
}

/// Hang `data` on the locked page, which takes a reference for it
/// (Linux folio_attach_private)
pub fn folio_attach_private(phys: u64, data: u64) {
    let pg = page(phys);
    debug_assert!(!pg.has_private());
    FRAME_ALLOCATOR.incref(phys);
    pg.attach_private_data(data);
}

/// Take the locked page's private data off, with its reference (Linux
/// folio_detach_private); the data
pub fn folio_detach_private(phys: u64) -> u64 {
    let pg = page(phys);
    let Some(data) = pg.detach_private_data() else {
        return 0;
    };
    put_page(phys);
    data
}

/// The page is under writeback (Linux folio_test_writeback)
pub fn writeback(phys: u64) -> bool {
    page(phys).is_writeback()
}

/// Set or clear the page's writeback flag (Linux
/// folio_start_writeback / folio_end_writeback's flag); any context
pub fn set_writeback(phys: u64, on: bool) {
    let pg = page(phys);
    if on {
        pg.set_flag(PageFlags::WRITEBACK);
    } else {
        pg.clear_flag(PageFlags::WRITEBACK);
    }
}

/// Byte offset of the page in its file (Linux folio_pos)
pub fn folio_pos(phys: u64) -> u64 {
    page(phys).index() * PAGE_SIZE as u64
}

/// The page-cache mapping the page is in, if any (Linux
/// folio->mapping), for the guard's life: a mapping is part of an
/// inode, whose memory is freed a grace period after its teardown, and
/// the teardown takes every page out first. As Linux, a caller that
/// changes the mapping keeps the page from being truncated meanwhile.
///
/// # Safety
/// `phys` is a user or page-cache page that is not freed meanwhile:
/// the caller holds a reference on it (its own, or the one the page's
/// attached buffers hold). In any other page the mapping word is not
/// an `AddressSpace`'s address.
pub unsafe fn folio_mapping(
    phys: u64,
    _rcu: &crate::sync::rcu::RcuReadGuard,
) -> Option<&AddressSpace> {
    let pg = page(phys);
    if pg.has_any_flag(PageFlags::ANON | PageFlags::SLAB) {
        return None;
    }
    let key = pg.mapping_key();
    if key == 0 || key & 1 != 0 {
        return None;
    }
    // SAFETY: a live page-cache page (the caller's contract), whose
    // mapping word is its AddressSpace's address (`insert`), cleared
    // before the inode holding it is torn down; read under the guard,
    // the inode's memory outlives it (freed by RCU, `i_callback`)
    Some(unsafe { &*(key as *const AddressSpace) })
}

/// Result of looking up one index in `AddressSpace.i_pages`
pub(super) enum Lookup {
    /// No entry at this index (hole)
    None,
    /// Resident folio (refcount owned)
    Page(Folio),
    /// Swapped-out shmem entry
    Swap(SwapEntry),
}

/// Look up `index` in `m.i_pages` without sleeping
pub(super) fn lookup_entry(m: &AddressSpace, index: u64) -> Lookup {
    let pages = m.i_pages.lock();
    let v = pages.load(index);
    if v == 0 {
        Lookup::None
    } else if xa_is_swap(v) {
        Lookup::Swap(xa_to_swap(v))
    } else if FRAME_ALLOCATOR.incref(v) {
        // SAFETY: `v` came from `i_pages` (a live page-cache frame) and we
        // just acquired one reference via `incref`.
        Lookup::Page(unsafe { Folio::from_raw(PhysAddr::new(v)) })
    } else {
        Lookup::None
    }
}

/// The page of `index` is in core (Linux mincore_page): in the page
/// cache and uptodate, so that mapping and reading it needs no page-in.
/// A tmpfs page that was swapped out is, if its page is still in the
/// swap cache and uptodate.
pub fn mincore_page(m: &AddressSpace, index: u64) -> bool {
    match lookup_entry(m, index) {
        Lookup::None => false,
        Lookup::Page(f) => uptodate(f.phys_u64()),
        Lookup::Swap(e) => {
            crate::mm::reclaim::swap::swap_state::lookup(e).is_some_and(|f| uptodate(f.phys_u64()))
        }
    }
}

/// The first cached resident folio with index in [from, last], with a reference
/// (skips swapped-out shmem entries)
pub fn find_get_range(m: &AddressSpace, from: u64, last: u64) -> Option<(u64, Folio)> {
    let mut at = from;
    while at <= last {
        let pages = m.i_pages.lock();
        let (idx, v) = pages.find(at, last, None)?;
        if !xa_is_swap(v) && FRAME_ALLOCATOR.incref(v) {
            // SAFETY: `v` came from `i_pages` (a live page-cache frame) and
            // we just acquired one reference via `incref`.
            return Some((idx, unsafe { Folio::from_raw(PhysAddr::new(v)) }));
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

/// Drop a page reference (Linux folio_put)
pub fn put_page(phys: u64) {
    FRAME_ALLOCATOR.decref(phys);
}

/// The cached resident folio at `index` with a reference (Linux
/// filemap_get_folio), or None (returns None for swapped-out shmem entries)
pub fn find_get(m: &AddressSpace, index: u64) -> Option<Folio> {
    match lookup_entry(m, index) {
        Lookup::Page(f) => Some(f),
        Lookup::None | Lookup::Swap(_) => None,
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
    pg.set_index(index);
    pg.set_mapping_key(m.key());
    if m.has_flag(AsFlags::SHMEM) {
        pg.set_flag(PageFlags::SWAPBACKED);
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
            if !m.has_flag(AsFlags::UNEVICTABLE) {
                crate::mm::reclaim::lru::lru_add_file(phys);
            }
            Ok(())
        }
        Err(e) => {
            pg.clear_mapping_key();
            pg.clear_flag(PageFlags::SWAPBACKED);
            put_page(phys);
            Err(e)
        }
    }
}

/// The folio at `index`, locked, with a reference, created (not
/// uptodate) if absent (Linux __filemap_get_folio FGP_LOCK|FGP_CREAT)
pub fn grab(m: &AddressSpace, index: u64) -> Result<LockedFolio, KernelError> {
    loop {
        match lookup_entry(m, index) {
            Lookup::Page(folio) => {
                let locked = folio.lock_owned();
                if page(locked.phys_u64()).mapping_key() == m.key() {
                    return Ok(locked);
                }
                // Removed while we waited for the lock (truncate); `locked`
                // unlocks and drops its reference automatically.
            }
            Lookup::Swap(e) => {
                if let Some(locked) = shmem_swapin(m, index, e)? {
                    return Ok(locked);
                }
            }
            Lookup::None => {
                if let Some(locked) = add_new(m, index)? {
                    return Ok(locked);
                }
            }
        }
    }
}

/// A new folio at `index`, locked, not uptodate, with a reference
/// (Linux filemap_alloc_folio + filemap_add_folio); None if one is
/// there already (Linux EEXIST)
fn add_new(m: &AddressSpace, index: u64) -> Result<Option<LockedFolio>, KernelError> {
    let kind = if m.has_flag(AsFlags::SHMEM) {
        crate::mm::memcontrol::ChargeKind::Shmem
    } else {
        crate::mm::memcontrol::ChargeKind::File
    };
    let frame = crate::mm::vma::fault::alloc_user_charged(kind).ok_or(KernelError::OutOfMemory)?;
    let phys = frame.phys_u64();
    let pg = page(phys);
    let acquired = pg.try_lock();
    debug_assert!(acquired, "freshly allocated page already locked");
    match add(m, phys, index) {
        // SAFETY: `frame` is a freshly allocated page-cache frame with our
        // refcount and `PageFlags::LOCKED` set above before publication in `i_pages`.
        Ok(()) => Ok(Some(unsafe {
            LockedFolio::from_locked_raw(frame.into_raw())
        })),
        Err(e) => {
            pg.unlock();
            drop(frame);
            match e {
                KernelError::AlreadyExists => Ok(None),
                e => Err(e),
            }
        }
    }
}

/// Fill the locked `page` through ->read_folio and wait for the read to
/// end (Linux filemap_read_folio): Ok(folio) if it is uptodate then, EIO
/// (dropping the reference) if not. A failed one stays cached, not uptodate,
/// for a later read to retry: it may hold dirty buffers a write left.
fn filemap_read_folio(inode: &Inode, page: LockedFolio, index: u64) -> Result<Folio, KernelError> {
    let (folio, r) =
        page.consume_lock(|lock| inode.i_mapping().aops().read_folio(inode, lock, index));
    r?;
    crate::mm::alloc::page::wait_on_page_locked(folio.phys());
    if uptodate(folio.phys_u64()) {
        Ok(folio)
    } else {
        Err(KernelError::Io)
    }
}

/// The folio at `index` of `inode`, uptodate, unlocked, with a
/// reference (Linux read_mapping_folio -> do_read_cache_folio); one it
/// must create or fill is, under the mapping's invalidate_lock read
/// (Linux filemap_create_folio, filemap_update_page, filemap_fault)
pub fn read_page(inode: &Inode, index: u64) -> Result<Folio, KernelError> {
    read_page_major(inode, index, &mut false)
}

/// `read_page`, `major` as in `fault`
fn read_page_major(inode: &Inode, index: u64, major: &mut bool) -> Result<Folio, KernelError> {
    let m = inode.i_mapping();
    loop {
        let Some(folio) = find_get_or_swapin(m, index, major)? else {
            // A hole in a tmpfs file is a new page, nothing is read
            *major |= !m.has_flag(AsFlags::SHMEM);
            let _inv = m.invalidate_lock.read();
            let Some(locked) = add_new(m, index)? else {
                continue;
            };
            return filemap_read_folio(inode, locked, index);
        };
        let phys = folio.phys_u64();
        if uptodate(phys) {
            return Ok(folio);
        }
        let inv = m.invalidate_lock.read();
        let locked = match folio.try_lock_owned() {
            Ok(l) => l,
            Err(folio) => {
                // A read in flight: wait for it, then look again (Linux
                // filemap_update_page: folio_put_wait_locked with the
                // invalidate_lock dropped)
                drop(inv);
                crate::mm::alloc::page::wait_on_page_locked(folio.phys());
                drop(folio);
                continue;
            }
        };
        // Truncated from the mapping meanwhile
        if page(phys).mapping_key() != m.key() {
            continue;
        }
        // Someone else locked and filled the page in a very small window
        if uptodate(phys) {
            return Ok(locked.unlock());
        }
        return filemap_read_folio(inode, locked, index);
    }
}

/// Remove the locked page `phys` from `m` (Linux
/// __filemap_remove_folio + the cache's reference)
pub fn remove(m: &AddressSpace, phys: u64) {
    let pg = page(phys);
    if pg.mapping_key() != m.key() {
        return;
    }
    let index = pg.index();
    {
        let mut pages = m.i_pages.lock();
        let old = pages.erase(index);
        debug_assert_eq!(old, phys);
        pg.clear_mapping_key();
        // Under the i_pages lock (Linux page_cache_delete: nrpages -= nr)
        crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
    }
    test_clear_dirty(pg);
    count_file(m, -1);
    m.uncharge(1);
    put_page(phys);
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
pub(super) unsafe fn locked_mapping<'a>(phys: u64) -> Option<&'a AddressSpace> {
    let pg = page(phys);
    if pg.has_any_flag(PageFlags::ANON | PageFlags::SLAB) {
        return None;
    }
    let key = pg.mapping_key();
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
    for (avc, snap, tables) in chain.entries() {
        let (Some(addr), Some(mm)) = (snap.address(index), avc.mm.upgrade()) else {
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
            crate::mm::pgtable::tlb::flush_tlb_page(&mm, addr);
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
        // SAFETY: `phys` came from `i_pages` with an owned reference via `incref`.
        let folio = unsafe { Folio::from_raw(PhysAddr::new(phys)) };
        let locked = folio.lock_owned();
        let pg = page(phys);
        if pg.mapping_key() == m.key() {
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
                && let Err(e) = m.aops().writepage(inode, locked.as_lock(), index)
            {
                mapping_set_error(inode, e);
                if err.is_ok() {
                    err = Err(e);
                }
            }
            m.i_pages.lock().clear_mark(index, MARK_WRITEBACK);
        }
        drop(locked);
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
            && (wb || page(phys).has_any_flag(PageFlags::DIRTY | PageFlags::LOCKED))
        {
            return true;
        }
        match index.checked_add(1) {
            Some(n) => at = n,
            None => return false,
        }
    }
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
        // SAFETY: `phys` came from `i_pages` with an owned reference via `incref`.
        let folio = unsafe { Folio::from_raw(PhysAddr::new(phys)) };
        let _locked = folio.lock_owned();
        drop(_locked);
        match index.checked_add(1) {
            Some(n) => at = n,
            None => return,
        }
    }
}

/// Linux simple_write_begin: the page, locked; one not uptodate (a
/// mapping with no backing store: a page not cached is a hole) has the
/// bytes outside the write zeroed, and simple_write_end marks it
/// uptodate
pub fn simple_write_begin(inode: &Inode, pos: u64, len: usize) -> Result<LockedFolio, KernelError> {
    let page = grab(inode.i_mapping(), pos / PAGE_SIZE as u64)?;
    if !uptodate(page.phys_u64()) && len != PAGE_SIZE {
        let from = (pos % PAGE_SIZE as u64) as usize;
        page.zero_range(0, from);
        page.zero_from(from + len);
    }
    Ok(page)
}

/// Linux simple_write_end: a page that was not read in (a whole-page
/// write) has the part a short copy left zeroed and is uptodate; extend
/// i_size, dirty, unlock and release
pub fn simple_write_end(
    inode: &Inode,
    pos: u64,
    len: usize,
    copied: usize,
    page: LockedFolio,
) -> usize {
    let phys = page.phys_u64();
    if !uptodate(phys) {
        if copied < len {
            let from = (pos % PAGE_SIZE as u64) as usize;
            page.zero_range(from + copied, len - copied);
        }
        set_uptodate(phys);
    }
    let end = pos + copied as u64;
    if end > inode.get_size() {
        inode.set_size(end);
    }
    dirty_page(inode.i_mapping(), phys);
    drop(page);
    copied
}

/// Data already moved wins over a later error
fn short(done: usize, e: KernelError) -> Result<usize, KernelError> {
    if done > 0 { Ok(done) } else { Err(e) }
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
        Some(f) if uptodate(f.phys_u64()) => Ok(Some(f)),
        Some(_) | None => Err(KernelError::WouldBlock),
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
            Some(f) if uptodate(f.phys_u64()) => Ok(Some(f)),
            Some(_) => read_page(inode, i).map(Some),
        },
    )
}

/// The loop of `read_iter`: `get` gives each folio uptodate with a
/// reference, or None for zeros
fn read_with(
    inode: &Inode,
    to: &mut IovDest<'_>,
    pos: u64,
    get: &dyn Fn(u64) -> Result<Option<Folio>, KernelError>,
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
            Some(folio) => {
                let phys = folio.phys_u64();
                // Mark accessed at most once per distinct page index (Linux
                // filemap_read `pos_same_folio`) so small sequential reads
                // within one page do not promote streamed data to ActiveFile.
                // Check with a plain load first to avoid a locked `swap` RMW
                // on repeated reads of the same page.
                if n > 0 {
                    let last = &inode.i_mapping().last_read_index;
                    if last.load(Ordering::Relaxed) != index {
                        last.store(index, Ordering::Relaxed);
                        crate::mm::reclaim::lru::mark_page_accessed(phys);
                    }
                }
                to.copy_from_folio(&folio, off, n)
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
pub fn grab_nowait(inode: &Inode, at: u64, n: usize) -> Result<LockedFolio, KernelError> {
    let m = inode.i_mapping();
    let index = at / PAGE_SIZE as u64;
    let whole = n == PAGE_SIZE || index * PAGE_SIZE as u64 >= inode.get_size();
    let Some(folio) = find_get(m, index) else {
        if !whole {
            return Err(KernelError::WouldBlock);
        }
        return simple_write_begin(inode, at, n);
    };
    let locked = folio
        .try_lock_owned()
        .map_err(|_| KernelError::WouldBlock)?;
    let phys = locked.phys_u64();
    if page(phys).mapping_key() != m.key() || !(whole || uptodate(phys)) {
        return Err(KernelError::WouldBlock);
    }
    if !uptodate(phys) && index * PAGE_SIZE as u64 >= inode.get_size() {
        locked.zero_all();
        set_uptodate(phys);
    }
    Ok(locked)
}

/// The loop of `write_iter`: `begin` gives each folio locked, with a
/// reference (Linux ->write_begin)
fn write_with(
    inode: &Inode,
    from: &mut IovSource<'_>,
    pos: u64,
    begin: &dyn Fn(u64, usize) -> Result<LockedFolio, KernelError>,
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
    page: LockedFolio,
    at: u64,
    n: usize,
) -> Result<usize, usize> {
    let off = (at % PAGE_SIZE as u64) as usize;
    let c = from.copy_to_folio_nofault(&page, off, n);
    let status = a.write_end(inode, at, n, c, page);
    from.revert(c - status);
    if status == 0 {
        return Err(c);
    }
    Ok(status)
}

/// The folio at `index` for a mapping's fault (Linux filemap_fault):
/// uptodate, LOCKED, with a reference for the PTE; past EOF or a read
/// error is SIGBUS. The size is checked again under the page lock and
/// the caller maps the page before unlocking it, so a truncate (which
/// sets the size, then removes pages under their lock, then unmaps)
/// never leaves a mapping of a page past EOF.
/// `major` is set if the page has to be read: from the file, or a
/// tmpfs page from swap (Linux VM_FAULT_MAJOR).
pub fn fault(inode: &Inode, index: u64, major: &mut bool) -> Result<LockedFolio, VmFault> {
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
        let folio = read_page_major(inode, index, major).map_err(err)?;
        let locked = folio.lock_owned();
        if page(locked.phys_u64()).mapping_key() != inode.i_mapping().key() {
            // Truncated meanwhile; `locked` unlocks and drops its reference.
            drop(locked);
            if past(inode) {
                return Err(VmFault::Bus);
            }
            continue;
        }
        if past(inode) {
            return Err(VmFault::Bus);
        }
        return Ok(locked);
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

/// Classification of a locked non-anonymous page-cache folio for reclaim.
pub enum ReclaimMapping {
    /// Regular page-cache file folio (`inode` pinned via `igrab`)
    File { inode: InodeRef, index: u64 },
    /// Tmpfs / shmem folio (`AS_SHMEM`, `inode` pinned via `igrab`)
    Shmem { inode: InodeRef, index: u64 },
    /// Mapping is marked `AS_UNEVICTABLE` (ramfs, `noswap` tmpfs)
    Unevictable,
    /// Not ready for reclaim (not uptodate, detached from mapping, or inode dying)
    NotReady,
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
            if m.has_flag(AsFlags::UNEVICTABLE) {
                true
            } else {
                let index = pg.index();
                let (refs, locked, exec) =
                    crate::mm::vma::rmap::folio_referenced_file(m, index, phys);
                locked || (!m.has_flag(AsFlags::SHMEM) && refs > 0 && exec)
            }
        }
        None => false,
    }
}

/// Classify a locked non-anonymous page-cache folio and pin its host inode via
/// `host_igrab` for `vmscan::shrink_folio_list`.
///
/// The returned `InodeRef` MUST be stored in a binding that outlives `_lock`
/// so `PG_locked` always unlocks before a final `iput`.
pub fn classify_reclaim_folio(phys: u64, _lock: &FolioLock<'_>) -> ReclaimMapping {
    // Never reclaim or swap out a `!PG_UPTODATE` page (e.g. an unzeroed
    // `fallocate` placeholder), or subsequent `shmem_swapin()` would mark
    // stale RAM uptodate.
    if !uptodate(phys) {
        return ReclaimMapping::NotReady;
    }
    // SAFETY: `_lock` proves `PG_locked` is held across this call; `m` is only
    // borrowed locally to inspect flags and call `host_igrab`.
    let Some(m) = (unsafe { locked_mapping(phys) }) else {
        return ReclaimMapping::NotReady;
    };
    if m.has_flag(AsFlags::UNEVICTABLE) {
        return ReclaimMapping::Unevictable;
    }
    let is_shmem = m.has_flag(AsFlags::SHMEM);
    let Some(inode) = host_igrab(m) else {
        return ReclaimMapping::NotReady;
    };
    let index = page(phys).index();
    if is_shmem {
        ReclaimMapping::Shmem { inode, index }
    } else {
        ReclaimMapping::File { inode, index }
    }
}

/// Write back one unmapped, locked, dirty file page during reclaim (Linux
/// `pageout` file branch). Caller holds `PG_locked` and `s_umount` read lock
/// and has already unmapped all PTEs via `try_to_unmap_file`.
pub fn reclaim_writepage(
    inode: &Inode,
    lock: &FolioLock<'_>,
    index: u64,
) -> Result<(), KernelError> {
    let m = inode.i_mapping();
    let phys = lock.phys_u64();
    let pg = page(phys);
    {
        let mut pages = m.i_pages.lock();
        pages.clear_mark(index, MARK_DIRTY);
        pages.set_mark(index, MARK_WRITEBACK);
    }
    // `try_to_unmap_file()` already unmapped every PTE under the page lock,
    // so no blocking `mkclean()` (`i_mmap.read()`) is needed here.
    let write_res = if test_clear_dirty(pg) {
        m.aops().writepage(inode, lock, index)
    } else {
        Ok(())
    };
    m.i_pages.lock().clear_mark(index, MARK_WRITEBACK);
    if let Err(e) = write_res {
        mapping_set_error(inode, e);
        return Err(e);
    }
    Ok(())
}

/// Remove a locked, unmapped file or shmem folio from `m.i_pages` by
/// atomically freezing its refcount `2 -> 0` under `m.i_pages.lock()`
/// (Linux `__remove_mapping`).
///
/// - `swap == None` (regular file): releases private buffers via
///   `filemap_release_folio`, verifies clean & not under writeback, erases the
///   XArray entry, decrements `nrpages` / `NR_FILE_PAGES`, and uncharges
///   `PageAcct`.
/// - `swap == Some(e)` (shmem): replaces the XArray entry with `xa_mk_swap(e)`,
///   decrements `nrpages`, increments `swapped`, clears `SWAP_HAS_CACHE`
///   (keeping tmpfs `used_blocks` charged while swapped), and decrements
///   `NR_FILE_PAGES` / `NR_SHMEM`. On freeze failure, releases both the XArray
///   swap reference and `SWAP_HAS_CACHE`.
///
/// Returns `true` if frozen and detached (caller unlocks frozen and calls
/// `FRAME_ALLOCATOR.free_frozen`).
pub fn remove_mapping(m: &AddressSpace, phys: u64, index: u64, swap: Option<SwapEntry>) -> bool {
    let pg = page(phys);
    if swap.is_none() && !filemap_release_folio(m, phys) {
        return false;
    }

    let frozen = {
        let mut pages = m.i_pages.lock();
        let state_ok = pg.mapping_key() == m.key()
            && pages.load(index) == phys
            && (swap.is_some() || (!page_dirty(phys) && !writeback(phys)));
        if state_ok && pg.try_freeze_refcount(2, 0) {
            match swap {
                Some(e) => {
                    let old = pages.store(index, super::shmem::xa_mk_swap(e), None);
                    debug_assert_eq!(old, Some(phys));
                    crate::sync::Sole::sole_add(&m.swapped, 1);
                }
                None => {
                    let old = pages.erase(index);
                    debug_assert_eq!(old, phys);
                }
            }
            pg.clear_mapping_key();
            crate::sync::Sole::sole_add(&m.nrpages, u64::MAX);
            true
        } else {
            false
        }
    };

    match (swap, frozen) {
        (Some(e), true) => {
            crate::mm::reclaim::swap::swapfile::swapcache_clear(e);
            // Swapped shmem pages leave RAM (NR_FILE_PAGES / NR_SHMEM decrease),
            // while tmpfs `used_blocks` remains charged until truncated/evicted.
            count_file(m, -1);
        }
        (Some(e), false) => {
            crate::mm::reclaim::swap::swapfile::swap_free(e);
            crate::mm::reclaim::swap::swapfile::swapcache_clear(e);
        }
        (None, true) => {
            count_file(m, -1);
            m.uncharge(1);
        }
        (None, false) => {}
    }
    frozen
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
