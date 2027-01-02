//! Pinning user pages for DMA (Linux mm/gup.c: pin_user_pages,
//! FOLL_PIN, unpin_user_pages_dirty_lock; lib/iov_iter.c
//! iov_iter_extract_pages)
//!
//! A pin is [`GUP_PIN_COUNTING_BIAS`] references on the 4KB page (Linux's
//! scheme for small folios): a page with that many is "maybe pinned"
//! ([`maybe_dma_pinned`]), and the paths that would let a DMA land in
//! the wrong page check it. A 2MB mapping is split before a page in it is
//! pinned (hk's split gives every 4KB page its own count), so every pin
//! is on a 4KB page. Pins are taken under the entry's PTE lock, so fork
//! (`memory::copy_pte`) and reclaim (`rmap::try_to_unmap`), which change
//! entries under it too, see a pin or the entry as it was before:
//!
//! - fork gives the child its own copy of a pinned page of a private
//!   mapping that the parent owns alone (Linux page_needs_cow_for_dma);
//!   the parent keeps the page and its writable entry;
//! - reclaim leaves a maybe-pinned page mapped and resident;
//! - a page pinned in a private mapping is marked anon-exclusive
//!   (`page::PG_ANON_EXCL`), so a write fault or mprotect reuses it in
//!   place whatever its count (Linux PageAnonExclusive): the process keeps
//!   seeing the page the device reads or writes.
//!
//! munmap and exit drop the entries' references only: a pinned page
//! stays allocated until its last unpin.

use super::fault::{Access, handle_mm_fault, unshare_for_write};
use super::{Prot, Vma};
use crate::FRAME_ALLOCATOR;
use crate::arch::paging;
use crate::mm::pgtable::PgTables;
use crate::mm::{Mm, PAGE_SIZE, VmaMap, offset_in_page, page_align_down};
use crate::util::error::KernelError;
use crate::util::seg::trim_tail;
use crate::util::smallvec::SmallVec;

/// References one pin takes (Linux GUP_PIN_COUNTING_BIAS)
const GUP_PIN_COUNTING_BIAS: u32 = 1024;

/// Pin for writing: a read from a device lands in the pages (Linux
/// FOLL_WRITE)
pub const FOLL_WRITE: u32 = 1 << 0;
/// The pin is held for long, past the call (Linux FOLL_LONGTERM: a
/// registered buffer)
pub const FOLL_LONGTERM: u32 = 1 << 1;

/// The page at `phys` may be pinned for DMA (Linux
/// folio_maybe_dma_pinned): it holds at least one pin's references; a
/// page with that many ordinary ones is a false positive
pub fn maybe_dma_pinned(phys: u64) -> bool {
    FRAME_ALLOCATOR.refcount(page_align_down(phys)) >= GUP_PIN_COUNTING_BIAS
}

/// Drop one pin of the page at `phys` (Linux unpin_user_page); the last
/// reference frees it. Atomics and the page allocator only: any context.
fn unpin_page(phys: crate::mm::PhysAddr) {
    FRAME_ALLOCATOR.put_refs_phys(phys, GUP_PIN_COUNTING_BIAS);
}

/// `len` bytes at `off` in the page at `phys` (Linux bio_vec)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageSeg {
    pub phys: crate::mm::PhysAddr,
    pub off: u32,
    pub len: u32,
}

/// Borrowed slice of [`PageSeg`]s pinned for writing (a direct-I/O read's
/// destination frames), encapsulating bounds-checked volatile zeroing.
///
/// # Invariants
/// Every segment in `0` refers to a user RAM frame pinned for writing for the
/// entire lifetime `'a`, with `off + len <= PAGE_SIZE`.
#[derive(Clone, Copy)]
pub struct PinnedWriteSegs<'a>(&'a [PageSeg]);

impl<'a> PinnedWriteSegs<'a> {
    /// Wrap segments proven to be pinned for writing for `'a`.
    ///
    /// # Safety
    /// Every segment in `segs` must refer to a live, writable user RAM frame
    /// pinned for the entire lifetime `'a`, with `s.off + s.len <= PAGE_SIZE`.
    #[inline]
    pub unsafe fn from_raw(segs: &'a [PageSeg]) -> Self {
        Self(segs)
    }

    /// Underlying segment slice.
    #[inline]
    pub fn as_slice(&self) -> &'a [PageSeg] {
        self.0
    }

    /// Zero `len` bytes starting at byte `at` within segment `idx`.
    #[inline]
    pub fn zero_seg(&self, idx: usize, at: usize, len: usize) {
        let s = self.0[idx];
        assert!(
            at.checked_add(len).is_some_and(|end| {
                end <= s.len as usize && s.off as usize + end <= crate::mm::PAGE_SIZE as usize
            }),
            "PinnedWriteSegs::zero_seg out of bounds"
        );
        // SAFETY: type invariant guarantees `s.phys` is a live writable pinned
        // frame, and `[s.off + at, s.off + at + len)` is within the frame.
        unsafe { crate::mm::alloc::folio::zero_frame_racy(s.phys, s.off as usize + at, len) };
    }
}

/// User memory pinned for DMA (Linux FOLL_PIN pages with their offsets
/// and lengths, as iov_iter_extract_pages gives them): unpinned when
/// dropped, and first marked dirty if `set_dirty` was called (Linux
/// unpin_user_pages_dirty_lock). A pin holds the page only, never the
/// inode or file whose cache it may be in (Linux: a folio reference):
/// the unpin finds the page's mapping, if it is still in one, under its
/// page lock. Dropped in thread context: dirtying a page takes its page
/// lock, so a completion in an interrupt handler hands it to a thread
/// (Linux bio_check_pages_dirty -> bio_dirty_work): its submitter's
/// task_work, or a work item, which `Workqueue::queue_work` queues from
/// any context.
#[must_use]
pub struct PinnedPages {
    segs: SmallVec<PageSeg, INLINE_PAGES>,
    dirty: bool,
}

/// Pages kept without a heap allocation (Linux DIO_INLINE_BIO_VECS)
const INLINE_PAGES: usize = 4;

impl PinnedPages {
    /// Room for `max` pages: no allocation up to `INLINE_PAGES`
    pub fn new(max: usize) -> Result<Self, KernelError> {
        Ok(Self {
            segs: SmallVec::try_with_capacity(max)?,
            dirty: false,
        })
    }

    /// The pinned pieces, in order
    pub fn segs(&self) -> &[PageSeg] {
        &self.segs
    }

    /// Bytes pinned
    pub fn len(&self) -> usize {
        self.segs.iter().map(|s| s.len as usize).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    /// Pages pinned (one per piece)
    pub fn nr_pages(&self) -> usize {
        self.segs.len()
    }

    /// Give back the last `n` bytes, unpinning the pages left with none
    /// (Linux bio_iov_iter_align_down)
    pub fn trim(&mut self, n: usize) {
        trim_tail(
            &mut self.segs,
            n,
            |s| s.len as usize,
            // Less than a page: lossless
            |s, l| s.len = l as u32,
            |s| unpin_page(s.phys),
        );
    }

    /// The pages were written (a read from the device): dirty them when
    /// unpinned
    pub fn set_dirty(&mut self) {
        self.dirty = true;
    }
}

impl Drop for PinnedPages {
    /// Unpin the pages, dirtying them first if written (Linux
    /// unpin_user_pages_dirty_lock: folio_mark_dirty_lock, thread
    /// context, which an interrupt-time end defers to bio_dirty_work)
    fn drop(&mut self) {
        if self.dirty {
            crate::sync::might_sleep();
        }
        for s in self.segs.iter() {
            if self.dirty {
                crate::mm::cache::filemap::folio_mark_dirty_lock(s.phys.as_u64());
            }
            unpin_page(s.phys);
        }
    }
}

/// Part of a `PinnedPages`, the `len` bytes from byte `off` of its
/// pieces (a registered buffer's range: Linux io_import_reg_buf's bvec):
/// pinned as long as the borrow
pub struct PinnedSlice<'a> {
    segs: SmallVec<PageSeg, INLINE_PAGES>,
    _pins: core::marker::PhantomData<&'a PinnedPages>,
}

impl PinnedSlice<'_> {
    /// Its pieces
    pub fn segs(&self) -> &[PageSeg] {
        &self.segs
    }

    /// The pieces, owned: the caller keeps the `PinnedPages` alive as
    /// long as it uses them (an asynchronous I/O holding its buffer)
    pub fn into_segs(self) -> SmallVec<PageSeg, INLINE_PAGES> {
        self.segs
    }
}

impl PinnedPages {
    /// The pieces of bytes [off, off + len) of what is pinned (EFAULT
    /// past the end). Every piece but the first starts a page, so the
    /// first one is found by index.
    pub fn slice(&self, off: usize, len: usize) -> Result<PinnedSlice<'_>, KernelError> {
        const P: usize = PAGE_SIZE as usize;
        if off.checked_add(len).is_none_or(|e| e > self.len()) {
            return Err(KernelError::BadAddress);
        }
        let mut out = SmallVec::try_with_capacity(len.div_ceil(P) + 1)?;
        if len == 0 {
            return Ok(PinnedSlice {
                segs: out,
                _pins: core::marker::PhantomData,
            });
        }
        let first = self.segs[0].off as usize;
        let abs = first + off;
        let (mut i, mut at) = (abs / P, abs % P);
        if i == 0 {
            at -= first;
        }
        let mut left = len;
        while left > 0 {
            let s = self.segs[i];
            let n = (s.len as usize - at).min(left);
            out.push(PageSeg {
                phys: s.phys,
                // Within a page: lossless
                off: s.off + at as u32,
                len: n as u32,
            });
            left -= n;
            i += 1;
            at = 0;
        }
        Ok(PinnedSlice {
            segs: out,
            _pins: core::marker::PhantomData,
        })
    }
}

/// Pin again `segs`, at most `max` pages, pages already pinned (a
/// registered buffer's) for one direct I/O that may outlive the first
/// pin (Linux: a bvec's pages, referenced by the bio): each piece's
/// memory aligned to `mem_mask` (EINVAL), the total cut to a multiple
/// of `len_mask` + 1; the pins and the bytes they cover
pub fn repin(
    segs: &[PageSeg],
    max: usize,
    mem_mask: usize,
    len_mask: usize,
) -> Result<PinnedPages, KernelError> {
    let n = segs.len().min(max);
    let mut out = PinnedPages::new(n)?;
    for s in &segs[..n] {
        if (s.off as usize | s.len as usize) & mem_mask != 0 {
            return Err(KernelError::InvalidArgument);
        }
        if !FRAME_ALLOCATOR.get_refs(s.phys.as_u64(), GUP_PIN_COUNTING_BIAS) {
            return Err(KernelError::OutOfMemory);
        }
        // Room was reserved for `n` pages: no allocation
        out.segs.push(*s);
    }
    let excess = out.len() & len_mask;
    out.trim(excess);
    if out.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    Ok(out)
}

/// The VMA of `addr` if pages of it may be pinned with `flags` (Linux
/// check_vma_flags): a write needs a writable mapping, a read a readable
/// one, and a long-term write one that does not track dirtying
/// (writable_file_mapping_allowed); EFAULT otherwise
fn pin_vma(map: &VmaMap, addr: u64, flags: u32) -> Result<&Vma, KernelError> {
    if addr >= crate::mm::TASK_SIZE {
        return Err(KernelError::BadAddress);
    }
    let vma = map.find_vma(addr).ok_or(KernelError::BadAddress)?;
    let write = flags & FOLL_WRITE != 0;
    let need = if write { Prot::WRITE } else { Prot::READ };
    if !vma.prot().contains(need) {
        return Err(KernelError::BadAddress);
    }
    if write && flags & FOLL_LONGTERM != 0 && needs_dirty_tracking(vma) {
        return Err(KernelError::BadAddress);
    }
    Ok(vma)
}

/// Writes through the mapping must be seen by its filesystem, which a
/// device writing a long-term pinned page would bypass (Linux
/// vma_needs_dirty_tracking): a shared writable mapping of a file whose
/// cache writes back (hk's write-notify condition, as the fault path's)
fn needs_dirty_tracking(vma: &Vma) -> bool {
    vma.is_shared()
        && vma.is_writable()
        && vma
            .inode()
            .is_some_and(|i| i.i_op().maps_cache() && i.i_mapping().aops().can_dirty())
}

/// The frame of the current task's page at `addr`, faulted in for
/// reading if missing (Linux get_user_pages_fast without FOLL_WRITE,
/// the page released at once): neither pinned nor unshared; EFAULT
/// with no readable VMA there
pub fn user_page_phys(addr: u64) -> Result<u64, KernelError> {
    use super::huge_page::HUGE_PAGE_MASK;
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::BadAddress)?;
    let page = page_align_down(addr);
    loop {
        {
            let map = mm.mmap_read();
            pin_vma(&map, page, 0)?;
            let t = PgTables::new(&mm, &map);
            if let Some(base) = t.pmd(page).and_then(|p| p.huge_frame()) {
                return Ok(base + (page & HUGE_PAGE_MASK));
            }
            if let Some(ptep) = t.pte(page) {
                let l = ptep.lock();
                let pte = l.get(page);
                if paging::pte_present(pte) && !paging::pte_protnone(pte) {
                    return Ok(paging::pte_addr(pte));
                }
            }
        }
        fault_in(&mm, page, Access::Read)?;
    }
}

/// The end of the page, of either size, that is at `addr` for `access`
/// (Linux follow_page_mask without FOLL_GET): present, and writable for a
/// write, so a private mapping has its own page. None if there is none.
fn mapped_for(t: PgTables<'_>, addr: u64, access: Access) -> Option<u64> {
    use super::huge_page::{HUGE_PAGE_MASK, HUGE_PAGE_SIZE};
    let allows = |e| access != Access::Write || paging::pte_write(e);
    let pmd = t.pmd(addr).map_or(0, |p| p.settled());
    if paging::pmd_huge(pmd) {
        return allows(pmd).then_some((addr & !HUGE_PAGE_MASK) + HUGE_PAGE_SIZE);
    }
    let pte = t.pte(addr).map_or(0, |p| p.get());
    let there = paging::pte_present(pte) && !paging::pte_protnone(pte) && allows(pte);
    there.then_some(page_align_down(addr) + PAGE_SIZE)
}

/// The first address of [addr, end) in `mm` without a page for `access`,
/// None if all have one. Looked up under one hold of the mmap_lock; a
/// long run ends with Interrupted on SIGKILL and lets others run (Linux
/// __get_user_pages).
fn next_unmapped(
    mm: &Mm,
    mut addr: u64,
    end: u64,
    access: Access,
) -> Result<Option<u64>, KernelError> {
    let map = mm.mmap_read();
    let t = PgTables::new(mm, &map);
    while addr < end {
        if crate::signal::fatal_signal_pending() {
            return Err(KernelError::Interrupted);
        }
        crate::task::sched::cond_resched();
        match mapped_for(t, addr, access) {
            Some(next) => addr = next,
            None => return Ok(Some(addr)),
        }
    }
    Ok(None)
}

/// Fault in the pages of [addr, end) that are not there yet for `access`,
/// stopping at the first one that fails (Linux populate_vma_page_range).
/// Each is looked at again after its fault, which may only get part of the
/// way, or find the entry changed. The mmap_lock is dropped for a fault.
pub(super) fn populate(
    mm: &Mm,
    mut addr: u64,
    end: u64,
    access: Access,
) -> Result<(), KernelError> {
    while let Some(missing) = next_unmapped(mm, addr, end, access)? {
        fault_in(mm, missing, access)?;
        addr = missing;
    }
    Ok(())
}

/// What pinning one page found
enum Follow {
    /// Pinned: its frame
    Pinned(crate::mm::PhysAddr),
    /// No usable entry: fault the page in for this access, then retry
    Fault(Access),
    /// A private anonymous page still shared copy-on-write, pinned for
    /// reading: give the mapping its own first (Linux gup_must_unshare)
    Unshare,
}

/// Pin the page `addr` of `vma` maps, under its PTE lock (Linux
/// follow_page_pte with FOLL_PIN): a missing page or, for a write, a
/// read-only one (copy-on-write, a private page-cache page) is faulted
/// in first; a 2MB page is split. A frame outside the allocator (MMIO)
/// is EFAULT, and a count that would overflow ENOMEM.
fn follow_pin(
    mm: &Mm,
    t: PgTables<'_>,
    vma: &Vma,
    addr: u64,
    write: bool,
) -> Result<Follow, KernelError> {
    let access = if write { Access::Write } else { Access::Read };
    // A racing fault may have split (or zapped) it first: no error
    if let Some(pmd) = t.pmd(addr).filter(|p| p.huge()) {
        super::huge_page::split_huge_pmd(mm, pmd)?;
    }
    let Some(ptep) = t.pte(addr) else {
        return Ok(Follow::Fault(access));
    };
    let l = ptep.lock();
    let pte = l.get(addr);
    if !paging::pte_present(pte) || paging::pte_protnone(pte) {
        return Ok(Follow::Fault(access));
    }
    let writable = paging::pte_write(pte);
    if write && !writable {
        return Ok(Follow::Fault(access));
    }
    let phys = paging::pte_addr(pte);
    let pa = crate::mm::PhysAddr::new(phys);
    let pg = crate::mm::alloc::sparse::phys_to_page(pa)
        .filter(|_| super::remote::ordinary(phys))
        .ok_or(KernelError::BadAddress)?;
    let private = !vma.is_shared();
    // A private page-cache page pinned for reading stays shared with the
    // cache (Linux: only anonymous pages must be exclusive)
    if private && !writable && pg.is_anon() && !pg.anon_exclusive() {
        return Ok(Follow::Unshare);
    }
    if !FRAME_ALLOCATOR.get_refs(phys, GUP_PIN_COUNTING_BIAS) {
        return Err(KernelError::OutOfMemory);
    }
    // A private entry is writable only if the mapping owns its page alone
    if private && writable {
        pg.set_anon_exclusive();
    }
    Ok(Follow::Pinned(pa))
}

/// Fault page `addr` of `mm` in (the mmap_lock not held); EINTR on a
/// fatal signal, ENOMEM out of memory, else EFAULT
fn fault_in(mm: &Mm, addr: u64, access: Access) -> Result<(), KernelError> {
    use super::fault::VmFault;
    if crate::signal::fatal_signal_pending() {
        return Err(KernelError::Interrupted);
    }
    handle_mm_fault(mm, addr, access).map_err(|e| match e {
        VmFault::Oom => KernelError::OutOfMemory,
        _ => KernelError::BadAddress,
    })
}

/// What a run of pins under one mmap_lock hold ended with
enum Step {
    /// Done, or stopped (with the error if nothing was pinned)
    Done(Result<usize, KernelError>),
    /// The page at this address needs a fault for this access
    Fault(u64, Access),
}

/// The bytes done, or `e` if none were
fn partial(done: usize, e: KernelError) -> Result<usize, KernelError> {
    if done > 0 { Ok(done) } else { Err(e) }
}

/// Pin the pages of the `len` bytes at `addr` of `mm` from byte `done`
/// on, at most `max` pages in `out`, under one hold of its mmap_lock
/// (`map`), the VMA kept while the pages are in it (Linux
/// __get_user_pages); stops at a page that must be faulted in
fn pin_locked(
    out: &mut PinnedPages,
    mm: &Mm,
    map: &VmaMap,
    (addr, len, mut done): (u64, usize, usize),
    flags: u32,
    max: usize,
) -> Step {
    let write = flags & FOLL_WRITE != 0;
    let t = PgTables::new(mm, map);
    let mut vma: Option<&Vma> = None;
    while done < len && out.segs.len() < max {
        // Linux __get_user_pages: a long run ends on SIGKILL and lets
        // others run
        if crate::signal::fatal_signal_pending() {
            return Step::Done(partial(done, KernelError::Interrupted));
        }
        crate::task::sched::cond_resched();
        let Some(a) = addr.checked_add(done as u64) else {
            return Step::Done(partial(done, KernelError::BadAddress));
        };
        let page = page_align_down(a);
        let v = match vma.filter(|v| v.contains(page)) {
            Some(v) => v,
            None => match pin_vma(map, page, flags) {
                Ok(v) => *vma.insert(v),
                Err(e) => return Step::Done(partial(done, e)),
            },
        };
        let phys = match follow_pin(mm, t, v, page, write) {
            Ok(Follow::Pinned(phys)) => phys,
            Ok(Follow::Fault(acc)) => return Step::Fault(page, acc),
            Ok(Follow::Unshare) => {
                let r = unshare_for_write(
                    mm,
                    t,
                    page,
                    v.anon_vma().cloned(),
                    v.index_of(page),
                    v.prot(),
                );
                if r.is_err() {
                    return Step::Done(partial(done, KernelError::OutOfMemory));
                }
                continue;
            }
            Err(e) => return Step::Done(partial(done, e)),
        };
        let off = offset_in_page(a);
        let n = (len - done).min(PAGE_SIZE as usize - off);
        let seg = PageSeg {
            phys,
            // Within a page: lossless
            off: off as u32,
            len: n as u32,
        };
        // Room was reserved for `max` pages: no allocation
        out.segs.push(seg);
        done += n;
    }
    Step::Done(Ok(done))
}

/// Pin the pages of `mm`'s `len` bytes at `addr`, at most `max` pages,
/// into `out` (Linux pin_user_pages_fast, FOLL_PIN, with `flags`): the
/// bytes pinned, short at the first page that cannot be pinned; that
/// page's error if none was. The mmap_lock is held for reading across
/// the run and dropped only to fault a page in.
fn pin_user_range(
    out: &mut PinnedPages,
    mm: &Mm,
    addr: u64,
    len: usize,
    flags: u32,
    max: usize,
) -> Result<usize, KernelError> {
    let mut done = 0;
    loop {
        let step = pin_locked(out, mm, &mm.mmap_read(), (addr, len, done), flags, max);
        let (page, acc) = match step {
            Step::Done(r) => return r,
            Step::Fault(page, acc) => (page, acc),
        };
        done = (page.max(addr) - addr) as usize;
        if let Err(e) = fault_in(mm, page, acc) {
            return partial(done, e);
        }
    }
}

/// Pin the current task's pages of the `len` bytes at `addr`, at most
/// `max` pages in all in `out`, with `flags` (Linux pin_user_pages_fast,
/// FOLL_PIN: FOLL_WRITE for a read from a device, FOLL_LONGTERM for a
/// registered buffer): the bytes pinned, short at the first page that
/// cannot be pinned; that page's error if none was
pub fn pin_user(
    out: &mut PinnedPages,
    addr: u64,
    len: usize,
    flags: u32,
    max: usize,
) -> Result<usize, KernelError> {
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::BadAddress)?;
    pin_user_range(out, &mm, addr, len, flags, max)
}
