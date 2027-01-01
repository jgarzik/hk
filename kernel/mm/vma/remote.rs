//! Remote process memory access (Linux access_remote_vm,
//! get_user_pages_remote)
//!
//! For process_vm_readv/writev (no force) and ptrace / /proc (force,
//! Linux FOLL_FORCE). Each page is reached under the target's mmap_lock
//! (read), taken here per page; a page not present is faulted in with
//! the lock released, then retried, until a fatal signal (EINTR). As
//! Linux check_vma_flags: without force a non-readable or non-writable
//! mapping is EFAULT; with force a read reaches any mapping and a write
//! only a private (copy-on-write) one, whose page is then copied and
//! stays read-only to the target if its mapping is.

use crate::arch::paging;
use crate::mm::pgtable::PgTables;
use crate::mm::pgtable::ptl::pt_lock;
use crate::mm::{Mm, PAGE_MASK, Vma, VmaMap, offset_in_page, page_align_down};
use crate::util::error::KernelError;

use crate::arch::phys_to_virt;
use crate::mm::PAGE_SIZE;

/// The VMA of `addr` in the target, if it may be accessed (Linux
/// check_vma_flags): a user address with a VMA; without `force` the VMA
/// must allow the access; a forced write needs a private mapping
fn remote_vma(mm: &VmaMap, addr: u64, write: bool, force: bool) -> Result<&Vma, KernelError> {
    if addr >= crate::mm::TASK_SIZE {
        return Err(KernelError::BadAddress);
    }
    let vma = mm.find_vma(addr).ok_or(KernelError::BadAddress)?;
    let ok = if write {
        vma.is_writable() || (force && !vma.is_shared())
    } else {
        vma.is_readable() || force
    };
    if ok {
        Ok(vma)
    } else {
        Err(KernelError::BadAddress)
    }
}

/// Fault page `addr` of `target` in, the mmap_lock not held (it takes
/// it); EFAULT if it cannot be, EINTR on a fatal signal. A read fault
/// with `force` is not refused by the VMA's protection (Linux
/// faultin_page under FOLL_FORCE): `remote_vma` admitted the access. A
/// write fault is one the VMA allows, forced or not.
fn fault_in(target: &Mm, addr: u64, write: bool, force: bool) -> Result<(), KernelError> {
    use crate::mm::vma::fault::{Access, handle_mm_fault, handle_mm_fault_forced};
    if crate::signal::fatal_signal_pending() {
        return Err(KernelError::Interrupted);
    }
    let r = match (write, force) {
        (true, _) => handle_mm_fault(target, addr, Access::Write),
        (false, true) => handle_mm_fault_forced(target, addr),
        (false, false) => handle_mm_fault(target, addr, Access::Read),
    };
    r.map_err(|_| KernelError::BadAddress)
}

/// `phys` is in a frame of the allocator (a 4KB page, or a 2MB page by
/// its head), not MMIO or other memory outside it
pub(super) fn ordinary(phys: u64) -> bool {
    let fa = &crate::FRAME_ALLOCATOR;
    fa.refcount(page_align_down(phys)) > 0 || fa.refcount_huge(phys & !((2 << 20) - 1)) > 0
}

/// Bytes from `addr` to the end of its page, at most `n`
fn page_chunk(addr: u64, n: usize) -> usize {
    n.min(PAGE_SIZE as usize - offset_in_page(addr))
}

/// What a remote access returns after `done` bytes when page `e` fails:
/// the short count, or the error if nothing was done
fn short(done: usize, e: KernelError) -> Result<usize, KernelError> {
    if done > 0 { Ok(done) } else { Err(e) }
}

/// Read `buf.len()` bytes at `remote_addr` of `target` (Linux
/// access_remote_vm, FOLL_FORCE with `force`): the bytes read, short at
/// the first page that cannot be, else its error
pub fn access_remote_vm_read(
    target: &Mm,
    remote_addr: u64,
    buf: &mut [u8],
    force: bool,
) -> Result<usize, KernelError> {
    if remote_addr.checked_add(buf.len() as u64).is_none() {
        return Err(KernelError::BadAddress);
    }
    let mut done = 0usize;
    while done < buf.len() {
        // A page that keeps being dropped is retried without end (Linux
        // __get_user_pages)
        crate::task::sched::cond_resched();
        let addr = remote_addr + done as u64;
        let chunk = page_chunk(addr, buf.len() - done);
        let n = {
            let map = target.mmap_read();
            if let Err(e) = remote_vma(&map, addr, false, force) {
                return short(done, e);
            }
            let t = PgTables::new(target, &map);
            read_pages(target, t, addr, &mut buf[done..done + chunk])?
        };
        if n == 0 {
            // Not present: fault it in and retry
            if let Err(e) = fault_in(target, addr, false, force) {
                return short(done, e);
            }
            continue;
        }
        done += n;
    }
    Ok(done)
}

/// Write `buf` at `remote_addr` of `target` (Linux access_remote_vm with
/// FOLL_WRITE, FOLL_FORCE with `force`), into ordinary frames only
/// (never MMIO: Linux refuses VM_IO/VM_PFNMAP)
pub fn access_remote_vm_write(
    target: &Mm,
    remote_addr: u64,
    buf: &[u8],
    force: bool,
) -> Result<usize, KernelError> {
    if remote_addr.checked_add(buf.len() as u64).is_none() {
        return Err(KernelError::BadAddress);
    }
    let mut done = 0usize;
    while done < buf.len() {
        // A page that keeps being dropped is retried without end (Linux
        // __get_user_pages)
        crate::task::sched::cond_resched();
        let addr = remote_addr + done as u64;
        let chunk = page_chunk(addr, buf.len() - done);
        let (r, writable) = {
            let map = target.mmap_read();
            let vma = match remote_vma(&map, addr, true, force) {
                Ok(v) => v,
                Err(e) => return short(done, e),
            };
            let t = PgTables::new(target, &map);
            let r = write_page(target, t, vma, addr, &buf[done..done + chunk]);
            (r, vma.is_writable())
        };
        match r {
            Ok(Wrote::Done(n)) => done += n,
            // Not present: a read fault brings in the page a forced
            // write then copies
            Ok(Wrote::Absent) => {
                if let Err(e) = fault_in(target, addr, writable, force) {
                    return short(done, e);
                }
            }
            // A racing fault left a shared page: copy again
            Ok(Wrote::Shared) => {
                if crate::signal::fatal_signal_pending() {
                    return short(done, KernelError::Interrupted);
                }
            }
            Err(e) => return short(done, e),
        }
    }
    Ok(done)
}

/// What maps an address, seen with the page-table lock of its entry held
struct Leaf {
    /// The physical address mapped
    phys: u64,
    /// Its 4KB entry; None if a 2MB page maps it
    pte: Option<u64>,
}

impl Leaf {
    /// In a private mapping: the page is this mapping's alone, so a
    /// write through it reaches no one else (a 2MB page is never shared)
    fn owned(&self) -> bool {
        self.pte.is_none_or(exclusive)
    }
}

/// Run `f` on what maps `addr` in `mm` (None if unmapped; `t`: its
/// tables), with the page-table lock of its entry held, so a racing zap
/// (MADV_DONTNEED) or copy-on-write break cannot free the frame while
/// `f` copies through it. Only what `f` is given holds: what an earlier
/// look at the tables found may have changed.
fn with_leaf<R>(mm: &Mm, t: PgTables<'_>, addr: u64, f: impl FnOnce(Leaf) -> R) -> Option<R> {
    loop {
        if let Some(p) = t.pte(addr) {
            let l = p.lock();
            let pte = l.get(addr);
            let phys = frame_of(pte, addr)?;
            return Some(f(Leaf {
                phys,
                pte: Some(pte),
            }));
        }
        // No 4KB table: a 2MB page or nothing, both stable under the
        // page_table_lock unless a split or a fault installed a table
        // meanwhile
        let _l = pt_lock(mm);
        if t.pte(addr).is_none() {
            return t.translate(addr).map(|phys| f(Leaf { phys, pte: None }));
        }
    }
}

/// Copy the start of page `addr` into `buf` (within one page); the
/// bytes read, 0 if not mapped
fn read_pages(mm: &Mm, t: PgTables<'_>, addr: u64, buf: &mut [u8]) -> Result<usize, KernelError> {
    let n = buf.len();
    Ok(with_leaf(mm, t, addr, |leaf| {
        // SAFETY: a mapped frame, kept by the held page-table lock
        unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(leaf.phys), buf.as_mut_ptr(), n) };
        n
    })
    .unwrap_or(0))
}

/// What one page write did
enum Wrote {
    /// Bytes written
    Done(usize),
    /// No page mapped there: fault it in
    Absent,
    /// The private page is not yet this mapping's own: copy again
    Shared,
}

/// Write `buf` to page `addr` (within one page) of `vma` in `mm`. A
/// private page still shared copy-on-write gets its own copy first
/// (read-only if the mapping is), and the write happens only if, under
/// the PTE lock that keeps the frame, the entry still maps a page this
/// mapping alone owns (Linux can_follow_write_pte, after CVE-2016-5195):
/// a racing MADV_DONTNEED or fault may have put another page there,
/// which is never written through. A frame outside the allocator
/// (MMIO) is EFAULT.
fn write_page(
    mm: &Mm,
    t: PgTables<'_>,
    vma: &Vma,
    addr: u64,
    buf: &[u8],
) -> Result<Wrote, KernelError> {
    if !vma.is_shared() {
        crate::mm::vma::fault::unshare_for_write(
            mm,
            t,
            addr,
            vma.anon_vma().cloned(),
            vma.index_of(addr),
            vma.prot(),
        )
        .map_err(|_| KernelError::OutOfMemory)?;
    }
    if vma.wants_writenotify() {
        return write_tracked(mm, t, vma, addr, buf);
    }
    write_frame(mm, t, addr, buf, !vma.is_shared())
}

/// `write_frame` into a shared mapping that tracks dirtying: the page is
/// dirtied after, under its page lock (Linux __access_remote_vm:
/// set_page_dirty_lock), since its entry may be read-only and clean
fn write_tracked(
    mm: &Mm,
    t: PgTables<'_>,
    vma: &Vma,
    addr: u64,
    buf: &[u8],
) -> Result<Wrote, KernelError> {
    let mut folio = None;
    let r = with_leaf(mm, t, addr, |leaf| {
        let r = copy_to_frame(leaf.phys, buf);
        let p = page_align_down(leaf.phys);
        if r.is_ok() && crate::FRAME_ALLOCATOR.incref(p) {
            // SAFETY: `p` is a live mapped page-cache frame and we just
            // acquired one reference via `incref`.
            folio = Some(unsafe {
                crate::mm::alloc::folio::Folio::from_raw(crate::mm::PhysAddr::new(p))
            });
        }
        r
    })
    .unwrap_or(Ok(Wrote::Absent));
    if let Some(folio) = folio
        && let Some(inode) = vma.inode()
    {
        let _guard = folio.lock();
        crate::mm::cache::filemap::dirty_page(inode.i_mapping(), folio.phys_u64());
    }
    r
}

/// The byte of page `addr` a 4KB entry maps, also when it is PROT_NONE
/// (it keeps its frame; a forced access reaches it, Linux FOLL_FORCE)
fn frame_of(pte: u64, addr: u64) -> Option<u64> {
    let mapped = paging::pte_present(pte) || paging::pte_protnone(pte);
    mapped.then(|| paging::pte_addr(pte) | (addr & !PAGE_MASK))
}

/// A private 4KB entry `pte` maps a page this mapping alone owns:
/// writable, marked its own (a pinned page), or neither copy-on-write
/// nor referenced elsewhere
fn exclusive(pte: u64) -> bool {
    let phys = paging::pte_addr(pte);
    (paging::pte_present(pte) || paging::pte_protnone(pte))
        && (paging::pte_write(pte)
            || crate::mm::alloc::page::reusable(crate::mm::PhysAddr::new(phys))
            || (!paging::pte_cow(pte) && crate::FRAME_ALLOCATOR.refcount(phys) == 1))
}

/// Copy `buf` to page `addr` under the entry's page-table lock; with
/// `private`, only through an entry whose page is the mapping's own,
/// judged under that same lock: a racing read fault may have put a
/// page-cache page there since `unshare_for_write` found nothing
fn write_frame(
    mm: &Mm,
    t: PgTables<'_>,
    addr: u64,
    buf: &[u8],
    private: bool,
) -> Result<Wrote, KernelError> {
    with_leaf(mm, t, addr, |leaf| {
        if private && !leaf.owned() {
            return Ok(Wrote::Shared);
        }
        copy_to_frame(leaf.phys, buf)
    })
    .unwrap_or(Ok(Wrote::Absent))
}

/// Copy `buf` into the frame at `phys`: an ordinary frame only (Linux
/// refuses VM_IO/VM_PFNMAP: EFAULT)
fn copy_to_frame(phys: u64, buf: &[u8]) -> Result<Wrote, KernelError> {
    if !ordinary(phys) {
        return Err(KernelError::BadAddress);
    }
    let n = buf.len();
    // SAFETY: a mapped frame, kept by the held page-table lock
    unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), phys_to_virt(phys), n) };
    // It may be code (ptrace POKETEXT; Linux flush_ptrace_access)
    crate::arch::paging::sync_icache(phys, n);
    Ok(Wrote::Done(n))
}
