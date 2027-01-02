//! madvise (Linux mm/madvise.c)
//!
//! The advice is checked, then applied VMA by VMA over the part of each
//! that lies in the range (madvise_walk_vmas): advice that changes VMA
//! flags splits a VMA at the range edges; advice that drops pages zaps
//! only memory that is mapped. The first VMA that refuses the advice
//! stops the walk with its error (the VMAs before it keep the advice); a
//! range with unmapped holes is ENOMEM once the rest has been advised.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::uapi::{
    MADV_COLD, MADV_DODUMP, MADV_DOFORK, MADV_DONTDUMP, MADV_DONTFORK, MADV_DONTNEED, MADV_FREE,
    MADV_HUGEPAGE, MADV_KEEPONFORK, MADV_NOHUGEPAGE, MADV_NORMAL, MADV_PAGEOUT, MADV_RANDOM,
    MADV_REMOVE, MADV_SEQUENTIAL, MADV_WILLNEED, MADV_WIPEONFORK,
};
use super::{VmFlags, Vma};
use crate::mm::alloc::page::Page;
use crate::mm::pgtable::PgTables;
use crate::mm::pgtable::gather::Gather;
use crate::mm::{Mm, VmaMap, offset_in_page, page_align};
use crate::sync::{RwSemReadGuard, RwSemWriteGuard};
use crate::util::error::{KernelError, KernelResult};

/// A hole to punch in a file once the mm lock is dropped (MADV_REMOVE):
/// the file, the byte offset and the length
type Punch = (crate::fs::FileRef, u64, u64);

/// madvise(2): give advice about [start, start + len) (Linux do_madvise)
pub fn sys_madvise(start: u64, len: u64, advice: i32) -> KernelResult<()> {
    if !valid(advice) {
        crate::trace::compat::cmd("madvise", advice);
        return Err(KernelError::InvalidArgument);
    }
    let Some(end) = check_range(start, len)? else {
        return Ok(());
    };
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    let mut punch = Vec::new();
    let map = if needs_write(advice) {
        mm.mmap_write_killable().map(Map::W)
    } else {
        mm.mmap_read_killable().map(Map::R)
    };
    let mut map = map?;
    let r = walk(&mut map, &mm, start, end, advice, &mut punch);
    #[cfg(feature = "mmcheck")]
    crate::mm::check::verify(&mm, map.get(), "madvise");
    drop(map);
    // MADV_REMOVE punches the holes with the mm lock dropped (Linux
    // madvise_remove -> vfs_fallocate, VMA by VMA), also for the VMAs
    // done before an error; the first failure ends it
    use crate::fs::fd::falloc_mode::{FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE};
    for (f, off, len) in punch {
        let mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
        crate::fs::fd::vfs_fallocate(&f, mode, off as i64, len as i64)?;
    }
    r
}

/// The mmap_lock as madvise holds it
enum Map<'a> {
    R(RwSemReadGuard<'a, VmaMap>),
    W(RwSemWriteGuard<'a, VmaMap>),
}

impl Map<'_> {
    fn get(&self) -> &VmaMap {
        match self {
            Map::R(m) => m,
            Map::W(m) => m,
        }
    }
}

/// Advice that changes VMAs needs the mmap_lock for writing; advice that
/// only zaps or hints reads it (Linux madvise_need_mmap_write): zaps
/// change entries under the page-table locks, faults may run alongside
fn needs_write(advice: i32) -> bool {
    !matches!(
        advice,
        MADV_WILLNEED | MADV_DONTNEED | MADV_FREE | MADV_REMOVE | MADV_COLD | MADV_PAGEOUT
    )
}

/// Advice values Linux accepts (madvise_behavior_valid), less those hk
/// does not implement
fn valid(advice: i32) -> bool {
    matches!(
        advice,
        MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_DONTNEED
            | MADV_FREE
            | MADV_REMOVE
            | MADV_DONTFORK
            | MADV_DOFORK
            | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE
            | MADV_DONTDUMP
            | MADV_DODUMP
            | MADV_WIPEONFORK
            | MADV_KEEPONFORK
            | MADV_COLD
            | MADV_PAGEOUT
    )
}

/// The end of the range (Linux check_input_range): EINVAL for an
/// unaligned start or a length that wraps when rounded up to pages;
/// None for an empty range
fn check_range(start: u64, len: u64) -> Result<Option<u64>, KernelError> {
    if offset_in_page(start) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let len_pages = page_align(len);
    if len != 0 && len_pages == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let end = start
        .checked_add(len_pages)
        .ok_or(KernelError::InvalidArgument)?;
    Ok((len != 0).then_some(end))
}

/// Apply `advice` to each VMA part in [start, end), mm lock held (Linux
/// madvise_walk_vmas). The walk goes by address, as a VMA may be split
/// or merged under it.
fn walk(
    map: &mut Map<'_>,
    owner: &Mm,
    start: u64,
    end: u64,
    advice: i32,
    punch: &mut Vec<Punch>,
) -> Result<(), KernelError> {
    let mut addr = start;
    let mut unmapped = false;
    loop {
        let mm = map.get();
        let (vs, ve) = match mm.next_vma(addr) {
            Some(v) => v.range(),
            None => return Err(KernelError::OutOfMemory),
        };
        if addr < vs {
            unmapped = true;
            addr = vs;
            if addr >= end {
                break;
            }
        }
        let e = ve.min(end);
        vma_advise(map, owner, addr, e, advice, punch)?;
        if e >= end {
            break;
        }
        addr = e;
    }
    if unmapped {
        Err(KernelError::OutOfMemory)
    } else {
        Ok(())
    }
}

/// Apply `advice` to [start, end), inside one VMA (Linux
/// madvise_vma_behavior)
fn vma_advise(
    map: &mut Map<'_>,
    owner: &Mm,
    start: u64,
    end: u64,
    advice: i32,
    punch: &mut Vec<Punch>,
) -> Result<(), KernelError> {
    let mm = map.get();
    let vma = mm.find_vma(start).ok_or(KernelError::OutOfMemory)?;
    let vma_start = vma.start();
    match advice {
        MADV_WILLNEED => Ok(()),
        MADV_COLD | MADV_PAGEOUT => {
            lru_ok(vma)?;
            let t = PgTables::new(owner, mm);
            cold_or_pageout(vma, owner, t, start, end, advice == MADV_PAGEOUT);
            Ok(())
        }
        MADV_DONTNEED | MADV_FREE => {
            dontneed(vma, owner, PgTables::new(owner, mm), start, end, advice)
        }
        MADV_REMOVE => remove(vma, start, end, punch),
        _ => {
            let flags = new_flags(vma, advice)?;
            match map {
                Map::W(mm) => update_flags(mm, vma_start, start, end, flags),
                Map::R(_) => unreachable!("VMA change under a read hold"),
            }
        }
    }
}

/// Private anonymous memory: no file, shared object or SysV segment
/// behind it (Linux vma_is_anonymous)
fn is_anon(vma: &Vma) -> bool {
    vma.file().is_none() && vma.shm().is_none()
}

/// MADV_COLD / MADV_PAGEOUT: refused on locked memory (Linux
/// can_madv_lru_vma)
fn lru_ok(vma: &Vma) -> Result<(), KernelError> {
    if vma.is_locked() {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Whether the caller may page out file/shmem pages of `vma`
/// (Linux `mm/madvise.c::can_do_file_pageout`): requires owning the inode
/// (`CAP_FOWNER`) or having write permission on it, preventing an unprivileged
/// reader from forcing out another user's shared tmpfs/shm pages.
fn can_do_file_pageout(vma: &Vma) -> bool {
    let Some(file) = vma.file() else {
        return false;
    };
    let Some(inode) = file.get_inode() else {
        return false;
    };
    crate::task::with_current_cred(|cred| {
        crate::fs::dac::owner_or_capable(cred, &inode)
            || crate::fs::dac::generic_permission(
                cred,
                crate::fs::inode::PermInode::Ref(&inode),
                crate::fs::dac::MAY_WRITE,
            )
            .is_ok()
    })
}

/// MADV_COLD (deactivate) or MADV_PAGEOUT (reclaim) the anonymous, shmem, or
/// caller-writable file pages of [start, end) that this mapping alone maps
/// (Linux madvise_cold_or_pageout_pte_range), mm lock held for reading. Each
/// counts as not referenced, and for COLD its entry as not accessed. 2MB
/// pages are split first, but one that COLD covers whole stays. PAGEOUT
/// takes the pages off the LRU under each table's PTE lock, then reclaims
/// them with no spinlock held (the swap writes sleep), one table's worth
/// at a time like Linux's per-PMD reclaim_pages. Without swap, PAGEOUT skips anonymous and shmem pages
/// while still reclaiming clean file pages.
fn cold_or_pageout(vma: &Vma, owner: &Mm, t: PgTables<'_>, start: u64, end: u64, pageout: bool) {
    let has_file = vma.file().is_some();
    let is_shmem = vma.file().is_some_and(|f| {
        f.get_inode().is_some_and(|i| {
            i.i_mapping()
                .has_flag(crate::mm::cache::filemap::AsFlags::SHMEM)
        })
    });
    let file_ok = can_do_file_pageout(vma);
    // Linux madvise_pageout: skip shared non-anonymous VMAs without write/owner access
    if pageout && !is_anon(vma) && vma.is_shared() && !file_ok {
        return;
    }
    let has_swap = crate::mm::reclaim::swap::swapfile::swap_totals().0 > 0;
    let file_pages_ok = has_file && (!pageout || file_ok);
    if !vma.has_anon_vma() && !file_pages_ok {
        return;
    }
    if pageout && !has_swap && (is_anon(vma) || is_shmem || !file_ok) {
        return;
    }
    crate::mm::reclaim::lru::lru_add_drain_all();
    let mut w = Cold {
        mm: owner,
        tlb: (!pageout).then(|| Gather::new(owner)),
        pageout,
        anon_only: pageout && !file_ok,
        has_swap,
        pages: Vec::new(),
    };
    let _ = crate::mm::pgtable::pagewalk::walk_pte_range(t, start, end, &mut w);
    w.flush();
}

/// Most pages one PTE table maps (a batch never grows under its lock)
const PTRS_PER_PTE: usize = 512;

/// `cold_or_pageout`'s walk: the pages isolated from the current table,
/// in room reserved before its PTE lock
struct Cold<'a> {
    mm: &'a Mm,
    /// MADV_COLD: the entries made old, flushed at the end, so that the
    /// next access to a page shows again
    tlb: Option<Gather<'a>>,
    pageout: bool,
    /// Linux `pageout_anon_only_filter`: skip non-anon (shared/file/shmem)
    /// pages when the caller lacks write/owner access to the backing file.
    anon_only: bool,
    /// True when at least one swap device is active
    has_swap: bool,
    pages: Vec<u64>,
}

impl Cold<'_> {
    /// Reclaim the batch (no spin lock held)
    fn flush(&mut self) {
        if !self.pages.is_empty() {
            crate::mm::reclaim::vmscan::reclaim_pages(core::mem::take(&mut self.pages));
        }
    }
}

impl crate::mm::pgtable::pagewalk::PteWalk for Cold<'_> {
    type Err = KernelError;

    /// Before each table's lock: reclaim the last table's pages and
    /// reserve room for this one's (ENOMEM ends the walk)
    fn prepare(&mut self, _addr: u64, _end: u64) -> Result<(), Self::Err> {
        if !self.pageout {
            return Ok(());
        }
        self.flush();
        self.pages
            .try_reserve_exact(PTRS_PER_PTE)
            .map_err(|_| KernelError::OutOfMemory)
    }

    fn huge(
        &mut self,
        pmd: crate::mm::pgtable::Pmd<'_>,
        addr: u64,
        end: u64,
    ) -> Result<bool, Self::Err> {
        // A 2MB page is never shared, and on no LRU list
        if let Some(tlb) = &mut self.tlb
            && end - addr == super::huge_page::HUGE_PAGE_SIZE
        {
            return Ok(cold_huge(tlb, pmd));
        }
        let _ = super::huge_page::split_huge_pmd(self.mm, pmd);
        Ok(false)
    }

    fn pte(&mut self, e: &AtomicU64, addr: u64) -> Result<(), Self::Err> {
        if let Some((pte, pg)) = own_page(e, self.anon_only, self.pageout, self.has_swap) {
            let phys = crate::arch::paging::pte_addr(pte);
            // Not used lately, whatever reclaim saw before
            pg.test_clear_referenced();
            if let Some(tlb) = &mut self.tlb {
                if super::rmap::clear_young_one(e, pte, phys) {
                    tlb.flush_page(addr);
                }
                crate::mm::reclaim::lru::deactivate(phys);
            } else if self.pages.len() < self.pages.capacity()
                && crate::mm::reclaim::lru::isolate(phys)
            {
                // Within the room `prepare` reserved: no allocation here
                self.pages.push(phys);
            }
        }
        Ok(())
    }
}

/// MADV_COLD of the whole 2MB page `pmd` maps, which stays one: its entry
/// and page are not accessed any more. False if it maps none by now.
fn cold_huge(tlb: &mut Gather<'_>, pmd: crate::mm::pgtable::Pmd<'_>) -> bool {
    let l = crate::mm::pgtable::ptl::pt_lock(tlb.mm());
    let Some(frame) = pmd.huge_frame() else {
        return false;
    };
    if pmd.test_clear_young(&l) {
        tlb.flush_huge(pmd.addr());
    }
    if let Some(pg) = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(frame)) {
        pg.test_clear_referenced();
    }
    true
}

/// What the entry `e` holds and the anonymous, shmem, or LRU file page it
/// maps, if no other PTE maps it (Linux skips shared folios:
/// folio_maybe_mapped_shared), PTE lock held
fn own_page(
    e: &AtomicU64,
    anon_only: bool,
    pageout: bool,
    has_swap: bool,
) -> Option<(u64, &'static Page)> {
    use crate::arch::paging;
    let pte = e.load(Ordering::Acquire);
    if !paging::pte_present(pte) {
        return None;
    }
    let phys = paging::pte_addr(pte);
    let page = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(phys));
    let own = page.filter(|pg| {
        if pg.mapcount() != 1 {
            return false;
        }
        if pg.is_anon() {
            return !pageout || has_swap;
        }
        if anon_only {
            return false;
        }
        if pg.is_swapbacked() {
            !pageout || has_swap
        } else {
            pg.is_on_lru()
        }
    });
    own.map(|pg| (pte, pg))
}

/// MADV_DONTNEED / MADV_FREE (Linux madvise_dontneed_free): not on
/// locked memory, MADV_FREE only on private anonymous memory. MADV_FREE
/// frees at once, like DONTNEED (the pages are not kept for reuse).
fn dontneed(
    vma: &Vma,
    owner: &Mm,
    t: PgTables<'_>,
    start: u64,
    end: u64,
    advice: i32,
) -> Result<(), KernelError> {
    if vma.is_locked() || (advice == MADV_FREE && !is_anon(vma)) {
        return Err(KernelError::InvalidArgument);
    }
    // Under the mm lock held for reading: a racing fault may map a page
    // again (the page-table locks order it before or after the zap)
    super::memory::zap_range(&mut Gather::new(owner), t, start, end);
    Ok(())
}

/// MADV_REMOVE (Linux madvise_remove): only a file mapping that may
/// write it (EINVAL for locked or anonymous memory; EACCES for a private
/// mapping, a shared one of a file not open for writing, or a SHM_RDONLY
/// attachment). The hole is recorded in `punch`, punched by the file
/// system after the mm lock is dropped (tmpfs unmaps it everywhere; a
/// file system without hole punching, like ramfs, is EOPNOTSUPP).
fn remove(vma: &Vma, start: u64, end: u64, punch: &mut Vec<Punch>) -> Result<(), KernelError> {
    let Some(f) = vma.file().filter(|_| !vma.is_locked()) else {
        return Err(KernelError::InvalidArgument);
    };
    if !vma.shared_maywrite() || vma.shm().is_some_and(|a| a.rdonly()) {
        return Err(KernelError::PermissionDenied);
    }
    let off = vma
        .offset()
        .checked_add(start - vma.start())
        .ok_or(KernelError::InvalidArgument)?;
    let len = end - start;
    if off > i64::MAX as u64 || len > i64::MAX as u64 {
        return Err(KernelError::InvalidArgument);
    }
    punch.push((f.clone(), off, len));
    Ok(())
}

/// The VMA flags `advice` asks for (Linux madvise_vma_behavior)
fn new_flags(vma: &Vma, advice: i32) -> Result<VmFlags, KernelError> {
    let f = vma.flags();
    Ok(match advice {
        MADV_NORMAL => f - (VmFlags::RAND_READ | VmFlags::SEQ_READ),
        MADV_RANDOM => (f - VmFlags::SEQ_READ) | VmFlags::RAND_READ,
        MADV_SEQUENTIAL => (f - VmFlags::RAND_READ) | VmFlags::SEQ_READ,
        MADV_DONTFORK => f | VmFlags::DONTCOPY,
        // A special mapping stays out of the child (Linux: EINVAL)
        MADV_DOFORK if f.intersects(VmFlags::SPECIAL) => return Err(KernelError::InvalidArgument),
        MADV_DOFORK => f - VmFlags::DONTCOPY,
        MADV_DONTDUMP => f | VmFlags::DONTDUMP,
        MADV_DODUMP => f - VmFlags::DONTDUMP,
        MADV_HUGEPAGE => (f - VmFlags::NOHUGEPAGE) | VmFlags::HUGEPAGE,
        MADV_NOHUGEPAGE => (f - VmFlags::HUGEPAGE) | VmFlags::NOHUGEPAGE,
        // Only private anonymous memory can be wiped on fork
        MADV_WIPEONFORK if vma.file().is_some() || vma.is_shared() => {
            return Err(KernelError::InvalidArgument);
        }
        MADV_WIPEONFORK => f | VmFlags::WIPEONFORK,
        MADV_KEEPONFORK => f - VmFlags::WIPEONFORK,
        _ => f,
    })
}

/// Give [start, end) of the VMA starting at `vma_start` the flags `flags`
/// (Linux madvise_update_vma): nothing to do if they are its own, else it is
/// split at the range edges and the part merged with its neighbours. A
/// split that fails for want of memory or at vm.max_map_count is EAGAIN
/// (Linux madvise_vma_behavior: ENOMEM from madvise means addresses
/// that are not mapped).
fn update_flags(
    mm: &mut VmaMap,
    vma_start: u64,
    start: u64,
    end: u64,
    flags: VmFlags,
) -> Result<(), KernelError> {
    if mm
        .find_vma_exact(vma_start)
        .is_some_and(|v| v.flags() == flags)
    {
        return Ok(());
    }
    let again = |e| match e {
        KernelError::OutOfMemory => KernelError::WouldBlock,
        e => e,
    };
    mm.split_at_checked(start).map_err(again)?;
    mm.split_at_checked(end).map_err(again)?;
    if !mm.set_flags(start, flags) {
        return Err(KernelError::WouldBlock);
    }
    mm.merge_adjacent(start);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_checks() {
        assert!(matches!(
            check_range(1, 10),
            Err(KernelError::InvalidArgument)
        ));
        assert!(matches!(
            check_range(0, u64::MAX),
            Err(KernelError::InvalidArgument)
        ));
        assert_eq!(check_range(0x1000, 0).ok(), Some(None));
        assert_eq!(check_range(0x1000, 1).ok(), Some(Some(0x2000)));
        assert!(check_range(u64::MAX & !0xfff, 0x2000).is_err());
    }

    #[test]
    fn flag_changes() {
        let v = Vma::new(
            0x10000,
            0x20000,
            super::super::Prot::READ,
            VmFlags::ANONYMOUS,
        );
        let r = new_flags(&v, MADV_RANDOM).unwrap();
        assert!(r.contains(VmFlags::RAND_READ) && !r.contains(VmFlags::SEQ_READ));
        let v2 = v.clone().with_flags(r);
        let s = new_flags(&v2, MADV_SEQUENTIAL).unwrap();
        assert!(s.contains(VmFlags::SEQ_READ) && !s.contains(VmFlags::RAND_READ));
        assert!(
            new_flags(&v, MADV_WIPEONFORK)
                .unwrap()
                .contains(VmFlags::WIPEONFORK)
        );
        let shared = Vma::new(
            0x10000,
            0x20000,
            super::super::Prot::READ,
            VmFlags::SHARED | VmFlags::ANONYMOUS,
        );
        assert!(new_flags(&shared, MADV_WIPEONFORK).is_err());
    }
}
