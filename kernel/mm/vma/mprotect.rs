//! Changing the protection of mapped pages (Linux mm/mprotect.c)
//!
//! mprotect rewrites the entries already mapped in its range under the
//! mm lock (Linux change_protection), then flushes the TLB of those that
//! changed (`Gather`) before the lock is dropped. A page left with no
//! access (PROT_NONE) keeps its frame in a protnone entry
//! (`paging::pte_modify`): every access faults (SIGSEGV, SEGV_ACCERR,
//! from the VMA), the page stays referenced, fork shares it, munmap and
//! exit free it, and a later mprotect restores access with the data
//! intact.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::huge_page::{HUGE_PAGE_SIZE, split_huge_pmd};
use super::uapi::{PROT_GROWSDOWN, PROT_GROWSUP};
use super::{Prot, VmFlags, Vma};
use crate::FRAME_ALLOCATOR;
use crate::arch::paging;
use crate::fs::File;
use crate::mm::pgtable::gather::Gather;
use crate::mm::pgtable::pagewalk::{PteWalk, walk_pte_range};
use crate::mm::pgtable::{PgTables, Pmd};
use crate::mm::{Mm, offset_in_page, page_align};
use crate::util::error::{KernelError, KernelResult};

/// `prot` grants no access at all
fn prot_none(prot: Prot) -> bool {
    prot.is_empty()
}

/// Split the 2MB pages of [start, end) that cannot keep a single entry
/// with protection `prot`: partly inside the range, or made
/// inaccessible (hk has no protnone 2MB entries). Called before any VMA
/// changes, `t` the tables of `mm`: ENOMEM leaves the mapping as it was
/// (a split page maps the same memory).
fn split_huge(
    mm: &Mm,
    t: PgTables<'_>,
    start: u64,
    end: u64,
    prot: Prot,
) -> Result<(), KernelError> {
    struct Split<'a>(&'a Mm, Prot);
    impl PteWalk for Split<'_> {
        type Err = KernelError;
        const PTES: bool = false;
        fn huge(&mut self, pmd: Pmd<'_>, addr: u64, end: u64) -> Result<bool, KernelError> {
            let base = addr & !(HUGE_PAGE_SIZE - 1);
            if addr != base || end != base + HUGE_PAGE_SIZE || prot_none(self.1) {
                split_huge_pmd(self.0, pmd)?;
            }
            Ok(true)
        }
    }
    walk_pte_range(t, start, end, &mut Split(mm, prot))
}

/// Give the mapped pages of [start, end), part of one VMA, the
/// protection `prot` (Linux change_protection), in `t`, the tables of
/// `tlb`'s address space, after `split_huge`: a 2MB page left whole is
/// changed in place, every mapped 4KB entry rewritten under its table's
/// PTE lock. Those that need a flush go to `tlb`.
fn change_protection(
    tlb: &mut Gather<'_>,
    t: PgTables<'_>,
    start: u64,
    end: u64,
    prot: Prot,
    up: WriteUpgrade,
) {
    struct Change<'g, 'a> {
        tlb: &'g mut Gather<'a>,
        prot: Prot,
        up: WriteUpgrade,
    }
    impl PteWalk for Change<'_, '_> {
        type Err = core::convert::Infallible;
        fn huge(&mut self, pmd: Pmd<'_>, addr: u64, _: u64) -> Result<bool, Self::Err> {
            // Wholly inside and accessible (`split_huge`); never shared
            let pmdval = pmd.get();
            let (w, x) = (
                self.prot.contains(Prot::WRITE),
                self.prot.contains(Prot::EXEC),
            );
            if x && !paging::pte_exec(pmdval) {
                sync_huge(paging::pte_addr(pmdval) & !(HUGE_PAGE_SIZE - 1));
            }
            let l = crate::mm::pgtable::ptl::pt_lock(self.tlb.mm());
            if pmd.set_prot(&l, w, x) {
                self.tlb.flush_huge(addr);
            }
            Ok(true)
        }
        fn pte(&mut self, e: &AtomicU64, addr: u64) -> Result<(), Self::Err> {
            if change_pte(e, self.prot, self.up) {
                self.tlb.flush_page(addr);
            }
            Ok(())
        }
    }
    let _ = walk_pte_range(t, start, end, &mut Change { tlb, prot, up });
}

/// Which entries a protection change with PROT_WRITE makes writable
/// (Linux can_change_pte_writable)
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteUpgrade {
    /// A shared mapping that tracks no dirtying (tmpfs, ramfs, anonymous
    /// shared memory): every entry
    Shared,
    /// A shared mapping that tracks dirtying (Linux
    /// vma_wants_writenotify): only an entry already writable, whose
    /// page is dirty (hk dirties a shared file page whenever it maps it
    /// writable, so that is Linux's pte_dirty); a clean one stays
    /// read-only and its first write faults and dirties the page
    Dirty,
    /// A private mapping: a page no one else maps, or the mapping's own
    /// (pinned) one (PageAnonExclusive); one still shared is copied at
    /// its write fault
    Private,
}

/// A 2MB page at `phys` becomes executable: instruction caches see its
/// data (all 2MB cleaned to the point of unification, the instruction
/// caches invalidated once)
pub(super) fn sync_huge(phys: u64) {
    paging::sync_icache(phys, HUGE_PAGE_SIZE as usize);
}

/// Rewrite the entry `pte` for `prot` if it maps a page, its PTE lock
/// held; writable as `up` allows. Returns whether the old one is to be
/// flushed from the TLB.
#[must_use]
fn change_pte(pte: &AtomicU64, prot: Prot, up: WriteUpgrade) -> bool {
    let old = pte.load(Ordering::Acquire);
    if !paging::pte_present(old) {
        return false; // none, or a swap entry: the fault uses the VMA's prot
    }
    if prot.contains(Prot::EXEC) && !paging::pte_exec(old) {
        // Becomes executable: instruction caches see its data
        paging::sync_page(paging::pte_addr(old), true);
    }
    let phys = paging::pte_addr(old);
    let write = match up {
        WriteUpgrade::Shared => true,
        WriteUpgrade::Dirty => paging::pte_write(old),
        WriteUpgrade::Private => {
            FRAME_ALLOCATOR.refcount(phys) <= 1
                || crate::mm::alloc::page::reusable(crate::mm::PhysAddr::new(phys))
        }
    };
    // Write implies read (x86, arm64): a page left read-only keeps it
    let prot = if write || !prot.contains(Prot::WRITE) {
        prot
    } else {
        (prot - Prot::WRITE) | Prot::READ
    };
    // Under the PTE lock only the MMU changes the entry (accessed /
    // dirty bits, each set once): the update ends after a few attempts
    let old = pte.update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        paging::pte_modify(cur, prot)
    });
    paging::pte_needs_flush(old, paging::pte_modify(old, prot))
}

/// mprotect's file checks (Linux VM_MAYWRITE, decided at mmap): the
/// file must be readable, and a shared writable mapping needs it open
/// for writing (EACCES); O_APPEND does not matter (Linux refuses only
/// an append-only inode, which hk does not have)
fn file_prot_ok(f: &File, prot: Prot, shared: bool) -> Result<(), KernelError> {
    if !f.is_readable() {
        return Err(KernelError::PermissionDenied);
    }
    if shared && prot.contains(Prot::WRITE) && !f.is_writable() {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// mprotect's PROT_GROWSDOWN / PROT_GROWSUP request
#[derive(Clone, Copy, PartialEq, Eq)]
enum MprotectGrow {
    None,
    Down,
    Up,
}

/// mprotect syscall - Change protection of memory region (Linux
/// do_mprotect_pkey)
///
/// An unaligned start or bad protection is EINVAL; a range that wraps
/// once rounded up to pages, or that starts or runs into a hole, is
/// ENOMEM. The VMAs are changed in turn: the first that refuses the new
/// protection (EACCES) or a hole (ENOMEM) stops the change there, the
/// VMAs before it keeping their new protection. PROT_GROWSDOWN extends
/// the range down to the start of its stack VMA; PROT_GROWSUP never
/// applies (no VM_GROWSUP on these architectures: EINVAL).
pub fn sys_mprotect(addr: u64, len: u64, prot: u32) -> KernelResult<()> {
    let grows = match prot & (PROT_GROWSDOWN | PROT_GROWSUP) {
        0 => MprotectGrow::None,
        PROT_GROWSDOWN => MprotectGrow::Down,
        PROT_GROWSUP => MprotectGrow::Up,
        _ => return Err(KernelError::InvalidArgument),
    };
    if offset_in_page(addr) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if len == 0 {
        return Ok(());
    }
    let end = addr.wrapping_add(page_align(len));
    if end <= addr {
        return Err(KernelError::OutOfMemory);
    }
    let prot = Prot::from_user(prot & !(PROT_GROWSDOWN | PROT_GROWSUP))?;
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::InvalidArgument)?;
    let mut map = mm.mmap_write_killable()?;
    let start = mprotect_start(&map, addr, end, grows)?;

    // 2MB pages that cannot keep one entry are split before anything
    // changes: ENOMEM leaves the range as it was
    let t = PgTables::new(&mm, &map);
    split_huge(&mm, t, start, mapped_end(&map, start, end), prot)?;

    // Each VMA in the range in turn (Linux mprotect_fixup): split at the
    // range edges, take the new protection, and have the PTEs it maps
    // rewritten to match, all under this one mm lock hold (a fault or
    // fork never sees a VMA and its entries disagree). What changed is
    // flushed before the lock is dropped, also on an error. Until then
    // the gather tells whoever looks at an entry (writeback) of it.
    let mut tlb = Gather::new(&mm);
    let r = mprotect_vmas(&mut map, &mut tlb, start, end, prot);
    drop(tlb);
    #[cfg(feature = "mmcheck")]
    crate::mm::check::verify(&mm, &map, "mprotect");
    drop(map);
    r
}

/// Where the change of [addr, end) starts (Linux do_mprotect_pkey): the
/// first VMA meeting the range must hold `addr`, or, with
/// PROT_GROWSDOWN, be a stack VMA, the change starting at its start
fn mprotect_start(
    mm: &crate::mm::VmaMap,
    addr: u64,
    end: u64,
    grows: MprotectGrow,
) -> Result<u64, KernelError> {
    let vma = mm
        .next_vma(addr)
        .filter(|v| v.start() < end)
        .ok_or(KernelError::OutOfMemory)?;
    let vs = vma.start();
    if grows == MprotectGrow::Down {
        if !vma.is_growsdown() {
            return Err(KernelError::InvalidArgument);
        }
        return Ok(vs);
    }
    if vs > addr {
        return Err(KernelError::OutOfMemory);
    }
    if grows == MprotectGrow::Up {
        return Err(KernelError::InvalidArgument);
    }
    Ok(addr)
}

/// End of the mapped run from `start` (inside a VMA) toward `end`: the
/// first hole, or `end`. What mprotect may change, so the 2MB pages
/// split ahead of it lie in VMAs (never past TASK_SIZE).
fn mapped_end(mm: &crate::mm::VmaMap, start: u64, end: u64) -> u64 {
    let mut cur = mm.cursor(start);
    let mut at = start;
    while let Some(v) = cur.get() {
        let (vs, ve) = v.range();
        if at >= end || vs > at {
            break;
        }
        at = ve;
        cur.move_next();
    }
    at.min(end)
}

/// The VMA may take protection `prot` (Linux: VM_MAYWRITE / VM_MAYEXEC
/// of its file, decided at mmap; no write to a SHM_RDONLY attachment):
/// EACCES otherwise
fn prot_allowed(vma: &Vma, prot: Prot) -> Result<(), KernelError> {
    if let Some(f) = vma.file() {
        file_prot_ok(f, prot - vma.prot(), vma.is_shared())?;
    }
    let flags = vma.flags();
    if prot.contains(Prot::EXEC) && flags.contains(VmFlags::NOMAYEXEC) {
        return Err(KernelError::PermissionDenied);
    }
    if prot.contains(Prot::WRITE) && vma.shm().is_some_and(|a| a.rdonly()) {
        return Err(KernelError::PermissionDenied);
    }
    if prot.contains(Prot::WRITE) && flags.contains(VmFlags::NOMAYWRITE) {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// Give the VMAs of [start, end) protection `prot`, in turn from
/// `start`, and their mapped PTEs with them (`change_protection` on
/// exactly each updated VMA), then merge. A hole (ENOMEM), a VMA
/// refusing `prot` (EACCES) or a failed split (ENOMEM) stops there:
/// VMAs already done are complete, the rest untouched.
fn mprotect_vmas(
    mm: &mut crate::mm::VmaMap,
    tlb: &mut Gather<'_>,
    start: u64,
    end: u64,
    prot: Prot,
) -> Result<(), KernelError> {
    let mut modified: Vec<u64> = Vec::new();
    let mut addr = start;
    let mut r = Ok(());
    while addr < end {
        let Some(vma_start) = mm.find_vma(addr).map(Vma::start) else {
            r = Err(KernelError::OutOfMemory);
            break;
        };
        match mprotect_fixup(mm, tlb, vma_start, addr, end, prot) {
            Ok((s, e)) => {
                modified.push(s);
                addr = e;
            }
            Err(e) => {
                r = Err(e);
                break;
            }
        }
    }
    // Merging keeps each page's protection: VMAs and PTEs still agree
    for &s in modified.iter().rev() {
        mm.merge_adjacent(s);
    }
    r
}

/// The part of the VMA starting at `vma_start` from `addr` (inside it) to
/// `end` takes `prot`: split off, its protection updated via `VmaMap::set_prot`
/// (immediately visible to rmap through `Vma.core`), and its PTEs rewritten.
/// Returns its `(start, end)`.
fn mprotect_fixup(
    mm: &mut crate::mm::VmaMap,
    tlb: &mut Gather<'_>,
    mut vma_start: u64,
    addr: u64,
    end: u64,
    prot: Prot,
) -> Result<(u64, u64), KernelError> {
    let vma = mm
        .find_vma_exact(vma_start)
        .ok_or(KernelError::OutOfMemory)?;
    prot_allowed(vma, prot)?;
    if addr > vma_start {
        vma_start = mm.split_checked(vma_start, addr)?;
    }
    if mm.find_vma_exact(vma_start).is_some_and(|v| end < v.end()) {
        mm.split_checked(vma_start, end)?;
    }
    mm.set_prot(vma_start, prot);
    let vma = mm
        .find_vma_exact(vma_start)
        .ok_or(KernelError::OutOfMemory)?;
    let up = match (vma.is_shared(), vma.wants_writenotify()) {
        (true, false) => WriteUpgrade::Shared,
        (true, true) => WriteUpgrade::Dirty,
        (false, _) => WriteUpgrade::Private,
    };
    let (s, e) = vma.range();
    let t = PgTables::new(tlb.mm(), mm);
    change_protection(tlb, t, s, e, prot, up);
    Ok((s, e))
}
