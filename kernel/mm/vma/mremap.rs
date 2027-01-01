//! `mremap` syscall and page-table entry moves (Linux `mm/mremap.c`)
//!
//! A move never loses a page: what it needs is allocated first
//! (`move_prep`: the old range's 2MB pages split, the new range's page
//! tables allocated) before any entry or VMA changes, so running out of
//! memory fails the mremap with ENOMEM and leaves the old mapping as it
//! was. `move_ptes` then cannot fail: each entry (a page or a swap
//! entry) is taken from its old address and stored at the new one with
//! its frame reference, under both tables' PTE locks, and the old
//! range's TLB flushed. All under the mm lock.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::huge_page::split_huge_pmd;
use super::mlock::{memlock_ok, populate_range};
use super::syscall::munmap_locked;
use super::uapi::{MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE};
use super::{VmFlags, Vma};
use crate::FRAME_ALLOCATOR;
use crate::arch::paging;
use crate::mm::pgtable::pagewalk::{PteRange, PteWalk, walk_pte_range};
use crate::mm::pgtable::{PgTables, Pmd, PteTable};
use crate::mm::{Mm, PAGE_SIZE, offset_in_page, page_align, pgtable::tlb};
use crate::util::error::{KernelError, KernelResult};

/// The 4KB entry for `addr` holds something (a page or a swap entry)
fn mapped(t: PgTables<'_>, addr: u64) -> bool {
    t.pte(addr).is_some_and(|p| p.get() != 0)
}

/// Allocate what moving [old, old + len) of `mm` (tables `t`, borrowing
/// its mmap_lock) to `new` needs (Linux move_page_tables allocates each
/// table before moving into it): the old range's 2MB pages are split,
/// and each new address whose old one maps something gets its page
/// table through `alloc` (normally `PgTables::pte_alloc`), false if out
/// of memory. Nothing moves: an error (ENOMEM) leaves both ranges as
/// they were.
fn move_prep(
    mm: &Mm,
    t: PgTables<'_>,
    old: u64,
    new: u64,
    len: u64,
    alloc: &mut dyn FnMut(u64) -> bool,
) -> Result<(), KernelError> {
    struct Prep<'a> {
        mm: &'a Mm,
        delta: u64,
        alloc: &'a mut dyn FnMut(u64) -> bool,
    }
    impl PteWalk for Prep<'_> {
        type Err = KernelError;
        fn huge(&mut self, pmd: Pmd<'_>, _: u64, _: u64) -> Result<bool, KernelError> {
            split_huge_pmd(self.mm, pmd)?;
            Ok(false)
        }
        /// Entries are read without the old table's PTE lock, so the
        /// allocation may reclaim: with the mmap_lock held for writing
        /// no entry goes from empty to set meanwhile (reclaim only turns
        /// a present one into a swap entry); nothing is written there
        const LOCKED: bool = false;

        fn pte(&mut self, e: &AtomicU64, addr: u64) -> Result<(), KernelError> {
            if e.load(Ordering::Acquire) != 0 && !(self.alloc)(addr.wrapping_add(self.delta)) {
                return Err(KernelError::OutOfMemory);
            }
            Ok(())
        }
    }
    assert_eq!(mm.pgd(), t.pgd(), "tables of another mm");
    let delta = new.wrapping_sub(old);
    walk_pte_range(t, old, old + len, &mut Prep { mm, delta, alloc })
}

/// Move the entries of [old, old + len) to `new` after `move_prep`
/// (same mm lock hold): the new range is unmapped, its tables exist,
/// the old range has no 2MB page. Each entry moves under both tables'
/// PTE locks (Linux move_ptes: old, then new nested; only mremap, under
/// the mmap_lock held for writing, nests two PTE locks of one mm). The
/// old range's TLB is flushed.
fn move_ptes(mm: &Mm, t: PgTables<'_>, old: u64, new: u64, len: u64) {
    assert_eq!(mm.pgd(), t.pgd(), "tables of another mm");
    let mut m = Move {
        t,
        delta: new.wrapping_sub(old),
    };
    let _ = walk_pte_range(t, old, old + len, &mut m);
    tlb::flush_tlb_mm_range(mm, old, old + len, crate::mm::PAGE_SHIFT, false);
}

/// `move_ptes`'s walk
struct Move<'a> {
    t: PgTables<'a>,
    delta: u64,
}

impl PteWalk for Move<'_> {
    type Err = core::convert::Infallible;

    /// The old table is locked by the walk; the destination entries of
    /// one old table lie in at most two new tables, each locked while
    /// its entries move (not again if it is the old table itself)
    fn ptes(&mut self, r: &PteRange<'_>) -> Result<(), Self::Err> {
        let mut held: Option<PteTable<'_>> = None;
        for (a, src) in r.iter() {
            if src.load(Ordering::Acquire) == 0 {
                continue;
            }
            // Allocated by `move_prep`: nothing frees tables meanwhile
            let to = a.wrapping_add(self.delta);
            let Some(dp) = self.t.pte(to) else {
                continue;
            };
            let dst = if dp.table() == r.table() {
                drop(held.take());
                r.entry(to)
            } else {
                if held.as_ref().is_none_or(|h| h.table() != dp.table()) {
                    drop(held.take());
                    held = Some(dp.lock());
                }
                let Some(h) = held.as_ref() else {
                    continue;
                };
                h.entry(to)
            };
            debug_assert_eq!(dst.load(Ordering::Acquire), 0);
            dst.store(src.swap(0, Ordering::AcqRel), Ordering::Release);
        }
        Ok(())
    }
}

/// mremap syscall: resize or move an existing mapping (realloc() uses it
/// for large allocations). `old_addr` must be page-aligned; `new_addr`
/// is read only with MREMAP_FIXED. Returns the mapping's address, which
/// may be new. An `old_len` of 0 leaves the old mapping alone and maps
/// the same object again from `old_addr` on; only a shared mapping can be
/// duplicated so (Linux check_prep_vma). MREMAP_FIXED with equal lengths
/// moves every mapping in the range (`remap_move`).
pub fn sys_mremap(
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    flags: u32,
    new_addr: u64,
) -> KernelResult<u64> {
    let p = validate_mremap_args(old_addr, old_len, new_len, flags, new_addr)?;
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::BadAddress)?;

    // Declared before `mm_guard` so unmapped VMAs drop after unlocking.
    let mut gone: Vec<Arc<Vma>> = Vec::new();
    let mut mm_guard = mm.mmap_write_killable()?;

    if p.fixed && p.old_len == p.new_len {
        let from = (old_addr, p.old_len);
        remap_move(&mm, &mut mm_guard, from, new_addr, p.dontunmap, &mut gone)?;
        #[cfg(feature = "mmcheck")]
        crate::mm::check::verify(&mm, &mm_guard, "mremap move");
        return Ok(new_addr);
    }

    let vma = mm_guard.find_vma(old_addr).ok_or(KernelError::BadAddress)?;
    if p.old_len == 0 && !vma.is_shared() {
        return Err(KernelError::InvalidArgument);
    }
    let (vma_start, vma_end) = vma.range();
    let kept = old_addr + p.old_len.min(p.new_len);
    if vma_end < kept {
        return Err(KernelError::BadAddress);
    }
    let dontexpand = vma.flags().contains(VmFlags::DONTEXPAND);
    if dontexpand && p.dontunmap {
        return Err(KernelError::InvalidArgument);
    }
    if dontexpand && p.new_len > p.old_len {
        return Err(KernelError::BadAddress);
    }

    let moves = p.fixed || p.dontunmap;
    let mut old_len = p.old_len;
    if p.new_len < old_len {
        if !mm_guard.may_unmap(old_addr + p.new_len, old_addr + old_len) {
            return Err(KernelError::OutOfMemory);
        }
        gone = munmap_locked(&mut mm_guard, &mm, old_addr + p.new_len, old_addr + old_len)?;
        old_len = p.new_len;
        if !moves {
            #[cfg(feature = "mmcheck")]
            crate::mm::check::verify(&mm, &mm_guard, "mremap shrink");
            drop(mm_guard);
            drop(gone);
            return Ok(old_addr);
        }
    }

    let populate = mremap_check_limits(&mm_guard, vma_start, old_len, p.new_len, p.dontunmap)?;
    if p.new_len > old_len {
        let new_end = old_addr.checked_add(p.new_len);
        if !moves
            && vma_end == old_addr + old_len
            && let Some(new_end) = new_end.filter(|&e| e <= crate::mm::TASK_SIZE)
            && mm_guard.try_expand_vma(vma_start, new_end)
        {
            #[cfg(feature = "mmcheck")]
            crate::mm::check::verify(&mm, &mm_guard, "mremap expand");
            drop(mm_guard);
            if populate {
                populate_grown(old_addr, old_len, p.new_len);
            }
            return Ok(old_addr);
        }
        if !p.may_move {
            return Err(KernelError::OutOfMemory);
        }
    } else if !moves {
        return Ok(old_addr);
    }

    let target = mremap_move_range(
        &mm,
        &mut mm_guard,
        (old_addr, old_len),
        (new_addr, p.new_len),
        p.fixed,
        p.dontunmap,
        &mut gone,
    )?;
    #[cfg(feature = "mmcheck")]
    crate::mm::check::verify(&mm, &mm_guard, "mremap move");
    drop(mm_guard);
    drop(gone);
    if populate {
        populate_grown(target, old_len, p.new_len);
    }
    Ok(target)
}

/// Move what is mapped in the range `from` (address, length) to the same
/// place in the range at `new` (Linux remap_move): each VMA, or its part
/// in the range, by itself. A gap between two stays one, and what is
/// mapped there at the new address is left alone. EFAULT if the range
/// starts in a gap. An error leaves the VMAs before it moved.
fn remap_move(
    mm: &Mm,
    map: &mut crate::mm::VmaMap,
    (old, len): (u64, u64),
    new: u64,
    dontunmap: bool,
    gone: &mut Vec<Arc<Vma>>,
) -> KernelResult<()> {
    if map.find_vma(old).is_none() {
        return Err(KernelError::BadAddress);
    }
    let end = old + len;
    let mut at = old;
    while let Some(vma) = map.next_vma(at).filter(|v| v.start() < end) {
        let (start, vma_end) = vma.range();
        if dontunmap && vma.flags().contains(VmFlags::DONTEXPAND) {
            return Err(KernelError::InvalidArgument);
        }
        let from = start.max(at);
        let part = vma_end.min(end) - from;
        mremap_check_limits(map, start, part, part, dontunmap)?;
        let to = (new + (from - old), part);
        mremap_move_range(mm, map, (from, part), to, true, dontunmap, gone)?;
        at = from + part;
    }
    Ok(())
}

struct MremapParams {
    old_len: u64,
    new_len: u64,
    may_move: bool,
    fixed: bool,
    dontunmap: bool,
}

fn validate_mremap_args(
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    flags: u32,
    new_addr: u64,
) -> KernelResult<MremapParams> {
    let may_move = flags & MREMAP_MAYMOVE != 0;
    let fixed = flags & MREMAP_FIXED != 0;
    let dontunmap = flags & MREMAP_DONTUNMAP != 0;
    let valid_flags = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;

    if flags & !valid_flags != 0 || ((fixed || dontunmap) && !may_move) {
        return Err(KernelError::InvalidArgument);
    }
    if offset_in_page(old_addr) != 0
        || new_len == 0
        || new_len > crate::mm::TASK_SIZE
        || old_len > crate::mm::TASK_SIZE
    {
        return Err(KernelError::InvalidArgument);
    }
    let old_len = page_align(old_len);
    let new_len = page_align(new_len);
    if old_addr.checked_add(old_len).is_none() {
        return Err(KernelError::InvalidArgument);
    }
    if fixed {
        if offset_in_page(new_addr) != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let new_end = new_addr
            .checked_add(new_len)
            .ok_or(KernelError::InvalidArgument)?;
        if (new_end > old_addr && new_addr < old_addr + old_len) || new_end > crate::mm::TASK_SIZE {
            return Err(KernelError::InvalidArgument);
        }
        crate::mm::check_fixed(new_addr, new_len)?;
    }
    if dontunmap && old_len != new_len {
        return Err(KernelError::InvalidArgument);
    }
    Ok(MremapParams {
        old_len,
        new_len,
        may_move,
        fixed,
        dontunmap,
    })
}

/// Check `RLIMIT_AS` and `RLIMIT_MEMLOCK` for `sys_mremap`, returning whether
/// grown pages must be populated after releasing `mmap_lock`.
fn mremap_check_limits(
    mm_guard: &crate::mm::VmaMap,
    vma_start: u64,
    old_len: u64,
    new_len: u64,
    dontunmap: bool,
) -> KernelResult<bool> {
    let charge = if dontunmap {
        new_len
    } else {
        new_len.saturating_sub(old_len)
    };
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_AS);
    let total = (mm_guard.total_vm() * PAGE_SIZE).saturating_add(charge);
    if charge > 0 && limit != crate::task::rlimit::RLIM_INFINITY && total > limit {
        return Err(KernelError::OutOfMemory);
    }
    let flags = mm_guard
        .find_vma_exact(vma_start)
        .map_or(VmFlags::empty(), Vma::flags);
    let locked = flags.contains(VmFlags::LOCKED);
    let populate = locked && !flags.contains(VmFlags::LOCKONFAULT);
    if locked && new_len > old_len && !memlock_ok(mm_guard, new_len - old_len) {
        return Err(KernelError::WouldBlock);
    }
    Ok(populate)
}

fn mremap_move_range(
    mm: &Mm,
    mm_guard: &mut crate::mm::VmaMap,
    from: (u64, u64),
    (new_addr, new_len): (u64, u64),
    fixed: bool,
    dontunmap: bool,
    gone: &mut Vec<Arc<Vma>>,
) -> KernelResult<u64> {
    if mm_guard.map_count() + 3 >= crate::mm::MAX_MAP_COUNT.load(Ordering::Relaxed) {
        return Err(KernelError::OutOfMemory);
    }
    let target = if fixed {
        gone.extend(munmap_locked(mm_guard, mm, new_addr, new_addr + new_len)?);
        new_addr
    } else {
        mm_guard
            .find_free_region(new_len)
            .ok_or(KernelError::OutOfMemory)?
    };
    if from.1 == 0 {
        dup_mapping(mm_guard, from.0, (target, new_len))?;
    } else {
        move_mapping(mm_guard, mm, from, (target, new_len), dontunmap, gone)?;
    }
    Ok(target)
}

/// A locked mapping that mremap grew at `addr` from `old_len` to
/// `new_len` has its added part faulted in, mm lock dropped (Linux
/// mremap: mm_populate of the new range; a failure is not reported)
fn populate_grown(addr: u64, old_len: u64, new_len: u64) {
    if new_len > old_len {
        let _ = populate_range(addr + old_len, new_len - old_len, true);
    }
}

/// The VMA starting at `old_addr` after mremap moved it: kept (now
/// empty) with MREMAP_DONTUNMAP, else removed into `gone`
fn move_vma_out(
    mm: &mut crate::mm::VmaMap,
    old_addr: u64,
    dontunmap: bool,
    gone: &mut Vec<Arc<Vma>>,
) {
    if dontunmap {
        // Kept with its backing (Linux): anonymous memory refaults zero
        // pages, a file or shared object its own pages; no longer locked
        // (dontunmap_complete)
        let Some(vma) = mm.find_vma_exact(old_addr) else {
            return;
        };
        let locked = vma.is_locked();
        let pages = vma.size() / PAGE_SIZE;
        let flags = vma.flags() - VmFlags::LOCKED_MASK;
        mm.set_flags(old_addr, flags);
        if locked {
            mm.sub_locked_vm(pages);
        }
    } else {
        gone.extend(mm.remove_vma(old_addr));
    }
}

/// All of a move that can fail: the old range `from` split into a VMA
/// of its own, its copy for `to` allocated with its places on its
/// chains (Linux move_vma: copy_vma), and then the file's own say on
/// the move (Linux vm_ops->mremap: AIO's ring takes its new address as
/// the context id), which nothing that fails may follow. The copy, for
/// `insert_commit`.
fn move_vma_prep(
    mm: &mut crate::mm::VmaMap,
    owner: &Mm,
    (old_addr, old_len): (u64, u64),
    (new_addr, new_len): (u64, u64),
) -> KernelResult<crate::mm::NewVma> {
    mm.split_at_checked(old_addr)?;
    mm.split_at_checked(old_addr + old_len)?;
    let old = mm.find_vma_exact(old_addr).ok_or(KernelError::BadAddress)?;
    let file = old.file().cloned();
    let new_vma =
        mm.insert_prepare(old.clone_for_move(old_addr, new_addr, new_addr + new_len)?)?;
    if let Some(f) = file {
        f.f_op.mremap(&f, owner, new_addr, new_len)?;
    }
    Ok(new_vma)
}

/// Map the object that the shared VMA at `old_addr` maps there once more,
/// at the free range `to` (address, length; Linux move_vma with an
/// `old_len` of 0: a copy of the VMA, and no entry to move). Pages come in
/// by faults. EFAULT if MREMAP_FIXED has just unmapped the old VMA.
fn dup_mapping(
    mm: &mut crate::mm::VmaMap,
    old_addr: u64,
    (new_addr, new_len): (u64, u64),
) -> KernelResult<()> {
    let old = mm.find_vma(old_addr).ok_or(KernelError::BadAddress)?;
    let copy = old.clone_for_move(old_addr, new_addr, new_addr + new_len)?;
    let copy = mm.insert_prepare(copy)?;
    if copy.is_locked() {
        mm.add_locked_vm(new_len / PAGE_SIZE);
    }
    mm.insert_commit(copy);
    mm.add_total_vm(new_len / PAGE_SIZE);
    mm.merge_adjacent(new_addr);
    Ok(())
}

/// Move the old range `from` (address, length) to `to` (address, new
/// length; Linux move_vma), mm lock held, the old range checked to lie
/// in one VMA and the new one unmapped. What the move needs is
/// allocated first (`move_prep`, `move_vma_prep`): ENOMEM, or
/// the file's refusal, leaves the old mapping as it was. Then, under
/// the same mm lock hold, the copy goes in at the new address, the
/// entries are moved into it (each page once, with its reference), and
/// the old VMA is retired (kept empty with MREMAP_DONTUNMAP).
fn move_mapping(
    mm: &mut crate::mm::VmaMap,
    owner: &Mm,
    from: (u64, u64),
    to: (u64, u64),
    dontunmap: bool,
    gone: &mut Vec<Arc<Vma>>,
) -> Result<(), KernelError> {
    let ((old_addr, old_len), (new_addr, new_len)) = (from, to);
    let t = PgTables::new(owner, mm);
    let mut alloc = |va| t.pte_alloc(owner, va).is_ok();
    move_prep(owner, t, old_addr, new_addr, old_len, &mut alloc)?;
    let below = mm.find_vma(old_addr).map_or(old_addr, |v| v.start());
    let new_vma = match move_vma_prep(mm, owner, from, to) {
        Ok(v) => v,
        Err(e) => {
            // Whole again where the old range was split off
            mm.merge_adjacent(old_addr);
            mm.merge_adjacent(below);
            return Err(e);
        }
    };
    // The signal return page moved (Linux special_mapping_mremap ->
    // vdso_mremap)
    if new_vma.flags().contains(VmFlags::SIGPAGE) {
        owner.set_sigpage(new_addr);
    }
    // The lock moves with the mapping (Linux: locked_vm charged to the
    // new VMA)
    if new_vma.is_locked() {
        mm.add_locked_vm(new_len / PAGE_SIZE);
    }
    let inode = new_vma.inode();
    let anon_vma = new_vma.anon_vma().cloned();
    // The copy is linked first and the old VMA retired only after the
    // entries moved, with rmap locks held across the move (Linux
    // move_vma: copy_vma, move_page_tables under take_rmap_locks, then
    // the old range unmapped): a truncate or reclaim walking rmap always
    // finds the entries, at the old address or the new
    mm.insert_commit(new_vma);
    mm.add_total_vm(new_len / PAGE_SIZE);
    {
        let _rmap = inode.as_ref().map(|i| i.i_mapping().i_mmap.lock_write());
        let _anon_rmap = anon_vma.as_ref().map(|av| av.lock_write());
        let t = PgTables::new(owner, mm);
        move_ptes(owner, t, old_addr, new_addr, old_len);
    }
    move_vma_out(mm, old_addr, dontunmap, gone);
    mm.merge_adjacent(new_addr);
    if !dontunmap {
        // The old range's tables, now empty (Linux move_vma unmaps it)
        let mut tlb = crate::mm::pgtable::gather::Gather::new(owner);
        super::memory::free_pgtables(mm, &mut tlb, old_addr, old_addr + old_len);
    }
    Ok(())
}

/// Boot self-test (kselftest) of the allocation-first move, on a
/// scratch address space never loaded on a CPU: moving four pages fails
/// with ENOMEM when the Nth page-table allocation fails (each N), and
/// every old entry, frame reference and byte is then as it was; with
/// memory, the entries move whole.
pub fn selftest() -> crate::selftest::TestResult {
    let root = FRAME_ALLOCATOR
        .alloc_zeroed_frame()
        .ok_or(("mremap_selftest_alloc", 0))?
        .into_raw_u64();
    // Owns `root`: dropping it frees the tables and pages left
    let mm = crate::mm::mm_alloc(root).map_err(|_| ("mremap_selftest_mm", 0))?;
    let r = {
        let map = mm.mmap_write();
        selftest_in(&mm, PgTables::new(&mm, &map))
    };
    drop(mm);
    r
}

/// `selftest` on the tables `t` of `mm`
fn selftest_in(mm: &Mm, t: PgTables<'_>) -> crate::selftest::TestResult {
    const OLD: u64 = 0x4000_0000;
    // Another top-level entry: three table levels to allocate
    const NEW: u64 = 0x80_0000_1000;
    const N: u64 = 4;
    let mut ptes = [0u64; N as usize];
    for (i, pte) in ptes.iter_mut().enumerate() {
        let mut frame = FRAME_ALLOCATOR
            .alloc_frame()
            .ok_or(("mremap_selftest_alloc", 0))?;
        let va = OLD + i as u64 * PAGE_SIZE;
        let p = t
            .pte_alloc(mm, va)
            .map_err(|_| ("mremap_selftest_alloc", 0))?;
        frame.as_bytes_mut()[..8].copy_from_slice(&(0xa5a5_0000 + i as u64).to_ne_bytes());
        let phys = frame.into_raw_u64();
        *pte = paging::mk_pte(phys, super::Prot::READ | super::Prot::WRITE);
        p.lock().store(va, *pte);
        super::rmap::page_add_file_rmap(phys);
    }
    let len = N * PAGE_SIZE;
    for fail in 0..N {
        let mut n = 0;
        let mut alloc = |va| {
            n += 1;
            n <= fail && t.pte_alloc(mm, va).is_ok()
        };
        if move_prep(mm, t, OLD, NEW, len, &mut alloc).is_ok() || !holds(t, OLD, NEW, &ptes) {
            return Err(("mremap_enomem_intact", fail));
        }
    }
    let mut alloc = |va| t.pte_alloc(mm, va).is_ok();
    if move_prep(mm, t, OLD, NEW, len, &mut alloc).is_err() {
        return Err(("mremap_prep", 0));
    }
    move_ptes(mm, t, OLD, NEW, len);
    if !holds(t, NEW, OLD, &ptes) {
        return Err(("mremap_moved", 0));
    }
    Ok(())
}

/// The selftest's pages are mapped at `at` (entries `ptes`, one frame
/// reference each, data intact) and nothing at `empty`
fn holds(t: PgTables<'_>, at: u64, empty: u64, ptes: &[u64]) -> bool {
    use crate::arch::phys_to_virt;
    ptes.iter().enumerate().all(|(i, &pte)| {
        let off = i as u64 * PAGE_SIZE;
        let frame = paging::pte_addr(pte);
        // SAFETY: the selftest's own frame, reached through the direct map
        let data = unsafe { *(phys_to_virt(frame) as *const u64) };
        t.pte(at + off).is_some_and(|p| p.get() == pte)
            && !mapped(t, empty + off)
            && FRAME_ALLOCATOR.refcount(frame) == 1
            && data == 0xa5a5_0000 + i as u64
    })
}
