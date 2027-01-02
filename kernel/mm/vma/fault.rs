//! User page faults (Linux mm/memory.c handle_mm_fault)
//!
//! The arch trap handlers decode a fault (address, access, user or
//! kernel mode) and call [`handle_mm_fault`]; its error says what the
//! access earns (Linux VM_FAULT_SIGSEGV / VM_FAULT_SIGBUS /
//! VM_FAULT_OOM). Page tables are reached through the fault's mmap_lock
//! guard (`pgtable::PgTables`), entries built by the `arch::paging` PTE
//! helpers (`mk_pte`, `pte_mkwrite`, ...).
//!
//! The fault holds the mmap_lock for reading from the VMA lookup to the
//! PTE update, I/O included (doc/LOCKING.md, Address Spaces): a PTE is
//! installed under its table's PTE lock with a compare and swap against
//! the value the fault saw, so a racing fault on the same page wins once
//! and the loser drops its page (Linux pte_same under the page table
//! lock).

use crate::util::string::until_nul;
use alloc::sync::Arc;

use super::anon_vma::AnonVma;
use super::huge_page::{HUGE_PAGE_SIZE, split_huge_pmd};
use super::{Prot, VmFlags};
use crate::FRAME_ALLOCATOR;
use crate::arch::{PageFlags, paging, phys_to_virt};
use crate::fs::{File, FileRef};
use crate::mm::alloc::page_alloc::Gfp;
use crate::mm::pgtable::tlb::{fix_spurious_fault, flush_tlb_page};
use crate::mm::pgtable::{NoEntry, PgTables, Pte, PteTable};
use crate::mm::{Mm, PAGE_SIZE, SwapEntry, VmaMap, page_align_down};
use crate::util::error::KernelError;

/// The access that faulted
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Read,
    Write,
    Exec,
}

/// Why a fault was not resolved
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VmFault {
    /// No mapping, or the mapping forbids the access (SIGSEGV)
    Segv,
    /// The mapping has no page there (SIGBUS)
    Bus,
    /// No memory for the page or a page table
    Oom,
    /// Changed under the fault: return and let the access retry (never
    /// returned by `handle_mm_fault`)
    Retry,
}

/// What a fault needs of its VMA, copied out under the mm lock
#[derive(Default)]
struct Area {
    core: super::VmaCore,
    shared: bool,
    anon: bool,
    thp: bool,
    file: Option<FileRef>,
    anon_vma: Option<Arc<AnonVma>>,
    /// Root ancestor AnonVma for shared (COW) swap-in (Linux `anon_vma->root`)
    anon_vma_root: Option<Arc<AnonVma>>,
    /// The driver's pages were inserted at mmap (VM_MIXEDMAP)
    mixed: bool,
}

impl core::ops::Deref for Area {
    type Target = super::VmaCore;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl Area {
    /// Byte offset of the page at `addr` in the mapped object
    fn pgoff(&self, addr: u64) -> u64 {
        self.core
            .offset
            .wrapping_add(page_align_down(addr) - self.core.start)
    }

    /// Private anonymous: its pages go on the rmap and LRU
    fn anon_private(&self) -> bool {
        self.anon && !self.shared
    }
}

/// The VMA allows `access` (Linux access_error / vma_is_accessible)
fn access_ok(prot: Prot, access: Access) -> bool {
    match access {
        Access::Read => !prot.is_empty(),
        Access::Write => prot.contains(Prot::WRITE),
        Access::Exec => prot.contains(Prot::EXEC),
    }
}

/// Find the VMA of `addr` and check the access, unless it is `forced`
/// (a read: `handle_mm_fault_forced`); `Retry` if a stack must first
/// grow down to it (needs the mmap_lock for writing)
fn find_area(map: &VmaMap, addr: u64, access: Access, forced: bool) -> Result<Area, VmFault> {
    let Some(vma) = map.find_vma(addr) else {
        map.find_expandable_vma(addr).ok_or(VmFault::Segv)?;
        return Err(VmFault::Retry);
    };
    let area = area_of(vma);
    if !forced && !access_ok(area.prot, access) {
        return Err(VmFault::Segv);
    }
    Ok(area)
}

/// What a fault needs of `vma`
fn area_of(vma: &super::Vma) -> Area {
    let c = vma.core();
    let shared = c.flags.contains(VmFlags::SHARED);
    let anon = c.flags.contains(VmFlags::ANONYMOUS);
    // No 2MB page in an inaccessible VMA: hk has no protnone 2MB
    // entry (`mprotect::split_huge`), so a fault that gets there (a
    // forced one) maps 4KB pages, which are protnone
    let thp = c.is_thp_eligible() && !c.prot.is_empty();
    Area {
        core: c,
        shared,
        anon,
        thp,
        file: vma.file().cloned(),
        anon_vma: vma.anon_vma().cloned(),
        anon_vma_root: vma.anon_vma_ancestors().first().or(vma.anon_vma()).cloned(),
        mixed: c.flags.contains(VmFlags::MIXEDMAP),
    }
}

/// Map the driver's pages of the new mapping `vma` of `mm` (its
/// [`DriverPages`], Linux `vm_insert_pages` from `f_op->mmap`), page
/// `i` of it at `vma.start + i` pages, until the driver has no more;
/// the mmap_lock held for writing (`map`). Read-only and copy-on-write
/// in a private mapping. ENOMEM if a page table cannot be allocated, or
/// in an address space the OOM reaper has been through.
pub fn insert_driver_pages(
    mm: &Mm,
    map: &VmaMap,
    vma: &super::Vma,
    pages: &dyn crate::fs::DriverPages,
) -> Result<(), KernelError> {
    let area = area_of(vma);
    let t = PgTables::new(mm, map);
    let mut addr = area.start;
    while addr < area.end {
        let idx = (addr - area.start) / PAGE_SIZE;
        let Some(page) = pages.page(idx) else {
            break;
        };
        let Ok(ptep) = leaf(mm, t, addr) else {
            FRAME_ALLOCATOR.decref(page);
            return Err(KernelError::OutOfMemory);
        };
        // Refused only in an address space the OOM reaper is taking
        // apart, whose tasks are dying
        do_fault(mm, ptep, ptep.get(), page, addr, &area, !area.shared)
            .map_err(|_| KernelError::OutOfMemory)?;
        addr += PAGE_SIZE;
    }
    Ok(())
}

/// A frame for user data: below the low watermark it wakes kswapd0 and
/// reclaims on the slowpath down to min (Linux GFP_HIGHUSER_MOVABLE)
#[track_caller]
fn alloc_user() -> Option<crate::mm::alloc::folio::OwnedFrame> {
    FRAME_ALLOCATOR.alloc_frame_gfp(Gfp::HIGHUSER_MOVABLE)
}

/// Allocate a user page and charge it to the current task's memory cgroup
/// (`memory.max` enforcement). Drops the frame and returns `None` on OOM.
#[track_caller]
pub(crate) fn alloc_user_charged(
    kind: crate::mm::memcontrol::ChargeKind,
) -> Option<crate::mm::alloc::folio::OwnedFrame> {
    let frame = alloc_user()?;
    if crate::mm::memcontrol::try_charge_current(frame.phys_u64(), 1, kind).is_err() {
        return None;
    }
    Some(frame)
}

/// Replace the present entry `old` for `addr` in the locked table `t`
/// by `new`, which maps another page (Linux ptep_clear_flush +
/// set_pte_at): the entry is cleared and its TLB entry flushed before
/// `new` is written, so no CPU caches both translations at once (arm64
/// break-before-make). False if the entry no longer holds `old`.
fn replace_pte(mm: &Mm, t: &PteTable<'_>, addr: u64, old: u64, new: u64) -> bool {
    if !t.set(addr, old, 0) {
        return false;
    }
    flush_tlb_page(mm, addr);
    t.store(addr, new);
    true
}

/// A new anonymous page at `addr` joins the rmap and LRU
fn add_anon(phys: u64, area: &Area, addr: u64) {
    if let Some(av) = &area.anon_vma {
        super::rmap::page_add_anon_rmap(phys, av, area.index_of(addr));
    } else {
        super::rmap::page_add_file_rmap(phys);
    }
    crate::mm::reclaim::lru::lru_add(phys);
}

/// Resolve a fault at `addr` of the address space `mm` (the current
/// task's, or one it is pinned to).
///
/// The mmap_lock is held for reading from the VMA lookup through the
/// PTE update, reads of a file page or swap slot included, so a fault
/// cannot race fork's copy, munmap or mprotect of the range (Linux:
/// mmap_lock for read + the page table lock).
pub fn handle_mm_fault(mm: &Mm, addr: u64, access: Access) -> Result<(), VmFault> {
    handle(mm, addr, access, false)
}

/// A read fault for a forced remote access (ptrace; Linux FOLL_FORCE,
/// which check_vma_flags lets through a VMA that does not allow the
/// access): the VMA's protection does not refuse it, which matters in
/// a PROT_NONE mapping only (any other allows a read). Nothing the
/// fault maps takes its permissions from the access: the page comes in
/// with the VMA's own protection (Linux vm_page_prot), in a PROT_NONE
/// mapping as a 4KB protnone entry that the remote access reads
/// through and the task itself still faults on. There is no forced
/// write fault: a forced write copies the page it finds
/// (`unshare_for_write`, which keeps the mapping's protection too).
/// The caller has checked that the access may be forced
/// (`remote::remote_vma`).
pub(super) fn handle_mm_fault_forced(mm: &Mm, addr: u64) -> Result<(), VmFault> {
    handle(mm, addr, Access::Read, true)
}

fn handle(mm: &Mm, addr: u64, access: Access, forced: bool) -> Result<(), VmFault> {
    let me = crate::task::current::current();
    let had_pf = me.has_flag(crate::task::pf::IN_PAGEFAULT);
    if !had_pf {
        me.set_flag(crate::task::pf::IN_PAGEFAULT);
    }
    let _pf_guard = crate::util::scope::ScopeGuard::new(|()| {
        if !had_pf {
            me.clear_flag(crate::task::pf::IN_PAGEFAULT);
        }
    });
    let mut major = false;
    match fault(mm, addr, access, forced, &mut major) {
        Err(VmFault::Retry) => Ok(()),
        r => {
            account_fault(r.is_ok(), major);
            r
        }
    }
}

/// Count a fault for /proc/vmstat and, if it was resolved, for the
/// current task: major if it had to read its page (Linux
/// mm_account_fault, VM_FAULT_MAJOR)
fn account_fault(ok: bool, major: bool) {
    use crate::mm::alloc::vmstat::{Event, count};
    count(Event::PgFault, 1);
    if major {
        count(Event::PgMajFault, 1);
    }
    if ok {
        let me = crate::task::current::current();
        let n = if major { &me.maj_flt } else { &me.min_flt };
        crate::sync::Sole::sole_add(n, 1);
    }
}

/// Grow the stack VMA below `addr` down to it (Linux expand_stack),
/// with the mmap_lock held for writing
fn grow_stack(mm: &Mm, addr: u64) -> Result<(), VmFault> {
    let mut map = mm.mmap_write();
    if map.find_vma(addr).is_some() {
        return Ok(()); // grown meanwhile
    }
    let start = map.find_expandable_vma(addr).ok_or(VmFault::Segv)?;
    map.expand_downwards(start, addr).map_err(|_| VmFault::Segv)
}

/// The fault's VMA, the mmap_lock held for reading (Linux
/// lock_mm_and_find_vma: a stack to grow takes it for writing first)
fn lock_area(
    mm: &Mm,
    addr: u64,
    access: Access,
    forced: bool,
) -> Result<(MmRead<'_>, Area), VmFault> {
    loop {
        let map = mm.mmap_read();
        match find_area(&map, addr, access, forced) {
            Ok(area) => return Ok((map, area)),
            Err(VmFault::Retry) => {
                drop(map);
                grow_stack(mm, addr)?;
            }
            Err(e) => return Err(e),
        }
    }
}

type MmRead<'a> = crate::sync::RwSemReadGuard<'a, VmaMap>;

/// `major` is set once the page has to be read in. A `forced` fault
/// skips the VMA's protection check.
fn fault(
    mm: &Mm,
    addr: u64,
    access: Access,
    forced: bool,
    major: &mut bool,
) -> Result<(), VmFault> {
    let (map, area) = lock_area(mm, addr, access, forced)?;
    let t = PgTables::new(mm, &map);
    if let Some(r) = huge_fault(mm, t, addr, &area, access) {
        return r;
    }
    let ptep = leaf(mm, t, addr)?;
    let pte = ptep.get();
    if paging::pte_protnone(pte) {
        // The page of a PROT_NONE mapping is there for a forced access
        if area.prot.is_empty() {
            return Ok(());
        }
        // Else only mprotect makes protnone entries, with the VMA
        // (which allows this access): restore it, read-only, and retry
        // (a write then goes through do_wp_page; write implies read)
        let prot = (area.prot - Prot::WRITE) | Prot::READ;
        // No CPU caches a translation that was not valid: no flush
        ptep.lock().set(addr, pte, paging::pte_modify(pte, prot));
        return Ok(());
    }
    if paging::pte_present(pte) {
        // The write first: it leaves the page young too, in one fault
        // (Linux handle_pte_fault)
        if access == Access::Write && !paging::pte_write(pte) {
            return do_wp_page(mm, ptep, pte, addr, &area);
        }
        if access == Access::Exec && !paging::pte_exec(pte) {
            return Err(VmFault::Segv);
        }
        if !paging::pte_young(pte) {
            // Access Flag fault (an arm64 CPU that does not set the flag
            // itself, AF cleared by LRU aging): restore the young bit. No
            // flush: a TLB may still hold the entry from before, but all
            // it gains is that bit
            let l = ptep.lock();
            let cur = l.get(addr);
            if paging::pte_present(cur) && !paging::pte_young(cur) {
                let _ = l.set(addr, cur, paging::pte_mkyoung(cur));
            }
            drop(l);
            return Ok(());
        }
        // Spurious: another CPU resolved it, or a stale TLB entry
        fix_spurious_fault(mm, addr);
        return Ok(());
    }
    // A swap slot, a file page or a new page: the reads may sleep, with
    // the mm lock held for reading (Linux holds it across the I/O; the
    // VMA cannot change meanwhile)
    if SwapEntry::is_swap_pte(pte) {
        return do_swap_page(mm, ptep, pte, addr, &area, access, major);
    }
    let fp = fault_page(addr, &area, access, major)?;
    do_fault(mm, ptep, pte, fp.phys, addr, &area, fp.wp)?;
    // Mapped under the page lock (Linux finish_fault): see filemap::fault
    drop(fp.guard);
    drop(map);
    Ok(())
}

/// The leaf entry for `addr`, allocating missing tables. Out of memory
/// is `VmFault::Oom` (Linux __handle_mm_fault: VM_FAULT_OOM from
/// pmd_alloc and pte_alloc): the table's frame came from the page
/// allocator, whose slowpath already ran direct reclaim under
/// PF_MEMALLOC (`pgdat::direct_reclaim`), so nothing reclaims here. A
/// huge page mapped there meanwhile is no failure: the access is
/// retried (Linux returns 0 for a pmd that is huge or changed). The
/// walk says which it met; the tables are not read again to guess,
/// since a huge page can be split or unmapped in between.
fn leaf<'a>(mm: &Mm, t: PgTables<'a>, addr: u64) -> Result<Pte<'a>, VmFault> {
    t.pte_alloc(mm, addr).map_err(|e| match e {
        NoEntry::NoMem => VmFault::Oom,
        NoEntry::Huge => VmFault::Retry,
        // No VMA is outside user space or the fault's own tables
        NoEntry::Range => VmFault::Segv,
    })
}

/// A fault in a 2MB region: None to continue at the 4KB level
fn huge_fault(
    mm: &Mm,
    t: PgTables<'_>,
    addr: u64,
    area: &Area,
    access: Access,
) -> Option<Result<(), VmFault>> {
    let pmdp = t.pmd(addr)?;
    let pmd = pmdp.get();
    if paging::pmd_huge(pmd) {
        if access == Access::Write && !paging::pte_write(pmd) {
            // Write-protected huge page: split, then fault on the 4KB
            // page; a racing fault may have split (or unmapped) it
            // first, which is no error
            return split_huge_pmd(mm, pmdp).err().map(|_| Err(VmFault::Oom));
        }
        if access == Access::Exec && !paging::pte_exec(pmd) {
            return Some(Err(VmFault::Segv));
        }
        if !paging::pte_young(pmd) {
            // Access Flag fault, as for a 4KB page; AF cleared by MADV_COLD
            pmdp.mkyoung(&crate::mm::pgtable::ptl::pt_lock(mm));
            return Some(Ok(()));
        }
        fix_spurious_fault(mm, addr);
        return Some(Ok(()));
    }
    if pmd == 0 && area.thp {
        return do_huge_anon(mm, t, addr, area).then_some(Ok(()));
    }
    None
}

/// Map a zeroed 2MB page for a THP-eligible area if it covers the whole
/// aligned 2MB around `addr` (Linux do_huge_pmd_anonymous_page); false
/// to fall back to a 4KB page
fn do_huge_anon(mm: &Mm, t: PgTables<'_>, addr: u64, area: &Area) -> bool {
    let base = addr & !(HUGE_PAGE_SIZE - 1);
    if base < area.start || base + HUGE_PAGE_SIZE > area.end {
        return false;
    }
    let Some(frame) = FRAME_ALLOCATOR.alloc_folio(
        crate::mm::alloc::frame_alloc::HUGE_ORDER,
        Gfp::TRANSHUGE_LIGHT,
    ) else {
        return false;
    };
    let phys = frame.phys_u64();
    if crate::mm::memcontrol::try_charge_current_no_oom(
        phys,
        HUGE_PAGE_SIZE / PAGE_SIZE,
        crate::mm::memcontrol::ChargeKind::Anon,
    )
    .is_err()
    {
        return false;
    }
    // The table its split will need, kept with it (Linux
    // pte_alloc_one + pgtable_trans_huge_deposit)
    let Some(pt) = FRAME_ALLOCATOR.alloc_frame() else {
        return false;
    };
    // SAFETY: a fresh 2MB frame, reached through the direct map
    unsafe { core::ptr::write_bytes(phys_to_virt(phys), 0, HUGE_PAGE_SIZE as usize) };
    if area.prot.contains(Prot::EXEC) {
        super::mprotect::sync_huge(phys);
    }
    let mut flags = PageFlags::READ | PageFlags::USER;
    if area.prot.contains(Prot::WRITE) {
        flags |= PageFlags::WRITE;
    }
    if area.prot.contains(Prot::EXEC) {
        flags |= PageFlags::EXECUTE;
    }
    // The upper tables first, outside the page_table_lock (Linux
    // __handle_mm_fault's pmd_alloc); fails if a racing fault installed
    // a table or a page first
    let pmd = t.pmd_alloc(mm, base).ok();
    let l = crate::mm::pgtable::ptl::pt_lock(mm);
    if mm.unstable() {
        // The OOM reaper has been through (Linux
        // __do_huge_pmd_anonymous_page: check_stable_address_space):
        // the small-page path reports it
        drop(l);
        return false;
    }
    let entry = crate::arch::paging::mk_pmd(phys, flags);
    let Some(pmd) = pmd.filter(|p| p.set_huge(&l, entry)) else {
        // Release `pt_lock` before dropping `pt` and `frame`.
        drop(l);
        return false;
    };
    super::huge_page::deposit(&pmd, &l, pt.into_raw_u64());
    let _ = frame.into_raw_u64();
    set_exclusive(phys);
    add_anon(phys, area, base);
    mm.add_rss((HUGE_PAGE_SIZE / PAGE_SIZE) as i64);
    true
}

/// Resolved page for a non-swap fault: physical frame with a PTE reference,
/// optional page-cache lock guard (held across PTE install), and whether it
/// must be mapped read-only (write-protect).
struct FaultPage {
    phys: u64,
    guard: Option<crate::mm::alloc::folio::PageGuard>,
    wp: bool,
}

/// The page to map at `addr` of a VMA with no page there yet, with a
/// reference for the new PTE: the page cache's for a file that maps its
/// cache (tmpfs files of shared anonymous memory and SysV shm included,
/// Linux shmem_fault), else a new page, zeroed for anonymous memory or
/// holding a private copy of the file data (Linux do_anonymous_page,
/// do_read_fault). The result also says whether the page comes locked
/// (a page-cache page: unlocked once mapped) and whether it must be
/// mapped read-only (a private mapping's page-cache page: a write
/// copies it, Linux do_read_fault). `major` as in `fault`.
fn fault_page(
    addr: u64,
    area: &Area,
    access: Access,
    major: &mut bool,
) -> Result<FaultPage, VmFault> {
    let exec = area.prot.contains(Prot::EXEC);
    // A driver's pages are inserted at mmap (`insert_driver_pages`):
    // nothing faults back in (Linux: no vm_ops->fault, SIGBUS)
    if area.mixed {
        return Err(VmFault::Bus);
    }
    if let (false, Some(f)) = (area.anon, &area.file)
        && let Some(r) = file_page(f, area.pgoff(addr), area, access, major)
    {
        return r;
    }
    let mut frame =
        alloc_user_charged(crate::mm::memcontrol::ChargeKind::Anon).ok_or(VmFault::Oom)?;
    frame.clear();
    let file = matches!((area.anon, &area.file), (false, Some(_)));
    if let (false, Some(f)) = (area.anon, &area.file) {
        // A short read (EOF, error) leaves the rest zero
        let _ = f.pread(frame.as_bytes_mut(), area.pgoff(addr));
    }
    let phys = frame.into_raw_u64();
    // Executable, even zeroed: the frame's old code may still sit in
    // the instruction caches (Linux __sync_icache_dcache)
    if file || exec {
        paging::sync_page(phys, exec);
    }
    Ok(FaultPage {
        phys,
        guard: None,
        wp: false,
    })
}

/// The page-cache page at byte offset `off` of `file`, for a mapping
/// of a filesystem that maps its cache (Linux filemap_fault): SIGBUS
/// past the end of the file. None: the fault copies the data. A shared
/// mapping maps the page itself, locked, with a reference for the PTE;
/// a write through a writable one that writes back dirties it (Linux
/// do_shared_fault), a read maps it read-only. A private one
/// maps it read-only on a read (do_read_fault: the cache page is shared
/// until written) and a copy on a write (do_cow_fault).
fn file_page(
    file: &File,
    off: u64,
    area: &Area,
    access: Access,
    major: &mut bool,
) -> Option<Result<FaultPage, VmFault>> {
    let inode = file.mapping_inode()?;
    if !inode.i_op().maps_cache() {
        return None;
    }
    let exec = area.prot.contains(Prot::EXEC);
    let locked = match crate::mm::cache::filemap::fault(&inode, off / PAGE_SIZE, major) {
        Ok(l) => l,
        Err(e) => return Some(Err(e)),
    };
    let page = locked.phys_u64();
    paging::sync_page(page, exec);
    if area.shared && area.prot.contains(Prot::WRITE) && inode.is_swapfile() {
        // An active swap file is written only by swap: a write through
        // a mapping made before swapon is SIGBUS (Linux
        // do_page_mkwrite), a read maps the page read-only
        if access == Access::Write {
            return Some(Err(VmFault::Bus));
        }
        let (phys, guard) = locked.into_raw_and_guard();
        return Some(Ok(FaultPage {
            phys,
            guard: Some(guard),
            wp: true,
        }));
    }
    if area.shared {
        // A mapping whose pages write back tracks dirtying (Linux
        // vma_wants_writenotify): a write dirties the page and maps it
        // writable (do_shared_fault), a read maps it read-only and clean
        // (do_read_fault), so its first write faults and dirties it
        // (do_wp_page). tmpfs and ramfs map as the VMA allows.
        let notify = area.prot.contains(Prot::WRITE) && inode.i_mapping().aops().can_dirty();
        if notify && access == Access::Write {
            crate::mm::cache::filemap::dirty_page(inode.i_mapping(), page);
        }
        let (phys, guard) = locked.into_raw_and_guard();
        return Some(Ok(FaultPage {
            phys,
            guard: Some(guard),
            wp: notify && access != Access::Write,
        }));
    }
    if access != Access::Write {
        let (phys, guard) = locked.into_raw_and_guard();
        return Some(Ok(FaultPage {
            phys,
            guard: Some(guard),
            wp: true,
        }));
    }
    // Release PG_locked before charging/allocating the COW page so memcg
    // reclaim/OOM never runs while holding a page-cache page lock.
    let folio = locked.unlock();
    let copy = alloc_user_charged(crate::mm::memcontrol::ChargeKind::Anon);
    if let Some(ref new) = copy {
        let _copy_lock = folio.lock();
        // SAFETY: the new frame is ours; the cache folio is locked and referenced
        unsafe { crate::mm::alloc::folio::copy_page(new.phys(), folio.phys()) };
        paging::sync_page(new.phys_u64(), exec);
    }
    drop(folio);
    Some(
        copy.map(|frame| FaultPage {
            phys: frame.into_raw_u64(),
            guard: None,
            wp: false,
        })
        .ok_or(VmFault::Oom),
    )
}

/// Map `page` (with its reference for the PTE) at `addr`, where the
/// entry held `old` (none); read-only with `wp` (a private mapping's
/// page-cache page: the first write copies it). SIGBUS in a private
/// mapping of an address space the OOM reaper has been through (Linux
/// check_stable_address_space in do_anonymous_page and finish_fault,
/// under the PTL): the entry may be empty because its page was taken.
fn do_fault(
    mm: &Mm,
    ptep: Pte<'_>,
    old: u64,
    page: u64,
    addr: u64,
    area: &Area,
    wp: bool,
) -> Result<(), VmFault> {
    let prot = if wp {
        area.prot - Prot::WRITE
    } else {
        area.prot
    };
    // Held across the rmap add (Linux do_anonymous_page / finish_fault
    // under the PTL): a reverse-map walk never sees the entry without
    // its page's rmap. No flush: the entry was not present, and no CPU
    // caches that
    let l = ptep.lock();
    if !area.shared && mm.unstable() {
        drop(l);
        FRAME_ALLOCATOR.decref(page);
        return Err(VmFault::Bus);
    }
    if !l.set(addr, old, paging::mk_pte(page, prot)) {
        drop(l);
        // A racing fault mapped the page first: this one never was
        FRAME_ALLOCATOR.decref(page);
        return Ok(());
    }
    if area.anon_private() {
        add_anon(page, area, addr);
    } else {
        super::rmap::page_add_file_rmap(page);
    }
    // A private mapping's own page: fresh, not the page cache's
    if !area.shared && !wp {
        set_exclusive(page);
    }
    drop(l);
    mm.add_rss(1);
    Ok(())
}

/// The private mapping that just mapped `phys` owns it alone (Linux
/// RMAP_EXCLUSIVE)
fn set_exclusive(phys: u64) {
    if let Some(pg) = crate::mm::alloc::sparse::phys_to_page(crate::mm::PhysAddr::new(phys)) {
        pg.set_anon_exclusive();
    }
}

/// Map the page of the swap PTE `pte` at `ptep` (Linux do_swap_page),
/// mm lock held for reading: the swap-cache page, or one read from the
/// slot into the cache (may sleep). The PTE takes the slot's place: a
/// write fault on a page no one else needs keeps it writable and drops
/// it from the swap cache (the slot is freed); otherwise it is mapped
/// read-only and copy-on-write, still in the cache (a clean copy of the
/// slot), and a later write fault decides.
fn do_swap_page(
    mm: &Mm,
    ptep: Pte<'_>,
    pte: u64,
    addr: u64,
    area: &Area,
    access: Access,
    major: &mut bool,
) -> Result<(), VmFault> {
    let e = SwapEntry::from_pte(pte);
    let locked = match crate::mm::reclaim::swap::swap_state::read_swap_page(e, major) {
        Err(VmFault::Retry) => return Ok(()),
        r => r?,
    };
    paging::sync_page(locked.phys_u64(), area.prot.contains(Prot::EXEC));
    map_swap_page(mm, ptep, pte, locked, addr, area, access)
}

/// The locked swap-cache folio `locked`, with a reference that becomes the
/// PTE's, replaces the swap PTE `pte` if the entry still holds it
fn map_swap_page(
    mm: &Mm,
    ptep: Pte<'_>,
    pte: u64,
    locked: crate::mm::alloc::folio::LockedFolio,
    addr: u64,
    area: &Area,
    access: Access,
) -> Result<(), VmFault> {
    // Declared before `t` so the PTE spinlock always drops before `PG_locked`
    // unlocks (matching lock order: page lock -> PTE lock).
    let _guard;
    let t = ptep.lock();
    if t.get(addr) != pte {
        drop(t);
        drop(locked);
        return Ok(());
    }
    let page;
    (page, _guard) = locked.into_raw_and_guard();
    crate::mm::reclaim::swap::swapfile::swap_free(SwapEntry::from_pte(pte));
    // The cache lets the page go on a write, or when swap runs short
    // (Linux should_try_to_free_swap: vm_swap_full), if no other swap
    // PTE needs the slot; exclusive: then no reference but ours.
    // A freshly-added page sitting in a per-CPU LRU batch holds a batch
    // reference: drain before giving up exclusivity (Linux wp_can_reuse_anon_folio).
    let write = access == Access::Write;
    let freed = (write || crate::mm::reclaim::swap::swapfile::swap_full())
        && crate::mm::reclaim::swap::swap_state::try_free_swap(page);
    if write && freed && FRAME_ALLOCATOR.refcount(page) > 1 {
        drain_for_reuse(page);
    }
    let exclusive = write && freed && FRAME_ALLOCATOR.refcount(page) == 1;
    // A PROT_NONE VMA (swapoff's unuse_pte skips the access check) gets
    // a protnone entry from mk_pte, not a readable one
    let mut entry = paging::mk_pte(page, area.prot);
    if !exclusive && !area.shared {
        entry = paging::pte_mkcow(entry);
    }
    let ok = t.set(addr, pte, entry);
    debug_assert!(ok, "swap PTE changed under its PTE lock");
    if exclusive {
        set_exclusive(page);
    }
    // Exclusive swap-in attaches to this VMA's leaf AnonVma; shared (COW)
    // swap-in attaches to the fork family's root AnonVma so all sharing
    // processes remain visible to `rmap_walk()` (Linux `__folio_set_anon`).
    let rmap_av = if exclusive {
        area.anon_vma.as_ref()
    } else {
        area.anon_vma_root.as_ref().or(area.anon_vma.as_ref())
    };
    if let Some(av) = rmap_av {
        super::rmap::page_add_anon_rmap(page, av, area.index_of(addr));
    } else {
        super::rmap::page_add_file_rmap(page);
    }
    mm.add_rss(1);
    mm.add_swap(-1);
    Ok(())
}

/// swapoff: fault in the swap PTE at `addr` of `vma` (Linux
/// unuse_pte), mm lock held for reading (`t` borrows it)
pub fn unuse_pte(mm: &Mm, t: PgTables<'_>, vma: &super::Vma, addr: u64) -> Result<(), VmFault> {
    let area = area_of(vma);
    let Some(ptep) = t.pte(addr) else {
        return Ok(());
    };
    let pte = ptep.get();
    if !SwapEntry::is_swap_pte(pte) {
        return Ok(());
    }
    // Not a fault: nobody counts it
    do_swap_page(mm, ptep, pte, addr, &area, Access::Read, &mut false)
}

/// A write to a present read-only page of a writable VMA (Linux
/// do_wp_page): a shared mapping, or a private page no one else maps,
/// is made writable in place; a private page still shared (fork's
/// copy-on-write) is copied first
fn do_wp_page(mm: &Mm, ptep: Pte<'_>, pte: u64, addr: u64, area: &Area) -> Result<(), VmFault> {
    // A shared file page written back (write-protected by mkclean) is
    // dirty again once writable (Linux wp_page_shared ->
    // fault_dirty_shared_page)
    // Under the page lock, like Linux wp_page_shared: writeback holds it
    // across mkclean and clearing the dirty bit, so it never sees the
    // PTE writable but the page still clean (a later write would be
    // lost). The PTE's page is referenced first (it may be unmapped
    // meanwhile; wp_reuse rechecks the entry).
    if area.shared
        && let Some(inode) = area.file.as_ref().and_then(|f| f.mapping_inode())
        && inode.i_op().maps_cache()
    {
        // An active swap file is written only by swap (Linux
        // do_page_mkwrite: SIGBUS), also after a read mapped it
        if inode.is_swapfile() {
            return Err(VmFault::Bus);
        }
        let phys = paging::pte_addr(pte);
        if !FRAME_ALLOCATOR.incref(phys) {
            return Ok(());
        }
        // SAFETY: `phys` is a live page-cache frame from a shared mapping PTE
        // and we just acquired one reference via `incref`.
        let folio =
            unsafe { crate::mm::alloc::folio::Folio::from_raw(crate::mm::PhysAddr::new(phys)) };
        let guard = folio.lock();
        let updated = matches!(wp_reuse(mm, ptep, pte, addr, area), Wp::Reused);
        if updated {
            crate::mm::cache::filemap::dirty_page(inode.i_mapping(), phys);
        }
        drop(guard);
        drop(folio);
        if updated {
            crate::mm::cache::writeback::balance_dirty_pages(&inode);
        }
        return Ok(());
    }
    match wp_reuse(mm, ptep, pte, addr, area) {
        Wp::Reused | Wp::Changed => Ok(()),
        Wp::Copy(old) => wp_page_copy(mm, ptep, pte, addr, area, &old),
    }
}

/// What a write fault on a write-protected page comes to
enum Wp {
    /// The entry is writable now
    Reused,
    /// The entry changed concurrently: the access is retried
    Changed,
    /// The page is shared copy-on-write: this one, referenced
    Copy(crate::mm::alloc::folio::Folio),
}

/// The entry for this mapping's own page, writable only if the mapping
/// is (a forced remote write into a read-only one: Linux maybe_mkwrite)
fn mkwrite_own(e: u64, area: &Area) -> u64 {
    let e = paging::pte_mkwrite(e);
    if area.prot.contains(Prot::WRITE) {
        e
    } else {
        paging::pte_wrprotect(e)
    }
}

/// Make the page of `pte` writable in place, under the PTE lock, if the
/// mapping is shared or the page its own (Linux do_wp_page up to
/// wp_page_copy)
fn wp_reuse(mm: &Mm, ptep: Pte<'_>, pte: u64, addr: u64, area: &Area) -> Wp {
    let t = ptep.lock();
    if t.get(addr) != pte {
        return Wp::Changed;
    }
    let old = paging::pte_addr(pte);
    if !area.shared && FRAME_ALLOCATOR.refcount(old) > 1 {
        reuse_swap_page(old);
        if FRAME_ALLOCATOR.refcount(old) > 1 {
            drain_for_reuse(old);
        }
    }
    // The mapping's own page, pinned or not, is reused in place (Linux
    // wp_can_reuse_anon_folio, PageAnonExclusive)
    let excl = !area.shared && crate::mm::alloc::page::reusable(crate::mm::PhysAddr::new(old));
    if !area.shared && !excl && FRAME_ALLOCATOR.refcount(old) > 1 {
        // Mapped here, so it has a reference to add to
        if !FRAME_ALLOCATOR.incref(old) {
            return Wp::Changed;
        }
        // SAFETY: the reference just taken, on a live page
        return Wp::Copy(unsafe {
            crate::mm::alloc::folio::Folio::from_raw(crate::mm::PhysAddr::new(old))
        });
    }
    if !t.set(addr, pte, mkwrite_own(pte, area)) {
        return Wp::Changed;
    }
    if !area.shared {
        set_exclusive(old);
    }
    // The same page with more rights: a CPU with the read-only
    // translation faults, and its own fault drops it (Linux
    // wp_page_reuse, ptep_set_access_flags)
    fix_spurious_fault(mm, addr);
    Wp::Reused
}

/// Give the mapping its own copy of `page`, which `pte` maps (Linux
/// wp_page_copy). Allocated and copied without the PTE lock, so that
/// faults on the table's other pages go on; then the entry is checked
/// again, and the copy dropped if it changed. Nobody writes to `page`
/// meanwhile: it is shared copy-on-write, and the caller's reference
/// keeps every mapping of it from taking it for its own.
fn wp_page_copy(
    mm: &Mm,
    ptep: Pte<'_>,
    pte: u64,
    addr: u64,
    area: &Area,
    page: &crate::mm::alloc::folio::Folio,
) -> Result<(), VmFault> {
    let new = alloc_user_charged(crate::mm::memcontrol::ChargeKind::Anon).ok_or(VmFault::Oom)?;
    let new_phys = new.phys_u64();
    let old = paging::pte_addr(pte);
    // SAFETY: the new frame is ours; `page` is referenced
    unsafe { crate::mm::alloc::folio::copy_page(new.phys(), page.phys()) };
    paging::sync_page(new_phys, paging::pte_exec(pte));
    let entry = mkwrite_own(paging::pte_with_addr(pte, new_phys), area);

    let t = ptep.lock();
    if !replace_pte(mm, &t, addr, pte, entry) {
        // Changed meanwhile: the access is retried
        drop(t);
        return Ok(());
    }
    let _ = new.into_raw_u64();
    if area.anon_private() {
        add_anon(new_phys, area, addr);
    } else {
        super::rmap::page_add_file_rmap(new_phys);
    }
    set_exclusive(new_phys);
    super::rmap::page_remove_rmap(old);
    FRAME_ALLOCATOR.decref(old);
    drop(t);
    // Its swap slot, if this was the last to need it
    crate::mm::reclaim::swap::swap_state::free_swap_cache(old);
    Ok(())
}

/// A write fault on a swap-cache page: drop it from the cache if no
/// swap PTE needs its slot (Linux wp_can_reuse_anon_folio), so the
/// page may be reused in place. PTE lock held: trylock only.
fn reuse_swap_page(phys: u64) {
    let pa = crate::mm::PhysAddr::new(phys);
    let cached = crate::mm::alloc::sparse::phys_to_page(pa).is_some_and(|p| p.is_swapcache());
    if cached && let Some(_guard) = crate::mm::alloc::folio::PageGuard::try_lock(pa) {
        crate::mm::reclaim::swap::swap_state::try_free_swap(phys);
    }
}

/// If `phys` is not yet on the LRU, it may still sit in a per-CPU add batch
/// (holding an extra reference that defeats `refcount == 1` exclusivity
/// checks). Drain the local batch first, then all batches if needed.
/// Safe under PTE lock (`PTE lock -> batch lock | lru_lock`).
fn drain_for_reuse(phys: u64) {
    let pa = crate::mm::PhysAddr::new(phys);
    if crate::mm::alloc::sparse::phys_to_page(pa).is_some_and(|p| p.is_on_lru()) {
        return;
    }
    crate::mm::reclaim::lru::lru_add_drain_local();
    if FRAME_ALLOCATOR.refcount(phys) > 1
        && !crate::mm::alloc::sparse::phys_to_page(pa).is_some_and(|p| p.is_on_lru())
    {
        crate::mm::reclaim::lru::lru_add_drain_all();
    }
}

/// A user-mode fault came back without memory (Linux
/// `pagefault_out_of_memory`, VM_FAULT_OOM). The system OOM killer does
/// not run here: the page allocator ran it before it gave up
/// (`Pgdat::may_oom`), so what is left is a memory cgroup's OOM put off
/// until `mmap_lock` was released (Linux `mem_cgroup_oom_synchronize`),
/// and otherwise nothing: the arch code returns to the faulting
/// instruction and the fault is taken again. That covers a failure
/// with memory to spare (an injected one), and a task being killed,
/// whose signal is delivered on the way out.
pub fn pagefault_out_of_memory() {
    use crate::signal::SIGKILL;

    let me = crate::task::current::current();
    if !me.has_flag(crate::task::pf::MEMCG_OOM) {
        return;
    }
    me.clear_flag(crate::task::pf::MEMCG_OOM);
    if crate::signal::fatal_signal_pending() || crate::mm::memcontrol::oom_synchronize() {
        return;
    }
    // Never escalate a cgroup `memory.max` failure to system-wide OOM:
    // if memcg OOM could not find a killable victim (e.g. all `-1000`),
    // terminate the faulting process cleanly.
    let (pid, name) = (me.pid, me.comm());
    let comm = crate::fs::name::Escaped(until_nul(&name));
    crate::printkln!(
        "Memory cgroup out of memory: Killed process {} ({}) (no killable victim)",
        pid,
        comm
    );
    crate::signal::do_group_exit(i32::from(SIGKILL));
}

/// Before a write into another process's private page by the kernel
/// (ptrace POKEDATA, process_vm_writev; Linux FOLL_WRITE): give it its
/// own copy if it is still shared copy-on-write, so the write cannot
/// reach the process it is shared with. The caller checked that the
/// VMA is private (writable, or the write is forced: ptrace), and holds
/// the target's mm lock (`t` borrows it); the copy gets the VMA's
/// `prot` and joins its rmap (`anon_vma`) like a write fault's copy.
pub fn unshare_for_write(
    mm: &Mm,
    t: PgTables<'_>,
    addr: u64,
    anon_vma: Option<Arc<AnonVma>>,
    index: u64,
    prot: Prot,
) -> Result<(), VmFault> {
    // Never a kernel-half address (shared kernel tables)
    if addr >= crate::mm::TASK_SIZE {
        return Err(VmFault::Segv);
    }
    let Some(ptep) = t.pte(addr) else {
        return Ok(()); // not mapped, or a 2MB page (never shared)
    };
    let pte = ptep.get();
    // A PROT_NONE entry keeps its frame: a forced write copies it too
    // (Linux FOLL_FORCE follows protnone), and the copy stays PROT_NONE
    let mapped = paging::pte_present(pte) || paging::pte_protnone(pte);
    if !mapped || paging::pte_write(pte) {
        return Ok(());
    }
    let page = page_align_down(addr);
    // The copy keeps the mapping's protection: a forced write into a
    // read-only mapping leaves it read-only to the task (Linux
    // maybe_mkwrite: writable only with VM_WRITE)
    let area = Area {
        core: super::VmaCore {
            start: page,
            end: page + PAGE_SIZE,
            prot,
            pgoff: index,
            ..Default::default()
        },
        anon: anon_vma.is_some(),
        anon_vma,
        ..Default::default()
    };
    do_wp_page(mm, ptep, pte, addr, &area)
}
