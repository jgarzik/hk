//! Memory management syscalls (mmap, munmap, brk, msync)

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::fs::{File, FileRef};

use super::mlock::{can_do_mlock, memlock_ok, populate_range};
use super::uapi::{MS_ASYNC, MS_INVALIDATE, MS_SYNC};
use super::{MapFixed, MmapFlags, Prot, VmFlags, Vma, anon_vma::AnonVma};
use crate::mm::{PAGE_SIZE, TASK_SIZE, offset_in_page, page_align, page_align_down};
use crate::util::error::{KernelError, KernelResult};

/// mmap's file checks in Linux's order (do_mmap): a shared writable
/// mapping needs the file open for writing (EACCES) and not an active
/// swap file (ETXTBSY; mprotect does not check that, a write fault is
/// SIGBUS instead); then any mapping needs it readable (EACCES). An
/// O_APPEND descriptor may be mapped (Linux refuses an append-only
/// inode, IS_APPEND, which hk does not have).
fn mmap_file_ok(f: &File, prot: Prot, shared: bool) -> Result<(), KernelError> {
    if shared && prot.contains(Prot::WRITE) {
        if !f.is_writable() {
            return Err(KernelError::PermissionDenied);
        }
        if f.mapping_inode().is_some_and(|i| i.is_swapfile()) {
            return Err(KernelError::TextBusy);
        }
    }
    if !f.is_readable() {
        return Err(KernelError::PermissionDenied);
    }
    Ok(())
}

/// A shared writable mapping counted on its file's mapping while it is
/// made (Linux mapping_map_writable .. mapping_unmap_writable around
/// vma_link, which counts it for good)
struct WritableHold(Option<crate::fs::InodeRef>);

impl WritableHold {
    fn new(v: &Vma) -> Result<Self, KernelError> {
        let inode = v.inode().filter(|_| v.shared_maywrite());
        if let Some(i) = &inode {
            i.i_mapping().map_writable()?;
        }
        Ok(Self(inode))
    }
}

impl Drop for WritableHold {
    fn drop(&mut self) {
        if let Some(i) = &self.0 {
            i.i_mapping().unmap_writable();
        }
    }
}

/// The mapping stays inside the file's offset space (Linux
/// file_mmap_ok): regular files, block devices and sockets end at
/// MAX_LFS_FILESIZE, other files at 2^64
fn file_mmap_ok(f: &File, pgoff: u64, len: u64) -> bool {
    let max = match f.get_inode() {
        Some(i) if i.mode().is_file() || i.mode().is_blkdev() || i.mode().is_socket() => {
            crate::fs::superblock::MAX_LFS_FILESIZE
        }
        _ => u64::MAX,
    };
    len <= max && pgoff <= (max - len) / PAGE_SIZE
}

/// mmap syscall: map a file or anonymous memory into the caller's
/// address space. `addr` is a hint, or exact with MAP_FIXED; `fd` is
/// ignored with MAP_ANONYMOUS; `offset` is in bytes and must be
/// page-aligned. Returns the mapping's address.
pub fn sys_mmap(
    addr: u64,
    length: u64,
    prot: u32,
    flags: u32,
    fd: i32,
    offset: u64,
) -> KernelResult<u64> {
    // Validate length
    if length == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if length > crate::mm::TASK_SIZE {
        return Err(KernelError::OutOfMemory);
    }

    // Round up length to page boundary
    let length = page_align(length);

    // Validate offset alignment
    if offset_in_page(offset) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // The pages may not wrap past the end of the offset space (Linux
    // do_mmap: EOVERFLOW)
    let pgoff = offset / PAGE_SIZE;
    if pgoff.checked_add(length / PAGE_SIZE).is_none() {
        return Err(KernelError::Overflow);
    }

    let prot = Prot::from_user(prot)?;
    let mmap_flags = MmapFlags::from_user(flags)?;

    // Get file if not anonymous
    let file: Option<FileRef> = if !mmap_flags.anonymous {
        Some(crate::task::fdtable::fget(crate::task::Fd::from_raw(fd))?)
    } else {
        None
    };
    do_mmap(
        addr,
        length,
        prot,
        mmap_flags,
        file,
        offset,
        VmFlags::empty(),
    )
}

/// Map `length` bytes (page-aligned, checked by the caller) of `file`
/// at `offset`, or anonymous memory without one, near `addr` (Linux
/// do_mmap): the mmap(2) work after its argument checks, for the kernel
/// too (AIO's ring), with `vm_flags` added to the VMA's (Linux: a
/// file's mmap_prepare setting VM_DONTCOPY, VM_DONTEXPAND)
pub fn do_mmap(
    addr: u64,
    length: u64,
    prot: Prot,
    flags: MmapFlags,
    file: Option<FileRef>,
    offset: u64,
    vm_flags: VmFlags,
) -> KernelResult<u64> {
    let is_shared = flags.is_shared();
    let prep = mmap_prepare_backing(file, offset, length, prot, is_shared)?;
    // Keep any `FileRef` alive past `mm_guard` drop on error return.
    let backing_file = prep.file;

    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;

    // Declared before `mm_guard` so replaced VMAs drop after unlocking.
    let mut replaced: Vec<Arc<Vma>> = Vec::new();
    let mut mm_guard = mm.mmap_write_killable()?;
    if !mm_guard.may_map() {
        return Err(KernelError::OutOfMemory);
    }

    let map_addr = mmap_choose_addr(&mm_guard, addr, length, flags.fixed)?;
    let mut base_flags = flags.vm_flags | prep.seal_flags | prep.vm_flags | vm_flags;
    if prep.noexec {
        base_flags |= VmFlags::NOMAYEXEC;
    }
    if prep.driver_pages.is_some() {
        base_flags |= VmFlags::MIXEDMAP;
    }
    let mut vma = if let Some(f) = backing_file.clone() {
        Vma::new_file(
            map_addr,
            map_addr + length,
            prot,
            base_flags,
            f,
            prep.offset,
        )
    } else {
        Vma::new_anon(
            map_addr,
            map_addr + length,
            prot,
            base_flags,
            AnonVma::new()?,
        )
    };

    let _writable = WritableHold::new(&vma)?;
    vma.set_vm_ops(prep.hold);

    let (vma, should_populate) = mmap_apply_lock_flags(&mut mm_guard, vma, length, flags)?;
    let locked = vma.is_locked();
    let replace = (flags.fixed == MapFixed::Fixed).then_some(&mut replaced);
    let start = mmap_insert(&mut mm_guard, &mm, vma, replace).inspect_err(|_| {
        // Not mapped: what `mmap_apply_lock_flags` counted goes back
        if locked {
            mm_guard.sub_locked_vm(length / PAGE_SIZE);
        }
    })?;
    mm_guard.add_total_vm(length / PAGE_SIZE);

    if let Some(pages) = prep.driver_pages {
        if let (Some(mm), Some(v)) = (crate::mm::current_mm(), mm_guard.find_vma_exact(start)) {
            let _ = super::fault::insert_driver_pages(&mm, &mm_guard, v, &*pages);
        }
    } else {
        mm_guard.merge_adjacent(start);
    }

    drop(mm_guard);
    drop(replaced);

    if should_populate {
        let _ = populate_range(map_addr, length, true);
    }
    Ok(map_addr)
}

struct MmapBacking {
    file: Option<FileRef>,
    offset: u64,
    seal_flags: VmFlags,
    vm_flags: VmFlags,
    hold: Option<super::VmHold>,
    driver_pages: Option<Arc<dyn crate::fs::DriverPages>>,
    noexec: bool,
}

/// Validate file permissions, seals, and noexec before taking `mmap_lock`, and
/// set up shared-anonymous tmpfs backing (`/dev/zero` or `MAP_SHARED|MAP_ANON`).
fn mmap_prepare_backing(
    file: Option<FileRef>,
    offset: u64,
    length: u64,
    prot: Prot,
    is_shared: bool,
) -> KernelResult<MmapBacking> {
    use crate::fs::{MmapKind, MmapReq};

    let pgoff = offset / PAGE_SIZE;
    let spec = if let Some(f) = &file {
        if !file_mmap_ok(f, pgoff, length) {
            return Err(KernelError::Overflow);
        }
        mmap_file_ok(f, prot, is_shared)?;
        let req = MmapReq {
            offset: pgoff * PAGE_SIZE,
            len: length,
            shared: is_shared,
        };
        Some(f.f_op.mmap(f, &req)?)
    } else {
        None
    };
    let seal_flags = match &file {
        Some(f) => crate::mm::cache::memfd::check_seals_mmap(f, prot, is_shared)?,
        None => VmFlags::empty(),
    };
    let noexec = file.as_ref().is_some_and(|f| f.noexec());
    if noexec && prot.contains(Prot::EXEC) {
        return Err(KernelError::NotPermitted);
    }
    if let Some(f) = &file
        && let Some(i) = f.get_inode().filter(|i| i.mode().is_file())
    {
        f.accessed(&i);
    }
    let (shared_anon, driver_pages, vm_flags, hold) = match spec {
        Some(s) => match s.kind {
            MmapKind::PageCache => (false, None, s.vm_flags, s.hold),
            MmapKind::SharedAnon => (true, None, s.vm_flags, s.hold),
            MmapKind::DriverPages(p) => (false, Some(p), s.vm_flags, s.hold),
        },
        None => (is_shared, None, VmFlags::empty(), None),
    };
    let (file, offset) = if shared_anon {
        let f = crate::fs::filesystems::ramfs::tmpfs::shmem_kernel_file_setup(b"dev/zero", length)?;
        (Some(f), 0)
    } else {
        (file, offset)
    };
    Ok(MmapBacking {
        file,
        offset,
        seal_flags,
        vm_flags,
        hold,
        driver_pages,
        noexec,
    })
}

/// Put `vma` in the map, in place of what its range maps with
/// `replaced` (MAP_FIXED; the VMAs that go, for the caller to drop once
/// it has unlocked). All that can fail comes first: the new VMA is
/// made (`VmaMap::insert_prepare`) and the old range unmapped
/// (`munmap_locked`, which fails before it unmaps) before the new one
/// goes in, so ENOMEM leaves the old mappings with their contents.
/// Linux __mmap_region keeps them when splitting them or a limit fails
/// (vms_gather_munmap_vmas, reattach_vmas), and leaves a gap when the
/// new VMA cannot be made (vms_abort_munmap_vmas): it has cleared the
/// old page tables by then.
fn mmap_insert(
    mm_guard: &mut crate::mm::VmaMap,
    mm: &crate::mm::Mm,
    vma: Vma,
    replaced: Option<&mut Vec<Arc<Vma>>>,
) -> KernelResult<u64> {
    let (start, end) = vma.range();
    let new = mm_guard.insert_prepare(vma)?;
    if let Some(r) = replaced {
        *r = munmap_locked(mm_guard, mm, start, end)?;
    }
    Ok(mm_guard.insert_commit(new))
}

/// Pick the mapping address under `mmap_lock (write)`, enforcing `MAP_FIXED`,
/// `MAP_FIXED_NOREPLACE`, and `RLIMIT_AS`. What MAP_FIXED replaces is
/// still mapped (`mmap_insert` unmaps it).
fn mmap_choose_addr(
    mm_guard: &crate::mm::VmaMap,
    addr: u64,
    length: u64,
    fixed: MapFixed,
) -> KernelResult<u64> {
    let map_addr = match fixed {
        MapFixed::Fixed | MapFixed::NoReplace => {
            if offset_in_page(addr) != 0 {
                return Err(KernelError::InvalidArgument);
            }
            crate::mm::check_fixed(addr, length)?;
            if fixed == MapFixed::NoReplace && mm_guard.overlaps(addr, addr + length) {
                return Err(KernelError::AlreadyExists);
            }
            if fixed == MapFixed::Fixed {
                if !mm_guard.may_unmap(addr, addr + length) {
                    return Err(KernelError::OutOfMemory);
                }
                let old = mm_guard.mapped_in(addr, addr + length);
                if !mm_guard.may_expand(length, old) {
                    return Err(KernelError::OutOfMemory);
                }
            }
            addr
        }
        MapFixed::None if addr != 0 && crate::mm::hint_ok(page_align_down(addr), length) => {
            let aligned = page_align_down(addr);
            if !mm_guard.overlaps(aligned, aligned + length) {
                aligned
            } else {
                mm_guard
                    .find_free_region(length)
                    .ok_or(KernelError::OutOfMemory)?
            }
        }
        MapFixed::None => mm_guard
            .find_free_region(length)
            .ok_or(KernelError::OutOfMemory)?,
    };

    if fixed != MapFixed::Fixed && !mm_guard.may_expand(length, 0) {
        return Err(KernelError::OutOfMemory);
    }
    Ok(map_addr)
}

/// Apply `MAP_LOCKED` / `MCL_FUTURE` (`def_flags`) and return whether the new
/// range should be pre-populated after releasing `mmap_lock`. The limit
/// is checked for any mapping (Linux do_mmap: mlock_future_ok), but a
/// special one is then neither locked nor counted (Linux
/// __mmap_complete: vma_supports_mlock).
fn mmap_apply_lock_flags(
    mm_guard: &mut crate::mm::VmaMap,
    mut vma: Vma,
    length: u64,
    flags: MmapFlags,
) -> KernelResult<(Vma, bool)> {
    let def_flags = mm_guard.def_flags();
    let pages = length / PAGE_SIZE;
    let lock = if flags.locked {
        if !can_do_mlock() {
            return Err(KernelError::NotPermitted);
        }
        VmFlags::LOCKED
    } else {
        def_flags
    };
    if !lock.is_empty() {
        if !memlock_ok(mm_guard, length) {
            return Err(KernelError::WouldBlock);
        }
        if !vma.flags().intersects(VmFlags::SPECIAL) {
            vma = vma.with_flags(lock);
            mm_guard.add_locked_vm(pages);
        }
    }

    Ok((
        vma,
        flags.locked
            || (!def_flags.is_empty() && !def_flags.contains(VmFlags::LOCKONFAULT))
            || flags.populate,
    ))
}

/// munmap syscall (Linux do_vmi_munmap): EINVAL for an unaligned start,
/// a range not inside user space, or length 0. A range with nothing
/// mapped is a success.
pub fn sys_munmap(addr: u64, length: u64) -> KernelResult<()> {
    if offset_in_page(addr) != 0 || addr > TASK_SIZE || length > TASK_SIZE - addr {
        return Err(KernelError::InvalidArgument);
    }
    let end = addr + page_align(length);
    if end == addr {
        return Err(KernelError::InvalidArgument);
    }

    let Some(mm) = crate::mm::current_mm() else {
        // No mm, nothing to unmap
        return Ok(());
    };

    let mut mm_guard = mm.mmap_write_killable()?;
    if !mm_guard.may_unmap(addr, end) {
        return Err(KernelError::OutOfMemory);
    }
    let removed = munmap_locked(&mut mm_guard, &mm, addr, end)?;
    drop(mm_guard);
    // The VMAs may hold the last reference to a mapped file
    drop(removed);
    Ok(())
}

/// Unmap [start, end) of the current address space, mmap lock held
/// (Linux do_vmi_munmap): VMAs straddling the edges are split, the
/// pages inside are released (`memory::zap_range`), the VM counters and
/// rmap chains updated. Returns the removed VMAs for the caller to drop
/// once it has unlocked; ENOMEM (a VMA to split, the list) with
/// everything still mapped.
pub(crate) fn munmap_locked(
    mm: &mut crate::mm::VmaMap,
    owner: &crate::mm::Mm,
    start: u64,
    end: u64,
) -> KernelResult<Vec<Arc<Vma>>> {
    let removed = mm.gather_range(start, end)?;
    for vma in &removed {
        let pages = vma.size() / PAGE_SIZE;
        mm.sub_total_vm(pages);
        if vma.is_locked() {
            mm.sub_locked_vm(pages);
        }
    }
    // One gather for all the VMAs: one flush, then the pages and the
    // page tables no VMA needs any more go (Linux unmap_region)
    let mut tlb = crate::mm::pgtable::gather::Gather::new(owner);
    let t = crate::mm::pgtable::PgTables::new(owner, mm);
    for vma in &removed {
        let (vs, ve) = vma.range();
        super::memory::zap_range(&mut tlb, t, vs.max(start), ve.min(end));
    }
    // Only now off the reverse-map chains: writeback of a page that a
    // thread can still store to must find its entry
    mm.remove_gathered(&removed);
    super::memory::free_pgtables(mm, &mut tlb, start, end);
    drop(tlb);
    #[cfg(feature = "mmcheck")]
    crate::mm::check::verify(owner, mm, "munmap");
    Ok(removed)
}

/// brk syscall (Linux mm/mmap.c brk): move the program break to `brk`.
/// Returns the new break, or the current one unchanged if the request is
/// refused: below the start of the heap, past RLIMIT_DATA, a shrink with
/// nothing mapped there, or a growth that does not fit (past TASK_SIZE,
/// a rounded break that wraps, within a page of the next mapping, past
/// RLIMIT_AS). `brk(0)` queries.
pub fn sys_brk(brk: u64) -> KernelResult<u64> {
    let Some(mm) = crate::mm::current_mm() else {
        return Ok(0);
    };
    let Ok(mut map) = mm.mmap_write_killable() else {
        return Err(KernelError::Interrupted);
    };
    let cur = map.get_brk();
    if brk < map.get_start_brk() || !data_ok(&map, brk) {
        return Ok(cur);
    }
    let (old, new) = (page_align(cur), page_align(brk));
    if old == new {
        map.update_brk(brk);
        return Ok(brk);
    }
    if brk <= cur {
        // Shrinking: only a heap that is still mapped
        if !map.overlaps(new, old) {
            return Ok(cur);
        }
        // Without memory to split the heap's VMA the break stays
        // (Linux brk: do_vmi_align_munmap failing goes to out)
        let Ok(removed) = munmap_locked(&mut map, &mm, new, old) else {
            return Ok(cur);
        };
        map.update_brk(brk);
        drop(map);
        drop(removed);
        return Ok(brk);
    }
    if !brk_fits(&map, old, new) || !map.may_map() {
        return Ok(cur);
    }
    // Under mlockall(MCL_FUTURE) the heap grows locked: not past
    // RLIMIT_MEMLOCK (Linux check_brk_limits: mlock_future_ok)
    let def = map.def_flags();
    if def.contains(VmFlags::LOCKED) && !memlock_ok(&map, new - old) {
        return Ok(cur);
    }
    // Without memory the break stays (Linux brk: the old one returned)
    if brk_grow(&mut map, old, new).is_err() {
        return Ok(cur);
    }
    map.update_brk(brk);
    drop(map);
    // Linux brk: mm_populate if def_flags has VM_LOCKED, which leaves a
    // lock-on-fault VMA alone
    if def.contains(VmFlags::LOCKED) {
        let _ = populate_range(old, new - old, true);
    }
    Ok(brk)
}

/// A break at `brk` fits RLIMIT_DATA (Linux check_data_rlimit; hk does
/// not count the data segment, only the heap)
fn data_ok(mm: &crate::mm::VmaMap, brk: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_DATA);
    limit == crate::task::rlimit::RLIM_INFINITY || brk - mm.get_start_brk() <= limit
}

/// The heap may grow from `old` to `new` (both page-aligned; Linux
/// check_brk_limits and the guard gap check of brk): `new` did not wrap,
/// the range is mappable, a page stays free below the next mapping (its
/// guard gap too, for a stack), and RLIMIT_AS has room
fn brk_fits(mm: &crate::mm::VmaMap, old: u64, new: u64) -> bool {
    if new <= old || crate::mm::check_fixed(old, new - old).is_err() {
        return false;
    }
    if let Some(next) = mm.next_vma(old) {
        let gap = if next.is_growsdown() {
            next.start().saturating_sub(crate::mm::STACK_GUARD_GAP)
        } else {
            next.start()
        };
        if new + PAGE_SIZE > gap {
            return false;
        }
    }
    let as_limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_AS);
    as_limit == crate::task::rlimit::RLIM_INFINITY
        || (mm.total_vm() * PAGE_SIZE).saturating_add(new - old) <= as_limit
}

/// Map [old, new) for the heap (Linux do_brk_flags), read-write with
/// the address space's `def_flags` (mlockall MCL_FUTURE): the heap VMA
/// ending at `old` grows if it has just those, else a new one is made
/// (merged with its neighbours); the pages are counted, as locked too
/// if they are. ENOMEM
fn brk_grow(mm: &mut crate::mm::VmaMap, old: u64, new: u64) -> Result<(), KernelError> {
    let flags = VmFlags::ANONYMOUS | mm.def_flags();
    match mm.find_vma(old - 1) {
        Some(v) if v.end() == old && is_heap(v, flags) => {
            let start = v.start();
            mm.set_end(start, new);
            mm.merge_adjacent(start);
        }
        _ => {
            let heap = Vma::new_anon(old, new, Prot::READ | Prot::WRITE, flags, AnonVma::new()?);
            let start = mm.insert_vma(heap)?;
            mm.merge_adjacent(start);
        }
    }
    let pages = (new - old) / PAGE_SIZE;
    mm.add_total_vm(pages);
    if flags.contains(VmFlags::LOCKED) {
        mm.add_locked_vm(pages);
    }
    Ok(())
}

/// A VMA the heap can grow into (Linux do_brk_flags: vma_merge_new_range
/// with the new range's flags): private anonymous read-write memory
/// with exactly `flags`, no file or shared object behind it, and no
/// memory policy
fn is_heap(v: &Vma, flags: VmFlags) -> bool {
    v.file().is_none()
        && v.shm().is_none()
        && v.mempolicy().is_none()
        && v.flags() == flags
        && v.prot() == Prot::READ | Prot::WRITE
}

// msync syscall

/// msync syscall - Synchronize a file with a memory map (Linux
/// mm/msync.c)
///
/// Bad flags or an unaligned start are EINVAL; a range that wraps once
/// rounded up to pages is ENOMEM. The VMAs of the range are walked in
/// turn: MS_INVALIDATE on a locked one is EBUSY, MS_SYNC writes back a
/// shared file mapping (with the mm lock dropped: fsync sleeps); a hole
/// is ENOMEM at the end, except that MS_ASYNC alone stops there.
pub fn sys_msync(addr: u64, length: u64, flags: i32) -> KernelResult<()> {
    if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || offset_in_page(addr) != 0
        || (flags & MS_ASYNC != 0 && flags & MS_SYNC != 0)
    {
        return Err(KernelError::InvalidArgument);
    }
    let end = addr.wrapping_add(page_align(length));
    if end < addr {
        return Err(KernelError::OutOfMemory);
    }
    if end == addr {
        return Ok(());
    }
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    msync_vmas(&mm, addr, end, flags)
}

/// The msync walk over [start, end) (Linux msync): VMA by VMA, looked up
/// again after each writeback, as the mm lock was dropped for it
fn msync_vmas(mm: &crate::mm::Mm, mut start: u64, end: u64, flags: i32) -> Result<(), KernelError> {
    let mut unmapped = false;
    while start < end {
        let file = {
            let map = mm.mmap_read();
            let vma = map.next_vma(start).ok_or(KernelError::OutOfMemory)?;
            let (vs, ve) = vma.range();
            if start < vs {
                if flags == MS_ASYNC || vs >= end {
                    return Err(KernelError::OutOfMemory);
                }
                unmapped = true;
            }
            if flags & MS_INVALIDATE != 0 && vma.is_locked() {
                return Err(KernelError::Busy);
            }
            // The file bytes [fstart, fend] behind [start, min(end,
            // vm_end)), start past a hole moved to vm_start (Linux
            // linear_page_index)
            let s = start.max(vs);
            let fstart = vma.offset() + (s - vs);
            let fend = fstart + (end.min(ve) - s) - 1;
            start = ve;
            vma.file()
                .cloned()
                .filter(|_| flags & MS_SYNC != 0 && vma.is_shared())
                .map(|f| (f, fstart, fend))
        };
        // Linux msync: vfs_fsync_range(file, fstart, fend, 1)
        if let Some((f, fstart, fend)) = file {
            crate::fs::pageio::sync::vfs_fsync_range(&f, fstart, fend, true)?;
        }
    }
    if unmapped {
        Err(KernelError::OutOfMemory)
    } else {
        Ok(())
    }
}
