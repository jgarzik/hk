//! Memory management syscalls (mmap, munmap, brk, mlock)

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::fs::{File, FileRef};
use crate::uaccess::{UserPtr, access_ok};

use super::uapi::{
    MCL_CURRENT, MCL_FUTURE, MCL_ONFAULT, MLOCK_ONFAULT, MREMAP_DONTUNMAP, MREMAP_FIXED,
    MREMAP_MAYMOVE, MS_ASYNC, MS_INVALIDATE, MS_SYNC, PROT_GROWSDOWN, PROT_GROWSUP,
};
use super::{MapFixed, MmapFlags, PAGE_SIZE, Prot, VmFlags, Vma, anon_vma::AnonVma};
use crate::mm::TASK_SIZE;
use crate::util::error::{KernelError, KernelResult};

/// mmap syscall
///
/// Maps files or anonymous memory into the process's address space.
///
/// # Arguments
/// * `addr` - Requested address (hint or exact if MAP_FIXED)
/// * `length` - Length of mapping in bytes
/// * `prot` - Protection flags (PROT_READ, PROT_WRITE, PROT_EXEC)
/// * `flags` - Map flags (MAP_SHARED, MAP_PRIVATE, MAP_ANONYMOUS, MAP_FIXED)
/// * `fd` - File descriptor (ignored if MAP_ANONYMOUS)
/// * `offset` - Offset in file (must be page-aligned)
///
/// # Returns
/// Address of mapping on success, negative errno on failure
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
    if offset & (PAGE_SIZE - 1) != 0 {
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
        Some(crate::fs::io::fget(crate::task::Fd::from_raw(fd))?)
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

    let map_addr = mmap_choose_addr(&mm, &mut mm_guard, addr, length, flags.fixed, &mut replaced)?;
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

    let should_populate = mmap_apply_lock_flags(&mut mm_guard, &mut vma, length, flags)?;
    let locked = vma.is_locked();
    let start = mm_guard.insert_vma(vma).inspect_err(|_| {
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
            prot,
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

/// Pick the mapping address under `mmap_lock (write)`, enforcing `MAP_FIXED`,
/// `MAP_FIXED_NOREPLACE`, and `RLIMIT_AS`, and collecting replaced VMAs.
fn mmap_choose_addr(
    mm: &crate::mm::Mm,
    mm_guard: &mut crate::mm::VmaMap,
    addr: u64,
    length: u64,
    fixed: MapFixed,
    replaced: &mut Vec<Arc<Vma>>,
) -> KernelResult<u64> {
    let map_addr = match fixed {
        MapFixed::Fixed | MapFixed::NoReplace => {
            if addr & (PAGE_SIZE - 1) != 0 {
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
                *replaced = munmap_locked(mm_guard, mm, addr, addr + length)?;
            }
            addr
        }
        MapFixed::None if addr != 0 && crate::mm::hint_ok(addr & !(PAGE_SIZE - 1), length) => {
            let aligned = addr & !(PAGE_SIZE - 1);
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
/// range should be pre-populated after releasing `mmap_lock`.
fn mmap_apply_lock_flags(
    mm_guard: &mut crate::mm::VmaMap,
    vma: &mut Vma,
    length: u64,
    flags: MmapFlags,
) -> KernelResult<bool> {
    let def_flags = mm_guard.def_flags();
    let pages = length / PAGE_SIZE;

    if flags.locked {
        if !can_do_mlock() {
            return Err(KernelError::NotPermitted);
        }
        if !memlock_ok(mm_guard, length) {
            return Err(KernelError::WouldBlock);
        }
        vma.add_flags_unlinked(VmFlags::LOCKED);
        mm_guard.add_locked_vm(pages);
    } else if !def_flags.is_empty() {
        if !memlock_ok(mm_guard, length) {
            return Err(KernelError::WouldBlock);
        }
        vma.add_flags_unlinked(def_flags);
        mm_guard.add_locked_vm(pages);
    }

    Ok(flags.locked
        || (!def_flags.is_empty() && !def_flags.contains(VmFlags::LOCKONFAULT))
        || flags.populate)
}

/// munmap syscall (Linux do_vmi_munmap): EINVAL for an unaligned start,
/// a range not inside user space, or length 0
///
/// # Returns
/// 0 on success (also for a range with nothing mapped), negative errno
/// on failure
pub fn sys_munmap(addr: u64, length: u64) -> KernelResult<()> {
    if addr & (PAGE_SIZE - 1) != 0 || addr > TASK_SIZE || length > TASK_SIZE - addr {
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

/// `x` rounded up to a page, wrapping like Linux PAGE_ALIGN
fn page_align(x: u64) -> u64 {
    x.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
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
    let removed = mm.remove_range(start, end)?;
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
    // Without memory the break stays (Linux brk: the old one returned)
    if brk_grow(&mut map, old, new).is_err() {
        return Ok(cur);
    }
    map.update_brk(brk);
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

/// Map [old, new) for the heap: the heap VMA ending at `old` grows, or a
/// new one is made (merged with its neighbours); pages come on demand.
/// ENOMEM
fn brk_grow(mm: &mut crate::mm::VmaMap, old: u64, new: u64) -> Result<(), KernelError> {
    match mm.find_vma(old - 1) {
        Some(v) if v.end() == old && is_heap(v) => {
            let start = v.start();
            mm.set_end(start, new);
            mm.merge_adjacent(start);
        }
        _ => {
            let heap = Vma::new_anon(
                old,
                new,
                Prot::READ | Prot::WRITE,
                VmFlags::ANONYMOUS,
                AnonVma::new()?,
            );
            let start = mm.insert_vma(heap)?;
            mm.merge_adjacent(start);
        }
    }
    mm.add_total_vm((new - old) / PAGE_SIZE);
    Ok(())
}

/// A VMA the heap can grow into: private anonymous memory, no file
/// or shared object behind it, and no memory policy (Linux
/// do_brk_flags: !vma_policy(vma))
fn is_heap(v: &Vma) -> bool {
    v.file().is_none() && v.shm().is_none() && v.is_private() && v.mempolicy().is_none()
}

// ============================================================================
// mlock syscalls
// ============================================================================

/// Check if the current task can perform mlock operations.
///
/// Check if the current task is permitted to lock memory.
///
/// A task can lock memory if:
/// - It has CAP_IPC_LOCK capability (euid == 0)
/// - Its RLIMIT_MEMLOCK is non-zero
///
/// This follows Linux's can_do_mlock() in mm/mlock.c
fn can_do_mlock() -> bool {
    // CAP_IPC_LOCK bypasses all mlock restrictions
    if crate::task::capable(crate::task::CAP_IPC_LOCK) {
        return true;
    }
    // Non-privileged users can mlock if RLIMIT_MEMLOCK > 0
    crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK) > 0
}

/// Fault in the pages of [start, start + len) (Linux __mm_populate /
/// populate_vma_page_range), VMA by VMA, clamped to user space: holes
/// are jumped over, inaccessible VMAs skipped, so the work is bounded by
/// the pages mapped, not the length. A write fault for a private
/// writable mapping (copy-on-write is broken now), a read fault
/// otherwise. A VMA stops at its first page that cannot be faulted in:
/// OutOfMemory, or BadAddress for SIGSEGV/SIGBUS (past a file's end).
/// With `ignore_errors` (MAP_POPULATE, mlockall: Linux mm_populate)
/// the next VMA goes on, else that error is returned (mlock). A pending
/// SIGKILL ends it with Interrupted (Linux __get_user_pages -EINTR).
/// The mm lock is not held between faults (the kernel is preemptible:
/// no cond_resched needed); a VMA changed meanwhile is looked up again.
fn populate_range(start: u64, len: u64, ignore_errors: bool) -> Result<(), KernelError> {
    let Some(mm) = crate::mm::current_mm() else {
        return Ok(());
    };
    let end = start.saturating_add(len).min(TASK_SIZE);
    let mut addr = start & !(PAGE_SIZE - 1);
    while addr < end {
        let Some((vs, ve, access)) = populate_vma(&mm.mmap_read(), addr, end) else {
            break;
        };
        let from = addr.max(vs);
        let to = ve.min(end);
        if let Some(a) = access
            && let Err(e) = populate_pages(&mm, from, to, a)
            && (!ignore_errors || e == KernelError::Interrupted)
        {
            return Err(e);
        }
        addr = to;
    }
    Ok(())
}

/// The next VMA meeting [addr, end): its bounds and the fault that
/// populates it (None: inaccessible, skipped)
fn populate_vma(
    mm: &crate::mm::VmaMap,
    addr: u64,
    end: u64,
) -> Option<(u64, u64, Option<super::fault::Access>)> {
    use super::fault::Access;
    let v = mm.next_vma(addr)?;
    let (vs, ve) = v.range();
    if vs >= end {
        return None;
    }
    let access = if v.prot().is_empty() {
        None
    } else if v.is_writable() && !v.is_shared() {
        Some(Access::Write)
    } else {
        Some(Access::Read)
    };
    Some((vs, ve, access))
}

/// Fault in [from, to) of one VMA, stopping at the first page that
/// fails or at a pending SIGKILL
fn populate_pages(
    mm: &crate::mm::Mm,
    from: u64,
    to: u64,
    access: super::fault::Access,
) -> Result<(), KernelError> {
    use super::fault::{VmFault, handle_mm_fault};
    for a in (from..to).step_by(PAGE_SIZE as usize) {
        if crate::signal::fatal_signal_pending() {
            return Err(KernelError::Interrupted);
        }
        match handle_mm_fault(mm, a, access) {
            Ok(()) => {}
            Err(VmFault::Oom) => return Err(KernelError::OutOfMemory),
            Err(_) => return Err(KernelError::BadAddress),
        }
    }
    Ok(())
}

/// mlock syscall - Lock pages in memory
///
/// Locks the pages in the specified address range into RAM, preventing
/// them from being swapped out. Since hk currently has no swap, this
/// primarily sets the VM_LOCKED flag for ABI compatibility and prefaults
/// the pages into memory.
///
/// # Arguments
/// * `addr` - Start address of the memory range
/// * `len` - Length of the memory range in bytes
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_mlock(addr: u64, len: u64) -> KernelResult<()> {
    do_mlock(addr, len, VmFlags::LOCKED)
}

/// mlock2 syscall - Lock pages in memory with flags
///
/// Extended version of mlock that supports the MLOCK_ONFAULT flag
/// for deferred locking (pages are locked when faulted in, not prefaulted).
///
/// # Arguments
/// * `addr` - Start address of the memory range
/// * `len` - Length of the memory range in bytes
/// * `flags` - Flags (MLOCK_ONFAULT)
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_mlock2(addr: u64, len: u64, flags: i32) -> KernelResult<()> {
    // Validate flags - only MLOCK_ONFAULT is allowed
    if flags & !MLOCK_ONFAULT != 0 {
        return Err(KernelError::InvalidArgument);
    }

    let mut vm_flags = VmFlags::LOCKED;
    if flags & MLOCK_ONFAULT != 0 {
        vm_flags |= VmFlags::LOCKONFAULT;
    }

    do_mlock(addr, len, vm_flags)
}

/// Common implementation for mlock/mlock2 (Linux do_mlock): the range
/// is widened to whole pages (a length that wraps doing so locks
/// nothing), checked against RLIMIT_MEMLOCK (ENOMEM; pages already
/// locked in it do not count again), locked VMA part by VMA part, then
/// faulted in unless MLOCK_ONFAULT
fn do_mlock(start: u64, len: u64, vm_flags: VmFlags) -> KernelResult<()> {
    if !can_do_mlock() {
        return Err(KernelError::NotPermitted);
    }
    let (start, len) = lock_range(start, len);
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    let mut map = mm.mmap_write_killable()?;
    let r = if memlock_room(&map, start, len) {
        mlock_vmas(&mut map, start, len, vm_flags)
    } else {
        Err(KernelError::OutOfMemory)
    };
    drop(map);
    r?;
    // Linux __mlock_posix_error_return: out of memory faulting the
    // pages in is EAGAIN, an unfaultable page ENOMEM, SIGKILL EINTR
    if !vm_flags.contains(VmFlags::LOCKONFAULT)
        && let Err(e) = populate_range(start, len, false)
    {
        return Err(match e {
            KernelError::OutOfMemory => KernelError::WouldBlock,
            KernelError::BadAddress => KernelError::OutOfMemory,
            e => e,
        });
    }
    Ok(())
}

/// [start, start + len) widened to whole pages, as Linux computes it:
/// the length rounded up after adding the start's offset in its page,
/// both wrapping
fn lock_range(start: u64, len: u64) -> (u64, u64) {
    let len = len.wrapping_add(start & (PAGE_SIZE - 1));
    let len = len.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    (start & !(PAGE_SIZE - 1), len)
}

/// Locking `len` more bytes at `start` fits RLIMIT_MEMLOCK (Linux
/// do_mlock): the whole length counts, less the pages of the range
/// already locked; CAP_IPC_LOCK has no limit
fn memlock_room(mm: &crate::mm::VmaMap, start: u64, len: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK) / PAGE_SIZE;
    let locked = len / PAGE_SIZE + mm.locked_vm();
    if locked <= limit || crate::task::capable(crate::task::CAP_IPC_LOCK) {
        return true;
    }
    locked - locked_in(mm, start, len) <= limit
}

/// Pages of [start, start + len) in locked VMAs (Linux
/// count_mm_mlocked_page_nr)
fn locked_in(mm: &crate::mm::VmaMap, start: u64, len: u64) -> u64 {
    let end = start.saturating_add(len);
    mm.vmas_in_range(start, end)
        .filter(|v| v.is_locked())
        .map(|v| {
            let (vs, ve) = v.range();
            (ve.min(end) - vs.max(start)) / PAGE_SIZE
        })
        .sum()
}

/// Give the VMAs of [start, start + len) the lock flags `vm_flags`
/// (VM_LOCKED, VM_LOCKONFAULT or none; Linux apply_vma_lock_flags),
/// part by part from `start`: a range that wraps is EINVAL, a hole is
/// ENOMEM, the VMAs before it keeping their new flags
fn mlock_vmas(
    mm: &mut crate::mm::VmaMap,
    start: u64,
    len: u64,
    vm_flags: VmFlags,
) -> Result<(), KernelError> {
    let end = start.wrapping_add(len);
    if end < start {
        return Err(KernelError::InvalidArgument);
    }
    let mut addr = start;
    while addr < end {
        let v = mm.find_vma(addr).ok_or(KernelError::OutOfMemory)?;
        let (vma_start, vma_end) = v.range();
        let e = vma_end.min(end);
        mlock_fixup(mm, vma_start, addr, e, vm_flags)?;
        addr = e;
    }
    Ok(())
}

/// [start, end) of the VMA starting at `vma_start` takes the lock flags
/// `vm_flags` (Linux mlock_fixup): split off at the range edges, locked_vm
/// counted, and merged with its neighbours. No change: no split. A
/// split at vm.max_map_count is ENOMEM (Linux vma_modify_flags).
fn mlock_fixup(
    mm: &mut crate::mm::VmaMap,
    vma_start: u64,
    start: u64,
    end: u64,
    vm_flags: VmFlags,
) -> Result<(), KernelError> {
    let Some(old) = mm.find_vma_exact(vma_start).map(Vma::flags) else {
        return Ok(());
    };
    let new = (old - VmFlags::LOCKED_MASK) | vm_flags;
    if new == old {
        return Ok(());
    }
    mm.split_at_checked(start)?;
    mm.split_at_checked(end)?;
    if !mm.set_flags(start, new) {
        return Ok(());
    }
    let pages = (end - start) / PAGE_SIZE;
    match (old.contains(VmFlags::LOCKED), new.contains(VmFlags::LOCKED)) {
        (false, true) => mm.add_locked_vm(pages),
        (true, false) => mm.sub_locked_vm(pages),
        _ => {}
    }
    mm.merge_adjacent(start);
    Ok(())
}

/// munlock syscall - Unlock pages (Linux munlock): the range as mlock
/// computes it, unlocked VMA part by VMA part (EINVAL if it wraps,
/// ENOMEM at a hole)
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_munlock(addr: u64, len: u64) -> KernelResult<()> {
    let (start, len) = lock_range(addr, len);
    let Some(mm) = crate::mm::current_mm() else {
        return Ok(());
    };
    let mut map = mm.mmap_write_killable()?;
    mlock_vmas(&mut map, start, len, VmFlags::empty())
}

/// mlockall syscall - Lock all current and/or future mappings
///
/// Locks all pages in the calling process's virtual address space.
///
/// # Arguments
/// * `flags` - Combination of MCL_CURRENT, MCL_FUTURE, MCL_ONFAULT
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_mlockall(flags: i32) -> KernelResult<()> {
    // Validate flags
    if flags == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    // MCL_ONFAULT alone is invalid
    if flags == MCL_ONFAULT {
        return Err(KernelError::InvalidArgument);
    }

    // Permission check
    if !can_do_mlock() {
        return Err(KernelError::NotPermitted);
    }

    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;

    let mut mm_guard = mm.mmap_write_killable()?;

    // Clear old def_flags
    mm_guard.set_def_flags(VmFlags::empty());

    // Handle MCL_FUTURE
    if flags & MCL_FUTURE != 0 {
        let mut def = VmFlags::LOCKED;
        if flags & MCL_ONFAULT != 0 {
            def |= VmFlags::LOCKONFAULT;
        }
        mm_guard.set_def_flags(def);

        // If only MCL_FUTURE (without MCL_CURRENT), we're done
        if flags & MCL_CURRENT == 0 {
            return Ok(());
        }
    }

    // Handle MCL_CURRENT - lock all existing VMAs
    if flags & MCL_CURRENT != 0 {
        let vm_flags = if flags & MCL_ONFAULT != 0 {
            VmFlags::LOCKED | VmFlags::LOCKONFAULT
        } else {
            VmFlags::LOCKED
        };

        // First pass: calculate total pages to add
        let mut pages_to_add: u64 = 0;
        for vma in mm_guard.iter() {
            // Calculate pages
            let pages = vma.size() / PAGE_SIZE;

            // Only count if not already locked
            if !vma.is_locked() {
                pages_to_add += pages;
            }
        }

        // Check RLIMIT_MEMLOCK before committing (CAP_IPC_LOCK bypasses limit)
        if !crate::task::capable(crate::task::CAP_IPC_LOCK) {
            let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK);
            if limit != crate::task::rlimit::RLIM_INFINITY {
                let current_bytes = mm_guard.locked_vm() * PAGE_SIZE;
                let requested_bytes = pages_to_add * PAGE_SIZE;
                if current_bytes.saturating_add(requested_bytes) > limit {
                    return Err(KernelError::WouldBlock);
                }
            }
        }

        // Second pass: update VMA flags and collect ranges to populate
        let mut ranges_to_populate: Vec<(u64, u64)> = Vec::new();
        mm_guard.update_all_vma_flags(|vma| {
            // Collect range for population if not ONFAULT
            if !vm_flags.contains(VmFlags::LOCKONFAULT) {
                let (vs, ve) = vma.range();
                ranges_to_populate.push((vs, ve - vs));
            }
            (vma.flags() - VmFlags::LOCKED_MASK) | vm_flags
        });

        // Update locked_vm counter after iteration
        mm_guard.add_locked_vm(pages_to_add);

        drop(mm_guard);

        // Populate pages if not ONFAULT
        for (start, len) in ranges_to_populate {
            let _ = populate_range(start, len, true);
        }
    }

    Ok(())
}

/// munlockall syscall - Unlock all mappings
///
/// Unlocks all pages in the calling process's virtual address space.
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_munlockall() -> KernelResult<()> {
    let Some(mm) = crate::mm::current_mm() else {
        // No mm, nothing to unlock
        return Ok(());
    };

    let mut mm_guard = mm.mmap_write_killable()?;

    // Clear def_flags (undo MCL_FUTURE)
    mm_guard.set_def_flags(VmFlags::empty());

    // Clear VM_LOCKED on all VMAs
    mm_guard.update_all_vma_flags(|vma| vma.flags() - VmFlags::LOCKED_MASK);

    // Reset locked_vm counter
    mm_guard.reset_locked_vm();

    Ok(())
}

// ============================================================================
// mprotect syscall
// ============================================================================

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
///
/// # Returns
/// 0 on success, negative errno on failure
#[derive(Clone, Copy, PartialEq, Eq)]
enum MprotectGrow {
    None,
    Down,
    Up,
}

pub fn sys_mprotect(addr: u64, len: u64, prot: u32) -> KernelResult<()> {
    let grows = match prot & (PROT_GROWSDOWN | PROT_GROWSUP) {
        0 => MprotectGrow::None,
        PROT_GROWSDOWN => MprotectGrow::Down,
        PROT_GROWSUP => MprotectGrow::Up,
        _ => return Err(KernelError::InvalidArgument),
    };
    if addr & (PAGE_SIZE - 1) != 0 {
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
    let t = crate::mm::pgtable::PgTables::new(&mm, &map);
    super::mprotect::split_huge(&mm, t, start, mapped_end(&map, start, end), prot)?;

    // Each VMA in the range in turn (Linux mprotect_fixup): split at the
    // range edges, take the new protection, and have the PTEs it maps
    // rewritten to match, all under this one mm lock hold (a fault or
    // fork never sees a VMA and its entries disagree). The TLB of the
    // range is flushed before the lock is dropped, also on an error.
    let r = mprotect_vmas(&mut map, &mm, start, end, prot);
    crate::mm::pgtable::tlb::flush_tlb_mm_range(
        &mm,
        start,
        end,
        crate::mm::pgtable::tlb::PAGE_SHIFT,
        false,
    );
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
/// `start`, and their mapped PTEs with them
/// (`mprotect::change_protection` on exactly each updated VMA), then
/// merge. A hole (ENOMEM), a VMA refusing `prot` (EACCES) or a failed
/// split (ENOMEM) stops there: VMAs already done are complete, the rest
/// untouched.
fn mprotect_vmas(
    mm: &mut crate::mm::VmaMap,
    owner: &crate::mm::Mm,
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
        match mprotect_fixup(mm, owner, vma_start, addr, end, prot) {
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
    owner: &crate::mm::Mm,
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
    use super::mprotect::WriteUpgrade;
    let up = match (vma.is_shared(), vma.wants_writenotify()) {
        (true, false) => WriteUpgrade::Shared,
        (true, true) => WriteUpgrade::Dirty,
        (false, _) => WriteUpgrade::Private,
    };
    let (s, e) = vma.range();
    let t = crate::mm::pgtable::PgTables::new(owner, mm);
    super::mprotect::change_protection(owner, t, s, e, prot, up);
    Ok((s, e))
}

// ============================================================================
// msync syscall
// ============================================================================

/// msync syscall - Synchronize a file with a memory map (Linux
/// mm/msync.c)
///
/// Bad flags or an unaligned start are EINVAL; a range that wraps once
/// rounded up to pages is ENOMEM. The VMAs of the range are walked in
/// turn: MS_INVALIDATE on a locked one is EBUSY, MS_SYNC writes back a
/// shared file mapping (with the mm lock dropped: fsync sleeps); a hole
/// is ENOMEM at the end, except that MS_ASYNC alone stops there.
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_msync(addr: u64, length: u64, flags: i32) -> KernelResult<()> {
    if flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || addr & (PAGE_SIZE - 1) != 0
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

// ============================================================================
// mremap syscall
// ============================================================================

/// mremap syscall - Remap a virtual memory region
///
/// Resizes and/or moves an existing memory mapping. This is used by realloc()
/// for large allocations.
///
/// # Arguments
/// * `old_addr` - Start address of existing mapping (must be page-aligned)
/// * `old_len` - Old length of mapping in bytes
/// * `new_len` - New length of mapping in bytes
/// * `flags` - MREMAP_* flags
/// * `new_addr` - New address (only used with MREMAP_FIXED)
///
/// # Returns
/// New address on success, negative errno on failure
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

    let vma = mm_guard.find_vma(old_addr).ok_or(KernelError::BadAddress)?;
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
    if old_addr & (PAGE_SIZE - 1) != 0
        || new_len == 0
        || new_len > crate::mm::TASK_SIZE
        || old_len > crate::mm::TASK_SIZE
    {
        return Err(KernelError::InvalidArgument);
    }
    let old_len = page_align(old_len);
    let new_len = page_align(new_len);
    if old_len == 0 || old_addr.checked_add(old_len).is_none() {
        return Err(KernelError::InvalidArgument);
    }
    if fixed {
        if new_addr & (PAGE_SIZE - 1) != 0 {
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
    mm: &crate::mm::Mm,
    mm_guard: &mut crate::mm::VmaMap,
    from: (u64, u64),
    (new_addr, new_len): (u64, u64),
    fixed: bool,
    dontunmap: bool,
    gone: &mut Vec<Arc<Vma>>,
) -> KernelResult<u64> {
    if mm_guard.map_count() + 3
        >= crate::mm::MAX_MAP_COUNT.load(core::sync::atomic::Ordering::Relaxed)
    {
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
    move_mapping(mm_guard, mm, from, (target, new_len), dontunmap, gone)?;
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

/// `bytes` more of locked memory fit RLIMIT_MEMLOCK (or the task has
/// CAP_IPC_LOCK)
fn memlock_ok(mm: &crate::mm::VmaMap, bytes: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK);
    crate::task::capable(crate::task::CAP_IPC_LOCK)
        || limit == crate::task::rlimit::RLIM_INFINITY
        || (mm.locked_vm() * PAGE_SIZE).saturating_add(bytes) <= limit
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
/// of its own, its copy for `to` allocated and on its chains (Linux
/// move_vma: copy_vma), and then the file's own say on the move (Linux
/// vm_ops->mremap: AIO's ring takes its new address as the context id),
/// which nothing that fails may follow. The copy, for `insert_commit`.
fn move_vma_prep(
    mm: &mut crate::mm::VmaMap,
    owner: &crate::mm::Mm,
    (old_addr, old_len): (u64, u64),
    (new_addr, new_len): (u64, u64),
) -> KernelResult<Arc<Vma>> {
    mm.split_at_checked(old_addr)?;
    mm.split_at_checked(old_addr + old_len)?;
    let old = mm.find_vma_exact(old_addr).ok_or(KernelError::BadAddress)?;
    let file = old.file().cloned();
    let new_vma = mm.insert_prepare(old.clone_for_move(new_addr, new_addr + new_len)?)?;
    if let Some(f) = file
        && let Err(e) = f.f_op.mremap(&f, owner, new_addr, new_len)
    {
        mm.insert_abort(&new_vma);
        return Err(e);
    }
    Ok(new_vma)
}

/// Move the old range `from` (address, length) to `to` (address, new
/// length; Linux move_vma), mm lock held, the old range checked to lie
/// in one VMA and the new one unmapped. What the move needs is
/// allocated first (`mremap::move_prep`, `move_vma_prep`): ENOMEM, or
/// the file's refusal, leaves the old mapping as it was. Then, under
/// the same mm lock hold, the copy goes in at the new address, the
/// entries are moved into it (each page once, with its reference), and
/// the old VMA is retired (kept empty with MREMAP_DONTUNMAP).
fn move_mapping(
    mm: &mut crate::mm::VmaMap,
    owner: &crate::mm::Mm,
    from: (u64, u64),
    to: (u64, u64),
    dontunmap: bool,
    gone: &mut Vec<Arc<Vma>>,
) -> Result<(), KernelError> {
    let ((old_addr, old_len), (new_addr, new_len)) = (from, to);
    let t = crate::mm::pgtable::PgTables::new(owner, mm);
    let mut alloc = |va| t.pte_alloc(owner, va).is_ok();
    super::mremap::move_prep(owner, t, old_addr, new_addr, old_len, &mut alloc)?;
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
        let t = crate::mm::pgtable::PgTables::new(owner, mm);
        super::mremap::move_ptes(owner, t, old_addr, new_addr, old_len);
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

// ============================================================================
// mincore syscall
// ============================================================================

/// mincore syscall - Determine whether pages are resident in memory
/// (Linux mm/mincore.c)
///
/// One byte per page of [addr, addr + length) goes to `vec`, bit 0 set
/// if the page is mapped. An unaligned start is EINVAL, a range outside
/// user space ENOMEM, a `vec` outside it EFAULT. The range is done in
/// chunks of at most one VMA and PAGE_SIZE pages, each copied out with
/// the mm lock dropped: a hole stops it with ENOMEM, the chunks before
/// it already copied.
///
/// # Returns
/// 0 on success, negative errno on failure
pub fn sys_mincore(addr: u64, length: u64, vec: UserPtr<u8>) -> KernelResult<()> {
    if addr & (PAGE_SIZE - 1) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !access_ok(addr, length as usize) {
        return Err(KernelError::OutOfMemory);
    }
    // No overflow: the range is inside user space
    let pages = length.div_ceil(PAGE_SIZE);
    if !access_ok(vec.addr(), pages as usize) {
        return Err(KernelError::BadAddress);
    }
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    mincore_chunks(&mm, addr, pages, vec.addr())
}

/// Fill `vec` for `pages` pages from `addr`, chunk by chunk
fn mincore_chunks(
    mm: &crate::mm::Mm,
    mut addr: u64,
    mut pages: u64,
    mut vec: u64,
) -> Result<(), KernelError> {
    let mut buf = alloc::vec![0u8; PAGE_SIZE as usize];
    while pages > 0 {
        let n = mincore_chunk(mm, addr, pages.min(PAGE_SIZE), &mut buf)?;
        crate::uaccess::copy_to_user(vec, &buf[..n])?;
        pages -= n as u64;
        vec += n as u64;
        addr += n as u64 * PAGE_SIZE;
    }
    Ok(())
}

/// Residency of up to `pages` pages from `addr`, within the VMA holding
/// it (Linux do_mincore), into `buf`: the number of pages done; ENOMEM
/// if `addr` is in a hole. A protnone page is resident too (Linux
/// mincore_pte_range).
fn mincore_chunk(
    mm: &crate::mm::Mm,
    addr: u64,
    pages: u64,
    buf: &mut [u8],
) -> Result<usize, KernelError> {
    let map = mm.mmap_read_killable()?;
    let vma = map.find_vma(addr).ok_or(KernelError::OutOfMemory)?;
    let end = vma.end().min(addr + pages * PAGE_SIZE);
    let n = ((end - addr) / PAGE_SIZE) as usize;
    let t = crate::mm::pgtable::PgTables::new(mm, &map);
    for (i, b) in buf[..n].iter_mut().enumerate() {
        *b = u8::from(super::memory::resident(t, addr + i as u64 * PAGE_SIZE));
    }
    Ok(n)
}
