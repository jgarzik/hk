//! Memory locking syscalls (`mlock`, `mlock2`, `munlock`, `mlockall`,
//! `munlockall`) and range population helpers (Linux `mm/mlock.c`,
//! `mm/gup.c` `__mm_populate`).

use super::uapi::{MCL_CURRENT, MCL_FUTURE, MCL_ONFAULT, MLOCK_ONFAULT};
use super::{VmFlags, Vma};
use crate::mm::{PAGE_MASK, PAGE_SIZE, TASK_SIZE, page_align, page_align_down};
use crate::util::error::{KernelError, KernelResult};

/// The current task may lock memory (Linux can_do_mlock): it has
/// CAP_IPC_LOCK, or its RLIMIT_MEMLOCK is not 0
pub(super) fn can_do_mlock() -> bool {
    if crate::task::capable(crate::task::CAP_IPC_LOCK) {
        return true;
    }
    crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK) > 0
}

/// `bytes` more of locked memory fit RLIMIT_MEMLOCK (or the task has
/// CAP_IPC_LOCK)
pub(super) fn memlock_ok(mm: &crate::mm::VmaMap, bytes: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK);
    crate::task::capable(crate::task::CAP_IPC_LOCK)
        || limit == crate::task::rlimit::RLIM_INFINITY
        || (mm.locked_vm() * PAGE_SIZE).saturating_add(bytes) <= limit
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
/// The mm lock is not held between faults; a VMA changed meanwhile is
/// looked up again.
pub(super) fn populate_range(start: u64, len: u64, ignore_errors: bool) -> Result<(), KernelError> {
    let Some(mm) = crate::mm::current_mm() else {
        return Ok(());
    };
    let end = start.saturating_add(len).min(TASK_SIZE);
    let mut addr = page_align_down(start);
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
/// populates it (None: inaccessible or lock-on-fault, skipped)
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
    // A lock-on-fault VMA is not populated (Linux
    // populate_vma_page_range)
    let access = if v.prot().is_empty() || v.flags().contains(VmFlags::LOCKONFAULT) {
        None
    } else if v.is_writable() && !v.is_shared() {
        Some(Access::Write)
    } else {
        Some(Access::Read)
    };
    Some((vs, ve, access))
}

/// Fault in the pages of [from, to) of one VMA that are not there yet for
/// `access`, stopping at the first page that fails or at a pending
/// SIGKILL, and giving up the CPU between pages when the slice is used up
/// (Linux __get_user_pages: fatal_signal_pending, then cond_resched, for
/// every page). No lock is held between pages.
fn populate_pages(
    mm: &crate::mm::Mm,
    from: u64,
    to: u64,
    access: super::fault::Access,
) -> Result<(), KernelError> {
    use super::fault::{VmFault, handle_mm_fault};
    for a in (from..to).step_by(PAGE_SIZE as usize) {
        loop {
            if crate::signal::fatal_signal_pending() {
                return Err(KernelError::Interrupted);
            }
            crate::task::sched::cond_resched();
            if super::gup::mapped_for(mm, a, access) {
                break;
            }
            match handle_mm_fault(mm, a, access) {
                Ok(()) => {}
                Err(VmFault::Oom) => return Err(KernelError::OutOfMemory),
                Err(_) => return Err(KernelError::BadAddress),
            }
        }
    }
    Ok(())
}

/// mlock syscall: lock the pages of [addr, addr + len) in memory. Sets
/// VM_LOCKED on the range's VMAs and faults their pages in.
pub fn sys_mlock(addr: u64, len: u64) -> KernelResult<()> {
    do_mlock(addr, len, VmFlags::LOCKED)
}

/// mlock2 syscall: mlock with flags. MLOCK_ONFAULT locks each page when
/// it is faulted in instead of faulting the range in now.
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
    let len = len.wrapping_add(start & !PAGE_MASK);
    let len = page_align(len);
    (page_align_down(start), len)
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
/// counted, and merged with its neighbours. No change, or a special
/// mapping (driver pages, an AIO ring): nothing is done. A split at
/// vm.max_map_count is ENOMEM (Linux vma_modify_flags).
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
    // A special mapping is neither locked nor counted (Linux
    // mlock_fixup: vma_supports_mlock)
    if new == old || old.intersects(VmFlags::SPECIAL) {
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
pub fn sys_munlock(addr: u64, len: u64) -> KernelResult<()> {
    let (start, len) = lock_range(addr, len);
    let Some(mm) = crate::mm::current_mm() else {
        return Ok(());
    };
    let mut map = mm.mmap_write_killable()?;
    mlock_vmas(&mut map, start, len, VmFlags::empty())
}

/// mlockall syscall (Linux mlockall): lock every current mapping
/// (MCL_CURRENT), every future one (MCL_FUTURE), or both; MCL_ONFAULT as
/// MLOCK_ONFAULT. EINVAL for no flag, an unknown one or MCL_ONFAULT
/// alone, EPERM without the right to lock. With MCL_CURRENT the whole
/// address space is measured against RLIMIT_MEMLOCK before anything
/// changes: past it, without CAP_IPC_LOCK, ENOMEM.
pub fn sys_mlockall(flags: i32) -> KernelResult<()> {
    if flags == 0 || flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) != 0 || flags == MCL_ONFAULT
    {
        return Err(KernelError::InvalidArgument);
    }
    if !can_do_mlock() {
        return Err(KernelError::NotPermitted);
    }
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK) / PAGE_SIZE;
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    let mut map = mm.mmap_write_killable()?;
    if flags & MCL_CURRENT != 0
        && map.total_vm() > limit
        && !crate::task::capable(crate::task::CAP_IPC_LOCK)
    {
        return Err(KernelError::OutOfMemory);
    }
    apply_mlockall_flags(&mut map, flags);
    drop(map);
    if flags & MCL_CURRENT != 0 {
        let _ = populate_range(0, TASK_SIZE, true);
    }
    Ok(())
}

/// Linux apply_mlockall_flags: `def_flags` for the mappings to come,
/// then with MCL_CURRENT each VMA whole through `mlock_fixup`, whose
/// errors are ignored
fn apply_mlockall_flags(map: &mut crate::mm::VmaMap, flags: i32) {
    let mut lock = VmFlags::LOCKED;
    if flags & MCL_ONFAULT != 0 {
        lock |= VmFlags::LOCKONFAULT;
    }
    let future = flags & MCL_FUTURE != 0;
    map.set_def_flags(if future { lock } else { VmFlags::empty() });
    if flags & MCL_CURRENT == 0 {
        return;
    }
    let mut at = 0;
    while let Some((start, end)) = map.next_vma(at).map(Vma::range) {
        let _ = mlock_fixup(map, start, start, end, lock);
        at = end;
    }
}

/// munlockall syscall: unlock every mapping of the caller's address
/// space and clear MCL_FUTURE.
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
