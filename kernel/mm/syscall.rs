//! Memory management syscalls (mmap, munmap, brk, mlock)

extern crate alloc;

use alloc::vec::Vec;

use crate::fs::{File, FileRef};
use crate::uaccess::{UserPtr, access_ok};

use super::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_GROWSDOWN, MAP_LOCKED, MAP_NONBLOCK,
    MAP_NORESERVE, MAP_POPULATE, MAP_PRIVATE, MAP_SHARED, MREMAP_DONTUNMAP, MREMAP_FIXED,
    MREMAP_MAYMOVE, MS_ASYNC, MS_INVALIDATE, MS_SYNC, PAGE_SIZE, PROT_GROWSDOWN, PROT_GROWSUP,
    PROT_READ, PROT_WRITE, TASK_SIZE, VM_GROWSDOWN, VM_LOCKED, VM_LOCKED_MASK, VM_LOCKONFAULT,
    VM_NORESERVE, VM_SHARED, Vma, anon_vma::AnonVma,
};
use crate::util::error::{KernelError, KernelResult};

// ============================================================================
// mlock flags (user-visible)
// ============================================================================

/// mlock2 flag: Lock pages in range after they are faulted in (deferred locking)
pub const MLOCK_ONFAULT: i32 = 0x01;

/// mlockall flag: Lock all current mappings
pub const MCL_CURRENT: i32 = 1;

/// mlockall flag: Lock all future mappings
pub const MCL_FUTURE: i32 = 2;

/// mlockall flag: Lock pages on fault (deferred locking)
pub const MCL_ONFAULT: i32 = 4;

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
fn file_prot_ok(f: &File, prot: u32, shared: bool) -> Result<(), KernelError> {
    if !f.is_readable() {
        return Err(KernelError::PermissionDenied);
    }
    if shared && prot & PROT_WRITE != 0 && !f.is_writable() {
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
fn mmap_file_ok(f: &File, prot: u32, shared: bool) -> Result<(), KernelError> {
    if shared && prot & PROT_WRITE != 0 {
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
    if length > super::TASK_SIZE {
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

    let is_anonymous = flags & MAP_ANONYMOUS != 0;

    // Check sharing mode: MAP_SHARED (0x01), MAP_PRIVATE (0x02), or MAP_SHARED_VALIDATE (0x03)
    // MAP_SHARED_VALIDATE is special - it's MAP_SHARED | MAP_PRIVATE bits together,
    // and means "shared mapping with strict flag validation"
    let share_mode = flags & super::MAP_SHARED_VALIDATE; // Mask to just these 2 bits
    match share_mode {
        0x01 | 0x02 => {} // MAP_SHARED, MAP_PRIVATE
        0x03 => {
            // MAP_SHARED_VALIDATE - shared with strict validation
            // If MAP_SYNC is requested, we must reject since we don't support DAX
            if flags & super::MAP_SYNC != 0 {
                return Err(KernelError::OperationNotSupported); // EOPNOTSUPP - no DAX filesystem support
            }
        }
        _ => return Err(KernelError::InvalidArgument), // 0x00 = neither specified
    }

    // Get file if not anonymous
    let file: Option<FileRef> = if !is_anonymous {
        Some(crate::fs::io::fget(crate::task::Fd::from_raw(fd))?)
    } else {
        None
    };
    do_mmap(addr, length, prot, flags, file, offset, 0)
}

/// Map `length` bytes (page-aligned, checked by the caller) of `file`
/// at `offset`, or anonymous memory without one, near `addr` (Linux
/// do_mmap): the mmap(2) work after its argument checks, for the kernel
/// too (AIO's ring), with `vm_flags` added to the VMA's (Linux: a
/// file's mmap_prepare setting VM_DONTCOPY, VM_DONTEXPAND)
pub fn do_mmap(
    addr: u64,
    length: u64,
    prot: u32,
    flags: u32,
    file: Option<FileRef>,
    offset: u64,
    vm_flags: u32,
) -> KernelResult<u64> {
    let pgoff = offset / PAGE_SIZE;
    let is_fixed = flags & MAP_FIXED != 0;
    let is_fixed_noreplace = flags & MAP_FIXED_NOREPLACE != 0;
    let is_shared = flags & super::MAP_SHARED_VALIDATE != MAP_PRIVATE;
    if let Some(f) = &file
        && !file_mmap_ok(f, pgoff, length)
    {
        return Err(KernelError::Overflow);
    }
    if let Some(f) = &file
        && let Err(e) = mmap_file_ok(f, prot, is_shared)
            .and_then(|()| f.f_op.mmap(f, is_shared))
            .and_then(|()| f.f_op.mmap_range(f, pgoff * PAGE_SIZE, length))
    {
        return Err(e);
    }
    // A write-sealed memfd: no shared writable mapping, a read-only
    // shared one never becomes writable (Linux memfd_check_seals_mmap)
    let seal_flags = match &file {
        Some(f) => super::memfd::check_seals_mmap(f, prot, is_shared)?,
        None => 0,
    };
    // PROT_EXEC of a file on a noexec mount (its own mount: Linux
    // path_noexec): EPERM; without it the mapping never gets it later
    let noexec = file.as_ref().is_some_and(|f| f.noexec());
    if noexec && prot & super::PROT_EXEC != 0 {
        return Err(KernelError::NotPermitted);
    }
    // A regular file's mmap is an access (Linux generic_file_mmap:
    // file_accessed)
    if let Some(f) = &file
        && let Some(i) = f.get_inode().filter(|i| i.mode().is_file())
    {
        f.accessed(&i);
    }

    // A shared mapping of /dev/zero is shared anonymous memory (Linux
    // mmap_zero -> shmem_zero_setup). Set up the tmpfs backing file BEFORE
    // acquiring `mmap_lock (write)` so neither creation nor error-path
    // teardown (`File::drop -> iput -> evict_inode`) can run under `mmap_lock`.
    let file = file.filter(|f| !(is_shared && crate::fs::chardev::maps_shared_anon(f)));
    let (file, offset) = if file.is_none() && is_shared {
        let f = crate::fs::ramfs::tmpfs::shmem_kernel_file_setup(b"dev/zero", length)?;
        (Some(f), 0)
    } else {
        (file, offset)
    };
    // Keep any `FileRef` alive past `mm_guard` drop on error return.
    let backing_file = file;

    // Every user task has an address space; kernel threads have none
    let mm = crate::task::percpu::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;

    // Mappings replaced by MAP_FIXED: declared first so that they are
    // dropped after the lock on every return
    let mut replaced = Vec::new();
    let mut mm_guard = mm.mmap_write_killable()?;

    if !mm_guard.may_map() {
        return Err(KernelError::OutOfMemory);
    }

    // Determine mapping address
    let map_addr = if is_fixed || is_fixed_noreplace {
        // MAP_FIXED or MAP_FIXED_NOREPLACE: use exact address
        if addr & (PAGE_SIZE - 1) != 0 {
            return Err(KernelError::InvalidArgument); // Must be page-aligned
        }
        super::check_fixed(addr, length)?;
        // MAP_FIXED_NOREPLACE: fail if address range overlaps existing mapping
        if is_fixed_noreplace && mm_guard.overlaps(addr, addr + length) {
            return Err(KernelError::AlreadyExists);
        }
        // MAP_FIXED: unmap whatever was there (dropped after unlocking)
        if is_fixed && !mm_guard.may_unmap(addr, addr + length) {
            return Err(KernelError::OutOfMemory);
        }
        if is_fixed {
            // RLIMIT_AS counts what the mapping adds, before anything
            // is unmapped (Linux mmap_region: a refused mapping leaves
            // the old one)
            let old = mm_guard.mapped_in(addr, addr + length);
            if !mm_guard.may_expand(length, old) {
                return Err(KernelError::OutOfMemory);
            }
            replaced = munmap_locked(&mut mm_guard, &mm, addr, addr + length);
        }
        addr
    } else if addr != 0 && super::hint_ok(addr & !(PAGE_SIZE - 1), length) {
        // Hint address - try to use it, fall back to search
        let aligned = addr & !(PAGE_SIZE - 1);
        if !mm_guard.overlaps(aligned, aligned + length) {
            aligned
        } else {
            mm_guard
                .find_free_area(length)
                .ok_or(KernelError::OutOfMemory)?
        }
    } else {
        // No hint - find free area
        mm_guard
            .find_free_area(length)
            .ok_or(KernelError::OutOfMemory)?
    };

    // RLIMIT_AS (Linux may_expand_vm); a MAP_FIXED mapping was checked
    // above, before its old pages were unmapped
    if !is_fixed && !mm_guard.may_expand(length, 0) {
        return Err(KernelError::OutOfMemory);
    }

    // The VMA's flags are built, never copied from the caller's (Linux
    // calc_vm_flag_bits): the sharing type here, the VM_* bits below,
    // so no mmap flag a caller sets can stand for kernel state
    let share = if is_shared { MAP_SHARED } else { MAP_PRIVATE };
    // Create VMA (clone `backing_file` so `backing_file` keeps a ref alive
    // until after `mm_guard` drops even if VMA setup errors out).
    let driver = backing_file
        .as_ref()
        .is_some_and(|f| f.f_op.maps_driver_pages(f));
    let mut vma = if let Some(f) = backing_file.clone() {
        Vma::new_file(map_addr, map_addr + length, prot, share, f, offset)
    } else {
        // Private anonymous memory, with an anon_vma for the reverse map
        let mut v = Vma::new(map_addr, map_addr + length, prot, share | MAP_ANONYMOUS);
        v.set_anon_vma(AnonVma::new()?);
        v
    };

    // Set VM_SHARED for shared mappings
    if is_shared {
        vma.flags |= VM_SHARED;
    }
    vma.flags |= seal_flags | vm_flags;
    // A shared writable mapping is counted on its file's mapping until
    // the VMA is linked (Linux mmap_region: mapping_map_writable, EPERM
    // once F_SEAL_WRITE denies it)
    let _writable = WritableHold::new(&vma)?;
    // The driver accepts the mapping's size and counts it (Linux
    // f_op->mmap with the VMA built, e.g. packet_mmap's po->mapped)
    if let Some(f) = vma.file.clone() {
        vma.vm_ops = f.f_op.mmap_hold(&f, length)?;
    }
    if noexec {
        vma.flags |= super::vma::VM_NOMAYEXEC;
    }

    // Set VM_GROWSDOWN for stack-like mappings that grow downward
    // Linux: calc_vm_flag_bits() translates MAP_GROWSDOWN to VM_GROWSDOWN
    if flags & MAP_GROWSDOWN != 0 {
        vma.flags |= VM_GROWSDOWN;
    }

    // Set VM_NORESERVE for mappings that don't require swap reservation
    // Linux: calc_vm_flag_bits() translates MAP_NORESERVE to VM_NORESERVE
    if flags & MAP_NORESERVE != 0 {
        vma.flags |= VM_NORESERVE;
    }

    // Handle MAP_LOCKED flag - lock pages in memory
    // Linux: do_mmap() checks can_do_mlock() and mlock_future_ok()
    let is_map_locked = flags & MAP_LOCKED != 0;
    if is_map_locked {
        // Permission check
        if !can_do_mlock() {
            return Err(KernelError::NotPermitted);
        }

        // Check RLIMIT_MEMLOCK (CAP_IPC_LOCK bypasses limit)
        let pages = length / PAGE_SIZE;
        if !crate::task::capable(crate::task::CAP_IPC_LOCK) {
            let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK);
            if limit != crate::task::rlimit::RLIM_INFINITY {
                let current_bytes = mm_guard.locked_vm() * PAGE_SIZE;
                let requested_bytes = pages * PAGE_SIZE;
                if current_bytes.saturating_add(requested_bytes) > limit {
                    return Err(KernelError::WouldBlock);
                }
            }
        }

        // Set VM_LOCKED on the VMA (MAP_LOCKED and VM_LOCKED have same value 0x2000,
        // but we set explicitly for clarity like Linux's calc_vm_flag_bits)
        vma.flags |= VM_LOCKED;
        mm_guard.add_locked_vm(pages);
    }

    // Apply def_flags if MCL_FUTURE was set via mlockall
    // (This may add VM_LOCKED again if both MAP_LOCKED and MCL_FUTURE are set,
    // but that's fine - the flag is already set, we just update locked_vm count)
    let def_flags = mm_guard.def_flags();
    if def_flags != 0 && !is_map_locked {
        // Check RLIMIT_MEMLOCK for MCL_FUTURE locking (CAP_IPC_LOCK bypasses limit)
        let pages = length / PAGE_SIZE;
        if !crate::task::capable(crate::task::CAP_IPC_LOCK) {
            let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK);
            if limit != crate::task::rlimit::RLIM_INFINITY {
                let current_bytes = mm_guard.locked_vm() * PAGE_SIZE;
                let requested_bytes = pages * PAGE_SIZE;
                if current_bytes.saturating_add(requested_bytes) > limit {
                    return Err(KernelError::WouldBlock);
                }
            }
        }
        // Only apply def_flags if not already locked via MAP_LOCKED
        vma.flags |= def_flags;
        mm_guard.add_locked_vm(pages);
    }

    // A driver's pages are inserted now (Linux vm_insert_pages from
    // f_op->mmap); the mapping never merges and refaults nothing
    if driver {
        vma.flags |= super::vma::VM_MIXEDMAP;
    }
    let idx = mm_guard.insert_vma(vma);

    // Update total_vm for RLIMIT_AS tracking
    mm_guard.add_total_vm(length / PAGE_SIZE);

    if driver {
        // Out of page tables, the pages not inserted are SIGBUS, as a
        // failed MAP_POPULATE leaves its pages to fault
        if let (Some(mm), Some(v)) = (crate::task::percpu::current().mm(), mm_guard.get_vma(idx)) {
            let v = v.clone();
            let _ = super::fault::insert_driver_pages(&mm, &mm_guard, &v);
        }
    } else {
        // Try to merge with adjacent VMAs (VMA merging optimization)
        mm_guard.merge_adjacent(idx);
    }

    // Populate pages if:
    // 1. MAP_LOCKED is set, or
    // 2. MCL_FUTURE was set via mlockall (def_flags without ONFAULT), or
    // 3. MAP_POPULATE is set without MAP_NONBLOCK
    // Linux: do_mmap() sets *populate = len if VM_LOCKED or (MAP_POPULATE && !MAP_NONBLOCK)
    let should_populate_for_map_populate = (flags & (MAP_POPULATE | MAP_NONBLOCK)) == MAP_POPULATE;
    let should_populate = is_map_locked
        || (def_flags != 0 && (def_flags & VM_LOCKONFAULT == 0))
        || should_populate_for_map_populate;

    // Release lock before potential page faults
    drop(mm_guard);
    drop(replaced);

    if should_populate {
        let _ = populate_range(map_addr, length, true);
    }

    // Note: Pages are allocated on demand in the page fault handler
    // (unless we just populated them above for MCL_FUTURE)

    Ok(map_addr)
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

    let Some(mm) = crate::task::percpu::current().mm() else {
        // No mm, nothing to unmap
        return Ok(());
    };

    let mut mm_guard = mm.mmap_write_killable()?;
    if !mm_guard.may_unmap(addr, end) {
        return Err(KernelError::OutOfMemory);
    }
    let removed = munmap_locked(&mut mm_guard, &mm, addr, end);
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
/// once it has unlocked.
pub(crate) fn munmap_locked(
    mm: &mut super::MmStruct,
    owner: &super::Mm,
    start: u64,
    end: u64,
) -> Vec<Vma> {
    let removed = mm.remove_range(start, end);
    for vma in &removed {
        let pages = vma.size() / PAGE_SIZE;
        mm.sub_total_vm(pages);
        if vma.is_locked() {
            mm.sub_locked_vm(pages);
        }
    }
    // One gather for all the VMAs: one flush, then the pages and the
    // page tables no VMA needs any more go (Linux unmap_region)
    let mut tlb = super::gather::Gather::new(owner);
    let t = super::pgtable::PgTables::new(owner, mm);
    for vma in &removed {
        super::memory::zap_range(&mut tlb, t, vma.start.max(start), vma.end.min(end));
    }
    super::memory::free_pgtables(mm, &mut tlb, start, end);
    drop(tlb);
    #[cfg(feature = "mmcheck")]
    super::check::verify(owner, mm, "munmap");
    removed
}

/// brk syscall (Linux mm/mmap.c brk): move the program break to `brk`.
/// Returns the new break, or the current one unchanged if the request is
/// refused: below the start of the heap, past RLIMIT_DATA, a shrink with
/// nothing mapped there, or a growth that does not fit (past TASK_SIZE,
/// a rounded break that wraps, within a page of the next mapping, past
/// RLIMIT_AS). `brk(0)` queries.
pub fn sys_brk(brk: u64) -> KernelResult<u64> {
    let Some(mm) = crate::task::percpu::current().mm() else {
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
        let removed = munmap_locked(&mut map, &mm, new, old);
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
fn data_ok(mm: &super::MmStruct, brk: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_DATA);
    limit == crate::task::rlimit::RLIM_INFINITY || brk - mm.get_start_brk() <= limit
}

/// The heap may grow from `old` to `new` (both page-aligned; Linux
/// check_brk_limits and the guard gap check of brk): `new` did not wrap,
/// the range is mappable, a page stays free below the next mapping (its
/// guard gap too, for a stack), and RLIMIT_AS has room
fn brk_fits(mm: &super::MmStruct, old: u64, new: u64) -> bool {
    if new <= old || super::check_fixed(old, new - old).is_err() {
        return false;
    }
    if let Some(next) = mm.next_vma(old).and_then(|i| mm.get_vma(i)) {
        let gap = if next.is_growsdown() {
            next.start.saturating_sub(super::STACK_GUARD_GAP)
        } else {
            next.start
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
fn brk_grow(mm: &mut super::MmStruct, old: u64, new: u64) -> Result<(), KernelError> {
    match mm.find_vma_index(old - 1) {
        Some(i) if mm.get_vma(i).is_some_and(|v| v.end == old && is_heap(v)) => {
            mm.set_end(i, new);
            mm.merge_adjacent(i);
        }
        _ => {
            let heap = Vma::new_anon(
                old,
                new,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                AnonVma::new()?,
            );
            let i = mm.insert_vma(heap);
            mm.merge_adjacent(i);
        }
    }
    mm.add_total_vm((new - old) / PAGE_SIZE);
    Ok(())
}

/// A VMA the heap can grow into: private anonymous memory, no file
/// or shared object behind it, and no memory policy (Linux
/// do_brk_flags: !vma_policy(vma))
fn is_heap(v: &Vma) -> bool {
    v.file.is_none() && v.shm.is_none() && v.is_private() && v.mempolicy.is_none()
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
    let Some(mm) = crate::task::percpu::current().mm() else {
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
    mm: &super::MmStruct,
    addr: u64,
    end: u64,
) -> Option<(u64, u64, Option<super::fault::Access>)> {
    use super::fault::Access;
    let v = mm.next_vma(addr).and_then(|i| mm.get_vma(i))?;
    if v.start >= end {
        return None;
    }
    let access = if v.prot & (PROT_READ | PROT_WRITE | super::PROT_EXEC) == 0 {
        None
    } else if v.is_writable() && !v.is_shared() {
        Some(Access::Write)
    } else {
        Some(Access::Read)
    };
    Some((v.start, v.end, access))
}

/// Fault in [from, to) of one VMA, stopping at the first page that
/// fails or at a pending SIGKILL
fn populate_pages(
    mm: &super::Mm,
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
    do_mlock(addr, len, VM_LOCKED)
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

    let mut vm_flags = VM_LOCKED;
    if flags & MLOCK_ONFAULT != 0 {
        vm_flags |= VM_LOCKONFAULT;
    }

    do_mlock(addr, len, vm_flags)
}

/// Common implementation for mlock/mlock2 (Linux do_mlock): the range
/// is widened to whole pages (a length that wraps doing so locks
/// nothing), checked against RLIMIT_MEMLOCK (ENOMEM; pages already
/// locked in it do not count again), locked VMA part by VMA part, then
/// faulted in unless MLOCK_ONFAULT
fn do_mlock(start: u64, len: u64, vm_flags: u32) -> KernelResult<()> {
    if !can_do_mlock() {
        return Err(KernelError::NotPermitted);
    }
    let (start, len) = lock_range(start, len);
    let mm = crate::task::percpu::current()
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
    if vm_flags & VM_LOCKONFAULT == 0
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
fn memlock_room(mm: &super::MmStruct, start: u64, len: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK) / PAGE_SIZE;
    let locked = len / PAGE_SIZE + mm.locked_vm();
    if locked <= limit || crate::task::capable(crate::task::CAP_IPC_LOCK) {
        return true;
    }
    locked - locked_in(mm, start, len) <= limit
}

/// Pages of [start, start + len) in locked VMAs (Linux
/// count_mm_mlocked_page_nr)
fn locked_in(mm: &super::MmStruct, start: u64, len: u64) -> u64 {
    let end = start.saturating_add(len);
    mm.iter()
        .filter(|v| v.is_locked() && v.end > start && v.start < end)
        .map(|v| (v.end.min(end) - v.start.max(start)) / PAGE_SIZE)
        .sum()
}

/// Give the VMAs of [start, start + len) the lock flags `vm_flags`
/// (VM_LOCKED, VM_LOCKONFAULT or none; Linux apply_vma_lock_flags),
/// part by part from `start`: a range that wraps is EINVAL, a hole is
/// ENOMEM, the VMAs before it keeping their new flags
fn mlock_vmas(
    mm: &mut super::MmStruct,
    start: u64,
    len: u64,
    vm_flags: u32,
) -> Result<(), KernelError> {
    let end = start.wrapping_add(len);
    if end < start {
        return Err(KernelError::InvalidArgument);
    }
    let mut addr = start;
    while addr < end {
        let i = mm.find_vma_index(addr).ok_or(KernelError::OutOfMemory)?;
        let e = mm.get_vma(i).map_or(end, |v| v.end.min(end));
        mlock_fixup(mm, i, addr, e, vm_flags)?;
        addr = e;
    }
    Ok(())
}

/// [start, end) of the VMA at `idx` takes the lock flags `vm_flags`
/// (Linux mlock_fixup): split off at the range edges, locked_vm
/// counted, and merged with its neighbours. No change: no split. A
/// split at vm.max_map_count is ENOMEM (Linux vma_modify_flags).
fn mlock_fixup(
    mm: &mut super::MmStruct,
    idx: usize,
    start: u64,
    end: u64,
    vm_flags: u32,
) -> Result<(), KernelError> {
    let Some(old) = mm.get_vma(idx).map(|v| v.flags) else {
        return Ok(());
    };
    let new = (old & !VM_LOCKED_MASK) | vm_flags;
    if new == old {
        return Ok(());
    }
    mm.split_at_checked(start)?;
    mm.split_at_checked(end)?;
    let Some(i) = mm.find_vma_exact(start) else {
        return Ok(());
    };
    mm.set_flags(i, new);
    let pages = (end - start) / PAGE_SIZE;
    match (old & VM_LOCKED != 0, new & VM_LOCKED != 0) {
        (false, true) => mm.add_locked_vm(pages),
        (true, false) => mm.sub_locked_vm(pages),
        _ => {}
    }
    mm.merge_adjacent(i);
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
    let Some(mm) = crate::task::percpu::current().mm() else {
        return Ok(());
    };
    let mut map = mm.mmap_write_killable()?;
    mlock_vmas(&mut map, start, len, 0)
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

    let mm = crate::task::percpu::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;

    let mut mm_guard = mm.mmap_write_killable()?;

    // Clear old def_flags
    mm_guard.set_def_flags(0);

    // Handle MCL_FUTURE
    if flags & MCL_FUTURE != 0 {
        let mut def = VM_LOCKED;
        if flags & MCL_ONFAULT != 0 {
            def |= VM_LOCKONFAULT;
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
            VM_LOCKED | VM_LOCKONFAULT
        } else {
            VM_LOCKED
        };

        // First pass: calculate total pages to add
        let mut pages_to_add: u64 = 0;
        for vma in mm_guard.iter() {
            // Calculate pages
            let pages = (vma.end - vma.start) / PAGE_SIZE;

            // Only count if not already locked
            if vma.flags & VM_LOCKED == 0 {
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
        for i in 0..mm_guard.iter().count() {
            let Some(vma) = mm_guard.get_vma(i) else {
                break;
            };
            // Collect range for population if not ONFAULT
            if vm_flags & VM_LOCKONFAULT == 0 {
                ranges_to_populate.push((vma.start, vma.end - vma.start));
            }

            // Set the lock flags
            let flags = (vma.flags & !VM_LOCKED_MASK) | vm_flags;
            mm_guard.set_flags(i, flags);
        }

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
    let Some(mm) = crate::task::percpu::current().mm() else {
        // No mm, nothing to unlock
        return Ok(());
    };

    let mut mm_guard = mm.mmap_write_killable()?;

    // Clear def_flags (undo MCL_FUTURE)
    mm_guard.set_def_flags(0);

    // Clear VM_LOCKED on all VMAs
    for i in 0..mm_guard.iter().count() {
        if let Some(f) = mm_guard.get_vma(i).map(|v| v.flags) {
            mm_guard.set_flags(i, f & !VM_LOCKED_MASK);
        }
    }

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
pub fn sys_mprotect(addr: u64, len: u64, prot: u32) -> KernelResult<()> {
    let grows = prot & (PROT_GROWSDOWN | PROT_GROWSUP);
    let prot = prot & !(PROT_GROWSDOWN | PROT_GROWSUP);
    if grows == (PROT_GROWSDOWN | PROT_GROWSUP) || addr & (PAGE_SIZE - 1) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if len == 0 {
        return Ok(());
    }
    let end = addr.wrapping_add(page_align(len));
    if end <= addr {
        return Err(KernelError::OutOfMemory);
    }
    // PROT_SEM is accepted but is a no-op on x86-64/aarch64 (Linux)
    if prot & !(PROT_READ | PROT_WRITE | super::PROT_EXEC | super::PROT_SEM) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let mm = crate::task::percpu::current()
        .mm()
        .ok_or(KernelError::InvalidArgument)?;
    let mut map = mm.mmap_write_killable()?;
    let start = mprotect_start(&map, addr, end, grows)?;

    // 2MB pages that cannot keep one entry are split before anything
    // changes: ENOMEM leaves the range as it was
    let t = super::pgtable::PgTables::new(&mm, &map);
    super::mprotect::split_huge(&mm, t, start, mapped_end(&map, start, end), prot)?;

    // Each VMA in the range in turn (Linux mprotect_fixup): split at the
    // range edges, take the new protection, and have the PTEs it maps
    // rewritten to match, all under this one mm lock hold (a fault or
    // fork never sees a VMA and its entries disagree). The TLB of the
    // range is flushed before the lock is dropped, also on an error.
    let r = mprotect_vmas(&mut map, &mm, start, end, prot);
    super::tlb::flush_tlb_mm_range(&mm, start, end, super::tlb::PAGE_SHIFT, false);
    #[cfg(feature = "mmcheck")]
    super::check::verify(&mm, &map, "mprotect");
    drop(map);
    r
}

/// Where the change of [addr, end) starts (Linux do_mprotect_pkey): the
/// first VMA meeting the range must hold `addr`, or, with
/// PROT_GROWSDOWN, be a stack VMA, the change starting at its start
fn mprotect_start(
    mm: &super::MmStruct,
    addr: u64,
    end: u64,
    grows: u32,
) -> Result<u64, KernelError> {
    let vma = mm
        .next_vma(addr)
        .and_then(|i| mm.get_vma(i))
        .filter(|v| v.start < end)
        .ok_or(KernelError::OutOfMemory)?;
    if grows & PROT_GROWSDOWN != 0 {
        if !vma.is_growsdown() {
            return Err(KernelError::InvalidArgument);
        }
        return Ok(vma.start);
    }
    if vma.start > addr {
        return Err(KernelError::OutOfMemory);
    }
    if grows & PROT_GROWSUP != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(addr)
}

/// End of the mapped run from `start` (inside a VMA) toward `end`: the
/// first hole, or `end`. What mprotect may change, so the 2MB pages
/// split ahead of it lie in VMAs (never past TASK_SIZE).
fn mapped_end(mm: &super::MmStruct, start: u64, end: u64) -> u64 {
    let mut at = start;
    while let Some(v) = mm.find_vma(at).filter(|_| at < end) {
        at = v.end;
    }
    at.min(end)
}

/// The VMA may take protection `prot` (Linux: VM_MAYWRITE / VM_MAYEXEC
/// of its file, decided at mmap; no write to a SHM_RDONLY attachment):
/// EACCES otherwise
fn prot_allowed(vma: &Vma, prot: u32) -> Result<(), KernelError> {
    if let Some(f) = &vma.file {
        file_prot_ok(f, prot & !vma.prot, vma.is_shared())?;
    }
    if prot & super::PROT_EXEC != 0 && vma.flags & super::vma::VM_NOMAYEXEC != 0 {
        return Err(KernelError::PermissionDenied);
    }
    if prot & PROT_WRITE != 0 && vma.shm.as_ref().is_some_and(|a| a.rdonly()) {
        return Err(KernelError::PermissionDenied);
    }
    if prot & PROT_WRITE != 0 && vma.flags & super::vma::VM_NOMAYWRITE != 0 {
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
    mm: &mut super::MmStruct,
    owner: &super::Mm,
    start: u64,
    end: u64,
    prot: u32,
) -> Result<(), KernelError> {
    let mut modified: Vec<usize> = Vec::new();
    let mut addr = start;
    let mut r = Ok(());
    while addr < end {
        let Some(idx) = mm.find_vma_index(addr) else {
            r = Err(KernelError::OutOfMemory);
            break;
        };
        match mprotect_fixup(mm, owner, idx, addr, end, prot) {
            Ok((i, e)) => {
                modified.push(i);
                addr = e;
            }
            Err(e) => {
                r = Err(e);
                break;
            }
        }
    }
    // Merging keeps each page's protection: VMAs and PTEs still agree
    for &i in modified.iter().rev() {
        mm.merge_adjacent(i);
    }
    r
}

/// The part of VMA `idx` from `addr` (inside it) to `end` takes `prot`:
/// split off, its PTEs rewritten. Returns its index and end.
fn mprotect_fixup(
    mm: &mut super::MmStruct,
    owner: &super::Mm,
    mut idx: usize,
    addr: u64,
    end: u64,
    prot: u32,
) -> Result<(usize, u64), KernelError> {
    let vma = mm.get_vma(idx).ok_or(KernelError::OutOfMemory)?;
    prot_allowed(vma, prot)?;
    if addr > vma.start {
        idx = mm.split_checked(idx, addr)?;
    }
    if mm.get_vma(idx).is_some_and(|v| end < v.end) {
        mm.split_checked(idx, end)?;
    }
    let vma = mm.get_vma_mut(idx).ok_or(KernelError::OutOfMemory)?;
    vma.prot = prot;
    use super::mprotect::WriteUpgrade;
    let up = match (vma.is_shared(), vma.wants_writenotify()) {
        (true, false) => WriteUpgrade::Shared,
        (true, true) => WriteUpgrade::Dirty,
        (false, _) => WriteUpgrade::Private,
    };
    let (s, e) = (vma.start, vma.end);
    let t = super::pgtable::PgTables::new(owner, mm);
    super::mprotect::change_protection(owner, t, s, e, prot, up);
    Ok((idx, e))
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
    let mm = crate::task::percpu::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    msync_vmas(&mm, addr, end, flags)
}

/// The msync walk over [start, end) (Linux msync): VMA by VMA, looked up
/// again after each writeback, as the mm lock was dropped for it
fn msync_vmas(mm: &super::Mm, mut start: u64, end: u64, flags: i32) -> Result<(), KernelError> {
    let mut unmapped = false;
    while start < end {
        let file = {
            let map = mm.mmap_read();
            let vma = map
                .next_vma(start)
                .and_then(|i| map.get_vma(i))
                .ok_or(KernelError::OutOfMemory)?;
            if start < vma.start {
                if flags == MS_ASYNC || vma.start >= end {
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
            let s = start.max(vma.start);
            let fstart = vma.offset + (s - vma.start);
            let fend = fstart + (end.min(vma.end) - s) - 1;
            start = vma.end;
            vma.file
                .clone()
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
    // Validate flags
    let may_move = flags & MREMAP_MAYMOVE != 0;
    let fixed = flags & MREMAP_FIXED != 0;
    let dontunmap = flags & MREMAP_DONTUNMAP != 0;

    // Check for invalid flag combinations
    let valid_flags = MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP;
    if flags & !valid_flags != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // MREMAP_FIXED implies MREMAP_MAYMOVE (Linux behavior)
    if fixed && !may_move {
        return Err(KernelError::InvalidArgument);
    }

    // MREMAP_DONTUNMAP requires MREMAP_MAYMOVE
    if dontunmap && !may_move {
        return Err(KernelError::InvalidArgument);
    }

    // Validate address alignment
    if old_addr & (PAGE_SIZE - 1) != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Lengths at most TASK_SIZE once page-aligned, the new one not zero
    // (Linux check_mremap_params; rounding cannot wrap below that)
    if new_len == 0 || new_len > super::TASK_SIZE || old_len > super::TASK_SIZE {
        return Err(KernelError::InvalidArgument);
    }
    let old_len = page_align(old_len);
    let new_len_aligned = page_align(new_len);

    // old_len == 0 (a deprecated duplicate of a shared mapping): EINVAL
    if old_len == 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Check for overflow
    if old_addr.checked_add(old_len).is_none() {
        return Err(KernelError::InvalidArgument);
    }

    // MREMAP_FIXED: validate new_addr
    if fixed {
        if new_addr & (PAGE_SIZE - 1) != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // The new range must not overlap the old one (Linux
        // vrm_overlaps, MREMAP_DONTUNMAP included) and must end in
        // user space
        let new_end = new_addr
            .checked_add(new_len_aligned)
            .ok_or(KernelError::InvalidArgument)?;
        if (new_end > old_addr && new_addr < old_addr + old_len) || new_end > super::TASK_SIZE {
            return Err(KernelError::InvalidArgument);
        }
        super::check_fixed(new_addr, new_len_aligned)?;
    }

    // MREMAP_DONTUNMAP requires old_len == new_len
    if dontunmap && old_len != new_len_aligned {
        return Err(KernelError::InvalidArgument);
    }

    let mm = crate::task::percpu::current()
        .mm()
        .ok_or(KernelError::BadAddress)?;

    // VMAs unmapped or moved away: dropped after the lock on every return
    let mut gone: Vec<Vma> = Vec::new();
    let mut mm_guard = mm.mmap_write_killable()?;

    // The VMA containing old_addr must cover the old range (it may
    // start before old_addr: only the moves split it, Linux
    // vma_to_resize)
    let vma_idx = mm_guard
        .find_vma_index(old_addr)
        .ok_or(KernelError::BadAddress)?;
    // A shrink's unmapped tail may cross VMAs and gaps (Linux
    // check_prep_vma): only what stays must lie in the VMA
    let kept = old_addr + old_len.min(new_len_aligned);
    let vma_end = match mm_guard.get_vma(vma_idx) {
        Some(v) if v.end >= kept => v.end,
        _ => return Err(KernelError::BadAddress),
    };
    // A mapping that may not grow (Linux VM_DONTEXPAND: AIO's ring) is
    // kept by no MREMAP_DONTUNMAP (EINVAL, check_prep_vma) and grown by
    // no mremap (EFAULT, vma_to_resize)
    let dontexpand = mm_guard
        .get_vma(vma_idx)
        .is_some_and(|v| v.flags & super::vma::VM_DONTEXPAND != 0);
    if dontexpand && dontunmap {
        return Err(KernelError::InvalidArgument);
    }
    if dontexpand && new_len_aligned > page_align(old_len) {
        return Err(KernelError::BadAddress);
    }

    let moves = fixed || dontunmap;
    // Shrinking: the tail is unmapped like munmap (Linux do_vmi_munmap;
    // mremap_to shrinks before it moves): the VMA is split there, so no
    // VMA loses pages it still maps
    let mut old_len = old_len;
    if new_len_aligned < old_len
        && !mm_guard.may_unmap(old_addr + new_len_aligned, old_addr + old_len)
    {
        return Err(KernelError::OutOfMemory);
    }
    if new_len_aligned < old_len {
        gone = munmap_locked(
            &mut mm_guard,
            &mm,
            old_addr + new_len_aligned,
            old_addr + old_len,
        );
        old_len = new_len_aligned;
        if !moves {
            #[cfg(feature = "mmcheck")]
            super::check::verify(&mm, &mm_guard, "mremap shrink");
            drop(mm_guard);
            drop(gone);
            return Ok(old_addr);
        }
    }

    // RLIMIT_AS covers what the address space grows by: the growth, or
    // with MREMAP_DONTUNMAP the whole new range (the old one stays;
    // Linux vrm_calc_charge + may_expand_vm). A locked mapping that
    // grows also needs RLIMIT_MEMLOCK room (Linux mlock_future_ok)
    let charge = if dontunmap {
        new_len_aligned
    } else {
        new_len_aligned.saturating_sub(old_len)
    };
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_AS);
    let total = (mm_guard.total_vm() * PAGE_SIZE).saturating_add(charge);
    if charge > 0 && limit != crate::task::rlimit::RLIM_INFINITY && total > limit {
        return Err(KernelError::OutOfMemory);
    }
    let locked = mm_guard.get_vma(vma_idx).is_some_and(|v| v.is_locked());
    // What grows is faulted in, unless locked on fault (Linux
    // populate_vma_page_range skips VM_LOCKONFAULT)
    let populate = locked
        && mm_guard
            .get_vma(vma_idx)
            .is_some_and(|v| v.flags & super::vma::VM_LOCKONFAULT == 0);
    if locked && new_len_aligned > old_len && !memlock_ok(&mm_guard, new_len_aligned - old_len) {
        return Err(KernelError::WouldBlock);
    }

    if new_len_aligned > old_len {
        // Grow in place only where the old range ends its VMA (Linux
        // vrm_can_expand_in_place) and the new end stays in user space
        let new_end = old_addr.checked_add(new_len_aligned);
        if !moves
            && vma_end == old_addr + old_len
            && let Some(new_end) = new_end.filter(|&e| e <= super::TASK_SIZE)
            && mm_guard.try_expand_vma(vma_idx, new_end)
        {
            #[cfg(feature = "mmcheck")]
            super::check::verify(&mm, &mm_guard, "mremap expand");
            drop(mm_guard);
            if populate {
                populate_grown(old_addr, old_len, new_len_aligned);
            }
            return Ok(old_addr);
        }
        if !may_move {
            return Err(KernelError::OutOfMemory);
        }
    } else if !moves {
        // Same size, nothing to move
        return Ok(old_addr);
    }

    // A move may add up to three VMAs (Linux move_vma: refused within
    // 3 of vm.max_map_count)
    if mm_guard.map_count() + 3 >= super::MAX_MAP_COUNT.load(core::sync::atomic::Ordering::Relaxed)
    {
        return Err(KernelError::OutOfMemory);
    }
    // Move: MREMAP_FIXED unmaps its target first, in this same mm lock
    // hold; else a free range is found
    let target = if fixed {
        gone.extend(munmap_locked(
            &mut mm_guard,
            &mm,
            new_addr,
            new_addr + new_len_aligned,
        ));
        new_addr
    } else {
        mm_guard
            .find_free_area(new_len_aligned)
            .ok_or(KernelError::OutOfMemory)?
    };
    let (from, to) = ((old_addr, old_len), (target, new_len_aligned));
    move_mapping(&mut mm_guard, &mm, from, to, dontunmap, &mut gone)?;
    #[cfg(feature = "mmcheck")]
    super::check::verify(&mm, &mm_guard, "mremap move");
    drop(mm_guard);
    drop(gone);
    if populate {
        populate_grown(target, old_len, new_len_aligned);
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

/// `bytes` more of locked memory fit RLIMIT_MEMLOCK (or the task has
/// CAP_IPC_LOCK)
fn memlock_ok(mm: &super::MmStruct, bytes: u64) -> bool {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK);
    crate::task::capable(crate::task::CAP_IPC_LOCK)
        || limit == crate::task::rlimit::RLIM_INFINITY
        || (mm.locked_vm() * PAGE_SIZE).saturating_add(bytes) <= limit
}

/// The VMA starting at `old_addr` after mremap moved it: kept (now
/// empty) with MREMAP_DONTUNMAP, else removed into `gone`
fn move_vma_out(mm: &mut super::MmStruct, old_addr: u64, dontunmap: bool, gone: &mut Vec<Vma>) {
    let Some(idx) = mm.find_vma_exact(old_addr) else {
        return;
    };
    if dontunmap {
        // Kept with its backing (Linux): anonymous memory refaults zero
        // pages, a file or shared object its own pages; no longer locked
        // (dontunmap_complete)
        let Some(vma) = mm.get_vma(idx) else {
            return;
        };
        let locked = vma.is_locked();
        let pages = vma.size() / PAGE_SIZE;
        let flags = vma.flags & !VM_LOCKED_MASK;
        mm.set_flags(idx, flags);
        if locked {
            mm.sub_locked_vm(pages);
        }
    } else {
        gone.extend(mm.remove_vma(idx));
    }
}

/// Move the old range `from` (address, length) to `to` (address, new
/// length; Linux move_vma), mm lock held, the old range checked to lie
/// in one VMA and the new one unmapped. What the move needs is
/// allocated first (`mremap::move_prep`): ENOMEM leaves the old mapping
/// as it was. Then, under the same mm lock hold, the old range is split
/// into a VMA of its own, its copy inserted at the new address, the
/// entries moved into it (each page once, with its reference), and the
/// old VMA retired (kept empty with MREMAP_DONTUNMAP).
fn move_mapping(
    mm: &mut super::MmStruct,
    owner: &super::Mm,
    from: (u64, u64),
    to: (u64, u64),
    dontunmap: bool,
    gone: &mut Vec<Vma>,
) -> Result<(), KernelError> {
    let ((old_addr, old_len), (new_addr, new_len)) = (from, to);
    let t = super::pgtable::PgTables::new(owner, mm);
    let mut alloc = |va| t.pte_alloc(owner, va).is_some();
    super::mremap::move_prep(owner, t, old_addr, new_addr, old_len, &mut alloc)?;
    // The file's own say on the move (Linux vm_ops->mremap: AIO's ring
    // takes its new address as the context id), before anything moves
    if let Some(f) = mm
        .find_vma_index(old_addr)
        .and_then(|i| mm.get_vma(i))
        .and_then(|v| v.file.clone())
    {
        f.f_op.mremap(&f, owner, new_addr, new_len)?;
    }
    mm.split_at(old_addr);
    mm.split_at(old_addr + old_len);
    let mut new_vma = mm
        .find_vma_exact(old_addr)
        .and_then(|i| mm.get_vma(i))
        .ok_or(KernelError::BadAddress)?
        .clone();
    new_vma.start = new_addr;
    new_vma.end = new_addr + new_len;
    // The signal return page moved (Linux special_mapping_mremap ->
    // vdso_mremap)
    if new_vma.flags & super::VM_SIGPAGE != 0 {
        owner.set_sigpage(new_addr);
    }
    // The lock moves with the mapping (Linux: locked_vm charged to the
    // new VMA)
    if new_vma.is_locked() {
        mm.add_locked_vm(new_len / PAGE_SIZE);
    }
    let inode = new_vma.inode();
    let anon_vma = new_vma.anon_vma.clone();
    // The copy is linked first and the old VMA retired only after the
    // entries moved, with rmap locks held across the move (Linux
    // move_vma: copy_vma, move_page_tables under take_rmap_locks, then
    // the old range unmapped): a truncate or reclaim walking rmap always
    // finds the entries, at the old address or the new
    mm.insert_vma(new_vma);
    mm.add_total_vm(new_len / PAGE_SIZE);
    {
        let _rmap = inode.as_ref().map(|i| i.i_mapping().i_mmap.lock_write());
        let _anon_rmap = anon_vma.as_ref().map(|av| av.lock_write());
        let t = super::pgtable::PgTables::new(owner, mm);
        super::mremap::move_ptes(owner, t, old_addr, new_addr, old_len);
    }
    move_vma_out(mm, old_addr, dontunmap, gone);
    if let Some(idx) = mm.find_vma_exact(new_addr) {
        mm.merge_adjacent(idx);
    }
    if !dontunmap {
        // The old range's tables, now empty (Linux move_vma unmaps it)
        let mut tlb = super::gather::Gather::new(owner);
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
    let mm = crate::task::percpu::current()
        .mm()
        .ok_or(KernelError::OutOfMemory)?;
    mincore_chunks(&mm, addr, pages, vec.addr())
}

/// Fill `vec` for `pages` pages from `addr`, chunk by chunk
fn mincore_chunks(
    mm: &super::Mm,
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
    mm: &super::Mm,
    addr: u64,
    pages: u64,
    buf: &mut [u8],
) -> Result<usize, KernelError> {
    let map = mm.mmap_read_killable()?;
    let vma = map.find_vma(addr).ok_or(KernelError::OutOfMemory)?;
    let end = vma.end.min(addr + pages * PAGE_SIZE);
    let n = ((end - addr) / PAGE_SIZE) as usize;
    let t = super::pgtable::PgTables::new(mm, &map);
    for (i, b) in buf[..n].iter_mut().enumerate() {
        *b = u8::from(super::memory::resident(t, addr + i as u64 * PAGE_SIZE));
    }
    Ok(n)
}
