//! Memory management and NUMA policy

use crate::arch::*;
use crate::buf::{IoIn, IoOut, Pod, Remote};
use crate::types::{MAP_FIXED, MAP_FIXED_NOREPLACE};
use core::ffi::CStr;
use core::ptr;

/// membarrier command constants
pub const MEMBARRIER_CMD_QUERY: i32 = 0;
pub const MEMBARRIER_CMD_GLOBAL: i32 = 1 << 0;
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED: i32 = 1 << 3;
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: i32 = 1 << 4;
pub const MEMBARRIER_CMD_GLOBAL_EXPEDITED: i32 = 1 << 1;
pub const MEMBARRIER_CMD_REGISTER_GLOBAL_EXPEDITED: i32 = 1 << 2;
pub const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 5;
pub const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: i32 = 1 << 6;
pub const MEMBARRIER_CMD_GET_REGISTRATIONS: i32 = 1 << 9;
pub const MEMBARRIER_CMD_FLAG_CPU: u32 = 1 << 0;

/// mmap that replaces nothing: without MAP_FIXED
#[inline(always)]
pub fn sys_mmap(addr: u64, length: u64, prot: u32, flags: u32, fd: i32, offset: u64) -> i64 {
    assert!(flags & MAP_FIXED == 0 || flags & MAP_FIXED_NOREPLACE != 0);
    // SAFETY: goes to a range that was free, so nothing refers to it
    unsafe { syscall!(SYS_MMAP, addr, length, prot, flags, fd, offset) }
}

#[inline(always)]
pub fn sys_memfd_create(name: &CStr, flags: u32) -> i64 {
    // SAFETY: a live string
    unsafe { syscall!(SYS_MEMFD_CREATE, name, flags) }
}

/// # Safety
/// No reference to the range exists that the protection would not allow.
#[inline(always)]
pub unsafe fn sys_mprotect(addr: u64, len: u64, prot: u32) -> i64 {
    // SAFETY: the caller's contract
    unsafe { syscall!(SYS_MPROTECT, addr, len, prot) }
}

/// # Safety
/// Nothing refers to the range or uses it from here on.
#[inline(always)]
pub unsafe fn sys_munmap(addr: u64, length: u64) -> i64 {
    // SAFETY: the caller's contract
    unsafe { syscall!(SYS_MUNMAP, addr, length) }
}

/// The heap of a program without an allocator: what is between the break at
/// its start and the break now, for a test of brk itself
pub struct Heap {
    start: u64,
    end: u64,
}

impl Heap {
    /// # Safety
    /// Nothing else in the program uses the heap from the break now on while
    /// the value lives.
    pub unsafe fn take() -> Self {
        let end = Self::end().cast_unsigned();
        Self { start: end, end }
    }

    /// brk(0): where the heap ends
    pub fn end() -> i64 {
        // SAFETY: no heap starts at 0, so this only asks
        unsafe { syscall!(SYS_BRK, 0u64) }
    }

    /// brk(addr): move the end, or, if that cannot be, only return it;
    /// `addr` is not inside what was the heap before this value
    pub fn brk(&mut self, addr: u64) -> i64 {
        assert!(addr >= self.start || addr <= 4096);
        // SAFETY: only the part of the heap that is this value's changes
        let r = unsafe { syscall!(SYS_BRK, addr) };
        self.end = r.cast_unsigned();
        r
    }

    fn at<T: Pod>(&self, addr: u64) -> *mut T {
        let end = addr.checked_add(size_of::<T>() as u64);
        assert!(addr >= self.start && end.is_some_and(|e| e <= self.end));
        let p: *mut T = ptr::with_exposed_provenance_mut(addr as usize);
        assert!(p.is_aligned());
        p
    }

    pub fn get<T: Pod + Copy>(&self, addr: u64) -> T {
        // SAFETY: in this value's heap, aligned, and any bytes are a `T`
        unsafe { self.at::<T>(addr).read_volatile() }
    }

    pub fn put<T: Pod + Copy>(&self, addr: u64, v: T) {
        // SAFETY: in this value's heap, aligned, and not referred to
        unsafe { self.at::<T>(addr).write_volatile(v) }
    }
}

#[inline(always)]
pub fn sys_mlock(addr: u64, len: u64) -> i64 {
    // SAFETY: takes numbers only, and changes no content
    unsafe { syscall!(SYS_MLOCK, addr, len) }
}

#[inline(always)]
pub fn sys_mlock2(addr: u64, len: u64, flags: i32) -> i64 {
    // SAFETY: takes numbers only, and changes no content
    unsafe { syscall!(SYS_MLOCK2, addr, len, flags) }
}

#[inline(always)]
pub fn sys_munlock(addr: u64, len: u64) -> i64 {
    // SAFETY: takes numbers only, and changes no content
    unsafe { syscall!(SYS_MUNLOCK, addr, len) }
}

#[inline(always)]
pub fn sys_mlockall(flags: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_MLOCKALL, flags) }
}

#[inline(always)]
pub fn sys_munlockall() -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_MUNLOCKALL) }
}

#[inline(always)]
pub fn sys_msync(addr: u64, length: u64, flags: i32) -> i64 {
    // SAFETY: takes numbers only, and changes no content
    unsafe { syscall!(SYS_MSYNC, addr, length, flags) }
}

#[inline(always)]
pub fn sys_mincore(addr: u64, length: u64, vec: &mut [u8]) -> i64 {
    assert!(length.div_ceil(4096) <= vec.len() as u64);
    // SAFETY: `vec` has a byte for each page
    unsafe { syscall!(SYS_MINCORE, addr, length, vec.as_mut_ptr()) }
}

/// # Safety
/// Nothing relies on the range's content, if the advice changes it.
#[inline(always)]
pub unsafe fn sys_madvise(addr: u64, length: u64, advice: i32) -> i64 {
    // SAFETY: the caller's contract
    unsafe { syscall!(SYS_MADVISE, addr, length, advice) }
}

/// # Safety
/// Nothing refers to or uses the old range, or with MREMAP_FIXED what is at
/// the new one, from here on.
#[inline(always)]
pub unsafe fn sys_mremap(
    old_addr: u64,
    old_len: u64,
    new_len: u64,
    flags: u32,
    new_addr: u64,
) -> i64 {
    // SAFETY: the caller's contract
    unsafe { syscall!(SYS_MREMAP, old_addr, old_len, new_len, flags, new_addr) }
}

/// Whether `mask` has the `maxnode` - 1 bits the kernel uses of it, or it
/// refuses the count (none, or more than a page of bits)
fn holds(mask: &[u64], maxnode: u64) -> bool {
    let bits = maxnode.wrapping_sub(1);
    bits > 4096 * 8 || bits.div_ceil(64) <= mask.len() as u64
}

/// NULL for `None`
fn nodes(mask: Option<&[u64]>, maxnode: u64) -> *const u64 {
    mask.map_or(ptr::null(), |m| {
        assert!(holds(m, maxnode));
        m.as_ptr()
    })
}

/// get_mempolicy - Get NUMA memory policy
///
/// # Arguments
/// * `policy` - Output pointer for policy mode (can be null)
/// * `nodemask` - Output pointer for node mask (can be null)
/// * `maxnode` - Size of nodemask in bits
/// * `addr` - Address for MPOL_F_ADDR lookup
/// * `flags` - MPOL_F_NODE, MPOL_F_ADDR, MPOL_F_MEMS_ALLOWED
#[inline(always)]
pub fn sys_get_mempolicy(
    policy: &mut i32,
    nodemask: Option<&mut [u64]>,
    maxnode: u64,
    addr: u64,
    flags: u64,
) -> i64 {
    let mask = nodemask.map_or(ptr::null_mut(), |m| {
        assert!(holds(m, maxnode));
        m.as_mut_ptr()
    });
    // SAFETY: `maxnode` is checked against the mask
    unsafe { syscall!(SYS_GET_MEMPOLICY, policy, mask, maxnode, addr, flags) }
}

/// set_mempolicy - Set NUMA memory policy for process
///
/// # Arguments
/// * `mode` - Policy mode (MPOL_DEFAULT, MPOL_BIND, etc.)
/// * `nodemask` - Pointer to node mask
/// * `maxnode` - Size of nodemask in bits
#[inline(always)]
pub fn sys_set_mempolicy(mode: i32, nodemask: Option<&[u64]>, maxnode: u64) -> i64 {
    let mask = nodes(nodemask, maxnode);
    // SAFETY: `maxnode` is checked against the mask
    unsafe { syscall!(SYS_SET_MEMPOLICY, mode, mask, maxnode) }
}

/// mbind - Set NUMA memory policy for a memory range
///
/// # Arguments
/// * `start` - Start address (page-aligned)
/// * `len` - Length of range
/// * `mode` - Policy mode
/// * `nodemask` - Pointer to node mask
/// * `maxnode` - Size of nodemask in bits
/// * `flags` - MPOL_MF_STRICT, MPOL_MF_MOVE, MPOL_MF_MOVE_ALL
#[inline(always)]
pub fn sys_mbind(
    start: u64,
    len: u64,
    mode: u64,
    nodemask: Option<&[u64]>,
    maxnode: u64,
    flags: u32,
) -> i64 {
    let mask = nodes(nodemask, maxnode);
    // SAFETY: `maxnode` is checked against the mask
    unsafe { syscall!(SYS_MBIND, start, len, mode, mask, maxnode, flags) }
}

/// migrate_pages - Migrate pages between NUMA nodes
///
/// # Arguments
/// * `pid` - Target process ID (0 = current)
/// * `maxnode` - Maximum node number + 1
/// * `old_nodes` - Pointer to old nodes bitmask
/// * `new_nodes` - Pointer to new nodes bitmask
#[inline(always)]
pub fn sys_migrate_pages(
    pid: i64,
    maxnode: u64,
    old_nodes: Option<&[u64]>,
    new_nodes: Option<&[u64]>,
) -> i64 {
    let (old, new) = (nodes(old_nodes, maxnode), nodes(new_nodes, maxnode));
    // SAFETY: `maxnode` is checked against the mask
    unsafe { syscall!(SYS_MIGRATE_PAGES, pid, maxnode, old, new) }
}

/// move_pages - Move pages to specific NUMA nodes
///
/// # Arguments
/// * `pid` - Target process ID (0 = current)
/// * `nr_pages` - Number of pages
/// * `pages` - Array of page addresses
/// * `nodes` - Array of target nodes (or NULL for query)
/// * `status` - Array for status output
/// * `flags` - MPOL_MF_MOVE or MPOL_MF_MOVE_ALL
#[inline(always)]
pub fn sys_move_pages(
    pid: i64,
    pages: &[u64],
    nodes: Option<&[i32]>,
    status: &mut [i32],
    flags: i32,
) -> i64 {
    let n = pages.len();
    assert!(status.len() >= n && nodes.is_none_or(|l| l.len() >= n));
    let nodes = nodes.map_or(ptr::null(), <[i32]>::as_ptr);
    // SAFETY: every list has an entry for each page
    unsafe {
        syscall!(
            SYS_MOVE_PAGES,
            pid,
            n,
            pages.as_ptr(),
            nodes,
            status.as_mut_ptr(),
            flags
        )
    }
}

/// membarrier(cmd, flags, cpu_id) - memory barrier across threads
#[inline(always)]
pub fn sys_membarrier(cmd: i32, flags: u32, cpu_id: i32) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_MEMBARRIER, cmd, flags, cpu_id) }
}

/// process_vm_readv: `remote` of process `pid` into `local`; `flags` must be 0
#[inline(always)]
pub fn sys_process_vm_readv(
    pid: i32,
    local: &mut [IoOut<'_>],
    remote: &[Remote],
    flags: u64,
) -> i64 {
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe {
        syscall!(
            SYS_PROCESS_VM_READV,
            pid,
            local.as_mut_ptr(),
            local.len(),
            remote.as_ptr(),
            remote.len(),
            flags
        )
    }
}

/// process_vm_writev: `local` into `remote` of process `pid`; `flags` must
/// be 0
///
/// # Safety
/// If `pid` shares this process's memory, no reference to the bytes of
/// `remote` exists, and the bytes written are valid for what is there.
#[inline(always)]
pub unsafe fn sys_process_vm_writev(
    pid: i32,
    local: &[IoIn<'_>],
    remote: &[Remote],
    flags: u64,
) -> i64 {
    // SAFETY: `Src`'s contract covers the memory passed, the caller's the remote side
    unsafe {
        syscall!(
            SYS_PROCESS_VM_WRITEV,
            pid,
            local.as_ptr(),
            local.len(),
            remote.as_ptr(),
            remote.len(),
            flags
        )
    }
}
