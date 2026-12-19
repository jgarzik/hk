//! Memory management and NUMA policy

use crate::arch::*;
use crate::types::*;
use core::ffi::CStr;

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

#[inline(always)]
pub fn sys_mmap(addr: u64, length: u64, prot: u32, flags: u32, fd: i32, offset: u64) -> i64 {
    unsafe { syscall!(SYS_MMAP, addr, length, prot, flags, fd, offset) }
}

#[inline(always)]
pub fn sys_memfd_create(name: &CStr, flags: u32) -> i64 {
    unsafe { syscall!(SYS_MEMFD_CREATE, name, flags) }
}

#[inline(always)]
pub fn sys_mprotect(addr: u64, len: u64, prot: u32) -> i64 {
    unsafe { syscall!(SYS_MPROTECT, addr, len, prot) }
}

#[inline(always)]
pub fn sys_munmap(addr: u64, length: u64) -> i64 {
    unsafe { syscall!(SYS_MUNMAP, addr, length) }
}

#[inline(always)]
pub fn sys_brk(addr: u64) -> i64 {
    unsafe { syscall!(SYS_BRK, addr) }
}

#[inline(always)]
pub fn sys_mlock(addr: u64, len: u64) -> i64 {
    unsafe { syscall!(SYS_MLOCK, addr, len) }
}

#[inline(always)]
pub fn sys_mlock2(addr: u64, len: u64, flags: i32) -> i64 {
    unsafe { syscall!(SYS_MLOCK2, addr, len, flags) }
}

#[inline(always)]
pub fn sys_munlock(addr: u64, len: u64) -> i64 {
    unsafe { syscall!(SYS_MUNLOCK, addr, len) }
}

#[inline(always)]
pub fn sys_mlockall(flags: i32) -> i64 {
    unsafe { syscall!(SYS_MLOCKALL, flags) }
}

#[inline(always)]
pub fn sys_munlockall() -> i64 {
    unsafe { syscall!(SYS_MUNLOCKALL) }
}

#[inline(always)]
pub fn sys_msync(addr: u64, length: u64, flags: i32) -> i64 {
    unsafe { syscall!(SYS_MSYNC, addr, length, flags) }
}

#[inline(always)]
pub fn sys_mincore(addr: u64, length: u64, vec: *mut u8) -> i64 {
    unsafe { syscall!(SYS_MINCORE, addr, length, vec) }
}

#[inline(always)]
pub fn sys_madvise(addr: u64, length: u64, advice: i32) -> i64 {
    unsafe { syscall!(SYS_MADVISE, addr, length, advice) }
}

#[inline(always)]
pub fn sys_mremap(old_addr: u64, old_len: u64, new_len: u64, flags: u32, new_addr: u64) -> i64 {
    unsafe { syscall!(SYS_MREMAP, old_addr, old_len, new_len, flags, new_addr) }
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
    policy: *mut i32,
    nodemask: *mut u64,
    maxnode: u64,
    addr: u64,
    flags: u64,
) -> i64 {
    unsafe { syscall!(SYS_GET_MEMPOLICY, policy, nodemask, maxnode, addr, flags) }
}

/// set_mempolicy - Set NUMA memory policy for process
///
/// # Arguments
/// * `mode` - Policy mode (MPOL_DEFAULT, MPOL_BIND, etc.)
/// * `nodemask` - Pointer to node mask
/// * `maxnode` - Size of nodemask in bits
#[inline(always)]
pub fn sys_set_mempolicy(mode: i32, nodemask: *const u64, maxnode: u64) -> i64 {
    unsafe { syscall!(SYS_SET_MEMPOLICY, mode, nodemask, maxnode) }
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
    nodemask: *const u64,
    maxnode: u64,
    flags: u32,
) -> i64 {
    unsafe { syscall!(SYS_MBIND, start, len, mode, nodemask, maxnode, flags) }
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
    old_nodes: *const u64,
    new_nodes: *const u64,
) -> i64 {
    unsafe { syscall!(SYS_MIGRATE_PAGES, pid, maxnode, old_nodes, new_nodes) }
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
    nr_pages: u64,
    pages: *const u64,
    nodes: *const i32,
    status: *mut i32,
    flags: i32,
) -> i64 {
    unsafe { syscall!(SYS_MOVE_PAGES, pid, nr_pages, pages, nodes, status, flags) }
}

/// membarrier(cmd, flags, cpu_id) - memory barrier across threads
#[inline(always)]
pub fn sys_membarrier(cmd: i32, flags: u32, cpu_id: i32) -> i64 {
    unsafe { syscall!(SYS_MEMBARRIER, cmd, flags, cpu_id) }
}

/// process_vm_readv - Read from another process's memory
///
/// # Arguments
/// * `pid` - Target process ID
/// * `local_iov` - Pointer to local iovec array (destination buffers)
/// * `liovcnt` - Number of local iovecs
/// * `remote_iov` - Pointer to remote iovec array (source addresses in target)
/// * `riovcnt` - Number of remote iovecs
/// * `flags` - Reserved (must be 0)
///
/// # Returns
/// Total bytes read on success, negative error code on failure
#[inline(always)]
pub fn sys_process_vm_readv(
    pid: i32,
    local_iov: *const IoVec,
    liovcnt: u64,
    remote_iov: *const IoVec,
    riovcnt: u64,
    flags: u64,
) -> i64 {
    unsafe {
        syscall!(
            SYS_PROCESS_VM_READV,
            pid,
            local_iov,
            liovcnt,
            remote_iov,
            riovcnt,
            flags
        )
    }
}

/// process_vm_writev - Write to another process's memory
///
/// # Arguments
/// * `pid` - Target process ID
/// * `local_iov` - Pointer to local iovec array (source buffers)
/// * `liovcnt` - Number of local iovecs
/// * `remote_iov` - Pointer to remote iovec array (destination addresses in target)
/// * `riovcnt` - Number of remote iovecs
/// * `flags` - Reserved (must be 0)
///
/// # Returns
/// Total bytes written on success, negative error code on failure
#[inline(always)]
pub fn sys_process_vm_writev(
    pid: i32,
    local_iov: *const IoVec,
    liovcnt: u64,
    remote_iov: *const IoVec,
    riovcnt: u64,
    flags: u64,
) -> i64 {
    unsafe {
        syscall!(
            SYS_PROCESS_VM_WRITEV,
            pid,
            local_iov,
            liovcnt,
            remote_iov,
            riovcnt,
            flags
        )
    }
}
