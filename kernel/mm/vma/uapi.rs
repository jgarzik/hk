//! Linux UAPI constants for memory-management syscalls (`mmap`, `mprotect`,
//! `madvise`, `msync`, `mremap`, `mlock`).
//!
//! These raw bit values are strictly scoped to the syscall boundary and
//! translated once into kernel-internal [`super::Prot`] and [`super::VmFlags`]
//! (or [`super::MmapFlags`]) at entry points. Never store raw `MAP_*` or
//! `PROT_*` values directly on [`super::Vma`].

// ============================================================================
// Protection flags (Linux PROT_*)
// ============================================================================

/// No access (`PROT_NONE`)
#[cfg_attr(not(test), expect(dead_code, reason = "Linux uapi constant"))]
pub const PROT_NONE: u32 = 0;
/// Pages may be read
pub const PROT_READ: u32 = 1;
/// Pages may be written
pub const PROT_WRITE: u32 = 2;
/// Pages may be executed
pub const PROT_EXEC: u32 = 4;
/// Page may be used for atomic operations (futex); Linux accepts as a no-op on x86-64/aarch64
pub const PROT_SEM: u32 = 0x8;
/// `mprotect`: extend change to start of a `GROWSDOWN` VMA
pub const PROT_GROWSDOWN: u32 = 0x0100_0000;
/// `mprotect`: extend change to end of a `GROWSUP` VMA (always `EINVAL` on x86-64/aarch64)
pub const PROT_GROWSUP: u32 = 0x0200_0000;

// ============================================================================
// Map flags (Linux MAP_*)
// ============================================================================

pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
/// Like `MAP_SHARED` but validates unknown flags (required for `MAP_SYNC`)
pub const MAP_SHARED_VALIDATE: u32 = 0x03;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;
/// Stack-like segment that grows downward on page faults
pub const MAP_GROWSDOWN: u32 = 0x0100;
/// Deprecated; ignored for Linux ABI compatibility
pub const MAP_DENYWRITE: u32 = 0x0800;
/// Deprecated; ignored for Linux ABI compatibility
pub const MAP_EXECUTABLE: u32 = 0x1000;
/// Lock pages in memory
pub const MAP_LOCKED: u32 = 0x2000;
/// Do not reserve swap space for this mapping
pub const MAP_NORESERVE: u32 = 0x4000;
/// Prefault page tables immediately after `mmap`
pub const MAP_POPULATE: u32 = 0x8000;
/// Do not block on I/O when combined with `MAP_POPULATE` (skips populate)
pub const MAP_NONBLOCK: u32 = 0x10000;
/// Hint for stack allocation (accepted as no-op)
pub const MAP_STACK: u32 = 0x20000;
/// Huge TLB pages (accepted/ignored on non-hugetlb paths)
pub const MAP_HUGETLB: u32 = 0x40000;
/// Synchronous page faults for DAX mappings (`EOPNOTSUPP` with `MAP_SHARED_VALIDATE`)
#[cfg_attr(not(test), expect(dead_code, reason = "Linux uapi constant"))]
pub const MAP_SYNC: u32 = 0x80000;
/// Like `MAP_FIXED` but fails with `EEXIST` instead of unmapping
pub const MAP_FIXED_NOREPLACE: u32 = 0x100000;

/// Legacy `MAP_*` flags accepted by `MAP_SHARED_VALIDATE` (Linux `LEGACY_MAP_MASK`).
/// Excludes `MAP_SYNC` (no DAX support) and all unknown bits.
pub const LEGACY_MAP_MASK: u32 = MAP_SHARED_VALIDATE
    | MAP_FIXED
    | MAP_ANONYMOUS
    | MAP_GROWSDOWN
    | MAP_DENYWRITE
    | MAP_EXECUTABLE
    | MAP_LOCKED
    | MAP_NORESERVE
    | MAP_POPULATE
    | MAP_NONBLOCK
    | MAP_STACK
    | MAP_HUGETLB
    | MAP_FIXED_NOREPLACE;

/// Return value for failed `mmap`
#[expect(dead_code, reason = "Linux uapi constant")]
pub const MAP_FAILED: i64 = -1;

// ============================================================================
// msync flags (Linux MS_*)
// ============================================================================

/// Schedule write without waiting (no-op in modern Linux)
pub const MS_ASYNC: i32 = 1;
/// Invalidate cached pages
pub const MS_INVALIDATE: i32 = 2;
/// Synchronously write dirty pages to disk
pub const MS_SYNC: i32 = 4;

// ============================================================================
// madvise flags (Linux MADV_*)
// ============================================================================

/// No special treatment (default)
pub const MADV_NORMAL: i32 = 0;
/// Expect random page references
pub const MADV_RANDOM: i32 = 1;
/// Expect sequential page references
pub const MADV_SEQUENTIAL: i32 = 2;
/// Will need these pages soon (prefault)
pub const MADV_WILLNEED: i32 = 3;
/// Don't need these pages (zap and free)
pub const MADV_DONTNEED: i32 = 4;
/// Mark pages as lazily freeable
pub const MADV_FREE: i32 = 8;
/// Remove pages (punch hole in file)
pub const MADV_REMOVE: i32 = 9;
/// Don't copy this VMA on fork
pub const MADV_DONTFORK: i32 = 10;
/// Undo `MADV_DONTFORK`
pub const MADV_DOFORK: i32 = 11;
/// Mark region suitable for transparent huge pages
pub const MADV_HUGEPAGE: i32 = 14;
/// Mark region unsuitable for transparent huge pages
pub const MADV_NOHUGEPAGE: i32 = 15;
/// Exclude from core dumps
pub const MADV_DONTDUMP: i32 = 16;
/// Undo `MADV_DONTDUMP`
pub const MADV_DODUMP: i32 = 17;
/// Zero this VMA in child on fork
pub const MADV_WIPEONFORK: i32 = 18;
/// Undo `MADV_WIPEONFORK`
pub const MADV_KEEPONFORK: i32 = 19;
/// Deactivate pages (LRU demotion hint)
pub const MADV_COLD: i32 = 20;
/// Reclaim pages (proactive memory reclaim hint)
pub const MADV_PAGEOUT: i32 = 21;

// ============================================================================
// mremap flags (Linux MREMAP_*)
// ============================================================================

/// Allow kernel to move mapping if it cannot resize in place
pub const MREMAP_MAYMOVE: u32 = 1;
/// Move to exact `new_addr` (requires `MREMAP_MAYMOVE`)
pub const MREMAP_FIXED: u32 = 2;
/// Keep original mapping after move (requires `old_len == new_len` and `MREMAP_MAYMOVE`)
pub const MREMAP_DONTUNMAP: u32 = 4;

// ============================================================================
// mlock / mlockall flags (Linux MLOCK_* / MCL_*)
// ============================================================================

/// `mlock2`: lock pages in range after they are faulted in (deferred locking)
pub const MLOCK_ONFAULT: i32 = 0x01;
/// `mlockall`: lock all current mappings
pub const MCL_CURRENT: i32 = 1;
/// `mlockall`: lock all future mappings
pub const MCL_FUTURE: i32 = 2;
/// `mlockall`: lock pages on fault (deferred locking)
pub const MCL_ONFAULT: i32 = 4;
