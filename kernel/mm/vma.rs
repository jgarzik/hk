//! Virtual Memory Area (VMA) implementation
//!
//! Describes contiguous regions of virtual memory in a process's address space.

use alloc::sync::Arc;

use crate::fs::FileRef;
use crate::mm::anon_vma::AnonVma;

/// Protection flags - Linux PROT_* values
pub const PROT_NONE: u32 = 0;
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;
/// PROT_SEM - page may be used for atomic operations (futex)
/// Linux accepts this flag but it's a no-op on x86-64/aarch64
pub const PROT_SEM: u32 = 0x8;
/// PROT_GROWSDOWN - mprotect: extend change to start of growsdown VMA
pub const PROT_GROWSDOWN: u32 = 0x0100_0000;
/// PROT_GROWSUP - mprotect: extend change to end of growsup VMA
/// Note: Always fails with EINVAL on x86-64/aarch64 (no VM_GROWSUP VMAs)
pub const PROT_GROWSUP: u32 = 0x0200_0000;

/// Map flags - Linux MAP_* values
pub const MAP_SHARED: u32 = 0x01;
pub const MAP_PRIVATE: u32 = 0x02;
pub const MAP_FIXED: u32 = 0x10;
pub const MAP_ANONYMOUS: u32 = 0x20;
/// MAP_GROWSDOWN - stack-like segment that grows downward on page faults
pub const MAP_GROWSDOWN: u32 = 0x0100;
/// MAP_DENYWRITE - ignored for Linux ABI compatibility (deprecated)
/// Linux kernel explicitly ignores this flag (see include/linux/mman.h)
pub const MAP_DENYWRITE: u32 = 0x0800;
/// MAP_EXECUTABLE - ignored for Linux ABI compatibility (deprecated)
/// Linux kernel explicitly ignores this flag (see include/linux/mman.h)
pub const MAP_EXECUTABLE: u32 = 0x1000;
/// MAP_LOCKED - lock pages in memory (Linux mman.h value)
/// Note: Same value as VM_LOCKED (0x2000) - Linux uses calc_vm_flag_bits() for identity mapping
pub const MAP_LOCKED: u32 = 0x2000;
/// MAP_POPULATE - prefault page tables (populate pages immediately after mmap)
pub const MAP_POPULATE: u32 = 0x8000;
/// MAP_NONBLOCK - don't block on I/O when used with MAP_POPULATE
/// When combined with MAP_POPULATE, the populate step is skipped
pub const MAP_NONBLOCK: u32 = 0x10000;
/// MAP_STACK - hint for stack allocation (no-op in hk, no THP support)
/// Linux uses this to set VM_NOHUGEPAGE when transparent huge pages are enabled
pub const MAP_STACK: u32 = 0x20000;
/// MAP_FIXED_NOREPLACE - like MAP_FIXED but fails with EEXIST instead of unmapping
/// Safer alternative to MAP_FIXED that doesn't silently replace existing mappings
pub const MAP_FIXED_NOREPLACE: u32 = 0x100000;
/// MAP_NORESERVE - don't reserve swap space for this mapping
/// Allows large sparse mappings without requiring swap reservation upfront
pub const MAP_NORESERVE: u32 = 0x4000;
/// MAP_HUGETLB - use huge TLB pages (implemented via THP support)
pub const MAP_HUGETLB: u32 = 0x40000;
/// MAP_SYNC - perform synchronous page faults for DAX mappings
/// Requires DAX filesystem support; returns EOPNOTSUPP without it
pub const MAP_SYNC: u32 = 0x80000;
/// MAP_SHARED_VALIDATE - like MAP_SHARED but validates unknown flags
/// Required for MAP_SYNC to work; with plain MAP_SHARED, unknown flags are ignored
pub const MAP_SHARED_VALIDATE: u32 = 0x03;

/// Return value for failed mmap
pub const MAP_FAILED: i64 = -1;

// ============================================================================
// VMA flags (internal kernel flags, stored in Vma.flags alongside MAP_*)
// These use higher bits to avoid conflict with MAP_* flags
// ============================================================================

/// Pages in this VMA are memory-locked (cannot be swapped out)
/// Matches Linux VM_LOCKED bit position
pub const VM_LOCKED: u32 = 0x2000;

/// Pages will be locked on fault (deferred locking for mlock2/MCL_ONFAULT)
/// Matches Linux VM_LOCKONFAULT bit position
pub const VM_LOCKONFAULT: u32 = 0x0001_0000;

/// Combined mask for all lock-related VMA flags
pub const VM_LOCKED_MASK: u32 = VM_LOCKED | VM_LOCKONFAULT;

/// VMA is backed by System V shared memory segment
/// Uses a high bit to avoid conflicts with standard flags
pub const VM_SHM: u32 = 0x0002_0000;

/// VMA is a shared mapping (MAP_SHARED)
/// This affects how page faults are handled - shared mappings
/// share the same physical pages and writes are visible to all
pub const VM_SHARED: u32 = 0x0004_0000;

/// VMA can expand downward on page faults (stack-like growth)
/// Set when MAP_GROWSDOWN is used during mmap
pub const VM_GROWSDOWN: u32 = 0x0008_0000;

/// VMA has random access pattern (madvise MADV_RANDOM)
pub const VM_RAND_READ: u32 = 0x0010_0000;

/// VMA has sequential access pattern (madvise MADV_SEQUENTIAL)
pub const VM_SEQ_READ: u32 = 0x0020_0000;

/// VMA should not be copied on fork (madvise MADV_DONTFORK)
pub const VM_DONTCOPY: u32 = 0x0040_0000;

/// mremap may not grow the mapping, nor keep it with MREMAP_DONTUNMAP
/// (Linux VM_DONTEXPAND: AIO's ring)
pub const VM_DONTEXPAND: u32 = 0x0000_0400;

/// Mappings whose pages are not ordinary memory, nor to be grown,
/// merged or inherited as such (Linux VM_SPECIAL: VM_IO, VM_DONTEXPAND,
/// VM_PFNMAP, VM_MIXEDMAP; hk has no VM_IO or VM_PFNMAP mappings)
pub const VM_SPECIAL: u32 = VM_DONTEXPAND | VM_MIXEDMAP;

/// VMA should not be included in core dumps (madvise MADV_DONTDUMP)
pub const VM_DONTDUMP: u32 = 0x0080_0000;

/// VMA explicitly allows transparent huge pages (madvise MADV_HUGEPAGE)
/// When set, the kernel will try to use 2MB pages for this VMA
pub const VM_HUGEPAGE: u32 = 0x0100_0000;

/// VMA explicitly prohibits transparent huge pages (madvise MADV_NOHUGEPAGE)
/// When set, the kernel will never use huge pages for this VMA
pub const VM_NOHUGEPAGE: u32 = 0x0200_0000;

/// VMA does not require swap reservation (MAP_NORESERVE)
/// Allows overcommit for this mapping without swap backing guarantee
pub const VM_NORESERVE: u32 = 0x0400_0000;

/// VMA should be zeroed in child on fork (madvise MADV_WIPEONFORK)
/// Useful for sensitive data that shouldn't be inherited
pub const VM_WIPEONFORK: u32 = 0x0800_0000;

/// A file mapping made from a noexec mount: never PROT_EXEC later (Linux
/// do_mmap clears VM_MAYEXEC, so mprotect is EACCES whatever the mount
/// becomes)
pub const VM_NOMAYEXEC: u32 = 0x1000_0000;

/// The signal return trampoline's page (arm64; Linux: the vDSO special
/// mapping), shown as [sigpage] in /proc/<pid>/maps
pub const VM_SIGPAGE: u32 = 0x2000_0000;

/// A read-only shared mapping of a write-sealed memfd: never PROT_WRITE
/// (Linux memfd_check_seals_mmap clears VM_MAYWRITE)
pub const VM_NOMAYWRITE: u32 = 0x4000_0000;

/// A driver's pages inserted at mmap (Linux VM_MIXEDMAP from
/// vm_insert_pages): fork copies the entries, nothing faults back in
/// (SIGBUS), it never merges with a neighbour
pub const VM_MIXEDMAP: u32 = 0x8000_0000;

// ============================================================================
// msync flags (MS_*)
// ============================================================================

/// MS_ASYNC - Schedule write but don't wait (no-op in modern Linux)
pub const MS_ASYNC: i32 = 1;

/// MS_INVALIDATE - Invalidate cached pages
pub const MS_INVALIDATE: i32 = 2;

/// MS_SYNC - Synchronously write dirty pages to disk
pub const MS_SYNC: i32 = 4;

// ============================================================================
// madvise flags (MADV_*)
// ============================================================================

/// MADV_NORMAL - No special treatment (default)
pub const MADV_NORMAL: i32 = 0;

/// MADV_RANDOM - Expect random page references
pub const MADV_RANDOM: i32 = 1;

/// MADV_SEQUENTIAL - Expect sequential page references
pub const MADV_SEQUENTIAL: i32 = 2;

/// MADV_WILLNEED - Will need these pages soon (prefault)
pub const MADV_WILLNEED: i32 = 3;

/// MADV_DONTNEED - Don't need these pages (zap and free)
pub const MADV_DONTNEED: i32 = 4;

/// MADV_FREE - Mark pages as lazily freeable (kernel may free them if needed)
pub const MADV_FREE: i32 = 8;

/// MADV_DONTFORK - Don't copy this VMA on fork
pub const MADV_DONTFORK: i32 = 10;

/// MADV_DOFORK - Do copy this VMA on fork (undo MADV_DONTFORK)
pub const MADV_DOFORK: i32 = 11;

/// MADV_DONTDUMP - Don't include in core dumps
pub const MADV_DONTDUMP: i32 = 16;

/// MADV_DODUMP - Include in core dumps (undo MADV_DONTDUMP)
pub const MADV_DODUMP: i32 = 17;

/// MADV_HUGEPAGE - Mark region as suitable for transparent huge pages
/// Linux value from include/uapi/asm-generic/mman-common.h
pub const MADV_HUGEPAGE: i32 = 14;

/// MADV_NOHUGEPAGE - Mark region as unsuitable for transparent huge pages
/// Linux value from include/uapi/asm-generic/mman-common.h
pub const MADV_NOHUGEPAGE: i32 = 15;

/// MADV_REMOVE - Remove pages (punch hole in file, swap entries, or private anonymous)
/// For file mappings: like fallocate(FALLOC_FL_PUNCH_HOLE) without file write permission
pub const MADV_REMOVE: i32 = 9;

/// MADV_WIPEONFORK - Zero this VMA in child on fork
/// Useful for sensitive data that shouldn't be inherited
pub const MADV_WIPEONFORK: i32 = 18;

/// MADV_KEEPONFORK - Undo MADV_WIPEONFORK (normal fork behavior)
pub const MADV_KEEPONFORK: i32 = 19;

/// MADV_COLD - Deactivate pages (hint for LRU demotion)
/// Pages will be moved to inactive list for faster reclaim
pub const MADV_COLD: i32 = 20;

/// MADV_PAGEOUT - Reclaim pages (swap out or writeback and free)
/// Proactive memory reclaim hint
pub const MADV_PAGEOUT: i32 = 21;

// ============================================================================
// mremap flags (MREMAP_*)
// ============================================================================

/// MREMAP_MAYMOVE - Allow kernel to move mapping if can't resize in-place
pub const MREMAP_MAYMOVE: u32 = 1;

/// MREMAP_FIXED - Move to exact new_addr (implies MREMAP_MAYMOVE)
pub const MREMAP_FIXED: u32 = 2;

/// MREMAP_DONTUNMAP - Keep original mapping after move (requires old_len == new_len)
pub const MREMAP_DONTUNMAP: u32 = 4;

/// Page size (4KB)
pub const PAGE_SIZE: u64 = 4096;

/// Virtual Memory Area - describes a contiguous region of virtual memory
#[derive(Clone, Default)]
pub struct Vma {
    /// Start address (page-aligned, inclusive)
    pub start: u64,
    /// End address (page-aligned, exclusive)
    pub end: u64,
    /// Protection flags (PROT_READ | PROT_WRITE | PROT_EXEC)
    pub prot: u32,
    /// Map flags (MAP_SHARED, MAP_PRIVATE, MAP_ANONYMOUS, etc.)
    pub flags: u32,
    /// File backing (None for anonymous mappings)
    pub file: Option<FileRef>,
    /// Offset within file (in bytes, page-aligned)
    pub offset: u64,
    /// Leaf anonymous VMA tracking for reverse mapping (Linux `vma->anon_vma`)
    ///
    /// Set for private anonymous mappings (MAP_ANONYMOUS | MAP_PRIVATE).
    /// New pages faulted or COW-copied in this VMA attach to this leaf;
    /// ancestor `AnonVma`s inherited across `fork()` live in
    /// `anon_vma_ancestors`.
    pub anon_vma: Option<Arc<AnonVma>>,
    /// Ancestor `AnonVma`s inherited from parent(s) across `fork()` (Linux
    /// `vma->anon_vma_chain`, empty for un-forked VMAs). All share the same
    /// `AnonVmaRoot` as `anon_vma`.
    pub anon_vma_ancestors: alloc::vec::Vec<Arc<AnonVma>>,
    /// Page index of `start` for anonymous pages (Linux vm_pgoff of an
    /// anonymous VMA): `start / 4KB` when created, kept by mremap,
    /// advanced by a split, lowered when a stack grows down
    pub pgoff: u64,
    /// NUMA memory policy (Linux vm_policy, set by mbind); None: the
    /// task's
    pub mempolicy: Option<crate::mm::mempolicy::Mempolicy>,
    /// The SysV shm attachment this VMA is (counted in shm_nattch)
    pub shm: Option<crate::ipc::shm::ShmAttach>,
    /// The driver's count of its mappings (Linux vm_ops open/close),
    /// from `FileOps::mmap_hold`
    pub vm_ops: Option<VmHold>,
}

/// A driver's accounting of the VMAs mapping its pages (Linux
/// vm_operations_struct open/close, e.g. af_packet's po->mapped)
pub trait VmOps: Send + Sync {
    /// Another VMA maps the pages (fork, split; Linux vm_ops->open)
    fn open(&self);
    /// A VMA went (munmap, exit, exec; Linux vm_ops->close)
    fn close(&self);
}

/// One VMA's place in its driver's count: cloned with the VMA (fork,
/// split: `open`), dropped with it (`close`). Called with no lock of
/// the driver's held; the callbacks only count (atomics), so they are
/// safe under the mmap_lock and any mm spin lock.
pub struct VmHold(Arc<dyn VmOps>);

impl VmHold {
    /// The hold of a new mapping that `ops` counted already (Linux
    /// f_op->mmap counts the VMA it sets vm_ops on; open runs only for
    /// copies)
    pub fn new(ops: Arc<dyn VmOps>) -> Self {
        Self(ops)
    }
}

impl Clone for VmHold {
    fn clone(&self) -> Self {
        self.0.open();
        Self(self.0.clone())
    }
}

impl Drop for VmHold {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Vma {
    /// Create a new VMA
    pub fn new(start: u64, end: u64, prot: u32, flags: u32) -> Self {
        Self {
            start,
            end,
            prot,
            flags,
            pgoff: start / PAGE_SIZE,
            ..Default::default()
        }
    }

    /// Create a new file-backed VMA
    pub fn new_file(
        start: u64,
        end: u64,
        prot: u32,
        flags: u32,
        file: FileRef,
        offset: u64,
    ) -> Self {
        Self {
            file: Some(file),
            offset,
            ..Self::new(start, end, prot, flags)
        }
    }

    /// Create a new anonymous VMA with anon_vma tracking
    ///
    /// Used for MAP_ANONYMOUS | MAP_PRIVATE mappings that need
    /// reverse mapping support for swap-out.
    pub fn new_anon(start: u64, end: u64, prot: u32, flags: u32, anon_vma: Arc<AnonVma>) -> Self {
        Self {
            anon_vma: Some(anon_vma),
            ..Self::new(start, end, prot, flags)
        }
    }

    /// Check if address falls within this VMA
    #[inline]
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    /// The linear page index of `addr` (Linux linear_page_index): what
    /// an anonymous page faulted there records in `Page.index`
    #[inline]
    pub fn index_of(&self, addr: u64) -> u64 {
        self.pgoff + (addr - self.start) / PAGE_SIZE
    }

    /// Size of mapping in bytes
    #[inline]
    pub fn size(&self) -> u64 {
        self.end - self.start
    }

    /// Check if this is an anonymous mapping
    #[inline]
    pub fn is_anonymous(&self) -> bool {
        self.flags & MAP_ANONYMOUS != 0
    }

    /// Check if this is a private mapping
    #[inline]
    pub fn is_private(&self) -> bool {
        self.flags & MAP_PRIVATE != 0
    }

    /// Check if this is a shared mapping
    #[inline]
    pub fn is_shared(&self) -> bool {
        self.flags & MAP_SHARED != 0
    }

    /// Check if this VMA is writable
    #[inline]
    pub fn is_writable(&self) -> bool {
        self.prot & PROT_WRITE != 0
    }

    /// Check if this VMA is readable
    #[inline]
    pub fn is_readable(&self) -> bool {
        self.prot & PROT_READ != 0
    }

    /// Check if this VMA is executable
    #[inline]
    pub fn is_executable(&self) -> bool {
        self.prot & PROT_EXEC != 0
    }

    /// A shared mapping whose pages are dirty-tracked (Linux
    /// vma_wants_writenotify): its PTEs are made writable only by a
    /// write fault, which dirties the page; mprotect leaves them
    /// read-only
    pub fn wants_writenotify(&self) -> bool {
        self.is_shared()
            && self
                .inode()
                .is_some_and(|i| i.i_op().maps_cache() && i.i_mapping().aops().can_dirty())
    }

    /// The inode of the mapped file (its i_mmap lists this VMA)
    pub fn inode(&self) -> Option<crate::fs::InodeRef> {
        self.file.as_ref().and_then(|f| f.mapping_inode())
    }

    /// A shared mapping that may write its file (Linux
    /// vma_is_shared_maywrite: VM_SHARED and VM_MAYWRITE, the file open
    /// for writing and not write-sealed at mmap)
    pub fn shared_maywrite(&self) -> bool {
        self.flags & VM_SHARED != 0
            && self.flags & VM_NOMAYWRITE == 0
            && self.file.as_ref().is_some_and(|f| f.is_writable())
    }

    /// Check if this VMA is memory-locked
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.flags & VM_LOCKED != 0
    }

    /// Check if this VMA has lock-on-fault enabled
    #[inline]
    pub fn is_lockonfault(&self) -> bool {
        self.flags & VM_LOCKONFAULT != 0
    }

    /// Check if this VMA can grow downward (stack-like)
    #[inline]
    pub fn is_growsdown(&self) -> bool {
        self.flags & VM_GROWSDOWN != 0
    }

    /// Check if this VMA has no-reserve set (doesn't require swap reservation)
    #[inline]
    pub fn is_noreserve(&self) -> bool {
        self.flags & VM_NORESERVE != 0
    }

    /// Check if this VMA can merge with another adjacent VMA
    ///
    /// Two VMAs can merge if they are adjacent and have identical:
    /// - Protection flags (prot)
    /// - VMA flags (flags)
    /// - File backing (both anonymous or same file with contiguous offsets)
    /// - anon_vma (must be same Arc for anonymous mappings)
    /// - memory policy (Linux vma_merge: mpol_equal)
    pub fn can_merge_with(&self, other: &Vma) -> bool {
        // Must be adjacent (this VMA ends where other begins)
        if self.end != other.start {
            return false;
        }
        // Must have same protection
        if self.prot != other.prot {
            return false;
        }
        // Must have same flags
        if self.flags != other.flags {
            return false;
        }
        if !crate::mm::mempolicy::mpol_equal(self.mempolicy.as_ref(), other.mempolicy.as_ref()) {
            return false;
        }
        // Must have same anon_vma and identical ancestor chain (or both None)
        match (&self.anon_vma, &other.anon_vma) {
            (None, None) => {}
            (Some(av1), Some(av2)) => {
                // Same leaf and ancestor chain, with pages at contiguous indexes
                if !Arc::ptr_eq(av1, av2)
                    || self.anon_vma_ancestors.len() != other.anon_vma_ancestors.len()
                    || !self
                        .anon_vma_ancestors
                        .iter()
                        .zip(&other.anon_vma_ancestors)
                        .all(|(a, b)| Arc::ptr_eq(a, b))
                    || self.pgoff.checked_add(self.size() / PAGE_SIZE) != Some(other.pgoff)
                {
                    return false;
                }
            }
            _ => return false, // One has anon_vma, other doesn't
        }
        // Never merge SysV shm attachments (Linux: VMAs with a vm_ops
        // close are not merged)
        if self.shm.is_some()
            || other.shm.is_some()
            || self.vm_ops.is_some()
            || other.vm_ops.is_some()
        {
            return false;
        }
        // Must have same file backing with contiguous offsets
        match (&self.file, &other.file) {
            (None, None) => true, // Both anonymous
            (Some(f1), Some(f2)) => {
                // Same file and contiguous offset
                crate::fs::FileRef::ptr_eq(f1, f2) && self.offset + self.size() == other.offset
            }
            _ => false, // One has file, other doesn't
        }
    }

    /// Check if this VMA is a private anonymous mapping
    ///
    /// These are the mappings that can be swapped out and need
    /// reverse mapping support.
    #[inline]
    pub fn is_anon_private(&self) -> bool {
        self.is_anonymous() && self.is_private()
    }

    /// Get the anon_vma for this VMA, if any
    #[inline]
    pub fn get_anon_vma(&self) -> Option<&Arc<AnonVma>> {
        self.anon_vma.as_ref()
    }

    /// Set the anon_vma for this VMA (clearing any prior ancestor chain)
    pub fn set_anon_vma(&mut self, anon_vma: Arc<AnonVma>) {
        self.anon_vma = Some(anon_vma);
        self.anon_vma_ancestors.clear();
    }

    // =========================================================================
    // Transparent Huge Page (THP) support
    // =========================================================================

    /// Check if this VMA is eligible for transparent huge pages
    ///
    /// A VMA is THP-eligible if:
    /// - It is anonymous and private (not file-backed, not shared)
    /// - VM_NOHUGEPAGE is not set
    /// - VM_HUGEPAGE is set (we currently require explicit opt-in)
    ///
    /// For now we require MADV_HUGEPAGE to enable THP (madvise mode).
    /// This is safer than always-on THP and matches typical Linux deployments.
    #[inline]
    pub fn is_thp_eligible(&self) -> bool {
        self.is_anon_private() && !self.prohibits_hugepage() && self.wants_hugepage()
    }

    /// Check if this VMA explicitly wants transparent huge pages
    ///
    /// Returns true if MADV_HUGEPAGE was called on this VMA.
    #[inline]
    pub fn wants_hugepage(&self) -> bool {
        self.flags & VM_HUGEPAGE != 0
    }

    /// Check if this VMA explicitly prohibits transparent huge pages
    ///
    /// Returns true if MADV_NOHUGEPAGE was called on this VMA.
    #[inline]
    pub fn prohibits_hugepage(&self) -> bool {
        self.flags & VM_NOHUGEPAGE != 0
    }
}
