//! Virtual Memory Area (VMA) implementation
//!
//! Describes contiguous regions of virtual memory in a process's address space.

pub mod anon_vma;
pub mod fault;
pub mod gup;
pub mod huge_page;
pub mod madvise;
pub mod memory;
pub mod mempolicy;
pub mod mprotect;
pub mod mremap;
pub mod remote;
pub mod rmap;
pub mod shared;
pub mod syscall;
pub mod uapi;

use alloc::sync::Arc;
use alloc::vec::Vec;

use self::anon_vma::AnonVma;
use crate::fs::FileRef;
use crate::sync::Spinlock;
use crate::util::error::KernelError;

bitflags::bitflags! {
    /// Kernel-internal page protection flags stored on [`Vma::prot`].
    ///
    /// Empty ([`Prot::NONE`]) represents `PROT_NONE` (no access).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Prot: u8 {
        /// Pages may be read.
        const READ  = 1 << 0;
        /// Pages may be written.
        const WRITE = 1 << 1;
        /// Pages may be executed.
        const EXEC  = 1 << 2;
    }
}

impl Prot {
    /// No access (`PROT_NONE`).
    pub const NONE: Self = Self::empty();

    /// Translate raw Linux `PROT_*` syscall bits into typed [`Prot`].
    ///
    /// Accepts `PROT_NONE` (`0`), `PROT_READ`, `PROT_WRITE`, `PROT_EXEC`, and
    /// `PROT_SEM` (Linux no-op on x86-64/aarch64). Rejects any unknown bit
    /// (including `PROT_GROWSDOWN`/`PROT_GROWSUP`, which `sys_mprotect` strips
    /// before calling this) with `EINVAL`.
    pub const fn from_user(raw: u32) -> Result<Self, KernelError> {
        let valid = uapi::PROT_READ | uapi::PROT_WRITE | uapi::PROT_EXEC | uapi::PROT_SEM;
        if raw & !valid != 0 {
            return Err(KernelError::InvalidArgument);
        }
        let mut p = Self::NONE;
        if raw & uapi::PROT_READ != 0 {
            p = p.union(Self::READ);
        }
        if raw & uapi::PROT_WRITE != 0 {
            p = p.union(Self::WRITE);
        }
        if raw & uapi::PROT_EXEC != 0 {
            p = p.union(Self::EXEC);
        }
        Ok(p)
    }
}

bitflags::bitflags! {
    /// Kernel-internal VMA flags stored on [`Vma::flags`].
    ///
    /// Strictly disjoint from raw Linux UAPI `MAP_*` bits: all `MAP_*` flags
    /// are translated once at the syscall boundary via [`MmapFlags::from_user`].
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct VmFlags: u32 {
        /// Shared mapping (`MAP_SHARED` / `MAP_SHARED_VALIDATE`); unset means private.
        const SHARED      = 1 << 0;
        /// Anonymous mapping (not file-backed).
        const ANONYMOUS   = 1 << 1;
        /// VMA can expand downward on page faults (stack-like growth, `MAP_GROWSDOWN`).
        const GROWSDOWN   = 1 << 2;
        /// Pages in this VMA are memory-locked (cannot be swapped out).
        const LOCKED      = 1 << 3;
        /// Pages will be locked on fault (deferred locking for `mlock2`/`MCL_ONFAULT`).
        const LOCKONFAULT = 1 << 4;
        /// VMA has random access pattern (`madvise(MADV_RANDOM)`).
        const RAND_READ   = 1 << 5;
        /// VMA has sequential access pattern (`madvise(MADV_SEQUENTIAL)`).
        const SEQ_READ    = 1 << 6;
        /// VMA should not be copied on fork (`madvise(MADV_DONTFORK)` / AIO ring).
        const DONTCOPY    = 1 << 7;
        /// `mremap` may not grow the mapping or keep it with `MREMAP_DONTUNMAP` (AIO ring).
        const DONTEXPAND  = 1 << 8;
        /// VMA should not be included in core dumps (`madvise(MADV_DONTDUMP)`).
        const DONTDUMP    = 1 << 9;
        /// VMA explicitly allows transparent huge pages (`madvise(MADV_HUGEPAGE)`).
        const HUGEPAGE    = 1 << 10;
        /// VMA explicitly prohibits transparent huge pages (`madvise(MADV_NOHUGEPAGE)`).
        const NOHUGEPAGE  = 1 << 11;
        /// VMA does not require swap reservation (`MAP_NORESERVE`).
        const NORESERVE   = 1 << 12;
        /// VMA should be zeroed in child on fork (`madvise(MADV_WIPEONFORK)`).
        const WIPEONFORK  = 1 << 13;
        /// File mapping made from a `noexec` mount: never `PROT_EXEC` via `mprotect`.
        const NOMAYEXEC   = 1 << 14;
        /// Signal return trampoline page (arm64 `[sigpage]`).
        const SIGPAGE     = 1 << 15;
        /// Read-only shared mapping of a write-sealed memfd: never `PROT_WRITE`.
        const NOMAYWRITE  = 1 << 16;
        /// Driver pages inserted at mmap (`vm_insert_pages`): fork copies entries,
        /// nothing faults back in (`SIGBUS`), never merges with a neighbour.
        const MIXEDMAP    = 1 << 17;
    }
}

impl VmFlags {
    /// Combined mask for all lock-related VMA flags.
    pub const LOCKED_MASK: Self = Self::LOCKED.union(Self::LOCKONFAULT);

    /// Special mappings whose pages are not ordinary memory (`DONTEXPAND | MIXEDMAP`).
    pub const SPECIAL: Self = Self::DONTEXPAND.union(Self::MIXEDMAP);
}

/// Placement policy requested by `mmap(2)` (`MAP_FIXED` / `MAP_FIXED_NOREPLACE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MapFixed {
    /// Hint only: kernel may place the mapping at any free area.
    #[default]
    None,
    /// Exact address required; replace any overlapping existing mappings (`MAP_FIXED`).
    Fixed,
    /// Exact address required; fail with `EEXIST` if any overlap (`MAP_FIXED_NOREPLACE`).
    NoReplace,
}

/// Validated, kernel-typed translation of raw Linux `MAP_*` flags at the
/// `mmap(2)` syscall boundary.
///
/// Transient directives (`MAP_FIXED*`, `MAP_ANONYMOUS`, `MAP_LOCKED`,
/// `MAP_POPULATE`/`MAP_NONBLOCK`) live as explicit fields and are never stored
/// as raw `MAP_*` bits in [`Vma::flags`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmapFlags {
    /// Initial kernel-internal [`VmFlags`] implied by `MAP_*` (`SHARED`,
    /// `GROWSDOWN`, `NORESERVE`).
    pub vm_flags: VmFlags,
    /// `MAP_ANONYMOUS`: ignore `fd` and map zeroed memory (or tmpfs if shared).
    pub anonymous: bool,
    /// `MAP_FIXED` / `MAP_FIXED_NOREPLACE` placement policy.
    pub fixed: MapFixed,
    /// `MAP_LOCKED`: lock pages in memory (subject to `RLIMIT_MEMLOCK`).
    pub locked: bool,
    /// `MAP_POPULATE` without `MAP_NONBLOCK`: prefault pages after mapping.
    pub populate: bool,
}

impl MmapFlags {
    /// Translate raw Linux `MAP_*` syscall bits once at the `mmap(2)` boundary.
    pub const fn from_user(raw: u32) -> Result<Self, KernelError> {
        let is_shared = match raw & uapi::MAP_SHARED_VALIDATE {
            uapi::MAP_SHARED => true,
            uapi::MAP_PRIVATE => false,
            uapi::MAP_SHARED_VALIDATE => {
                if raw & !uapi::LEGACY_MAP_MASK != 0 {
                    return Err(KernelError::OperationNotSupported);
                }
                true
            }
            _ => return Err(KernelError::InvalidArgument),
        };

        let mut vm_flags = VmFlags::empty();
        if is_shared {
            vm_flags = vm_flags.union(VmFlags::SHARED);
        }
        if raw & uapi::MAP_GROWSDOWN != 0 {
            vm_flags = vm_flags.union(VmFlags::GROWSDOWN);
        }
        if raw & uapi::MAP_NORESERVE != 0 {
            vm_flags = vm_flags.union(VmFlags::NORESERVE);
        }

        let fixed = if raw & uapi::MAP_FIXED_NOREPLACE != 0 {
            MapFixed::NoReplace
        } else if raw & uapi::MAP_FIXED != 0 {
            MapFixed::Fixed
        } else {
            MapFixed::None
        };

        Ok(Self {
            vm_flags,
            anonymous: raw & uapi::MAP_ANONYMOUS != 0,
            fixed,
            locked: raw & uapi::MAP_LOCKED != 0,
            populate: (raw & (uapi::MAP_POPULATE | uapi::MAP_NONBLOCK)) == uapi::MAP_POPULATE,
        })
    }

    /// True if this request creates a shared mapping (`MAP_SHARED` / `MAP_SHARED_VALIDATE`).
    #[inline]
    pub const fn is_shared(self) -> bool {
        self.vm_flags.contains(VmFlags::SHARED)
    }
}

/// Page size (4KB)
pub const PAGE_SIZE: u64 = 4096;

/// Mutable and reverse-map-visible metadata of a [`Vma`], guarded by its leaf
/// [`Spinlock`].
///
/// Lock order: `mmap_lock -> AddressSpace.i_mmap -> AnonVmaRoot.rwsem -> Vma.core`.
/// Strictly a leaf lock: never allocates, never sleeps, and never acquires any
/// other lock (including another `Vma.core`) while held.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VmaCore {
    /// Start address (page-aligned, inclusive)
    pub start: u64,
    /// End address (page-aligned, exclusive)
    pub end: u64,
    /// Page index of `start` for anonymous pages (Linux `vm_pgoff`):
    /// `start / PAGE_SIZE` when created, kept by `mremap`, advanced by a split,
    /// lowered when a stack grows down.
    pub pgoff: u64,
    /// Offset within backing file (in bytes, page-aligned)
    pub offset: u64,
    /// Protection flags (`Prot::READ | Prot::WRITE | Prot::EXEC`)
    pub prot: Prot,
    /// Kernel-internal VMA flags (`VmFlags`)
    pub flags: VmFlags,
    /// NUMA memory policy (Linux `vm_policy`, set by `mbind`); `None` = task's
    pub mempolicy: Option<mempolicy::Mempolicy>,
}

/// Virtual Memory Area - describes a contiguous region of virtual memory.
///
/// All fields are private to `mm/vma`: callers read VMA metadata through
/// read-only getters, and mutate live VMAs exclusively through
/// [`crate::mm::VmaMap`] (under `mmap_lock` write), preserving the `BTreeMap`
/// key invariant and reverse-map consistency.
pub struct Vma {
    /// Mutable / rmap-visible state guarded by a leaf `Spinlock` so reverse-map
    /// walkers reading through `Avc`'s `Weak<Vma>` observe tear-free live state.
    core: Spinlock<VmaCore>,
    /// File backing (`None` for anonymous mappings)
    file: Option<FileRef>,
    /// Leaf anonymous VMA tracking for reverse mapping (Linux `vma->anon_vma`).
    ///
    /// Set for private anonymous mappings (`MAP_ANONYMOUS | MAP_PRIVATE`).
    /// New pages faulted or COW-copied in this VMA attach to this leaf;
    /// ancestor `AnonVma`s inherited across `fork()` live in
    /// `anon_vma_ancestors`.
    anon_vma: Option<Arc<AnonVma>>,
    /// Ancestor `AnonVma`s inherited from parent(s) across `fork()` (Linux
    /// `vma->anon_vma_chain`, empty for un-forked VMAs). All share the same
    /// `AnonVmaRoot` as `anon_vma`.
    anon_vma_ancestors: Vec<Arc<AnonVma>>,
    /// The SysV shm attachment this VMA is (counted in `shm_nattch`)
    shm: Option<crate::ipc::shm::ShmAttach>,
    /// The driver's count of its mappings (Linux `vm_ops` open/close),
    /// from `FileOps::mmap_hold`
    vm_ops: Option<VmHold>,
}

impl Default for Vma {
    fn default() -> Self {
        Self::from_parts(VmaCore::default(), None, None, Vec::new(), None, None)
    }
}

impl Clone for Vma {
    fn clone(&self) -> Self {
        // Copy `VmaCore` and release the leaf spinlock before cloning fields
        // that may allocate (`anon_vma_ancestors`) or acquire leaf locks (`shm`).
        let core = self.core();
        Self::from_parts(
            core,
            self.file.clone(),
            self.anon_vma.clone(),
            self.anon_vma_ancestors.clone(),
            self.shm.clone(),
            self.vm_ops.clone(),
        )
    }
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
    /// Single construction site for `Vma.core` so every `Vma` shares one
    /// lockdep class.
    fn from_parts(
        core: VmaCore,
        file: Option<FileRef>,
        anon_vma: Option<Arc<AnonVma>>,
        anon_vma_ancestors: Vec<Arc<AnonVma>>,
        shm: Option<crate::ipc::shm::ShmAttach>,
        vm_ops: Option<VmHold>,
    ) -> Self {
        Self {
            core: Spinlock::new(core),
            file,
            anon_vma,
            anon_vma_ancestors,
            shm,
            vm_ops,
        }
    }

    /// Create a new VMA
    #[cfg_attr(not(test), expect(dead_code, reason = "VMA constructor for tests"))]
    pub fn new(start: u64, end: u64, prot: Prot, flags: VmFlags) -> Self {
        Self::from_parts(
            VmaCore {
                start,
                end,
                pgoff: start / PAGE_SIZE,
                offset: 0,
                prot,
                flags,
                mempolicy: None,
            },
            None,
            None,
            Vec::new(),
            None,
            None,
        )
    }

    /// Create a new file-backed VMA
    pub fn new_file(
        start: u64,
        end: u64,
        prot: Prot,
        flags: VmFlags,
        file: FileRef,
        offset: u64,
    ) -> Self {
        Self::from_parts(
            VmaCore {
                start,
                end,
                pgoff: start / PAGE_SIZE,
                offset,
                prot,
                flags,
                mempolicy: None,
            },
            Some(file),
            None,
            Vec::new(),
            None,
            None,
        )
    }

    /// Create a new anonymous VMA with `anon_vma` tracking.
    ///
    /// Used for private anonymous mappings that need reverse mapping support
    /// for swap-out. Ensures [`VmFlags::ANONYMOUS`] is set.
    pub fn new_anon(
        start: u64,
        end: u64,
        prot: Prot,
        flags: VmFlags,
        anon_vma: Arc<AnonVma>,
    ) -> Self {
        Self::from_parts(
            VmaCore {
                start,
                end,
                pgoff: start / PAGE_SIZE,
                offset: 0,
                prot,
                flags: flags | VmFlags::ANONYMOUS,
                mempolicy: None,
            },
            None,
            Some(anon_vma),
            Vec::new(),
            None,
            None,
        )
    }

    /// Builder: add extra [`VmFlags`] to an unlinked VMA before insertion.
    pub fn with_flags(mut self, extra: VmFlags) -> Self {
        self.core.get_mut().flags |= extra;
        self
    }

    /// Builder: attach a SysV shared-memory hold to an unlinked VMA before insertion.
    pub fn with_shm(mut self, shm: crate::ipc::shm::ShmAttach) -> Self {
        self.shm = Some(shm);
        self
    }

    /// Add [`VmFlags`] to an unlinked VMA before insertion into [`crate::mm::VmaMap`].
    pub(super) fn add_flags_unlinked(&mut self, extra: VmFlags) {
        self.core.get_mut().flags |= extra;
    }

    /// Attach driver `vm_ops` hold to an unlinked VMA before insertion.
    pub(super) fn set_vm_ops(&mut self, vm_ops: Option<VmHold>) {
        self.vm_ops = vm_ops;
    }

    /// Snapshot the leaf-locked mutable core state.
    #[inline]
    pub(crate) fn core(&self) -> VmaCore {
        *self.core.lock()
    }

    /// Start address (page-aligned, inclusive)
    #[inline]
    pub fn start(&self) -> u64 {
        self.core.lock().start
    }

    /// End address (page-aligned, exclusive)
    #[inline]
    pub fn end(&self) -> u64 {
        self.core.lock().end
    }

    /// `(start, end)` address bounds as a single atomic snapshot.
    #[inline]
    pub fn range(&self) -> (u64, u64) {
        let c = self.core();
        (c.start, c.end)
    }

    /// Protection flags (`Prot::READ | Prot::WRITE | Prot::EXEC`)
    #[inline]
    pub fn prot(&self) -> Prot {
        self.core.lock().prot
    }

    /// Kernel-internal VMA flags (`VmFlags`)
    #[inline]
    pub fn flags(&self) -> VmFlags {
        self.core.lock().flags
    }

    /// Anonymous page index of `start` (Linux `vm_pgoff`)
    #[cfg_attr(not(test), expect(dead_code, reason = "VMA metadata getter"))]
    #[inline]
    pub fn pgoff(&self) -> u64 {
        self.core.lock().pgoff
    }

    /// Offset within backing file (in bytes, page-aligned)
    #[inline]
    pub fn offset(&self) -> u64 {
        self.core.lock().offset
    }

    /// NUMA memory policy (`None` = inherit task's policy)
    #[inline]
    pub fn mempolicy(&self) -> Option<mempolicy::Mempolicy> {
        self.core.lock().mempolicy
    }

    /// Backing file, if any
    #[inline]
    pub fn file(&self) -> Option<&FileRef> {
        self.file.as_ref()
    }

    /// Leaf `AnonVma`, if any
    #[inline]
    pub fn anon_vma(&self) -> Option<&Arc<AnonVma>> {
        self.anon_vma.as_ref()
    }

    /// True if this VMA has an attached leaf `AnonVma`.
    #[inline]
    pub fn has_anon_vma(&self) -> bool {
        self.anon_vma.is_some()
    }

    /// Ancestor `AnonVma`s inherited across `fork()`.
    #[inline]
    pub(crate) fn anon_vma_ancestors(&self) -> &[Arc<AnonVma>] {
        &self.anon_vma_ancestors
    }

    /// SysV shm attachment, if any
    #[inline]
    pub fn shm(&self) -> Option<&crate::ipc::shm::ShmAttach> {
        self.shm.as_ref()
    }

    // ------------------------------------------------------------------------
    // Mutators restricted to `crate::mm` (`VmaMap` under `mmap_lock` write)
    // ------------------------------------------------------------------------

    /// Update protection flags in place (`mprotect`).
    #[inline]
    pub(in crate::mm) fn set_prot_locked(&self, prot: Prot) {
        self.core.lock().prot = prot;
    }

    /// Update VMA flags in place (`mlock`, `madvise`, `mremap` dontunmap).
    #[inline]
    pub(in crate::mm) fn set_flags_locked(&self, flags: VmFlags) {
        self.core.lock().flags = flags;
    }

    /// Update `end` in place (`brk`, split, merge, `try_expand_vma`).
    #[inline]
    pub(in crate::mm) fn set_end_locked(&self, end: u64) {
        self.core.lock().end = end;
    }

    /// Atomically update `(start, pgoff)` when `VmaMap` reinserts a grown
    /// `VM_GROWSDOWN` VMA under its new key.
    #[inline]
    pub(in crate::mm) fn set_start_and_pgoff_locked(&self, start: u64, pgoff: u64) {
        let mut c = self.core.lock();
        c.start = start;
        c.pgoff = pgoff;
    }

    /// Update NUMA memory policy in place (`mbind`).
    #[inline]
    pub(in crate::mm) fn set_mempolicy_locked(&self, policy: Option<mempolicy::Mempolicy>) {
        self.core.lock().mempolicy = policy;
    }

    /// A copy of the ancestor list, or ENOMEM
    fn dup_ancestors(&self) -> Result<Vec<Arc<AnonVma>>, KernelError> {
        let mut v = Vec::new();
        crate::util::kmem::try_reserve(&mut v, self.anon_vma_ancestors.len())?;
        v.extend(self.anon_vma_ancestors.iter().cloned());
        Ok(v)
    }

    /// Clone the upper half `[split_addr, end)` of this VMA for
    /// `VmaMap::split_vma`: None if `split_addr` is not inside it, or
    /// without memory for the copy
    pub(in crate::mm) fn clone_for_split(&self, split_addr: u64) -> Option<Self> {
        let mut core = self.core();
        if split_addr <= core.start || split_addr >= core.end {
            return None;
        }
        let delta = split_addr - core.start;
        core.pgoff = core.pgoff.checked_add(delta / PAGE_SIZE)?;
        if self.file.is_some() {
            core.offset = core.offset.checked_add(delta)?;
        }
        core.start = split_addr;
        Some(Self::from_parts(
            core,
            self.file.clone(),
            self.anon_vma.clone(),
            self.dup_ancestors().ok()?,
            self.shm.clone(),
            self.vm_ops.clone(),
        ))
    }

    /// Clone this VMA relocated to `[new_start, new_end)` for `mremap`,
    /// preserving `pgoff` and `offset`; ENOMEM
    pub(in crate::mm) fn clone_for_move(
        &self,
        new_start: u64,
        new_end: u64,
    ) -> Result<Self, KernelError> {
        let mut core = self.core();
        core.start = new_start;
        core.end = new_end;
        Ok(Self::from_parts(
            core,
            self.file.clone(),
            self.anon_vma.clone(),
            self.dup_ancestors()?,
            self.shm.clone(),
            self.vm_ops.clone(),
        ))
    }

    /// Clone this VMA for a `fork()` child: clears `LOCKED_MASK` and builds the
    /// child's `AnonVma` chain (`AnonVma::clone_chain_for_fork`).
    pub(in crate::mm) fn clone_for_fork(&self) -> Result<Self, KernelError> {
        let mut core = self.core();
        core.flags.remove(VmFlags::LOCKED_MASK);
        let wipe = core.flags.contains(VmFlags::WIPEONFORK);
        let (anon_vma, anon_vma_ancestors) = match &self.anon_vma {
            Some(parent_av) => {
                let (leaf, anc) =
                    AnonVma::clone_chain_for_fork(parent_av, &self.anon_vma_ancestors, wipe)?;
                (Some(leaf), anc)
            }
            None => (None, Vec::new()),
        };
        Ok(Self::from_parts(
            core,
            self.file.clone(),
            anon_vma,
            anon_vma_ancestors,
            self.shm.clone(),
            self.vm_ops.clone(),
        ))
    }

    /// Check if address falls within this VMA
    #[inline]
    pub fn contains(&self, addr: u64) -> bool {
        let c = self.core();
        addr >= c.start && addr < c.end
    }

    /// The linear page index of `addr` (Linux `linear_page_index`): what
    /// an anonymous page faulted there records in `Page.index`
    #[inline]
    pub fn index_of(&self, addr: u64) -> u64 {
        let c = self.core();
        c.pgoff + (addr - c.start) / PAGE_SIZE
    }

    /// Size of mapping in bytes
    #[inline]
    pub fn size(&self) -> u64 {
        let c = self.core();
        c.end - c.start
    }

    /// Check if this is an anonymous mapping
    #[expect(dead_code, reason = "VMA metadata query API")]
    #[inline]
    pub fn is_anonymous(&self) -> bool {
        self.flags().contains(VmFlags::ANONYMOUS)
    }

    /// Check if this is a private mapping
    #[inline]
    pub fn is_private(&self) -> bool {
        !self.is_shared()
    }

    /// Check if this is a shared mapping
    #[inline]
    pub fn is_shared(&self) -> bool {
        self.flags().contains(VmFlags::SHARED)
    }

    /// Check if this VMA is readable
    #[inline]
    pub fn is_readable(&self) -> bool {
        self.prot().contains(Prot::READ)
    }

    /// Check if this VMA is writable
    #[inline]
    pub fn is_writable(&self) -> bool {
        self.prot().contains(Prot::WRITE)
    }

    /// Check if this VMA is executable
    #[inline]
    pub fn is_executable(&self) -> bool {
        self.prot().contains(Prot::EXEC)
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
        let f = self.flags();
        f.contains(VmFlags::SHARED)
            && !f.contains(VmFlags::NOMAYWRITE)
            && self.file.as_ref().is_some_and(|file| file.is_writable())
    }

    /// Check if this VMA is memory-locked
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.flags().contains(VmFlags::LOCKED)
    }

    /// Check if this VMA can grow downward (stack-like)
    #[inline]
    pub fn is_growsdown(&self) -> bool {
        self.flags().contains(VmFlags::GROWSDOWN)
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
        // Snapshot each core separately so two `Vma.core` spinlocks are never
        // held simultaneously.
        let a = self.core();
        let b = other.core();
        // Must be adjacent (this VMA ends where other begins)
        if a.end != b.start {
            return false;
        }
        // Must have same protection
        if a.prot != b.prot {
            return false;
        }
        // Must have same flags
        if a.flags != b.flags {
            return false;
        }
        if !mempolicy::mpol_equal(a.mempolicy.as_ref(), b.mempolicy.as_ref()) {
            return false;
        }
        let a_size = a.end - a.start;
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
                        .all(|(x, y)| Arc::ptr_eq(x, y))
                    || a.pgoff.checked_add(a_size / PAGE_SIZE) != Some(b.pgoff)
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
                crate::fs::FileRef::ptr_eq(f1, f2) && a.offset + a_size == b.offset
            }
            _ => false, // One has file, other doesn't
        }
    }

    /// Check if this VMA is a private anonymous mapping
    ///
    /// These are the mappings that can be swapped out and need
    /// reverse mapping support.
    #[expect(dead_code, reason = "VMA metadata query API")]
    #[inline]
    pub fn is_anon_private(&self) -> bool {
        let f = self.flags();
        f.contains(VmFlags::ANONYMOUS) && !f.contains(VmFlags::SHARED)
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
        let f = self.flags();
        f.contains(VmFlags::ANONYMOUS)
            && !f.contains(VmFlags::SHARED)
            && !f.contains(VmFlags::NOHUGEPAGE)
            && f.contains(VmFlags::HUGEPAGE)
    }

    /// Check if this VMA explicitly wants transparent huge pages
    ///
    /// Returns true if MADV_HUGEPAGE was called on this VMA.
    #[expect(dead_code, reason = "VMA metadata query API")]
    #[inline]
    pub fn wants_hugepage(&self) -> bool {
        self.flags().contains(VmFlags::HUGEPAGE)
    }

    /// Check if this VMA explicitly prohibits transparent huge pages
    ///
    /// Returns true if MADV_NOHUGEPAGE was called on this VMA.
    #[expect(dead_code, reason = "VMA metadata query API")]
    #[inline]
    pub fn prohibits_hugepage(&self) -> bool {
        self.flags().contains(VmFlags::NOHUGEPAGE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_flags_bits_are_mutually_disjoint() {
        let single_bits = [
            VmFlags::SHARED,
            VmFlags::ANONYMOUS,
            VmFlags::GROWSDOWN,
            VmFlags::LOCKED,
            VmFlags::LOCKONFAULT,
            VmFlags::RAND_READ,
            VmFlags::SEQ_READ,
            VmFlags::DONTCOPY,
            VmFlags::DONTEXPAND,
            VmFlags::DONTDUMP,
            VmFlags::HUGEPAGE,
            VmFlags::NOHUGEPAGE,
            VmFlags::NORESERVE,
            VmFlags::WIPEONFORK,
            VmFlags::NOMAYEXEC,
            VmFlags::SIGPAGE,
            VmFlags::NOMAYWRITE,
            VmFlags::MIXEDMAP,
        ];
        let mut seen = VmFlags::empty();
        for flag in single_bits {
            assert_eq!(
                flag.bits().count_ones(),
                1,
                "{flag:?} must be a single distinct bit"
            );
            assert!(
                !seen.intersects(flag),
                "{flag:?} collides with an earlier VmFlags bit"
            );
            seen |= flag;
        }
        assert_eq!(seen, VmFlags::all());
        assert_eq!(VmFlags::LOCKED_MASK, VmFlags::LOCKED | VmFlags::LOCKONFAULT);
        assert_eq!(VmFlags::SPECIAL, VmFlags::DONTEXPAND | VmFlags::MIXEDMAP);
    }

    #[test]
    fn mmap_flags_isolated_from_legacy_map_bit_collisions() {
        // Formerly MAP_NONBLOCK (0x10000) == VM_LOCKONFAULT,
        // MAP_STACK (0x20000) == VM_SHM, MAP_HUGETLB (0x40000) == VM_SHARED,
        // MAP_SYNC (0x80000) == VM_GROWSDOWN, MAP_FIXED_NOREPLACE (0x100000) == VM_RAND_READ,
        // and high bit 0x4000_0000 == VM_NOMAYWRITE.
        // Passing these through MmapFlags::from_user must never toggle unrelated VmFlags.
        let raw = uapi::MAP_PRIVATE
            | uapi::MAP_ANONYMOUS
            | uapi::MAP_NONBLOCK
            | uapi::MAP_STACK
            | uapi::MAP_HUGETLB
            | uapi::MAP_SYNC
            | uapi::MAP_FIXED_NOREPLACE
            | 0x4000_0000;
        let translated = MmapFlags::from_user(raw).unwrap();
        assert_eq!(translated.vm_flags, VmFlags::empty());
        assert!(!translated.is_shared());
        assert!(translated.anonymous);
        assert_eq!(translated.fixed, MapFixed::NoReplace);
        assert!(!translated.locked);
        assert!(!translated.populate);
    }

    #[test]
    fn prot_from_user_valid_and_invalid() {
        // All 8 combinations of READ | WRITE | EXEC round-trip cleanly.
        for r in [0u32, uapi::PROT_READ] {
            for w in [0u32, uapi::PROT_WRITE] {
                for x in [0u32, uapi::PROT_EXEC] {
                    let raw = r | w | x;
                    let p = Prot::from_user(raw).unwrap();
                    assert_eq!(p.contains(Prot::READ), r != 0);
                    assert_eq!(p.contains(Prot::WRITE), w != 0);
                    assert_eq!(p.contains(Prot::EXEC), x != 0);
                    // PROT_SEM is accepted as a no-op on x86-64/aarch64.
                    assert_eq!(Prot::from_user(raw | uapi::PROT_SEM).unwrap(), p);
                }
            }
        }
        assert_eq!(Prot::from_user(uapi::PROT_NONE).unwrap(), Prot::NONE);
        assert!(Prot::from_user(uapi::PROT_NONE).unwrap().is_empty());

        // Unknown / mprotect-only bits are rejected with EINVAL.
        for bad in [
            uapi::PROT_GROWSDOWN,
            uapi::PROT_GROWSUP,
            1 << 4,
            0x8000_0000,
            uapi::PROT_READ | (1 << 16),
        ] {
            assert_eq!(Prot::from_user(bad), Err(KernelError::InvalidArgument));
        }
    }

    #[test]
    fn mmap_flags_from_user_valid_and_invalid() {
        // Missing sharing mode -> EINVAL.
        assert_eq!(
            MmapFlags::from_user(uapi::MAP_ANONYMOUS),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(MmapFlags::from_user(0), Err(KernelError::InvalidArgument));

        // MAP_SHARED_VALIDATE rejects MAP_SYNC and unknown bits with EOPNOTSUPP.
        assert_eq!(
            MmapFlags::from_user(uapi::MAP_SHARED_VALIDATE | uapi::MAP_SYNC),
            Err(KernelError::OperationNotSupported)
        );
        assert_eq!(
            MmapFlags::from_user(uapi::MAP_SHARED_VALIDATE | 0x4000_0000),
            Err(KernelError::OperationNotSupported)
        );
        // MAP_SHARED_VALIDATE with known legacy flags succeeds as shared.
        let sv = MmapFlags::from_user(uapi::MAP_SHARED_VALIDATE | uapi::MAP_NORESERVE).unwrap();
        assert_eq!(sv.vm_flags, VmFlags::SHARED | VmFlags::NORESERVE);

        // Full valid combination.
        let full = MmapFlags::from_user(
            uapi::MAP_SHARED
                | uapi::MAP_ANONYMOUS
                | uapi::MAP_GROWSDOWN
                | uapi::MAP_NORESERVE
                | uapi::MAP_LOCKED
                | uapi::MAP_FIXED
                | uapi::MAP_POPULATE,
        )
        .unwrap();
        assert_eq!(
            full.vm_flags,
            VmFlags::SHARED | VmFlags::GROWSDOWN | VmFlags::NORESERVE
        );
        assert!(full.anonymous);
        assert_eq!(full.fixed, MapFixed::Fixed);
        assert!(full.locked);
        assert!(full.populate);

        // MAP_POPULATE | MAP_NONBLOCK suppresses populate.
        let nonblock =
            MmapFlags::from_user(uapi::MAP_PRIVATE | uapi::MAP_POPULATE | uapi::MAP_NONBLOCK)
                .unwrap();
        assert!(!nonblock.populate);
    }
}
