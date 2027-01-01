//! Per-address-space VMA tree (`VmaMap`), iterators, cursor, and placement helpers
//! (Linux `mm/vma.c`, `mm/mmap.c`).

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::{Prot, VmFlags, Vma};
use crate::mm::{Mm, PAGE_SHIFT, PAGE_SIZE, STACK_TOP, TASK_SIZE, page_align_down};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::rbtree::{RbTree, RbTreeNodeReservation};

/// Lowest mappable user address (Linux vm.mmap_min_addr default)
pub const MMAP_MIN_ADDR: u64 = 65536;

/// Stack guard gap (256KB like Linux default)
/// Prevents growsdown VMAs from expanding too close to adjacent VMAs
pub const STACK_GUARD_GAP: u64 = 256 * 1024;

/// A fixed mapping at [addr, addr + len): below MMAP_MIN_ADDR is EPERM
/// without CAP_SYS_RAWIO (Linux security_mmap_addr / cap_mmap_addr),
/// past TASK_SIZE is ENOMEM
pub fn check_fixed(addr: u64, len: u64) -> Result<(), KernelError> {
    if addr < MMAP_MIN_ADDR && !crate::task::capable(crate::task::CAP_SYS_RAWIO) {
        return Err(KernelError::NotPermitted);
    }
    match addr.checked_add(len) {
        Some(end) if end <= TASK_SIZE => Ok(()),
        _ => Err(KernelError::OutOfMemory),
    }
}

/// A placement hint is used only if the whole range is mappable
pub fn hint_ok(addr: u64, len: u64) -> bool {
    addr >= MMAP_MIN_ADDR && addr.checked_add(len).is_some_and(|end| end <= TASK_SIZE)
}

/// Top of the mmap region: STACK_TOP less a gap for the stack from
/// RLIMIT_STACK (Linux mmap_base: at least 128MB, at most 5/6 of the
/// space). An unlimited stack gets the minimum gap: hk always lays out
/// top-down (Linux switches to the legacy bottom-up layout).
pub fn mmap_base() -> u64 {
    const MIN_GAP: u64 = 128 << 20;
    const MAX_GAP: u64 = STACK_TOP / 6 * 5;
    let rlim = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_STACK);
    let rlim = if rlim == crate::task::rlimit::RLIM_INFINITY {
        0
    } else {
        rlim
    };
    let gap = rlim.saturating_add(STACK_GUARD_GAP).clamp(MIN_GAP, MAX_GAP);
    page_align_down(STACK_TOP - gap)
}

/// vm.max_map_count: most VMAs an address space may have (Linux
/// sysctl_max_map_count, DEFAULT_MAX_MAP_COUNT 65530)
pub static MAX_MAP_COUNT: AtomicUsize = AtomicUsize::new(65530);

fn max_map_count() -> usize {
    MAX_MAP_COUNT.load(Ordering::Relaxed)
}

/// /proc/sys/vm files of the address-space code
pub static MM_CTLS: &[crate::sysctl::Ctl] = &[crate::sysctl::Ctl::usize(
    "vm/max_map_count",
    0o644,
    &MAX_MAP_COUNT,
    0,
    i32::MAX as usize,
)];

/// Per-task memory descriptor
///
/// Manages the virtual memory areas (VMAs) for a task's address space in an
/// ordered tree keyed by `vma.start()` (Linux mm->mm_mt). Its nodes are
/// allocated before the map changes ([`VmaNode`], Linux
/// vma_iter_prealloc): putting a VMA in, or moving one to another key,
/// allocates nothing and cannot fail.
///
/// # Invariants
///
/// Every entry `(k, v)` in `vmas` satisfies `k == v.start()`,
/// `v.start() < v.end()`, and adjacent entries are strictly non-overlapping
/// (`prev.end() <= next.start()`). `VmaMap` is the sole mutator of live VMA
/// metadata (under `mmap_lock` write).
#[derive(Default)]
pub struct VmaMap {
    /// Ordered map of disjoint non-empty `[start, end)` VMAs keyed by
    /// `vma.start()` (each `Arc<Vma>` allocated from `VMA_CACHE`).
    vmas: VmaTree,
    /// Top of the mmap region: allocations grow down from here
    mmap_base: u64,
    /// Initial program break (page-aligned end of loaded segments)
    start_brk: u64,
    /// Current program break
    brk: u64,
    /// Count of locked pages (in pages, not bytes)
    /// Used for resource limit checking (RLIMIT_MEMLOCK)
    locked_vm: u64,
    /// Total virtual memory (in pages)
    /// Used for resource limit checking (RLIMIT_AS)
    total_vm: u64,
    /// Default flags for new VMAs (set by mlockall with MCL_FUTURE)
    /// Contains VmFlags::LOCKED and/or VmFlags::LOCKONFAULT when MCL_FUTURE is active
    def_flags: VmFlags,
    /// The executable, writes to it denied while this image runs (Linux
    /// mm->exe_file): /proc/<pid>/exe. Released with the mappings by
    /// the last user (Linux __mmput), never by the last mm_count
    /// reference, which may go with interrupts off (finish_task_switch)
    exe_file: Option<crate::fs::file::DenyWrite>,
    /// Where exec put the image, arguments and environment
    args: MmLayout,
    /// The address space these VMAs belong to and its top-level table,
    /// for the reverse-map chains of anonymous VMAs (set when the `Mm`
    /// is built; none in host tests)
    owner: Weak<Mm>,
    pgd: u64,
}

/// The VMA tree: `vma.start()` to the VMA
pub type VmaTree = RbTree<u64, Arc<Vma>>;

/// Memory for one node of the VMA tree, allocated before the map is
/// changed (Linux vma_iter_prealloc)
pub(in crate::mm) type VmaNode = RbTreeNodeReservation<u64, Arc<Vma>>;

/// A VMA ready to go into a [`VmaMap`] ([`VmaMap::insert_prepare`]):
/// allocated, with the tree node it goes in and its places on its
/// reverse-map chains kept, but on no chain and in no map yet, so no
/// reverse-map walk finds it (Linux: vma_link_file comes after
/// vma_iter_store_new). For [`VmaMap::insert_commit`], which cannot
/// fail; dropped, it gives back what it kept.
pub struct NewVma {
    vma: Arc<Vma>,
    /// `None` once it is in the map
    node: Option<VmaNode>,
}

impl Drop for NewVma {
    fn drop(&mut self) {
        if self.node.is_some() {
            link_unreserve(&self.vma);
        }
    }
}

/// Room for `v` on its reverse-map chains (its anon_vma's and its
/// file's i_mmap), for `VmaMap::link_reserved`: ENOMEM with none kept
fn link_reserve(v: &Vma) -> KernelResult<()> {
    if let Some(av) = v.anon_vma() {
        av.reserve(v)?;
    }
    if let Some(i) = v.inode()
        && let Err(e) = i.i_mapping().i_mmap.reserve()
    {
        if let Some(av) = v.anon_vma() {
            av.unreserve(v);
        }
        return Err(e);
    }
    Ok(())
}

/// Give back the room `link_reserve` kept for `v`
fn link_unreserve(v: &Vma) {
    if let Some(av) = v.anon_vma() {
        av.unreserve(v);
    }
    if let Some(i) = v.inode() {
        i.i_mapping().i_mmap.unreserve();
    }
}

impl core::ops::Deref for NewVma {
    type Target = Vma;

    fn deref(&self) -> &Vma {
        &self.vma
    }
}

/// Iterator over all VMAs in a [`VmaMap`] in ascending address order.
pub struct VmaIter<'a> {
    inner: crate::util::rbtree::Iter<'a, u64, Arc<Vma>>,
}

impl<'a> Iterator for VmaIter<'a> {
    type Item = &'a Vma;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(_, v)| v.as_ref())
    }
}

/// Iterator over all VMAs intersecting a half-open `[start, end)` range in
/// ascending address order (`O(log n + k)`).
pub struct VmaRangeIter<'a> {
    /// From the first VMA of the range on, and the range's end
    inner: Option<(crate::util::rbtree::Iter<'a, u64, Arc<Vma>>, u64)>,
}

impl<'a> Iterator for VmaRangeIter<'a> {
    type Item = &'a Vma;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (it, end) = self.inner.as_mut()?;
        it.next()
            .filter(|(s, _)| **s < *end)
            .map(|(_, v)| v.as_ref())
    }
}

/// Borrowed positional cursor into a [`VmaMap`].
///
/// Borrowing `&'a VmaMap` statically prevents holding a cursor across any
/// `&mut VmaMap` mutation, eliminating stale VMA index bugs at compile time.
#[derive(Clone, Copy)]
pub struct VmaCursor<'a> {
    map: &'a VmaMap,
    cur: Option<(u64, &'a Vma)>,
}

impl<'a> VmaCursor<'a> {
    /// Current VMA under the cursor, if positioned on one (`O(1)`).
    #[inline]
    pub fn get(&self) -> Option<&'a Vma> {
        self.cur.map(|(_, v)| v)
    }

    /// Advance the cursor to the next VMA in ascending address order (`O(log n)`).
    pub fn move_next(&mut self) -> Option<&'a Vma> {
        let (k, _) = self.cur?;
        self.cur = self.map.after(k).map(|(nk, v)| (nk, v.as_ref()));
        self.get()
    }
}

/// Where exec put the image and the initial stack (Linux mm->start_code
/// .. env_end, start_stack): /proc/<pid>/cmdline, environ, stat and
/// status read it
#[derive(Clone, Copy, Default, Debug)]
pub struct MmLayout {
    pub start_code: u64,
    pub end_code: u64,
    pub start_data: u64,
    pub end_data: u64,
    pub arg_start: u64,
    pub arg_end: u64,
    pub env_start: u64,
    pub env_end: u64,
    /// Initial stack pointer (argc)
    pub start_stack: u64,
}

impl VmaMap {
    /// Create a new memory descriptor
    pub fn new(mmap_base: u64) -> Self {
        Self {
            mmap_base,
            ..Default::default()
        }
    }

    /// Copy non-VMA address-space header fields for `dup_mm` (memory locks and
    /// `MCL_FUTURE` are not inherited).
    pub(in crate::mm) fn dup_header(&self) -> Self {
        Self {
            mmap_base: self.mmap_base,
            start_brk: self.start_brk,
            brk: self.brk,
            total_vm: self.total_vm,
            exe_file: self.exe_file.clone(),
            args: self.args,
            ..Default::default()
        }
    }

    /// Tie the VMAs to their address space (before any is inserted)
    pub(in crate::mm) fn set_owner(&mut self, owner: &Weak<Mm>, pgd: u64) {
        debug_assert!(self.vmas.is_empty());
        self.owner = owner.clone();
        self.pgd = pgd;
    }

    // Reverse-map chains: link on VMA creation/split, unlink on
    // removal/merge/exit. In-place metadata updates (`prot`, `flags`,
    // `start`, `end`, `pgoff`) mutate `Vma.core` directly and are
    // immediately visible to rmap walkers via `Avc`'s `Weak<Vma>`.

    /// Put `v` on its reverse-map chains (its anon_vma's and its
    /// file's i_mmap): ENOMEM with `v` on none
    pub(in crate::mm) fn link(&self, v: &Arc<Vma>) -> KernelResult<()> {
        link_reserve(v)?;
        self.link_reserved(v);
        Ok(())
    }

    /// Insert a preallocated node and already-linked VMA during `dup_mm`.
    pub(in crate::mm) fn insert_fork_node(&mut self, node: VmaNode, start: u64, vma: Arc<Vma>) {
        let old = self.vmas.insert(node.into_node(start, vma));
        debug_assert!(old.is_none());
    }

    /// Put `v` on its chains in the room `link_reserve` kept: nothing
    /// is allocated
    fn link_reserved(&self, v: &Arc<Vma>) {
        if let Some(av) = v.anon_vma() {
            av.link_anon_reserved(v, &self.owner, self.pgd);
        }
        if let Some(i) = v.inode() {
            if v.shared_maywrite() {
                i.i_mapping().allow_writable();
            }
            i.i_mapping().i_mmap.link_reserved(v, &self.owner, self.pgd);
        }
    }

    /// Drop the chain entries of `v` before `v` is dropped or its page tables
    /// are freed.
    fn unlink(&self, v: &Arc<Vma>) {
        if let Some(av) = v.anon_vma() {
            av.unlink(v);
        }
        if let Some(i) = v.inode() {
            if v.shared_maywrite() {
                i.i_mapping().unmap_writable();
            }
            i.i_mapping().i_mmap.unlink(v);
        }
    }

    // O(log n) lookups and borrowed cursor / range iteration

    /// The start of the first VMA starting at or above `k` (`O(log n)`)
    fn first_from(&self, k: u64) -> Option<u64> {
        self.vmas.range_from(&k).next().map(|(&s, _)| s)
    }

    /// The first VMA starting above `k` (`O(log n)`)
    fn after(&self, k: u64) -> Option<(u64, &Arc<Vma>)> {
        self.vmas
            .range_from(&k)
            .find(|(s, _)| **s > k)
            .map(|(&s, v)| (s, v))
    }

    /// Internal helper: `(start, &Vma)` for the first VMA with `end > addr`.
    fn next_vma_entry(&self, addr: u64) -> Option<(u64, &Vma)> {
        if let Some((&s, v)) = self.vmas.floor(&addr)
            && v.end() > addr
        {
            return Some((s, v.as_ref()));
        }
        self.vmas
            .range_from(&addr)
            .next()
            .map(|(&s, v)| (s, v.as_ref()))
    }

    /// Find VMA containing `addr` (`O(log n)`).
    pub fn find_vma(&self, addr: u64) -> Option<&Vma> {
        let (_, vma) = self.vmas.floor(&addr)?;
        vma.contains(addr).then_some(vma.as_ref())
    }

    /// Find VMA starting at exactly `addr` (`O(log n)`).
    pub fn find_vma_exact(&self, addr: u64) -> Option<&Vma> {
        self.vmas.get(&addr).map(Arc::as_ref)
    }

    /// First VMA ending above `addr`: the one containing it, or the next one
    /// above (Linux `find_vma`, `O(log n)`).
    pub fn next_vma(&self, addr: u64) -> Option<&Vma> {
        self.next_vma_entry(addr).map(|(_, v)| v)
    }

    /// `(prev, next)` around `addr` (Linux `find_vma_prev`, `O(log n)`):
    /// `next` is the first VMA ending above `addr` (same as [`Self::next_vma`]),
    /// and `prev` is the VMA immediately preceding `next` (or the highest VMA
    /// if `next` is `None`).
    fn find_vma_prev(&self, addr: u64) -> (Option<&Vma>, Option<&Vma>) {
        if let Some((&s, v)) = self.vmas.floor(&addr) {
            if v.end() > addr {
                let prev = self.vmas.before(&s).map(|(_, p)| p.as_ref());
                return (prev, Some(v.as_ref()));
            }
            let next = self.after(s).map(|(_, n)| n.as_ref());
            return (Some(v.as_ref()), next);
        }
        let next = self.vmas.iter().next().map(|(_, n)| n.as_ref());
        (None, next)
    }

    /// Borrowed cursor positioned at the first VMA ending above `addr` (`O(log n)`).
    pub fn cursor(&self, addr: u64) -> VmaCursor<'_> {
        VmaCursor {
            map: self,
            cur: self.next_vma_entry(addr),
        }
    }

    /// Borrowed cursor positioned at the VMA starting at `start`, if any (`O(log n)`).
    pub fn cursor_exact(&self, start: u64) -> VmaCursor<'_> {
        VmaCursor {
            map: self,
            cur: self.vmas.get(&start).map(|v| (start, v.as_ref())),
        }
    }

    /// Iterator over all VMAs intersecting `[start, end)` in ascending address
    /// order (`O(log n + k)`).
    pub fn vmas_in_range(&self, start: u64, end: u64) -> VmaRangeIter<'_> {
        if start >= end {
            return VmaRangeIter { inner: None };
        }
        let first_key = match self.vmas.floor(&start) {
            Some((&s, v)) if v.end() > start => s,
            _ => start,
        };
        VmaRangeIter {
            inner: Some((self.vmas.range_from(&first_key), end)),
        }
    }

    /// Iterator over all VMAs in ascending address order.
    pub fn iter(&self) -> VmaIter<'_> {
        VmaIter {
            inner: self.vmas.iter(),
        }
    }

    // In-place VMA metadata mutations (VmaMap is the sole writer)

    /// Set the protection of the VMA starting at `start` (`mprotect`).
    ///
    /// Updates `Vma.core.prot` directly so reverse-map walkers immediately
    /// observe the new `is_executable()` without any relink.
    pub fn set_prot(&mut self, start: u64, prot: Prot) -> bool {
        let Some(v) = self.vmas.get(&start) else {
            return false;
        };
        v.set_prot_locked(prot);
        true
    }

    /// Set the flags of the VMA starting at `start` (`mlock`, `madvise`,
    /// `mremap` dontunmap).
    ///
    /// Updates `Vma.core.flags` directly so reverse-map walkers immediately
    /// observe the new lock state without any relink.
    pub fn set_flags(&mut self, start: u64, flags: VmFlags) -> bool {
        let Some(v) = self.vmas.get(&start) else {
            return false;
        };
        v.set_flags_locked(flags);
        true
    }

    /// Update flags on every VMA in address order.
    pub fn update_all_vma_flags(&mut self, mut f: impl FnMut(&Vma) -> VmFlags) {
        for (_, vma) in self.vmas.iter() {
            let flags = f(vma);
            if flags != vma.flags() {
                vma.set_flags_locked(flags);
            }
        }
    }

    /// Set the NUMA memory policy of the VMA starting at `start` (`mbind`).
    pub fn set_policy(&mut self, start: u64, policy: Option<super::mempolicy::Mempolicy>) -> bool {
        let Some(v) = self.vmas.get(&start) else {
            return false;
        };
        v.set_mempolicy_locked(policy);
        true
    }

    /// Move the end of the VMA starting at `start` (`brk`).
    pub fn set_end(&mut self, start: u64, end: u64) -> bool {
        let Some(v) = self.vmas.get(&start) else {
            return false;
        };
        debug_assert!(end > start, "set_end: non-empty VMA invariant");
        debug_assert!(
            self.after(start).is_none_or(|(ns, _)| end <= ns),
            "set_end: overlaps next VMA"
        );
        v.set_end_locked(end);
        true
    }

    /// Layout of the image, its arguments and environment
    pub fn args(&self) -> MmLayout {
        self.args
    }

    /// Record them at exec
    pub fn set_args(&mut self, a: MmLayout) {
        self.args = a;
    }

    /// The executable's path (/proc/<pid>/exe)
    pub fn exe(&self) -> Option<crate::fs::Path> {
        self.exe_file.as_ref().and_then(|f| f.file().f_path())
    }

    /// Take the executable away (the last user's exit, Linux __mmput's
    /// set_mm_exe_file(mm, NULL)), to drop it with no lock held
    pub fn take_exe(&mut self) -> Option<crate::fs::file::DenyWrite> {
        self.exe_file.take()
    }

    /// Record the executable at exec (Linux set_mm_exe_file)
    pub fn set_exe(&mut self, exe: crate::fs::file::DenyWrite) {
        self.exe_file = Some(exe);
    }

    /// Set the program break region (called during ELF loading)
    pub fn set_brk(&mut self, start_brk: u64) {
        self.start_brk = start_brk;
        self.brk = start_brk;
    }

    /// Get the current program break
    pub fn get_brk(&self) -> u64 {
        self.brk
    }

    /// Get the initial program break
    pub fn get_start_brk(&self) -> u64 {
        self.start_brk
    }

    /// Update the current program break
    pub fn update_brk(&mut self, new_brk: u64) {
        self.brk = new_brk;
    }

    /// VMAs in the address space (Linux mm->map_count)
    pub fn map_count(&self) -> usize {
        self.vmas.len()
    }

    /// Room for another mapping (Linux do_mmap, do_brk_flags: ENOMEM
    /// once map_count exceeds vm.max_map_count)
    pub fn may_map(&self) -> bool {
        self.map_count() <= max_map_count()
    }

    /// Unmapping `[start, end)` may split a VMA in two (Linux
    /// `vms_gather_munmap_vmas`: refused once `map_count` reaches
    /// `vm.max_map_count`, a hole inside one VMA being the only unmap
    /// that adds one). `O(log n)`.
    pub fn may_unmap(&self, start: u64, end: u64) -> bool {
        self.map_count() < max_map_count()
            || !self
                .find_vma(start)
                .is_some_and(|v| v.start() < start && end < v.end())
    }

    /// Split the VMA starting at `start` at `at` like [`Self::split_vma`],
    /// refused with `ENOMEM` at `vm.max_map_count` (Linux `split_vma`:
    /// `mprotect`, `madvise`). Returns the start address (`at`) of the new
    /// upper VMA.
    pub fn split_checked(&mut self, start: u64, at: u64) -> Result<u64, KernelError> {
        if self.map_count() >= max_map_count() {
            return Err(KernelError::OutOfMemory);
        }
        self.split_vma(start, at)
    }

    /// Split the VMA containing `addr` there, if it starts below it
    /// (`O(log n)`): ENOMEM at `vm.max_map_count` or without memory,
    /// the address space as it was
    pub fn split_at_checked(&mut self, addr: u64) -> Result<(), KernelError> {
        match self.find_vma(addr) {
            Some(v) if v.start() < addr => {
                let start = v.start();
                self.split_checked(start, addr).map(|_| ())
            }
            _ => Ok(()),
        }
    }

    /// Insert a VMA, maintaining disjoint sorted order by start address (`O(log n)`).
    ///
    /// Returns the start address of the inserted VMA, for use with
    /// [`Self::merge_adjacent`]; ENOMEM with the address space as it was.
    pub fn insert_vma(&mut self, vma: Vma) -> KernelResult<u64> {
        let v = self.insert_prepare(vma)?;
        Ok(self.insert_commit(v))
    }

    /// The part of [`Self::insert_vma`] that can fail (Linux
    /// vm_area_alloc, vma_iter_prealloc and the anon_vma_chain
    /// allocations): `vma` allocated, its tree node and its places on
    /// its reverse-map chains kept. The map is not looked at and the
    /// VMA is on no chain: its range may still be mapped, for a caller
    /// that replaces what is there and unmaps it only once nothing can
    /// fail any more (MAP_FIXED, SHM_REMAP). The result goes to
    /// [`Self::insert_commit`]; dropped, nothing is left of it.
    pub fn insert_prepare(&self, vma: Vma) -> KernelResult<NewVma> {
        let (start, end) = vma.range();
        assert!(start < end, "insert_vma: empty VMA");
        let node = VmaNode::new()?;
        let vma = try_arc(vma)?;
        link_reserve(&vma)?;
        Ok(NewVma {
            vma,
            node: Some(node),
        })
    }

    /// Put the VMA [`Self::insert_prepare`] made on its chains and in
    /// the map, which allocates nothing and cannot fail; its start
    pub fn insert_commit(&mut self, mut new: NewVma) -> u64 {
        let node = new.node.take().expect("a prepared VMA has its node");
        let vma = new.vma.clone();
        let (start, end) = vma.range();
        // VMAs never overlap: two would own the same pages and free
        // them twice (callers remove the range first, as Linux
        // vma_link's callers do)
        assert!(
            self.vmas
                .floor(&start)
                .is_none_or(|(_, prev)| prev.end() <= start),
            "insert_vma: overlaps the VMA below"
        );
        assert!(
            self.vmas
                .range_from(&start)
                .next()
                .is_none_or(|(&next_start, _)| end <= next_start),
            "insert_vma: overlaps the VMA above"
        );
        self.link_reserved(&vma);
        let old = self.vmas.insert(node.into_node(start, vma));
        debug_assert!(old.is_none());
        start
    }

    /// The VMA parts inside `[start, end)`, about to be unmapped (Linux
    /// `vms_gather_munmap_vmas`): a VMA straddling `start` or `end` is split
    /// there and keeps its outside part. They stay in the tree and on their
    /// reverse-map chains until [`Self::remove_gathered`], so that whoever
    /// walks a chain finds their pages until these are unmapped.
    ///
    /// Touches only VMAs intersecting `[start, end)` in `O(log n + k)`.
    ///
    /// ENOMEM (a split, or the list returned): at most an edge is split,
    /// which maps what it mapped.
    pub fn gather_range(&mut self, start: u64, end: u64) -> KernelResult<Vec<Arc<Vma>>> {
        let mut inside = Vec::new();
        if start >= end {
            return Ok(inside);
        }
        for at in [start, end] {
            if let Some(v) = self.find_vma(at) {
                let (vs, ve) = v.range();
                if vs < at && at < ve {
                    self.split_vma(vs, at)?;
                }
            }
        }
        let n = self.vmas_from(start, end).count();
        crate::util::kmem::try_reserve(&mut inside, n)?;
        inside.extend(self.vmas_from(start, end).cloned());
        Ok(inside)
    }

    /// The VMAs starting in `[start, end)`
    fn vmas_from(&self, start: u64, end: u64) -> impl Iterator<Item = &Arc<Vma>> {
        let from = self.vmas.range_from(&start);
        from.take_while(move |(s, _)| **s < end).map(|(_, v)| v)
    }

    /// Take the VMAs of [`Self::gather_range`], unmapped since, off the tree
    /// and their reverse-map chains (Linux `free_pgtables`'
    /// unlink_file_vma and unlink_anon_vmas, after unmap_vmas). The caller
    /// drops them outside `mmap_lock`.
    pub fn remove_gathered(&mut self, gathered: &[Arc<Vma>]) {
        for v in gathered {
            if let Some(node) = self.vmas.remove_node(&v.start()) {
                let (_, v) = node.into_key_value();
                self.unlink(&v);
            }
        }
    }

    /// Both steps at once, for tests of the tree
    #[cfg(test)]
    fn remove_range(&mut self, start: u64, end: u64) -> KernelResult<Vec<Arc<Vma>>> {
        let gathered = self.gather_range(start, end)?;
        self.remove_gathered(&gathered);
        Ok(gathered)
    }

    /// Find a free virtual address range of the given size.
    ///
    /// Top-down: the highest gap below `mmap_base` and above `MMAP_MIN_ADDR`
    /// that fits (Linux `arch_get_unmapped_area_topdown`), starting directly at
    /// the VMA below `mmap_base` without scanning VMAs above it.
    pub fn find_free_region(&self, size: u64) -> Option<u64> {
        let mut top = self.mmap_base;
        for (&vma_start, vma) in self.vmas.rev_before(&self.mmap_base) {
            let vma_end = vma.end();
            if vma_end <= top && top - vma_end >= size {
                return top.checked_sub(size).filter(|&a| a >= MMAP_MIN_ADDR);
            }
            top = top.min(vma_start);
        }
        top.checked_sub(size).filter(|&a| a >= MMAP_MIN_ADDR)
    }

    /// The free gap holding `[start, end)`: the end of the VMA below it
    /// (`0` if none) and the start of the one above (the page-table ceiling
    /// if none), the bounds of `memory::free_pgtables` (`O(log n)`).
    pub fn gap_around(&self, start: u64, end: u64) -> (u64, u64) {
        let floor = self
            .vmas
            .rev_before(&start)
            .find_map(|(_, v)| {
                let ve = v.end();
                (ve <= start).then_some(ve)
            })
            .unwrap_or(0);
        let ceiling = self
            .first_from(end)
            .unwrap_or_else(super::memory::pgtables_ceiling);
        (floor, ceiling)
    }

    /// Bytes of `[start, end)` already mapped (Linux `count_vma_pages_range`,
    /// in bytes): what a fixed mapping there replaces (`O(log n + k)`).
    pub fn mapped_in(&self, start: u64, end: u64) -> u64 {
        self.vmas_in_range(start, end)
            .map(|v| {
                let (vs, ve) = v.range();
                ve.min(end).saturating_sub(vs.max(start))
            })
            .sum()
    }

    /// Whether the address space may grow by `len` bytes, `replaced`
    /// of them already mapped where they go (Linux may_expand_vm with
    /// mmap_region's overlap): RLIMIT_AS
    pub fn may_expand(&self, len: u64, replaced: u64) -> bool {
        let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_AS);
        limit == crate::task::rlimit::RLIM_INFINITY
            || (self.total_vm() * PAGE_SIZE)
                .saturating_sub(replaced)
                .saturating_add(len)
                <= limit
    }

    /// Check if `[start, end)` overlaps any existing VMA (`O(log n)`).
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.vmas_in_range(start, end).next().is_some()
    }

    /// Remove every VMA, resetting the VM counters (`exit_mmap`): each
    /// leaves its reverse-map chain before the page tables go. They
    /// come back in their tree, for the caller to drop once it has
    /// unlocked: an exiting task allocates nothing to hold them.
    pub fn take_vmas(&mut self) -> VmaTree {
        self.total_vm = 0;
        self.locked_vm = 0;
        let vmas = core::mem::take(&mut self.vmas);
        for (_, v) in vmas.iter() {
            self.unlink(v);
        }
        vmas
    }

    // Memory locking (mlock/mlockall) support

    /// Get the count of locked pages
    pub fn locked_vm(&self) -> u64 {
        self.locked_vm
    }

    /// Add to the locked page count
    pub fn add_locked_vm(&mut self, pages: u64) {
        self.locked_vm = self.locked_vm.saturating_add(pages);
    }

    /// Subtract from the locked page count
    pub fn sub_locked_vm(&mut self, pages: u64) {
        self.locked_vm = self.locked_vm.saturating_sub(pages);
    }

    /// Reset the locked page count to zero
    pub fn reset_locked_vm(&mut self) {
        self.locked_vm = 0;
    }

    // Total VM tracking (for RLIMIT_AS)

    /// Get the total virtual memory in pages
    pub fn total_vm(&self) -> u64 {
        self.total_vm
    }

    /// Add to the total virtual memory count
    pub fn add_total_vm(&mut self, pages: u64) {
        self.total_vm = self.total_vm.saturating_add(pages);
    }

    /// Subtract from the total virtual memory count
    pub fn sub_total_vm(&mut self, pages: u64) {
        self.total_vm = self.total_vm.saturating_sub(pages);
    }

    /// Get the default VMA flags (set by mlockall MCL_FUTURE)
    pub fn def_flags(&self) -> VmFlags {
        self.def_flags
    }

    /// Set the default VMA flags
    pub fn set_def_flags(&mut self, flags: VmFlags) {
        self.def_flags = flags;
    }

    // Stack expansion (MAP_GROWSDOWN) support

    /// Find the start address of a growsdown VMA that could expand to cover
    /// `addr` (`O(log n)`).
    ///
    /// Returns `Some(vma_start)` if the first VMA above `addr` has
    /// `VM_GROWSDOWN` and expanding down to `addr` respects `STACK_GUARD_GAP`
    /// against the immediately preceding VMA.
    pub fn find_expandable_vma(&self, addr: u64) -> Option<u64> {
        let (prev, next) = self.find_vma_prev(addr);
        let vma = next?;
        let start = vma.start();
        if addr >= start || !vma.is_growsdown() {
            return None;
        }
        if let Some(prev) = prev
            && addr < prev.end().saturating_add(STACK_GUARD_GAP)
        {
            return None;
        }
        Some(start)
    }

    /// Expand the growsdown VMA starting at `vma_start` downward to include
    /// `address`.
    ///
    /// Takes the VMA's node off the tree, atomically updates `(start,
    /// pgoff)` on `Vma.core`, and puts the same node back under the new
    /// key, so the key invariant is preserved and nothing is allocated.
    pub fn expand_downwards(&mut self, vma_start: u64, address: u64) -> KernelResult<()> {
        let address = page_align_down(address);

        let vma = self.vmas.get(&vma_start).ok_or(KernelError::BadAddress)?;
        let core = vma.core();
        if address >= core.start {
            return Ok(()); // Already covered
        }

        if !core.flags.contains(VmFlags::GROWSDOWN) {
            return Err(KernelError::BadAddress);
        }

        // Guard against colliding with or violating guard gap of preceding VMA
        if let Some((_, prev)) = self.vmas.before(&vma_start)
            && address < prev.end().saturating_add(STACK_GUARD_GAP)
        {
            return Err(KernelError::BadAddress);
        }

        // The stack may not grow past RLIMIT_STACK (Linux acct_stack_growth)
        let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_STACK);
        if core.end - address > limit {
            return Err(KernelError::BadAddress);
        }

        let grow_pages = (core.start - address) >> PAGE_SHIFT;

        // Its pages keep their index (Linux expand_downwards lowers
        // vm_pgoff): a VMA moved up by mremap keeps a small pgoff and
        // cannot grow below index 0 (Linux: grow <= vm_pgoff, ENOMEM)
        let Some(pgoff) = core.pgoff.checked_sub(grow_pages) else {
            return Err(KernelError::OutOfMemory); // the access is SIGSEGV
        };
        let locked = core.flags.contains(VmFlags::LOCKED);

        // Preserve the key invariant: off the tree, update core, back
        // on under the new key in the node it had
        let vma = vma.clone();
        let node = self
            .vmas
            .remove_node(&vma_start)
            .ok_or(KernelError::BadAddress)?
            .into_reservation();
        vma.set_start_and_pgoff_locked(address, pgoff);
        let old = self.vmas.insert(node.into_node(address, vma));
        debug_assert!(old.is_none());

        self.total_vm = self.total_vm.saturating_add(grow_pages);
        if locked {
            self.locked_vm = self.locked_vm.saturating_add(grow_pages);
        }

        Ok(())
    }

    // Splitting, expanding, removing, and merging (address-keyed, O(log n))

    /// Try to expand the end address of the VMA starting at `start` in-place (`O(log n)`).
    ///
    /// Returns `true` if expansion succeeded (no collision with next VMA),
    /// `false` otherwise.
    pub fn try_expand_vma(&mut self, start: u64, new_end: u64) -> bool {
        let Some(vma) = self.vmas.get(&start) else {
            return false;
        };
        if let Some((next_start, _)) = self.after(start)
            && new_end > next_start
        {
            return false;
        }
        if new_end > TASK_SIZE {
            return false;
        }
        let old_end = vma.end();
        let locked = vma.is_locked();
        vma.set_end_locked(new_end);

        let grow_pages = (new_end - old_end) >> PAGE_SHIFT;
        self.total_vm = self.total_vm.saturating_add(grow_pages);
        if locked {
            self.locked_vm = self.locked_vm.saturating_add(grow_pages);
        }
        true
    }

    /// Remove the VMA starting at `start` and return it (`O(log n)`).
    ///
    /// Updates `total_vm` and `locked_vm` accounting and unlinks rmap chains.
    pub fn remove_vma(&mut self, start: u64) -> Option<Arc<Vma>> {
        let (_, vma) = self.vmas.remove_node(&start)?.into_key_value();
        self.unlink(&vma);
        let pages = vma.size() >> PAGE_SHIFT;
        self.total_vm = self.total_vm.saturating_sub(pages);
        if vma.is_locked() {
            self.locked_vm = self.locked_vm.saturating_sub(pages);
        }
        Some(vma)
    }

    /// Split the VMA starting at `start` at `split_addr`, creating two VMAs (`O(log n)`).
    ///
    /// The original VMA is truncated to `[start, split_addr)` and a new VMA is
    /// inserted for `[split_addr, end)`. The new VMA is linked into reverse-map
    /// chains before the original is truncated so concurrent walkers never miss
    /// `[split_addr, end)`.
    ///
    /// Returns `split_addr` (the key of the new upper VMA). ENOMEM
    /// (Linux __split_vma: vm_area_dup, vma_iter_prealloc,
    /// anon_vma_clone) with the VMA whole, also when no VMA starts at
    /// `start` or `split_addr` is not inside it.
    fn split_vma(&mut self, start: u64, split_addr: u64) -> KernelResult<u64> {
        let vma = self.vmas.get(&start).ok_or(KernelError::OutOfMemory)?;
        let upper = vma
            .clone_for_split(split_addr)
            .ok_or(KernelError::OutOfMemory)?;
        let node = VmaNode::new()?;
        let new_vma = try_arc(upper)?;
        // Link upper half before shrinking lower half so rmap coverage never has a gap.
        self.link(&new_vma)?;
        vma.set_end_locked(split_addr);
        let old = self.vmas.insert(node.into_node(split_addr, new_vma));
        debug_assert!(old.is_none());
        Ok(split_addr)
    }

    /// Try to merge the VMA starting at `start` with the next VMA (`O(log n)`).
    fn try_merge_with_next(&mut self, start: u64) -> bool {
        let Some(cur) = self.vmas.get(&start) else {
            return false;
        };
        let Some((next_start, next)) = self.after(start) else {
            return false;
        };
        if !cur.can_merge_with(next) {
            return false;
        }
        let next_end = next.end();
        // Expand `cur` before unlinking `next` so rmap coverage never has a gap.
        cur.set_end_locked(next_end);
        let removed = self
            .vmas
            .remove_node(&next_start)
            .expect("next VMA present");
        self.unlink(&removed.into_key_value().1);
        true
    }

    /// Try to merge the VMA starting at `start` with the previous VMA (`O(log n)`).
    ///
    /// Returns `Some(prev_start)` if merged, `None` otherwise.
    fn try_merge_with_prev(&mut self, start: u64) -> Option<u64> {
        let cur = self.vmas.get(&start)?;
        let (&prev_start, prev) = self.vmas.before(&start)?;
        if !prev.can_merge_with(cur) {
            return None;
        }
        let cur_end = cur.end();
        // Expand `prev` before unlinking `cur` so rmap coverage never has a gap.
        prev.set_end_locked(cur_end);
        let removed = self.vmas.remove_node(&start).expect("current VMA present");
        self.unlink(&removed.into_key_value().1);
        Some(prev_start)
    }

    /// Merge adjacent VMAs starting from `start` (`O(log n)` per merge).
    ///
    /// Cascades forward (merging with following VMAs) until no more merges,
    /// then attempts to merge with the preceding VMA.
    pub fn merge_adjacent(&mut self, start: u64) {
        if self.vmas.get(&start).is_none() {
            return;
        }
        while self.try_merge_with_next(start) {}
        self.try_merge_with_prev(start);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::vma::anon_vma::AnonVma;

    fn map(ranges: &[(u64, u64)]) -> VmaMap {
        let mut m = VmaMap::new(0x7000_0000);
        for &(a, b) in ranges {
            m.insert_vma(Vma::new(a, b, Prot::READ, VmFlags::ANONYMOUS))
                .unwrap();
        }
        m
    }

    fn spans(m: &VmaMap) -> Vec<(u64, u64)> {
        m.iter().map(Vma::range).collect()
    }

    #[test]
    fn free_area_top_down() {
        // Empty: just below mmap_base
        let m = map(&[]);
        assert_eq!(m.find_free_region(0x1000), Some(0x6fff_f000));
        // A VMA straddling mmap_base: below its start
        let m = map(&[(0x6fff_0000, 0x7001_0000)]);
        assert_eq!(m.find_free_region(0x1000), Some(0x6ffe_f000));
        // An exact-fit gap is taken, the highest one first
        let m = map(&[(0x5000_0000, 0x6000_0000), (0x6000_1000, 0x7000_0000)]);
        assert_eq!(m.find_free_region(0x1000), Some(0x6000_0000));
        assert_eq!(m.find_free_region(0x2000), Some(0x4fff_e000));
        // Nothing fits above MMAP_MIN_ADDR
        let m = map(&[]);
        assert_eq!(
            m.find_free_region(0x7000_0000 - MMAP_MIN_ADDR + 0x1000),
            None
        );
    }

    #[test]
    fn gap_around_bounds() {
        let m = map(&[]);
        let (floor, ceiling) = m.gap_around(0x1000_0000, 0x1000_1000);
        assert_eq!(floor, 0);
        assert!(ceiling >= 0x1000_1000);
        let m = map(&[(0x1000, 0x2000), (0x9000, 0xa000)]);
        assert_eq!(m.gap_around(0x4000, 0x5000), (0x2000, 0x9000));
    }

    #[test]
    fn split_then_merge_back() {
        let mut m = map(&[(0x10000, 0x20000)]);
        m.split_at_checked(0x14000).unwrap();
        assert_eq!(spans(&m), [(0x10000, 0x14000), (0x14000, 0x20000)]);
        assert!(m.find_vma_exact(0x14000).is_some());
        m.merge_adjacent(0x14000);
        assert_eq!(spans(&m), [(0x10000, 0x20000)]);
        // Different protections do not merge
        let mut m = map(&[(0x10000, 0x20000)]);
        m.split_at_checked(0x14000).unwrap();
        assert!(m.set_prot(0x14000, Prot::READ | Prot::WRITE));
        m.merge_adjacent(0x14000);
        assert_eq!(m.iter().count(), 2);
    }

    #[test]
    fn remove_range_splits_edges() {
        let mut m = map(&[(0x10000, 0x20000), (0x30000, 0x40000)]);
        let gone = m.remove_range(0x18000, 0x34000).unwrap();
        let gone: Vec<_> = gone.iter().map(|v| v.range()).collect();
        assert_eq!(gone, [(0x18000, 0x20000), (0x30000, 0x34000)]);
        assert_eq!(spans(&m), [(0x10000, 0x18000), (0x34000, 0x40000)]);
    }

    #[test]
    fn remove_range_inside_one_vma() {
        let mut m = map(&[(0x10000, 0x20000)]);
        let gone = m.remove_range(0x11000, 0x12000).unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(spans(&m), [(0x10000, 0x11000), (0x12000, 0x20000)]);
    }

    /// The live chain snapshots `(start, end, pgoff, locked, exec)` of an AnonVma
    fn chain(av: &AnonVma) -> Vec<(u64, u64, u64, bool, bool)> {
        let mut v: Vec<_> = av
            .read()
            .iter()
            .filter_map(|c| {
                let s = c.snapshot(false)?;
                Some((s.start, s.end, s.pgoff, s.locked, s.exec))
            })
            .collect();
        v.sort();
        v
    }

    /// Every VMA change keeps the reverse-map chain live: split, mlock,
    /// mprotect, merge, partial unmap, exit
    #[test]
    fn chain_follows_vma_changes() {
        let mut m = VmaMap::new(0x7000_0000);
        m.set_owner(&Weak::new(), 7);
        let av = AnonVma::new().unwrap();
        let rw = Prot::READ | Prot::WRITE;
        let flags = VmFlags::ANONYMOUS;
        m.insert_vma(Vma::new_anon(0x10000, 0x20000, rw, flags, av.clone()))
            .unwrap();
        assert_eq!(chain(&av), [(0x10000, 0x20000, 0x10, false, false)]);
        let hi = m.split_vma(0x10000, 0x18000).unwrap();
        assert_eq!(hi, 0x18000);
        assert!(m.set_flags(hi, flags | VmFlags::LOCKED));
        assert_eq!(
            chain(&av),
            [
                (0x10000, 0x18000, 0x10, false, false),
                (0x18000, 0x20000, 0x18, true, false)
            ]
        );
        assert!(m.set_flags(hi, flags));
        m.merge_adjacent(0x10000);
        assert_eq!(chain(&av), [(0x10000, 0x20000, 0x10, false, false)]);
        let gone = m.remove_range(0x12000, 0x13000).unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(
            chain(&av),
            [
                (0x10000, 0x12000, 0x10, false, false),
                (0x13000, 0x20000, 0x13, false, false)
            ]
        );
        m.take_vmas();
        assert!(av.is_empty());
    }

    /// `mprotect` (`set_prot`) toggling `PROT_EXEC` on an existing VMA with an
    /// attached `anon_vma` is immediately visible through `Avc` with zero
    /// split/merge/relink (fixes stale `Avc.exec` bug by construction).
    #[test]
    fn set_prot_exec_immediately_observed_by_rmap() {
        let mut m = VmaMap::new(0x7000_0000);
        m.set_owner(&Weak::new(), 11);
        let av = AnonVma::new().unwrap();
        m.insert_vma(Vma::new_anon(
            0x20000,
            0x30000,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
            av.clone(),
        ))
        .unwrap();
        assert_eq!(chain(&av), [(0x20000, 0x30000, 0x20, false, false)]);

        // Turn PROT_EXEC on: Avc observes exec == true immediately.
        assert!(m.set_prot(0x20000, Prot::READ | Prot::EXEC));
        assert_eq!(chain(&av), [(0x20000, 0x30000, 0x20, false, true)]);

        // Turn PROT_EXEC off: Avc observes exec == false immediately.
        assert!(m.set_prot(0x20000, Prot::READ));
        assert_eq!(chain(&av), [(0x20000, 0x30000, 0x20, false, false)]);
    }

    /// `mlock` (`set_flags`) toggling `VmFlags::LOCKED` is immediately
    /// observed by `rmap` through `Avc` without any relink.
    #[test]
    fn set_flags_locked_immediately_observed_by_rmap() {
        let mut m = VmaMap::new(0x7000_0000);
        m.set_owner(&Weak::new(), 13);
        let av = AnonVma::new().unwrap();
        m.insert_vma(Vma::new_anon(
            0x40000,
            0x50000,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
            av.clone(),
        ))
        .unwrap();
        assert_eq!(chain(&av), [(0x40000, 0x50000, 0x40, false, false)]);

        assert!(m.set_flags(0x40000, VmFlags::ANONYMOUS | VmFlags::LOCKED));
        assert_eq!(chain(&av), [(0x40000, 0x50000, 0x40, true, false)]);

        assert!(m.set_flags(0x40000, VmFlags::ANONYMOUS));
        assert_eq!(chain(&av), [(0x40000, 0x50000, 0x40, false, false)]);
    }

    /// Dropping/unmapping a VMA releases `Arc<Vma>` cleanly with zero refcount
    /// cycles; any stale `Weak<Vma>` upgrades to `None`.
    #[test]
    fn unmap_releases_vma_without_refcount_cycle() {
        let mut m = VmaMap::new(0x7000_0000);
        m.set_owner(&Weak::new(), 17);
        let av = AnonVma::new().unwrap();
        m.insert_vma(Vma::new_anon(
            0x10000,
            0x20000,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
            av.clone(),
        ))
        .unwrap();
        // Grab a Weak<Vma> directly from the Avc before unmapping.
        let stale_avc = av.read()[0].clone();
        assert!(stale_avc.vma.upgrade().is_some());

        let removed = m.remove_range(0x10000, 0x20000).unwrap();
        assert_eq!(removed.len(), 1);
        assert!(av.is_empty());
        assert_eq!(Arc::strong_count(&removed[0]), 1);
        drop(removed);

        // Strong count reached 0: stale Weak<Vma> upgrades to None.
        assert!(stale_avc.vma.upgrade().is_none());
        assert!(stale_avc.snapshot(false).is_none());
    }

    /// BTreeMap VmaMap operations across thousands of VMAs: `find_vma`,
    /// `find_vma_exact`, `find_vma_prev`, `next_vma`, `vmas_in_range`,
    /// `VmaCursor`, `split`, `merge`, `remove_range`, and `expand_downwards`.
    #[test]
    fn btree_vma_map_thousands_of_vmas_and_cursor() {
        const COUNT: u64 = 4096;
        let mut m = VmaMap::new(0x7000_0000);
        let av = AnonVma::new().unwrap();
        // Insert 4096 disjoint 4KB VMAs spaced 8KB apart starting at 0x100000.
        for i in 0..COUNT {
            let start = 0x10_0000 + i * 0x2000;
            m.insert_vma(Vma::new(
                start,
                start + 0x1000,
                Prot::READ,
                VmFlags::ANONYMOUS,
            ))
            .unwrap();
        }
        assert_eq!(m.map_count(), COUNT as usize);

        // O(log n) point lookups and prev/next
        let mid = 0x10_0000 + 2048 * 0x2000;
        assert_eq!(
            m.find_vma(mid + 0x123).unwrap().range(),
            (mid, mid + 0x1000)
        );
        assert_eq!(m.find_vma_exact(mid).unwrap().end(), mid + 0x1000);
        assert!(m.find_vma(mid + 0x1000).is_none());
        let (prev, next) = m.find_vma_prev(mid + 0x1500);
        assert_eq!(prev.unwrap().start(), mid);
        assert_eq!(next.unwrap().start(), mid + 0x2000);
        assert_eq!(m.next_vma(mid + 0x1500).unwrap().start(), mid + 0x2000);

        // vmas_in_range returns exact intersecting subset
        let slice: Vec<u64> = m
            .vmas_in_range(mid + 0x500, mid + 3 * 0x2000 + 0x100)
            .map(Vma::start)
            .collect();
        assert_eq!(
            slice,
            [mid, mid + 0x2000, mid + 2 * 0x2000, mid + 3 * 0x2000]
        );

        // VmaCursor forward traversal across all 4096 VMAs
        let mut cur = m.cursor(0);
        let mut visited = 0u64;
        while let Some(v) = cur.get() {
            assert_eq!(v.start(), 0x10_0000 + visited * 0x2000);
            visited += 1;
            cur.move_next();
        }
        assert_eq!(visited, COUNT);

        // A cursor starts at the first VMA ending above the address
        let mut c = m.cursor(mid + 0x500);
        assert_eq!(c.get().unwrap().start(), mid);
        assert_eq!(c.move_next().unwrap().start(), mid + 0x2000);
        assert!(m.cursor_exact(mid + 0x1000).get().is_none());
        assert_eq!(m.cursor_exact(mid).get().unwrap().start(), mid);

        // remove_range removes only intersecting middle band
        let removed = m.remove_range(mid, mid + 10 * 0x2000).unwrap();
        assert_eq!(removed.len(), 10);
        assert_eq!(m.map_count(), (COUNT - 10) as usize);
        assert!(!m.overlaps(mid, mid + 10 * 0x2000));

        // split + merge preserve BTreeMap start-key invariant
        let band_start = 0x5000_0000;
        let band_end = 0x5000_6000;
        m.insert_vma(Vma::new(
            band_start,
            band_end,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
        ))
        .unwrap();
        let hi1 = m.split_vma(band_start, band_start + 0x2000).unwrap();
        let hi2 = m.split_vma(hi1, band_start + 0x4000).unwrap();
        assert_eq!(m.find_vma_exact(band_start).unwrap().end(), hi1);
        assert_eq!(m.find_vma_exact(hi1).unwrap().end(), hi2);
        assert_eq!(m.find_vma_exact(hi2).unwrap().end(), band_end);
        // Merge middle with next and prev back into single VMA keyed at band_start
        m.merge_adjacent(hi1);
        assert!(m.find_vma_exact(hi1).is_none());
        assert!(m.find_vma_exact(hi2).is_none());
        assert_eq!(
            m.find_vma_exact(band_start).unwrap().range(),
            (band_start, band_end)
        );

        // expand_downwards updates BTreeMap key invariant AND live Avc snapshot
        let stack_start = 0x6000_0000;
        let stack_end = 0x6000_4000;
        m.insert_vma(Vma::new_anon(
            stack_start,
            stack_end,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS | VmFlags::GROWSDOWN,
            av.clone(),
        ))
        .unwrap();
        let grow_target = stack_start - 0x2000;
        assert_eq!(m.find_expandable_vma(grow_target), Some(stack_start));
        m.expand_downwards(stack_start, grow_target).unwrap();
        assert!(m.find_vma_exact(stack_start).is_none());
        let grown = m.find_vma_exact(grow_target).unwrap();
        assert_eq!(grown.range(), (grow_target, stack_end));
        // Live Avc reflects the grown start and lowered pgoff immediately
        assert_eq!(
            chain(&av),
            [(
                grow_target,
                stack_end,
                grow_target / PAGE_SIZE,
                false,
                false
            )]
        );
    }

    #[test]
    fn remove_range_of_a_hole_is_empty() {
        let mut m = map(&[(0x10000, 0x20000)]);
        assert!(m.remove_range(0x20000, 0x30000).unwrap().is_empty());
        assert_eq!(spans(&m), [(0x10000, 0x20000)]);
    }

    /// Each allocation of `op` failing in turn (fail-nth): `op` reports
    /// ENOMEM and `same` holds after it, until it gets through. Returns
    /// the failure points run.
    fn each_enomem(
        m: &mut VmaMap,
        op: impl Fn(&mut VmaMap) -> KernelResult<()>,
        same: impl Fn(&VmaMap) -> bool,
    ) -> u32 {
        use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
        for nth in 1.. {
            set_fail_nth(nth);
            let r = op(m);
            let left = fail_nth();
            set_fail_nth(0);
            if left != 0 {
                r.expect("no allocation failed");
                return nth - 1;
            }
            assert_eq!(r, Err(KernelError::OutOfMemory), "failure point {nth}");
            assert!(same(m), "changed at failure point {nth}");
        }
        unreachable!()
    }

    /// An anonymous VMA on the reverse map `av`, as mmap makes it
    fn anon(a: u64, b: u64, av: &Arc<AnonVma>) -> Vma {
        Vma::new_anon(a, b, Prot::READ, VmFlags::ANONYMOUS, av.clone())
    }

    #[test]
    fn insert_without_memory_changes_nothing() {
        let av = AnonVma::new().unwrap();
        let mut m = map(&[(0x10000, 0x14000)]);
        let points = each_enomem(
            &mut m,
            |m| m.insert_vma(anon(0x20000, 0x24000, &av)).map(|_| ()),
            |m| spans(m) == [(0x10000, 0x14000)] && av.is_empty(),
        );
        // The tree node, the VMA, and its place on the chain
        assert!(points >= 3, "{points} failure points");
        assert_eq!(spans(&m), [(0x10000, 0x14000), (0x20000, 0x24000)]);
        assert_eq!(av.len(), 1);
    }

    #[test]
    fn prepared_vma_is_on_no_chain_and_in_no_map() {
        let av = AnonVma::new().unwrap();
        let mut m = VmaMap::new(0x7000_0000);
        m.insert_vma(anon(0x10000, 0x20000, &av)).unwrap();
        // Over a mapped range: nothing sees it, and dropping it leaves
        // nothing
        let new = m.insert_prepare(anon(0x14000, 0x18000, &av)).unwrap();
        assert_eq!(spans(&m), [(0x10000, 0x20000)]);
        assert_eq!(av.len(), 1);
        drop(new);
        assert_eq!(av.len(), 1);
        // In, once its range is free: committing allocates nothing
        let new = m.insert_prepare(anon(0x14000, 0x18000, &av)).unwrap();
        m.remove_range(0x14000, 0x18000).unwrap();
        crate::mm::alloc::fault_inject::set_fail_nth(1);
        m.insert_commit(new);
        assert_eq!(crate::mm::alloc::fault_inject::fail_nth(), 1);
        crate::mm::alloc::fault_inject::set_fail_nth(0);
        assert_eq!(
            spans(&m),
            [(0x10000, 0x14000), (0x14000, 0x18000), (0x18000, 0x20000)]
        );
        assert_eq!(av.len(), 3);
    }

    /// MAP_FIXED's order (`vma::syscall::mmap_insert`): the new VMA
    /// made, the old range unmapped, the new one in
    #[test]
    fn replace_without_memory_keeps_what_was_mapped() {
        let av = AnonVma::new().unwrap();
        let new_av = AnonVma::new().unwrap();
        let mut m = VmaMap::new(0x7000_0000);
        m.insert_vma(anon(0x10000, 0x20000, &av)).unwrap();
        let points = each_enomem(
            &mut m,
            |m| {
                let new = m.insert_prepare(anon(0x14000, 0x18000, &new_av))?;
                m.remove_range(0x14000, 0x18000)?;
                m.insert_commit(new);
                Ok(())
            },
            |m| {
                let s = spans(m);
                let whole = s.windows(2).all(|w| w[0].1 == w[1].0);
                whole
                    && s[0].0 == 0x10000
                    && s[s.len() - 1].1 == 0x20000
                    && av.len() == s.len()
                    && new_av.is_empty()
            },
        );
        // The new VMA's node, VMA and chain place, then the splits'
        assert!(points >= 6, "{points} failure points");
        assert_eq!(
            spans(&m),
            [(0x10000, 0x14000), (0x14000, 0x18000), (0x18000, 0x20000)]
        );
        assert_eq!((av.len(), new_av.len()), (2, 1));
    }

    #[test]
    fn split_without_memory_leaves_the_vma_whole() {
        let av = AnonVma::new().unwrap();
        let mut m = VmaMap::new(0x7000_0000);
        m.insert_vma(anon(0x10000, 0x18000, &av)).unwrap();
        let points = each_enomem(
            &mut m,
            |m| m.split_at_checked(0x14000),
            |m| spans(m) == [(0x10000, 0x18000)] && av.len() == 1,
        );
        // The upper half's tree node, VMA and chain place
        assert!(points >= 3, "{points} failure points");
        assert_eq!(spans(&m), [(0x10000, 0x14000), (0x14000, 0x18000)]);
        assert_eq!(av.len(), 2);
    }

    #[test]
    fn remove_range_without_memory_removes_nothing() {
        let av = AnonVma::new().unwrap();
        let mut m = VmaMap::new(0x7000_0000);
        m.insert_vma(anon(0x10000, 0x20000, &av)).unwrap();
        // A hole in the middle: both edges split. A failure may leave
        // an edge split, never a page unmapped.
        let points = each_enomem(
            &mut m,
            |m| m.remove_range(0x14000, 0x18000).map(|_| ()),
            |m| {
                let s = spans(m);
                let whole = s.windows(2).all(|w| w[0].1 == w[1].0);
                whole && s[0].0 == 0x10000 && s[s.len() - 1].1 == 0x20000 && av.len() == s.len()
            },
        );
        // A split that got through stays: the lower one's node, VMA and
        // chain place, then the upper one's (the next round starts past
        // the lower split)
        assert!(points >= 4, "{points} failure points");
        assert_eq!(spans(&m), [(0x10000, 0x14000), (0x18000, 0x20000)]);
        assert_eq!(av.len(), 2);
    }
}
