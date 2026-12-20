//! Anonymous VMA chains for the reverse map (Linux mm/rmap.c anon_vma)
//!
//! Every private anonymous VMA has a leaf [`AnonVma`] plus any ancestor
//! `AnonVma`s inherited across `fork()` (`Vma::anon_vma_ancestors`,
//! Linux `anon_vma_fork` / `anon_vma_clone`). All `AnonVma`s in a fork
//! tree share one [`AnonVmaRoot`] rwsem (`anon_vma->root->rwsem`).
//!
//! Each `AnonVma` holds the [`Avc`] entries (Linux `anon_vma_chain`) of
//! the VMAs that may map pages allocated under that `AnonVma`:
//! - A page faulted or COW-copied in a child records the child's leaf
//!   `AnonVma`, so reverse-map walks for that page scan only the child's
//!   VMAs (and any descendants it later forks), not its parent or
//!   siblings.
//! - A page faulted in a parent before fork records the parent's
//!   `AnonVma`, whose chain contains both the parent and every live
//!   descendant VMA.
//!
//! Locking (Linux `anon_vma->root->rwsem`): a sleeping `RwSem` in
//! [`AnonVmaRoot`]. Every VMA change (insert, fork, split, merge, grow,
//! shrink, removal, mlock) updates all `AnonVma`s in the VMA's chain
//! under a single write lock on `root`, from `MmStruct` with `mmap_lock`
//! held for writing (`mmap_lock -> anon_vma root rwsem`). Reverse-map
//! walks take the root rwsem for reading (`read` / `read_for`) across
//! page-table accesses; unmapping a VMA and exit unlink it under the
//! write lock before freeing page tables, so a walk never reaches a
//! freed table. Order: `mmap_lock -> anon_vma root rwsem -> PTE lock`.

extern crate alloc;

use core::cell::UnsafeCell;

use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::Mm;
use super::pgtable::PgTables;

/// The root lock: a sleeping RwSem; host tests, which cannot schedule,
/// use a spinning one with the same interface
#[cfg(not(test))]
type RootLock = crate::sync::RwSem<()>;
#[cfg(test)]
type RootLock = crate::sync::spin::RwLock<()>;

#[cfg(not(test))]
type RootReadGuard<'a> = crate::sync::RwSemReadGuard<'a, ()>;
#[cfg(test)]
type RootReadGuard<'a> = crate::sync::spin::RwLockReadGuard<'a, ()>;

/// Shared lock at the root of an `AnonVma` fork hierarchy (Linux
/// `anon_vma->root->rwsem`). Every `AnonVma` in a fork tree shares one
/// `AnonVmaRoot`, serializing multi-level updates and reverse-map walks
/// with a single rwsem and no parent/child lock ordering deadlock.
pub struct AnonVmaRoot {
    rwsem: RootLock,
}

impl AnonVmaRoot {
    #[track_caller]
    fn new() -> Self {
        Self {
            rwsem: RootLock::new(()),
        }
    }
}

/// A chain held for reading (Linux anon_vma_lock_read): its entries,
/// and the page tables of each entry's VMA, pinned while it is held
///
/// # Invariants
///
/// `_guard` holds `av.root.rwsem` for reading: no entry in `entries`
/// leaves or mutates meanwhile.
#[must_use]
pub struct ChainRead<'a> {
    _guard: RootReadGuard<'a>,
    entries: &'a [Avc],
}

impl core::ops::Deref for ChainRead<'_> {
    type Target = [Avc];
    fn deref(&self) -> &[Avc] {
        self.entries
    }
}

impl ChainRead<'_> {
    /// Each entry with the page tables of its VMA's range in its
    /// address space, pinned while the chain is held (Linux
    /// rmap_walk_anon's vma and its page_vma_mapped_walk)
    pub fn entries(&self) -> impl Iterator<Item = (&Avc, PgTables<'_>)> {
        self.entries.iter().map(|c| {
            // SAFETY: `root.rwsem` is held for reading (type invariant), so
            // `c` stays in it; a VMA leaves its chains (under `root.rwsem`
            // held for writing) before the tables of its range are freed
            // (munmap and mremap free only outside every VMA left,
            // `free_pgtables`; exit unlinks every VMA first) and before
            // its address space's top-level table goes (`exit_mmap`
            // runs before `Mm::drop`)
            let t = unsafe { PgTables::from_raw(c.pgd, c.start, c.end) };
            (c, t)
        })
    }
}

/// One VMA that may map pages of an AnonVma (Linux anon_vma_chain)
#[derive(Clone, Debug)]
pub struct Avc {
    /// The address space (an mm_count reference only when upgraded: a
    /// chain never keeps an address space alive)
    pub mm: Weak<Mm>,
    /// Its top-level table: names the address space in the chain
    pub pgd: u64,
    /// The VMA's range
    pub start: u64,
    pub end: u64,
    /// Page index of `start` (Linux vm_pgoff)
    pub pgoff: u64,
    /// The VMA is memory-locked (VM_LOCKED): its pages are not reclaimed
    pub locked: bool,
    /// The VMA is executable (PROT_EXEC / VM_EXEC): active file code pages
    /// get one extra trip around `ActiveFile` (Linux `shrink_active_list`)
    pub exec: bool,
}

impl Avc {
    /// The address of page `index` in this VMA, if it lies there
    pub fn address(&self, index: u64) -> Option<u64> {
        let off = index.checked_sub(self.pgoff)?;
        let addr = self.start.checked_add(off.checked_mul(4096)?)?;
        (addr < self.end).then_some(addr)
    }
}

/// Reverse map node for anonymous VMAs (Linux `struct anon_vma`) or a
/// file mapping's `i_mmap` chain.
///
/// `chain` is protected exclusively by `self.root.rwsem`.
pub struct AnonVma {
    root: Arc<AnonVmaRoot>,
    chain: UnsafeCell<Vec<Avc>>,
}

// SAFETY: `AnonVma` is safe to send across threads because `root` is `Arc` and
// `chain` holds `Send` `Avc` entries accessed only under `self.root.rwsem`.
unsafe impl Send for AnonVma {}
// SAFETY: `AnonVma` is safe to share across threads because every read or
// mutation of `self.chain` holds `self.root.rwsem` (shared or exclusive).
unsafe impl Sync for AnonVma {}

impl AnonVma {
    /// A new, empty root reverse map, or ENOMEM
    pub fn new() -> Result<Arc<Self>, KernelError> {
        let root = try_arc(AnonVmaRoot::new())?;
        try_arc(Self {
            root,
            chain: UnsafeCell::new(Vec::new()),
        })
    }

    /// Create a child leaf `AnonVma` sharing `parent`'s root rwsem
    /// (Linux `anon_vma_fork`).
    pub fn fork_child(parent: &AnonVma) -> Result<Arc<Self>, KernelError> {
        try_arc(Self {
            root: parent.root.clone(),
            chain: UnsafeCell::new(Vec::new()),
        })
    }

    /// Mutable access to `self.chain` when `self.root.rwsem` is write-locked.
    ///
    /// # Safety
    /// Caller must hold `self.root.rwsem` exclusively for the returned borrow.
    #[inline]
    #[allow(clippy::mut_from_ref)]
    unsafe fn chain_mut(&self) -> &mut Vec<Avc> {
        // SAFETY: caller holds `self.root.rwsem` exclusively.
        unsafe { &mut *self.chain.get() }
    }

    /// Shared access to `self.chain` when `self.root.rwsem` is read-locked.
    ///
    /// # Safety
    /// Caller must hold `self.root.rwsem` (shared or exclusive) for the borrow.
    #[inline]
    unsafe fn chain_ref(&self) -> &[Avc] {
        // SAFETY: caller holds `self.root.rwsem`.
        unsafe { &*self.chain.get() }
    }

    /// Add a VMA's entry (Linux anon_vma_chain_link)
    pub fn link(&self, avc: Avc) {
        let _g = self.root.rwsem.write();
        // SAFETY: `_g` holds `self.root.rwsem` exclusively.
        unsafe { self.chain_mut() }.push(avc);
    }

    /// Link a VMA into its leaf `AnonVma` and all ancestor `AnonVma`s under
    /// one write lock on their shared `AnonVmaRoot`.
    pub fn link_vma(ancestors: &[Arc<AnonVma>], leaf: Option<&Arc<AnonVma>>, avc: &Avc) {
        let Some(first) = leaf.or_else(|| ancestors.first()) else {
            return;
        };
        let _g = first.root.rwsem.write();
        for av in ancestors.iter().chain(leaf) {
            assert!(Arc::ptr_eq(&av.root, &first.root));
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            unsafe { av.chain_mut() }.push(avc.clone());
        }
    }

    /// Drop the entry of the VMA at `start` of the address space `pgd`
    /// (Linux unlink_anon_vmas)
    pub fn unlink(&self, pgd: u64, start: u64) {
        let _g = self.root.rwsem.write();
        // SAFETY: `_g` holds `self.root.rwsem` exclusively.
        unsafe { self.chain_mut() }.retain(|c| !(c.pgd == pgd && c.start == start));
    }

    /// Unlink a VMA from its leaf `AnonVma` and all ancestor `AnonVma`s under
    /// one write lock on their shared `AnonVmaRoot`.
    pub fn unlink_vma(
        ancestors: &[Arc<AnonVma>],
        leaf: Option<&Arc<AnonVma>>,
        pgd: u64,
        start: u64,
    ) {
        let Some(first) = leaf.or_else(|| ancestors.first()) else {
            return;
        };
        let _g = first.root.rwsem.write();
        for av in ancestors.iter().chain(leaf) {
            assert!(Arc::ptr_eq(&av.root, &first.root));
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            unsafe { av.chain_mut() }.retain(|c| !(c.pgd == pgd && c.start == start));
        }
    }

    /// Change the entry of the VMA at `start` of `pgd` (a VMA split,
    /// merged, grown or relocked)
    pub fn update(&self, pgd: u64, start: u64, f: impl FnOnce(&mut Avc)) {
        let _g = self.root.rwsem.write();
        // SAFETY: `_g` holds `self.root.rwsem` exclusively.
        let chain = unsafe { self.chain_mut() };
        if let Some(c) = chain.iter_mut().find(|c| c.pgd == pgd && c.start == start) {
            f(c);
        }
    }

    /// Replace a VMA's entry across its leaf and ancestor `AnonVma`s under
    /// one write lock on their shared `AnonVmaRoot`.
    pub fn update_vma(
        ancestors: &[Arc<AnonVma>],
        leaf: Option<&Arc<AnonVma>>,
        pgd: u64,
        old_start: u64,
        new: &Avc,
    ) {
        let Some(first) = leaf.or_else(|| ancestors.first()) else {
            return;
        };
        let _g = first.root.rwsem.write();
        for av in ancestors.iter().chain(leaf) {
            assert!(Arc::ptr_eq(&av.root, &first.root));
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            let chain = unsafe { av.chain_mut() };
            if let Some(c) = chain
                .iter_mut()
                .find(|c| c.pgd == pgd && c.start == old_start)
            {
                *c = new.clone();
            }
        }
    }

    /// Atomically shrink an existing VMA entry and insert its split sibling
    /// under a single write lock hold so concurrent rmap/`i_mmap` walkers
    /// never miss the upper subrange (Linux `vma_adjust`).
    pub fn split(&self, pgd: u64, old_start: u64, updated: Avc, inserted: Avc) {
        let _g = self.root.rwsem.write();
        // SAFETY: `_g` holds `self.root.rwsem` exclusively.
        let chain = unsafe { self.chain_mut() };
        if let Some(c) = chain
            .iter_mut()
            .find(|c| c.pgd == pgd && c.start == old_start)
        {
            *c = updated;
        }
        chain.push(inserted);
    }

    /// Atomically split a VMA across its leaf and ancestor `AnonVma`s under
    /// one write lock on their shared `AnonVmaRoot`.
    pub fn split_vma(
        ancestors: &[Arc<AnonVma>],
        leaf: Option<&Arc<AnonVma>>,
        pgd: u64,
        old_start: u64,
        updated: &Avc,
        inserted: &Avc,
    ) {
        let Some(first) = leaf.or_else(|| ancestors.first()) else {
            return;
        };
        let _g = first.root.rwsem.write();
        for av in ancestors.iter().chain(leaf) {
            assert!(Arc::ptr_eq(&av.root, &first.root));
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            let chain = unsafe { av.chain_mut() };
            if let Some(c) = chain
                .iter_mut()
                .find(|c| c.pgd == pgd && c.start == old_start)
            {
                *c = updated.clone();
            }
            chain.push(inserted.clone());
        }
    }

    /// Atomically expand a kept VMA entry and remove the merged neighbor
    /// under a single write lock hold so concurrent rmap/`i_mmap` walkers
    /// never miss the merged subrange (Linux `vma_adjust`).
    pub fn merge(&self, pgd: u64, kept_start: u64, updated: Avc, removed_start: u64) {
        let _g = self.root.rwsem.write();
        // SAFETY: `_g` holds `self.root.rwsem` exclusively.
        let chain = unsafe { self.chain_mut() };
        if let Some(c) = chain
            .iter_mut()
            .find(|c| c.pgd == pgd && c.start == kept_start)
        {
            *c = updated;
        }
        chain.retain(|c| !(c.pgd == pgd && c.start == removed_start));
    }

    /// Atomically merge two adjacent VMAs across their shared leaf and
    /// ancestor `AnonVma`s under one write lock on `AnonVmaRoot`.
    pub fn merge_vma(
        ancestors: &[Arc<AnonVma>],
        leaf: Option<&Arc<AnonVma>>,
        pgd: u64,
        kept_start: u64,
        updated: &Avc,
        removed_start: u64,
    ) {
        let Some(first) = leaf.or_else(|| ancestors.first()) else {
            return;
        };
        let _g = first.root.rwsem.write();
        for av in ancestors.iter().chain(leaf) {
            assert!(Arc::ptr_eq(&av.root, &first.root));
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            let chain = unsafe { av.chain_mut() };
            if let Some(c) = chain
                .iter_mut()
                .find(|c| c.pgd == pgd && c.start == kept_start)
            {
                *c = updated.clone();
            }
            chain.retain(|c| !(c.pgd == pgd && c.start == removed_start));
        }
    }

    /// Hold the root rwsem for writing with no change (Linux
    /// take_rmap_locks): mremap moves a mapping's entries under it, so
    /// no walk sees the VMA moved but its entries not yet
    pub fn lock_write(&self) -> impl Drop + '_ {
        self.root.rwsem.write()
    }

    /// The chain, for a reverse-map walk (Linux anon_vma_lock_read)
    #[track_caller]
    pub fn read(&self) -> ChainRead<'_> {
        let guard = self.root.rwsem.read();
        // SAFETY: `guard` holds `self.root.rwsem` for reading and lives inside
        // `ChainRead` for the same lifetime `'a` as `entries`.
        let entries = unsafe { self.chain_ref() };
        ChainRead {
            _guard: guard,
            entries,
        }
    }

    /// The chain for a walk; with `try_only` (reclaim), none if it is
    /// held for writing (Linux anon_vma_trylock_read)
    #[track_caller]
    pub fn read_for(&self, try_only: bool) -> Option<ChainRead<'_>> {
        if try_only {
            let guard = self.root.rwsem.try_read()?;
            // SAFETY: `guard` holds `self.root.rwsem` for reading.
            let entries = unsafe { self.chain_ref() };
            Some(ChainRead {
                _guard: guard,
                entries,
            })
        } else {
            Some(self.read())
        }
    }

    /// Entries in the chain
    pub fn len(&self) -> usize {
        self.read().len()
    }

    /// No VMA left
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for AnonVma {
    #[track_caller]
    fn default() -> Self {
        Self {
            root: arc_nofail(AnonVmaRoot::new()),
            chain: UnsafeCell::new(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn avc(pgd: u64, start: u64, end: u64, pgoff: u64) -> Avc {
        Avc {
            mm: Weak::new(),
            pgd,
            start,
            end,
            pgoff,
            locked: false,
            exec: false,
        }
    }

    #[test]
    fn address_of_an_index() {
        // A VMA moved by mremap from 0x10000 to 0x50000 keeps pgoff 0x10
        let c = avc(1, 0x50000, 0x52000, 0x10);
        assert_eq!(c.address(0x10), Some(0x50000));
        assert_eq!(c.address(0x11), Some(0x51000));
        assert_eq!(c.address(0x12), None);
        assert_eq!(c.address(0xf), None);
        assert_eq!(c.address(u64::MAX), None);
    }

    #[test]
    fn link_update_unlink() {
        let av = AnonVma::new().unwrap();
        av.link(avc(1, 0x10000, 0x20000, 0x10));
        av.link(avc(2, 0x10000, 0x20000, 0x10));
        // Split at 0x18000
        av.update(1, 0x10000, |c| c.end = 0x18000);
        av.link(avc(1, 0x18000, 0x20000, 0x18));
        assert_eq!(av.len(), 3);
        assert!(av.read().iter().any(|c| c.pgd == 1 && c.end == 0x18000));
        av.unlink(1, 0x10000);
        av.unlink(1, 0x18000);
        assert_eq!(av.len(), 1);
        assert_eq!(av.read()[0].pgd, 2);
        av.unlink(2, 0x10000);
        assert!(av.is_empty());
    }

    #[test]
    fn fork_hierarchy_isolates_child_pages_from_parent_and_siblings() {
        let parent = AnonVma::new().unwrap();
        parent.link(avc(1, 0x10000, 0x20000, 0x10));

        // Two forked children each get their own leaf AnonVma sharing parent's root
        let child1 = AnonVma::fork_child(&parent).unwrap();
        let child2 = AnonVma::fork_child(&parent).unwrap();
        let anc = [parent.clone()];
        AnonVma::link_vma(&anc, Some(&child1), &avc(2, 0x10000, 0x20000, 0x10));
        AnonVma::link_vma(&anc, Some(&child2), &avc(3, 0x10000, 0x20000, 0x10));

        // Parent's pages see parent + both children; each child's private pages see only itself
        assert_eq!(parent.len(), 3);
        assert_eq!(child1.len(), 1);
        assert_eq!(child1.read()[0].pgd, 2);
        assert_eq!(child2.len(), 1);
        assert_eq!(child2.read()[0].pgd, 3);

        // Unlinking child1 removes it from both child1 and parent
        AnonVma::unlink_vma(&anc, Some(&child1), 2, 0x10000);
        assert!(child1.is_empty());
        assert_eq!(parent.len(), 2);
    }
}
