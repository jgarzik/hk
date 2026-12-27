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
//! Each [`Avc`] references the live [`Vma`] directly via [`Weak<Vma>`]
//! (avoiding any `Vma -> AnonVma -> Avc -> Vma` reference cycle), so
//! reverse-map walks always observe live `(start, end, pgoff, offset,
//! prot, flags)` through [`Vma::core`] with no stale cached copies and no
//! `relink` calls on `mprotect`, `mlock`, `madvise`, `brk`, or stack
//! growth.
//!
//! Locking (Linux `anon_vma->root->rwsem`): a sleeping `RwSem` in
//! [`AnonVmaRoot`]. `VmaMap` links and unlinks a VMA across all
//! `AnonVma`s in its chain under a single write lock on `root`, always
//! with `mmap_lock` held for writing (`mmap_lock -> AnonVmaRoot.rwsem`).
//! Reverse-map walks take the root rwsem for reading (`read` /
//! `read_for`) across page-table accesses; each entry briefly locks
//! `Vma.core` (leaf spinlock) to snapshot live VMA state, then unlocks
//! before taking any PTE lock. Unmapping a VMA and exit unlink it under
//! the write lock before dropping `Arc<Vma>` and before freeing page
//! tables, so a walk never reaches a freed table and upgrading `Weak<Vma>`
//! never drops the last strong reference under the chain lock.
//! Order: `mmap_lock -> AddressSpace.i_mmap -> AnonVmaRoot.rwsem -> { Vma.core | PTE lock }`.

extern crate alloc;

use core::cell::UnsafeCell;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::{Prot, VmFlags, Vma};
use crate::mm::pgtable::PgTables;
use crate::mm::{Mm, PAGE_SIZE};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};

/// The root lock: a sleeping RwSem; host tests, which cannot schedule,
/// use a spinning one with the same interface
#[cfg(not(test))]
type RootLock = crate::sync::RwSem<()>;
#[cfg(test)]
type RootLock = crate::sync::SpinRwLock<()>;

#[cfg(not(test))]
type RootReadGuard<'a> = crate::sync::RwSemReadGuard<'a, ()>;
#[cfg(test)]
type RootReadGuard<'a> = crate::sync::SpinRwReadGuard<'a, ()>;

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

/// Live snapshot of a VMA's reverse-map-visible metadata read through [`Avc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvcSnapshot {
    /// VMA start address (inclusive)
    pub start: u64,
    /// VMA end address (exclusive)
    pub end: u64,
    /// Page index of `start`: `vma.pgoff()` for anonymous chains, or
    /// `vma.offset() / PAGE_SIZE` for file `i_mmap` chains.
    pub pgoff: u64,
    /// The VMA is memory-locked (`VM_LOCKED | VM_LOCKONFAULT`): pages are not reclaimed.
    pub locked: bool,
    /// The VMA is executable (`PROT_EXEC`): active file code pages get one
    /// extra trip around `ActiveFile` (Linux `shrink_active_list`).
    pub exec: bool,
}

impl AvcSnapshot {
    /// The virtual address of page `index` in this VMA, if it lies there.
    pub fn address(&self, index: u64) -> Option<u64> {
        let off = index.checked_sub(self.pgoff)?;
        let addr = self.start.checked_add(off.checked_mul(PAGE_SIZE)?)?;
        (addr < self.end).then_some(addr)
    }
}

/// A chain held for reading (Linux `anon_vma_lock_read`): its entries,
/// and the page tables of each entry's VMA, pinned while it is held.
///
/// # Invariants
///
/// `_guard` holds `av.root.rwsem` for reading: no entry in `entries`
/// leaves meanwhile, and `VmaMap` holds its strong `Arc<Vma>` for every
/// linked entry until after `unlink` acquires the write lock.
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
    /// Each live entry with its live [`AvcSnapshot`] and the page tables of
    /// its VMA's range in its address space, pinned while the chain is held
    /// (Linux `rmap_walk_anon`'s vma and `page_vma_mapped_walk`).
    pub fn entries(&self) -> impl Iterator<Item = (&Avc, AvcSnapshot, PgTables<'_>)> {
        self.entries.iter().filter_map(|c| {
            let snap = c.snapshot()?;
            // SAFETY: `root.rwsem` is held for reading (type invariant), so
            // `c` stays in it; a VMA leaves its chains (under `root.rwsem`
            // held for writing) before the tables of its range are freed
            // (munmap and mremap free only outside every VMA left,
            // `free_pgtables`; exit unlinks every VMA first) and before
            // its address space's top-level table goes (`exit_mmap`
            // runs before `Mm::drop`).
            let t = unsafe { PgTables::from_raw(c.pgd, snap.start, snap.end) };
            Some((c, snap, t))
        })
    }
}

/// One VMA that may map pages of an [`AnonVma`] or file `i_mmap`
/// (Linux `anon_vma_chain`).
#[derive(Clone, Debug)]
pub struct Avc {
    /// The address space (an `mm_count` reference only when upgraded: a
    /// chain never keeps an address space alive)
    pub mm: Weak<Mm>,
    /// Its top-level table: names the address space in the chain
    pub pgd: u64,
    /// Weak back-reference to the live VMA (never keeps the VMA alive and
    /// never forms a cycle `Vma -> AnonVma -> Avc -> Vma`).
    pub vma: Weak<Vma>,
    /// True for file `i_mmap` chains (`offset / PAGE_SIZE`), false for
    /// anonymous `AnonVma` chains (`pgoff`).
    is_file: bool,
}

impl Avc {
    /// Build an anonymous-chain entry referencing `vma`.
    fn new_anon(vma: &Arc<Vma>, mm: &Weak<Mm>, pgd: u64) -> Self {
        Self {
            mm: mm.clone(),
            pgd,
            vma: Arc::downgrade(vma),
            is_file: false,
        }
    }

    /// Build a file `i_mmap` chain entry referencing `vma`.
    fn new_file(vma: &Arc<Vma>, mm: &Weak<Mm>, pgd: u64) -> Self {
        Self {
            mm: mm.clone(),
            pgd,
            vma: Arc::downgrade(vma),
            is_file: true,
        }
    }

    /// True if this entry references `vma` (pointer identity; safe even if a
    /// VMA's `start` changed via `expand_downwards`).
    #[inline]
    fn matches_vma(&self, vma: &Arc<Vma>) -> bool {
        core::ptr::eq(self.vma.as_ptr(), Arc::as_ptr(vma))
    }

    /// Upgrade the weak VMA reference and read a live snapshot of its
    /// rmap-visible state under `Vma.core`. Returns `None` if the VMA has
    /// already been dropped.
    pub fn snapshot(&self) -> Option<AvcSnapshot> {
        let vma = self.vma.upgrade()?;
        let core = vma.core();
        Some(AvcSnapshot {
            start: core.start,
            end: core.end,
            pgoff: if self.is_file {
                core.offset / PAGE_SIZE
            } else {
                core.pgoff
            },
            locked: core.flags.intersects(VmFlags::LOCKED_MASK),
            exec: core.prot.contains(Prot::EXEC),
        })
    }
}

/// Reverse map node for anonymous VMAs (Linux `struct anon_vma`) or a
/// file mapping's `i_mmap` chain.
///
/// `chain` is protected exclusively by `self.root.rwsem`.
pub struct AnonVma {
    root: Arc<AnonVmaRoot>,
    chain: UnsafeCell<Chain>,
}

/// The entries of a chain, and the places promised to VMAs that are
/// not on it yet (`AnonVma::reserve`)
///
/// # Invariants
///
/// `entries` has room for `reserved` more without allocating.
#[derive(Default)]
struct Chain {
    entries: Vec<Avc>,
    reserved: usize,
}

// SAFETY: `AnonVma` is safe to send across threads because `root` is `Arc` and
// `chain` holds `Send` `Avc` entries accessed only under `self.root.rwsem`.
unsafe impl Send for AnonVma {}
// SAFETY: `AnonVma` is safe to share across threads because every read or
// mutation of `self.chain` holds `self.root.rwsem` (shared or exclusive).
unsafe impl Sync for AnonVma {}

/// Room for one more entry in `chain` than is promised already, or
/// ENOMEM: an allocation as far as fault injection goes (Linux
/// allocates an anon_vma_chain for each), though the chain grows by
/// doubling
fn room(chain: &mut Chain) -> Result<(), KernelError> {
    crate::util::kmem::inject()?;
    chain
        .entries
        .try_reserve(chain.reserved + 1)
        .map_err(|_| KernelError::OutOfMemory)
}

impl AnonVma {
    /// A new, empty root reverse map, or `ENOMEM`
    pub fn new() -> Result<Arc<Self>, KernelError> {
        let root = try_arc(AnonVmaRoot::new())?;
        try_arc(Self {
            root,
            chain: UnsafeCell::new(Chain::default()),
        })
    }

    /// Create a child leaf `AnonVma` sharing `parent`'s root rwsem
    /// (Linux `anon_vma_fork`).
    pub fn fork_child(parent: &AnonVma) -> Result<Arc<Self>, KernelError> {
        try_arc(Self {
            root: parent.root.clone(),
            chain: UnsafeCell::new(Chain::default()),
        })
    }

    /// Build the `(leaf, ancestors)` `AnonVma` chain for a forked child VMA
    /// (Linux `anon_vma_fork`).
    ///
    /// With `wipe_on_fork`, allocates an independent root `AnonVma` with no
    /// ancestors; otherwise allocates a child leaf sharing `parent_leaf`'s
    /// `AnonVmaRoot` and inherits `parent_ancestors` plus `parent_leaf`.
    pub fn clone_chain_for_fork(
        parent_leaf: &Arc<AnonVma>,
        parent_ancestors: &[Arc<AnonVma>],
        wipe_on_fork: bool,
    ) -> Result<(Arc<AnonVma>, Vec<Arc<AnonVma>>), KernelError> {
        if wipe_on_fork {
            return Ok((Self::new()?, Vec::new()));
        }
        let child_leaf = Self::fork_child(parent_leaf)?;
        let mut ancestors = Vec::new();
        ancestors
            .try_reserve_exact(parent_ancestors.len() + 1)
            .map_err(|_| KernelError::OutOfMemory)?;
        ancestors.extend(parent_ancestors.iter().cloned());
        ancestors.push(parent_leaf.clone());
        Ok((child_leaf, ancestors))
    }

    /// Mutable access to `self.chain` when `self.root.rwsem` is write-locked.
    ///
    /// # Safety
    /// Caller must hold `self.root.rwsem` exclusively for the returned borrow.
    #[inline]
    #[expect(
        clippy::mut_from_ref,
        reason = "UnsafeCell accessor: the rwsem the caller holds exclusively makes the borrow unique"
    )]
    unsafe fn chain_mut(&self) -> &mut Chain {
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
        unsafe { &(*self.chain.get()).entries }
    }

    /// The chains `vma` goes on through this one: this one, and before
    /// it those of `vma`'s ancestor `AnonVma`s when `self` is `vma`'s
    /// leaf (all under the same root)
    fn chains<'a>(&'a self, vma: &'a Vma) -> impl Iterator<Item = &'a AnonVma> {
        let is_leaf = vma
            .anon_vma()
            .is_some_and(|l| core::ptr::eq(Arc::as_ptr(l), self));
        let ancestors: &[Arc<AnonVma>] = if is_leaf {
            vma.anon_vma_ancestors()
        } else {
            &[]
        };
        ancestors
            .iter()
            .map(|av| {
                assert!(Arc::ptr_eq(&av.root, &self.root));
                av.as_ref()
            })
            .chain(core::iter::once(self))
    }

    /// Room for `vma` on this chain (and on those of its ancestors, when
    /// this is its leaf), kept until it is linked or `unreserve` (Linux
    /// allocates the anon_vma_chains before it changes anything,
    /// anon_vma_clone). ENOMEM with nothing kept.
    pub fn reserve(&self, vma: &Vma) -> Result<(), KernelError> {
        let _g = self.root.rwsem.write();
        for (done, av) in self.chains(vma).enumerate() {
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            let c = unsafe { av.chain_mut() };
            if let Err(e) = room(c) {
                for av in self.chains(vma).take(done) {
                    // SAFETY: as above
                    unsafe { av.chain_mut() }.reserved -= 1;
                }
                return Err(e);
            }
            // INVARIANT: `room` made room for this one more
            c.reserved += 1;
        }
        Ok(())
    }

    /// Give back the room `reserve` kept for `vma`
    pub fn unreserve(&self, vma: &Vma) {
        let _g = self.root.rwsem.write();
        for av in self.chains(vma) {
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            unsafe { av.chain_mut() }.reserved -= 1;
        }
    }

    /// Put `avc`, the entry of `vma`, in the room `reserve` kept:
    /// nothing is allocated
    fn link_reserved(&self, vma: &Vma, avc: &Avc) {
        let _g = self.root.rwsem.write();
        for av in self.chains(vma) {
            // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
            let c = unsafe { av.chain_mut() };
            debug_assert!(c.reserved > 0 && c.entries.len() < c.entries.capacity());
            // INVARIANT: one promise less, one entry more
            c.reserved -= 1;
            c.entries.push(avc.clone());
        }
    }

    /// Link `vma` into this `AnonVma` (and all of `vma`'s ancestor
    /// `AnonVma`s when `self` is `vma`'s leaf; Linux
    /// `anon_vma_chain_link`), in the room `reserve` kept for it: it
    /// cannot fail
    pub fn link_anon_reserved(&self, vma: &Arc<Vma>, mm: &Weak<Mm>, pgd: u64) {
        self.link_reserved(vma, &Avc::new_anon(vma, mm, pgd));
    }

    /// Link `vma` into a file's `i_mmap` chain (page offset is
    /// `vma.offset() / PAGE_SIZE`), in the room `reserve` kept for it:
    /// it cannot fail
    pub fn link_file_reserved(&self, vma: &Arc<Vma>, mm: &Weak<Mm>, pgd: u64) {
        self.link_reserved(vma, &Avc::new_file(vma, mm, pgd));
    }

    /// Link `vma` into this `AnonVma` and its ancestors' in one call
    /// (Linux `anon_vma_chain_link`), as `VmaMap` does in two: ENOMEM
    /// with nothing linked
    #[cfg(test)]
    pub fn link(&self, vma: &Arc<Vma>, mm: &Weak<Mm>, pgd: u64) -> Result<(), KernelError> {
        self.reserve(vma)?;
        self.link_anon_reserved(vma, mm, pgd);
        Ok(())
    }

    /// Unlink `vma` from this `AnonVma` or `i_mmap` chain (and all of `vma`'s
    /// ancestor `AnonVma`s when `self` is `vma`'s leaf `AnonVma`) under one
    /// write lock on their shared `AnonVmaRoot` (Linux `unlink_anon_vmas`).
    pub fn unlink(&self, vma: &Arc<Vma>) {
        let is_leaf = vma
            .anon_vma()
            .is_some_and(|l| core::ptr::eq(Arc::as_ptr(l), self));
        let _g = self.root.rwsem.write();
        if is_leaf {
            for av in vma.anon_vma_ancestors() {
                assert!(Arc::ptr_eq(&av.root, &self.root));
                // SAFETY: `_g` holds `av.root.rwsem` (same root) exclusively.
                unsafe { av.chain_mut() }
                    .entries
                    .retain(|c| !c.matches_vma(vma));
            }
        }
        // SAFETY: `_g` holds `self.root.rwsem` exclusively.
        unsafe { self.chain_mut() }
            .entries
            .retain(|c| !c.matches_vma(vma));
    }

    /// Hold the root rwsem for writing with no change (Linux `take_rmap_locks`):
    /// `mremap` moves a mapping's entries under it, so no walk sees the VMA
    /// moved before its entries.
    pub fn lock_write(&self) -> impl Drop + '_ {
        self.root.rwsem.write()
    }

    /// The chain, for a reverse-map walk (Linux `anon_vma_lock_read`)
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

    /// The chain for a walk; with `try_only` (reclaim), `None` if it is
    /// held for writing (Linux `anon_vma_trylock_read`)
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
            chain: UnsafeCell::new(Chain::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_vma(start: u64, end: u64, av: &Arc<AnonVma>) -> Arc<Vma> {
        arc_nofail(Vma::new_anon(
            start,
            end,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
            av.clone(),
        ))
    }

    #[test]
    fn address_of_an_index() {
        // A VMA moved by mremap from 0x10000 to 0x50000 keeps pgoff 0x10
        let av = AnonVma::new().unwrap();
        let orig = Vma::new_anon(
            0x10000,
            0x12000,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
            av.clone(),
        );
        let moved = arc_nofail(orig.clone_for_move(0x50000, 0x52000).unwrap());
        let c = Avc::new_anon(&moved, &Weak::new(), 1);
        let snap = c.snapshot().unwrap();
        assert_eq!(snap.address(0x10), Some(0x50000));
        assert_eq!(snap.address(0x11), Some(0x51000));
        assert_eq!(snap.address(0x12), None);
        assert_eq!(snap.address(0xf), None);
        assert_eq!(snap.address(u64::MAX), None);
    }

    #[test]
    fn link_live_mutation_and_unlink() {
        let av = AnonVma::new().unwrap();
        let v1 = mk_vma(0x10000, 0x20000, &av);
        let v2 = mk_vma(0x10000, 0x20000, &av);
        av.link(&v1, &Weak::new(), 1).unwrap();
        av.link(&v2, &Weak::new(), 2).unwrap();

        // Live split: link upper half, shrink lower half — no relink needed
        let v1_hi = arc_nofail(v1.clone_for_split(0x18000).unwrap());
        av.link(&v1_hi, &Weak::new(), 1).unwrap();
        v1.set_end_locked(0x18000);
        assert_eq!(av.len(), 3);
        assert!(
            av.read()
                .iter()
                .any(|c| c.pgd == 1 && c.snapshot().unwrap().end == 0x18000)
        );

        av.unlink(&v1);
        av.unlink(&v1_hi);
        assert_eq!(av.len(), 1);
        assert_eq!(av.read()[0].pgd, 2);
        av.unlink(&v2);
        assert!(av.is_empty());
    }

    #[test]
    fn fork_hierarchy_isolates_child_pages_from_parent_and_siblings() {
        let parent_av = AnonVma::new().unwrap();
        let parent_vma = mk_vma(0x10000, 0x20000, &parent_av);
        parent_av.link(&parent_vma, &Weak::new(), 1).unwrap();

        // Two forked children each get their own leaf AnonVma sharing parent's root
        let child1_vma = arc_nofail(parent_vma.clone_for_fork().unwrap());
        let child2_vma = arc_nofail(parent_vma.clone_for_fork().unwrap());
        let child1_av = child1_vma.anon_vma().unwrap().clone();
        let child2_av = child2_vma.anon_vma().unwrap().clone();
        child1_av.link(&child1_vma, &Weak::new(), 2).unwrap();
        child2_av.link(&child2_vma, &Weak::new(), 3).unwrap();

        // Parent's pages see parent + both children; each child's private pages see only itself
        assert_eq!(parent_av.len(), 3);
        assert_eq!(child1_av.len(), 1);
        assert_eq!(child1_av.read()[0].pgd, 2);
        assert_eq!(child2_av.len(), 1);
        assert_eq!(child2_av.read()[0].pgd, 3);

        // Unlinking child1 removes it from both child1 and parent
        child1_av.unlink(&child1_vma);
        assert!(child1_av.is_empty());
        assert_eq!(parent_av.len(), 2);
    }

    #[test]
    fn link_without_memory_links_nowhere() {
        use crate::mm::alloc::fault_inject::set_fail_nth;
        let parent_av = AnonVma::new().unwrap();
        let parent_vma = mk_vma(0x10000, 0x20000, &parent_av);
        parent_av.link(&parent_vma, &Weak::new(), 1).unwrap();
        let child_vma = arc_nofail(parent_vma.clone_for_fork().unwrap());
        let child_av = child_vma.anon_vma().unwrap().clone();
        // The parent's chain, then the child's own: either without room
        // leaves the child's VMA in neither
        for nth in 1..=2 {
            set_fail_nth(nth);
            let r = child_av.link(&child_vma, &Weak::new(), 2);
            set_fail_nth(0);
            assert_eq!(r, Err(KernelError::OutOfMemory), "failure point {nth}");
            assert_eq!(parent_av.len(), 1);
            assert!(child_av.is_empty());
        }
        child_av.link(&child_vma, &Weak::new(), 2).unwrap();
        assert_eq!(parent_av.len(), 2);
        assert_eq!(child_av.len(), 1);
    }

    #[test]
    fn live_prot_exec_and_mlock_visible_through_avc() {
        let mut map = crate::mm::VmaMap::new(0x7000_0000);
        let av = AnonVma::new().unwrap();
        map.insert_vma(Vma::new_anon(
            0x30000,
            0x40000,
            Prot::READ | Prot::WRITE,
            VmFlags::ANONYMOUS,
            av.clone(),
        ))
        .unwrap();

        // Initial snapshot: not exec, not locked
        let snap0 = av.read()[0].snapshot().unwrap();
        assert!(!snap0.exec);
        assert!(!snap0.locked);

        // mprotect (+PROT_EXEC -> -PROT_EXEC): immediately observed with no relink
        assert!(map.set_prot(0x30000, Prot::READ | Prot::EXEC));
        assert!(av.read()[0].snapshot().unwrap().exec);
        assert!(map.set_prot(0x30000, Prot::READ));
        assert!(!av.read()[0].snapshot().unwrap().exec);

        // mlock (+LOCKED -> -LOCKED): immediately observed with no relink
        assert!(map.set_flags(0x30000, VmFlags::ANONYMOUS | VmFlags::LOCKED));
        assert!(av.read()[0].snapshot().unwrap().locked);
        assert!(map.set_flags(0x30000, VmFlags::ANONYMOUS));
        assert!(!av.read()[0].snapshot().unwrap().locked);
    }

    #[test]
    fn dropped_vma_has_no_refcount_cycle() {
        let av = AnonVma::new().unwrap();
        let vma = mk_vma(0x10000, 0x20000, &av);
        let weak_vma = Arc::downgrade(&vma);
        av.link(&vma, &Weak::new(), 1).unwrap();
        assert_eq!(Arc::strong_count(&vma), 1);

        // Dropping the VMA drops strong count to 0 even if an Avc still holds Weak<Vma>
        drop(vma);
        assert!(weak_vma.upgrade().is_none());
        let chain = av.read();
        assert_eq!(chain.len(), 1);
        assert!(chain[0].snapshot().is_none());
        assert_eq!(chain.entries().count(), 0);
    }
}
