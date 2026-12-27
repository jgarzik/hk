//! Integer-ID-to-pointer map on XArray (Linux `lib/idr.c` `struct idr`).
//!
//! Maps `u32` IDs to non-zero 64-bit entries (aligned pointers or odd value
//! entries; internal tag `(val & 3) == 2` is forbidden) over an allocating
//! [`XArray`] (`XA_FLAGS_TRACK_FREE` / `MARK_FREE`).
//!
//! # Locking & RCU
//! `Idr` carries no lock of its own: its owner serializes mutations under its
//! lock (`PIDMAP_LOCK`, `MAP_IDR`, `PROG_IDR`, `IpcIds.inner`).
//! - Allocations accept an optional [`Preload`] allocated outside the lock
//!   (`IdrAllocError::NeedPreload` tells the caller to drop its lock,
//!   allocate a `Preload`, and retry — nothing is mutated before checking
//!   node availability).
//! - [`Idr::remove`] returns `(Option<u64>, FreedNodes)` so callers holding an
//!   `IrqSpinlock` or supporting lockless [`Idr::find_rcu`] readers can free
//!   retired XArray nodes after unlocking (or defer them via
//!   [`FreedNodes::defer_rcu`]).

use core::cell::UnsafeCell;
use core::marker::PhantomData;

use crate::sync::UniqueOwner;
use crate::sync::rcu::RcuReadGuard;
use crate::util::xarray::{FreedNodes, MARK_FREE, Preload, XArray};

/// Failure reasons from [`Idr`] allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdrAllocError {
    /// Every ID in `[min, max]` is already allocated (or `min > max`).
    NoSpace,
    /// A needed XArray node was not present in the supplied [`Preload`].
    NeedPreload,
}

/// An ID-to-pointer allocator (Linux `struct idr`).
pub struct Idr {
    xa: XArray,
    /// Next ID to try in [`Idr::alloc_cyclic`] (Linux `idr_next`; stored as
    /// `u64` so `max + 1` at `u32::MAX` never wraps ambiguously). Kept in
    /// `UnsafeCell` so [`RcuIdr`] never forms `&mut Idr` concurrently with
    /// lockless `find_rcu`.
    next: UnsafeCell<u64>,
}

// SAFETY: All safe `&self` methods on `Idr` are strictly read-only; every
// mutating method either requires `&mut self` or is `unsafe fn *_locked`
// requiring the caller's lock to serialize writers.
unsafe impl Sync for Idr {}

impl Idr {
    /// Create an empty IDR with cyclic cursor starting at 0.
    pub const fn new() -> Self {
        Self {
            xa: XArray::new_alloc(),
            next: UnsafeCell::new(0),
        }
    }

    /// Lockless RCU lookup of `id` (Linux `idr_find` under `rcu_read_lock`).
    pub fn find_rcu(&self, id: u32, g: &RcuReadGuard) -> Option<u64> {
        let v = self.xa.load_rcu(u64::from(id), g);
        (v != 0).then_some(v)
    }

    /// Find the next free ID cyclically in `[min, max]` without mutating the
    /// tree.
    ///
    /// # Safety
    /// Caller holds the tree's writer lock.
    unsafe fn find_free_cyclic_locked(&self, min: u32, max: u32) -> Option<(u32, bool)> {
        if min > max {
            return None;
        }
        let min64 = u64::from(min);
        let max64 = u64::from(max);
        // SAFETY: per caller contract.
        let next = unsafe { *self.next.get() };
        if next > max64 {
            // Cursor already past `max`: wrap straight to `min`.
            // SAFETY: per caller contract.
            let id = unsafe { self.xa.find_free_locked(min64, max64) }?;
            Some((id as u32, true))
        } else {
            let start = next.max(min64);
            // SAFETY: per caller contract.
            if let Some(id) = unsafe { self.xa.find_free_locked(start, max64) } {
                Some((id as u32, false))
            } else if start > min64 {
                // SAFETY: per caller contract.
                let id = unsafe { self.xa.find_free_locked(min64, start - 1) }?;
                Some((id as u32, true))
            } else {
                None
            }
        }
    }

    /// Insert `val` at a known-free `id` without mutating on `NeedPreload`.
    ///
    /// # Safety
    /// Caller holds exclusive writer access to the tree, and `id` is currently
    /// empty.
    unsafe fn insert_at_locked(
        &self,
        id: u32,
        val: u64,
        pre: Option<&mut Preload>,
        advance_cursor: bool,
    ) -> Result<(), IdrAllocError> {
        let id64 = u64::from(id);
        // SAFETY: per caller contract.
        let needed = unsafe { self.xa.nodes_needed_locked(id64) };
        if needed > pre.as_deref().map_or(0, Preload::available) {
            return Err(IdrAllocError::NeedPreload);
        }
        // SAFETY: per caller contract.
        let old = unsafe { self.xa.store_locked(id64, val, pre) };
        debug_assert_eq!(old, Some(0));
        // SAFETY: per caller contract.
        unsafe { self.xa.clear_mark_locked(id64, MARK_FREE) };
        if advance_cursor {
            // SAFETY: per caller contract.
            unsafe { *self.next.get() = id64 + 1 };
        }
        Ok(())
    }
}

impl Idr {
    /// Set the cyclic allocation cursor (Linux `idr_set_cursor`).
    #[cfg(test)]
    pub fn set_cursor(&mut self, next: u32) {
        *self.next.get_mut() = u64::from(next);
    }

    /// True if the IDR has no entries.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.xa.is_empty()
    }

    /// Lowest free ID in `[min, max]` inclusive, storing `val` (Linux
    /// `idr_alloc`).
    #[cfg(test)]
    pub fn alloc(
        &mut self,
        val: u64,
        min: u32,
        max: u32,
        pre: Option<&mut Preload>,
    ) -> Result<u32, IdrAllocError> {
        self.alloc_with(min, max, pre, |_| val)
    }

    /// Like [`Idr::alloc`], but invokes `make_val(id)` only after confirming
    /// node availability so `id` can be embedded into the object before
    /// publishing its pointer to RCU readers (Linux `idr_alloc_u32`).
    #[cfg(test)]
    pub fn alloc_with(
        &mut self,
        min: u32,
        max: u32,
        pre: Option<&mut Preload>,
        make_val: impl FnOnce(u32) -> u64,
    ) -> Result<u32, IdrAllocError> {
        if min > max {
            return Err(IdrAllocError::NoSpace);
        }
        let id = self
            .xa
            .find_free(u64::from(min), u64::from(max))
            .ok_or(IdrAllocError::NoSpace)?;
        if !self.xa.can_store(id, pre.as_deref()) {
            return Err(IdrAllocError::NeedPreload);
        }
        let val = make_val(id as u32);
        let old = self.xa.store(id, val, pre);
        debug_assert_eq!(old, Some(0));
        self.xa.clear_mark(id, MARK_FREE);
        Ok(id as u32)
    }

    /// Allocate the next free ID cyclically in `[min, max]` inclusive starting
    /// from the internal cursor (Linux `idr_alloc_cyclic`).
    ///
    /// Returns `Ok((id, wrapped))`, where `wrapped` is `true` if the search
    /// wrapped around from `max` back to `min`.
    pub fn alloc_cyclic(
        &mut self,
        val: u64,
        min: u32,
        max: u32,
        pre: Option<&mut Preload>,
    ) -> Result<(u32, bool), IdrAllocError> {
        self.alloc_cyclic_with(min, max, pre, |_| val)
    }

    /// Like [`Idr::alloc_cyclic`], invoking `make_val(id)` only after
    /// confirming node availability (and before publishing the pointer).
    pub fn alloc_cyclic_with(
        &mut self,
        min: u32,
        max: u32,
        pre: Option<&mut Preload>,
        make_val: impl FnOnce(u32) -> u64,
    ) -> Result<(u32, bool), IdrAllocError> {
        // SAFETY: `&mut self` grants exclusive writer access.
        let (id, wrapped) =
            unsafe { self.find_free_cyclic_locked(min, max) }.ok_or(IdrAllocError::NoSpace)?;
        if !self.xa.can_store(u64::from(id), pre.as_deref()) {
            return Err(IdrAllocError::NeedPreload);
        }
        let val = make_val(id);
        let old = self.xa.store(u64::from(id), val, pre);
        debug_assert_eq!(old, Some(0));
        self.xa.clear_mark(u64::from(id), MARK_FREE);
        *self.next.get_mut() = u64::from(id) + 1;
        Ok((id, wrapped))
    }

    /// Look up `id` under the owner's lock (Linux `idr_find`).
    pub fn find(&self, id: u32) -> Option<u64> {
        let v = self.xa.load(u64::from(id));
        (v != 0).then_some(v)
    }

    /// Remove `id` (Linux `idr_remove`), returning `(old_entry, retired_nodes)`.
    ///
    /// Drop `retired_nodes` after releasing any leaf lock, or call
    /// [`FreedNodes::defer_rcu`] if concurrent [`Idr::find_rcu`] readers exist.
    pub fn remove(&mut self, id: u32) -> (Option<u64>, FreedNodes) {
        let (old, retired) = self.xa.erase_retire(u64::from(id));
        ((old != 0).then_some(old), retired)
    }

    /// Replace an existing entry at `id` with `val` (Linux `idr_replace`),
    /// returning the previous entry, or `None` if `id` is not present.
    #[cfg(test)]
    pub fn replace(&mut self, id: u32, val: u64) -> Option<u64> {
        let idx = u64::from(id);
        if self.xa.load(idx) == 0 {
            return None;
        }
        // Slot already exists -> needs zero nodes.
        self.xa.store(idx, val, None)
    }

    /// First occupied `(id, entry)` with `id >= from` (Linux `idr_get_next`).
    pub fn get_next(&self, from: u32) -> Option<(u32, u64)> {
        self.xa
            .find(u64::from(from), u64::from(u32::MAX), None)
            .map(|(i, v)| (i as u32, v))
    }

    /// Highest allocated ID, or `None` if empty.
    pub fn last_id(&self) -> Option<u32> {
        self.xa.last_occupied().map(|i| i as u32)
    }

    /// Destroy the tree, passing every stored entry to `f` (Linux `idr_destroy`).
    pub fn destroy(&mut self, f: &mut dyn FnMut(u64)) {
        self.xa.destroy(f);
        *self.next.get_mut() = 0;
    }
}

/// An [`Idr`] serialized by a unique lock owner `O` for mutations while
/// allowing concurrent lockless [`RcuIdr::find_rcu`] lookups without ever
/// forming `&mut Idr` or `&mut XArray` (e.g. `PidNamespace.idr` under
/// `PIDMAP_LOCK`).
pub struct RcuIdr<O: UniqueOwner> {
    idr: Idr,
    _owner: PhantomData<fn(&mut O)>,
}

// SAFETY: Every mutating or metadata-reading operation requires borrowing the
// unique owner token `O`, excluding all concurrent writers; `find_rcu` reads
// only atomic `XArray` root/slot entries and immutable `Node::shift` fields.
unsafe impl<O: UniqueOwner> Sync for RcuIdr<O> {}

impl<O: UniqueOwner> RcuIdr<O> {
    /// Create an empty RCU-readable IDR with cyclic cursor starting at 0.
    pub const fn new() -> Self {
        Self {
            idr: Idr::new(),
            _owner: PhantomData,
        }
    }

    /// Current cyclic allocation cursor under `O` (stored as `u64` so
    /// advancing past `u32::MAX` never truncates or wraps ambiguously).
    pub fn cursor(&self, _owner: &O) -> u64 {
        // SAFETY: `O` is uniquely held by its lock, excluding writers.
        unsafe { *self.idr.next.get() }
    }

    /// Set the cyclic allocation cursor under `O`.
    pub fn set_cursor(&self, _owner: &mut O, next: u32) {
        // SAFETY: `&mut O` grants exclusive writer access.
        unsafe { *self.idr.next.get() = u64::from(next) };
    }

    /// Look up `id` under `O`.
    pub fn find(&self, _owner: &O, id: u32) -> Option<u64> {
        // SAFETY: `O` is uniquely held by its lock, excluding writers.
        let v = unsafe { self.idr.xa.load_locked(u64::from(id)) };
        (v != 0).then_some(v)
    }

    /// Lockless RCU lookup of `id` (Linux `idr_find` under `rcu_read_lock`).
    pub fn find_rcu(&self, id: u32, g: &RcuReadGuard) -> Option<u64> {
        self.idr.find_rcu(id, g)
    }

    /// Next free ID cyclically in `[min, max]` without mutating the tree.
    pub fn find_free_cyclic(&self, _owner: &O, min: u32, max: u32) -> Option<(u32, bool)> {
        // SAFETY: `O` is uniquely held by its lock, excluding writers.
        unsafe { self.idr.find_free_cyclic_locked(min, max) }
    }

    /// Exact number of XArray nodes needed to insert `id`.
    pub fn nodes_needed(&self, _owner: &O, id: u32) -> usize {
        // SAFETY: `O` is uniquely held by its lock, excluding writers.
        unsafe { self.idr.xa.nodes_needed_locked(u64::from(id)) }
    }

    /// Insert `val` at a known-free `id` under `&mut O`, advancing the cyclic
    /// cursor when `advance_cursor` is true.
    pub fn insert_at(
        &self,
        _owner: &mut O,
        id: u32,
        val: u64,
        pre: Option<&mut Preload>,
        advance_cursor: bool,
    ) -> Result<(), IdrAllocError> {
        // SAFETY: `&mut O` grants exclusive writer access.
        unsafe { self.idr.insert_at_locked(id, val, pre, advance_cursor) }
    }

    /// Remove `id` under `&mut O`, appending any retired XArray nodes onto
    /// `retired` so the caller can defer them via [`FreedNodes::defer_rcu`]
    /// after dropping `O`'s lock.
    pub fn remove_into(&self, _owner: &mut O, id: u32, retired: &mut FreedNodes) -> Option<u64> {
        // SAFETY: `&mut O` grants exclusive writer access.
        let old = unsafe { self.idr.xa.erase_retire_into_locked(u64::from(id), retired) };
        (old != 0).then_some(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn val(n: u64) -> u64 {
        (n << 1) | 1
    }

    fn alloc_pre(idr: &mut Idr, v: u64, min: u32, max: u32) -> Result<u32, IdrAllocError> {
        let mut pre = Preload::new().unwrap();
        idr.alloc(v, min, max, Some(&mut pre))
    }

    fn alloc_cyclic_pre(
        idr: &mut Idr,
        v: u64,
        min: u32,
        max: u32,
    ) -> Result<(u32, bool), IdrAllocError> {
        let mut pre = Preload::new().unwrap();
        idr.alloc_cyclic(v, min, max, Some(&mut pre))
    }

    #[test]
    fn alloc_find_replace_remove_and_get_next() {
        let mut idr = Idr::new();
        assert!(idr.is_empty());
        assert_eq!(idr.last_id(), None);
        assert_eq!(idr.get_next(0), None);

        // Slot 0 needs no preload.
        assert_eq!(idr.alloc(val(10), 0, 10, None), Ok(0));
        // Slot 1 needs a preload -> NeedPreload without mutating state.
        assert_eq!(
            idr.alloc(val(11), 0, 10, None),
            Err(IdrAllocError::NeedPreload)
        );
        assert_eq!(idr.find(1), None);

        let id1 = alloc_pre(&mut idr, val(11), 0, 10).unwrap();
        let id2 = alloc_pre(&mut idr, val(12), 0, 10).unwrap();
        assert_eq!((id1, id2), (1, 2));
        assert_eq!(idr.last_id(), Some(2));

        let g = crate::sync::rcu::read_lock();
        assert_eq!(idr.find_rcu(0, &g), Some(val(10)));
        assert_eq!(idr.find_rcu(1, &g), Some(val(11)));
        assert_eq!(idr.find_rcu(2, &g), Some(val(12)));
        assert_eq!(idr.find_rcu(3, &g), None);
        drop(g);

        assert_eq!(idr.replace(1, val(99)), Some(val(11)));
        assert_eq!(idr.replace(5, val(99)), None);
        assert_eq!(idr.find(1), Some(val(99)));

        assert_eq!(idr.get_next(0), Some((0, val(10))));
        assert_eq!(idr.get_next(1), Some((1, val(99))));
        assert_eq!(idr.get_next(2), Some((2, val(12))));
        assert_eq!(idr.get_next(3), None);

        let (old, retired) = idr.remove(1);
        assert_eq!(old, Some(val(99)));
        retired.defer_rcu();
        assert_eq!(idr.find(1), None);
        assert_eq!(idr.get_next(1), Some((2, val(12))));
        // Non-cyclic alloc reuses lowest free slot 1.
        assert_eq!(alloc_pre(&mut idr, val(101), 0, 10), Ok(1));

        let mut seen = Vec::new();
        idr.destroy(&mut |v| seen.push(v));
        assert_eq!(seen, [val(10), val(101), val(12)]);
        assert!(idr.is_empty());
    }

    #[test]
    fn alloc_cyclic_wraps_and_reports_wrap_flag() {
        let mut idr = Idr::new();
        // Cyclic range 1..=3.
        assert_eq!(alloc_cyclic_pre(&mut idr, val(1), 1, 3), Ok((1, false)));
        assert_eq!(alloc_cyclic_pre(&mut idr, val(2), 1, 3), Ok((2, false)));
        assert_eq!(alloc_cyclic_pre(&mut idr, val(3), 1, 3), Ok((3, false)));
        assert_eq!(
            alloc_cyclic_pre(&mut idr, val(4), 1, 3),
            Err(IdrAllocError::NoSpace)
        );

        // Free 1 and 2: next allocation wraps around to 1 (wrapped = true), then 2 (wrapped = false).
        let (_, r1) = idr.remove(1);
        let (_, r2) = idr.remove(2);
        drop((r1, r2));
        assert_eq!(alloc_cyclic_pre(&mut idr, val(10), 1, 3), Ok((1, true)));
        assert_eq!(alloc_cyclic_pre(&mut idr, val(20), 1, 3), Ok((2, false)));
        assert_eq!(
            alloc_cyclic_pre(&mut idr, val(30), 1, 3),
            Err(IdrAllocError::NoSpace)
        );

        // Free 1 while cursor is at 3 (occupied): skips 3, wraps to 1.
        let (_, r1) = idr.remove(1);
        drop(r1);
        assert_eq!(alloc_cyclic_pre(&mut idr, val(40), 1, 3), Ok((1, true)));

        // High range near u32::MAX wraps cleanly without u32 overflow.
        idr.destroy(&mut |_| {});
        idr.set_cursor(u32::MAX - 1);
        assert_eq!(
            alloc_cyclic_pre(&mut idr, val(1), u32::MAX - 1, u32::MAX),
            Ok((u32::MAX - 1, false))
        );
        assert_eq!(
            alloc_cyclic_pre(&mut idr, val(2), u32::MAX - 1, u32::MAX),
            Ok((u32::MAX, false))
        );
        let (_, r) = idr.remove(u32::MAX - 1);
        drop(r);
        assert_eq!(
            alloc_cyclic_pre(&mut idr, val(3), u32::MAX - 1, u32::MAX),
            Ok((u32::MAX - 1, true))
        );
    }

    #[test]
    fn alloc_with_does_not_call_closure_on_need_preload() {
        let mut idr = Idr::new();
        assert_eq!(idr.alloc(val(1), 0, 10, None), Ok(0));
        let mut called = false;
        let res = idr.alloc_with(0, 10, None, |id| {
            called = true;
            val(u64::from(id) + 1)
        });
        assert_eq!(res, Err(IdrAllocError::NeedPreload));
        assert!(!called);
        let mut pre = Preload::new().unwrap();
        let res = idr.alloc_with(0, 10, Some(&mut pre), |id| {
            called = true;
            val(u64::from(id) + 100)
        });
        assert_eq!(res, Ok(1));
        assert!(called);
        assert_eq!(idr.find(1), Some(val(101)));
    }
}
