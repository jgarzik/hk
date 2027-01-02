//! BPF program container
//!
//! This module provides the `BpfProg` struct that holds a validated
//! eBPF program ready for execution.

use crate::sync::IrqSpinlock;
use crate::util::error::KernelError;
use crate::util::idr::{Idr, IdrAllocError};
use crate::util::kalloc::try_arc;
use crate::util::xarray::Preload;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use super::insn::BpfInsn;
use super::map::{BpfMap, MapCharge};

/// Maximum BPF program ID (`INT_MAX`; Linux `bpf_prog_alloc_id`).
const BPF_PROG_MAX_ID: u32 = i32::MAX as u32;

/// Global BPF program ID allocator and table (Linux `prog_idr` / `prog_idr_lock`).
///
/// Stores `Weak::into_raw(Arc::downgrade(&prog)) as u64` for every live
/// [`BpfProg`]; entries are removed in [`BpfProg::drop`].
static PROG_IDR: IrqSpinlock<Idr> = IrqSpinlock::new(Idr::new());

/// A validated eBPF program ready for execution
///
/// Programs are reference-counted and can be shared between tasks
/// (e.g., for seccomp filter inheritance across fork) or attached to
/// sockets. Referenced maps are retained for the lifetime of the program
/// even after userspace closes the map file descriptors.
pub struct BpfProg {
    /// Unique program ID (`1..=INT_MAX`, or `0` if ID allocation has not published)
    id: u32,

    /// The eBPF instructions
    insns: Vec<BpfInsn>,

    /// Maps referenced via `BPF_PSEUDO_MAP_FD` / `BPF_PSEUDO_MAP_VALUE`
    maps: Vec<Arc<BpfMap>>,

    /// Cumulative BPF memory and `RLIMIT_MEMLOCK` charge (released on drop)
    _charge: MapCharge,
}

impl core::fmt::Debug for BpfProg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BpfProg")
            .field("id", &self.id)
            .field("insns_len", &self.insns.len())
            .field("maps_len", &self.maps.len())
            .finish()
    }
}

impl BpfProg {
    /// Create a new BPF program retaining `maps` for its lifetime, charge its
    /// memory against the BPF budget / `RLIMIT_MEMLOCK`, and register a unique
    /// cyclic ID in `PROG_IDR` (Linux `bpf_prog_alloc_id`).
    pub fn new_with_maps(
        insns: Vec<BpfInsn>,
        maps: Vec<Arc<BpfMap>>,
    ) -> Result<Arc<Self>, KernelError> {
        let bytes = (insns.len() as u64)
            .saturating_mul(core::mem::size_of::<BpfInsn>() as u64)
            .saturating_add(core::mem::size_of::<Self>() as u64);
        let charge = MapCharge::try_new(bytes)?;
        let mut prog = try_arc(Self {
            id: 0,
            insns,
            maps,
            _charge: charge,
        })?;
        let mut pre = None;
        loop {
            let mut idr = PROG_IDR.lock();
            match idr.alloc_cyclic_with(1, BPF_PROG_MAX_ID, pre.as_mut(), |id| {
                Arc::get_mut(&mut prog)
                    .expect("BpfProg::new_with_maps: unique Arc before IDR publish")
                    .id = id;
                Weak::into_raw(Arc::downgrade(&prog)) as u64
            }) {
                Ok(_) => return Ok(prog),
                Err(IdrAllocError::NoSpace) => return Err(KernelError::NoSpace),
                Err(IdrAllocError::NeedPreload) => {
                    drop(idr);
                    if pre.is_some() {
                        return Err(KernelError::OutOfMemory);
                    }
                    pre = Some(Preload::new().ok_or(KernelError::OutOfMemory)?);
                }
            }
        }
    }

    /// Look up a live BPF program by ID (Linux `bpf_prog_get_curr_or_next` /
    /// `BPF_PROG_GET_FD_BY_ID`).
    #[cfg(test)]
    pub fn find_by_id(id: u32) -> Option<Arc<Self>> {
        if id == 0 {
            return None;
        }
        let idr = PROG_IDR.lock();
        let raw = idr.find(id)?;
        let ptr = crate::util::addr::word::<Self>(raw).cast_const();
        // SAFETY: `raw` is a `Weak::into_raw` owned by `PROG_IDR` while the
        // lock is held; `ManuallyDrop` borrows it without consuming the
        // table's weak reference, and `upgrade` fails atomically if the last
        // strong reference already dropped.
        let weak = core::mem::ManuallyDrop::new(unsafe { Weak::from_raw(ptr) });
        weak.upgrade()
    }

    /// Get the program's unique ID
    #[inline]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Get the program instructions
    #[inline]
    pub fn insns(&self) -> &[BpfInsn] {
        &self.insns
    }

    /// Get the maps referenced by this program
    #[inline]
    pub fn maps(&self) -> &[Arc<BpfMap>] {
        &self.maps
    }
}

impl Drop for BpfProg {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        let (old, retired) = PROG_IDR.lock().remove(self.id);
        drop(retired);
        if let Some(raw) = old {
            // SAFETY: `raw` is the `Weak::into_raw` inserted by
            // `BpfProg::new_with_maps` and removed once here; the dropping
            // `Arc`'s implicit weak ref keeps the allocation alive until
            // `BpfProg::drop` returns.
            drop(unsafe { Weak::from_raw(crate::util::addr::word::<Self>(raw).cast_const()) });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prog_idr_alloc_find_and_drop() {
        let p1 = BpfProg::new_with_maps(Vec::new(), Vec::new()).unwrap();
        let p2 = BpfProg::new_with_maps(Vec::new(), Vec::new()).unwrap();
        assert!(p1.id() >= 1 && p2.id() >= 1 && p1.id() != p2.id());
        let found = BpfProg::find_by_id(p1.id()).unwrap();
        assert!(Arc::ptr_eq(&found, &p1));
        assert!(BpfProg::find_by_id(0).is_none());
        let id1 = p1.id();
        drop(found);
        drop(p1);
        assert!(BpfProg::find_by_id(id1).is_none());
        assert!(BpfProg::find_by_id(p2.id()).is_some());
        drop(p2);
    }
}
