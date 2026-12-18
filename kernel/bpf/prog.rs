//! BPF program container
//!
//! This module provides the `BpfProg` struct that holds a validated
//! eBPF program ready for execution.

use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::insn::BpfInsn;
use super::map::BpfMap;

/// Global BPF program ID counter (Linux `bpf_prog_alloc_id`)
static NEXT_PROG_ID: AtomicU32 = AtomicU32::new(1);

/// A validated eBPF program ready for execution
///
/// Programs are reference-counted and can be shared between tasks
/// (e.g., for seccomp filter inheritance across fork) or attached to
/// sockets. Referenced maps are retained for the lifetime of the program
/// even after userspace closes the map file descriptors.
#[derive(Debug)]
pub struct BpfProg {
    /// Unique program ID
    id: u32,

    /// The eBPF instructions
    insns: Vec<BpfInsn>,

    /// Original program length (for stats/debugging)
    len: usize,

    /// Maps referenced via `BPF_PSEUDO_MAP_FD` / `BPF_PSEUDO_MAP_VALUE`
    maps: Vec<Arc<BpfMap>>,
}

impl BpfProg {
    /// Create a new BPF program from validated instructions without maps
    pub fn new(insns: Vec<BpfInsn>) -> Result<Arc<Self>, KernelError> {
        Self::new_with_maps(insns, Vec::new())
    }

    /// Create a new BPF program retaining `maps` for its lifetime
    pub fn new_with_maps(
        insns: Vec<BpfInsn>,
        maps: Vec<Arc<BpfMap>>,
    ) -> Result<Arc<Self>, KernelError> {
        let len = insns.len();
        let id = NEXT_PROG_ID.fetch_add(1, Ordering::Relaxed);
        try_arc(Self {
            id,
            insns,
            len,
            maps,
        })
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

    /// Get the number of instructions
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Check if the program is empty
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}
