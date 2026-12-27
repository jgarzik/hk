//! UDP memory accounting (Linux udp_memory_allocated,
//! udp_memory_per_cpu_fw_alloc, sysctl_udp_mem; the policy is Linux
//! __sk_mem_raise_allocated / __sk_mem_reduce_allocated for a protocol
//! with no memory pressure state, as udp_prot has none).
//!
//! Global, as Linux: one count of the pages every UDP socket's receive
//! queue holds forward-allocated, limited by `udp_mem` (min, pressure,
//! max) sized from RAM at boot (udp_init) and set through
//! /proc/sys/net/ipv4/udp_mem. Each CPU batches its changes in a
//! forward reserve moved to the global count past net.core.mem_pcpu_rsv
//! either way (Linux sk_memory_allocated_add/sub,
//! proto_memory_pcpu_drain); limits and /proc/net/sockstat read the
//! global count, which lags by up to the reserve per CPU, as Linux.
//! Relaxed throughout: counts publishing no other data.

use alloc::vec::Vec;
use core::sync::atomic::AtomicIsize;

use crate::net::core::proto_mem::ProtoMem;
use crate::util::error::KernelError;

pub use crate::net::core::proto_mem::{QUANTUM, pages};

crate::percpu! {
    /// Each CPU's changes not yet in `MEM` (Linux
    /// udp_memory_per_cpu_fw_alloc): written and drained only by its
    /// CPU, with this_cpu adds
    static FW_ALLOC: AtomicIsize = AtomicIsize::new(0);
}
/// udp_mem in pages; the boot value is udp_init's floor (128) until
/// `init` sizes it
// SAFETY: `FW_ALLOC` is private to this module and only mutated by its owning
// CPU via `MEM.add`/`MEM.sub`/`MEM.drain`.
static MEM: ProtoMem = unsafe { ProtoMem::new(&FW_ALLOC, [96, 128, 192]) };

/// Size udp_mem from free memory (Linux udp_init: 1/8 of the buffer
/// pages, at least 128, as 3/4 : 1 : 3/2 of it)
pub fn init() {
    MEM.init_from_ram(8);
}

/// The global count as the limits and sockstat see it (Linux
/// sk_memory_allocated / proto_memory_allocated, never below 0)
pub fn allocated() -> usize {
    MEM.allocated()
}

/// Charge `amt` more pages to a socket whose queue holds `rmem` bytes
/// (Linux __sk_mem_raise_allocated, SK_MEM_RECV): under udp_mem[0]
/// always, past udp_mem[2] never, between only while the socket holds
/// less than `rmem_min` (net.ipv4.udp_rmem_min); UDP has no pressure
/// state, so no fair-share admission. False: nothing stays charged.
pub fn raise(amt: usize, rmem: usize, rmem_min: usize) -> bool {
    MEM.add(amt);
    let a = MEM.allocated();
    if a == 0 || a <= MEM.limit(0) {
        return true;
    }
    if a <= MEM.limit(2) && rmem < rmem_min {
        return true;
    }
    MEM.sub(amt);
    false
}

/// Uncharge `amt` pages (Linux __sk_mem_reduce_allocated)
pub fn reduce(amt: usize) {
    MEM.sub(amt);
}

/// /proc/sys/net/ipv4/udp_mem
pub fn sysctl_show() -> Vec<i64> {
    MEM.sysctl_show()
}

/// udp_mem write (Linux proc_doulongvec_minmax without bounds: negative
/// values are EINVAL). Machine-wide, registered for the initial
/// namespace only (`net::core::sysctl::INIT_CTLS`: absent elsewhere)
pub fn sysctl_store(v: &[i64]) -> Result<(), KernelError> {
    MEM.sysctl_store(v)
}
