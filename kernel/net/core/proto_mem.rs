//! Shared per-protocol memory accounting (Linux `struct proto`'s
//! `memory_allocated`, `per_cpu_fw_alloc`, `sysctl_mem`, and
//! `net.core.mem_pcpu_rsv`).
//!
//! Global, as Linux: one page-quantum count per protocol limited by a
//! 3-element `[min, pressure, max]` sysctl table sized from RAM at boot.
//! Each CPU batches changes in its own per-CPU forward reserve and drains
//! to the global count once it crosses `net.core.mem_pcpu_rsv` in either
//! direction (`sk_memory_allocated_add`/`sub`, `proto_memory_pcpu_drain`).
//! Relaxed atomics throughout: counts publishing no other data.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicIsize, AtomicUsize, Ordering};

use crate::cpu::PerCpu;
use crate::util::error::KernelError;

/// Accounting quantum (Linux `PAGE_SIZE`: `sk_forward_alloc` is charged in
/// whole pages).
pub const QUANTUM: usize = crate::mm::PAGE_SIZE as usize;

/// Linux `SK_MEMORY_PCPU_RESERVE`: 1 MiB in quanta, the default and minimum
/// for `net.core.mem_pcpu_rsv`.
pub const PCPU_RSV_MIN: i32 = (1 << 20) / QUANTUM as i32;

/// `net.core.mem_pcpu_rsv`
static PCPU_RSV: AtomicI32 = AtomicI32::new(PCPU_RSV_MIN);

/// Quanta covering `bytes` (Linux `sk_mem_pages`).
#[inline]
pub fn pages(bytes: usize) -> usize {
    bytes.div_ceil(QUANTUM)
}

/// Current per-CPU forward-allocation drain threshold in quanta.
#[inline]
pub fn rsv() -> isize {
    PCPU_RSV.load(Ordering::Relaxed) as isize
}

/// `/proc/sys/net/core/mem_pcpu_rsv` (machine-wide, in `sysctl::INIT_CTLS`).
pub fn rsv_show() -> Vec<i64> {
    alloc::vec![i64::from(PCPU_RSV.load(Ordering::Relaxed))]
}

/// `net.core.mem_pcpu_rsv` write (Linux `proc_dointvec_minmax`, at least
/// `SK_MEMORY_PCPU_RESERVE`).
pub fn rsv_store(v: &[i64]) -> Result<(), KernelError> {
    crate::sysctl::range(v[0], i64::from(PCPU_RSV_MIN), i64::from(i32::MAX))?;
    PCPU_RSV.store(v[0] as i32, Ordering::Relaxed);
    Ok(())
}

/// Per-protocol global memory counter, per-CPU forward reserve, and
/// `[min, pressure, max]` limits (Linux `struct proto` memory fields).
pub struct ProtoMem {
    allocated: AtomicIsize,
    fw_alloc: &'static PerCpu<AtomicIsize>,
    limits: [AtomicUsize; 3],
}

impl ProtoMem {
    /// Construct a `ProtoMem` backed by a protocol's `percpu!` reserve and
    /// initial `[min, pressure, max]` limits (in quanta).
    ///
    /// # Safety
    ///
    /// Each slot of `fw_alloc` must only ever be mutated by its owning CPU
    /// (never remotely via `PerCpu::get` from another CPU), as required by
    /// `PerCpu::this_add_return` in [`Self::add`] and [`Self::sub`].
    pub const unsafe fn new(fw_alloc: &'static PerCpu<AtomicIsize>, limits: [usize; 3]) -> Self {
        Self {
            allocated: AtomicIsize::new(0),
            fw_alloc,
            limits: [
                AtomicUsize::new(limits[0]),
                AtomicUsize::new(limits[1]),
                AtomicUsize::new(limits[2]),
            ],
        }
    }

    /// Size limits from free buffer pages (Linux `tcp_init_mem` / `udp_init`:
    /// `1/divisor` of buffer pages, at least 128, as `3/4 : 1 : 3/2`).
    pub fn init_from_ram(&self, divisor: usize) {
        let limit = (crate::FRAME_ALLOCATOR.buffer_pages() / divisor).max(128);
        self.set_limits([limit / 4 * 3, limit, limit / 4 * 3 * 2]);
    }

    /// Store `[min, pressure, max]` limits in quanta.
    pub fn set_limits(&self, v: [usize; 3]) {
        for (l, x) in self.limits.iter().zip(v) {
            l.store(x, Ordering::Relaxed);
        }
    }

    /// Limit `i` (`0 = min`, `1 = pressure`, `2 = max`; Linux
    /// `sk_prot_mem_limits`).
    #[inline]
    pub fn limit(&self, i: usize) -> usize {
        self.limits[i].load(Ordering::Relaxed)
    }

    /// Add `amt` quanta (Linux `sk_memory_allocated_add`).
    pub fn add(&self, amt: usize) {
        // SAFETY: `fw_alloc` slots are only mutated by their owning CPU.
        let v = unsafe { self.fw_alloc.this_add_return(amt as i64) } as isize;
        if v >= rsv() {
            self.drain();
        }
    }

    /// Give back `amt` quanta (Linux `sk_memory_allocated_sub`).
    pub fn sub(&self, amt: usize) {
        // SAFETY: `fw_alloc` slots are only mutated by their owning CPU.
        let v = unsafe { self.fw_alloc.this_add_return(-(amt as i64)) } as isize;
        if v <= -rsv() {
            self.drain();
        }
    }

    /// Move this CPU's reserve to the global count (Linux
    /// `proto_memory_pcpu_drain`).
    fn drain(&self) {
        let v = self.fw_alloc.this().swap(0, Ordering::Relaxed);
        if v != 0 {
            self.allocated.fetch_add(v, Ordering::Relaxed);
        }
    }

    /// Global count as limits and `/proc/net/sockstat` see it (Linux
    /// `sk_memory_allocated` / `proto_memory_allocated`, clamped >= 0).
    #[inline]
    pub fn allocated(&self) -> usize {
        self.allocated.load(Ordering::Relaxed).max(0) as usize
    }

    /// Read `[min, pressure, max]` for `/proc/sys/net/ipv4/{tcp,udp}_mem`.
    pub fn sysctl_show(&self) -> Vec<i64> {
        (0..3).map(|i| self.limit(i) as i64).collect()
    }

    /// Write `[min, pressure, max]` (Linux `proc_doulongvec_minmax` without
    /// upper bounds: negative values return `EINVAL`).
    pub fn sysctl_store(&self, v: &[i64]) -> Result<(), KernelError> {
        if v.iter().any(|&x| x < 0) {
            return Err(KernelError::InvalidArgument);
        }
        self.set_limits([v[0] as usize, v[1] as usize, v[2] as usize]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux `sk_mem_pages` rounds up to whole pages.
    #[test]
    fn pages_round_up() {
        assert_eq!(pages(0), 0);
        assert_eq!(pages(1), 1);
        assert_eq!(pages(QUANTUM), 1);
        assert_eq!(pages(QUANTUM + 1), 2);
    }

    #[test]
    fn proto_mem_reserve_drain_and_sysctl() {
        crate::percpu! {
            static TEST_FW: AtomicIsize = AtomicIsize::new(0);
        }
        // SAFETY: `TEST_FW` is local to this test and only mutated on the
        // current thread via `m.add`/`m.sub`.
        let m = unsafe { ProtoMem::new(&TEST_FW, [96, 128, 192]) };
        assert_eq!(m.sysctl_show(), alloc::vec![96, 128, 192]);
        assert_eq!(
            m.sysctl_store(&[-1, 128, 192]),
            Err(KernelError::InvalidArgument)
        );
        assert!(m.sysctl_store(&[100, 200, 300]).is_ok());
        assert_eq!(m.sysctl_show(), alloc::vec![100, 200, 300]);

        // Changes below `rsv()` stay in per-CPU reserve; crossing drains globally.
        let r = rsv() as usize;
        m.add(1);
        assert_eq!(m.allocated(), 0);
        m.add(r);
        assert_eq!(m.allocated(), r + 1);
        m.sub(r + 1);
        assert_eq!(m.allocated(), 0);

        // `rsv_store` rejects values below `PCPU_RSV_MIN`.
        assert_eq!(
            rsv_store(&[i64::from(PCPU_RSV_MIN - 1)]),
            Err(KernelError::InvalidArgument)
        );
    }
}
