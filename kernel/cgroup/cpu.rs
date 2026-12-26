//! CPU controller - CPU bandwidth limits and weights
//!
//! The CPU controller keeps:
//! - The bandwidth limit of cpu.max (quota/period)
//! - The weight of cpu.weight
//! - The statistics file cpu.stat
//!
//! The values are stored and read back; the scheduler does not apply
//! them and cpu.stat reports zeros (BUGS.md, "cgroup controller
//! application gaps").
//!
//! # Control Files
//!
//! - `cpu.max`: Bandwidth limit ("$QUOTA $PERIOD" in microseconds, or "max $PERIOD")
//! - `cpu.weight`: Relative weight 1-10000 (default 100)
//! - `cpu.stat`: Usage statistics

use crate::util::kalloc::try_arc;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;

use crate::util::error::KernelError;
use crate::util::kstrtox::{kstrtoull, sscanf_uint};
use crate::util::string::{isspace, skip_spaces, until_nul};

use super::CgroupSubsysState;
use super::subsys::{CgroupSubsysOps, ControlFile, CssPrivate};

/// Default CPU weight
pub const CPU_WEIGHT_DEFAULT: u64 = 100;
/// Minimum CPU weight
pub const CPU_WEIGHT_MIN: u64 = 1;
/// Maximum CPU weight
pub const CPU_WEIGHT_MAX: u64 = 10000;

/// Unlimited quota (no bandwidth limit)
pub const CPU_QUOTA_UNLIMITED: u64 = u64::MAX;
/// Default period (100ms in microseconds)
pub const CPU_PERIOD_DEFAULT: u64 = 100_000;
/// Linux min_bw_quota_period_us / max_bw_quota_period_us (1 ms, 1 s)
const CPU_PERIOD_MIN: u64 = 1_000;
const CPU_PERIOD_MAX: u64 = 1_000_000;
/// Linux max_bw_runtime_us (MAX_BW: 2^44 - 1 us)
const CPU_QUOTA_MAX: u64 = (1 << 44) - 1;

/// cpu.weight and cpu.max: what a write sets together and a read sees
/// together (Linux keeps quota and period under cfs_b->lock)
#[derive(Clone, Copy)]
struct CpuBw {
    /// Relative weight for fair scheduling (1-10000)
    weight: u64,
    /// Maximum microseconds per period (u64::MAX = "max")
    quota: u64,
    /// Period in microseconds
    period: u64,
}

/// Per-cgroup CPU state: the interface values under one lock, so a
/// cpu.max write never tears against a read (thread context only; no
/// bandwidth is enforced yet, see BUGS "cgroup controller application")
pub struct CpuState {
    bw: crate::sync::Spinlock<CpuBw>,
}

impl CpuState {
    /// Create a new CPU state
    pub fn new() -> Self {
        Self {
            bw: crate::sync::Spinlock::new(CpuBw {
                weight: CPU_WEIGHT_DEFAULT,
                quota: CPU_QUOTA_UNLIMITED,
                period: CPU_PERIOD_DEFAULT,
            }),
        }
    }

    /// Get weight
    pub fn weight(&self) -> u64 {
        self.bw.lock().weight
    }

    /// Set weight
    pub fn set_weight(&self, weight: u64) {
        self.bw.lock().weight = weight.clamp(CPU_WEIGHT_MIN, CPU_WEIGHT_MAX);
    }

    /// cpu.max: (quota, period), read together
    pub fn max(&self) -> (u64, u64) {
        let b = *self.bw.lock();
        (b.quota, b.period)
    }

    /// Set the bandwidth limit; `period` None keeps the current one.
    /// Linux tg_set_bandwidth's bounds, checked in the same hold as the
    /// store (the kept period is the one in it): a period from 1 ms to
    /// 1 s, a quota ("max" aside) from 1 ms to MAX_BW, else EINVAL
    pub fn set_max(&self, quota: u64, period: Option<u64>) -> Result<(), KernelError> {
        let mut b = self.bw.lock();
        let p = period.unwrap_or(b.period);
        if !(CPU_PERIOD_MIN..=CPU_PERIOD_MAX).contains(&p)
            || (quota != CPU_QUOTA_UNLIMITED && !(CPU_PERIOD_MIN..=CPU_QUOTA_MAX).contains(&quota))
        {
            return Err(KernelError::InvalidArgument);
        }
        b.quota = quota;
        b.period = p;
        Ok(())
    }
}

impl CssPrivate for CpuState {
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// CPU controller implementation
pub struct CpuController;

impl CgroupSubsysOps for CpuController {
    fn css_alloc(
        &self,
        parent_css: Option<&Arc<CgroupSubsysState>>,
    ) -> Result<Arc<dyn CssPrivate>, KernelError> {
        let _ = parent_css;
        Ok(try_arc(CpuState::new())?)
    }

    fn css_free(&self, _css: &CgroupSubsysState) {
        // Nothing to clean up
    }

    fn control_files(&self) -> &'static [ControlFile] {
        &CPU_FILES
    }
}

/// Static CPU controller instance
pub static CPU_CONTROLLER: CpuController = CpuController;

/// Control files for CPU controller
static CPU_FILES: [ControlFile; 3] = [
    ControlFile {
        name: "cpu.max",
        mode: 0o644,
        read: Some(cpu_max_read),
        write: Some(cpu_max_write),
    },
    ControlFile {
        name: "cpu.weight",
        mode: 0o644,
        read: Some(cpu_weight_read),
        write: Some(cpu_weight_write),
    },
    ControlFile {
        name: "cpu.stat",
        mode: 0o444,
        read: Some(cpu_stat_read),
        write: None,
    },
];

/// Read cpu.max
fn cpu_max_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    if let Some(state) = css.private_as::<CpuState>() {
        let (quota, period) = state.max();
        let content = if quota == CPU_QUOTA_UNLIMITED {
            format!("max {}\n", period)
        } else {
            format!("{} {}\n", quota, period)
        };
        Ok(content.into_bytes())
    } else {
        Err(KernelError::Io)
    }
}

/// The quota and, if given, the period of a cpu.max write (Linux
/// cpu_period_quota_parse: sscanf("%20s %llu"), then the first word
/// through sscanf("%llu") or "max"). A number ends at its last digit:
/// what follows it is not looked at
fn cpu_max_parse(data: &[u8]) -> Result<(u64, Option<u64>), KernelError> {
    let s = skip_spaces(until_nul(data));
    let n = s.iter().position(|&c| isspace(c)).unwrap_or(s.len());
    let (tok, rest) = s.split_at(n.min(20));
    let quota = match sscanf_uint(tok, 10) {
        Some((v, _)) => v,
        None if tok == b"max" => CPU_QUOTA_UNLIMITED,
        None => return Err(KernelError::InvalidArgument),
    };
    Ok((quota, sscanf_uint(rest, 10).map(|(v, _)| v)))
}

/// The weight of a cpu.weight write (Linux cgroup_file_write for a
/// write_u64 file: kstrtoull, base 0); ERANGE out of the weight's
/// range (cpu_weight_write_u64)
fn cpu_weight_parse(data: &[u8]) -> Result<u64, KernelError> {
    let weight = kstrtoull(until_nul(data), 0)?;
    if !(CPU_WEIGHT_MIN..=CPU_WEIGHT_MAX).contains(&weight) {
        return Err(KernelError::Range);
    }
    Ok(weight)
}

/// Write cpu.max
fn cpu_max_write(css: &CgroupSubsysState, data: &[u8]) -> Result<(), KernelError> {
    if let Some(state) = css.private_as::<CpuState>() {
        let (quota, period) = cpu_max_parse(data)?;
        state.set_max(quota, period)
    } else {
        Err(KernelError::Io)
    }
}

/// Read cpu.weight
fn cpu_weight_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    if let Some(state) = css.private_as::<CpuState>() {
        let content = format!("{}\n", state.weight());
        Ok(content.into_bytes())
    } else {
        Err(KernelError::Io)
    }
}

/// Write cpu.weight
fn cpu_weight_write(css: &CgroupSubsysState, data: &[u8]) -> Result<(), KernelError> {
    if let Some(state) = css.private_as::<CpuState>() {
        state.set_weight(cpu_weight_parse(data)?);
        Ok(())
    } else {
        Err(KernelError::Io)
    }
}

/// Read cpu.stat: no CPU time is charged to cgroups yet, so every
/// counter is 0
fn cpu_stat_read(css: &CgroupSubsysState) -> Result<Vec<u8>, KernelError> {
    if css.private_as::<CpuState>().is_none() {
        return Err(KernelError::Io);
    }
    Ok(b"usage_usec 0\n\
         user_usec 0\n\
         system_usec 0\n\
         nr_periods 0\n\
         nr_throttled 0\n\
         throttled_usec 0\n"
        .to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cpu.max as Linux's two sscanf calls read it
    #[test]
    fn max_as_sscanf() {
        let inval = Err(KernelError::InvalidArgument);
        assert_eq!(cpu_max_parse(b"50000 100000\n"), Ok((50000, Some(100_000))));
        assert_eq!(cpu_max_parse(b"max\n"), Ok((CPU_QUOTA_UNLIMITED, None)));
        assert_eq!(
            cpu_max_parse(b"  max\t20000"),
            Ok((CPU_QUOTA_UNLIMITED, Some(20000)))
        );
        assert_eq!(cpu_max_parse(b"50000"), Ok((50000, None)));
        // A number ends at its last digit; a period that is no number
        // is no period
        assert_eq!(
            cpu_max_parse(b"50000us 100000us"),
            Ok((50000, Some(100_000)))
        );
        assert_eq!(cpu_max_parse(b"max soon"), Ok((CPU_QUOTA_UNLIMITED, None)));
        assert_eq!(cpu_max_parse(b"0x10 5"), Ok((0, Some(5))));
        // No sign, no other word
        assert_eq!(cpu_max_parse(b"+50000"), inval);
        assert_eq!(cpu_max_parse(b"-1"), inval);
        assert_eq!(cpu_max_parse(b"maximum"), inval);
        assert_eq!(cpu_max_parse(b""), inval);
        assert_eq!(cpu_max_parse(b"\n"), inval);
        // The first word is cut at 20 bytes and the scan goes on
        assert_eq!(
            cpu_max_parse(b"000000000000000000011234"),
            Ok((1, Some(1234)))
        );
    }

    /// cpu.weight as kstrtoull, base 0: a prefix, one newline, nothing
    /// else around the number
    #[test]
    fn weight_as_kstrtoull() {
        assert_eq!(cpu_weight_parse(b"100\n"), Ok(100));
        assert_eq!(cpu_weight_parse(b"0x64"), Ok(100));
        assert_eq!(cpu_weight_parse(b"0144"), Ok(100));
        assert_eq!(cpu_weight_parse(b"+100"), Ok(100));
        for bad in [&b" 100"[..], b"100 ", b"100\n\n", b"", b"-1", b"1e2"] {
            assert_eq!(cpu_weight_parse(bad), Err(KernelError::InvalidArgument));
        }
        assert_eq!(
            cpu_weight_parse(b"18446744073709551616"),
            Err(KernelError::Range)
        );
    }

    /// A weight out of 1..=10000 is ERANGE (Linux
    /// cpu_weight_write_u64)
    #[test]
    fn weight_out_of_range() {
        assert_eq!(cpu_weight_parse(b"1"), Ok(CPU_WEIGHT_MIN));
        assert_eq!(cpu_weight_parse(b"10000"), Ok(CPU_WEIGHT_MAX));
        assert_eq!(cpu_weight_parse(b"0"), Err(KernelError::Range));
        assert_eq!(cpu_weight_parse(b"10001"), Err(KernelError::Range));
    }
}
