//! `/proc/stat` generator (Linux `fs/proc/stat.c`).

use core::fmt::Write;
use core::sync::atomic::Ordering;

use crate::fs::KernelError;
use crate::fs::seq_file::{SeqBuf, SeqOps};

/// `/proc/stat` backed by [`SeqOps`] (`proc_create_seq`):
/// - record `0`: aggregate `cpu  ...` line
/// - records `1..=ncpus`: per-CPU `cpu<N> ...` lines
/// - record `ncpus + 1`: `intr`, `ctxt`, `btime`, `processes`, `procs_running`,
///   `procs_blocked`, `softirq`
pub(super) struct StatSeqOps;

impl StatSeqOps {
    fn footer_pos() -> u64 {
        u64::from(crate::cpu::num_online_cpus()) + 1
    }
}

impl SeqOps for StatSeqOps {
    fn start(&self, pos: u64) -> Result<Option<u64>, KernelError> {
        Ok((pos <= Self::footer_pos()).then_some(pos))
    }

    fn next(&self, pos: u64) -> Result<Option<u64>, KernelError> {
        let footer = Self::footer_pos();
        if pos >= footer {
            return Ok(None);
        }
        Ok(Some(pos + 1))
    }

    fn show(&self, m: &mut SeqBuf, pos: u64) -> Result<(), KernelError> {
        let ncpus = crate::cpu::num_online_cpus();
        let footer = u64::from(ncpus) + 1;
        if pos == 0 {
            let (mut tot_user, mut tot_sys, mut tot_idle) = (0u64, 0u64, 0u64);
            for cpu in 0..ncpus {
                let s = crate::task::sched::core::cpu_rq(cpu);
                tot_user += s.user_ticks.load(Ordering::Relaxed);
                tot_sys += s.sys_ticks.load(Ordering::Relaxed);
                tot_idle += s.idle_ticks.load(Ordering::Relaxed);
            }
            let _ = writeln!(m, "cpu  {tot_user} 0 {tot_sys} {tot_idle} 0 0 0 0 0 0");
        } else if pos < footer {
            let cpu = (pos - 1) as u32;
            let s = crate::task::sched::core::cpu_rq(cpu);
            let u = s.user_ticks.load(Ordering::Relaxed);
            let k = s.sys_ticks.load(Ordering::Relaxed);
            let id = s.idle_ticks.load(Ordering::Relaxed);
            let _ = writeln!(m, "cpu{cpu} {u} 0 {k} {id} 0 0 0 0 0 0");
        } else {
            let mut tot_ctxt = 0u64;
            let mut unint = 0i64;
            for cpu in 0..ncpus {
                let s = crate::task::sched::core::cpu_rq(cpu);
                tot_ctxt += s.nr_switches.load(Ordering::Relaxed);
                unint += s.nr_uninterruptible.load(Ordering::Relaxed);
            }
            let real = crate::time::TIMEKEEPER.read(crate::time::ClockId::Realtime);
            let mono = crate::time::TIMEKEEPER.read(crate::time::ClockId::Monotonic);
            let btime = real.sec.saturating_sub(mono.sec).max(0) as u64;
            let _ = writeln!(m, "intr 0");
            let _ = writeln!(m, "ctxt {tot_ctxt}");
            let _ = writeln!(m, "btime {btime}");
            let _ = writeln!(m, "processes {}", crate::task::pid::total_forks());
            let _ = writeln!(m, "procs_running {}", crate::task::sched::nr_running_all());
            let _ = writeln!(m, "procs_blocked {}", unint.max(0));
            let _ = writeln!(m, "softirq 0 0 0 0 0 0 0 0 0 0 0");
        }
        Ok(())
    }
}

pub(super) static STAT_SEQ_OPS: StatSeqOps = StatSeqOps;
