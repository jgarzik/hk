//! Miscellaneous small root `/proc` generators (Linux
//! `fs/proc/{version,cmdline,cpuinfo,uptime}.c`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::fs::KernelError;
use crate::fs::seq_file::SeqBuf;

/// `/proc/version` (Linux `version_proc_show`).
pub(super) fn show_version(m: &mut SeqBuf) -> Result<(), KernelError> {
    let _ = writeln!(
        m,
        "hk version {} (hk {}, #1 SMP)",
        crate::ns::uts::UTS_RELEASE,
        env!("CARGO_PKG_VERSION"),
    );
    Ok(())
}

/// `/proc/cmdline` (Linux `cmdline_proc_show`).
pub(super) fn show_cmdline(m: &mut SeqBuf) -> Result<(), KernelError> {
    let _ = writeln!(m, "{}", crate::cmdline::saved());
    Ok(())
}

/// `/proc/cpuinfo` (Linux `cpuinfo_op`).
pub(super) fn show_cpuinfo(m: &mut SeqBuf) -> Result<(), KernelError> {
    let cpus: Vec<u32> = crate::smp::active_cpus().iter().collect();
    let mut out = String::new();
    crate::arch::show_cpuinfo(&cpus, &mut out);
    let _ = m.write_str(&out);
    Ok(())
}

/// `/proc/uptime` (Linux `uptime_proc_show`).
pub(super) fn show_uptime(m: &mut SeqBuf) -> Result<(), KernelError> {
    use crate::time::{ClockId, TIMEKEEPER};
    let up = TIMEKEEPER.read(ClockId::Monotonic);
    let idle = crate::task::sched::core::total_idle_ticks();
    let (up_cs, idle_cs) = (up.nsec / 10_000_000, idle % 100);
    let _ = writeln!(m, "{}.{up_cs:02} {}.{idle_cs:02}", up.sec, idle / 100);
    Ok(())
}
