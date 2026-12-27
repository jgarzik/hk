//! Family-neutral `/proc/net` generators (Linux `net/core/net-procfs.c`).
//!
//! Family-specific `/proc/net/*` generators live under their own protocols
//! (`net/inet/proc.rs`, `net/inet6/proc.rs`, `net/tcp/info.rs`, etc.).

use core::fmt::Write;

use crate::fs::KernelError;
use crate::fs::seq_file::SeqBuf;

/// `/proc/net/dev`: per-interface counters in Linux's format
/// (net/core/net-procfs.c dev_seq_show), the devices walked under RCU
/// into a fixed buffer (Linux dev_seq_start's rcu_read_lock)
pub fn proc_net_dev(net: &crate::net::NetNamespace, m: &mut SeqBuf) -> Result<(), KernelError> {
    let _ = m.write_str(concat!(
        "Inter-|   Receive                                                |  Transmit\n",
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    ));
    let g = crate::sync::rcu::read_lock();
    for dev in net.devices_rcu(&g) {
        dev_seq_show(m, dev);
    }
    Ok(())
}

/// One device's line of `/proc/net/dev` (Linux dev_seq_printf_stats)
fn dev_seq_show(m: &mut SeqBuf, dev: &crate::net::core::device::NetDevice) {
    use crate::net::core::device::stat::*;
    let s = &dev.stats;
    let g = |f: usize| s.get(f);
    // Unsupported hardware counters (rx: fifo/frame/compressed; tx:
    // fifo/carrier/compressed) are reported as 0.
    let _ = writeln!(
        m,
        "{:>6}:{:8} {:7} {:4} {:4} {:4} {:5} {:10} {:9} {:8} {:7} {:4} {:4} {:4} {:5} {:7} {:10}",
        dev.name(),
        g(RX_BYTES),
        g(RX_PACKETS),
        g(RX_ERRORS),
        g(RX_DROPPED),
        0,
        0,
        0,
        g(MULTICAST),
        g(TX_BYTES),
        g(TX_PACKETS),
        g(TX_ERRORS),
        g(TX_DROPPED),
        0,
        g(COLLISIONS),
        0,
        0,
    );
}
