//! IPv6 network sysctls (`net/ipv6/*`, Linux `net/ipv6/sysctl_net_ipv6.c`).

use alloc::string::String;
use alloc::vec;
use core::sync::atomic::Ordering;

use crate::net::core::sysctl::{self, NetCtl};
use crate::sysctl::range;

const INT_MAX: i64 = i32::MAX as i64;

/// Per-namespace IPv6 sysctls (Linux `ipv6_table`, `ip6_frags_ns_ctl_table`,
/// `ipv6_route_table`).
static IPV6_NET_CTLS: &[NetCtl] = &[
    NetCtl::i32(
        "net/ipv6/icmp/ratelimit",
        |s| &s.icmp6_ratelimit,
        0,
        i32::MAX,
    ),
    NetCtl::bool("net/ipv6/bindv6only", |s| &s.ipv6_bindv6only),
    NetCtl::u8_any("net/ipv6/ip_nonlocal_bind", |s| &s.ipv6_nonlocal_bind),
    NetCtl::ints(
        "net/ipv6/ip6frag_high_thresh",
        0o644,
        |n| vec![n.frags6.high_thresh.load(Ordering::Relaxed) as i64],
        |n, v| {
            range(
                v[0],
                n.frags6.low_thresh.load(Ordering::Relaxed) as i64,
                i64::MAX,
            )?;
            n.frags6.high_thresh.store(v[0] as usize, Ordering::Relaxed);
            Ok(())
        },
    ),
    NetCtl::ints(
        "net/ipv6/ip6frag_low_thresh",
        0o644,
        |n| vec![n.frags6.low_thresh.load(Ordering::Relaxed) as i64],
        |n, v| {
            range(v[0], 0, n.frags6.high_thresh.load(Ordering::Relaxed) as i64)?;
            n.frags6.low_thresh.store(v[0] as usize, Ordering::Relaxed);
            Ok(())
        },
    ),
    NetCtl::ints(
        "net/ipv6/ip6frag_time",
        0o644,
        |n| vec![(n.frags6.timeout_ms.load(Ordering::Relaxed) / 1000) as i64],
        |n, v| {
            range(v[0], 1, INT_MAX)?;
            n.frags6
                .timeout_ms
                .store((v[0] as usize).saturating_mul(1000), Ordering::Relaxed);
            Ok(())
        },
    ),
    NetCtl::text(
        "net/ipv6/route/flush",
        0o200,
        |_| String::new(),
        crate::net::inet::route::rtcache_flush,
    ),
];

/// Register IPv6 sysctl tables and per-device `net/ipv6/conf` directory.
pub fn init() {
    sysctl::register_table(IPV6_NET_CTLS);
    sysctl::register_dev_dir(&super::devconf::CONF6_DIR);
}
