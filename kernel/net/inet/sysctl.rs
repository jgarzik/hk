//! IPv4 network sysctls (`net/ipv4/*`, Linux `net/ipv4/sysctl_net_ipv4.c`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::net::NetNamespace;
use crate::net::core::sysctl::{self, NetCtl, NetSysctl, Target, is_init};
use crate::sysctl::range;
use crate::util::error::KernelError;

/// `GID_T_MAX`: largest gid in `ping_group_range`.
const GID_MAX: i64 = 0x7fff_ffff;
/// `MAX_TCP_SYNCNT`.
const MAX_SYNCNT: i64 = 127;
/// Linux `tcp_min_rcvbuf`.
const TCP_MIN_RCVBUF: i64 = 4096;
const INT_MAX: i64 = i32::MAX as i64;

fn get_i32(n: &NetNamespace, f: fn(&NetSysctl) -> &AtomicI32) -> Vec<i64> {
    vec![i64::from(f(&n.sysctl).load(Ordering::Relaxed))]
}

fn set_int(
    n: &NetNamespace,
    f: fn(&NetSysctl) -> &AtomicI32,
    v: &[i64],
    lo: i64,
    hi: i64,
) -> Result<(), KernelError> {
    range(v[0], lo, hi)?;
    f(&n.sysctl).store(v[0] as i32, Ordering::Relaxed);
    Ok(())
}

/// Linux `ipv4_ping_group_range`: an inverted range means "nobody" (`1 0`).
fn ping_group_store(n: &NetNamespace, v: &[i64]) -> Result<(), KernelError> {
    range(v[0], 0, GID_MAX)?;
    range(v[1], 0, GID_MAX)?;
    let (lo, hi) = if v[1] < v[0] {
        (1, 0)
    } else {
        (v[0] as u32, v[1] as u32)
    };
    n.sysctl.set_ping_group(lo, hi);
    Ok(())
}

fn ping_group_show(n: &NetNamespace) -> Vec<i64> {
    let (lo, hi) = n.sysctl.ping_group();
    vec![i64::from(lo), i64::from(hi)]
}

/// Linux `ipv4_local_port_range`: `1..65535`, `low <= high`, `low` above the
/// privileged ports.
fn port_range_store(n: &NetNamespace, v: &[i64]) -> Result<(), KernelError> {
    range(v[0], 1, 65535)?;
    range(v[1], 1, 65535)?;
    if v[1] < v[0] || v[0] < i64::from(crate::net::inet::af_inet::PROT_SOCK) {
        return Err(KernelError::InvalidArgument);
    }
    n.port_range.set(v[0] as u16, v[1] as u16);
    Ok(())
}

fn port_range_show(n: &NetNamespace) -> Vec<i64> {
    let (lo, hi) = n.port_range.get();
    vec![i64::from(lo), i64::from(hi)]
}

fn frag_show(n: &NetNamespace, high: bool) -> Vec<i64> {
    let s = &n.sysctl;
    let v = if high { &s.frag_high } else { &s.frag_low };
    vec![v.load(Ordering::Relaxed) as i64]
}

/// `ipfrag_high_thresh >= ipfrag_low_thresh` (Linux extra1/extra2 bounds).
fn frag_store(n: &NetNamespace, high: bool, v: &[i64]) -> Result<(), KernelError> {
    let s = &n.sysctl;
    if high {
        range(v[0], s.frag_low.load(Ordering::Relaxed) as i64, i64::MAX)?;
        s.frag_high.store(v[0] as usize, Ordering::Relaxed);
    } else {
        range(v[0], 0, s.frag_high.load(Ordering::Relaxed) as i64)?;
        s.frag_low.store(v[0] as usize, Ordering::Relaxed);
    }
    Ok(())
}

fn mem3_show(m: &[AtomicI32; 3]) -> Vec<i64> {
    m.iter()
        .map(|v| i64::from(v.load(Ordering::Relaxed)))
        .collect()
}

/// `tcp_rmem` / `tcp_wmem`: three integers, each at least `min` (Linux
/// `proc_dointvec_minmax`).
fn mem3_store(m: &[AtomicI32; 3], v: &[i64], min: i64) -> Result<(), KernelError> {
    for &x in v {
        range(x, min, INT_MAX)?;
    }
    for (a, &x) in m.iter().zip(v) {
        a.store(x as i32, Ordering::Relaxed);
    }
    Ok(())
}

fn ca_show(n: &NetNamespace) -> String {
    let i = n.sysctl.tcp_ca.load(Ordering::Relaxed) as usize;
    String::from(crate::net::tcp::cong::ALGOS[i].name())
}

/// `tcp_congestion_control`: a built-in algorithm (Linux
/// `tcp_set_default_congestion_control`: `ENOENT` when no module provides it,
/// `EPERM` for a restricted one outside the initial namespace).
fn ca_store(n: &NetNamespace, name: &str) -> Result<(), KernelError> {
    use crate::net::tcp::cong;
    let i = cong::find(name).ok_or(KernelError::NotFound)?;
    cong::set_default(is_init(n), i)?;
    n.sysctl.tcp_ca.store(i as u8, Ordering::Relaxed);
    Ok(())
}

/// Per-namespace IPv4 sysctls (Linux `ipv4_net_table`, `ip4_frags_ns_ctl_table`,
/// `devinet`'s `ip_forward`, `ipv4_route_netns_table`).
static IPV4_NET_CTLS: &[NetCtl] = &[
    NetCtl::ints(
        "net/ipv4/ping_group_range",
        0o644,
        ping_group_show,
        ping_group_store,
    ),
    NetCtl::ints(
        "net/ipv4/ip_local_port_range",
        0o644,
        port_range_show,
        port_range_store,
    ),
    NetCtl::bool("net/ipv4/icmp_echo_ignore_all", |s| &s.icmp_echo_ignore_all),
    NetCtl::bool("net/ipv4/icmp_echo_ignore_broadcasts", |s| {
        &s.icmp_echo_ignore_bcast
    }),
    NetCtl::i32(
        "net/ipv4/icmp_ratelimit",
        |s| &s.icmp_ratelimit,
        0,
        i32::MAX,
    ),
    NetCtl::i32(
        "net/ipv4/icmp_ratemask",
        |s| &s.icmp_ratemask,
        i32::MIN,
        i32::MAX,
    ),
    NetCtl::i32(
        "net/ipv4/icmp_msgs_per_sec",
        |s| &s.icmp_msgs_per_sec,
        0,
        i32::MAX,
    ),
    NetCtl::i32(
        "net/ipv4/icmp_msgs_burst",
        |s| &s.icmp_msgs_burst,
        0,
        i32::MAX,
    ),
    NetCtl::u8(
        "net/ipv4/tcp_syn_retries",
        |s| &s.tcp_syn_retries,
        1,
        MAX_SYNCNT as u8,
    ),
    NetCtl::u8(
        "net/ipv4/tcp_syn_linear_timeouts",
        |s| &s.tcp_syn_linear_timeouts,
        0,
        MAX_SYNCNT as u8,
    ),
    NetCtl::u8_any("net/ipv4/tcp_synack_retries", |s| &s.tcp_synack_retries),
    NetCtl::u8_any("net/ipv4/tcp_syncookies", |s| &s.tcp_syncookies),
    NetCtl::i32(
        "net/ipv4/tcp_max_syn_backlog",
        |s| &s.tcp_max_syn_backlog,
        i32::MIN,
        i32::MAX,
    ),
    NetCtl::i32(
        "net/ipv4/tcp_fastopen",
        |s| &s.tcp_fastopen,
        i32::MIN,
        i32::MAX,
    ),
    NetCtl::ints(
        "net/ipv4/tcp_fastopen_blackhole_timeout_sec",
        0o644,
        |n| get_i32(n, |s| &s.tcp_fastopen_blackhole_timeout),
        // Linux proc_tfo_blackhole_detect_timeout: a write restarts the
        // pauses
        |n, v| {
            set_int(n, |s| &s.tcp_fastopen_blackhole_timeout, v, 0, INT_MAX)?;
            n.tcp.tfo_disable_times.store(0, Ordering::Relaxed);
            Ok(())
        },
    ),
    NetCtl::text(
        "net/ipv4/tcp_fastopen_key",
        0o600,
        |n| crate::net::tcp::fastopen::key_show(n.tcp.fastopen_ctx().as_ref()),
        |n, s| {
            n.tcp
                .fastopen_reset(crate::net::tcp::fastopen::key_store(s)?);
            Ok(())
        },
    ),
    NetCtl::u8_any("net/ipv4/tcp_retries1", |s| &s.tcp_retries1),
    NetCtl::u8_any("net/ipv4/tcp_mtu_probing", |s| &s.tcp_mtu_probing),
    NetCtl::i32(
        "net/ipv4/tcp_base_mss",
        |s| &s.tcp_base_mss,
        i32::MIN,
        i32::MAX,
    ),
    NetCtl::i32(
        "net/ipv4/tcp_min_snd_mss",
        |s| &s.tcp_min_snd_mss,
        48,
        65535,
    ),
    NetCtl::i32(
        "net/ipv4/tcp_mtu_probe_floor",
        |s| &s.tcp_mtu_probe_floor,
        48,
        65535,
    ),
    NetCtl::i32(
        "net/ipv4/tcp_probe_threshold",
        |s| &s.tcp_probe_threshold,
        i32::MIN,
        i32::MAX,
    ),
    NetCtl::i32(
        "net/ipv4/tcp_probe_interval",
        |s| &s.tcp_probe_interval,
        0,
        4_294_967,
    ),
    NetCtl::u8_any("net/ipv4/tcp_retries2", |s| &s.tcp_retries2),
    NetCtl::i32(
        "net/ipv4/tcp_fin_timeout",
        |s| &s.tcp_fin_timeout,
        1,
        i32::MAX / 1000,
    ),
    NetCtl::u8_any("net/ipv4/tcp_window_scaling", |s| &s.tcp_window_scaling),
    NetCtl::u8_any("net/ipv4/tcp_timestamps", |s| &s.tcp_timestamps),
    NetCtl::u8_any("net/ipv4/tcp_sack", |s| &s.tcp_sack),
    NetCtl::u8_any("net/ipv4/tcp_dsack", |s| &s.tcp_dsack),
    NetCtl::ints(
        "net/ipv4/tcp_reordering",
        0o644,
        |n| get_i32(n, |s| &s.tcp_reordering),
        |n, v| {
            let max = n.sysctl.tcp_max_reordering.load(Ordering::Relaxed);
            set_int(n, |s| &s.tcp_reordering, v, 1, i64::from(max))
        },
    ),
    NetCtl::i32(
        "net/ipv4/tcp_max_reordering",
        |s| &s.tcp_max_reordering,
        1,
        i32::MAX,
    ),
    NetCtl::u8_any("net/ipv4/tcp_recovery", |s| &s.tcp_recovery),
    NetCtl::u8("net/ipv4/tcp_early_retrans", |s| &s.tcp_early_retrans, 0, 4),
    NetCtl::u8_any("net/ipv4/tcp_rfc1337", |s| &s.tcp_rfc1337),
    NetCtl::ints(
        "net/ipv4/tcp_rmem",
        0o644,
        |n| mem3_show(&n.sysctl.tcp_rmem),
        |n, v| mem3_store(&n.sysctl.tcp_rmem, v, TCP_MIN_RCVBUF),
    ),
    NetCtl::ints(
        "net/ipv4/tcp_wmem",
        0o644,
        |n| mem3_show(&n.sysctl.tcp_wmem),
        |n, v| mem3_store(&n.sysctl.tcp_wmem, v, 1),
    ),
    NetCtl::u8("net/ipv4/tcp_app_win", |s| &s.tcp_app_win, 0, 31),
    NetCtl::i32(
        "net/ipv4/tcp_rcvbuf_low_rtt",
        |s| &s.tcp_rcvbuf_low_rtt,
        0,
        i32::MAX,
    ),
    NetCtl::u8("net/ipv4/tcp_tw_reuse", |s| &s.tcp_tw_reuse, 0, 2),
    // Linux tcp_tw_reuse_delay_max: TCP_PAWS_MSL
    NetCtl::u32(
        "net/ipv4/tcp_tw_reuse_delay",
        |s| &s.tcp_tw_reuse_delay,
        1,
        60_000,
    ),
    NetCtl::ints(
        "net/ipv4/tcp_max_tw_buckets",
        0o644,
        |n| vec![i64::from(n.tcp_net.max_tw_buckets())],
        |n, v| n.tcp_net.set_max_tw_buckets(v[0]),
    ),
    NetCtl::ints(
        "net/ipv4/tcp_challenge_ack_limit",
        0o644,
        |n| vec![i64::from(n.tcp_net.challenge_limit())],
        |n, v| n.tcp_net.set_challenge_limit(v[0]),
    ),
    NetCtl::u8_any("net/ipv4/tcp_moderate_rcvbuf", |s| &s.tcp_moderate_rcvbuf),
    NetCtl::i32(
        "net/ipv4/tcp_keepalive_time",
        |s| &s.tcp_keepalive_time,
        1,
        i32::MAX / 1000,
    ),
    NetCtl::i32(
        "net/ipv4/tcp_keepalive_intvl",
        |s| &s.tcp_keepalive_intvl,
        1,
        i32::MAX / 1000,
    ),
    NetCtl::u8_any("net/ipv4/tcp_keepalive_probes", |s| &s.tcp_keepalive_probes),
    NetCtl::u8_any("net/ipv4/tcp_frto", |s| &s.tcp_frto),
    NetCtl::i32(
        "net/ipv4/tcp_min_rtt_wlen",
        |s| &s.tcp_min_rtt_wlen,
        0,
        86400,
    ),
    NetCtl::bool("net/ipv4/tcp_autocorking", |s| &s.tcp_autocorking),
    NetCtl::i32(
        "net/ipv4/tcp_limit_output_bytes",
        |s| &s.tcp_limit_output_bytes,
        i32::MIN,
        i32::MAX,
    ),
    NetCtl::u8_any("net/ipv4/tcp_comp_sack_nr", |s| &s.tcp_comp_sack_nr),
    NetCtl::i32(
        "net/ipv4/tcp_comp_sack_rtt_percent",
        |s| &s.tcp_comp_sack_rtt_percent,
        1,
        1000,
    ),
    NetCtl::u64(
        "net/ipv4/tcp_comp_sack_delay_ns",
        |s| &s.tcp_comp_sack_delay_ns,
        0,
        u64::MAX,
    ),
    NetCtl::u8_any("net/ipv4/tcp_slow_start_after_idle", |s| {
        &s.tcp_slow_start_after_idle
    }),
    NetCtl::u8_any("net/ipv4/tcp_orphan_retries", |s| &s.tcp_orphan_retries),
    NetCtl::text("net/ipv4/tcp_congestion_control", 0o644, ca_show, ca_store),
    NetCtl::text_ro("net/ipv4/tcp_available_congestion_control", |_| {
        crate::net::tcp::cong::names()
    })
    .global(),
    // Linux ipv4_net_table, its data global (tcp_cong_list's flags):
    // read-only outside init_net
    NetCtl::text(
        "net/ipv4/tcp_allowed_congestion_control",
        0o644,
        |_| crate::net::tcp::cong::allowed_names(),
        |_, s| crate::net::tcp::cong::set_allowed(s),
    )
    .global(),
    // Linux ipv4_route_netns_table: a write bumps the namespace's route
    // cache generation (ipv4_sysctl_rtcache_flush)
    NetCtl::text(
        "net/ipv4/route/flush",
        0o200,
        |_| String::new(),
        crate::net::inet::route::rtcache_flush,
    ),
    NetCtl::i32("net/ipv4/udp_rmem_min", |s| &s.udp_rmem_min, 1, i32::MAX),
    NetCtl::i32("net/ipv4/udp_wmem_min", |s| &s.udp_wmem_min, 1, i32::MAX),
    // Linux devinet's ctl_forward_entry: "all"'s forwarding
    NetCtl::ints(
        "net/ipv4/ip_forward",
        0o644,
        |n| {
            let v = n.devconf_all.get(crate::net::inet::devconf::ci::FORWARDING);
            vec![i64::from(v)]
        },
        |n, v| crate::net::inet::devconf::forward_store(n, &Target::All, v),
    ),
    NetCtl::u8_any("net/ipv4/ip_forward_use_pmtu", |s| &s.ip_fwd_use_pmtu),
    NetCtl::bool("net/ipv4/ip_forward_update_priority", |s| {
        &s.ip_fwd_update_priority
    }),
    NetCtl::ints(
        "net/ipv4/ipfrag_high_thresh",
        0o644,
        |n| frag_show(n, true),
        |n, v| frag_store(n, true, v),
    ),
    NetCtl::ints(
        "net/ipv4/ipfrag_low_thresh",
        0o644,
        |n| frag_show(n, false),
        |n, v| frag_store(n, false, v),
    ),
    NetCtl::i32("net/ipv4/ipfrag_time", |s| &s.frag_time, 1, i32::MAX),
    // Linux ip4_frags_ns_ctl_table: proc_dointvec_minmax, at least 0
    NetCtl::i32(
        "net/ipv4/ipfrag_max_dist",
        |s| &s.frag_max_dist,
        0,
        i32::MAX,
    ),
];

/// Machine-wide IPv4 sysctls registered for the initial namespace only
/// (Linux `ipv4_table`).
static IPV4_INIT_CTLS: &[NetCtl] = &[
    NetCtl::ints(
        "net/ipv4/tcp_mem",
        0o644,
        |_| crate::net::tcp::mem::sysctl_show(),
        |_, v| crate::net::tcp::mem::sysctl_store(v),
    ),
    NetCtl::ints(
        "net/ipv4/tcp_max_orphans",
        0o644,
        |_| crate::net::tcp::mem::max_orphans_show(),
        |_, v| crate::net::tcp::mem::max_orphans_store(v),
    ),
    NetCtl::ints(
        "net/ipv4/udp_mem",
        0o644,
        |_| crate::net::udp::mem::sysctl_show(),
        |_, v| crate::net::udp::mem::sysctl_store(v),
    ),
];

/// Register IPv4 sysctl tables and per-device `net/ipv4/conf` directory.
pub fn init() {
    sysctl::register_table(IPV4_NET_CTLS);
    sysctl::register_init_table(IPV4_INIT_CTLS);
    sysctl::register_dev_dir(&super::devconf::CONF_DIR);
}
