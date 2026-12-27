use super::*;

/// Longest wait for a dead network namespace's devices to go
const NETNS_CLEANUP_NS: u64 = 30_000_000_000;

pub(super) fn run(check: &mut dyn FnMut(&str, bool, u64)) {
    // ICMP echo over a real lo in a private network namespace (the
    // init namespace belongs to userspace): bring lo up (127.0.0.1/8
    // appears, like Linux), add 192.0.2.1/24 on it, ping both. Request
    // and reply travel xmit -> netif_rx backlog -> softnet -> icmp_rcv.
    use crate::net::inet::icmp;
    use crate::net::inet::ifaddr::{InIfaddr, inet_insert_ifa};
    use crate::net::netlink::NlInfo;
    use crate::net::{Ipv4Addr, device::flags::IFF_UP, rtnl};
    match crate::net::NetNamespace::create(&crate::ns::INIT_USER_NS) {
        Ok(net) => {
            let extra = Ipv4Addr::new(192, 0, 2, 1);
            if let Some(lo) = net.loopback() {
                let r = rtnl::lock();
                let up = rtnl::dev_change_flags(&r, &net, &lo, lo.admin_flags() | IFF_UP);
                check("netns_lo_up", up.is_ok(), 0);
                let ifa = InIfaddr::new(extra, 24, &lo.name());
                check(
                    "netns_lo_addr",
                    inet_insert_ifa(&r, &net, &lo, ifa, NlInfo::default(), None).is_ok(),
                    0,
                );
            }
            let targets = [Ipv4Addr::new(127, 0, 0, 1), extra];
            for (i, &dst) in targets.iter().enumerate() {
                let before = icmp::ICMP_IN_ECHO_REPS.load(Ordering::Acquire);
                let sent = icmp::icmp_send_echo(&net, dst, 0x6b6b, i as u16, b"hk-selftest");
                check("icmp_lo_send", sent.is_ok(), i as u64);
                let left = icmp::ICMP_ECHO_REPLY_WQ.wait_event_timeout(
                    || icmp::ICMP_IN_ECHO_REPS.load(Ordering::Acquire) > before,
                    200,
                );
                check("icmp_lo_reply", left > 0, u64::from(dst.to_u32()));
            }
            // The last active reference goes: the namespace's teardown
            // unregisters its devices (Linux cleanup_net)
            // No reference held across the teardown: unregister waits
            // for every holder to let go (Linux netdev_wait_allrefs)
            if let Some(lo) = net.loopback().map(|l| alloc::sync::Arc::downgrade(&l)) {
                // A Fast Open cookie under its key, which a later
                // namespace at its address would have too
                use crate::net::IpAddr;
                use crate::net::tcp::metrics;
                let key = metrics::Key::of(&net);
                let extra_ip = IpAddr::V4(extra);
                let fo = crate::net::tcp::cb::FoCache {
                    mss: 1460,
                    cookie: None,
                    syn_lost: false,
                    try_exp: 0,
                };
                metrics::cache_set(key, extra_ip, extra_ip, &fo, 0);
                let cached = || metrics::cache_get(key, extra_ip, extra_ip, 0).0;
                check("netns_tfo_cached", cached() == 1460, u64::from(cached()));
                drop(net);
                // Unregistered and freed: its neighbour entries, addresses
                // and routes went with it, then its owner's reference
                let done = || lo.strong_count() == 0;
                // The teardown waits for several grace periods, each as long
                // as the busiest CPU takes to switch, and between them
                // for holders, up to 250 ms at a time: give it longer
                // than the 10 s after which a device still held is
                // reported (netdev_wait_allrefs_any), so that a leak
                // is told with its count
                let t0 = crate::time::monotonic_ns();
                while !(done() && cached() == 0)
                    && crate::time::monotonic_ns() - t0 < NETNS_CLEANUP_NS
                {
                    sleep_ms(20);
                }
                check("netns_cleanup", done(), lo.strong_count() as u64);
                check("netns_tfo_flush", cached() == 0, u64::from(cached()));
            }
        }
        Err(e) => check("netns_new", false, e.errno() as u64),
    }
}
