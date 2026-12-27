use super::*;

/// Longest wait for a dead network namespace's devices to go
const NETNS_CLEANUP_NS: u64 = 30_000_000_000;

pub(super) fn loopback_and_cleanup() -> TestResult {
    // ICMP echo over a real lo in a private network namespace (the
    // init namespace belongs to userspace): bring lo up (127.0.0.1/8
    // appears, like Linux), add 192.0.2.1/24 on it, ping both. Request
    // and reply travel xmit -> netif_rx backlog -> softnet -> icmp_rcv.
    use crate::net::inet::icmp;
    use crate::net::inet::ifaddr::{InIfaddr, inet_insert_ifa};
    use crate::net::netlink::NlInfo;
    use crate::net::{Ipv4Addr, core::device::flags::IFF_UP, core::rtnl};
    let net = crate::net::NetNamespace::create(crate::ns::init_user_ns())
        .map_err(|e| ("netns_new", e.errno() as u64))?;
    let extra = Ipv4Addr::new(192, 0, 2, 1);
    if let Some(lo) = net.loopback() {
        let r = rtnl::lock();
        crate::net::core::dev::dev_change_flags(&r, &net, &lo, lo.admin_flags() | IFF_UP)
            .map_err(|_| ("netns_lo_up", 0))?;
        let ifa = InIfaddr::new(extra, 24, &lo.name());
        inet_insert_ifa(&r, &net, &lo, ifa, NlInfo::default(), None)
            .map_err(|_| ("netns_lo_addr", 0))?;
    }
    let targets = [Ipv4Addr::new(127, 0, 0, 1), extra];
    for (i, &dst) in targets.iter().enumerate() {
        let before = icmp::ICMP_IN_ECHO_REPS.load(Ordering::Acquire);
        icmp::icmp_send_echo(&net, dst, 0x6b6b, i as u16, b"hk-selftest")
            .map_err(|_| ("icmp_lo_send", i as u64))?;
        let left = icmp::ICMP_ECHO_REPLY_WQ.wait_event_timeout(
            || icmp::ICMP_IN_ECHO_REPS.load(Ordering::Acquire) > before,
            200,
        );
        if left == 0 {
            return Err(("icmp_lo_reply", u64::from(dst.to_u32())));
        }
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
        let got_mss = cached();
        if got_mss != 1460 {
            return Err(("netns_tfo_cached", u64::from(got_mss)));
        }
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
        while !(done() && cached() == 0) && crate::time::monotonic_ns() - t0 < NETNS_CLEANUP_NS {
            sleep_ms(20);
        }
        if !done() {
            return Err(("netns_cleanup", lo.strong_count() as u64));
        }
        let leftover = cached();
        if leftover != 0 {
            return Err(("netns_tfo_flush", u64::from(leftover)));
        }
    }
    Ok(())
}
