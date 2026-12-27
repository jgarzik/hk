use super::*;
use crate::net::core::device::{LinkInfo, NetDeviceOps};
use crate::net::core::rtnl::lock;
use crate::net::core::skb::SkBuff;
use crate::util::kalloc::arc_nofail;
use alloc::boxed::Box;
use alloc::string::String;
use core::sync::atomic::Ordering::Relaxed;

#[test]
fn schedule_during_poll_is_missed() {
    // Idle -> scheduled by the first prep
    let v = prep_next(0).unwrap();
    assert_eq!(v, st::SCHED);
    // A second schedule while polled: MISSED, no new owner
    let v2 = prep_next(v).unwrap();
    assert_eq!(v2, st::SCHED | st::MISSED);
    // Completion with MISSED keeps it scheduled, clears MISSED
    assert_eq!(complete_next(v2), st::SCHED);
    // A plain completion leaves it idle
    assert_eq!(complete_next(st::SCHED), 0);
}

#[test]
fn no_schedule_while_disabling() {
    assert_eq!(prep_next(st::DISABLE), None);
    assert_eq!(prep_next(st::DISABLE | st::SCHED), None);
}

#[test]
fn a_new_napi_waits_for_its_first_enable() {
    let n = Napi::new(64);
    // An interrupt before the first open does not claim it
    assert!(!napi_schedule_prep(&n));
    napi_enable(&n);
    assert!(napi_schedule_prep(&n));
    // Held: a second schedule does not link it again
    assert!(!napi_schedule_prep(&n));
}

struct NoOps;

impl NetDeviceOps for NoOps {
    fn xmit(&self, _skb: Box<SkBuff>) -> Result<(), KernelError> {
        Ok(())
    }
}

fn dev(name: &str) -> Arc<NetDevice> {
    arc_nofail(NetDevice::new(
        String::from(name),
        [0; 6],
        LinkInfo::ETHER,
        arc_nofail(NoOps),
    ))
}

/// A device is taken off the todo list only once no holder but its
/// owner is left (Linux netdev_refcnt_read(dev) == 1); the others
/// stay, in order
#[test]
fn take_free_waits_for_holders() {
    let (a, b) = (dev("a"), dev("b"));
    let mut list = ArcList::<TodoList>::new();
    list.push_back(Arc::clone(&a));
    list.push_back(Arc::clone(&b));
    let (ha, hb) = (Arc::clone(&a), Arc::clone(&b));
    assert!(take_free(&mut list).is_none());
    assert_eq!(list.len(), 2);
    drop(hb);
    let got = take_free(&mut list).unwrap();
    assert!(Arc::ptr_eq(&got, &b));
    assert_eq!(list.len(), 1);
    assert!(take_free(&mut list).is_none());
    drop(ha);
    let got = take_free(&mut list).unwrap();
    assert!(Arc::ptr_eq(&got, &a));
    assert!(list.is_empty());
}

/// A device whose owner already let it go is free too
#[test]
fn take_free_without_owner() {
    let mut list = ArcList::<TodoList>::new();
    list.push_back(dev("c"));
    assert!(take_free(&mut list).is_some());
}

/// Opens as often as it is told, and counts
#[derive(Default)]
struct RestartOps {
    opens_left: core::sync::atomic::AtomicU32,
    stops: core::sync::atomic::AtomicU32,
    modes: core::sync::atomic::AtomicU32,
}

impl NetDeviceOps for RestartOps {
    fn xmit(&self, _skb: Box<SkBuff>) -> Result<(), KernelError> {
        Ok(())
    }

    fn open(&self, dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        assert!(dev.netif_running());
        self.opens_left
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .map(drop)
            .map_err(|_| KernelError::Io)
    }

    fn stop(&self, dev: &Arc<NetDevice>) -> Result<(), KernelError> {
        assert!(!dev.netif_running());
        self.stops.fetch_add(1, Relaxed);
        Ok(())
    }

    fn set_rx_mode(&self, _mode: &crate::net::core::dev_addr::RxMode<'_>) {
        self.modes.fetch_add(1, Relaxed);
    }
}

/// A restart stops and opens the driver and gives it its filter
/// again, the device staying up; one that fails to open is down, and
/// one that is down is left alone
#[test]
fn restart() {
    let ops = arc_nofail(RestartOps::default());
    let told = || (ops.stops.load(Relaxed), ops.modes.load(Relaxed));
    let d = arc_nofail(NetDevice::new(
        String::from("r"),
        [0; 6],
        LinkInfo::ETHER,
        Arc::clone(&ops) as Arc<dyn NetDeviceOps>,
    ));
    let r = lock();
    dev_restart(&r, &d);
    assert_eq!(told(), (0, 0));
    ops.opens_left.store(2, Relaxed);
    d.open().unwrap();
    dev_restart(&r, &d);
    assert_eq!(told(), (1, 2));
    assert!(d.is_up() && d.netif_running());
    dev_restart(&r, &d);
    assert_eq!(told(), (2, 2));
    assert!(!d.is_up() && !d.netif_running() && !d.tx_active());
    dev_restart(&r, &d);
    assert_eq!(told(), (2, 2));
}

/// Counts what the driver is told
#[derive(Default)]
struct PromiscOps(core::sync::atomic::AtomicU32);

impl NetDeviceOps for PromiscOps {
    fn xmit(&self, _skb: Box<SkBuff>) -> Result<(), KernelError> {
        Ok(())
    }

    fn set_rx_mode(&self, mode: &crate::net::core::dev_addr::RxMode<'_>) {
        let add = if mode.promisc { 1 } else { 0x100 };
        self.0.fetch_add(add, Relaxed);
    }
}

/// The driver hears of the administrator's IFF_PROMISC as of a packet
/// socket's, once for the first user and once for the last
#[test]
fn promisc_flag_reaches_the_driver() {
    let ops = arc_nofail(PromiscOps::default());
    let told = || ops.0.load(Relaxed);
    let d = arc_nofail(NetDevice::new(
        String::from("p"),
        [0; 6],
        LinkInfo::ETHER,
        Arc::clone(&ops) as Arc<dyn NetDeviceOps>,
    ));
    let r = lock();
    d.open().unwrap();
    assert_eq!(told(), 0x100);
    ops.0.store(0, Relaxed);
    change_flags(&r, &d, flags::IFF_UP | flags::IFF_PROMISC).unwrap();
    assert_eq!((told(), d.promiscuity()), (1, 1));
    d.set_promiscuity(&r, 1);
    change_flags(&r, &d, flags::IFF_UP).unwrap();
    assert_eq!((told(), d.promiscuity()), (1, 1));
    assert_eq!(d.get_flags() & flags::IFF_PROMISC, 0);
    d.set_promiscuity(&r, -1);
    assert_eq!((told(), d.promiscuity()), (0x101, 0));
    // A device that cannot filter by address goes promiscuous
    d.uc_change(&r, [2, 0, 0, 0, 0, 9], true).unwrap();
    assert_eq!((told() & 0xff, d.promiscuity()), (2, 1));
    d.uc_change(&r, [2, 0, 0, 0, 0, 9], false).unwrap();
    assert_eq!(d.promiscuity(), 0);
    assert_eq!(d.admin_flags() & flags::IFF_PROMISC, 0);
}

fn ether_dev(name: &str, mac: [u8; 6]) -> Arc<NetDevice> {
    arc_nofail(NetDevice::new(
        String::from(name),
        mac,
        LinkInfo::ETHER,
        arc_nofail(NoOps),
    ))
}

/// Toggling `IFF_NOARP` on an up device must flush BOTH the IPv4 ARP table
/// and the IPv6 Neighbour Discovery table.
#[test]
fn noarp_toggle_flushes_both_arp_and_nd() {
    use crate::net::core::neigh::{key4, key6, nud, upd};
    use crate::net::inet::arp::arp_init_for_test;
    use crate::net::inet::ipv4::Ipv4Addr;
    use crate::net::inet6::devconf::ci as ci6;
    use crate::net::inet6::ipv6::Ipv6Addr;
    use crate::net::inet6::ndisc::ndisc_init_for_test;

    crate::time::timer::init_cpu(0);
    crate::net::core::netns::net_ns_init();
    let arp = arp_init_for_test();
    let nd = ndisc_init_for_test();
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    let d = ether_dev("noarp0", [0x02, 0x00, 0x00, 0x00, 0x01, 0x01]);

    let r = lock();
    net.passive().register_device(&r, Arc::clone(&d));
    // Skip async DAD work in host unit tests.
    d.in6_dev().cnf.set(ci6::DAD_TRANSMITS, 0);
    dev_change_flags(&r, &net, &d, flags::IFF_UP).unwrap();
    assert!(d.is_up());

    let k4 = key4(Ipv4Addr::new(192, 0, 2, 10));
    let k6 = key6(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 10]));
    let peer_mac = [0x02, 0x00, 0x00, 0x00, 0x02, 0x02];

    let n4 = arp.create(&d, &k4, false).unwrap();
    arp.update(&n4, Some(peer_mac), nud::REACHABLE, upd::OVERRIDE, 0);
    let n6 = nd.create(&d, &k6, false).unwrap();
    nd.update(&n6, Some(peer_mac), nud::REACHABLE, upd::OVERRIDE, 0);
    assert!(arp.lookup(&d, &k4).is_some());
    assert!(nd.lookup(&d, &k6).is_some());

    // Enabling IFF_NOARP must flush both ARP and ND entries.
    dev_change_flags(&r, &net, &d, flags::IFF_UP | flags::IFF_NOARP).unwrap();
    assert!(arp.lookup(&d, &k4).is_none());
    assert!(nd.lookup(&d, &k6).is_none());

    // Re-populate and disable IFF_NOARP: must flush both tables again.
    let n4 = arp.create(&d, &k4, false).unwrap();
    arp.update(&n4, Some(peer_mac), nud::NOARP, upd::OVERRIDE, 0);
    let n6 = nd.create(&d, &k6, false).unwrap();
    nd.update(&n6, Some(peer_mac), nud::NOARP, upd::OVERRIDE, 0);
    assert!(arp.lookup(&d, &k4).is_some());
    assert!(nd.lookup(&d, &k6).is_some());

    dev_change_flags(&r, &net, &d, flags::IFF_UP).unwrap();
    assert!(arp.lookup(&d, &k4).is_none());
    assert!(nd.lookup(&d, &k6).is_none());

    dev_close(&r, &net, &d);
    net.unlist_device(&r, &d);
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Unregister);
}

/// Parse `(nlmsg_type, family)` from each raw netlink notification payload.
fn netconf_events(msgs: &[alloc::vec::Vec<u8>]) -> alloc::vec::Vec<(u16, u8)> {
    msgs.iter()
        .filter_map(|m| {
            let h = crate::net::netlink::attr::Hdr::parse(m)?;
            let family = *m.get(crate::net::netlink::attr::NLMSG_HDRLEN)?;
            Some((h.ty, family))
        })
        .collect()
}

/// Moving a device between network namespaces must emit BOTH IPv4 and IPv6
/// netconf notifications (`RTM_DELNETCONF` in old_net, `RTM_NEWNETCONF` in
/// target).
#[test]
fn netns_move_emits_ipv4_and_ipv6_netconf() {
    use crate::net::inet::netconf::{RTM_DELNETCONF, RTM_NEWNETCONF, RTNLGRP_IPV4_NETCONF};
    use crate::net::inet6::rtnetlink::RTNLGRP_IPV6_NETCONF;
    use crate::net::netlink::{NETLINK_ROUTE, NlSock};
    use crate::net::uapi::{AF_INET, AF_INET6};

    crate::net::core::netns::net_ns_init();
    let old_net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    let target = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    let grp_mask = (1u64 << (RTNLGRP_IPV4_NETCONF - 1)) | (1u64 << (RTNLGRP_IPV6_NETCONF - 1));
    let sk_old = NlSock::test_subscribe(old_net.clone(), NETLINK_ROUTE, grp_mask);
    let sk_tgt = NlSock::test_subscribe(target.clone(), NETLINK_ROUTE, grp_mask);

    let d = ether_dev("mv0", [0x02, 0x00, 0x00, 0x00, 0x03, 0x03]);
    let r = lock();
    old_net.passive().register_device(&r, Arc::clone(&d));
    let reg_evs = netconf_events(&sk_old.test_drain());
    assert!(reg_evs.contains(&(RTM_NEWNETCONF, AF_INET as u8)));
    assert!(reg_evs.contains(&(RTM_NEWNETCONF, AF_INET6 as u8)));
    assert!(sk_tgt.test_drain().is_empty());

    dev_change_net_namespace(&r, &d, target.passive(), None).unwrap();

    let old_evs = netconf_events(&sk_old.test_drain());
    assert!(old_evs.contains(&(RTM_DELNETCONF, AF_INET as u8)));
    assert!(old_evs.contains(&(RTM_DELNETCONF, AF_INET6 as u8)));

    let tgt_evs = netconf_events(&sk_tgt.test_drain());
    assert!(tgt_evs.contains(&(RTM_NEWNETCONF, AF_INET as u8)));
    assert!(tgt_evs.contains(&(RTM_NEWNETCONF, AF_INET6 as u8)));

    // Clean up test sockets and device.
    target.unlist_device(&r, &d);
    call_netdevice_notifiers(&r, &target, &d, NetdevEvent::Unregister);
    sk_old.test_close();
    sk_tgt.test_close();
}

/// Every `NetdevEvent` variant dispatches cleanly in the static subscriber
/// order without panicking.
#[test]
fn all_netdev_events_dispatch_in_order() {
    use crate::net::core::neigh::{key4, key6, nud, upd};
    use crate::net::inet::arp::arp_init_for_test;
    use crate::net::inet::ipv4::Ipv4Addr;
    use crate::net::inet6::devconf::ci as ci6;
    use crate::net::inet6::ifaddr::if_flags;
    use crate::net::inet6::ipv6::{IPV6_MIN_MTU, Ipv6Addr};
    use crate::net::inet6::ndisc::ndisc_init_for_test;

    crate::time::timer::init_cpu(0);
    crate::net::core::netns::net_ns_init();
    let arp = arp_init_for_test();
    let nd = ndisc_init_for_test();
    let net = NetNamespace::create(crate::ns::init_user_ns()).unwrap();
    let d = ether_dev("ev0", [0x02, 0x00, 0x00, 0x00, 0x04, 0x04]);

    let r = lock();
    d.set_net(net.passive(), 7);
    d.set_registered(&d);

    // 1. Register
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Register);
    assert!(d.in_dev().is_on());
    d.in6_dev().cnf.set(ci6::DAD_TRANSMITS, 0);

    // 2. Up
    d.open().unwrap();
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Up);
    assert_ne!(d.in6_dev().if_flags() & if_flags::READY, 0);

    // 3. ChangeMtu below IPV6_MIN_MTU, then back above it
    let orig_mtu = d.mtu();
    d.store_mtu(IPV6_MIN_MTU - 1);
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeMtu { old_mtu: orig_mtu });
    assert_eq!(d.in6_dev().if_flags() & if_flags::READY, 0);

    d.store_mtu(1500);
    call_netdevice_notifiers(
        &r,
        &net,
        &d,
        NetdevEvent::ChangeMtu {
            old_mtu: IPV6_MIN_MTU - 1,
        },
    );
    assert_eq!(d.in6_dev().cnf.get(ci6::MTU6), 1500);
    assert_ne!(d.in6_dev().if_flags() & if_flags::READY, 0);

    // 4. ChangeAddr flushes both ARP & ND
    let k4 = key4(Ipv4Addr::new(192, 0, 2, 20));
    let k6 = key6(Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 20]));
    let n4 = arp.create(&d, &k4, false).unwrap();
    arp.update(&n4, Some([2; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
    let n6 = nd.create(&d, &k6, false).unwrap();
    nd.update(&n6, Some([2; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeAddr);
    assert!(arp.lookup(&d, &k4).is_none());
    assert!(nd.lookup(&d, &k6).is_none());

    // 5. ChangeName
    d.set_name(&r, "ev1");
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeName);
    assert!(d.name_eq("ev1"));

    // 6. ChangeFlags (non-NOARP change leaves entries intact)
    let n4 = arp.create(&d, &k4, false).unwrap();
    arp.update(&n4, Some([3; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
    let n6 = nd.create(&d, &k6, false).unwrap();
    nd.update(&n6, Some([3; 6]), nud::REACHABLE, upd::OVERRIDE, 0);
    call_netdevice_notifiers(
        &r,
        &net,
        &d,
        NetdevEvent::ChangeFlags {
            old_flags: flags::IFF_UP,
            new_flags: flags::IFF_UP | flags::IFF_MULTICAST,
        },
    );
    assert!(arp.lookup(&d, &k4).is_some());
    assert!(nd.lookup(&d, &k6).is_some());

    // 7. ChangeCarrier (carrier ok -> entries kept)
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeCarrier);
    assert!(arp.lookup(&d, &k4).is_some());
    assert!(nd.lookup(&d, &k6).is_some());

    // 8. ChangeFeatures
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::ChangeFeatures);

    // 9. Down flushes both ARP & ND
    d.close();
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Down);
    assert!(arp.lookup(&d, &k4).is_none());
    assert!(nd.lookup(&d, &k6).is_none());

    // 10. Unregister turns IPv4 off and tears down IPv6
    call_netdevice_notifiers(&r, &net, &d, NetdevEvent::Unregister);
    assert!(!d.in_dev().is_on());
}
