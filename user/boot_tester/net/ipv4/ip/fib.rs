//! Which route a lookup takes

use super::*;
use crate::helpers::sleep_ms;
use crate::net::device::vdev::create_dummy_req;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::routing::multipath::{
    NHA_GATEWAY, NHA_GROUP, NHA_ID, NHA_OIF, RTA_DPORT, RTA_NH_ID, RTA_SPORT, RTM_NEWNEXTHOP,
};
use crate::net::routing::neigh_nl;
use crate::net::sk;
use core::ffi::CStr;

const RTM_DELLINK: u16 = 17;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_IP_PROTO: u16 = 27;
const NLM_F_APPEND: u16 = 0x800;
const NUD_FAILED: u16 = 0x20;

pub fn run_tests() {
    in_netns(b"FIB_TOS_ORDER", tos_order);
    in_netns(b"FIB_GW_TABLE", gw_table);
    in_netns(b"FIB_DEAD_GW", dead_gw);
    in_netns(b"FIB_LINKDOWN", linkdown);
    in_netns(b"FIB_LINKDOWN_LOCAL", linkdown_local);
    in_netns(b"FIB_MPATH_DEVDEL", mpath_devdel);
    in_netns(b"FIB_MPATH_L3_HASH", l3_hash);
    in_netns(b"NH_GROUP_NEIGH", group_neigh);
    in_netns(b"INET_MTU_68", mtu_68);
}

/// The last byte of the gateway of the route to `dst` with `tos`; 0
/// without a gateway, an error as it is
fn gw_of(nl: &mut Nl, dst: [u8; 4], tos: u8) -> i64 {
    get_route(nl, dst, tos, &|m| {
        m.attr_ip(12, RTA_GATEWAY).map_or(0, |g| i64::from(g[3]))
    })
}

/// What `f` makes of the route to `dst` with `tos`, an error as it is
fn get_route(nl: &mut Nl, dst: [u8; 4], tos: u8, f: &dyn Fn(&Msg<'_>) -> i64) -> i64 {
    let mut h = rtmsg(32, 0, 0, 0, 0);
    h[3] = tos;
    let mut r = Req::new(RTM_GETROUTE, 0, &h);
    r.attr(RTA_DST, &dst);
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut out = -10000;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq != seq {
                return;
            }
            if m.ty == NLMSG_ERROR {
                out = i64::from(m.error());
            } else if m.ty == RTM_NEWROUTE {
                out = f(m);
            }
        });
    }
    out
}

/// Add a route with a TOS by way of `gw`, in `table`
fn add_route(w: &mut Wire, (dst, len): ([u8; 4], u8), tos: u8, gw: u8, table: u32) -> i64 {
    let mut h = rtmsg(len, 0, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    h[3] = tos;
    let mut r = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &h);
    if len != 0 {
        r.attr(RTA_DST, &dst);
    }
    let mut g = ME;
    if table != u32::from(RT_TABLE_MAIN) {
        g[1] = 77;
    }
    g[3] = gw;
    r.attr(RTA_GATEWAY, &g)
        .u32(RTA_OIF, w.host)
        .u32(RTA_TABLE, table);
    i64::from(w.nl.ack(&mut r))
}

/// Of routes to one prefix, the one with the packet's TOS comes before
/// the one without, however they were added (Linux fib_find_alias)
fn tos_order(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let main = u32::from(RT_TABLE_MAIN);
    let (p, q) = (([172, 31, 1, 0], 24), ([172, 31, 2, 0], 24));
    for (dst, tos, gw) in [(p, 0, 20), (p, 0x10, 21), (q, 0x10, 21), (q, 0, 20)] {
        t.eq(b"add", add_route(&mut w, dst, tos, gw, main), 0);
    }
    for d in [[172, 31, 1, 9], [172, 31, 2, 9]] {
        t.eq(b"TOS 0x10", gw_of(&mut w.nl, d, 0x10), 21);
        t.eq(b"TOS 0", gw_of(&mut w.nl, d, 0), 20);
        t.eq(b"TOS 8", gw_of(&mut w.nl, d, 8), 20);
    }
    !t.failed()
}

/// A gateway may be reachable by the route's own table alone (Linux
/// fib_check_nh_v4_gw)
fn gw_table(name: &'static [u8]) -> bool {
    const ENETUNREACH: i64 = -101;
    const TABLE: u32 = 100;
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let any = ([0; 4], 0);
    t.eq(
        b"not reachable",
        add_route(&mut w, any, 0, 1, TABLE),
        ENETUNREACH,
    );
    let h = rtmsg(24, 0, RTPROT_BOOT, RT_SCOPE_LINK, RTN_UNICAST);
    let mut r = Req::new(RTM_NEWROUTE, NLM_F_CREATE, &h);
    r.attr(RTA_DST, &[10, 77, 0, 0])
        .u32(RTA_OIF, w.host)
        .u32(RTA_TABLE, TABLE);
    t.eq(b"on link", i64::from(w.nl.ack(&mut r)), 0);
    t.eq(b"by its table", add_route(&mut w, any, 0, 1, TABLE), 0);
    !t.failed()
}

/// Of two default routes of one metric the second is used while the
/// first one's gateway does not answer (Linux fib_select_default)
fn dead_gw(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    for gw in [30, 31] {
        let g = [10, 66, 0, gw];
        let f = NLM_F_CREATE | NLM_F_APPEND;
        t.eq(
            b"add",
            i64::from(route(&mut w.nl, true, [0; 4], 0, g, w.host, f)),
            0,
        );
    }
    let far = [198, 51, 100, 1];
    t.eq(b"first", gw_of(&mut w.nl, far, 0), 30);
    let set = |w: &mut Wire, gw: u8, state: u16, ll| {
        let ip = [10, 66, 0, gw];
        let f = NLM_F_CREATE | 0x100;
        neigh_nl::add(&mut w.nl, w.host, f, (state, 0), ip, ll, 0)
    };
    t.eq(b"30 fails", set(&mut w, 30, NUD_FAILED, None), 0);
    t.eq(b"second", gw_of(&mut w.nl, far, 0), 31);
    t.eq(b"30 back", set(&mut w, 30, 0x80, Some(PEER_MAC)), 0);
    t.eq(b"first again", gw_of(&mut w.nl, far, 0), 30);
    !t.failed()
}

/// With ignore_routes_with_linkdown a route whose device has no carrier
/// is passed over, and shown dead (Linux fib_lookup_good_nhc)
fn linkdown(name: &'static [u8]) -> bool {
    const RTNH_F_DEAD: i64 = 1;
    const RTNH_F_LINKDOWN: i64 = 16;
    const CONF: &CStr = c"/proc/sys/net/ipv4/conf/ip0/ignore_routes_with_linkdown";
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    let net = [172, 31, 3, 0];
    let g = [10, 66, 0, 40];
    let r = route(&mut w.nl, true, net, 24, g, w.host, NLM_F_CREATE);
    t.eq(b"specific", i64::from(r), 0);
    t.eq(b"dummy", create_dummy_req(&mut w.nl, b"ipd\0"), 0);
    let d = index(&mut w.nl, b"ipd\0");
    set_flags(&mut w.nl, d, IFF_UP, IFF_UP);
    let r = route(
        &mut w.nl,
        true,
        [172, 31, 0, 0],
        16,
        [0; 4],
        d,
        NLM_F_CREATE,
    );
    t.eq(b"general", i64::from(r), 0);
    t.eq(b"carrier off", set_flags(&mut w.nl, w.wire, 0, IFF_UP), 0);
    // Put into effect within a second
    let mut f = 0;
    for _ in 0..200 {
        f = flags_of(&mut w.nl, net);
        if f & RTNH_F_LINKDOWN != 0 {
            break;
        }
        sleep_ms(10);
    }
    t.eq(b"linkdown", f & 0xff, RTNH_F_LINKDOWN);
    let to = [172, 31, 3, 9];
    t.eq(b"still used", gw_of(&mut w.nl, to, 0), 40);
    t.ok(
        b"sysctl",
        crate::proc::sysctl::write_file(CONF, b"1\n") > 0,
        0,
    );
    t.eq(b"passed over", gw_of(&mut w.nl, to, 0), 0);
    t.eq(
        b"dead",
        flags_of(&mut w.nl, net) & 0xff,
        RTNH_F_LINKDOWN | RTNH_F_DEAD,
    );
    !t.failed()
}

/// Without a carrier and with ignore_routes_with_linkdown a device's own
/// addresses stay local, those added meanwhile too: a host-scope
/// nexthop never has RTNH_F_LINKDOWN (Linux fib_create_info,
/// fib_sync_down_dev). Its other routes, broadcast ones as well, have
/// it, also when added then (fib_check_nh).
fn linkdown_local(name: &'static [u8]) -> bool {
    const DOWN: i64 = 16 | 1;
    const CONF: &CStr = c"/proc/sys/net/ipv4/conf/ip0/ignore_routes_with_linkdown";
    const ADDED: [u8; 4] = [10, 67, 0, 1];
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    t.eq(b"dummy", create_dummy_req(&mut w.nl, b"ipd\0"), 0);
    let d = index(&mut w.nl, b"ipd\0");
    set_flags(&mut w.nl, d, IFF_UP, IFF_UP);
    let r = route(&mut w.nl, true, [0; 4], 0, [0; 4], d, NLM_F_CREATE);
    t.eq(b"default", i64::from(r), 0);
    let on = crate::proc::sysctl::write_file(CONF, b"1\n") > 0;
    t.ok(b"sysctl", on, 0);
    t.eq(b"carrier off", set_flags(&mut w.nl, w.wire, 0, IFF_UP), 0);
    // Put into effect within a second
    for _ in 0..200 {
        if flags_of(&mut w.nl, [10, 66, 0, 0]) & 0xff == DOWN {
            break;
        }
        sleep_ms(10);
    }
    let r = addr(&mut w.nl, true, w.host, ADDED, 24, NLM_F_CREATE);
    t.eq(b"add address", i64::from(r), 0);
    for (i, a) in [ME, ADDED].into_iter().enumerate() {
        let (mut net, mut bcast, mut peer) = (a, a, a);
        (net[3], bcast[3], peer[3]) = (0, 255, 9);
        let rtype = |m: &Msg<'_>| i64::from(m.body[7]);
        let r = get_route(&mut w.nl, a, 0, &rtype);
        t.eq(b"own address is local", r, i64::from(RTN_LOCAL));
        let fd = sk::udp();
        t.eq(b"bind", sk::bind(fd, a, 6610 + i as u16), 0);
        sys_close(fd as u64);
        let oif = |m: &Msg<'_>| m.attr(12, RTA_OIF).map_or(0, |o| i64::from(o[0]));
        let r = get_route(&mut w.nl, peer, 0, &oif);
        t.eq(b"others by the default route", r, i64::from(d as u8));
        t.eq(b"net", flags_of(&mut w.nl, net) & 0xff, DOWN);
        t.eq(b"local", flags_len(&mut w.nl, a, 32) & 0xff, 0);
        t.eq(b"broadcast", flags_len(&mut w.nl, bcast, 32) & 0xff, DOWN);
    }
    !t.failed()
}

/// rtm_flags of the route to `dst`/24
fn flags_of(nl: &mut Nl, dst: [u8; 4]) -> i64 {
    flags_len(nl, dst, 24)
}

/// rtm_flags of the route to `dst`/`len`, in any table; -1 without one
fn flags_len(nl: &mut Nl, dst: [u8; 4], len: u8) -> i64 {
    let mut out = -1;
    nl.dump(
        &mut Req::new(RTM_GETROUTE, 0, &rtmsg(0, 0, 0, 0, 0)),
        &mut |m| {
            if m.ty == RTM_NEWROUTE && m.body[1] == len && m.attr_ip(12, RTA_DST) == Some(dst) {
                out = i64::from(m.u32_at(8));
            }
        },
    );
    out
}

/// A multipath route goes with the first of its devices that is deleted
/// (Linux fib_sync_down_dev); the deletion does not wait for it
fn mpath_devdel(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    t.eq(b"dummy", create_dummy_req(&mut w.nl, b"ipd\0"), 0);
    let d = index(&mut w.nl, b"ipd\0");
    set_flags(&mut w.nl, d, IFF_UP, IFF_UP);
    let net = [172, 31, 4, 0];
    let mut hops = [0u8; 16];
    for (h, oif) in hops.as_chunks_mut::<8>().0.iter_mut().zip([w.host, d]) {
        h[..2].copy_from_slice(&8u16.to_ne_bytes());
        h[4..8].copy_from_slice(&oif.to_ne_bytes());
    }
    let h = rtmsg(24, RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_LINK, RTN_UNICAST);
    let mut r = Req::new(RTM_NEWROUTE, NLM_F_CREATE, &h);
    r.attr(RTA_DST, &net).attr(RTA_MULTIPATH, &hops);
    t.eq(b"add", i64::from(w.nl.ack(&mut r)), 0);
    t.eq(b"there", gw_of(&mut w.nl, [172, 31, 4, 9], 0), 0);
    let mut r = Req::new(RTM_DELLINK, 0, &ifinfo(d, 0, 0));
    t.eq(b"delete", i64::from(w.nl.ack(&mut r)), 0);
    t.eq(b"gone", flags_of(&mut w.nl, net), -1);
    !t.failed()
}

/// The gateway (last byte) to 198.51.100.`i`, with ports
fn path(nl: &mut Nl, i: u8, ports: Option<(u16, u16)>) -> i64 {
    let mut r = Req::new(RTM_GETROUTE, 0, &rtmsg(32, 0, 0, 0, 0));
    r.attr(RTA_DST, &[198, 51, 100, i]);
    if let Some((s, d)) = ports {
        r.attr(RTA_IP_PROTO, &[IPPROTO_UDP])
            .attr(RTA_SPORT, &s.to_be_bytes())
            .attr(RTA_DPORT, &d.to_be_bytes());
    }
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = usize::try_from(nl.recv(buf, 0)).unwrap_or(0);
    let mut out = -10000;
    each_msg(&buf[..n], &mut |m| {
        if m.seq == seq && m.ty == NLMSG_ERROR {
            out = i64::from(m.error());
        } else if m.seq == seq && m.ty == RTM_NEWROUTE {
            out = m.attr_ip(12, RTA_GATEWAY).map_or(0, |g| i64::from(g[3]));
        }
    });
    out
}

/// Nexthop objects 1..=3 by way of 10.66.0.21..=23, all in group 10, and
/// a route to 198.51.100.0/24 by it
fn group(t: &mut T, w: &mut Wire) {
    let nh = [2u8, 0, RTPROT_BOOT, 0, 0, 0, 0, 0];
    for i in 1..=3u8 {
        let mut r = Req::new(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_EXCL, &nh);
        r.u32(NHA_ID, u32::from(i))
            .u32(NHA_OIF, w.host)
            .attr(NHA_GATEWAY, &[10, 66, 0, 20 + i]);
        t.eq(b"nexthop", i64::from(w.nl.ack(&mut r)), 0);
    }
    let mut g = [0u8; 24];
    for i in 0..3 {
        g[i * 8] = i as u8 + 1;
    }
    let any = [0u8; 8];
    let mut r = Req::new(RTM_NEWNEXTHOP, NLM_F_CREATE | NLM_F_EXCL, &any);
    r.u32(NHA_ID, 10).attr(NHA_GROUP, &g);
    t.eq(b"group", i64::from(w.nl.ack(&mut r)), 0);
    let h = rtmsg(24, 0, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST);
    let mut r = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &h);
    r.attr(RTA_DST, &[198, 51, 100, 0]).u32(RTA_NH_ID, 10);
    t.eq(b"route", i64::from(w.nl.ack(&mut r)), 0);
}

/// One path for all that two hosts send each other: ports do not count
/// (Linux fib_multipath_hash_policy 0)
fn l3_hash(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    group(&mut t, &mut w);
    let mut used = [false; 3];
    for i in 1..=24 {
        let one = path(&mut w.nl, i, None);
        t.ok(b"a member", (21..=23).contains(&one), one);
        if let Some(u) = used.get_mut((one - 21) as usize) {
            *u = true;
        }
        for p in 0..8 {
            let r = path(&mut w.nl, i, Some((1000 + p * 77, 2000 + p)));
            t.eq(b"same path", r, one);
        }
    }
    t.ok(b"all used", used == [true; 3], 0);
    !t.failed()
}

/// A group passes a member over whose gateway does not answer: its
/// flows go to the next good one, past the last to the first, and
/// nobody else's move; with none good all use the first (Linux
/// nexthop_select_path_hthr)
fn group_neigh(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut w) = Wire::new(&mut t) else {
        return false;
    };
    group(&mut t, &mut w);
    let all: [i64; 32] = core::array::from_fn(|i| path(&mut w.nl, i as u8, None));
    let set = |w: &mut Wire, gw: u8, up: bool| {
        let (st, ll) = if up {
            (0x80, Some(PEER_MAC))
        } else {
            (NUD_FAILED, None)
        };
        let f = NLM_F_CREATE | 0x100; // NLM_F_REPLACE
        neigh_nl::add(&mut w.nl, w.host, f, (st, 0), [10, 66, 0, gw], ll, 0)
    };
    // (failed gateways, where the flows of each go)
    for (bad, to) in [
        ([false, true, false], [21, 23, 23]),
        ([false, false, true], [21, 22, 21]),
        ([true, false, false], [22, 22, 23]),
        ([true, false, true], [22, 22, 22]),
        ([true, true, true], [21, 21, 21]),
        ([false; 3], [21, 22, 23]),
    ] {
        for (gw, b) in (21..).zip(bad) {
            t.eq(b"neighbour", set(&mut w, gw, !b), 0);
        }
        for (i, was) in all.iter().enumerate() {
            let want = to.get((was - 21) as usize).copied().unwrap_or(-1);
            t.eq(b"goes to", path(&mut w.nl, i as u8, None), want);
        }
    }
    !t.failed()
}

/// IPv4 leaves a device whose MTU goes below 68, with its addresses,
/// routes and settings, and starts anew when it is large enough again
/// (Linux inetdev_event NETDEV_CHANGEMTU)
fn mtu_68(name: &'static [u8]) -> bool {
    const ENOBUFS: i64 = -105;
    const CONF: &CStr = c"/proc/sys/net/ipv4/conf/ipd/arp_ignore";
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    // Its MTU may be anything (Linux dummy_setup: min_mtu 0)
    t.eq(b"dummy", create_dummy_req(&mut nl, b"ipd\0"), 0);
    let dev = index(&mut nl, b"ipd\0");
    t.eq(b"up", set_flags(&mut nl, dev, IFF_UP, IFF_UP), 0);
    let set = |t: &mut T, nl: &mut Nl, mtu: u32| {
        let mut m = Req::new(RTM_NEWLINK, 0, &ifinfo(dev, 0, 0));
        m.u32(IFLA_MTU, mtu);
        t.eq(b"mtu", i64::from(nl.ack(&mut m)), 0);
    };
    let here = |nl: &mut Nl| i64::from(addr(nl, true, dev, ME, 24, NLM_F_CREATE));
    t.eq(b"address", here(&mut nl), 0);
    let write = |v: &[u8]| crate::proc::sysctl::write_file(CONF, v);
    t.eq(b"setting", write(b"1\n"), 2);
    set(&mut t, &mut nl, 68);
    t.eq(b"68: kept", get_route(&mut nl, PEER, 0, &|_| 1), 1);
    set(&mut t, &mut nl, 67);
    t.ok(b"67: no route", get_route(&mut nl, PEER, 0, &|_| 1) < 0, 0);
    t.ok(b"67: no settings", write(b"1\n") < 0, 0);
    t.eq(b"67: no address", here(&mut nl), ENOBUFS);
    let fd = sk::udp();
    t.ok(b"67: not ours", sk::bind(fd, ME, 6606) < 0, 0);
    set(&mut t, &mut nl, 1500);
    t.ok(
        b"1500: no address yet",
        get_route(&mut nl, PEER, 0, &|_| 1) < 0,
        0,
    );
    let mut b = [0u8; 8];
    let n = crate::proc::sysctl::read_file(CONF, &mut b);
    t.ok(b"1500: default settings", n == 2 && b[0] == b'0', n);
    t.eq(b"1500: an address", here(&mut nl), 0);
    t.eq(b"1500: a route", get_route(&mut nl, PEER, 0, &|_| 1), 1);
    sk::close(fd);
    !t.failed()
}
