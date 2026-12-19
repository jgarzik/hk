//! Which route a lookup takes

use super::*;
use crate::net::rtnl_ack::in_netns;
use crate::net::vdev::create_dummy_req;

const RTM_DELLINK: u16 = 17;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;

pub fn run_tests() {
    in_netns(b"FIB_TOS_ORDER", tos_order);
    in_netns(b"FIB_LINKDOWN", linkdown);
    in_netns(b"FIB_MPATH_DEVDEL", mpath_devdel);
}

/// The last byte of the gateway of the route to `dst` with `tos`; 0
/// without a gateway, an error as it is
fn gw_of(nl: &mut Nl, dst: [u8; 4], tos: u8) -> i64 {
    let mut h = rtmsg(32, 0, 0, 0, 0);
    h[3] = tos;
    let mut r = Req::new(RTM_GETROUTE, 0, &h);
    r.attr(RTA_DST, &dst);
    let seq = nl.send(&mut r);
    let buf = rxbuf();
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
                out = m.attr_ip(12, RTA_GATEWAY).map_or(0, |g| i64::from(g[3]));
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

/// With ignore_routes_with_linkdown a route whose device has no carrier
/// is passed over, and shown dead (Linux fib_lookup_good_nhc)
fn linkdown(name: &'static [u8]) -> bool {
    const RTNH_F_DEAD: i64 = 1;
    const RTNH_F_LINKDOWN: i64 = 16;
    const CONF: &[u8] = b"/proc/sys/net/ipv4/conf/ip0/ignore_routes_with_linkdown\0";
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
        msleep(10);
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

/// rtm_flags of the main table's route to `dst`/24
fn flags_of(nl: &mut Nl, dst: [u8; 4]) -> i64 {
    let mut out = -1;
    nl.dump(
        &mut Req::new(RTM_GETROUTE, 0, &rtmsg(0, 0, 0, 0, 0)),
        &mut |m| {
            if m.ty == RTM_NEWROUTE && m.body[1] == 24 && m.attr_ip(12, RTA_DST) == Some(dst) {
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
    for (h, oif) in hops.chunks_exact_mut(8).zip([w.host, d]) {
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
