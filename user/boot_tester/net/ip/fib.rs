//! Which route a lookup takes

use super::*;
use crate::net::rtnl_ack::in_netns;
use crate::net::vdev::create_dummy_req;

const RTM_DELLINK: u16 = 17;
const RTA_MULTIPATH: u16 = 9;

pub fn run_tests() {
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
