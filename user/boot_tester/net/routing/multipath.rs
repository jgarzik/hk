//! Differential tests for IPv4 multipath routes (`RTA_MULTIPATH`) and
//! nexthop objects (`RTM_NEWNEXTHOP` / `RTM_DELNEXTHOP` / `RTM_GETNEXTHOP`,
//! `RTA_NH_ID`):
//!
//! - `RTNL_MULTIPATH`:
//!   - Create 2-path weighted `RTA_MULTIPATH` route, dump & verify `rtnexthop`
//!     entries (oif, gateway, weights)
//!   - Verify ECMP lookup spreads across both hops
//!   - Bring one device down -> traffic fails over 100% to remaining hop
//!   - Bring second device down -> route dead (`-ENETUNREACH`)
//!   - Reject malformed `RTA_MULTIPATH` and `RTA_MULTIPATH` + `RTA_OIF` (`-EINVAL`)
//! - `RTNL_NEXTHOP`:
//!   - Create single, blackhole, auto-id, and multipath group nexthops
//!   - `RTM_GETNEXTHOP` single + `NLM_F_DUMP` (`NHA_GROUPS`, `NHA_OIF` filters)
//!   - Routes referencing group & blackhole nexthops via `RTA_NH_ID`
//!   - Atomic `NLM_F_REPLACE` on member nexthop reflected immediately in routes
//!   - `RTM_DELNEXTHOP` cascades to shrink group, and device-down cascades to
//!     flush member nexthop, empty group, and referencing routes

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use hk_syscall::{IP_MTU, IP_TOS};

const RTM_SETLINK: u16 = 19;
pub const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;

const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;
const IFF_UP: u32 = 1 << 0;

const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
pub const RTA_NH_ID: u16 = 30;
pub const RTA_SPORT: u16 = 28;
pub const RTA_DPORT: u16 = 29;

pub const NHA_ID: u16 = 1;
pub const NHA_GROUP: u16 = 2;
const NHA_GROUP_TYPE: u16 = 3;
const NHA_BLACKHOLE: u16 = 4;
pub const NHA_OIF: u16 = 5;
pub const NHA_GATEWAY: u16 = 6;
const NHA_GROUPS: u16 = 9;

const NLM_F_REPLACE: u16 = 0x100;

const AF_UNSPEC: u8 = 0;
const RTN_UNREACHABLE: u8 = 7;

const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const ENETDOWN: i64 = -100;
const ENETUNREACH: i64 = -101;

fn create_dummy(nl: &mut Nl, name_nul: &[u8]) -> Option<u32> {
    let mut li = [0u8; 32];
    let nla_len = 4 + 6;
    li[0..2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
    li[2..4].copy_from_slice(&IFLA_INFO_KIND.to_ne_bytes());
    li[4..10].copy_from_slice(b"dummy\0");
    let li_len = (nla_len + 3) & !3;

    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, name_nul)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    if nl.ack(&mut r) != 0 {
        return None;
    }

    let mut g = Req::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
    g.attr(IFLA_IFNAME, name_nul);
    let seq = nl.send(&mut g);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut idx = 0u32;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq == seq && m.ty == RTM_NEWLINK && m.body.len() >= 16 {
                idx = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
            }
        });
    }
    if idx == 0 { None } else { Some(idx) }
}

fn set_link_up(nl: &mut Nl, idx: u32, up: bool) -> i64 {
    let flags = if up { IFF_UP } else { 0 };
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(idx, flags, IFF_UP));
    i64::from(nl.ack(&mut r))
}

fn getroute_flow(
    nl: &mut Nl,
    dst: [u8; 4],
    sport: u16,
    dport: u16,
) -> Result<(u32, Option<[u8; 4]>), i32> {
    let mut rt = [0u8; 12];
    rt[0] = AF_INET;
    rt[1] = 32;
    let mut r = Req::new(RTM_GETROUTE, 0, &rt);
    r.attr(RTA_DST, &dst)
        .attr(RTA_SPORT, &sport.to_be_bytes())
        .attr(RTA_DPORT, &dport.to_be_bytes());
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut err = -22;
    let mut out = None;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq != seq {
                return;
            }
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                err = i32::from_ne_bytes([m.body[0], m.body[1], m.body[2], m.body[3]]);
            } else if m.ty == RTM_NEWROUTE && m.body.len() >= 12 {
                let oif = m.attr_u32(12, RTA_OIF).unwrap_or(0);
                let gw = m.attr_ip(12, RTA_GATEWAY);
                out = Some((oif, gw));
            }
        });
    }
    out.ok_or(err)
}

fn encode_rtnh_gw(buf: &mut [u8], pos: usize, oif: u32, gw: [u8; 4], hops: u8) -> usize {
    // 8-byte rtnexthop + 8-byte RTA_GATEWAY attr = 16 bytes
    let len: u16 = 16;
    buf[pos..pos + 2].copy_from_slice(&len.to_ne_bytes());
    buf[pos + 2] = 0; // rtnh_flags
    buf[pos + 3] = hops; // rtnh_hops (weight = hops + 1)
    buf[pos + 4..pos + 8].copy_from_slice(&(oif as i32).to_ne_bytes());
    buf[pos + 8..pos + 10].copy_from_slice(&8u16.to_ne_bytes());
    buf[pos + 10..pos + 12].copy_from_slice(&RTA_GATEWAY.to_ne_bytes());
    buf[pos + 12..pos + 16].copy_from_slice(&gw);
    pos + 16
}

fn nhmsg(family: u8, proto: u8, flags: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = family;
    b[2] = proto;
    b[4..8].copy_from_slice(&flags.to_ne_bytes());
    b
}

fn test_multipath(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let Some(mp0) = create_dummy(&mut nl, b"mp0\0") else {
        t.ok(b"mp0", false, 0);
        return false;
    };
    let Some(mp1) = create_dummy(&mut nl, b"mp1\0") else {
        t.ok(b"mp1", false, 0);
        return false;
    };
    t.eq(b"mp0 up", set_link_up(&mut nl, mp0, true), 0);
    t.eq(b"mp1 up", set_link_up(&mut nl, mp1, true), 0);
    t.eq(
        b"mp0 addr",
        i64::from(addr(&mut nl, true, mp0, [10, 220, 0, 1], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"mp1 addr",
        i64::from(addr(&mut nl, true, mp1, [10, 221, 0, 1], 24, NLM_F_CREATE)),
        0,
    );

    // Build 2-hop RTA_MULTIPATH payload: mp0 (weight 1) + mp1 (weight 2).
    let mut mp = [0u8; 32];
    let n = encode_rtnh_gw(&mut mp, 0, mp0, [10, 220, 0, 254], 0);
    let n = encode_rtnh_gw(&mut mp, n, mp1, [10, 221, 0, 254], 1);

    // Error: malformed RTA_MULTIPATH (too short) -> EINVAL.
    let mut rt = [0u8; 12];
    rt[0] = AF_INET;
    rt[1] = 24;
    rt[4] = 254;
    rt[5] = RTPROT_BOOT;
    rt[6] = RT_SCOPE_UNIVERSE;
    rt[7] = RTN_UNICAST;
    let mut bad = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    bad.attr(RTA_DST, &[198, 51, 100, 0])
        .attr(RTA_MULTIPATH, &[4, 0, 0, 0, 0, 0, 0, 0]);
    t.eq(b"bad rtnh_len", i64::from(nl.ack(&mut bad)), EINVAL);

    // Error: RTA_MULTIPATH on an error route type (RTN_UNREACHABLE) -> EINVAL.
    let mut bad_rt = rt;
    bad_rt[7] = RTN_UNREACHABLE;
    let mut bad2 = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &bad_rt);
    bad2.attr(RTA_DST, &[198, 51, 100, 0])
        .attr(RTA_MULTIPATH, &mp[..n]);
    t.eq(b"mp+unreach einval", i64::from(nl.ack(&mut bad2)), EINVAL);

    // Install valid multipath route.
    let mut add = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    add.attr(RTA_DST, &[198, 51, 100, 0])
        .attr(RTA_MULTIPATH, &mp[..n]);
    t.eq(b"add mp route", i64::from(nl.ack(&mut add)), 0);

    // Dump and verify RTA_MULTIPATH contains both hops with exact weights.
    let mut d = Req::new(
        RTM_GETROUTE,
        NLM_F_DUMP,
        &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let mut found_hops = 0u32;
    let mut saw_w0 = false;
    let mut saw_w1 = false;
    nl.dump(&mut d, &mut |m| {
        if m.ty != RTM_NEWROUTE || m.body.len() < 12 {
            return;
        }
        if m.attr_ip(12, RTA_DST) != Some([198, 51, 100, 0]) {
            return;
        }
        if let Some(mut raw) = m.attr(12, RTA_MULTIPATH) {
            while raw.len() >= 8 {
                let rlen = u16::from_ne_bytes([raw[0], raw[1]]) as usize;
                if rlen < 8 || rlen > raw.len() {
                    break;
                }
                let hops = raw[3];
                let oif = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
                found_hops += 1;
                if oif == mp0 && hops == 0 {
                    saw_w0 = true;
                }
                if oif == mp1 && hops == 1 {
                    saw_w1 = true;
                }
                let step = (rlen + 3) & !3;
                if step >= raw.len() {
                    break;
                }
                raw = &raw[step..];
            }
        }
    });
    t.eq(b"dump hop count", i64::from(found_hops), 2);
    t.ok(b"dump mp0 w1", saw_w0, 0);
    t.ok(b"dump mp1 w2", saw_w1, 0);

    // ECMP distribution across flows.
    let mut hits0 = 0u32;
    let mut hits1 = 0u32;
    for i in 1u8..=40 {
        match getroute_flow(
            &mut nl,
            [198, 51, 100, i],
            1000 + u16::from(i),
            80 + u16::from(i),
        ) {
            Ok((oif, gw)) if oif == mp0 && gw == Some([10, 220, 0, 254]) => hits0 += 1,
            Ok((oif, gw)) if oif == mp1 && gw == Some([10, 221, 0, 254]) => hits1 += 1,
            Ok((oif, _)) => {
                t.ok(b"unexpected oif", false, i64::from(oif));
            }
            Err(e) => {
                t.ok(b"ecmp getroute", false, i64::from(e));
            }
        }
    }
    t.ok(b"ecmp uses mp0", hits0 > 0, i64::from(hits0));
    t.ok(b"ecmp uses mp1", hits1 > 0, i64::from(hits1));

    // Deleting mp0's last address while mp0 stays UP marks mp0's hop dead;
    // re-adding the address while mp0 stays UP recovers the hop (Linux fib_sync_up).
    t.eq(
        b"del mp0 addr",
        i64::from(addr(&mut nl, false, mp0, [10, 220, 0, 1], 24, 0)),
        0,
    );
    for i in 1u8..=8 {
        match getroute_flow(&mut nl, [198, 51, 100, i], 1500 + u16::from(i), 80) {
            Ok((oif, _)) => {
                t.eq(b"addr-del failover", i64::from(oif), i64::from(mp1));
            }
            Err(e) => {
                t.ok(b"addr-del lookup", false, i64::from(e));
            }
        }
    }
    t.eq(
        b"re-add mp0 addr",
        i64::from(addr(&mut nl, true, mp0, [10, 220, 0, 1], 24, NLM_F_CREATE)),
        0,
    );
    let mut rec_hits0 = 0u32;
    for i in 1u8..=40 {
        if let Ok((oif, _)) = getroute_flow(
            &mut nl,
            [198, 51, 100, i],
            1600 + u16::from(i),
            80 + u16::from(i),
        ) && oif == mp0
        {
            rec_hits0 += 1;
        }
    }
    t.ok(
        b"addr-readd recovers mp0",
        rec_hits0 > 0,
        i64::from(rec_hits0),
    );

    // Take mp0 down -> 100% failover to mp1.
    t.eq(b"mp0 down", set_link_up(&mut nl, mp0, false), 0);
    for i in 1u8..=12 {
        match getroute_flow(&mut nl, [198, 51, 100, i], 2000 + u16::from(i), 443) {
            Ok((oif, gw)) => {
                t.eq(b"failover oif", i64::from(oif), i64::from(mp1));
                t.ok(b"failover gw", gw == Some([10, 221, 0, 254]), 0);
            }
            Err(e) => {
                t.ok(b"failover lookup", false, i64::from(e));
            }
        }
    }

    // Take mp1 down too -> route gone (ENETUNREACH).
    t.eq(b"mp1 down", set_link_up(&mut nl, mp1, false), 0);
    t.eq(
        b"all down unreach",
        i64::from(
            getroute_flow(&mut nl, [198, 51, 100, 1], 1234, 80)
                .err()
                .unwrap_or(0),
        ),
        ENETUNREACH,
    );

    !t.failed()
}

/// Family, RTA_OIF, gateway, whether a blackhole, and members of a group
type NextHop = (u8, Option<u32>, Option<[u8; 4]>, bool, usize);

fn get_nexthop_req(nl: &mut Nl, id: u32) -> Result<NextHop, i32> {
    let mut r = Req::new(RTM_GETNEXTHOP, 0, &nhmsg(AF_UNSPEC, 0, 0));
    r.u32(NHA_ID, id);
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut err = -22;
    let mut out = None;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq != seq {
                return;
            }
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                err = i32::from_ne_bytes([m.body[0], m.body[1], m.body[2], m.body[3]]);
            } else if m.ty == RTM_NEWNEXTHOP && m.body.len() >= 8 {
                let fam = m.body[0];
                let oif = m.attr_u32(8, NHA_OIF);
                let gw = m.attr_ip(8, NHA_GATEWAY);
                let bh = m.attr(8, NHA_BLACKHOLE).is_some();
                let grp_n = m.attr(8, NHA_GROUP).map_or(0, |b| b.len() / 8);
                out = Some((fam, oif, gw, bh, grp_n));
            }
        });
    }
    out.ok_or(err)
}

fn test_nexthop(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let Some(nh0) = create_dummy(&mut nl, b"nh0\0") else {
        t.ok(b"nh0", false, 0);
        return false;
    };
    let Some(nh1) = create_dummy(&mut nl, b"nh1\0") else {
        t.ok(b"nh1", false, 0);
        return false;
    };
    t.eq(b"nh0 up", set_link_up(&mut nl, nh0, true), 0);
    t.eq(b"nh1 up", set_link_up(&mut nl, nh1, true), 0);
    t.eq(
        b"nh0 addr",
        i64::from(addr(&mut nl, true, nh0, [10, 222, 0, 1], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"nh1 addr",
        i64::from(addr(&mut nl, true, nh1, [10, 223, 0, 1], 24, NLM_F_CREATE)),
        0,
    );

    // Get nonexistent / invalid id.
    t.eq(
        b"get missing",
        i64::from(get_nexthop_req(&mut nl, 9999).err().unwrap_or(0)),
        ENOENT,
    );
    t.eq(
        b"get zero",
        i64::from(get_nexthop_req(&mut nl, 0).err().unwrap_or(0)),
        EINVAL,
    );

    // Create single nexthop id=10 (nh0, gw 10.222.0.254).
    let mut r10 = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_CREATE | NLM_F_EXCL,
        &nhmsg(AF_INET, RTPROT_BOOT, 0),
    );
    r10.u32(NHA_ID, 10)
        .u32(NHA_OIF, nh0)
        .attr(NHA_GATEWAY, &[10, 222, 0, 254]);
    t.eq(b"add nh 10", i64::from(nl.ack(&mut r10)), 0);

    // Create single nexthop id=20 (nh1, gw 10.223.0.254).
    let mut r20 = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_CREATE | NLM_F_EXCL,
        &nhmsg(AF_INET, RTPROT_BOOT, 0),
    );
    r20.u32(NHA_ID, 20)
        .u32(NHA_OIF, nh1)
        .attr(NHA_GATEWAY, &[10, 223, 0, 254]);
    t.eq(b"add nh 20", i64::from(nl.ack(&mut r20)), 0);

    // Blackhole nexthop requires loopback (ifindex 1) to be UP (ENETDOWN while down).
    let mut r30_down = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_CREATE | NLM_F_EXCL,
        &nhmsg(AF_INET, RTPROT_BOOT, 0),
    );
    r30_down.u32(NHA_ID, 30).attr(NHA_BLACKHOLE, &[]);
    t.eq(b"bh lo down", i64::from(nl.ack(&mut r30_down)), ENETDOWN);

    t.eq(b"lo up", set_link_up(&mut nl, 1, true), 0);

    // Create blackhole nexthop id=30 with lo up.
    let mut r30 = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_CREATE | NLM_F_EXCL,
        &nhmsg(AF_INET, RTPROT_BOOT, 0),
    );
    r30.u32(NHA_ID, 30).attr(NHA_BLACKHOLE, &[]);
    t.eq(b"add nh 30 bh", i64::from(nl.ack(&mut r30)), 0);

    // Create auto-id nexthop (no NHA_ID).
    let mut rauto = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_CREATE,
        &nhmsg(AF_INET, RTPROT_BOOT, 0),
    );
    rauto.u32(NHA_OIF, nh0);
    t.eq(b"add nh auto", i64::from(nl.ack(&mut rauto)), 0);

    // Verify single GETs.
    match get_nexthop_req(&mut nl, 10) {
        Ok((fam, oif, gw, bh, grp_n)) => {
            t.eq(b"nh10 fam", i64::from(fam), i64::from(AF_INET));
            t.eq(b"nh10 oif", oif.map_or(0, i64::from), i64::from(nh0));
            t.ok(b"nh10 gw", gw == Some([10, 222, 0, 254]), 0);
            t.ok(b"nh10 !bh", !bh, 0);
            t.eq(b"nh10 !grp", grp_n as i64, 0);
        }
        Err(e) => {
            t.ok(b"get nh 10", false, i64::from(e));
        }
    }
    match get_nexthop_req(&mut nl, 30) {
        Ok((fam, oif, gw, bh, _)) => {
            t.eq(b"nh30 fam", i64::from(fam), i64::from(AF_INET));
            t.ok(b"nh30 no oif", oif.is_none(), 0);
            t.ok(b"nh30 no gw", gw.is_none(), 0);
            t.ok(b"nh30 bh", bh, 0);
        }
        Err(e) => {
            t.ok(b"get nh 30", false, i64::from(e));
        }
    }

    // Create multipath group id=100: [(10, w=1), (20, w=3)].
    let mut grp_bytes = [0u8; 16];
    grp_bytes[0..4].copy_from_slice(&10u32.to_ne_bytes());
    grp_bytes[4] = 0; // weight - 1 = 0 => weight 1
    grp_bytes[8..12].copy_from_slice(&20u32.to_ne_bytes());
    grp_bytes[12] = 2; // weight - 1 = 2 => weight 3
    let mut r100 = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_CREATE | NLM_F_EXCL,
        &nhmsg(AF_UNSPEC, RTPROT_BOOT, 0),
    );
    r100.u32(NHA_ID, 100)
        .attr(NHA_GROUP_TYPE, &0u16.to_ne_bytes())
        .attr(NHA_GROUP, &grp_bytes);
    t.eq(b"add grp 100", i64::from(nl.ack(&mut r100)), 0);

    match get_nexthop_req(&mut nl, 100) {
        Ok((fam, _, _, _, grp_n)) => {
            t.eq(b"grp100 fam", i64::from(fam), i64::from(AF_UNSPEC));
            t.eq(b"grp100 count", grp_n as i64, 2);
        }
        Err(e) => {
            t.ok(b"get grp 100", false, i64::from(e));
        }
    }

    // Dump with NHA_GROUPS filter -> only group 100.
    let mut dg = Req::new(RTM_GETNEXTHOP, NLM_F_DUMP, &nhmsg(AF_UNSPEC, 0, 0));
    dg.attr(NHA_GROUPS, &[]);
    let mut gcount = 0u32;
    let mut saw_100 = false;
    nl.dump(&mut dg, &mut |m| {
        if m.ty == RTM_NEWNEXTHOP && m.body.len() >= 8 {
            gcount += 1;
            if m.attr_u32(8, NHA_ID) == Some(100) {
                saw_100 = true;
            }
        }
    });
    t.eq(b"dump groups count", i64::from(gcount), 1);
    t.ok(b"dump groups saw 100", saw_100, 0);

    // Dump all nexthops -> >= 5 (auto, 10, 20, 30, 100).
    let mut da = Req::new(RTM_GETNEXTHOP, NLM_F_DUMP, &nhmsg(AF_UNSPEC, 0, 0));
    let mut acount = 0u32;
    nl.dump(&mut da, &mut |m| {
        if m.ty == RTM_NEWNEXTHOP && m.body.len() >= 8 {
            acount += 1;
        }
    });
    t.eq(b"dump all count", i64::from(acount), 5);

    // Add route referencing group 100 via RTA_NH_ID.
    let mut rt = [0u8; 12];
    rt[0] = AF_INET;
    rt[1] = 24;
    rt[4] = 254;
    rt[5] = RTPROT_BOOT;
    rt[6] = RT_SCOPE_UNIVERSE;
    rt[7] = RTN_UNICAST;

    // Reject unknown nh_id and nh_id + oif.
    let mut bad_nh = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    bad_nh.attr(RTA_DST, &[203, 0, 113, 0]).u32(RTA_NH_ID, 7777);
    t.eq(b"bad nh_id", i64::from(nl.ack(&mut bad_nh)), EINVAL);

    let mut bad_combo = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    bad_combo
        .attr(RTA_DST, &[203, 0, 113, 0])
        .u32(RTA_NH_ID, 100)
        .u32(RTA_OIF, nh0);
    t.eq(
        b"nh_id+oif einval",
        i64::from(nl.ack(&mut bad_combo)),
        EINVAL,
    );

    let mut rt100 = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    rt100
        .attr(RTA_DST, &[203, 0, 113, 0])
        .u32(RTA_NH_ID, 100)
        .u32(RTA_TABLE, 254);
    t.eq(b"add route nh 100", i64::from(nl.ack(&mut rt100)), 0);

    // Add route referencing blackhole nexthop 30 -> lookups return EINVAL.
    let mut rt30 = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    rt30.attr(RTA_DST, &[203, 0, 114, 0]).u32(RTA_NH_ID, 30);
    t.eq(b"add route nh 30", i64::from(nl.ack(&mut rt30)), 0);
    t.eq(
        b"bh route lookup",
        i64::from(
            getroute_flow(&mut nl, [203, 0, 114, 1], 1111, 80)
                .err()
                .unwrap_or(0),
        ),
        EINVAL,
    );

    // Verify route dump reports RTA_NH_ID == 100 for 203.0.113.0/24.
    let mut dr = Req::new(
        RTM_GETROUTE,
        NLM_F_DUMP,
        &[AF_INET, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let mut saw_rt_nh = false;
    nl.dump(&mut dr, &mut |m| {
        if m.ty == RTM_NEWROUTE
            && m.body.len() >= 12
            && m.attr_ip(12, RTA_DST) == Some([203, 0, 113, 0])
            && m.attr_u32(12, RTA_NH_ID) == Some(100)
        {
            saw_rt_nh = true;
        }
    });
    t.ok(b"route dump nh_id", saw_rt_nh, 0);

    // ECMP via group 100 spreads across nh0 and nh1.
    let mut hits0 = 0u32;
    let mut hits1 = 0u32;
    for i in 1u8..=40 {
        match getroute_flow(
            &mut nl,
            [203, 0, 113, i],
            3000 + u16::from(i),
            80 + u16::from(i),
        ) {
            Ok((oif, gw)) if oif == nh0 && gw == Some([10, 222, 0, 254]) => hits0 += 1,
            Ok((oif, gw)) if oif == nh1 && gw == Some([10, 223, 0, 254]) => hits1 += 1,
            Ok((oif, _)) => {
                t.ok(b"grp unexpected oif", false, i64::from(oif));
            }
            Err(e) => {
                t.ok(b"grp lookup", false, i64::from(e));
            }
        }
    }
    t.ok(b"grp uses nh0", hits0 > 0, i64::from(hits0));
    t.ok(b"grp uses nh1", hits1 > 0, i64::from(hits1));

    // Atomic NLM_F_REPLACE on nexthop 10: change gateway to 10.222.0.253.
    let mut rep10 = Req::new(
        RTM_NEWNEXTHOP,
        NLM_F_REPLACE,
        &nhmsg(AF_INET, RTPROT_BOOT, 0),
    );
    rep10
        .u32(NHA_ID, 10)
        .u32(NHA_OIF, nh0)
        .attr(NHA_GATEWAY, &[10, 222, 0, 253]);
    t.eq(b"replace nh 10", i64::from(nl.ack(&mut rep10)), 0);
    let mut saw_new_gw = false;
    for i in 1u8..=40 {
        if let Ok((oif, gw)) = getroute_flow(
            &mut nl,
            [203, 0, 113, i],
            3000 + u16::from(i),
            80 + u16::from(i),
        ) && oif == nh0
        {
            t.ok(b"replaced gw", gw == Some([10, 222, 0, 253]), 0);
            saw_new_gw = true;
        }
    }
    t.ok(b"saw replaced gw", saw_new_gw, 0);

    // Delete nexthop 10 -> group 100 shrinks to [20] and all lookups go via nh1.
    let mut del10 = Req::new(RTM_DELNEXTHOP, 0, &nhmsg(AF_UNSPEC, 0, 0));
    del10.u32(NHA_ID, 10);
    t.eq(b"del nh 10", i64::from(nl.ack(&mut del10)), 0);
    t.eq(
        b"nh10 gone",
        i64::from(get_nexthop_req(&mut nl, 10).err().unwrap_or(0)),
        ENOENT,
    );
    match get_nexthop_req(&mut nl, 100) {
        Ok((_, _, _, _, grp_n)) => {
            t.eq(b"grp100 shrunk", grp_n as i64, 1);
        }
        Err(e) => {
            t.ok(b"grp100 still alive", false, i64::from(e));
        }
    }
    for i in 1u8..=10 {
        match getroute_flow(&mut nl, [203, 0, 113, i], 4000 + u16::from(i), 443) {
            Ok((oif, gw)) => {
                t.eq(b"shrunk oif", i64::from(oif), i64::from(nh1));
                t.ok(b"shrunk gw", gw == Some([10, 223, 0, 254]), 0);
            }
            Err(e) => {
                t.ok(b"shrunk lookup", false, i64::from(e));
            }
        }
    }

    // Taking lo down must NOT delete blackhole nexthop 30 (Linux nexthop_flush_dev
    // skips reject_nh on NETDEV_DOWN; only NETDEV_UNREGISTER flushes it).
    t.eq(b"lo down", set_link_up(&mut nl, 1, false), 0);
    t.ok(
        b"bh survives lo down",
        get_nexthop_req(&mut nl, 30).is_ok(),
        0,
    );
    t.eq(b"lo up again", set_link_up(&mut nl, 1, true), 0);

    // Bring nh1 down -> cascades to delete nh 20, empty group 100, and route 203.0.113.0/24.
    t.eq(b"nh1 down", set_link_up(&mut nl, nh1, false), 0);
    t.eq(
        b"nh20 flushed",
        i64::from(get_nexthop_req(&mut nl, 20).err().unwrap_or(0)),
        ENOENT,
    );
    t.eq(
        b"grp100 flushed",
        i64::from(get_nexthop_req(&mut nl, 100).err().unwrap_or(0)),
        ENOENT,
    );
    t.eq(
        b"route flushed",
        i64::from(
            getroute_flow(&mut nl, [203, 0, 113, 1], 1234, 80)
                .err()
                .unwrap_or(0),
        ),
        ENETUNREACH,
    );

    !t.failed()
}

/// Encode an 8-byte `rtnexthop` with no gateway (link-scope multipath hop).
fn encode_rtnh_dev(buf: &mut [u8], pos: usize, oif: u32) -> usize {
    buf[pos..pos + 2].copy_from_slice(&8u16.to_ne_bytes());
    buf[pos + 2] = 0;
    buf[pos + 3] = 0;
    buf[pos + 4..pos + 8].copy_from_slice(&(oif as i32).to_ne_bytes());
    pos + 8
}

/// Create a veth pair (name_a, name_b), returning (idx_a, idx_b).
fn create_veth_pair(nl: &mut Nl, name_a: &[u8], name_b: &[u8]) -> Option<(u32, u32)> {
    const IFLA_INFO_DATA: u16 = 2;
    const VETH_INFO_PEER: u16 = 1;
    // Build VETH_INFO_PEER: 16-byte ifinfomsg + IFLA_IFNAME(name_b)
    let mut peer_body = [0u8; 64];
    let nla_name_len = 4 + name_b.len();
    peer_body[16..18].copy_from_slice(&(nla_name_len as u16).to_ne_bytes());
    peer_body[18..20].copy_from_slice(&IFLA_IFNAME.to_ne_bytes());
    peer_body[20..20 + name_b.len()].copy_from_slice(name_b);
    let peer_total = 16 + ((nla_name_len + 3) & !3);

    // Build IFLA_INFO_DATA containing VETH_INFO_PEER
    let mut info_data = [0u8; 80];
    let vp_len = 4 + peer_total;
    info_data[0..2].copy_from_slice(&(vp_len as u16).to_ne_bytes());
    info_data[2..4].copy_from_slice(&VETH_INFO_PEER.to_ne_bytes());
    info_data[4..4 + peer_total].copy_from_slice(&peer_body[..peer_total]);
    let id_len = (vp_len + 3) & !3;

    // Build IFLA_LINKINFO: IFLA_INFO_KIND("veth\0") + IFLA_INFO_DATA
    let mut li = [0u8; 128];
    let kind_len = 4 + 5;
    li[0..2].copy_from_slice(&(kind_len as u16).to_ne_bytes());
    li[2..4].copy_from_slice(&IFLA_INFO_KIND.to_ne_bytes());
    li[4..9].copy_from_slice(b"veth\0");
    let pos = (kind_len + 3) & !3;
    let id_nla_len = 4 + id_len;
    li[pos..pos + 2].copy_from_slice(&(id_nla_len as u16).to_ne_bytes());
    li[pos + 2..pos + 4].copy_from_slice(&(IFLA_INFO_DATA | NLA_F_NESTED).to_ne_bytes());
    li[pos + 4..pos + 4 + id_len].copy_from_slice(&info_data[..id_len]);
    let li_len = pos + ((id_nla_len + 3) & !3);

    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, name_a)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    if nl.ack(&mut r) != 0 {
        return None;
    }
    let get_idx = |nl: &mut Nl, nm: &[u8]| -> Option<u32> {
        let mut g = Req::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
        g.attr(IFLA_IFNAME, nm);
        let seq = nl.send(&mut g);
        let buf = &mut *rxbuf();
        let n = nl.recv(buf, 0);
        let mut idx = 0u32;
        if n > 0 {
            each_msg(&buf[..n as usize], &mut |m| {
                if m.seq == seq && m.ty == RTM_NEWLINK && m.body.len() >= 16 {
                    idx = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
                }
            });
        }
        (idx != 0).then_some(idx)
    };
    Some((get_idx(nl, name_a)?, get_idx(nl, name_b)?))
}

fn csum16(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    let mut i = 0;
    while i + 1 < b.len() {
        s += u32::from(u16::from_be_bytes([b[i], b[i + 1]]));
        i += 2;
    }
    if i < b.len() {
        s += u32::from(b[i]) << 8;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// Edge-case routing/multipath/nexthop tests:
/// - #8: route with explicit RTA_OIF via multipath link-scope gateway selects matching dev
/// - #6: TCP/UDP connect routes with socket IP_TOS (matching TOS FIB rule)
/// - #7: ICMP Frag-Needed PMTU exception recorded on all multipath hops
/// - #15: veth peer carrier loss flushes nexthop object bound to the peer
fn test_routing_edges(name: &'static [u8]) -> bool {
    use hk_syscall::{
        SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW, SOCK_STREAM, sys_bind, sys_close, sys_connect,
        sys_getsockname, sys_getsockopt, sys_sendto, sys_setsockopt, sys_socket,
    };
    const IPPROTO_ICMP: i32 = 1;
    const RTM_NEWRULE: u16 = 32;
    const FRA_TABLE: u16 = 15;
    const FR_ACT_TO_TBL: u8 = 1;
    const RT_SCOPE_LINK: u8 = 253;

    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"lo up", set_link_up(&mut nl, 1, true), 0);
    let Some(d0) = create_dummy(&mut nl, b"ed0\0") else {
        t.ok(b"ed0", false, 0);
        return false;
    };
    let Some(d1) = create_dummy(&mut nl, b"ed1\0") else {
        t.ok(b"ed1", false, 0);
        return false;
    };
    t.eq(b"d0 up", set_link_up(&mut nl, d0, true), 0);
    t.eq(b"d1 up", set_link_up(&mut nl, d1, true), 0);
    t.eq(
        b"d0 addr",
        i64::from(addr(&mut nl, true, d0, [10, 224, 0, 1], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"d1 addr",
        i64::from(addr(&mut nl, true, d1, [10, 225, 0, 1], 24, NLM_F_CREATE)),
        0,
    );

    // #8: multipath link-scope route 10.9.0.0/24 dev d0 + dev d1, then
    // add 192.0.2.0/24 via 10.9.0.5 dev d1 -> must install on d1 (not d0).
    let mut mp_link = [0u8; 16];
    let n = encode_rtnh_dev(&mut mp_link, 0, d0);
    let n = encode_rtnh_dev(&mut mp_link, n, d1);
    let rt_link = [
        AF_INET,
        24,
        0,
        0,
        254,
        RTPROT_BOOT,
        RT_SCOPE_LINK,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ];
    let mut r_link = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt_link);
    r_link
        .attr(RTA_DST, &[10, 9, 0, 0])
        .attr(RTA_MULTIPATH, &mp_link[..n]);
    t.eq(b"add mp link", i64::from(nl.ack(&mut r_link)), 0);

    let rt_uni = [
        AF_INET,
        24,
        0,
        0,
        254,
        RTPROT_BOOT,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
        0,
        0,
        0,
        0,
    ];
    let mut r_via = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt_uni);
    r_via
        .attr(RTA_DST, &[192, 0, 2, 0])
        .attr(RTA_GATEWAY, &[10, 9, 0, 5])
        .u32(RTA_OIF, d1);
    t.eq(b"add via d1", i64::from(nl.ack(&mut r_via)), 0);
    match getroute_flow(&mut nl, [192, 0, 2, 1], 1000, 80) {
        Ok((oif, _)) => {
            t.eq(b"explicit oif d1", i64::from(oif), i64::from(d1));
        }
        Err(e) => {
            t.ok(b"explicit oif lookup", false, i64::from(e));
        }
    }

    // #6: ip rule add tos 0x10 table 100 -> TCP and UDP connect with IP_TOS=0x10
    // must pick source address from d1 (table 100), not d0 (table main).
    let mut r_main = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt_uni);
    r_main.attr(RTA_DST, &[198, 18, 0, 0]).u32(RTA_OIF, d0);
    t.eq(b"route main d0", i64::from(nl.ack(&mut r_main)), 0);

    let mut rt_t100 = rt_uni;
    rt_t100[4] = 100;
    let mut r_t100 = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt_t100);
    r_t100.attr(RTA_DST, &[198, 18, 0, 0]).u32(RTA_OIF, d1);
    t.eq(b"route t100 d1", i64::from(nl.ack(&mut r_t100)), 0);

    // fib_rule_hdr: family=AF_INET, dst_len=0, src_len=0, tos=0x10, table=100, res1, res2, action=1
    let rule = [AF_INET, 0, 0, 0x10, 100, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
    let mut r_rule = Req::new(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &rule);
    r_rule.u32(FRA_TABLE, 100);
    t.eq(b"rule tos 0x10", i64::from(nl.ack(&mut r_rule)), 0);

    let mk_sa = |ip: [u8; 4], port: u16| -> [u8; 16] {
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&u16::from(AF_INET).to_ne_bytes());
        sa[2..4].copy_from_slice(&port.to_be_bytes());
        sa[4..8].copy_from_slice(&ip);
        sa
    };
    let tos_val: i32 = 0x10;
    let dst_tos = mk_sa([198, 18, 0, 9], 9999);
    let u = sys_socket(i32::from(AF_INET), SOCK_DGRAM, 0) as i32;
    t.eq(
        b"udp setsockopt tos",
        sys_setsockopt(u, IP_TOS, &tos_val),
        0,
    );
    t.eq(b"udp connect tos", sys_connect(u, &dst_tos[..16]), 0);
    let mut got_sa = [0u8; 16];
    let mut got_len = 16u32;
    let _ = sys_getsockname(u, &mut got_sa, &mut got_len);
    t.ok(
        b"udp tos src d1",
        got_sa[4..8] == [10, 225, 0, 1],
        i64::from(got_sa[5]),
    );
    let _ = sys_close(u as u64);

    let tc = sys_socket(i32::from(AF_INET), SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    t.eq(
        b"tcp setsockopt tos",
        sys_setsockopt(tc, IP_TOS, &tos_val),
        0,
    );
    let cr = sys_connect(tc, &dst_tos[..16]);
    t.ok(b"tcp connect inprog", cr == 0 || cr == -115, cr);
    got_len = 16;
    let _ = sys_getsockname(tc, &mut got_sa, &mut got_len);
    t.ok(
        b"tcp tos src d1",
        got_sa[4..8] == [10, 225, 0, 1],
        i64::from(got_sa[5]),
    );
    let _ = sys_close(tc as u64);

    // #7: ICMP Frag-Needed PMTU on multipath route must apply to EVERY nexthop.
    let mut mp_pmtu = [0u8; 32];
    let n = encode_rtnh_gw(&mut mp_pmtu, 0, d0, [10, 224, 0, 254], 0);
    let n = encode_rtnh_gw(&mut mp_pmtu, n, d1, [10, 225, 0, 254], 0);
    let mut r_pmtu = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt_uni);
    r_pmtu
        .attr(RTA_DST, &[198, 19, 0, 0])
        .attr(RTA_MULTIPATH, &mp_pmtu[..n]);
    t.eq(b"add mp pmtu", i64::from(nl.ack(&mut r_pmtu)), 0);

    let dst_pmtu = [198, 19, 0, 5];
    let me_ip = [10, 224, 0, 1];
    let u0 = sys_socket(i32::from(AF_INET), SOCK_DGRAM, 0) as i32;
    let bsa = mk_sa(me_ip, 0);
    let dsa = mk_sa(dst_pmtu, 4000);
    t.eq(b"pmtu bind", sys_bind(u0, &bsa[..16]), 0);
    t.eq(b"pmtu conn", sys_connect(u0, &dsa[..16]), 0);
    let mut bname = [0u8; 16];
    let mut blen = 16u32;
    let _ = sys_getsockname(u0, &mut bname, &mut blen);
    let sport0 = u16::from_be_bytes([bname[2], bname[3]]);

    // Inject ICMP Dest Unreach / Frag Needed (MTU=1280) for (me_ip:sport0 -> dst_pmtu:4000).
    let mut icmp = [0u8; 36];
    icmp[0] = 3; // DEST_UNREACH
    icmp[1] = 4; // FRAG_NEEDED
    icmp[6..8].copy_from_slice(&1280u16.to_be_bytes());
    // Inner IPv4 header (20 bytes at offset 8)
    icmp[8] = 0x45;
    icmp[10..12].copy_from_slice(&28u16.to_be_bytes());
    icmp[16] = 64;
    icmp[17] = 17; // UDP
    icmp[20..24].copy_from_slice(&me_ip);
    icmp[24..28].copy_from_slice(&dst_pmtu);
    let ip_cs = csum16(&icmp[8..28]);
    icmp[18..20].copy_from_slice(&ip_cs.to_be_bytes());
    // Inner UDP header (8 bytes at offset 28)
    icmp[28..30].copy_from_slice(&sport0.to_be_bytes());
    icmp[30..32].copy_from_slice(&4000u16.to_be_bytes());
    icmp[32..34].copy_from_slice(&8u16.to_be_bytes());
    let ic_cs = csum16(&icmp);
    icmp[2..4].copy_from_slice(&ic_cs.to_be_bytes());

    let raw = sys_socket(i32::from(AF_INET), SOCK_RAW, IPPROTO_ICMP) as i32;
    let me_sa = mk_sa(me_ip, 0);
    t.eq(
        b"inject frag_needed",
        sys_sendto(raw, &icmp, 0, &me_sa[..16]),
        icmp.len() as i64,
    );
    let _ = sys_close(raw as u64);

    // Wait for PMTU to take effect on u0, then verify 20 distinct flows (spanning
    // both multipath hops) ALL observe MTU == 1280.
    let get_mtu = |fd: i32| -> i32 {
        let mut v = 0i32;
        let mut l = 4u32;
        let _ = sys_getsockopt(fd, IP_MTU, &mut v, &mut l);
        v
    };
    let mut learned = 0;
    for _ in 0..40 {
        learned = get_mtu(u0);
        if learned == 1280 {
            break;
        }
        sleep_ms(20);
    }
    t.eq(b"pmtu u0 1280", i64::from(learned), 1280);
    let _ = sys_close(u0 as u64);

    let mut all_1280 = true;
    for (idx_s, src) in [[0, 0, 0, 0], [10, 224, 0, 1], [10, 225, 0, 1]]
        .iter()
        .enumerate()
    {
        for p in 0u16..8 {
            let ux = sys_socket(i32::from(AF_INET), SOCK_DGRAM, 0) as i32;
            if *src != [0, 0, 0, 0] {
                let ssa = mk_sa(*src, 0);
                let _ = sys_bind(ux, &ssa[..16]);
            }
            let dx = mk_sa(dst_pmtu, 4001 + (idx_s as u16) * 10 + p);
            if sys_connect(ux, &dx[..16]) == 0 && get_mtu(ux) != 1280 {
                all_1280 = false;
            }
            let _ = sys_close(ux as u64);
        }
    }
    t.ok(b"pmtu all mp hops 1280", all_1280, 0);

    // #15: veth peer carrier loss flushes nexthop object bound to the peer.
    if let Some((va, vb)) = create_veth_pair(&mut nl, b"vnh0\0", b"vnh1\0") {
        t.eq(b"va up", set_link_up(&mut nl, va, true), 0);
        t.eq(b"vb up", set_link_up(&mut nl, vb, true), 0);
        t.eq(
            b"va addr",
            i64::from(addr(&mut nl, true, va, [10, 228, 0, 1], 24, NLM_F_CREATE)),
            0,
        );
        let mut r40 = Req::new(
            RTM_NEWNEXTHOP,
            NLM_F_CREATE | NLM_F_EXCL,
            &nhmsg(AF_INET, RTPROT_BOOT, 0),
        );
        r40.u32(NHA_ID, 40)
            .u32(NHA_OIF, va)
            .attr(NHA_GATEWAY, &[10, 228, 0, 254]);
        t.eq(b"add nh 40", i64::from(nl.ack(&mut r40)), 0);

        // Bring vb down -> va stays administratively UP, loses carrier -> nh 40 flushed.
        t.eq(b"vb down", set_link_up(&mut nl, vb, false), 0);
        let mut flushed = false;
        for _ in 0..40 {
            if get_nexthop_req(&mut nl, 40).err() == Some(ENOENT as i32) {
                flushed = true;
                break;
            }
            sleep_ms(20);
        }
        t.ok(b"carrier loss flushes nh40", flushed, 0);
    } else {
        t.ok(b"create veth pair", false, 0);
    }

    !t.failed()
}

pub fn run_tests() {
    crate::helpers::println(b"=== Multipath & Nexthop Object Tests ===");
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"RTNL_MULTIPATH", test_multipath);
    in_netns(b"RTNL_NEXTHOP", test_nexthop);
    in_netns(b"RTNL_ROUTING_EDGES", test_routing_edges);
}
