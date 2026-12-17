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
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const RTM_SETLINK: u16 = 19;
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const RTM_GETNEXTHOP: u16 = 106;

const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;
const IFF_UP: u32 = 1 << 0;

const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_NH_ID: u16 = 30;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;

const NHA_ID: u16 = 1;
const NHA_GROUP: u16 = 2;
const NHA_GROUP_TYPE: u16 = 3;
const NHA_BLACKHOLE: u16 = 4;
const NHA_OIF: u16 = 5;
const NHA_GATEWAY: u16 = 6;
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
    let buf = rxbuf();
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
    let buf = rxbuf();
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
    t.eq(b"dump hop count", found_hops as i64, 2);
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
                t.ok(b"unexpected oif", false, oif as i64);
            }
            Err(e) => {
                t.ok(b"ecmp getroute", false, e as i64);
            }
        }
    }
    t.ok(b"ecmp uses mp0", hits0 > 0, hits0 as i64);
    t.ok(b"ecmp uses mp1", hits1 > 0, hits1 as i64);

    // Take mp0 down -> 100% failover to mp1.
    t.eq(b"mp0 down", set_link_up(&mut nl, mp0, false), 0);
    for i in 1u8..=12 {
        match getroute_flow(&mut nl, [198, 51, 100, i], 2000 + u16::from(i), 443) {
            Ok((oif, gw)) => {
                t.eq(b"failover oif", oif as i64, mp1 as i64);
                t.ok(b"failover gw", gw == Some([10, 221, 0, 254]), 0);
            }
            Err(e) => {
                t.ok(b"failover lookup", false, e as i64);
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

fn get_nexthop_req(
    nl: &mut Nl,
    id: u32,
) -> Result<(u8, Option<u32>, Option<[u8; 4]>, bool, usize), i32> {
    let mut r = Req::new(RTM_GETNEXTHOP, 0, &nhmsg(AF_UNSPEC, 0, 0));
    r.u32(NHA_ID, id);
    let seq = nl.send(&mut r);
    let buf = rxbuf();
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
            t.eq(b"nh10 fam", fam as i64, AF_INET as i64);
            t.eq(b"nh10 oif", oif.map_or(0, i64::from), nh0 as i64);
            t.ok(b"nh10 gw", gw == Some([10, 222, 0, 254]), 0);
            t.ok(b"nh10 !bh", !bh, 0);
            t.eq(b"nh10 !grp", grp_n as i64, 0);
        }
        Err(e) => {
            t.ok(b"get nh 10", false, e as i64);
        }
    }
    match get_nexthop_req(&mut nl, 30) {
        Ok((fam, oif, gw, bh, _)) => {
            t.eq(b"nh30 fam", fam as i64, AF_INET as i64);
            t.ok(b"nh30 no oif", oif.is_none(), 0);
            t.ok(b"nh30 no gw", gw.is_none(), 0);
            t.ok(b"nh30 bh", bh, 0);
        }
        Err(e) => {
            t.ok(b"get nh 30", false, e as i64);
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
            t.eq(b"grp100 fam", fam as i64, AF_UNSPEC as i64);
            t.eq(b"grp100 count", grp_n as i64, 2);
        }
        Err(e) => {
            t.ok(b"get grp 100", false, e as i64);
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
    t.eq(b"dump groups count", gcount as i64, 1);
    t.ok(b"dump groups saw 100", saw_100, 0);

    // Dump all nexthops -> >= 5 (auto, 10, 20, 30, 100).
    let mut da = Req::new(RTM_GETNEXTHOP, NLM_F_DUMP, &nhmsg(AF_UNSPEC, 0, 0));
    let mut acount = 0u32;
    nl.dump(&mut da, &mut |m| {
        if m.ty == RTM_NEWNEXTHOP && m.body.len() >= 8 {
            acount += 1;
        }
    });
    t.eq(b"dump all count", acount as i64, 5);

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
                t.ok(b"grp unexpected oif", false, oif as i64);
            }
            Err(e) => {
                t.ok(b"grp lookup", false, e as i64);
            }
        }
    }
    t.ok(b"grp uses nh0", hits0 > 0, hits0 as i64);
    t.ok(b"grp uses nh1", hits1 > 0, hits1 as i64);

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
            t.ok(b"grp100 still alive", false, e as i64);
        }
    }
    for i in 1u8..=10 {
        match getroute_flow(&mut nl, [203, 0, 113, i], 4000 + u16::from(i), 443) {
            Ok((oif, gw)) => {
                t.eq(b"shrunk oif", oif as i64, nh1 as i64);
                t.ok(b"shrunk gw", gw == Some([10, 223, 0, 254]), 0);
            }
            Err(e) => {
                t.ok(b"shrunk lookup", false, e as i64);
            }
        }
    }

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

pub fn run_tests() {
    crate::helpers::println(b"=== Multipath & Nexthop Object Tests ===");
    crate::net::vdev::ensure_vdev_modules();
    in_netns(b"RTNL_MULTIPATH", test_multipath);
    in_netns(b"RTNL_NEXTHOP", test_nexthop);
}
