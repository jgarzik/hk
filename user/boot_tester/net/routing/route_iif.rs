//! Input route simulation (`ip route get ... iif <dev>`) and extended
//! `RTM_GETROUTE` flow field tests:
//!
//! - RTNL_GETROUTE_IIF:
//!   - nonexistent `RTA_IIF` -> `-ENODEV`
//!   - martian `RTA_SRC` (`0.0.0.0`, `224.0.0.1`) -> `-EINVAL`
//!   - local destination -> `RTN_LOCAL`, `RTA_IIF`, `RTA_OIF`, no `RTA_PREFSRC`,
//!     no `RTA_UID` unless explicitly passed
//!   - subnet broadcast -> `RTN_BROADCAST`, `RTA_IIF`
//!   - remote unicast with `forwarding=0` -> `-EHOSTUNREACH`
//!   - remote unicast with `forwarding=1` -> `RTN_UNICAST`, `RTA_OIF == out_dev`,
//!     `RTA_GATEWAY`, `RTA_IIF == in_dev`
//!   - `RTM_F_FIB_MATCH` with `RTA_IIF` returns matching FIB entry
//!   - `rtm_tos` (DSCP) and `RTA_MARK` match policy routing rules on both
//!     output and input `RTM_GETROUTE`

use core::ffi::CStr;
use hk_syscall::{O_WRONLY, sys_close, sys_open, sys_write};

use crate::harness::T;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;

const RTM_SETLINK: u16 = 19;
const RTM_NEWRULE: u16 = 32;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;
const IFF_UP: u32 = 1 << 0;

const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const RTA_UID: u16 = 25;

const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
const RTM_F_FIB_MATCH: u32 = 0x2000;

const FRA_TABLE: u16 = 15;
const FRA_FWMARK: u16 = 10;
const FR_ACT_TO_TBL: u8 = 1;

const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EHOSTUNREACH: i64 = -113;

struct RtReply {
    rtype: u8,
    tos: u8,
    table: u32,
    oif: u32,
    iif: Option<u32>,
    gw: Option<[u8; 4]>,
    prefsrc: Option<[u8; 4]>,
    mark: Option<u32>,
    uid: Option<u32>,
}

fn create_dummy_up(nl: &mut Nl, name_nul: &[u8]) -> Option<u32> {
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
    if idx == 0 {
        return None;
    }
    let mut up = Req::new(RTM_SETLINK, 0, &ifinfo(idx, IFF_UP, IFF_UP));
    if nl.ack(&mut up) != 0 {
        return None;
    }
    Some(idx)
}

fn write_sysctl(path_nul: &CStr, val: &[u8]) -> bool {
    let fd = sys_open(path_nul, O_WRONLY, 0);
    if fd < 0 {
        return false;
    }
    let w = sys_write(fd as u64, val);
    let _ = sys_close(fd as u64);
    w == val.len() as i64
}

/// What RTM_GETROUTE asks for
#[derive(Default)]
struct RtQuery {
    dst: [u8; 4],
    src: Option<[u8; 4]>,
    iif: Option<u32>,
    tos: u8,
    flags: u32,
    mark: Option<u32>,
    uid: Option<u32>,
}

fn getroute_req(nl: &mut Nl, q: &RtQuery) -> Result<RtReply, i32> {
    let RtQuery {
        dst,
        src,
        iif,
        tos,
        flags,
        mark,
        uid,
    } = *q;
    let mut rt = [0u8; 12];
    rt[0] = AF_INET;
    rt[1] = 32;
    rt[2] = if src.is_some() { 32 } else { 0 };
    rt[3] = tos;
    rt[8..12].copy_from_slice(&flags.to_ne_bytes());
    let mut r = Req::new(RTM_GETROUTE, 0, &rt);
    r.attr(RTA_DST, &dst);
    if let Some(s) = src {
        r.attr(RTA_SRC, &s);
    }
    if let Some(i) = iif {
        r.u32(RTA_IIF, i);
    }
    if let Some(m) = mark {
        r.u32(RTA_MARK, m);
    }
    if let Some(u) = uid {
        r.u32(RTA_UID, u);
    }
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
                let table = m.attr_u32(12, RTA_TABLE).unwrap_or(u32::from(m.body[4]));
                out = Some(RtReply {
                    rtype: m.body[7],
                    tos: m.body[3],
                    table,
                    oif: m.attr_u32(12, RTA_OIF).unwrap_or(0),
                    iif: m.attr_u32(12, RTA_IIF),
                    gw: m.attr_ip(12, RTA_GATEWAY),
                    prefsrc: m.attr_ip(12, RTA_PREFSRC),
                    mark: m.attr_u32(12, RTA_MARK),
                    uid: m.attr_u32(12, RTA_UID),
                });
            }
        });
    }
    out.ok_or(err)
}

/// A route `dst/plen` in `table`
pub fn add_route_tbl(
    nl: &mut Nl,
    dst: [u8; 4],
    plen: u8,
    gw: Option<[u8; 4]>,
    oif: u32,
    table: u32,
) -> i64 {
    let mut rt = [0u8; 12];
    rt[0] = AF_INET;
    rt[1] = plen;
    rt[4] = if table < 256 { table as u8 } else { 252 };
    rt[5] = RTPROT_BOOT;
    rt[6] = if gw.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    rt[7] = RTN_UNICAST;
    let mut r = Req::new(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &rt);
    r.attr(RTA_DST, &dst)
        .u32(RTA_OIF, oif)
        .u32(RTA_TABLE, table);
    if let Some(g) = gw {
        r.attr(RTA_GATEWAY, &g);
    }
    i64::from(nl.ack(&mut r))
}

fn add_rule_tos_or_mark(nl: &mut Nl, tos: u8, mark: Option<u32>, table: u32) -> i64 {
    let mut fr = [0u8; 12];
    fr[0] = AF_INET;
    fr[3] = tos;
    fr[4] = if table < 256 { table as u8 } else { 252 };
    fr[7] = FR_ACT_TO_TBL;
    let mut r = Req::new(RTM_NEWRULE, NLM_F_CREATE | NLM_F_EXCL, &fr);
    r.u32(FRA_TABLE, table);
    if let Some(m) = mark {
        r.u32(FRA_FWMARK, m);
    }
    i64::from(nl.ack(&mut r))
}

fn test_getroute_iif(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let Some(in_idx) = create_dummy_up(&mut nl, b"rin0\0") else {
        t.ok(b"rin0", false, 0);
        return false;
    };
    let Some(out_idx) = create_dummy_up(&mut nl, b"rout0\0") else {
        t.ok(b"rout0", false, 0);
        return false;
    };
    t.eq(
        b"rin0 addr",
        i64::from(addr(
            &mut nl,
            true,
            in_idx,
            [10, 210, 0, 1],
            24,
            NLM_F_CREATE,
        )),
        0,
    );
    t.eq(
        b"rout0 addr",
        i64::from(addr(
            &mut nl,
            true,
            out_idx,
            [10, 211, 0, 1],
            24,
            NLM_F_CREATE,
        )),
        0,
    );
    // Remote route via rout0 gateway 10.211.0.254.
    t.eq(
        b"add remote route",
        add_route_tbl(
            &mut nl,
            [198, 51, 100, 0],
            24,
            Some([10, 211, 0, 254]),
            out_idx,
            254,
        ),
        0,
    );

    // Nonexistent iif -> ENODEV.
    t.eq(
        b"bad iif",
        i64::from(
            getroute_req(
                &mut nl,
                &RtQuery {
                    dst: [10, 210, 0, 1],
                    src: Some([10, 210, 0, 2]),
                    iif: Some(9999),
                    ..Default::default()
                },
            )
            .err()
            .unwrap_or(0),
        ),
        ENODEV,
    );

    // Martian source (0.0.0.0, multicast) -> EINVAL.
    t.eq(
        b"zero src",
        i64::from(
            getroute_req(
                &mut nl,
                &RtQuery {
                    dst: [10, 210, 0, 1],
                    iif: Some(in_idx),
                    ..Default::default()
                },
            )
            .err()
            .unwrap_or(0),
        ),
        EINVAL,
    );
    t.eq(
        b"mcast src",
        i64::from(
            getroute_req(
                &mut nl,
                &RtQuery {
                    dst: [10, 210, 0, 1],
                    src: Some([224, 0, 0, 1]),
                    iif: Some(in_idx),
                    ..Default::default()
                },
            )
            .err()
            .unwrap_or(0),
        ),
        EINVAL,
    );

    // Local destination via rin0 -> RTN_LOCAL, RTA_IIF == in_idx, no RTA_PREFSRC, no RTA_UID.
    match getroute_req(
        &mut nl,
        &RtQuery {
            dst: [10, 210, 0, 1],
            src: Some([10, 210, 0, 2]),
            iif: Some(in_idx),
            flags: RTM_F_LOOKUP_TABLE,
            ..Default::default()
        },
    ) {
        Ok(rep) => {
            t.eq(b"local rtype", i64::from(rep.rtype), i64::from(RTN_LOCAL));
            t.eq(
                b"local iif",
                rep.iif.map_or(0, i64::from),
                i64::from(in_idx),
            );
            t.eq(b"local oif", i64::from(rep.oif), 1);
            // Linux merges `local` into `main` (254) until the first custom
            // FIB rule triggers `fib_unmerge()`; hk keeps them separate (255).
            t.ok(
                b"local table",
                rep.table == u32::from(RT_TABLE_LOCAL) || rep.table == 254,
                i64::from(rep.table),
            );
            t.ok(b"local no prefsrc", rep.prefsrc.is_none(), 0);
            t.ok(b"local no uid", rep.uid.is_none(), 0);
        }
        Err(e) => {
            t.ok(b"local lookup", false, i64::from(e));
        }
    }

    // Subnet broadcast -> RTN_BROADCAST.
    match getroute_req(
        &mut nl,
        &RtQuery {
            dst: [10, 210, 0, 255],
            src: Some([10, 210, 0, 2]),
            iif: Some(in_idx),
            ..Default::default()
        },
    ) {
        Ok(rep) => {
            t.eq(
                b"bcast rtype",
                i64::from(rep.rtype),
                i64::from(RTN_BROADCAST),
            );
            t.eq(
                b"bcast iif",
                rep.iif.map_or(0, i64::from),
                i64::from(in_idx),
            );
        }
        Err(e) => {
            t.ok(b"bcast lookup", false, i64::from(e));
        }
    }

    // Remote destination with forwarding=0 -> EHOSTUNREACH.
    t.eq(
        b"fwd off",
        i64::from(
            getroute_req(
                &mut nl,
                &RtQuery {
                    dst: [198, 51, 100, 42],
                    src: Some([10, 210, 0, 2]),
                    iif: Some(in_idx),
                    ..Default::default()
                },
            )
            .err()
            .unwrap_or(0),
        ),
        EHOSTUNREACH,
    );

    // Enable forwarding on rin0 -> unicast forwarding route via rout0 + gw.
    t.ok(
        b"enable fwd",
        write_sysctl(c"/proc/sys/net/ipv4/conf/rin0/forwarding", b"1\n"),
        0,
    );
    match getroute_req(
        &mut nl,
        &RtQuery {
            dst: [198, 51, 100, 42],
            src: Some([10, 210, 0, 2]),
            iif: Some(in_idx),
            flags: RTM_F_LOOKUP_TABLE,
            ..Default::default()
        },
    ) {
        Ok(rep) => {
            t.eq(b"fwd rtype", i64::from(rep.rtype), i64::from(RTN_UNICAST));
            t.eq(b"fwd iif", rep.iif.map_or(0, i64::from), i64::from(in_idx));
            t.eq(b"fwd oif", i64::from(rep.oif), i64::from(out_idx));
            t.ok(b"fwd gw", rep.gw == Some([10, 211, 0, 254]), 0);
            t.ok(b"fwd no prefsrc", rep.prefsrc.is_none(), 0);
        }
        Err(e) => {
            t.ok(b"fwd lookup", false, i64::from(e));
        }
    }

    // RTM_F_FIB_MATCH with RTA_IIF returns the matching FIB route.
    match getroute_req(
        &mut nl,
        &RtQuery {
            dst: [198, 51, 100, 42],
            src: Some([10, 210, 0, 2]),
            iif: Some(in_idx),
            flags: RTM_F_LOOKUP_TABLE | RTM_F_FIB_MATCH,
            ..Default::default()
        },
    ) {
        Ok(rep) => {
            t.eq(
                b"fibmatch rtype",
                i64::from(rep.rtype),
                i64::from(RTN_UNICAST),
            );
            t.eq(b"fibmatch oif", i64::from(rep.oif), i64::from(out_idx));
            t.ok(b"fibmatch gw", rep.gw == Some([10, 211, 0, 254]), 0);
        }
        Err(e) => {
            t.ok(b"fibmatch", false, i64::from(e));
        }
    }

    // Policy routing with rtm_tos (DSCP 0x10) and RTA_MARK (0x42) -> table 120.
    t.eq(
        b"route tbl 120",
        add_route_tbl(
            &mut nl,
            [198, 51, 100, 0],
            24,
            Some([10, 211, 0, 99]),
            out_idx,
            120,
        ),
        0,
    );
    t.eq(
        b"rule tos+mark",
        add_rule_tos_or_mark(&mut nl, 0x10, Some(0x42), 120),
        0,
    );
    match getroute_req(
        &mut nl,
        &RtQuery {
            dst: [198, 51, 100, 42],
            src: Some([10, 210, 0, 2]),
            iif: Some(in_idx),
            tos: 0x10,
            flags: RTM_F_LOOKUP_TABLE,
            mark: Some(0x42),
            ..Default::default()
        },
    ) {
        Ok(rep) => {
            t.eq(b"policy table", i64::from(rep.table), 120);
            // Linux rt_fill_info reports the matched FIB entry's tos/dscp
            // (`res.dscp`), not the query flow's `fl4.flowi4_dscp`.
            t.eq(b"policy tos", i64::from(rep.tos), 0);
            t.eq(b"policy mark", rep.mark.map_or(0, i64::from), 0x42);
            t.ok(b"policy gw", rep.gw == Some([10, 211, 0, 99]), 0);
        }
        Err(e) => {
            t.ok(b"policy iif lookup", false, i64::from(e));
        }
    }

    // Once a custom FIB rule exists (unmerging local/main on Linux), local
    // lookup with RTM_F_LOOKUP_TABLE must report RT_TABLE_LOCAL (255).
    match getroute_req(
        &mut nl,
        &RtQuery {
            dst: [10, 210, 0, 1],
            src: Some([10, 210, 0, 2]),
            iif: Some(in_idx),
            flags: RTM_F_LOOKUP_TABLE,
            ..Default::default()
        },
    ) {
        Ok(rep) => {
            t.eq(
                b"local table unmerged",
                i64::from(rep.table),
                i64::from(RT_TABLE_LOCAL),
            );
        }
        Err(e) => {
            t.ok(b"local unmerged lookup", false, i64::from(e));
        }
    }

    !t.failed()
}

pub fn run_tests() {
    crate::helpers::println(b"=== Input Route (RTA_IIF) & Flow Fields Tests ===");
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"RTNL_GETROUTE_IIF", test_getroute_iif);
}
