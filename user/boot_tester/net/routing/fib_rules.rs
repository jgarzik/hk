//! IPv4 routing rules over NETLINK_ROUTE (hk and Linux)
//!
//! - NL_RULE_ENGINE (new namespace): RTM_NEWRULE/DELRULE with Linux's
//!   validation (EEXIST, backward or missing goto), lookups through the
//!   rules (source prefix to a user table, table default, unreachable /
//!   prohibit / blackhole actions, goto resolved and unresolved, local
//!   first), FIB_RULE_UNRESOLVED / IIF_DETACHED in dumps, a table-less
//!   rule given table 1, delete by attributes, RTNLGRP_IPV4_RULE events
//! - NL_RULE_SOCKET (new namespace): fwmark and uidrange rules route a
//!   socket by its SO_MARK and owner, as the connected source shows
//! - NL_RULE_DUMP (in a new network namespace, so only the defaults
//!   exist): an AF_INET RTM_GETRULE dump returns exactly the three rules
//!   Linux installs (fib_default_rules_init), byte for byte as
//!   fib_nl_fill_rule builds them: priority 0 table local, 32766 main,
//!   32767 default, action FR_ACT_TO_TBL, protocol kernel, no prefix
//!   suppression; an AF_UNSPEC dump holds the same AF_INET rules (other
//!   families' rules are ignored); a strict dump with a non-zero table
//!   in the header is EINVAL

use hk_syscall::{
    CLONE_NEWNET, NETLINK_ADD_MEMBERSHIP, NETLINK_GET_STRICT_CHK, SO_MARK, sys_exit, sys_fork,
    sys_setsockopt, sys_unshare,
};

use crate::harness::{T, fail_num, pass};
use crate::helpers::{host_mode, println, skip};
use crate::net::nl::*;
use crate::net::tcp::xfer::wait_child;

const EINVAL: i64 = -22;
const AF_UNSPEC: u8 = 0;
const RT_TABLE_DEFAULT: u8 = 253;
const FR_ACT_TO_TBL: u8 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;

pub fn run_tests() {
    println(b"=== FIB rule Tests ===");
    test_rule_dump();
    run_engine_tests();
    run_socket_tests();
}

/// The checks run in a child in a new network namespace (exit 2: no
/// unshare)
fn test_rule_dump() {
    let pid = sys_fork();
    if pid < 0 {
        println(b"NL_RULE_DUMP:FAIL fork");
        return;
    }
    if pid == 0 {
        if sys_unshare(CLONE_NEWNET) != 0 {
            sys_exit(2);
        }
        sys_exit(if rule_dump() { 0 } else { 1 });
    }
    let st = wait_child(pid);
    let code = (st >> 8) & 0xff;
    if st & 0x7f == 0 && code == 0 {
        pass(b"NL_RULE_DUMP");
    } else if code == 2 && host_mode() {
        skip(b"NL_RULE_DUMP", b"unshare(CLONE_NEWNET) not permitted");
    } else if code != 1 {
        fail_num(b"NL_RULE_DUMP:FAIL status=", i64::from(st));
    }
}

/// The RTM_NEWRULE Linux sends for a default rule: fib_rule_hdr,
/// FRA_TABLE, FRA_SUPPRESS_PREFIXLEN (-1), FRA_PROTOCOL, and
/// FRA_PRIORITY unless 0
fn expected(pref: u32, table: u8) -> Req {
    let frh = [AF_INET, 0, 0, 0, table, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
    let mut r = Req::new(RTM_NEWRULE, 0, &frh);
    r.u32(FRA_TABLE, u32::from(table))
        .u32(FRA_SUPPRESS_PREFIXLEN, u32::MAX)
        .attr(FRA_PROTOCOL, &[RTPROT_KERNEL]);
    if pref != 0 {
        r.u32(FRA_PRIORITY, pref);
    }
    r
}

const DEFAULTS: [(u32, u8); 3] = [
    (0, RT_TABLE_LOCAL),
    (32766, RT_TABLE_MAIN),
    (32767, RT_TABLE_DEFAULT),
];

/// Dump `family`'s rules; every AF_INET one must be the next default.
/// Returns (dump result, AF_INET rules matched, first mismatch index+1)
fn dump(nl: &mut Nl, family: u8) -> (i32, usize, usize) {
    let mut r = Req::new(RTM_GETRULE, 0, &[family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let (mut seen, mut bad) = (0usize, 0usize);
    let n = nl.dump(&mut r, &mut |m| {
        if m.body.first() != Some(&AF_INET) {
            return;
        }
        let ok = match DEFAULTS.get(seen) {
            Some(&(pref, table)) => {
                m.ty == RTM_NEWRULE
                    && m.flags == NLM_F_MULTI
                    && m.body == expected(pref, table).body()
            }
            None => false,
        };
        seen += 1;
        if !ok && bad == 0 {
            bad = seen;
        }
    });
    (n, seen, bad)
}

fn rule_dump() -> bool {
    let mut t = T::new(b"NL_RULE_DUMP");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let (n, seen, bad) = dump(&mut nl, AF_INET);
    t.eq(b"inet dump", i64::from(n), 3);
    t.eq(b"inet rules", seen as i64, 3);
    t.eq(b"inet rule differs", bad as i64, 0);
    let (n, seen, bad) = dump(&mut nl, AF_UNSPEC);
    t.ok(b"unspec dump", n >= 3, i64::from(n));
    t.eq(b"unspec inet rules", seen as i64, 3);
    t.eq(b"unspec rule differs", bad as i64, 0);
    // Strict checking: only the family may be set
    let one: i32 = 1;

    sys_setsockopt(nl.fd, NETLINK_GET_STRICT_CHK, &one);
    let hdr = [AF_INET, 0, 0, 0, RT_TABLE_MAIN, 0, 0, 0, 0, 0, 0, 0];
    let mut r = Req::new(RTM_GETRULE, 0, &hdr);
    let n = nl.dump(&mut r, &mut |_| {});
    t.eq(b"strict table", i64::from(n), EINVAL);
    let (n, seen, _) = dump(&mut nl, AF_INET);
    t.eq(b"strict dump", i64::from(n), 3);
    t.eq(b"strict rules", seen as i64, 3);
    // The parent reports success
    !t.failed()
}

const RTM_DELRULE: u16 = 33;
const RTNLGRP_IPV4_RULE: i32 = 8;
const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_OIFNAME: u16 = 17;
const FRA_FWMARK: u16 = 10;
const FRA_UID_RANGE: u16 = 20;
const RTA_SRC: u16 = 2;
const RTA_TABLE: u16 = 15;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
const RTM_F_FIB_MATCH: u32 = 0x2000;
const FR_ACT_GOTO: u8 = 2;
/// An action without a meaning
const FR_ACT_RES3: u8 = 4;
const FR_ACT_BLACKHOLE: u8 = 6;
const FR_ACT_UNREACHABLE: u8 = 7;
const FR_ACT_PROHIBIT: u8 = 8;
const FIB_RULE_UNRESOLVED: u32 = 4;
const FIB_RULE_IIF_DETACHED: u32 = 8;
const EEXIST: i64 = -17;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const ENETUNREACH: i64 = -101;

/// NL_RULE_ENGINE, in a new network namespace
fn run_engine_tests() {
    crate::net::netlink::rtnl_ack::in_netns(b"NL_RULE_ENGINE", rule_engine);
}

/// struct fib_rule_hdr
pub fn frh(src_len: u8, dst_len: u8, table: u8, action: u8) -> [u8; 12] {
    [
        AF_INET, dst_len, src_len, 0, table, 0, 0, action, 0, 0, 0, 0,
    ]
}

/// RTM_NEWRULE / RTM_DELRULE: (header, priority, extra attributes)
pub fn rule_req(ty: u16, flags: u16, h: [u8; 12], pref: u32, f: &dyn Fn(&mut Req)) -> Req {
    let mut r = Req::new(ty, flags, &h);
    r.u32(FRA_PRIORITY, pref);
    f(&mut r);
    r
}

/// The dumped rule of priority `pref`: (flags, table, action, attribute
/// `attr`'s first 4 bytes as u32, or its length if shorter)
fn find_rule(nl: &mut Nl, pref: u32, attr: u16) -> Option<(u32, u32, u8, u32)> {
    let mut out = None;
    let mut r = Req::new(RTM_GETRULE, 0, &frh(0, 0, 0, 0));
    nl.dump(&mut r, &mut |m| {
        if m.body.first() != Some(&AF_INET) || m.attr_u32(12, FRA_PRIORITY).unwrap_or(0) != pref {
            return;
        }
        let a = m.attr(12, attr).map_or(0, |a| {
            if a.len() >= 4 {
                u32::from_ne_bytes([a[0], a[1], a[2], a[3]])
            } else {
                a.len() as u32
            }
        });
        let t = m.attr_u32(12, FRA_TABLE).unwrap_or(0);
        out = Some((m.u32_at(8), t, m.body[7], a));
    });
    out
}

/// "ip route get `dst` [from `src`] table lookup": the table of the
/// answer, or the error (without RTM_F_LOOKUP_TABLE Linux reports
/// main, checked once)
fn route_get(nl: &mut Nl, dst: [u8; 4], src: Option<[u8; 4]>) -> i64 {
    route_get_flags(nl, dst, src, RTM_F_LOOKUP_TABLE)
}

fn route_get_flags(nl: &mut Nl, dst: [u8; 4], src: Option<[u8; 4]>, flags: u32) -> i64 {
    let mut h = rtmsg(32, 0, 0, 0, 0);
    h[8..].copy_from_slice(&flags.to_ne_bytes());
    let mut r = Req::new(RTM_GETROUTE, 0, &h);
    r.attr(RTA_DST, &dst);
    if let Some(s) = src {
        r.attr(RTA_SRC, &s);
    }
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
                out = i64::from(m.attr_u32(12, RTA_TABLE).unwrap_or(0));
            }
        });
    }
    out
}

/// A route `dst/plen` through lo in `table`
fn lo_route(nl: &mut Nl, dst: [u8; 4], plen: u8, table: u32) -> i64 {
    let mut r = Req::new(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        &rtmsg(plen, 0, RTPROT_BOOT, RT_SCOPE_LINK, RTN_UNICAST),
    );
    r.attr(RTA_DST, &dst).u32(RTA_OIF, 1).u32(RTA_TABLE, table);
    i64::from(nl.ack(&mut r))
}

/// The next RTNLGRP_IPV4_RULE message's type and priority on `sub`
fn rule_event(sub: &Nl) -> (u16, u32) {
    if !wait_readable(sub.fd, 1000) {
        return (0, 0);
    }
    let buf = &mut *rxbuf();
    let n = sub.recv(buf, 0);
    let mut out = (0, 0);
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if out.0 == 0 {
                out = (m.ty, m.attr_u32(12, FRA_PRIORITY).unwrap_or(0));
            }
        });
    }
    out
}

fn rule_engine(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let (Some(mut nl), Some(sub)) = (Nl::open(), Nl::open()) else {
        t.ok(b"open", false, 0);
        return false;
    };
    let g = RTNLGRP_IPV4_RULE;

    let r = sys_setsockopt(sub.fd, NETLINK_ADD_MEMBERSHIP, &g);
    t.eq(b"subscribe", r, 0);
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);
    let ip = [10, 20, 0, 1];
    t.eq(
        b"addr",
        i64::from(addr(&mut nl, true, 1, ip, 32, NLM_F_CREATE)),
        0,
    );
    t.eq(b"route 100", lo_route(&mut nl, [10, 30, 0, 0], 24, 100), 0);
    t.eq(
        b"route default",
        lo_route(&mut nl, [10, 50, 0, 0], 24, 253),
        0,
    );
    // Table default is walked (rule 32767)
    t.eq(
        b"get default",
        route_get(&mut nl, [10, 50, 0, 9], None),
        253,
    );
    t.eq(
        b"get reports main",
        route_get_flags(&mut nl, [10, 50, 0, 9], None, 0),
        254,
    );
    t.eq(
        b"get no rule",
        route_get(&mut nl, [10, 30, 0, 5], Some(ip)),
        ENETUNREACH,
    );
    // from 10.20.0.0/16 lookup 100
    let ce = NLM_F_CREATE | NLM_F_EXCL;
    let src = |r: &mut Req| {
        r.attr(FRA_SRC, &[10, 20, 0, 0]).u32(FRA_TABLE, 100);
    };
    let mut r = rule_req(RTM_NEWRULE, ce, frh(16, 0, 0, FR_ACT_TO_TBL), 1000, &src);
    t.eq(b"add", i64::from(nl.ack(&mut r)), 0);
    t.ok(b"add event", rule_event(&sub) == (RTM_NEWRULE, 1000), 0);
    let mut r = rule_req(RTM_NEWRULE, ce, frh(16, 0, 0, FR_ACT_TO_TBL), 1000, &src);
    t.eq(b"excl", i64::from(nl.ack(&mut r)), EEXIST);
    let want = Some((0, 100, FR_ACT_TO_TBL, u32::from_ne_bytes([10, 20, 0, 0])));
    t.ok(b"dump", find_rule(&mut nl, 1000, FRA_SRC) == want, 0);
    t.eq(
        b"get from",
        route_get(&mut nl, [10, 30, 0, 5], Some(ip)),
        100,
    );
    // fibmatch looks up the same flow, source included
    t.eq(
        b"fibmatch from",
        route_get_flags(
            &mut nl,
            [10, 30, 0, 5],
            Some(ip),
            RTM_F_FIB_MATCH | RTM_F_LOOKUP_TABLE,
        ),
        100,
    );
    t.eq(
        b"fibmatch main",
        route_get_flags(&mut nl, [10, 30, 0, 5], Some(ip), RTM_F_FIB_MATCH),
        254,
    );
    t.eq(
        b"get not from",
        route_get(&mut nl, [10, 30, 0, 5], None),
        ENETUNREACH,
    );
    // Actions that end the lookup
    for (pref, act, d, want) in [
        (900, FR_ACT_UNREACHABLE, 40, ENETUNREACH),
        (901, FR_ACT_PROHIBIT, 41, EACCES),
        (902, FR_ACT_BLACKHOLE, 42, EINVAL),
    ] {
        let to = |r: &mut Req| {
            r.attr(FRA_DST, &[10, d, 0, 0]);
        };
        let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 16, 0, act), pref, &to);
        t.eq(b"add act", i64::from(nl.ack(&mut r)), 0);
        rule_event(&sub);
        t.eq(b"act", route_get(&mut nl, [10, d, 0, 1], None), want);
    }
    // goto: forward only, a target required, unresolved without one
    let gt = |target: u32| {
        move |r: &mut Req| {
            r.u32(FRA_GOTO, target);
        }
    };
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_GOTO), 500, &gt(400));
    t.eq(b"backward goto", i64::from(nl.ack(&mut r)), EINVAL);
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_GOTO), 500, &|_| {});
    t.eq(b"no target", i64::from(nl.ack(&mut r)), EINVAL);
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_GOTO), 500, &gt(600));
    t.eq(b"goto", i64::from(nl.ack(&mut r)), 0);
    rule_event(&sub);
    let f = find_rule(&mut nl, 500, FRA_GOTO).map_or(0, |x| x.0);
    t.eq(
        b"unresolved",
        i64::from(f & FIB_RULE_UNRESOLVED),
        i64::from(FIB_RULE_UNRESOLVED),
    );
    // A rule at the target resolves it: goto 600 -> unreachable
    let mut r = rule_req(
        RTM_NEWRULE,
        ce,
        frh(0, 0, 0, FR_ACT_UNREACHABLE),
        600,
        &|_| {},
    );
    t.eq(b"target", i64::from(nl.ack(&mut r)), 0);
    rule_event(&sub);
    let f = find_rule(&mut nl, 500, FRA_GOTO).map_or(-1, |x| i64::from(x.0));
    t.eq(b"resolved", f & i64::from(FIB_RULE_UNRESOLVED), 0);
    t.eq(
        b"goto jumps",
        route_get(&mut nl, [10, 30, 0, 5], Some(ip)),
        ENETUNREACH,
    );
    // Local routes still win (rule 0)
    t.eq(b"local first", route_get(&mut nl, ip, None), 255);
    let mut r = rule_req(RTM_DELRULE, 0, frh(0, 0, 0, 0), 600, &|_| {});
    t.eq(b"del target", i64::from(nl.ack(&mut r)), 0);
    t.ok(b"del event", rule_event(&sub) == (RTM_DELRULE, 600), 0);
    t.eq(
        b"goto falls through",
        route_get(&mut nl, [10, 30, 0, 5], Some(ip)),
        100,
    );
    let mut r = rule_req(RTM_DELRULE, 0, frh(0, 0, 0, 0), 600, &|_| {});
    t.eq(b"del again", i64::from(nl.ack(&mut r)), ENOENT);
    // A deletion is checked as an addition is: no backward goto, even
    // for a rule that is not there. The goto's target is not what a
    // rule is found by (rule_find).
    let mut r = rule_req(RTM_DELRULE, 0, frh(0, 0, 0, FR_ACT_GOTO), 650, &gt(640));
    t.eq(b"del backward", i64::from(nl.ack(&mut r)), EINVAL);
    let mut r = rule_req(RTM_DELRULE, 0, frh(0, 0, 0, FR_ACT_GOTO), 500, &gt(900));
    t.eq(b"del other target", i64::from(nl.ack(&mut r)), 0);
    rule_event(&sub);
    // An action the lookup does not know makes a rule all the same
    // (fib_newrule), and fails the lookups that come to it
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_RES3), 450, &|_| {});
    t.eq(b"unknown action", i64::from(nl.ack(&mut r)), 0);
    rule_event(&sub);
    t.eq(
        b"unknown action fails",
        route_get(&mut nl, [10, 30, 0, 5], Some(ip)),
        EINVAL,
    );
    let mut r = rule_req(RTM_DELRULE, 0, frh(0, 0, 0, 0), 450, &|_| {});
    t.eq(b"del unknown action", i64::from(nl.ack(&mut r)), 0);
    rule_event(&sub);
    // Interfaces by name; one that does not exist is detached
    let iif = |r: &mut Req| {
        r.attr(FRA_IIFNAME, b"nosuchdev0\0").u32(FRA_TABLE, 101);
    };
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_TO_TBL), 1100, &iif);
    t.eq(b"iif", i64::from(nl.ack(&mut r)), 0);
    let f = find_rule(&mut nl, 1100, FRA_IIFNAME).map_or(0, |x| x.0);
    let d = FIB_RULE_IIF_DETACHED;
    t.eq(b"detached", i64::from(f & d), i64::from(d));
    let oif = |r: &mut Req| {
        r.attr(FRA_OIFNAME, b"lo\0").u32(FRA_TABLE, 102);
    };
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_TO_TBL), 1101, &oif);
    t.eq(b"oif", i64::from(nl.ack(&mut r)), 0);
    let f = find_rule(&mut nl, 1101, FRA_OIFNAME).map_or(-1, |x| i64::from(x.0));
    t.eq(b"attached", f, 0);
    // A table-less lookup rule gets the first unused table
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_TO_TBL), 1200, &|_| {});
    t.eq(b"auto table", i64::from(nl.ack(&mut r)), 0);
    let tb = find_rule(&mut nl, 1200, FRA_TABLE).map_or(0, |x| x.1);
    t.eq(b"auto id", i64::from(tb), 1);
    // Delete by attributes, without a priority
    let mut r = Req::new(RTM_DELRULE, 0, &frh(16, 0, 0, FR_ACT_TO_TBL));
    r.attr(FRA_SRC, &[10, 20, 0, 0]).u32(FRA_TABLE, 100);
    t.eq(b"del by match", i64::from(nl.ack(&mut r)), 0);
    t.ok(b"gone", find_rule(&mut nl, 1000, FRA_SRC).is_none(), 0);
    !t.failed()
}

/// NL_RULE_SOCKET, in a new network namespace
fn run_socket_tests() {
    crate::net::netlink::rtnl_ack::in_netns(b"NL_RULE_SOCKET", rule_socket);
    crate::net::netlink::rtnl_ack::in_netns(b"NL_RULE_IPPROTO", rule_ipproto);
}

/// A route `dst/plen` through lo in `table` preferring source `src`
fn src_route(nl: &mut Nl, dst: [u8; 4], plen: u8, table: u32, src: [u8; 4]) -> i64 {
    let mut r = Req::new(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        &rtmsg(plen, 0, RTPROT_BOOT, RT_SCOPE_LINK, RTN_UNICAST),
    );
    r.attr(RTA_DST, &dst)
        .u32(RTA_OIF, 1)
        .u32(RTA_TABLE, table)
        .attr(RTA_PREFSRC, &src);
    i64::from(nl.ack(&mut r))
}

/// The source a UDP socket connected to `dst` gets, with SO_MARK
/// `mark` if nonzero
fn udp_src(dst: [u8; 4], mark: u32) -> [u8; 4] {
    use crate::net::sk::{close, connect, name, udp};
    let fd = udp();
    if mark != 0 {
        let m = mark as i32;
        sys_setsockopt(fd, SO_MARK, &m);
    }
    let src = if connect(fd, dst, 9) == 0 {
        name(fd).0
    } else {
        [0; 4]
    };
    close(fd);
    src
}

/// The protocol rules see of a raw send: the socket's, but with
/// IP_HDRINCL IPPROTO_RAW or an IP_PROTOCOL control message's (Linux
/// raw_sendmsg)
fn rule_ipproto(name: &'static [u8]) -> bool {
    use crate::net::{sk, socket::sockcm::send_cm_to};
    use hk_syscall::{IP_HDRINCL, IP_PROTOCOL, IP_TTL, SOCK_RAW, SOL_IP, sys_socket};
    const FRA_IP_PROTO: u16 = 22;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let a = [10, 60, 0, 1];
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);
    let r = addr(&mut nl, true, 1, a, 32, NLM_F_CREATE);
    t.eq(b"addr", i64::from(r), 0);
    t.eq(b"route", src_route(&mut nl, [10, 70, 0, 0], 24, 254, a), 0);
    let to = sk::sin([10, 70, 0, 5], 0);
    let fd = sys_socket(i32::from(AF_INET), SOCK_RAW, 253) as i32;
    let mut pkt = [0u8; 20];
    (pkt[0], pkt[8], pkt[9]) = (0x45, 1, 253);
    pkt[16..20].copy_from_slice(&[10, 70, 0, 5]);
    // No packet is of protocol `proto` to a rule; then each is
    for (pref, proto, own, hdr, hdr17) in [
        (100, 17u8, 20, 20, EACCES),
        (101, 255, 20, EACCES, EACCES),
        (102, 253, EACCES, EACCES, EACCES),
    ] {
        let ce = NLM_F_CREATE | NLM_F_EXCL;
        let f = |r: &mut Req| {
            r.attr(FRA_IP_PROTO, &[proto]);
        };
        let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_PROHIBIT), pref, &f);
        t.eq(b"rule", i64::from(nl.ack(&mut r)), 0);
        let mut go = |why: &[u8], hdrincl, ty, v: i32, want| {
            t.eq(b"hdrincl", sk::setint(fd, IP_HDRINCL, hdrincl), 0);
            let d = v.to_ne_bytes();
            let r = send_cm_to(fd, &pkt, Some(to), (SOL_IP, ty), &d);
            t.eq(why, r, want);
        };
        let (p, ttl) = (IP_PROTOCOL.name(), IP_TTL.name());
        go(b"own", 0, ttl, 1, own);
        go(b"own with message", 0, p, 17, own);
        go(b"header", 1, ttl, 1, hdr);
        go(b"header with message", 1, p, 17, hdr17);
        go(b"header of another", 1, p, 18, 20);
    }
    sk::close(fd);
    !t.failed()
}

/// Policy routing of a socket's traffic: an fwmark rule takes the
/// socket's SO_MARK, a uidrange rule its owner's uid (Linux
/// ip_route_connect with sk_mark and sk_uid); the table's route picks
/// the source
fn rule_socket(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let (a, b) = ([10, 60, 0, 1], [10, 60, 0, 2]);
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);
    t.eq(
        b"addr a",
        i64::from(addr(&mut nl, true, 1, a, 32, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"addr b",
        i64::from(addr(&mut nl, true, 1, b, 32, NLM_F_CREATE)),
        0,
    );
    let dst = [10, 70, 0, 0];
    t.eq(b"main route", src_route(&mut nl, dst, 24, 254, a), 0);
    t.eq(b"table route", src_route(&mut nl, dst, 24, 200, b), 0);
    let ce = NLM_F_CREATE | NLM_F_EXCL;
    let mark = |r: &mut Req| {
        r.u32(FRA_FWMARK, 7).u32(FRA_TABLE, 200);
    };
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_TO_TBL), 100, &mark);
    t.eq(b"fwmark rule", i64::from(nl.ack(&mut r)), 0);
    let uid = |r: &mut Req| {
        let mut u = [0u8; 8];
        u[..4].copy_from_slice(&1234u32.to_ne_bytes());
        u[4..].copy_from_slice(&1234u32.to_ne_bytes());
        r.attr(FRA_UID_RANGE, &u).u32(FRA_TABLE, 200);
    };
    let mut r = rule_req(RTM_NEWRULE, ce, frh(0, 0, 0, FR_ACT_TO_TBL), 101, &uid);
    t.eq(b"uid rule", i64::from(nl.ack(&mut r)), 0);
    let d = [10, 70, 0, 5];
    t.ok(b"plain", udp_src(d, 0) == a, 0);
    t.ok(b"marked", udp_src(d, 7) == b, 0);
    t.ok(b"other mark", udp_src(d, 8) == a, 0);
    // A socket made by uid 1234
    let pid = sys_fork();
    if pid == 0 {
        if hk_syscall::sys_setresuid(1234, 1234, 1234) != 0 {
            sys_exit(3);
        }
        sys_exit(if udp_src(d, 0) == b { 0 } else { 1 });
    }
    let st = wait_child(pid);
    t.eq(b"uid", i64::from(st), 0);
    !t.failed()
}
