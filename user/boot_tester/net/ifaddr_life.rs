//! IPv4 address lifetime (`IFA_CACHEINFO`) and `promote_secondaries` tests:
//!
//! - IFADDR_CACHEINFO: invalid lifetimes (`valid==0`, `prefered > valid`) ->
//!   `EINVAL`; finite lifetimes clear `IFA_F_PERMANENT`, deprecate on
//!   `prefered` expiry (`IFA_F_DEPRECATED`), and delete on `valid` expiry;
//!   `prefered == 0` starts deprecated; `NLM_F_REPLACE` to infinite restores
//!   `IFA_F_PERMANENT` and clears `IFA_F_DEPRECATED`.
//! - IFADDR_PROMOTE: with `promote_secondaries=0`, deleting primary removes
//!   all subnet secondaries; with `promote_secondaries=1`, deleting primary
//!   promotes the first secondary (clearing `IFA_F_SECONDARY` and updating
//!   the subnet route's `RTA_PREFSRC`).

use hk_syscall::{O_WRONLY, sys_close, sys_open, sys_write};

use crate::harness::T;
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const RTM_SETLINK: u16 = 19;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;
const NLM_F_REPLACE: u16 = 0x100;
const IFF_UP: u32 = 1 << 0;

const IFA_CACHEINFO: u16 = 6;
const IFA_FLAGS: u16 = 8;

const IFA_F_SECONDARY: u32 = 0x01;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_PERMANENT: u32 = 0x80;
const INFINITY_LIFE_TIME: u32 = 0xFFFF_FFFF;

const RTA_DST: u16 = 1;
const RTA_PREFSRC: u16 = 7;

const EINVAL: i64 = -22;

#[derive(Clone, Copy)]
struct AddrEntry {
    local: [u8; 4],
    flags: u32,
    pref: u32,
    valid: u32,
}

fn create_dummy_up(nl: &mut Nl, name_nul: &[u8]) -> Option<u32> {
    let mut li = [0u8; 32];
    let nla_len = 4 + 6; // "dummy\0"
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
    if idx == 0 {
        return None;
    }
    let mut up = Req::new(RTM_SETLINK, 0, &ifinfo(idx, IFF_UP, IFF_UP));
    if nl.ack(&mut up) != 0 {
        return None;
    }
    Some(idx)
}

fn add_addr_lft(
    nl: &mut Nl,
    idx: u32,
    ip: [u8; 4],
    prefixlen: u8,
    flags: u16,
    pref: u32,
    valid: u32,
) -> i64 {
    let mut ifa = [0u8; 8];
    ifa[0] = AF_INET;
    ifa[1] = prefixlen;
    ifa[4..8].copy_from_slice(&idx.to_ne_bytes());
    let mut ci = [0u8; 16];
    ci[0..4].copy_from_slice(&pref.to_ne_bytes());
    ci[4..8].copy_from_slice(&valid.to_ne_bytes());
    let mut r = Req::new(RTM_NEWADDR, flags, &ifa);
    r.attr(IFA_LOCAL, &ip)
        .attr(IFA_ADDRESS, &ip)
        .attr(IFA_CACHEINFO, &ci);
    i64::from(nl.ack(&mut r))
}

fn find_addr(nl: &mut Nl, idx: u32, ip: [u8; 4]) -> Option<AddrEntry> {
    let mut ifa = [0u8; 8];
    ifa[0] = AF_INET;
    let mut r = Req::new(RTM_GETADDR, NLM_F_DUMP, &ifa);
    let mut found = None;
    nl.dump(&mut r, &mut |m| {
        if m.ty != RTM_NEWADDR || m.body.len() < 8 {
            return;
        }
        let m_idx = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
        if m_idx != idx {
            return;
        }
        let local = match m.attr(8, IFA_LOCAL).or_else(|| m.attr(8, IFA_ADDRESS)) {
            Some(b) if b.len() >= 4 => [b[0], b[1], b[2], b[3]],
            _ => return,
        };
        if local != ip {
            return;
        }
        let flags = m
            .attr(8, IFA_FLAGS)
            .and_then(|b| (b.len() >= 4).then(|| u32::from_ne_bytes([b[0], b[1], b[2], b[3]])))
            .unwrap_or(u32::from(m.body[2]));
        let (pref, valid) = m
            .attr(8, IFA_CACHEINFO)
            .and_then(|b| {
                (b.len() >= 8).then(|| {
                    (
                        u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
                        u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
                    )
                })
            })
            .unwrap_or((INFINITY_LIFE_TIME, INFINITY_LIFE_TIME));
        found = Some(AddrEntry {
            local,
            flags,
            pref,
            valid,
        });
    });
    found
}

fn get_route_prefsrc(nl: &mut Nl, dst: [u8; 4]) -> Option<[u8; 4]> {
    let mut rt = [0u8; 12];
    rt[0] = AF_INET;
    rt[1] = 32;
    let mut r = Req::new(RTM_GETROUTE, 0, &rt);
    r.attr(RTA_DST, &dst);
    let seq = nl.send(&mut r);
    let buf = rxbuf();
    let n = nl.recv(buf, 0);
    let mut out = None;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq == seq && m.ty == RTM_NEWROUTE && m.body.len() >= 12 {
                if let Some(p) = m.attr(12, RTA_PREFSRC) {
                    if p.len() >= 4 {
                        out = Some([p[0], p[1], p[2], p[3]]);
                    }
                }
            }
        });
    }
    out
}

fn write_sysctl(path_nul: &[u8], val: &[u8]) -> bool {
    let fd = sys_open(path_nul.as_ptr(), O_WRONLY, 0);
    if fd < 0 {
        return false;
    }
    let w = sys_write(fd as u64, val.as_ptr(), val.len() as u64);
    let _ = sys_close(fd as u64);
    w == val.len() as i64
}

fn test_cacheinfo(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let Some(idx) = create_dummy_up(&mut nl, b"life0\0") else {
        t.ok(b"dummy", false, 0);
        return false;
    };

    // Invalid lifetimes -> EINVAL.
    t.eq(
        b"valid 0",
        add_addr_lft(&mut nl, idx, [10, 203, 0, 1], 24, NLM_F_CREATE, 0, 0),
        EINVAL,
    );
    t.eq(
        b"pref > valid",
        add_addr_lft(&mut nl, idx, [10, 203, 0, 1], 24, NLM_F_CREATE, 10, 5),
        EINVAL,
    );

    // prefered == 0 starts immediately deprecated, non-permanent; replace to
    // infinite restores IFA_F_PERMANENT and clears IFA_F_DEPRECATED.
    let ip_dep = [10, 203, 0, 2];
    t.eq(
        b"add dep",
        add_addr_lft(&mut nl, idx, ip_dep, 24, NLM_F_CREATE, 0, 30),
        0,
    );
    if let Some(e) = find_addr(&mut nl, idx, ip_dep) {
        t.ok(
            b"starts deprecated",
            (e.flags & IFA_F_DEPRECATED) != 0,
            e.flags as i64,
        );
        t.ok(
            b"not permanent",
            (e.flags & IFA_F_PERMANENT) == 0,
            e.flags as i64,
        );
        t.eq(b"pref 0", e.pref as i64, 0);
        t.ok(b"valid <= 30", e.valid > 0 && e.valid <= 30, e.valid as i64);
    } else {
        t.ok(b"find dep", false, 0);
    }
    t.eq(
        b"replace inf",
        add_addr_lft(
            &mut nl,
            idx,
            ip_dep,
            24,
            NLM_F_CREATE | NLM_F_REPLACE,
            INFINITY_LIFE_TIME,
            INFINITY_LIFE_TIME,
        ),
        0,
    );
    if let Some(e) = find_addr(&mut nl, idx, ip_dep) {
        t.ok(
            b"now permanent",
            (e.flags & IFA_F_PERMANENT) != 0,
            e.flags as i64,
        );
        t.ok(
            b"not deprecated",
            (e.flags & IFA_F_DEPRECATED) == 0,
            e.flags as i64,
        );
        t.eq(b"valid inf", e.valid as i64, INFINITY_LIFE_TIME as i64);
    } else {
        t.ok(b"find inf", false, 0);
    }

    // Short temporary address: prefered=1s, valid=2s -> deprecates, then expires.
    let ip_tmp = [10, 203, 1, 1];
    t.eq(
        b"add temp",
        add_addr_lft(&mut nl, idx, ip_tmp, 24, NLM_F_CREATE, 1, 2),
        0,
    );
    if let Some(e) = find_addr(&mut nl, idx, ip_tmp) {
        t.ok(
            b"temp !perm",
            (e.flags & IFA_F_PERMANENT) == 0,
            e.flags as i64,
        );
        t.ok(
            b"temp !dep initially",
            (e.flags & IFA_F_DEPRECATED) == 0,
            e.flags as i64,
        );
        t.ok(b"temp valid <= 2", e.valid <= 2, e.valid as i64);
    } else {
        t.ok(b"find temp", false, 0);
    }

    let mut saw_dep = false;
    let mut expired = false;
    for _ in 0..80 {
        match find_addr(&mut nl, idx, ip_tmp) {
            Some(e) => {
                if e.flags & IFA_F_DEPRECATED != 0 {
                    saw_dep = true;
                }
            }
            None => {
                expired = true;
                break;
            }
        }
        msleep(100);
    }
    t.ok(b"temp deprecated", saw_dep, 0);
    t.ok(b"temp expired", expired, 0);

    !t.failed()
}

fn test_promote(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let Some(idx) = create_dummy_up(&mut nl, b"prom0\0") else {
        t.ok(b"dummy", false, 0);
        return false;
    };

    // Default promote_secondaries=0: deleting primary deletes secondaries too.
    t.eq(
        b"add p0",
        i64::from(addr(&mut nl, true, idx, [10, 204, 0, 1], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"add s0a",
        i64::from(addr(&mut nl, true, idx, [10, 204, 0, 2], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"add s0b",
        i64::from(addr(&mut nl, true, idx, [10, 204, 0, 3], 24, NLM_F_CREATE)),
        0,
    );
    if let (Some(p), Some(s)) = (
        find_addr(&mut nl, idx, [10, 204, 0, 1]),
        find_addr(&mut nl, idx, [10, 204, 0, 2]),
    ) {
        t.ok(
            b"p0 primary",
            (p.flags & IFA_F_SECONDARY) == 0,
            p.flags as i64,
        );
        t.ok(
            b"s0a secondary",
            (s.flags & IFA_F_SECONDARY) != 0,
            s.flags as i64,
        );
    }
    t.eq(
        b"del p0",
        i64::from(addr(&mut nl, false, idx, [10, 204, 0, 1], 24, 0)),
        0,
    );
    t.ok(
        b"p0 gone",
        find_addr(&mut nl, idx, [10, 204, 0, 1]).is_none(),
        0,
    );
    t.ok(
        b"s0a gone",
        find_addr(&mut nl, idx, [10, 204, 0, 2]).is_none(),
        0,
    );
    t.ok(
        b"s0b gone",
        find_addr(&mut nl, idx, [10, 204, 0, 3]).is_none(),
        0,
    );

    // Enable promote_secondaries=1 on prom0.
    t.ok(
        b"enable promote",
        write_sysctl(
            b"/proc/sys/net/ipv4/conf/prom0/promote_secondaries\0",
            b"1\n",
        ),
        0,
    );
    t.eq(
        b"add p1",
        i64::from(addr(&mut nl, true, idx, [10, 204, 1, 1], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"add s1a",
        i64::from(addr(&mut nl, true, idx, [10, 204, 1, 2], 24, NLM_F_CREATE)),
        0,
    );
    t.eq(
        b"add s1b",
        i64::from(addr(&mut nl, true, idx, [10, 204, 1, 3], 24, NLM_F_CREATE)),
        0,
    );

    // Deleting p1 promotes s1a to primary and keeps s1b secondary.
    t.eq(
        b"del p1",
        i64::from(addr(&mut nl, false, idx, [10, 204, 1, 1], 24, 0)),
        0,
    );
    t.ok(
        b"p1 gone",
        find_addr(&mut nl, idx, [10, 204, 1, 1]).is_none(),
        0,
    );
    if let Some(e) = find_addr(&mut nl, idx, [10, 204, 1, 2]) {
        t.ok(
            b"s1a promoted",
            (e.flags & IFA_F_SECONDARY) == 0,
            e.flags as i64,
        );
    } else {
        t.ok(b"s1a kept", false, 0);
    }
    if let Some(e) = find_addr(&mut nl, idx, [10, 204, 1, 3]) {
        t.ok(
            b"s1b still sec",
            (e.flags & IFA_F_SECONDARY) != 0,
            e.flags as i64,
        );
    } else {
        t.ok(b"s1b kept", false, 0);
    }
    t.ok(
        b"prefsrc s1a",
        get_route_prefsrc(&mut nl, [10, 204, 1, 50]) == Some([10, 204, 1, 2]),
        0,
    );

    // Deleting promoted s1a promotes s1b.
    t.eq(
        b"del s1a",
        i64::from(addr(&mut nl, false, idx, [10, 204, 1, 2], 24, 0)),
        0,
    );
    if let Some(e) = find_addr(&mut nl, idx, [10, 204, 1, 3]) {
        t.ok(
            b"s1b promoted",
            (e.flags & IFA_F_SECONDARY) == 0,
            e.flags as i64,
        );
    } else {
        t.ok(b"s1b kept 2", false, 0);
    }
    t.ok(
        b"prefsrc s1b",
        get_route_prefsrc(&mut nl, [10, 204, 1, 50]) == Some([10, 204, 1, 3]),
        0,
    );

    !t.failed()
}

pub fn run_tests() {
    crate::helpers::println(b"=== Address Lifetime & Promote Secondaries Tests ===");
    crate::net::vdev::ensure_vdev_modules();
    in_netns(b"IFADDR_CACHEINFO", test_cacheinfo);
    in_netns(b"IFADDR_PROMOTE", test_promote);
}
