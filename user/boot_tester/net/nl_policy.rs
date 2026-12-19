//! How requests' attributes are checked and what the errors tell, the
//! same on hk and Linux:
//!
//! - NL_POLICY: the first bad attribute in message order is reported,
//!   with its offset and its policy
//! - NL_GETLINK_STRICT: a single RTM_GETLINK with NETLINK_GET_STRICT_CHK

use hk_syscall::sys_setsockopt;

use crate::harness::T;
use crate::helpers::println;
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const SOL_NETLINK: i32 = 270;
const NETLINK_EXT_ACK: i32 = 11;
const RTM_SETLINK: u16 = 19;

const NLMSGERR_ATTR_OFFS: u16 = 2;
const NLMSGERR_ATTR_POLICY: u16 = 4;

// NL_POLICY_TYPE_ATTR_*
const TYPE: u16 = 1;
const MIN_S: u16 = 2;
const MAX_S: u16 = 3;
const MAX_LENGTH: u16 = 7;
// NL_ATTR_TYPE_*
const T_S32: i64 = 8;
const T_STRING: i64 = 11;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_NEW_IFINDEX: u16 = 49;
const IFLA_PERM_ADDRESS: u16 = 54;

const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;

pub fn run_tests() {
    println(b"=== Netlink Policy Tests ===");
    in_netns(b"NL_POLICY", policy);
    in_netns(b"NL_GETLINK_STRICT", getlink_strict);
}

fn opt(nl: &Nl, opt: i32) {
    let one = 1i32;
    sys_setsockopt(nl.fd, SOL_NETLINK, opt, (&raw const one).cast(), 4);
}

/// A nest's or an attribute's bytes as a message without a header
fn inner(b: Option<&[u8]>) -> Msg<'_> {
    Msg {
        ty: 0,
        flags: 0,
        seq: 0,
        pid: 0,
        body: b.unwrap_or_default(),
    }
}

fn val(m: &Msg, ty: u16) -> i64 {
    m.attr_u32(0, ty).map_or(-1, i64::from)
}

fn val64(m: &Msg, ty: u16) -> i64 {
    m.attr(0, ty)
        .and_then(|b| b.try_into().ok())
        .map_or(-1, i64::from_ne_bytes)
}

/// Send `r`: its error, the offset of the bad attribute (-1: none), and
/// the policy it failed to `f`
fn err(nl: &mut Nl, r: &mut Req, f: &mut dyn FnMut(&Msg)) -> (i64, i64) {
    r.set_flags(r.flags() | NLM_F_ACK);
    let seq = nl.send(r);
    let buf = rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut out = (-10000, -1);
    each_msg(&buf[..n], &mut |m| {
        if m.ty != NLMSG_ERROR || m.seq != seq {
            return;
        }
        out.0 = i64::from(m.error());
        // An error echoes the request, an ACK its header
        let tlvs = if out.0 == 0 {
            20
        } else {
            4 + ((m.u32_at(4) as usize + 3) & !3)
        };
        out.1 = m.attr_u32(tlvs, NLMSGERR_ATTR_OFFS).map_or(-1, i64::from);
        f(&inner(m.attr(tlvs, NLMSGERR_ATTR_POLICY)));
    });
    out
}

/// No one minds the policy
fn any(_: &Msg) {}

/// struct ifinfomsg of link `index` and type `ty`
fn ifinfo(ty: u16, index: i32) -> [u8; 16] {
    let mut h = [0; 16];
    h[2..4].copy_from_slice(&ty.to_ne_bytes());
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h
}

fn policy(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    opt(&nl, NETLINK_EXT_ACK);
    let link = || Req::new(RTM_SETLINK, 0, &ifinfo(0, 1));
    let long = [b'x'; 16];
    // Both are bad: the first one counts
    let mut r = link();
    r.u32(IFLA_MTU, 1500)
        .attr(IFLA_IFNAME, &long)
        .attr(IFLA_PERM_ADDRESS, &[0; 6]);
    let e = err(&mut nl, &mut r, &mut |p| {
        t.eq(b"name's type", val(p, TYPE), T_STRING);
        t.eq(b"name's length", val(p, MAX_LENGTH), 15);
    });
    t.eq(b"long name", e.0, ERANGE);
    t.eq(b"its offset", e.1, 16 + 16 + 8);
    let mut r = link();
    r.attr(IFLA_PERM_ADDRESS, &[0; 6]).attr(IFLA_IFNAME, &long);
    let e = err(&mut nl, &mut r, &mut |p| {
        t.eq(b"rejected has no policy", p.body.len() as i64, 0);
    });
    t.eq(b"rejected", e.0, EINVAL);
    t.eq(b"its offset", e.1, 16 + 16);
    // A range, of signed numbers
    let mut r = link();
    r.u32(IFLA_NEW_IFINDEX, 0);
    let e = err(&mut nl, &mut r, &mut |p| {
        t.eq(b"index type", val(p, TYPE), T_S32);
        t.eq(b"index min", val64(p, MIN_S), 1);
        t.eq(b"index max", val64(p, MAX_S), i32::MAX.into());
    });
    t.eq(b"index 0", e.0, ERANGE);
    // Checked before the device is looked for
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(0, 9999));
    r.attr(IFLA_MTU, &[1]);
    t.eq(
        b"short, no device",
        err(&mut nl, &mut r, &mut any).0,
        ERANGE,
    );
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(0, 9999));
    r.u32(IFLA_MTU, 1500);
    t.eq(b"no device", err(&mut nl, &mut r, &mut any).0, ENODEV);
    end(t)
}

/// Report in the child only what failed
fn end(t: T) -> bool {
    let ok = !t.failed();
    if !ok {
        t.done();
    }
    ok
}

fn getlink_strict(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let typed = || Req::new(RTM_GETLINK, 0, &ifinfo(772, 1));
    let mtu = || {
        let mut r = Req::new(RTM_GETLINK, 0, &ifinfo(0, 1));
        r.u32(IFLA_MTU, 1);
        r
    };
    let mut get = |r: &mut Req| {
        let seq = nl.send(r);
        let buf = rxbuf();
        let n = nl.recv(buf, 0).max(0) as usize;
        let mut e = -10000;
        each_msg(&buf[..n], &mut |m| {
            if m.seq == seq {
                e = if m.ty == NLMSG_ERROR {
                    i64::from(m.error())
                } else {
                    0
                };
            }
        });
        e
    };
    t.eq(b"type, lax", get(&mut typed()), 0);
    t.eq(b"attribute, lax", get(&mut mtu()), 0);
    let one = 1i32;
    let Some(nl2) = Nl::open() else {
        return false;
    };
    sys_setsockopt(
        nl2.fd,
        SOL_NETLINK,
        NETLINK_GET_STRICT_CHK,
        (&raw const one).cast(),
        4,
    );
    nl = nl2;
    let mut get = |r: &mut Req| err(&mut nl, r, &mut any).0;
    t.eq(b"type", get(&mut typed()), EINVAL);
    t.eq(b"attribute", get(&mut mtu()), EINVAL);
    end(t)
}
