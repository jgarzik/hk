//! How requests' attributes are checked and what the errors tell, the
//! same on hk and Linux:
//!
//! - NL_POLICY: the first bad attribute in message order is reported,
//!   with its offset and its policy
//! - NL_GETLINK_STRICT: a single RTM_GETLINK with NETLINK_GET_STRICT_CHK
//! - GENL_CHECKS: generic netlink requests against their operation's
//!   policy
//! - GENL_POLICY: CTRL_CMD_GETPOLICY

use hk_syscall::{SOCK_RAW, sys_setsockopt, sys_socket};

use crate::harness::T;
use crate::helpers::println;
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const SOL_NETLINK: i32 = 270;
const NETLINK_EXT_ACK: i32 = 11;
const NETLINK_GENERIC: i32 = 16;
const RTM_SETLINK: u16 = 19;
const NLA_F_NESTED: u16 = 1 << 15;

const NLMSGERR_ATTR_OFFS: u16 = 2;
const NLMSGERR_ATTR_POLICY: u16 = 4;

// NL_POLICY_TYPE_ATTR_*
const TYPE: u16 = 1;
const MIN_S: u16 = 2;
const MAX_S: u16 = 3;
const MAX_LENGTH: u16 = 7;
const IDX: u16 = 8;
const MAXTYPE: u16 = 9;
const MASK: u16 = 12;
// NL_ATTR_TYPE_*
const T_U32: i64 = 4;
const T_S32: i64 = 8;
const T_STRING: i64 = 11;
const T_NUL_STRING: i64 = 12;
const T_NESTED: i64 = 13;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_NEW_IFINDEX: u16 = 49;
const IFLA_PERM_ADDRESS: u16 = 54;

const CTRL: u16 = 16;
const GETFAMILY: u8 = 3;
const GETPOLICY: u8 = 10;
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;
const CTRL_OPS: u16 = 6;
const CTRL_POLICY: u16 = 8;
const CTRL_OP_POLICY: u16 = 9;
const CTRL_OP: u16 = 10;
const HASPOL: u32 = 8;

const STRSET_GET: u8 = 1;
const LINKINFO_GET: u8 = 2;

const ENOENT: i64 = -2;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;
const EOPNOTSUPP: i64 = -95;

pub fn run_tests() {
    println(b"=== Netlink Policy Tests ===");
    in_netns(b"NL_POLICY", policy);
    in_netns(b"NL_GETLINK_STRICT", getlink_strict);
    in_netns(b"GENL_CHECKS", genl_checks);
    in_netns(b"GENL_POLICY", genl_policy);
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

fn genl() -> Option<Nl> {
    let fd = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC) as i32;
    let nl = (fd >= 0).then(|| Nl::from_fd(fd))?;
    opt(&nl, NETLINK_EXT_ACK);
    Some(nl)
}

fn greq(fam: u16, cmd: u8) -> Req {
    Req::new(fam, 0, &[cmd, 1, 0, 0])
}

/// The number of family `name`, 0 if there is none
fn family(nl: &mut Nl, name: &[u8]) -> u16 {
    let mut r = greq(CTRL, GETFAMILY);
    r.attr(FAMILY_NAME, name);
    nl.send(&mut r);
    let buf = rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut id = 0;
    each_msg(&buf[..n], &mut |m| {
        if let Some(&[a, b]) = m.attr(4, FAMILY_ID) {
            id = u16::from_ne_bytes([a, b]);
        }
    });
    id
}

/// An attribute holding `b`, as bytes, in `out`
fn nest<'a>(out: &'a mut [u8; 64], ty: u16, b: &[u8]) -> &'a [u8] {
    let len = 4 + b.len();
    out[..2].copy_from_slice(&(len as u16).to_ne_bytes());
    out[2..4].copy_from_slice(&ty.to_ne_bytes());
    out[4..len].copy_from_slice(b);
    &out[..(len + 3) & !3]
}

fn genl_checks(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = genl() else {
        return false;
    };
    let eth = family(&mut nl, b"ethtool\0");
    t.ok(b"ethtool", eth > CTRL, eth.into());
    const HDR: u16 = 1 | NLA_F_NESTED;
    let mut b = [0; 64];
    let mut run = |r: &mut Req| err(&mut nl, r, &mut any).0;

    let mut r = greq(eth, LINKINFO_GET);
    t.eq(b"no header", run(&mut r), EINVAL);
    r.attr(HDR, &[]);
    t.eq(b"no device named", run(&mut r), EINVAL);
    let lo = [8, 0, 1, 0, 1, 0, 0, 0];
    let mut r = greq(eth, LINKINFO_GET);
    r.attr(HDR, &lo).u32(2, 1);
    t.eq(b"unknown attribute", run(&mut r), EINVAL);
    let mut r = greq(eth, LINKINFO_GET);
    r.attr(1, &lo);
    t.eq(b"nest flag missing", run(&mut r), EINVAL);
    let mut r = greq(eth, LINKINFO_GET);
    r.attr(HDR, nest(&mut b, 3, &0x80u32.to_ne_bytes()));
    t.eq(b"unknown flag", run(&mut r), EINVAL);
    let mut r = greq(eth, LINKINFO_GET);
    r.attr(HDR, nest(&mut b, 1, &9999u32.to_ne_bytes()));
    t.eq(b"no such device", run(&mut r), ENODEV);

    let set = |id: u32| {
        let (mut x, mut y) = ([0; 64], [0; 64]);
        let one = nest(&mut x, 1, &id.to_ne_bytes());
        let mut r = greq(eth, STRSET_GET);
        // Linux 6.8 wants a header, if an empty one
        r.attr(HDR, &[]);
        r.attr(2 | NLA_F_NESTED, nest(&mut y, 1 | NLA_F_NESTED, one));
        r
    };
    t.eq(b"unknown string set", run(&mut set(1000)), EOPNOTSUPP);

    t.eq(b"unknown command", run(&mut greq(CTRL, 60)), EOPNOTSUPP);
    let mut r = Req::new(CTRL, 0, &[60, 1, 1, 0]);
    t.eq(b"reserved bits", run(&mut r), EINVAL);
    t.eq(b"dump only", run(&mut greq(CTRL, GETPOLICY)), EOPNOTSUPP);

    // A dump does not mind a device, if there is one
    let mut r = greq(eth, LINKINFO_GET);
    r.attr(HDR, nest(&mut b, 1, &9999u32.to_ne_bytes()));
    t.eq(
        b"dump, no such device",
        nl.dump(&mut r, &mut any).into(),
        ENODEV,
    );
    end(t)
}

fn genl_policy(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = genl() else {
        return false;
    };
    let eth = family(&mut nl, b"ethtool\0");

    // Each command says whether it has a policy
    let mut r = greq(CTRL, GETFAMILY);
    r.attr(FAMILY_ID, &CTRL.to_ne_bytes());
    nl.send(&mut r);
    let buf = rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    each_msg(&buf[..n], &mut |m| {
        let ops = inner(m.attr(4, CTRL_OPS));
        let first = inner(ops.attr(0, 1));
        t.eq(b"first command", val(&first, 1), GETFAMILY.into());
        t.eq(
            b"its flags",
            val(&first, 2) & i64::from(HASPOL),
            HASPOL.into(),
        );
    });

    // One command: what it uses, then the policy and the one in it
    let mut r = greq(CTRL, GETPOLICY);
    r.attr(FAMILY_ID, &eth.to_ne_bytes())
        .u32(CTRL_OP, LINKINFO_GET.into());
    let (mut ops, mut seen) = (0, 0u32);
    let n = nl.dump(&mut r, &mut |m| {
        if let Some(o) = m.attr(4, CTRL_OP_POLICY) {
            ops += 1;
            let o = inner(Some(o));
            let o = inner(o.attr(0, LINKINFO_GET.into()));
            t.eq(b"do", val(&o, 1), 0);
            t.eq(b"dump", val(&o, 2), 0);
        }
        let p = inner(m.attr(4, CTRL_POLICY));
        let (outer, hdr) = (inner(p.attr(0, 0)), inner(p.attr(0, 1)));
        if let Some(a) = outer.attr(0, 1) {
            seen |= 1;
            let a = inner(Some(a));
            t.eq(b"header type", val(&a, TYPE), T_NESTED);
            t.eq(b"header policy", val(&a, IDX), 1);
            t.eq(b"header's last", val(&a, MAXTYPE), 3);
        }
        if let Some(a) = hdr.attr(0, 1) {
            seen |= 2;
            t.eq(b"index type", val(&inner(Some(a)), TYPE), T_U32);
        }
        if let Some(a) = hdr.attr(0, 2) {
            seen |= 4;
            let a = inner(Some(a));
            t.eq(b"name type", val(&a, TYPE), T_NUL_STRING);
            t.eq(b"name length", val(&a, MAX_LENGTH), 127);
        }
        if let Some(a) = hdr.attr(0, 3) {
            seen |= 8;
            t.eq(b"flags mask", val64(&inner(Some(a)), MASK) & 3, 3);
        }
    });
    t.eq(b"messages", n.into(), 5);
    t.eq(b"operations", ops, 1);
    t.eq(b"policies", seen.into(), 15);

    // A whole family
    let mut r = greq(CTRL, GETPOLICY);
    r.attr(FAMILY_NAME, b"nlctrl\0");
    let mut ops = 0;
    let n = nl.dump(&mut r, &mut |m| {
        ops += i64::from(m.attr(4, CTRL_OP_POLICY).is_some());
    });
    t.eq(b"nlctrl's operations", ops, 2);
    t.eq(b"nlctrl's attributes", i64::from(n) - ops, 5);

    let mut e = |r: &mut Req| i64::from(nl.dump(r, &mut any));
    t.eq(b"no family named", e(&mut greq(CTRL, GETPOLICY)), EINVAL);
    let mut r = greq(CTRL, GETPOLICY);
    r.attr(FAMILY_NAME, b"nosuch\0");
    t.eq(b"no such family", e(&mut r), ENOENT);
    let mut r = greq(CTRL, GETPOLICY);
    r.attr(FAMILY_ID, &CTRL.to_ne_bytes()).u32(CTRL_OP, 60);
    t.eq(b"no such command", e(&mut r), ENOENT);
    end(t)
}
