//! What ethtool tells of virtual devices, over ioctl and netlink, and
//! the limits of network sysctls
//!
//! - ETHTOOL_VDEV: dummy has no link, message level or statistics; veth
//!   is a 10000 Mb/s full duplex twisted pair; a device that is down has
//!   no link, whatever its carrier.
//! - ETHNL_DUMP_DEV: a dump request may name a device, which must exist
//!   and is ignored.
//! - ETHNL_STRSET: shared string sets without a device, its own for one;
//!   EINVAL for a device's without one, EOPNOTSUPP for an unknown set.
//! - ETHNL_FEATURES_HW: the changeable features come with a mask.
//! - NET_SYSCTL_BOUNDS, PROC_ROUTE_METRIC.

use core::ffi::CStr;
use hk_syscall::{AF_INET, Deep, IfReq, SOCK_DGRAM, cmds, sys_close, sys_ioctl_deep, sys_socket};

use crate::harness::T;
use crate::helpers::host_mode;
use crate::net::genetlink::{
    ReqBuf, for_each_attr, genl_open, genl_recv_dump, genl_recv_one, genl_send,
};
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;
use crate::net::vdev::{create_dummy_req, create_veth_req};
use crate::proc::sysctl::{read_file, write_file};

// SAFETY: numbers and arguments as in Linux include/uapi/linux/sockios.h
cmds! {
    unsafe Ioctl {
        SIOCETHTOOL = 0x8946 => Deep<IfReq>;
    }
}
const ETHTOOL_GMSGLVL: u32 = 0x7;
const ETHTOOL_GLINK: u32 = 0xa;
const ETHTOOL_GSTATS: u32 = 0x1d;
const ETHTOOL_GLINKSETTINGS: u32 = 0x4c;
const EINVAL: i64 = -22;
const ENODEV: i64 = -19;
const EOPNOTSUPP: i64 = -95;

const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
const NESTED: u16 = 1 << 15;

const STRSET_GET: u8 = 1;
const LINKSTATE_GET: u8 = 6;
const DEBUG_GET: u8 = 7;
const FEATURES_GET: u8 = 11;
const HEADER_DEV_NAME: u16 = 2;
const HEADER_FLAGS: u16 = 3;
const COMPACT_BITSETS: u32 = 1;
const LINKSTATE_LINK: u16 = 2;
const STRSET_STRINGSETS: u16 = 2;
const STRSET_COUNTS_ONLY: u16 = 3;
const FEATURES_HW: u16 = 2;
const FEATURES_ACTIVE: u16 = 4;
const BITSET_NOMASK: u16 = 1;
const BITSET_MASK: u16 = 5;
const SS_STATS: u32 = 1;
const SS_FEATURES: u32 = 4;
const SS_LINK_MODES: u32 = 9;

pub fn run_tests() {
    in_netns(b"ETHTOOL_VDEV", vdev);
    in_netns(b"ETHNL_DUMP_DEV", dump_dev);
    in_netns(b"ETHNL_STRSET", strset);
    in_netns(b"ETHNL_FEATURES_HW", features_hw);
    in_netns(b"NET_SYSCTL_BOUNDS", sysctl_bounds);
    in_netns(b"PROC_ROUTE_METRIC", route_metric);
}

/// SIOCETHTOOL on `name` with the command and data in `data`
fn ioctl(name: &[u8], data: &mut [u8]) -> i64 {
    let fd = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    ifr[16..24].copy_from_slice(&(data.as_mut_ptr() as u64).to_ne_bytes());
    // SAFETY: `data` is as long as its ethtool command says
    let r = unsafe { sys_ioctl_deep(fd, SIOCETHTOOL, &mut ifr) };
    sys_close(fd as u64);
    r
}

/// A struct ethtool_value command: its value, or the error
fn value(name: &[u8], cmd: u32) -> i64 {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&cmd.to_ne_bytes());
    match ioctl(name, &mut v) {
        0 => i64::from(u32::from_ne_bytes([v[4], v[5], v[6], v[7]])),
        e => e,
    }
}

/// ETHTOOL_GLINKSETTINGS: (speed, duplex, port, autoneg)
fn settings(name: &[u8]) -> Result<(u32, u8, u8, u8), i64> {
    let mut b = [0u8; 48 + 3 * 16 * 4];
    b[..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
    let r = ioctl(name, &mut b);
    if r != 0 {
        return Err(r);
    }
    // The number of mask words the kernel wants, negated
    let n = (b[15] as i8).wrapping_neg() as u8;
    b.fill(0);
    b[..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
    b[15] = n;
    match ioctl(name, &mut b) {
        0 => Ok((
            u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
            b[8],
            b[9],
            b[11],
        )),
        e => Err(e),
    }
}

fn vdev(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"dummy", create_dummy_req(&mut nl, b"ed0\0"), 0);
    let r = create_veth_req(&mut nl, b"ev0\0", b"ev1\0", None);
    t.eq(b"veth", r, 0);
    t.eq(b"dummy GLINK", value(b"ed0", ETHTOOL_GLINK), EOPNOTSUPP);
    t.eq(b"dummy GMSGLVL", value(b"ed0", ETHTOOL_GMSGLVL), EOPNOTSUPP);
    t.eq(b"dummy GSTATS", value(b"ed0", ETHTOOL_GSTATS), EOPNOTSUPP);
    t.eq(b"veth GMSGLVL", value(b"ev0", ETHTOOL_GMSGLVL), EOPNOTSUPP);
    t.ok(
        b"dummy settings",
        settings(b"ed0") == Err(EOPNOTSUPP),
        settings(b"ed0").map_or_else(|e| e, |_| 0),
    );
    // 10000 Mb/s, DUPLEX_FULL, PORT_TP, no autonegotiation
    let s = settings(b"ev0");
    let speed = s.map_or_else(|e| e, |v| i64::from(v.0));
    t.ok(b"veth settings", s == Ok((10000, 1, 0, 0)), speed);
    // The loopback device always has a carrier
    t.eq(b"lo down", value(b"lo", ETHTOOL_GLINK), 0);
    t.eq(b"lo down, netlink", linkstate(b"lo"), 0);
    let lo = super::index(&mut nl, b"lo\0");
    t.eq(b"up", i64::from(set_link_up(&mut nl, lo, true)), 0);
    t.eq(b"lo up", value(b"lo", ETHTOOL_GLINK), 1);
    t.eq(b"lo up, netlink", linkstate(b"lo"), 1);
    t.eq(b"dummy, netlink", linkstate(b"ed0"), NO_LINK);
    let r = ask(DEBUG_GET, 0, &|r| dev_hdr(r, b"ev0", 0), &mut |_, _| {});
    t.eq(b"veth DEBUG_GET", r, EOPNOTSUPP);
    !t.failed()
}

/// Append a nested attribute made of `(type, data)` pairs
fn nest(r: &mut ReqBuf, ty: u16, attrs: &[(u16, &[u8])]) {
    let mut b = [0u8; 96];
    let mut n = 0;
    for (ty, d) in attrs {
        b[n..n + 2].copy_from_slice(&(4 + d.len() as u16).to_ne_bytes());
        b[n + 2..n + 4].copy_from_slice(&ty.to_ne_bytes());
        b[n + 4..n + 4 + d.len()].copy_from_slice(d);
        n += (4 + d.len() + 3) & !3;
    }
    r.attr(ty | NESTED, &b[..n]);
}

/// A request header naming a device (none if empty)
fn dev_hdr(r: &mut ReqBuf, name: &[u8], flags: u32) {
    let mut z = [0u8; 16];
    z[..name.len()].copy_from_slice(name);
    let flags = flags.to_ne_bytes();
    let attrs = [
        (HEADER_FLAGS, &flags[..]),
        (HEADER_DEV_NAME, &z[..=name.len()]),
    ];
    nest(r, 1, &attrs[..if name.is_empty() { 1 } else { 2 }]);
}

/// The ethtool family's id
fn family(fd: i32) -> u16 {
    let mut req = ReqBuf::new(GENL_ID_CTRL, 1, 1, CTRL_CMD_GETFAMILY, 2);
    req.attr_cstr(CTRL_ATTR_FAMILY_NAME, b"ethtool");
    genl_send(fd, req.finish());
    let mut id = 0;
    let _ = genl_recv_one(fd, |_, attrs| {
        for_each_attr(attrs, |ty, d| {
            if ty == CTRL_ATTR_FAMILY_ID {
                id = u16::from_ne_bytes([d[0], d[1]]);
            }
        });
    });
    id
}

/// Send an ethtool request built by `build`, call `f` for each attribute
/// of each reply: the number of replies, or the error
fn ask(cmd: u8, flags: u16, build: &dyn Fn(&mut ReqBuf), f: &mut dyn FnMut(u16, &[u8])) -> i64 {
    let fd = genl_open();
    let id = family(fd);
    let mut req = ReqBuf::new(id, 1 | flags, 2, cmd, 1);
    build(&mut req);
    genl_send(fd, req.finish());
    let r = if flags & NLM_F_DUMP != 0 {
        genl_recv_dump(fd, |_, a| for_each_attr(a, |ty, d| f(ty, d))).map(|n| n as i64)
    } else {
        genl_recv_one(fd, |_, a| for_each_attr(a, |ty, d| f(ty, d))).map(i64::from)
    };
    sys_close(fd as u64);
    r.unwrap_or_else(i64::from)
}

/// The reply had no ETHTOOL_A_LINKSTATE_LINK
const NO_LINK: i64 = 2;

/// LINKSTATE_GET of `name`: its link, or the error
fn linkstate(name: &[u8]) -> i64 {
    let mut link = NO_LINK;
    let r = ask(LINKSTATE_GET, 0, &|r| dev_hdr(r, name, 0), &mut |ty, d| {
        if ty == LINKSTATE_LINK {
            link = i64::from(d[0]);
        }
    });
    if r == 1 { link } else { r }
}

fn dump_dev(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"dummy", create_dummy_req(&mut nl, b"ed0\0"), 0);
    let dump = |dev: &[u8]| {
        ask(
            LINKSTATE_GET,
            NLM_F_DUMP,
            &|r| dev_hdr(r, dev, 0),
            &mut |_, _| {},
        )
    };
    let all = dump(b"");
    t.ok(b"all", all >= 2, all);
    t.eq(b"naming a device", dump(b"lo"), all);
    t.eq(b"naming none there is", dump(b"nosuch0"), ENODEV);
    !t.failed()
}

/// STRSET_GET for a device (none if empty) and one set (none if None):
/// the sets in the reply as a bit mask, or the error
fn strsets(dev: &[u8], set: Option<u32>) -> i64 {
    let mut got = 0i64;
    let r = ask(
        STRSET_GET,
        0,
        &|r| {
            dev_hdr(r, dev, 0);
            if let Some(id) = set {
                // STRINGSETS { STRINGSET { ID } }
                let mut s = [0u8; 8];
                s[..2].copy_from_slice(&8u16.to_ne_bytes());
                s[2..4].copy_from_slice(&1u16.to_ne_bytes());
                s[4..].copy_from_slice(&id.to_ne_bytes());
                nest(r, STRSET_STRINGSETS, &[(1 | NESTED, &s)]);
            }
            r.attr(STRSET_COUNTS_ONLY, &[]);
        },
        &mut |ty, d| {
            if ty == STRSET_STRINGSETS {
                for_each_attr(d, |_, set| {
                    for_each_attr(set, |ty, d| {
                        if ty == 1 {
                            got |= 1 << d[0];
                        }
                    });
                });
            }
        },
    );
    if r == 1 { got } else { r }
}

fn strset(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let r = create_veth_req(&mut nl, b"ev0\0", b"ev1\0", None);
    t.eq(b"veth", r, 0);
    let own = 1i64 << SS_STATS;
    let shared = 1i64 << SS_FEATURES | 1 << SS_LINK_MODES;
    let all = strsets(b"", None);
    t.eq(b"no device", all & (shared | own), shared);
    t.eq(b"a device's", strsets(b"ev0", None), own);
    t.eq(b"statistics", strsets(b"ev0", Some(SS_STATS)), own);
    t.eq(
        b"a shared one",
        strsets(b"ev0", Some(SS_FEATURES)),
        1 << SS_FEATURES,
    );
    t.eq(b"statistics of none", strsets(b"", Some(SS_STATS)), EINVAL);
    t.eq(b"unknown", strsets(b"ev0", Some(100)), EOPNOTSUPP);
    !t.failed()
}

fn features_hw(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    // Attributes of the HW and ACTIVE bitsets
    let (mut hw, mut active) = (0u32, 0u32);
    let r = ask(
        FEATURES_GET,
        0,
        &|r| dev_hdr(r, b"lo", COMPACT_BITSETS),
        &mut |ty, d| {
            let seen = match ty {
                FEATURES_HW => &mut hw,
                FEATURES_ACTIVE => &mut active,
                _ => return,
            };
            for_each_attr(d, |ty, _| *seen |= 1 << ty);
        },
    );
    t.eq(b"reply", r, 1);
    let of = |m: u32| (m >> BITSET_NOMASK & 1, m >> BITSET_MASK & 1);
    t.ok(b"HW has a mask", of(hw) == (0, 1), i64::from(hw));
    t.ok(b"ACTIVE has none", of(active) == (1, 0), i64::from(active));
    !t.failed()
}

fn sysctl_bounds(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    const QLEN: &CStr = c"/proc/sys/net/unix/max_dgram_qlen";
    const RMEM: &CStr = c"/proc/sys/net/ipv4/tcp_rmem";
    let r = write_file(QLEN, b"-1");
    // Linux 6.8 takes these two
    t.ok(b"max_dgram_qlen -1", r == EINVAL || host_mode(), r);
    t.eq(b"max_dgram_qlen 0", write_file(QLEN, b"0"), 1);
    let r = write_file(RMEM, b"4095 131072 6291456");
    t.ok(b"tcp_rmem 4095", r == EINVAL || host_mode(), r);
    t.eq(
        b"tcp_rmem 4096",
        write_file(RMEM, b"4096 131072 6291456"),
        19,
    );
    !t.failed()
}

fn route_metric(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    const RTA_OIF: u16 = 4;
    const RTA_PRIORITY: u16 = 6;
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let lo = super::index(&mut nl, b"lo\0");
    t.eq(b"up", i64::from(set_link_up(&mut nl, lo, true)), 0);
    // table main, RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST
    let mut r = Req::new(RTM_NEWROUTE, 0x400, &rtmsg(24, 254, 4, 253, 1));
    r.attr(1, &[10, 99, 1, 0]);
    r.u32(RTA_OIF, lo).u32(RTA_PRIORITY, 3_000_000_000);
    t.eq(b"route", i64::from(nl.ack(&mut r)), 0);
    let mut b = [0u8; 2048];
    let n = read_file(c"/proc/net/route", &mut b).max(0) as usize;
    let has = |s: &[u8]| b[..n].windows(s.len()).any(|w| w == s);
    // Linux 6.8 prints it signed
    let ok = has(b"\t3000000000\t") || (host_mode() && has(b"\t-1294967296\t"));
    t.ok(b"metric", ok, n as i64);
    !t.failed()
}
