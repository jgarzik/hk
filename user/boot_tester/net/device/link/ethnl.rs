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
//! - ETHTOOL_FEATURES_SET: what can be changed is, by ioctl and by name
//!   over netlink; segmentation goes with scatter-gather and comes back;
//!   netlink tells what changed, to the sender and to "monitor".
//! - ETHTOOL_LINK_SET: a virtual NIC's speed and duplex are what the
//!   administrator says, and nothing else of its link can be set.
//! - ETHTOOL_RINGS_SET, ETHTOOL_CHANNELS_SET: the limits, and a request
//!   for what is there already.
//! - FEATURE_USO_OFF: lo without UDP segmentation gets single packets.
//! - NET_SYSCTL_BOUNDS, PROC_ROUTE_METRIC.

use core::ffi::CStr;
use hk_syscall::{AF_INET, Deep, IfReq, SOCK_DGRAM, cmds, sys_close, sys_ioctl_deep, sys_socket};

use crate::harness::T;
use crate::helpers::host_mode;
use crate::net::device::vdev::{create_dummy_req, create_veth_req};
use crate::net::netlink::genetlink::{
    ReqBuf, for_each_attr, genl_open, genl_recv_dump, genl_recv_one, genl_send,
};
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk;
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
const ETHTOOL_GSG: u32 = 0x18;
const ETHTOOL_SSG: u32 = 0x19;
const ETHTOOL_GTSO: u32 = 0x1e;
const ETHTOOL_STSO: u32 = 0x1f;
const ETHTOOL_SFLAGS: u32 = 0x26;
const ETHTOOL_SFEATURES: u32 = 0x3b;
const ETHTOOL_GRINGPARAM: u32 = 0x10;
const ETHTOOL_SRINGPARAM: u32 = 0x11;
const ETHTOOL_GCHANNELS: u32 = 0x3c;
const ETHTOOL_SCHANNELS: u32 = 0x3d;
const ETHTOOL_SLINKSETTINGS: u32 = 0x4d;
const ETHTOOL_GDRVINFO: u32 = 0x3;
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
const FEATURES_SET: u8 = 12;
const FEATURES_NTF: u8 = 13;
const HEADER_DEV_NAME: u16 = 2;
const HEADER_FLAGS: u16 = 3;
const COMPACT_BITSETS: u32 = 1;
const LINKSTATE_LINK: u16 = 2;
const STRSET_STRINGSETS: u16 = 2;
const STRSET_COUNTS_ONLY: u16 = 3;
const FEATURES_HW: u16 = 2;
const FEATURES_WANTED: u16 = 3;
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
    in_netns(b"ETHTOOL_FEATURES_SET", features_set);
    in_netns(b"FEATURE_USO_OFF", uso_off);
    in_netns(b"ETHTOOL_CHANNELS_SET", channels_set);
    nic(b"ETHTOOL_LINK_SET", link_set);
    nic(b"ETHTOOL_RINGS_SET", rings_set);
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
    set_value(name, cmd, 0)
}

/// The same with a value to set
fn set_value(name: &[u8], cmd: u32, data: u32) -> i64 {
    let mut v = [0u8; 8];
    v[..4].copy_from_slice(&cmd.to_ne_bytes());
    v[4..].copy_from_slice(&data.to_ne_bytes());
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

/// `name`'s bit in a verbose bitset `set` (Linux ethnl_put_bitset):
/// None if it is not about that bit, else its value
fn named_bit(set: &[u8], name: &[u8]) -> Option<bool> {
    const BITS: u16 = 3;
    let mut found = None;
    for_each_attr(set, |ty, bits| {
        if ty != BITS {
            return;
        }
        for_each_attr(bits, |_, bit| {
            let (mut is, mut on) = (false, false);
            for_each_attr(bit, |ty, d| match ty {
                2 => is = d.strip_suffix(b"\0") == Some(name),
                3 => on = true,
                _ => {}
            });
            if is {
                found = Some(on);
            }
        });
    });
    found
}

const TSO_NAME: &[u8] = b"tx-tcp-segmentation";
const USO_NAME: &[u8] = b"tx-udp-segmentation";

/// FEATURES_SET of one feature by name: `f` sees the reply's attributes
fn set_by_name(dev: &[u8], name: &[u8], on: bool, f: &mut dyn FnMut(u16, &[u8])) -> i64 {
    // WANTED { BITS { BIT { NAME, VALUE? } } }
    let build = |r: &mut ReqBuf| {
        dev_hdr(r, dev, 0);
        let mut bit = [0u8; 48];
        let z = name.len() + 1;
        bit[..2].copy_from_slice(&(4 + z as u16).to_ne_bytes());
        bit[2] = 2;
        bit[4..3 + z].copy_from_slice(name);
        let mut n = (4 + z + 3) & !3;
        if on {
            bit[n..n + 4].copy_from_slice(&[4, 0, 3, 0]);
            n += 4;
        }
        let mut bits = [0u8; 56];
        bits[..2].copy_from_slice(&(4 + n as u16).to_ne_bytes());
        bits[2..4].copy_from_slice(&(1 | NESTED).to_ne_bytes());
        bits[4..4 + n].copy_from_slice(&bit[..n]);
        nest(r, FEATURES_WANTED, &[(3 | NESTED, &bits[..4 + n])]);
    };
    ask(FEATURES_SET, 0, &build, f)
}

/// A socket in the ethtool family's "monitor" group
fn monitor() -> i32 {
    const MCAST_GROUPS: u16 = 7;
    let fd = genl_open();
    let mut req = ReqBuf::new(GENL_ID_CTRL, 1, 1, CTRL_CMD_GETFAMILY, 2);
    req.attr_cstr(CTRL_ATTR_FAMILY_NAME, b"ethtool");
    genl_send(fd, req.finish());
    let mut group = 0;
    let _ = genl_recv_one(fd, |_, attrs| {
        for_each_attr(attrs, |ty, groups| {
            if ty == MCAST_GROUPS {
                for_each_attr(groups, |_, g| {
                    for_each_attr(g, |ty, d| {
                        if ty == 2 {
                            group = i32::from_ne_bytes([d[0], d[1], d[2], d[3]]);
                        }
                    });
                });
            }
        });
    });
    sk::setint(fd, hk_syscall::NETLINK_ADD_MEMBERSHIP, group);
    fd
}

/// ETHTOOL_SFEATURES with `size` blocks, the first about no bit
fn sfeatures(dev: &[u8], size: u32) -> i64 {
    let mut b = [0u8; 8 + 8 * 4];
    b[..4].copy_from_slice(&ETHTOOL_SFEATURES.to_ne_bytes());
    b[4..8].copy_from_slice(&size.to_ne_bytes());
    ioctl(dev, &mut b)
}

fn features_set(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let r = create_veth_req(&mut nl, b"ev0\0", b"ev1\0", None);
    t.eq(b"veth", r, 0);
    let dev = b"ev0";
    let has = |cmd| value(dev, cmd);
    t.eq(b"TSO", has(ETHTOOL_GTSO), 1);
    t.eq(b"TSO off", set_value(dev, ETHTOOL_STSO, 0), 0);
    t.eq(b"is off", has(ETHTOOL_GTSO), 0);
    t.eq(b"TSO on", set_value(dev, ETHTOOL_STSO, 1), 1);
    t.eq(b"is on", has(ETHTOOL_GTSO), 1);
    // No TSO without scatter-gather; it stays wanted
    t.eq(b"SG off", set_value(dev, ETHTOOL_SSG, 0), 0);
    t.eq(b"no SG", has(ETHTOOL_GSG), 0);
    t.eq(b"no TSO either", has(ETHTOOL_GTSO), 0);
    t.eq(b"SG on", set_value(dev, ETHTOOL_SSG, 1), 1);
    t.eq(b"TSO is back", has(ETHTOOL_GTSO), 1);
    // lo cannot be without
    t.eq(b"lo SG", set_value(b"lo", ETHTOOL_SSG, 0), EOPNOTSUPP);
    t.eq(b"flags", set_value(dev, ETHTOOL_SFLAGS, 0), 0);
    t.eq(b"bad flags", set_value(dev, ETHTOOL_SFLAGS, 1), EINVAL);
    t.eq(b"SFEATURES size", sfeatures(dev, 100), EINVAL);

    let mon = monitor();
    let mut changed = None;
    let r = set_by_name(dev, TSO_NAME, false, &mut |ty, d| {
        if ty == FEATURES_ACTIVE {
            changed = named_bit(d, TSO_NAME);
        }
    });
    t.eq(b"netlink", r, 1);
    t.ok(b"changed to off", changed == Some(false), 0);
    let mut cmd = 0;
    if sk::poll1(mon, 1, 1000).0 == 1 {
        let _ = genl_recv_one(mon, |c, _| cmd = c);
    }
    t.eq(b"notification", i64::from(cmd), i64::from(FEATURES_NTF));
    // Nothing changes: no notification
    let r = set_by_name(dev, TSO_NAME, false, &mut |_, _| {});
    t.eq(b"again", r, 1);
    t.eq(b"silent", sk::poll1(mon, 1, 50).0, 0);
    let r = set_by_name(dev, b"no-such-feature", true, &mut |_, _| {});
    t.eq(b"unknown name", r, EOPNOTSUPP);
    sk::close(mon);
    !t.failed()
}

/// How many UDP packets a tap on lo sees leave for one send of 3000
/// bytes with UDP_SEGMENT 1000
fn lo_packets() -> i64 {
    use crate::net::packet::raw::{ETH_P_ALL, bound, recv_ll};
    const SOCK_RAW: i32 = 3;
    const OUTGOING: u8 = 4;
    let tap = bound(SOCK_RAW, ETH_P_ALL, 1);
    let (rx, port) = sk::udp_lo();
    let tx = sk::udp();
    sk::setint(tx, hk_syscall::UDP_SEGMENT, 1000);
    let sent = sk::send_to(tx, &[7; 3000], [127, 0, 0, 1], port, 0);
    let (mut b, mut n) = ([0u8; 64], 0);
    loop {
        let (r, a) = recv_ll(tap, &mut b, 50, 0);
        if r <= 0 {
            break;
        }
        n += i64::from(a.pkttype == OUTGOING && b[23] == 17);
    }
    // Three datagrams come in, either way
    let mut big = [0u8; 3000];
    let mut got = 0;
    while sk::recv(rx, &mut big, sk::MSG_DONTWAIT) == 1000 {
        got += 1;
    }
    for fd in [tap, rx, tx] {
        sk::close(fd);
    }
    if sent == 3000 && got == 3 { n } else { -1 }
}

/// Run `f` on the first Ethernet NIC, if virtio_net drives it
fn nic(name: &'static [u8], f: fn(&mut T, &[u8])) {
    let Some(l) = Nl::open().and_then(|mut nl| first_ether(&mut nl)) else {
        return crate::helpers::skip(name, b"no NIC");
    };
    let mut info = [0u8; 196];
    info[..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
    let mut buf = [0u8; 16];
    let n = crate::net::device::netdev::ifname(l.index, &mut buf);
    let dev = &buf[..n];
    if ioctl(dev, &mut info) != 0 || !info[4..].starts_with(b"virtio_net\0") {
        return crate::helpers::skip(name, b"not virtio_net");
    }
    let mut t = T::new(name);
    f(&mut t, dev);
    t.done();
}

/// A *_SET request of `dev` with one u32 or u8 attribute
fn set_attr(dev: &[u8], cmd: u8, ty: u16, v: &[u8]) -> i64 {
    let build = |r: &mut ReqBuf| {
        dev_hdr(r, dev, 0);
        r.attr(ty, v);
    };
    ask(cmd, NLM_F_ACK, &build, &mut |_, _| {})
}

/// The next notification within `ms`, or 0
fn next_ntf(mon: i32, ms: i32) -> i64 {
    let mut cmd = 0;
    if sk::poll1(mon, 1, ms).0 == 1 {
        let _ = genl_recv_one(mon, |c, _| cmd = c);
    }
    i64::from(cmd)
}

/// struct ethtool_link_settings and its three masks, whose length is
/// the kernel's choice: with room for 16 words each
type LinkSettings = [u8; 48 + 3 * 16 * 4];

/// ETHTOOL_GLINKSETTINGS: cmd to the last mask
fn link_settings(dev: &[u8]) -> LinkSettings {
    let mut b = [0u8; 48 + 3 * 16 * 4];
    b[..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
    ioctl(dev, &mut b);
    b[..4].copy_from_slice(&ETHTOOL_GLINKSETTINGS.to_ne_bytes());
    // The kernel told how many words a mask has, negated
    b[15] = b[15].wrapping_neg().min(16);
    ioctl(dev, &mut b);
    b
}

fn link_set(t: &mut T, dev: &[u8]) {
    const LINKINFO_SET: u8 = 3;
    const LINKMODES_SET: u8 = 5;
    const LINKINFO_PORT: u16 = 2;
    const LINKMODES_AUTONEG: u16 = 2;
    const LINKMODES_SPEED: u16 = 5;
    const LINKMODES_DUPLEX: u16 = 6;
    let get = |b: &LinkSettings| i64::from(i32::from_ne_bytes([b[4], b[5], b[6], b[7]]));
    let was = link_settings(dev);
    let mon = monitor();
    let mut b = was;
    b[..4].copy_from_slice(&ETHTOOL_SLINKSETTINGS.to_ne_bytes());
    b[4..8].copy_from_slice(&2500u32.to_ne_bytes());
    b[8] = 1;
    t.eq(b"set", ioctl(dev, &mut b), 0);
    t.eq(b"linkinfo ntf", next_ntf(mon, 1000), 3);
    t.eq(b"linkmodes ntf", next_ntf(mon, 1000), 5);
    let now = link_settings(dev);
    t.eq(b"speed", get(&now), 2500);
    t.eq(b"duplex", i64::from(now[8]), 1);
    b[8] = 7;
    t.eq(b"bad duplex", ioctl(dev, &mut b), EINVAL);
    b[8] = 1;
    b[4..8].copy_from_slice(&0x8000_0000u32.to_ne_bytes());
    t.eq(b"bad speed", ioctl(dev, &mut b), EINVAL);
    b[4..8].copy_from_slice(&1000u32.to_ne_bytes());
    b[11] = 1;
    t.eq(b"autoneg", ioctl(dev, &mut b), EINVAL);
    b[11] = 0;
    b[15] = 1;
    t.eq(b"mask words", ioctl(dev, &mut b), EINVAL);

    let speed = 40000u32.to_ne_bytes();
    let r = set_attr(dev, LINKMODES_SET, LINKMODES_SPEED, &speed);
    t.eq(b"netlink speed", r, 0);
    t.eq(b"its ntf", next_ntf(mon, 1000), 5);
    t.eq(b"its speed", get(&link_settings(dev)), 40000);
    let r = set_attr(dev, LINKMODES_SET, LINKMODES_SPEED, &speed);
    t.eq(b"same speed", r, 0);
    t.eq(b"silent", next_ntf(mon, 50), 0);
    let r = set_attr(dev, LINKMODES_SET, LINKMODES_DUPLEX, &[7]);
    t.eq(b"netlink duplex", r, EINVAL);
    let r = set_attr(dev, LINKMODES_SET, LINKMODES_AUTONEG, &[1]);
    t.eq(b"netlink autoneg", r, EINVAL);
    let r = set_attr(dev, LINKINFO_SET, LINKINFO_PORT, &[0]);
    t.eq(b"port", r, EINVAL);
    sk::close(mon);

    b = was;
    b[..4].copy_from_slice(&ETHTOOL_SLINKSETTINGS.to_ne_bytes());
    t.eq(b"back", ioctl(dev, &mut b), 0);
    let r = set_attr(b"lo", LINKMODES_SET, LINKMODES_SPEED, &speed);
    t.eq(b"lo", r, EOPNOTSUPP);
}

fn rings_set(t: &mut T, dev: &[u8]) {
    const RINGS_SET: u8 = 16;
    const RINGS_RX: u16 = 6;
    const RINGS_RX_MINI: u16 = 7;
    let mut b = [0u8; 36];
    b[..4].copy_from_slice(&ETHTOOL_GRINGPARAM.to_ne_bytes());
    t.eq(b"get", ioctl(dev, &mut b), 0);
    let max = u32::from_ne_bytes([b[4], b[5], b[6], b[7]]);
    let rx = [b[20], b[21], b[22], b[23]];
    b[..4].copy_from_slice(&ETHTOOL_SRINGPARAM.to_ne_bytes());
    t.eq(b"same", ioctl(dev, &mut b), 0);
    b[20..24].copy_from_slice(&(max + 1).to_ne_bytes());
    t.eq(b"too big", ioctl(dev, &mut b), EINVAL);
    b[20..24].copy_from_slice(&rx);
    b[24] = 1;
    t.eq(b"mini ring", ioctl(dev, &mut b), EINVAL);
    t.eq(b"netlink same", set_attr(dev, RINGS_SET, RINGS_RX, &rx), 0);
    let big = (max + 1).to_ne_bytes();
    t.eq(
        b"netlink big",
        set_attr(dev, RINGS_SET, RINGS_RX, &big),
        EINVAL,
    );
    let one = 1u32.to_ne_bytes();
    let r = set_attr(dev, RINGS_SET, RINGS_RX_MINI, &one);
    t.eq(b"netlink mini", r, EINVAL);
    t.eq(
        b"lo",
        set_attr(b"lo", RINGS_SET, RINGS_RX, &one),
        EOPNOTSUPP,
    );
}

fn channels_set(name: &'static [u8]) -> bool {
    const CHANNELS_SET: u8 = 18;
    const RX_COUNT: u16 = 6;
    const OTHER_COUNT: u16 = 8;
    const COMBINED: u16 = 9;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let r = create_veth_req(&mut nl, b"ev0\0", b"ev1\0", None);
    t.eq(b"veth", r, 0);
    let dev = b"ev0";
    let mut b = [0u8; 36];
    b[..4].copy_from_slice(&ETHTOOL_GCHANNELS.to_ne_bytes());
    t.eq(b"get", ioctl(dev, &mut b), 0);
    let word = |b: &[u8; 36], i: usize| u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let max = word(&b, 4);
    t.eq(b"one rx", i64::from(word(&b, 20)), 1);
    t.eq(b"one tx", i64::from(word(&b, 24)), 1);
    b[..4].copy_from_slice(&ETHTOOL_SCHANNELS.to_ne_bytes());
    t.eq(b"same", ioctl(dev, &mut b), 0);
    b[20..24].copy_from_slice(&0u32.to_ne_bytes());
    t.eq(b"none", ioctl(dev, &mut b), EINVAL);
    b[20..24].copy_from_slice(&(max + 1).to_ne_bytes());
    t.eq(b"too many", ioctl(dev, &mut b), EINVAL);
    let set = |ty, v: u32| set_attr(dev, CHANNELS_SET, ty, &v.to_ne_bytes());
    t.eq(b"netlink same", set(RX_COUNT, 1), 0);
    t.eq(b"netlink none", set(RX_COUNT, 0), EINVAL);
    t.eq(b"netlink too many", set(RX_COUNT, max + 1), EINVAL);
    t.eq(b"netlink other", set(OTHER_COUNT, 1), EINVAL);
    t.eq(b"netlink combined", set(COMBINED, max + 1), EINVAL);
    !t.failed()
}

fn uso_off(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    let lo = super::index(&mut nl, b"lo\0");
    t.eq(b"up", i64::from(set_link_up(&mut nl, lo, true)), 0);
    t.eq(b"whole", lo_packets(), 1);
    let r = set_by_name(b"lo", USO_NAME, false, &mut |_, _| {});
    t.eq(b"off", r, 1);
    t.eq(b"cut up", lo_packets(), 3);
    let r = set_by_name(b"lo", USO_NAME, true, &mut |_, _| {});
    t.eq(b"on", r, 1);
    t.eq(b"whole again", lo_packets(), 1);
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
