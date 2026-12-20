//! Link settings Linux always applies (hk and Linux), on lo of a new
//! network namespace:
//!
//! - RTNL_LINK_SETTINGS: IFLA_GROUP is kept and a group-wide
//!   RTM_NEWLINK (no index, no name) changes its members
//!   (rtnl_group_changelink); IFLA_IFALIAS is kept and an empty one
//!   clears it, one of IFALIASZ - 1 bytes is kept, one of IFALIASZ
//!   bytes fails ifla_policy (ERANGE);
//!   IFLA_TXQLEN is kept (dev_change_tx_queue_len), above S16_MAX it is
//!   ERANGE (a 6.8 kernel takes more); IFLA_BROADCAST is
//!   copied; GSO/GRO limits are kept up to the device's TSO limits and
//!   GRO_MAX_SIZE, beyond them EINVAL ("too big ...", validate_linkmsg);
//!   a GSO/GRO size within 64 KiB is the IPv4 one too
//!   (netif_set_gso_max_size); a GSO size of MAX_TCP_HEADER or less is
//!   ERANGE (ifla_policy)

use hk_syscall::{Int, SOCK_DGRAM, cmds, sys_close, sys_ioctl, sys_socket};

use crate::harness::T;
use crate::helpers::host_mode;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;

const RTM_SETLINK: u16 = 19;
const IFLA_BROADCAST: u16 = 2;
const IFLA_TXQLEN: u16 = 13;
const IFLA_LINKINFO: u16 = 18;
const IFLA_IFALIAS: u16 = 20;
const IFLA_GROUP: u16 = 27;
const IFLA_GSO_MAX_SEGS: u16 = 40;
const IFLA_GSO_MAX_SIZE: u16 = 41;
const IFLA_GRO_MAX_SIZE: u16 = 58;
const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
const EINVAL: i64 = -22;
const ERANGE: i64 = -34;

pub fn run_tests() {
    crate::helpers::println(b"=== RTNL Link Settings Tests ===");
    in_netns(b"RTNL_LINK_SETTINGS", settings);
    in_netns(b"RTNL_LINK_ADDRESS", address);
}

/// A dummy named "d0", its ifindex
pub fn add_dummy(nl: &mut Nl) -> Option<u32> {
    let mut li = [0u8; 12];
    li[..2].copy_from_slice(&10u16.to_ne_bytes());
    li[2..4].copy_from_slice(&1u16.to_ne_bytes());
    li[4..10].copy_from_slice(b"dummy\0");
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"d0\0").attr(IFLA_LINKINFO, &li);
    if nl.ack(&mut r) != 0 {
        return None;
    }
    let mut r = Req::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"d0\0");
    nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0).max(0) as usize;
    let mut idx = None;
    each_msg(&buf[..n], &mut |m| {
        if m.ty == RTM_NEWLINK {
            idx = Some(m.u32_at(4));
        }
    });
    idx
}

/// RTM_SETLINK and SIOCSIFHWADDR change a dummy's address, up or not,
/// not to a group's; its carrier follows IFLA_CARRIER
fn address(name: &'static [u8]) -> bool {
    const IFLA_CARRIER: u16 = 33;
    // SAFETY: numbers and arguments as in Linux include/uapi/linux/sockios.h
    cmds! {
        unsafe Ioctl {
            SIOCSIFHWADDR = 0x8924 => Int;
        }
    }
    const EADDRNOTAVAIL: i64 = -99;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    crate::net::device::vdev::ensure_vdev_modules();
    let Some(idx) = add_dummy(&mut nl) else {
        t.ok(b"dummy", false, 0);
        return false;
    };
    t.eq(b"up", i64::from(set_link_up(&mut nl, idx, true)), 0);
    let put = |nl: &mut Nl, ty: u16, v: &[u8]| {
        let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(idx, 0, 0));
        r.attr(ty, v);
        i64::from(nl.ack(&mut r))
    };
    let mut b = [0u8; 32];
    let mac = [2, 0, 0, 0, 0xa, 1];
    t.eq(b"set", put(&mut nl, IFLA_ADDRESS, &mac), 0);
    let n = get_attr_of(&mut nl, idx, IFLA_ADDRESS, &mut b);
    t.ok(b"kept", n == 6 && b[..6] == mac, n);
    let e = put(&mut nl, IFLA_ADDRESS, &[1, 0, 0, 0, 0, 1]);
    t.eq(b"a group's", e, EADDRNOTAVAIL);
    t.eq(b"short", put(&mut nl, IFLA_ADDRESS, &mac[..5]), EINVAL);
    // struct ifreq: the name, ARPHRD_ETHER, the address
    let fd = sys_socket(AF_INET.into(), SOCK_DGRAM, 0);
    let mut ifr = [0u8; 40];
    ifr[..2].copy_from_slice(b"d0");
    ifr[18..24].copy_from_slice(&[2, 0, 0, 0, 0xa, 2]);
    let p = ifr.as_mut_ptr() as u64;
    let e = sys_ioctl(fd as i32, SIOCSIFHWADDR, p);
    t.eq(b"no family", e, EINVAL);
    ifr[16] = 1;
    let p = ifr.as_mut_ptr() as u64;
    let e = sys_ioctl(fd as i32, SIOCSIFHWADDR, p);
    t.eq(b"ioctl", e, 0);
    sys_close(fd as u64);
    let n = get_attr_of(&mut nl, idx, IFLA_ADDRESS, &mut b);
    t.ok(b"ioctl kept", n == 6 && b[5] == 2, n);
    for on in [0, 1] {
        t.eq(b"carrier", put(&mut nl, IFLA_CARRIER, &[on]), 0);
        get_attr_of(&mut nl, idx, IFLA_CARRIER, &mut b);
        t.eq(b"carrier kept", b[0].into(), on.into());
    }
    !t.failed()
}

/// RTM_SETLINK on lo with the attributes `f` adds
fn set(nl: &mut Nl, f: &dyn Fn(&mut Req)) -> i64 {
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(1, 0, 0));
    f(&mut r);
    i64::from(nl.ack(&mut r))
}

/// Attribute `ty` of lo's RTM_GETLINK answer, into `out`: its length,
/// or -1 if absent
fn get_attr(nl: &mut Nl, ty: u16, out: &mut [u8; 32]) -> i64 {
    get_attr_of(nl, 1, ty, out)
}

fn get_attr_of(nl: &mut Nl, idx: u32, ty: u16, out: &mut [u8; 32]) -> i64 {
    let mut r = Req::new(RTM_GETLINK, 0, &ifinfo(idx, 0, 0));
    let seq = nl.send(&mut r);
    let buf = &mut *rxbuf();
    let n = nl.recv(buf, 0);
    let mut len = -1;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq == seq
                && m.ty == RTM_NEWLINK
                && let Some(a) = m.attr(16, ty)
            {
                let k = a.len().min(out.len());
                out[..k].copy_from_slice(&a[..k]);
                len = a.len() as i64;
            }
        });
    }
    len
}

fn get_u32(nl: &mut Nl, ty: u16) -> i64 {
    let mut b = [0u8; 32];
    if get_attr(nl, ty, &mut b) < 4 {
        return -1;
    }
    i64::from(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
}

fn settings(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    // Group, and a change to the whole group
    t.eq(
        b"group",
        set(&mut nl, &|r| {
            r.u32(IFLA_GROUP, 5);
        }),
        0,
    );
    t.eq(b"group kept", get_u32(&mut nl, IFLA_GROUP), 5);
    let mut r = Req::new(RTM_NEWLINK, 0, &ifinfo(0, 0, 0));
    r.u32(IFLA_GROUP, 5).u32(IFLA_MTU, 1500);
    t.eq(b"group change", i64::from(nl.ack(&mut r)), 0);
    t.eq(b"group mtu", get_u32(&mut nl, IFLA_MTU), 1500);
    // Alias
    t.eq(
        b"alias",
        set(&mut nl, &|r| {
            r.attr(IFLA_IFALIAS, b"uplink");
        }),
        0,
    );
    let mut b = [0u8; 32];
    let n = get_attr(&mut nl, IFLA_IFALIAS, &mut b);
    let len = b.iter().position(|&c| c == 0).unwrap_or(0);
    t.ok(b"alias kept", n > 0 && &b[..len] == b"uplink", n);
    t.eq(
        b"alias clear",
        set(&mut nl, &|r| {
            r.attr(IFLA_IFALIAS, b"");
        }),
        0,
    );
    t.eq(b"alias gone", get_attr(&mut nl, IFLA_IFALIAS, &mut b), -1);
    t.eq(
        b"alias long",
        set(&mut nl, &|r| {
            r.attr(IFLA_IFALIAS, &[b'a'; 256]);
        }),
        ERANGE,
    );
    t.eq(
        b"alias max",
        set(&mut nl, &|r| {
            r.attr(IFLA_IFALIAS, &[b'a'; 255]);
        }),
        0,
    );
    t.eq(
        b"alias max kept",
        get_attr(&mut nl, IFLA_IFALIAS, &mut b),
        256,
    );
    // Transmit queue length
    t.eq(
        b"txqlen",
        set(&mut nl, &|r| {
            r.u32(IFLA_TXQLEN, 500);
        }),
        0,
    );
    t.eq(b"txqlen kept", get_u32(&mut nl, IFLA_TXQLEN), 500);
    let mut len = |q: u32| {
        let e = set(&mut nl, &|r| {
            r.u32(IFLA_TXQLEN, q);
        });
        (e, get_u32(&mut nl, IFLA_TXQLEN))
    };
    let max = i16::MAX as u32;
    t.ok(b"txqlen max", len(max) == (0, max.into()), len(max).0);
    let (e, kept) = len(max + 1);
    let refused = e == ERANGE && kept == max.into();
    t.ok(b"txqlen too long", refused || (host_mode() && e == 0), e);
    // Broadcast address
    let bc = [0x02, 1, 2, 3, 4, 5];
    t.eq(
        b"broadcast",
        set(&mut nl, &|r| {
            r.attr(IFLA_BROADCAST, &bc);
        }),
        0,
    );
    let n = get_attr(&mut nl, IFLA_BROADCAST, &mut b);
    t.ok(b"broadcast kept", n == 6 && b[..6] == bc, n);
    // GSO / GRO limits
    t.eq(
        b"gso size",
        set(&mut nl, &|r| {
            r.u32(IFLA_GSO_MAX_SIZE, 32768);
        }),
        0,
    );
    t.eq(b"gso size kept", get_u32(&mut nl, IFLA_GSO_MAX_SIZE), 32768);
    t.eq(
        b"gso v4 follows",
        get_u32(&mut nl, IFLA_GSO_IPV4_MAX_SIZE),
        32768,
    );
    t.eq(
        b"gso too small",
        set(&mut nl, &|r| {
            r.u32(IFLA_GSO_MAX_SIZE, 100);
        }),
        ERANGE,
    );
    t.eq(
        b"gso v4 too small",
        set(&mut nl, &|r| {
            r.u32(IFLA_GSO_IPV4_MAX_SIZE, 100);
        }),
        ERANGE,
    );
    t.eq(
        b"gso segs",
        set(&mut nl, &|r| {
            r.u32(IFLA_GSO_MAX_SEGS, 100);
        }),
        0,
    );
    t.eq(b"gso segs kept", get_u32(&mut nl, IFLA_GSO_MAX_SEGS), 100);
    t.eq(
        b"gro size",
        set(&mut nl, &|r| {
            r.u32(IFLA_GRO_MAX_SIZE, 32768);
        }),
        0,
    );
    t.eq(b"gro size kept", get_u32(&mut nl, IFLA_GRO_MAX_SIZE), 32768);
    t.eq(
        b"gro v4 follows",
        get_u32(&mut nl, IFLA_GRO_IPV4_MAX_SIZE),
        32768,
    );
    t.eq(
        b"gso too big",
        set(&mut nl, &|r| {
            r.u32(IFLA_GSO_MAX_SIZE, 0x7fff_0000);
        }),
        EINVAL,
    );
    t.eq(
        b"segs too big",
        set(&mut nl, &|r| {
            r.u32(IFLA_GSO_MAX_SEGS, 70000);
        }),
        EINVAL,
    );
    t.eq(
        b"gro too big",
        set(&mut nl, &|r| {
            r.u32(IFLA_GRO_MAX_SIZE, 0x7fff_0000);
        }),
        EINVAL,
    );
    !t.failed()
}
