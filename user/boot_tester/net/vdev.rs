//! Virtual link tests: `dummy` and `veth` (`RTM_NEWLINK` / `RTM_DELLINK`)
//!
//! - VDEV_DUMMY: create/get/configure/delete `dummy` links, validate MAC/name/
//!   MTU/unknown-kind/duplicate errors, verify `IFLA_INFO_KIND`, sysfs, and
//!   refusal to delete `lo`.
//! - VDEV_VETH_BASIC: create `veth` pair via `VETH_INFO_PEER`, verify
//!   `IFLA_LINK` and `/sys/class/net/<dev>/iflink`, carrier linkage when ends
//!   go up/down, and paired teardown on `RTM_DELLINK`.
//! - VDEV_VETH_XFER: place peer in a child netns via `VETH_INFO_PEER` +
//!   `IFLA_NET_NS_PID`, run real cross-netns IPv4 ARP + UDP + TCP traffic,
//!   and verify parent end disappears when child netns exits.

use hk_syscall::{
    AF_INET, CLONE_NEWNET, O_RDONLY, SOCK_DGRAM, SOCK_STREAM, sys_accept, sys_bind, sys_close,
    sys_connect, sys_exit, sys_finit_module, sys_fork, sys_ioctl, sys_listen, sys_open, sys_pipe2,
    sys_read, sys_recvfrom, sys_sendto, sys_socket, sys_unshare, sys_wait4, sys_write,
};

use crate::harness::T;
use crate::net::nl::*;
use crate::net::rtnl_ack::in_netns;

const RTM_DELLINK: u16 = 17;
const RTM_SETLINK: u16 = 19;

const IFLA_ADDRESS: u16 = 1;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
const IFLA_LINKINFO: u16 = 18;
const IFLA_GROUP: u16 = 27;
const IFA_LABEL: u16 = 3;
const SIOCGIFADDR: u64 = 0x8915;

const IF_OPER_UNKNOWN: u8 = 0;
const IF_OPER_DOWN: u8 = 2;
const IF_OPER_LOWERLAYERDOWN: u8 = 3;
const IF_OPER_DORMANT: u8 = 5;
const IF_OPER_UP: u8 = 6;
const IF_LINK_MODE_DEFAULT: u8 = 0;
const IF_LINK_MODE_DORMANT: u8 = 1;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_NET_NS_FD: u16 = 28;
const SIOCSIFNAME: u64 = 0x8923;
const AF_NETLINK: i32 = 16;
const NETLINK_KOBJECT_UEVENT: i32 = 15;
const MSG_DONTWAIT: i32 = 0x40;

const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFF_UP: u32 = 1 << 0;
const IFF_BROADCAST: u32 = 1 << 1;
const IFF_RUNNING: u32 = 1 << 6;
const IFF_NOARP: u32 = 1 << 7;
const IFF_LOWER_UP: u32 = 1 << 16;

const NLA_F_NESTED: u16 = 1 << 15;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EOPNOTSUPP: i64 = -95;
const EADDRNOTAVAIL: i64 = -99;

/// Ensure `dummy.ko` (with `numdummies=0`) and `veth.ko` are loaded on Linux.
pub fn ensure_vdev_modules() {
    if !crate::helpers::host_mode() {
        return;
    }
    for (path, params) in [
        (
            b"/lib/modules/dummy.ko\0".as_slice(),
            b"numdummies=0\0".as_slice(),
        ),
        (b"/lib/modules/veth.ko\0".as_slice(), b"\0".as_slice()),
    ] {
        let fd = sys_open(path.as_ptr(), O_RDONLY, 0);
        if fd >= 0 {
            let _ = sys_finit_module(fd as i32, params.as_ptr(), 0);
            let _ = sys_close(fd as u64);
        }
    }
}

/// Append one netlink attribute to a raw byte buffer (4-byte aligned).
fn push_attr(buf: &mut [u8], pos: &mut usize, ty: u16, data: &[u8]) {
    let nla_len = 4 + data.len();
    buf[*pos..*pos + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
    buf[*pos + 2..*pos + 4].copy_from_slice(&ty.to_ne_bytes());
    buf[*pos + 4..*pos + nla_len].copy_from_slice(data);
    *pos += (nla_len + 3) & !3;
}

/// Build an `IFLA_LINKINFO` payload with `IFLA_INFO_KIND` and optional `IFLA_INFO_DATA`.
fn build_linkinfo(out: &mut [u8; 256], kind: &[u8], data: Option<&[u8]>) -> usize {
    let mut pos = 0;
    push_attr(out, &mut pos, IFLA_INFO_KIND, kind);
    if let Some(d) = data {
        push_attr(out, &mut pos, IFLA_INFO_DATA | NLA_F_NESTED, d);
    }
    pos
}

/// Query a link by name: returns `Some((ifindex, flags, iflink, mtu, kind_len, kind_buf))`.
pub struct LinkQuery {
    pub ifindex: u32,
    pub flags: u32,
    pub iflink: u32,
    pub mtu: u32,
    pub operstate: u8,
    pub link_mode: u8,
    pub mac: [u8; 6],
    pub kind: [u8; 16],
    pub kind_len: usize,
}

pub fn get_link_by_name(nl: &mut Nl, name_nul: &[u8]) -> Result<LinkQuery, i32> {
    let mut r = Req::new(RTM_GETLINK, 0, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, name_nul);
    let seq = nl.send(&mut r);
    let buf = rxbuf();
    let n = nl.recv(buf, 0);
    let mut err = -19;
    let mut out: Option<LinkQuery> = None;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq != seq {
                return;
            }
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                err = i32::from_ne_bytes([m.body[0], m.body[1], m.body[2], m.body[3]]);
            } else if m.ty == RTM_NEWLINK && m.body.len() >= 16 {
                let ifindex = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
                let flags = u32::from_ne_bytes([m.body[8], m.body[9], m.body[10], m.body[11]]);
                let iflink = m
                    .attr(16, IFLA_LINK)
                    .and_then(|b| {
                        (b.len() >= 4).then(|| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                    })
                    .unwrap_or(ifindex);
                let mtu = m
                    .attr(16, IFLA_MTU)
                    .and_then(|b| {
                        (b.len() >= 4).then(|| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                    })
                    .unwrap_or(0);
                let operstate = m
                    .attr(16, IFLA_OPERSTATE)
                    .and_then(|b| b.first().copied())
                    .unwrap_or(0);
                let link_mode = m
                    .attr(16, IFLA_LINKMODE)
                    .and_then(|b| b.first().copied())
                    .unwrap_or(0);
                let mut mac = [0u8; 6];
                if let Some(a) = m.attr(16, IFLA_ADDRESS) {
                    if a.len() >= 6 {
                        mac.copy_from_slice(&a[..6]);
                    }
                }
                let mut kind = [0u8; 16];
                let mut kind_len = 0;
                if let Some(li) = m.attr(16, IFLA_LINKINFO) {
                    if let Some(k) = find_nested_attr(li, IFLA_INFO_KIND) {
                        let l = k.iter().position(|&c| c == 0).unwrap_or(k.len()).min(16);
                        kind[..l].copy_from_slice(&k[..l]);
                        kind_len = l;
                    }
                }
                out = Some(LinkQuery {
                    ifindex,
                    flags,
                    iflink,
                    mtu,
                    operstate,
                    link_mode,
                    mac,
                    kind,
                    kind_len,
                });
            }
        });
    }
    out.ok_or(err)
}

fn find_nested_attr(mut b: &[u8], want: u16) -> Option<&[u8]> {
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            return None;
        }
        if ty == want {
            return Some(&b[4..len]);
        }
        let step = (len + 3) & !3;
        if step >= b.len() {
            break;
        }
        b = &b[step..];
    }
    None
}

fn del_link_by_index(nl: &mut Nl, idx: u32) -> i64 {
    let mut r = Req::new(RTM_DELLINK, 0, &ifinfo(idx, 0, 0));
    i64::from(nl.ack(&mut r))
}

fn set_link_up(nl: &mut Nl, idx: u32, up: bool) -> i64 {
    let flags = if up { IFF_UP } else { 0 };
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(idx, flags, IFF_UP));
    i64::from(nl.ack(&mut r))
}

fn read_sysfs_u32(path_nul: &[u8]) -> Option<u32> {
    let fd = sys_open(path_nul.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 32];
    let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
    let _ = sys_close(fd as u64);
    if n <= 0 {
        return None;
    }
    let mut val = 0u32;
    let mut any = false;
    for &b in &buf[..n as usize] {
        if b.is_ascii_digit() {
            val = val * 10 + (b - b'0') as u32;
            any = true;
        } else {
            break;
        }
    }
    any.then_some(val)
}

fn test_dummy(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };

    let mut li = [0u8; 256];
    let li_len = build_linkinfo(&mut li, b"dummy\0", None);

    // Unknown link kind -> EOPNOTSUPP.
    let mut bad_li = [0u8; 256];
    let bad_len = build_linkinfo(&mut bad_li, b"boguskind99\0", None);
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"bad0\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &bad_li[..bad_len]);
    t.eq(b"unknown kind", i64::from(nl.ack(&mut r)), EOPNOTSUPP);

    // Invalid interface name -> EINVAL.
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"a/b\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    t.eq(b"bad name", i64::from(nl.ack(&mut r)), EINVAL);

    // Multicast MAC -> EADDRNOTAVAIL.
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"dum_mc\0")
        .attr(IFLA_ADDRESS, &[0x01, 2, 3, 4, 5, 6])
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    t.eq(b"mcast mac", i64::from(nl.ack(&mut r)), EADDRNOTAVAIL);

    // Create dummy0 with custom MAC and MTU 9000.
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"dummy0\0")
        .attr(IFLA_ADDRESS, &mac)
        .u32(IFLA_MTU, 9000)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    t.eq(b"create dummy0", i64::from(nl.ack(&mut r)), 0);

    // Duplicate creation with NLM_F_EXCL -> EEXIST.
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, b"dummy0\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    t.eq(b"dup dummy0", i64::from(nl.ack(&mut r)), EEXIST);

    // Verify RTM_GETLINK attributes.
    match get_link_by_name(&mut nl, b"dummy0\0") {
        Ok(q) => {
            t.ok(b"ifindex > 1", q.ifindex > 1, q.ifindex as i64);
            t.eq(b"mtu 9000", q.mtu as i64, 9000);
            t.ok(b"mac match", q.mac == mac, 0);
            t.ok(
                b"kind dummy",
                &q.kind[..q.kind_len] == b"dummy",
                q.kind_len as i64,
            );
            t.ok(
                b"flags noarp|bcast",
                (q.flags & (IFF_NOARP | IFF_BROADCAST)) == (IFF_NOARP | IFF_BROADCAST),
                q.flags as i64,
            );
            t.eq(b"up", set_link_up(&mut nl, q.ifindex, true), 0);
            if let Ok(q2) = get_link_by_name(&mut nl, b"dummy0\0") {
                t.ok(
                    b"up flags",
                    (q2.flags & (IFF_UP | IFF_RUNNING | IFF_LOWER_UP))
                        == (IFF_UP | IFF_RUNNING | IFF_LOWER_UP),
                    q2.flags as i64,
                );
            } else {
                t.ok(b"get up", false, 0);
            }
            // Deleting lo returns EOPNOTSUPP.
            t.eq(b"del lo", del_link_by_index(&mut nl, 1), EOPNOTSUPP);
            // Delete dummy0 -> succeeds, then ENODEV.
            t.eq(b"del dummy0", del_link_by_index(&mut nl, q.ifindex), 0);
            t.eq(
                b"gone",
                i64::from(get_link_by_name(&mut nl, b"dummy0\0").err().unwrap_or(0)),
                ENODEV,
            );
        }
        Err(e) => {
            t.ok(b"get dummy0", false, e as i64);
        }
    }

    !t.failed()
}

pub fn create_veth_req(
    nl: &mut Nl,
    name_nul: &[u8],
    peer_name_nul: &[u8],
    peer_pid: Option<u32>,
) -> i64 {
    let mut peer_payload = [0u8; 128];
    let mut ppos = 16; // struct ifinfomsg (zeroed)
    push_attr(&mut peer_payload, &mut ppos, IFLA_IFNAME, peer_name_nul);
    if let Some(pid) = peer_pid {
        push_attr(
            &mut peer_payload,
            &mut ppos,
            IFLA_NET_NS_PID,
            &pid.to_ne_bytes(),
        );
    }
    let mut info_data = [0u8; 160];
    let mut dpos = 0;
    push_attr(
        &mut info_data,
        &mut dpos,
        VETH_INFO_PEER | NLA_F_NESTED,
        &peer_payload[..ppos],
    );
    let mut li = [0u8; 256];
    let li_len = build_linkinfo(&mut li, b"veth\0", Some(&info_data[..dpos]));
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, name_nul)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    i64::from(nl.ack(&mut r))
}

fn test_veth_basic(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };

    t.eq(
        b"create pair",
        create_veth_req(&mut nl, b"veth0\0", b"veth1\0", None),
        0,
    );

    let q0 = get_link_by_name(&mut nl, b"veth0\0");
    let q1 = get_link_by_name(&mut nl, b"veth1\0");
    t.ok(b"get both", q0.is_ok() && q1.is_ok(), 0);
    if let (Ok(q0), Ok(q1)) = (q0, q1) {
        t.ok(
            b"kind0",
            &q0.kind[..q0.kind_len] == b"veth",
            q0.kind_len as i64,
        );
        t.ok(
            b"kind1",
            &q1.kind[..q1.kind_len] == b"veth",
            q1.kind_len as i64,
        );
        t.eq(b"iflink0 == idx1", q0.iflink as i64, q1.ifindex as i64);
        t.eq(b"iflink1 == idx0", q1.iflink as i64, q0.ifindex as i64);

        // Carrier starts off when only one end is UP, turns on when both are UP.
        t.eq(b"up0", set_link_up(&mut nl, q0.ifindex, true), 0);
        if let Ok(a) = get_link_by_name(&mut nl, b"veth0\0") {
            t.ok(
                b"veth0 no carrier yet",
                (a.flags & IFF_LOWER_UP) == 0,
                a.flags as i64,
            );
        }
        // Linkwatch sets the operational state, some time after.
        t.eq(b"up1", set_link_up(&mut nl, q1.ifindex, true), 0);
        if let (Some(a), Some(b)) = (
            wait_operstate(&mut nl, b"veth0\0", IF_OPER_UP),
            wait_operstate(&mut nl, b"veth1\0", IF_OPER_UP),
        ) {
            t.ok(
                b"veth0 carrier on",
                (a.flags & (IFF_UP | IFF_LOWER_UP | IFF_RUNNING))
                    == (IFF_UP | IFF_LOWER_UP | IFF_RUNNING),
                a.flags as i64,
            );
            t.ok(
                b"veth1 carrier on",
                (b.flags & (IFF_UP | IFF_LOWER_UP | IFF_RUNNING))
                    == (IFF_UP | IFF_LOWER_UP | IFF_RUNNING),
                b.flags as i64,
            );
        }
        // Bringing veth1 down drops carrier on veth0 too.
        t.eq(b"down1", set_link_up(&mut nl, q1.ifindex, false), 0);
        if let Ok(a) = get_link_by_name(&mut nl, b"veth0\0") {
            t.ok(
                b"veth0 carrier off",
                (a.flags & IFF_LOWER_UP) == 0,
                a.flags as i64,
            );
        }

        // Deleting veth0 unregisters veth1 as well.
        t.eq(b"del veth0", del_link_by_index(&mut nl, q0.ifindex), 0);
        t.eq(
            b"veth0 gone",
            i64::from(get_link_by_name(&mut nl, b"veth0\0").err().unwrap_or(0)),
            ENODEV,
        );
        t.eq(
            b"veth1 gone",
            i64::from(get_link_by_name(&mut nl, b"veth1\0").err().unwrap_or(0)),
            ENODEV,
        );
    }

    // Check sysfs iflink on a fresh pair in root netns too (outside in_netns).
    let _ = read_sysfs_u32;
    !t.failed()
}

fn ipv4_sa(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

/// Real cross-netns IPv4 ARP + UDP + TCP packet flow over a `veth` pair, plus
/// automatic peer cleanup when the child netns exits.
fn test_veth_xfer(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let mut p_ready = [0i32; 2];
    let mut p_go = [0i32; 2];
    let mut p_srv = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(p_ready.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_go.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_srv.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_done.as_mut_ptr(), 0) != 0
    {
        t.ok(b"pipe", false, 0);
        return false;
    }

    let pid = sys_fork();
    if pid == 0 {
        let ok = sys_unshare(CLONE_NEWNET) == 0;
        let _ = sys_write(p_ready[1] as u64, [u8::from(ok)].as_ptr(), 1);
        let mut b = [0u8; 1];
        if sys_read(p_go[0] as u64, b.as_mut_ptr(), 1) != 1 || b[0] != 1 {
            sys_exit(1);
        }
        let Some(mut nl) = Nl::open() else {
            sys_exit(2);
        };
        let Ok(q) = get_link_by_name(&mut nl, b"vx1\0") else {
            sys_exit(3);
        };
        if set_link_up(&mut nl, q.ifindex, true) != 0 {
            sys_exit(4);
        }
        if addr(&mut nl, true, q.ifindex, [10, 201, 0, 2], 24, NLM_F_CREATE) != 0 {
            sys_exit(5);
        }
        // Start UDP and TCP echo servers on 10.201.0.2.
        let us = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
        let usa = ipv4_sa([10, 201, 0, 2], 7777);
        if us < 0 || sys_bind(us, usa.as_ptr(), 16) != 0 {
            sys_exit(6);
        }
        let ts = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
        let tsa = ipv4_sa([10, 201, 0, 2], 7778);
        if ts < 0 || sys_bind(ts, tsa.as_ptr(), 16) != 0 || sys_listen(ts, 4) != 0 {
            sys_exit(7);
        }
        let _ = sys_write(p_srv[1] as u64, b"R".as_ptr(), 1);

        // Echo one UDP datagram.
        let mut ubuf = [0u8; 32];
        let mut peer_sa = [0u8; 16];
        let mut peer_len = 16u32;
        let un = sys_recvfrom(
            us,
            ubuf.as_mut_ptr(),
            ubuf.len(),
            0,
            peer_sa.as_mut_ptr(),
            &mut peer_len,
        );
        if un != 10 || &ubuf[..10] != b"hello veth" {
            sys_exit(8);
        }
        let _ = sys_sendto(us, b"ack veth".as_ptr(), 8, 0, peer_sa.as_ptr(), peer_len);

        // Echo one TCP payload.
        let acc = sys_accept(ts, core::ptr::null_mut(), core::ptr::null_mut()) as i32;
        if acc < 0 {
            sys_exit(9);
        }
        let mut tbuf = [0u8; 32];
        let tn = sys_recvfrom(
            acc,
            tbuf.as_mut_ptr(),
            tbuf.len(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        if tn != 13 || &tbuf[..13] != b"tcp-over-veth" {
            sys_exit(10);
        }
        let _ = sys_sendto(acc, tbuf.as_ptr(), 13, 0, core::ptr::null(), 0);

        let _ = sys_read(p_done[0] as u64, b.as_mut_ptr(), 1);
        let _ = sys_close(acc as u64);
        let _ = sys_close(ts as u64);
        let _ = sys_close(us as u64);
        sys_exit(0);
    }

    let mut b = [0u8; 1];
    let nr = sys_read(p_ready[0] as u64, b.as_mut_ptr(), 1);
    t.ok(b"child netns", nr == 1 && b[0] == 1, nr);

    if let Some(mut nl) = Nl::open() {
        let cr = create_veth_req(&mut nl, b"vx0\0", b"vx1\0", Some(pid as u32));
        t.eq(b"create cross-ns veth", cr, 0);
        if let Ok(q0) = get_link_by_name(&mut nl, b"vx0\0") {
            t.eq(b"vx0 up", set_link_up(&mut nl, q0.ifindex, true), 0);
            t.eq(
                b"vx0 addr",
                i64::from(addr(
                    &mut nl,
                    true,
                    q0.ifindex,
                    [10, 201, 0, 1],
                    24,
                    NLM_F_CREATE,
                )),
                0,
            );
        } else {
            t.ok(b"get vx0", false, 0);
        }
        let _ = sys_write(p_go[1] as u64, &[1u8] as *const u8, 1);

        let sr = sys_read(p_srv[0] as u64, b.as_mut_ptr(), 1);
        t.ok(b"child servers ready", sr == 1 && b[0] == b'R', sr);

        // UDP exchange across veth pair (exercises ARP resolution + IPv4 + UDP).
        let ucli = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
        let udst = ipv4_sa([10, 201, 0, 2], 7777);
        t.eq(
            b"udp send",
            sys_sendto(ucli, b"hello veth".as_ptr(), 10, 0, udst.as_ptr(), 16),
            10,
        );
        let mut rbuf = [0u8; 32];
        let rn = sys_recvfrom(
            ucli,
            rbuf.as_mut_ptr(),
            rbuf.len(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        t.eq(b"udp echo len", rn, 8);
        t.ok(b"udp echo data", rn == 8 && &rbuf[..8] == b"ack veth", rn);
        let _ = sys_close(ucli as u64);

        // TCP exchange across veth pair.
        let tcli = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
        let tdst = ipv4_sa([10, 201, 0, 2], 7778);
        t.eq(b"tcp connect", sys_connect(tcli, tdst.as_ptr(), 16), 0);
        t.eq(
            b"tcp send",
            sys_sendto(tcli, b"tcp-over-veth".as_ptr(), 13, 0, core::ptr::null(), 0),
            13,
        );
        let tn = sys_recvfrom(
            tcli,
            rbuf.as_mut_ptr(),
            rbuf.len(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        t.eq(b"tcp echo len", tn, 13);
        t.ok(
            b"tcp echo data",
            tn == 13 && &rbuf[..13] == b"tcp-over-veth",
            tn,
        );
        let _ = sys_close(tcli as u64);

        // Let child exit so its netns tears down, then verify vx0 disappears too.
        let _ = sys_write(p_done[1] as u64, b"D".as_ptr(), 1);
        let mut st = 0i32;
        let _ = sys_wait4(pid, &mut st, 0, 0);
        t.eq(b"child exit", st as i64, 0);

        // Wait up to 2s for async netns cleanup workqueue to delete vx0.
        let mut gone = false;
        for _ in 0..40 {
            if get_link_by_name(&mut nl, b"vx0\0").err() == Some(ENODEV as i32) {
                gone = true;
                break;
            }
            msleep(50);
        }
        t.ok(b"vx0 deleted on peer netns exit", gone, 0);
    } else {
        let _ = sys_write(p_go[1] as u64, &[0u8] as *const u8, 1);
        let mut st = 0i32;
        let _ = sys_wait4(pid, &mut st, 0, 0);
        t.ok(b"nl open", false, 0);
    }

    for f in [
        p_ready[0], p_ready[1], p_go[0], p_go[1], p_srv[0], p_srv[1], p_done[0], p_done[1],
    ] {
        let _ = sys_close(f as u64);
    }
    !t.failed()
}

/// Verify sysfs `/sys/class/net/<dev>/iflink` on a `veth` pair in the root netns.
fn test_veth_sysfs() {
    let mut t = T::new(b"VDEV_VETH_SYSFS");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return t.done();
    };
    t.eq(
        b"create",
        create_veth_req(&mut nl, b"vs0\0", b"vs1\0", None),
        0,
    );
    if let (Ok(q0), Ok(q1)) = (
        get_link_by_name(&mut nl, b"vs0\0"),
        get_link_by_name(&mut nl, b"vs1\0"),
    ) {
        t.eq(
            b"sysfs iflink0",
            read_sysfs_u32(b"/sys/class/net/vs0/iflink\0").map_or(-1, i64::from),
            q1.ifindex as i64,
        );
        t.eq(
            b"sysfs iflink1",
            read_sysfs_u32(b"/sys/class/net/vs1/iflink\0").map_or(-1, i64::from),
            q0.ifindex as i64,
        );
        t.eq(b"del", del_link_by_index(&mut nl, q0.ifindex), 0);
    } else {
        t.ok(b"get", false, 0);
    }
    t.done();
}

pub fn create_dummy_req(nl: &mut Nl, name_nul: &[u8]) -> i64 {
    let mut li = [0u8; 256];
    let li_len = build_linkinfo(&mut li, b"dummy\0", None);
    let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r.attr(IFLA_IFNAME, name_nul)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
    i64::from(nl.ack(&mut r))
}

fn rename_link_nl(nl: &mut Nl, idx: u32, new_name_nul: &[u8]) -> i64 {
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(idx, 0, 0));
    r.attr(IFLA_IFNAME, new_name_nul);
    i64::from(nl.ack(&mut r))
}

fn rename_link_ioctl(old_name: &[u8], new_name: &[u8]) -> i64 {
    let s = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    if s < 0 {
        return s as i64;
    }
    let mut ifr = [0u8; 40];
    let on = old_name.len().min(15);
    ifr[..on].copy_from_slice(&old_name[..on]);
    let nn = new_name.len().min(15);
    ifr[16..16 + nn].copy_from_slice(&new_name[..nn]);
    let ret = sys_ioctl(s, SIOCSIFNAME, ifr.as_mut_ptr() as u64);
    let _ = sys_close(s as u64);
    ret
}

fn path_exists(path_nul: &[u8]) -> bool {
    let fd = sys_open(path_nul.as_ptr(), O_RDONLY, 0);
    if fd >= 0 {
        let _ = sys_close(fd as u64);
        true
    } else {
        false
    }
}

/// Link rename via `RTM_SETLINK` (`IFLA_IFNAME`) and `SIOCSIFNAME`: preserves
/// `ifindex`, works both while down and while up (Linux 6.8+ `netif_change_name`),
/// updates `/proc/sys` devconf directories, rejects collisions (`EEXIST`) and
/// bad names (`EINVAL`).
fn test_rename(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"dum_ren0\0"), 0);
    let Ok(q0) = get_link_by_name(&mut nl, b"dum_ren0\0") else {
        t.ok(b"get0", false, 0);
        return false;
    };

    // Rename while DOWN via RTM_SETLINK.
    t.eq(
        b"nl rename down",
        rename_link_nl(&mut nl, q0.ifindex, b"dum_ren1\0"),
        0,
    );
    t.eq(
        b"old gone",
        i64::from(get_link_by_name(&mut nl, b"dum_ren0\0").err().unwrap_or(0)),
        ENODEV,
    );
    if let Ok(q1) = get_link_by_name(&mut nl, b"dum_ren1\0") {
        t.eq(b"same ifindex", q1.ifindex as i64, q0.ifindex as i64);
    } else {
        t.ok(b"get1", false, 0);
    }
    t.ok(
        b"proc old gone",
        !path_exists(b"/proc/sys/net/ipv4/conf/dum_ren0/forwarding\0"),
        0,
    );
    t.ok(
        b"proc new exists",
        path_exists(b"/proc/sys/net/ipv4/conf/dum_ren1/forwarding\0"),
        0,
    );

    // Rename while UP via RTM_SETLINK (supported since Linux 6.8+).
    t.eq(b"up", set_link_up(&mut nl, q0.ifindex, true), 0);
    t.eq(
        b"nl rename up",
        rename_link_nl(&mut nl, q0.ifindex, b"dum_ren2\0"),
        0,
    );
    if let Ok(q2) = get_link_by_name(&mut nl, b"dum_ren2\0") {
        t.eq(b"up same ifindex", q2.ifindex as i64, q0.ifindex as i64);
        t.ok(b"still up", (q2.flags & IFF_UP) != 0, q2.flags as i64);
    } else {
        t.ok(b"get2", false, 0);
    }

    // Rename via SIOCSIFNAME ioctl (while down).
    t.eq(b"down", set_link_up(&mut nl, q0.ifindex, false), 0);
    t.eq(
        b"ioctl rename",
        rename_link_ioctl(b"dum_ren2", b"dum_ren3"),
        0,
    );
    if let Ok(q3) = get_link_by_name(&mut nl, b"dum_ren3\0") {
        t.eq(b"ioctl same ifindex", q3.ifindex as i64, q0.ifindex as i64);
    } else {
        t.ok(b"get3", false, 0);
    }

    // Error cases: collision with lo -> EEXIST, invalid name -> EINVAL.
    t.eq(
        b"eexist",
        rename_link_nl(&mut nl, q0.ifindex, b"lo\0"),
        EEXIST,
    );
    t.eq(
        b"einval",
        rename_link_nl(&mut nl, q0.ifindex, b"bad/name\0"),
        EINVAL,
    );

    t.eq(b"del", del_link_by_index(&mut nl, q0.ifindex), 0);
    !t.failed()
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Rename in root netns updates `/sys/class/net/<name>` and emits a `"move"`
/// uevent carrying `DEVPATH_OLD=` and `INTERFACE=<new>`.
fn test_rename_sysfs_uevent() {
    let mut t = T::new(b"VDEV_RENAME_UEVENT");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return t.done();
    };
    let uev = sys_socket(AF_NETLINK, SOCK_DGRAM, NETLINK_KOBJECT_UEVENT) as i32;
    t.ok(b"uev sock", uev >= 0, uev as i64);
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    sa[8..12].copy_from_slice(&1u32.to_ne_bytes()); // group 1
    t.eq(b"uev bind", sys_bind(uev, sa.as_ptr(), 12), 0);

    t.eq(b"create", create_dummy_req(&mut nl, b"dumsys0\0"), 0);
    if let Ok(q0) = get_link_by_name(&mut nl, b"dumsys0\0") {
        t.eq(
            b"sysfs old",
            read_sysfs_u32(b"/sys/class/net/dumsys0/ifindex\0").map_or(-1, i64::from),
            q0.ifindex as i64,
        );
        // Drain any "add" uevents before renaming.
        let mut ubuf = [0u8; 2048];
        while sys_recvfrom(
            uev,
            ubuf.as_mut_ptr(),
            ubuf.len(),
            MSG_DONTWAIT,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ) > 0
        {}

        t.eq(
            b"rename",
            rename_link_nl(&mut nl, q0.ifindex, b"dumsys1\0"),
            0,
        );
        t.ok(
            b"sysfs old gone",
            !path_exists(b"/sys/class/net/dumsys0/ifindex\0"),
            0,
        );
        t.eq(
            b"sysfs new",
            read_sysfs_u32(b"/sys/class/net/dumsys1/ifindex\0").map_or(-1, i64::from),
            q0.ifindex as i64,
        );

        let mut saw_move = false;
        for _ in 0..16 {
            let n = sys_recvfrom(
                uev,
                ubuf.as_mut_ptr(),
                ubuf.len(),
                MSG_DONTWAIT,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            if n <= 0 {
                break;
            }
            let msg = &ubuf[..n as usize];
            if contains_bytes(msg, b"ACTION=move\0")
                && contains_bytes(msg, b"DEVPATH_OLD=")
                && contains_bytes(msg, b"dumsys0")
                && contains_bytes(msg, b"INTERFACE=dumsys1\0")
            {
                saw_move = true;
                break;
            }
        }
        t.ok(b"move uevent", saw_move, 0);
        t.eq(b"del", del_link_by_index(&mut nl, q0.ifindex), 0);
    } else {
        t.ok(b"get", false, 0);
    }
    if uev >= 0 {
        let _ = sys_close(uev as u64);
    }
    t.done();
}

fn fmt_ns_path(buf: &mut [u8; 32], pid: i64) -> &[u8] {
    let mut digits = [0u8; 20];
    let mut n = 0;
    let mut v = pid as u64;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let mut len = 0;
    for &b in b"/proc/" {
        buf[len] = b;
        len += 1;
    }
    for i in (0..n).rev() {
        buf[len] = digits[i];
        len += 1;
    }
    for &b in b"/ns/net\0" {
        buf[len] = b;
        len += 1;
    }
    &buf[..len]
}

/// Move an existing `veth` end into a child netns via `IFLA_NET_NS_FD` +
/// simultaneous rename (`IFLA_IFNAME`), verify old addresses/flags are cleared,
/// and exchange IPv4 UDP packets across the moved pair; also test
/// `IFLA_NET_NS_PID` move and collision (`EEXIST`).
fn test_move_netns(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let mut p_ready = [0i32; 2];
    let mut p_moved = [0i32; 2];
    let mut p_srv = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(p_ready.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_moved.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_srv.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_done.as_mut_ptr(), 0) != 0
    {
        t.ok(b"pipe", false, 0);
        return false;
    }

    let pid = sys_fork();
    if pid == 0 {
        let ok = sys_unshare(CLONE_NEWNET) == 0;
        // Pre-create a colliding dummy device named "clash0" in child netns.
        let ok2 = if ok {
            Nl::open().is_some_and(|mut nl| create_dummy_req(&mut nl, b"clash0\0") == 0)
        } else {
            false
        };
        let _ = sys_write(p_ready[1] as u64, [u8::from(ok && ok2)].as_ptr(), 1);
        let mut b = [0u8; 1];
        if sys_read(p_moved[0] as u64, b.as_mut_ptr(), 1) != 1 || b[0] != 1 {
            sys_exit(1);
        }
        let Some(mut nl) = Nl::open() else {
            sys_exit(2);
        };
        // peer0 must exist and be DOWN after the netns move.
        let Ok(q) = get_link_by_name(&mut nl, b"peer0\0") else {
            sys_exit(3);
        };
        if q.flags & IFF_UP != 0 {
            sys_exit(4);
        }
        // dpid0 moved via IFLA_NET_NS_PID must also exist here.
        if get_link_by_name(&mut nl, b"dpid0\0").is_err() {
            sys_exit(5);
        }
        if set_link_up(&mut nl, q.ifindex, true) != 0 {
            sys_exit(6);
        }
        if addr(&mut nl, true, q.ifindex, [10, 202, 0, 2], 24, NLM_F_CREATE) != 0 {
            sys_exit(7);
        }
        let us = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
        let usa = ipv4_sa([10, 202, 0, 2], 7780);
        if us < 0 || sys_bind(us, usa.as_ptr(), 16) != 0 {
            sys_exit(8);
        }
        let _ = sys_write(p_srv[1] as u64, b"R".as_ptr(), 1);

        let mut ubuf = [0u8; 32];
        let mut psa = [0u8; 16];
        let mut plen = 16u32;
        let un = sys_recvfrom(
            us,
            ubuf.as_mut_ptr(),
            ubuf.len(),
            0,
            psa.as_mut_ptr(),
            &mut plen,
        );
        if un != 9 || &ubuf[..9] != b"moved-pkt" {
            sys_exit(9);
        }
        let _ = sys_sendto(us, b"moved-ack".as_ptr(), 9, 0, psa.as_ptr(), plen);
        let _ = sys_read(p_done[0] as u64, b.as_mut_ptr(), 1);
        let _ = sys_close(us as u64);
        sys_exit(0);
    }

    let mut b = [0u8; 1];
    let nr = sys_read(p_ready[0] as u64, b.as_mut_ptr(), 1);
    t.ok(b"child ready", nr == 1 && b[0] == 1, nr);

    if let Some(mut nl) = Nl::open() {
        // Create pair in parent netns; bring mv1 UP with a temporary address.
        t.eq(
            b"create veth",
            create_veth_req(&mut nl, b"mv0\0", b"mv1\0", None),
            0,
        );
        t.eq(b"create dpid0", create_dummy_req(&mut nl, b"dpid0\0"), 0);
        t.eq(b"create clash0", create_dummy_req(&mut nl, b"clash0\0"), 0);

        let mut nsp = [0u8; 32];
        let nsfd = sys_open(fmt_ns_path(&mut nsp, pid).as_ptr(), O_RDONLY, 0) as i32;
        t.ok(b"open nsfd", nsfd >= 0, nsfd as i64);

        if let (Ok(q0), Ok(q1), Ok(qd), Ok(qc)) = (
            get_link_by_name(&mut nl, b"mv0\0"),
            get_link_by_name(&mut nl, b"mv1\0"),
            get_link_by_name(&mut nl, b"dpid0\0"),
            get_link_by_name(&mut nl, b"clash0\0"),
        ) {
            t.eq(b"mv1 up pre", set_link_up(&mut nl, q1.ifindex, true), 0);
            t.eq(
                b"mv1 addr pre",
                i64::from(addr(
                    &mut nl,
                    true,
                    q1.ifindex,
                    [10, 202, 0, 99],
                    24,
                    NLM_F_CREATE,
                )),
                0,
            );

            // Moving clash0 into child without alternate name -> EEXIST.
            let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(qc.ifindex, 0, 0));
            r.u32(IFLA_NET_NS_PID, pid as u32);
            t.eq(b"move clash eexist", i64::from(nl.ack(&mut r)), EEXIST);

            // Move dpid0 via IFLA_NET_NS_PID.
            let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(qd.ifindex, 0, 0));
            r.u32(IFLA_NET_NS_PID, pid as u32);
            t.eq(b"move dpid0 pid", i64::from(nl.ack(&mut r)), 0);
            t.eq(
                b"dpid0 gone",
                i64::from(get_link_by_name(&mut nl, b"dpid0\0").err().unwrap_or(0)),
                ENODEV,
            );

            // Move mv1 via IFLA_NET_NS_FD and rename simultaneously to peer0.
            let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(q1.ifindex, 0, 0));
            r.u32(IFLA_NET_NS_FD, nsfd as u32)
                .attr(IFLA_IFNAME, b"peer0\0");
            t.eq(b"move mv1 fd+rename", i64::from(nl.ack(&mut r)), 0);
            t.eq(
                b"mv1 gone",
                i64::from(get_link_by_name(&mut nl, b"mv1\0").err().unwrap_or(0)),
                ENODEV,
            );

            // Configure mv0 in parent netns.
            t.eq(b"mv0 up", set_link_up(&mut nl, q0.ifindex, true), 0);
            t.eq(
                b"mv0 addr",
                i64::from(addr(
                    &mut nl,
                    true,
                    q0.ifindex,
                    [10, 202, 0, 1],
                    24,
                    NLM_F_CREATE,
                )),
                0,
            );
            let _ = sys_write(p_moved[1] as u64, &[1u8] as *const u8, 1);

            let sr = sys_read(p_srv[0] as u64, b.as_mut_ptr(), 1);
            t.ok(b"child srv", sr == 1 && b[0] == b'R', sr);

            let ucli = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
            let dst = ipv4_sa([10, 202, 0, 2], 7780);
            t.eq(
                b"udp send",
                sys_sendto(ucli, b"moved-pkt".as_ptr(), 9, 0, dst.as_ptr(), 16),
                9,
            );
            let mut rbuf = [0u8; 32];
            let rn = sys_recvfrom(
                ucli,
                rbuf.as_mut_ptr(),
                rbuf.len(),
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            t.eq(b"udp ack len", rn, 9);
            t.ok(b"udp ack data", rn == 9 && &rbuf[..9] == b"moved-ack", rn);
            let _ = sys_close(ucli as u64);

            t.eq(b"del clash0", del_link_by_index(&mut nl, qc.ifindex), 0);
        } else {
            t.ok(b"get links", false, 0);
            let _ = sys_write(p_moved[1] as u64, &[0u8] as *const u8, 1);
        }
        if nsfd >= 0 {
            let _ = sys_close(nsfd as u64);
        }
    } else {
        let _ = sys_write(p_moved[1] as u64, &[0u8] as *const u8, 1);
        t.ok(b"nl open", false, 0);
    }

    let _ = sys_write(p_done[1] as u64, b"D".as_ptr(), 1);
    let mut st = 0i32;
    let _ = sys_wait4(pid, &mut st, 0, 0);
    t.eq(b"child exit", st as i64, 0);

    for f in [
        p_ready[0], p_ready[1], p_moved[0], p_moved[1], p_srv[0], p_srv[1], p_done[0], p_done[1],
    ] {
        let _ = sys_close(f as u64);
    }
    !t.failed()
}

fn wait_operstate(nl: &mut Nl, name_nul: &[u8], want: u8) -> Option<LinkQuery> {
    let mut last = None;
    for _ in 0..400 {
        if let Ok(q) = get_link_by_name(nl, name_nul) {
            if q.operstate == want {
                return Some(q);
            }
            last = Some(q);
        }
        msleep(5);
    }
    last
}

/// RFC 2863 operational state & link mode (`IFLA_OPERSTATE`, `IFLA_LINKMODE`):
/// DORMANT link mode holds operstate in DORMANT until userspace transitions it
/// to UP; LOWERLAYERDOWN when veth peer is down; IFF_RUNNING follows operstate.
fn test_operstate(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };

    t.eq(
        b"create veth",
        create_veth_req(&mut nl, b"op0\0", b"op1\0", None),
        0,
    );
    let (Ok(q0), Ok(q1)) = (
        get_link_by_name(&mut nl, b"op0\0"),
        get_link_by_name(&mut nl, b"op1\0"),
    ) else {
        t.ok(b"get", false, 0);
        return false;
    };
    t.eq(b"down op0", q0.operstate as i64, IF_OPER_DOWN as i64);
    t.eq(
        b"default lm0",
        q0.link_mode as i64,
        IF_LINK_MODE_DEFAULT as i64,
    );

    // Put op0 in IF_LINK_MODE_DORMANT.
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(q0.ifindex, 0, 0));
    r.attr(IFLA_LINKMODE, &[IF_LINK_MODE_DORMANT]);
    t.eq(b"set linkmode dormant", i64::from(nl.ack(&mut r)), 0);
    if let Ok(q) = get_link_by_name(&mut nl, b"op0\0") {
        t.eq(
            b"lm0 == dormant",
            q.link_mode as i64,
            IF_LINK_MODE_DORMANT as i64,
        );
    }

    // Bring op0 UP while op1 is DOWN -> LOWERLAYERDOWN, !IFF_RUNNING.
    t.eq(b"up op0", set_link_up(&mut nl, q0.ifindex, true), 0);
    if let Some(q) = wait_operstate(&mut nl, b"op0\0", IF_OPER_LOWERLAYERDOWN) {
        t.eq(
            b"op0 lowerlayerdown",
            q.operstate as i64,
            IF_OPER_LOWERLAYERDOWN as i64,
        );
        t.ok(
            b"op0 not running",
            (q.flags & IFF_RUNNING) == 0,
            q.flags as i64,
        );
    } else {
        t.ok(b"wait lowerlayerdown", false, 0);
    }

    // Bring op1 UP -> op1 becomes UP+RUNNING, op0 becomes DORMANT+!RUNNING.
    t.eq(b"up op1", set_link_up(&mut nl, q1.ifindex, true), 0);
    if let Some(q) = wait_operstate(&mut nl, b"op1\0", IF_OPER_UP) {
        t.eq(b"op1 up", q.operstate as i64, IF_OPER_UP as i64);
        t.ok(b"op1 running", (q.flags & IFF_RUNNING) != 0, q.flags as i64);
    } else {
        t.ok(b"wait op1 up", false, 0);
    }
    if let Some(q) = wait_operstate(&mut nl, b"op0\0", IF_OPER_DORMANT) {
        t.eq(b"op0 dormant", q.operstate as i64, IF_OPER_DORMANT as i64);
        t.ok(
            b"op0 lower_up",
            (q.flags & IFF_LOWER_UP) != 0,
            q.flags as i64,
        );
        t.ok(
            b"op0 dormant !running",
            (q.flags & IFF_RUNNING) == 0,
            q.flags as i64,
        );
    } else {
        t.ok(b"wait op0 dormant", false, 0);
    }

    // Userspace promotes op0 from DORMANT -> UP: IFF_RUNNING turns ON.
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(q0.ifindex, 0, 0));
    r.attr(IFLA_OPERSTATE, &[IF_OPER_UP]);
    t.eq(b"set operstate up", i64::from(nl.ack(&mut r)), 0);
    if let Ok(q) = get_link_by_name(&mut nl, b"op0\0") {
        t.eq(b"op0 promoted up", q.operstate as i64, IF_OPER_UP as i64);
        t.ok(
            b"op0 now running",
            (q.flags & IFF_RUNNING) != 0,
            q.flags as i64,
        );
    }

    // Userspace transitions op0 back UP -> DORMANT: IFF_RUNNING clears.
    let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(q0.ifindex, 0, 0));
    r.attr(IFLA_OPERSTATE, &[IF_OPER_DORMANT]);
    t.eq(b"set operstate dormant", i64::from(nl.ack(&mut r)), 0);
    if let Ok(q) = get_link_by_name(&mut nl, b"op0\0") {
        t.eq(
            b"op0 back dormant",
            q.operstate as i64,
            IF_OPER_DORMANT as i64,
        );
        t.ok(
            b"op0 running off",
            (q.flags & IFF_RUNNING) == 0,
            q.flags as i64,
        );
    }

    t.eq(b"del op0", del_link_by_index(&mut nl, q0.ifindex), 0);
    !t.failed()
}

/// Verify `/sys/class/net/<dev>/link_mode` and `/sys/class/net/<dev>/operstate`.
fn test_operstate_sysfs() {
    let mut t = T::new(b"VDEV_OPERSTATE_SYSFS");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return t.done();
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"dop0\0"), 0);
    if let Ok(q) = get_link_by_name(&mut nl, b"dop0\0") {
        t.eq(
            b"sysfs lm 0",
            read_sysfs_u32(b"/sys/class/net/dop0/link_mode\0").map_or(-1, i64::from),
            0,
        );
        t.eq(b"up", set_link_up(&mut nl, q.ifindex, true), 0);
        if let Ok(qu) = get_link_by_name(&mut nl, b"dop0\0") {
            t.eq(
                b"dummy up unknown",
                qu.operstate as i64,
                IF_OPER_UNKNOWN as i64,
            );
        }
        let mut r = Req::new(RTM_SETLINK, 0, &ifinfo(q.ifindex, 0, 0));
        r.attr(IFLA_LINKMODE, &[IF_LINK_MODE_DORMANT])
            .attr(IFLA_OPERSTATE, &[IF_OPER_DORMANT]);
        t.eq(b"set dormant", i64::from(nl.ack(&mut r)), 0);
        t.eq(
            b"sysfs lm 1",
            read_sysfs_u32(b"/sys/class/net/dop0/link_mode\0").map_or(-1, i64::from),
            1,
        );
        // Check operstate file reads "dormant\n".
        let fd = sys_open(b"/sys/class/net/dop0/operstate\0".as_ptr(), O_RDONLY, 0);
        let mut buf = [0u8; 32];
        let n = if fd >= 0 {
            let k = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
            let _ = sys_close(fd as u64);
            k
        } else {
            -1
        };
        t.ok(
            b"sysfs operstate dormant",
            n == 8 && &buf[..8] == b"dormant\n",
            n,
        );
        t.eq(b"del", del_link_by_index(&mut nl, q.ifindex), 0);
    } else {
        t.ok(b"get", false, 0);
    }
    t.done();
}

fn get_link_by_index(nl: &mut Nl, idx: u32) -> Result<LinkQuery, i32> {
    let mut r = Req::new(RTM_GETLINK, 0, &ifinfo(idx, 0, 0));
    let seq = nl.send(&mut r);
    let buf = rxbuf();
    let n = nl.recv(buf, 0);
    let mut err = -19;
    let mut out: Option<LinkQuery> = None;
    if n > 0 {
        each_msg(&buf[..n as usize], &mut |m| {
            if m.seq != seq {
                return;
            }
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                err = i32::from_ne_bytes([m.body[0], m.body[1], m.body[2], m.body[3]]);
            } else if m.ty == RTM_NEWLINK && m.body.len() >= 16 {
                let ifindex = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
                let flags = u32::from_ne_bytes([m.body[8], m.body[9], m.body[10], m.body[11]]);
                let iflink = m
                    .attr(16, IFLA_LINK)
                    .and_then(|b| {
                        (b.len() >= 4).then(|| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                    })
                    .unwrap_or(ifindex);
                let mtu = m
                    .attr(16, IFLA_MTU)
                    .and_then(|b| {
                        (b.len() >= 4).then(|| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                    })
                    .unwrap_or(0);
                let operstate = m
                    .attr(16, IFLA_OPERSTATE)
                    .and_then(|b| b.first().copied())
                    .unwrap_or(0);
                let link_mode = m
                    .attr(16, IFLA_LINKMODE)
                    .and_then(|b| b.first().copied())
                    .unwrap_or(0);
                let mut mac = [0u8; 6];
                if let Some(a) = m.attr(16, IFLA_ADDRESS)
                    && a.len() >= 6
                {
                    mac.copy_from_slice(&a[..6]);
                }
                let mut kind = [0u8; 16];
                let mut kind_len = 0;
                if let Some(li) = m.attr(16, IFLA_LINKINFO)
                    && let Some(k) = find_nested_attr(li, IFLA_INFO_KIND)
                {
                    let l = k.iter().position(|&c| c == 0).unwrap_or(k.len()).min(16);
                    kind[..l].copy_from_slice(&k[..l]);
                    kind_len = l;
                }
                out = Some(LinkQuery {
                    ifindex,
                    flags,
                    iflink,
                    mtu,
                    operstate,
                    link_mode,
                    mac,
                    kind,
                    kind_len,
                });
            }
        });
    }
    out.ok_or(err)
}

/// Edge-case virtual link creation, group deletion, and address-label rename tests:
/// - #4: dellink by group 0 -> EPERM; group containing non-deletable lo -> EOPNOTSUPP deleting nothing
/// - #12: rename rewrites address labels (preserving :N suffixes) and SIOCGIFADDR works on new name
/// - #18: unnamed veth peer inherits MTU and target netns
/// - #19: requested ifindex honored on dummy & veth (primary + peer), EBUSY on collision
/// - #20: IFLA_MASTER rejected on dummy & veth creation, leaving no device behind
fn test_create_del_edges(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return false;
    };
    let mut dli = [0u8; 256];
    let dli_len = build_linkinfo(&mut dli, b"dummy\0", None);
    let mut vli = [0u8; 256];
    let vli_len = build_linkinfo(&mut vli, b"veth\0", None);

    // #4: group 0 dellink -> EPERM; group containing lo -> EOPNOTSUPP deleting nothing.
    t.eq(b"create dg0", create_dummy_req(&mut nl, b"dg0\0"), 0);
    let dg0_idx = get_link_by_name(&mut nl, b"dg0\0").map_or(0, |q| q.ifindex);
    let mut del_g0 = Req::new(RTM_DELLINK, 0, &ifinfo(0, 0, 0));
    del_g0.u32(IFLA_GROUP, 0);
    t.eq(
        b"dellink group 0 eperm",
        i64::from(nl.ack(&mut del_g0)),
        EPERM,
    );
    t.ok(
        b"dg0 survived group 0",
        get_link_by_name(&mut nl, b"dg0\0").is_ok(),
        0,
    );

    let mut set_lo_g = Req::new(RTM_SETLINK, 0, &ifinfo(1, 0, 0));
    set_lo_g.u32(IFLA_GROUP, 77);
    t.eq(b"lo group 77", i64::from(nl.ack(&mut set_lo_g)), 0);
    let mut set_dg0_g = Req::new(RTM_SETLINK, 0, &ifinfo(dg0_idx, 0, 0));
    set_dg0_g.u32(IFLA_GROUP, 77);
    t.eq(b"dg0 group 77", i64::from(nl.ack(&mut set_dg0_g)), 0);
    let mut del_g77 = Req::new(RTM_DELLINK, 0, &ifinfo(0, 0, 0));
    del_g77.u32(IFLA_GROUP, 77);
    t.eq(
        b"dellink mixed group eopnotsupp",
        i64::from(nl.ack(&mut del_g77)),
        EOPNOTSUPP,
    );
    t.ok(
        b"dg0 survived mixed group",
        get_link_by_name(&mut nl, b"dg0\0").is_ok(),
        0,
    );
    let mut set_lo_0 = Req::new(RTM_SETLINK, 0, &ifinfo(1, 0, 0));
    set_lo_0.u32(IFLA_GROUP, 0);
    t.eq(b"lo group 0", i64::from(nl.ack(&mut set_lo_0)), 0);
    let mut del_g77_ok = Req::new(RTM_DELLINK, 0, &ifinfo(0, 0, 0));
    del_g77_ok.u32(IFLA_GROUP, 77);
    t.eq(
        b"dellink virt group ok",
        i64::from(nl.ack(&mut del_g77_ok)),
        0,
    );
    t.eq(
        b"dg0 deleted by group",
        i64::from(get_link_by_name(&mut nl, b"dg0\0").err().unwrap_or(0)),
        ENODEV,
    );

    // #12: rename rewrites address labels (preserving :N suffixes) and SIOCGIFADDR works on new name.
    t.eq(b"create rn_a", create_dummy_req(&mut nl, b"rn_a\0"), 0);
    if let Ok(qa) = get_link_by_name(&mut nl, b"rn_a\0") {
        t.eq(b"rn_a up", set_link_up(&mut nl, qa.ifindex, true), 0);
        let add_lbl = |nl: &mut Nl, ip: [u8; 4], lbl_nul: &[u8]| -> i64 {
            let mut ifa = [0u8; 8];
            ifa[0] = crate::net::nl::AF_INET;
            ifa[1] = 24;
            ifa[4..8].copy_from_slice(&qa.ifindex.to_ne_bytes());
            let mut r = Req::new(RTM_NEWADDR, NLM_F_CREATE, &ifa);
            r.attr(IFA_LOCAL, &ip)
                .attr(IFA_ADDRESS, &ip)
                .attr(IFA_LABEL, lbl_nul);
            i64::from(nl.ack(&mut r))
        };
        t.eq(b"add rn_a", add_lbl(&mut nl, [10, 230, 0, 1], b"rn_a\0"), 0);
        t.eq(
            b"add rn_a:1",
            add_lbl(&mut nl, [10, 230, 0, 2], b"rn_a:1\0"),
            0,
        );
        let mut ren = Req::new(RTM_SETLINK, 0, &ifinfo(qa.ifindex, 0, 0));
        ren.attr(IFLA_IFNAME, b"rn_b\0");
        t.eq(b"rename rn_a->rn_b", i64::from(nl.ack(&mut ren)), 0);

        let ioc = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
        let check_gifaddr = |nm: &[u8], want: [u8; 4]| -> bool {
            let mut ifr = [0u8; 40];
            ifr[..nm.len()].copy_from_slice(nm);
            sys_ioctl(ioc, SIOCGIFADDR, ifr.as_mut_ptr() as u64) == 0 && ifr[20..24] == want
        };
        t.ok(b"gifaddr rn_b", check_gifaddr(b"rn_b", [10, 230, 0, 1]), 0);
        t.ok(
            b"gifaddr rn_b:1",
            check_gifaddr(b"rn_b:1", [10, 230, 0, 2]),
            0,
        );
        let _ = sys_close(ioc as u64);

        let mut ad = Req::new(
            RTM_GETADDR,
            NLM_F_DUMP,
            &[crate::net::nl::AF_INET, 0, 0, 0, 0, 0, 0, 0],
        );
        let mut saw_b = false;
        let mut saw_b1 = false;
        let mut saw_old = false;
        nl.dump(&mut ad, &mut |m| {
            if m.ty != RTM_NEWADDR || m.body.len() < 8 {
                return;
            }
            let idx = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
            if idx != qa.ifindex {
                return;
            }
            if let Some(lb) = m.attr(8, IFA_LABEL) {
                let s = lb.split(|&c| c == 0).next().unwrap_or(lb);
                if s == b"rn_b" {
                    saw_b = true;
                } else if s == b"rn_b:1" {
                    saw_b1 = true;
                } else if s.starts_with(b"rn_a") {
                    saw_old = true;
                }
            }
        });
        t.ok(b"label rn_b", saw_b, 0);
        t.ok(b"label rn_b:1", saw_b1, 0);
        t.ok(b"no old label rn_a", !saw_old, 0);
        t.eq(b"del rn_b", del_link_by_index(&mut nl, qa.ifindex), 0);
    } else {
        t.ok(b"get rn_a", false, 0);
    }

    // #18: unnamed veth peer inherits main MTU and target netns.
    let mut r_uv = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r_uv.attr(IFLA_IFNAME, b"uv0\0")
        .u32(IFLA_MTU, 9000)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &vli[..vli_len]);
    t.eq(b"create unnamed veth", i64::from(nl.ack(&mut r_uv)), 0);
    if let Ok(q_uv) = get_link_by_name(&mut nl, b"uv0\0") {
        t.eq(b"uv0 mtu 9000", i64::from(q_uv.mtu), 9000);
        if let Ok(q_peer) = get_link_by_index(&mut nl, q_uv.iflink) {
            t.eq(b"unnamed peer mtu 9000", i64::from(q_peer.mtu), 9000);
        } else {
            t.ok(b"get unnamed peer", false, i64::from(q_uv.iflink));
        }
        t.eq(b"del uv0", del_link_by_index(&mut nl, q_uv.ifindex), 0);
    } else {
        t.ok(b"get uv0", false, 0);
    }

    // Unnamed veth created with IFLA_NET_NS_PID puts BOTH ends in target netns.
    let mut p_ready = [-1i32; 2];
    let mut p_go = [-1i32; 2];
    t.eq(b"pipe1", sys_pipe2(p_ready.as_mut_ptr(), 0), 0);
    t.eq(b"pipe2", sys_pipe2(p_go.as_mut_ptr(), 0), 0);
    let cpid = sys_fork();
    if cpid == 0 {
        let _ = sys_close(p_ready[0] as u64);
        let _ = sys_close(p_go[1] as u64);
        if sys_unshare(CLONE_NEWNET) != 0 {
            sys_exit(2);
        }
        let _ = sys_write(p_ready[1] as u64, b"R".as_ptr(), 1);
        let mut b = [0u8; 1];
        let _ = sys_read(p_go[0] as u64, b.as_mut_ptr(), 1);
        let Some(mut cnl) = Nl::open() else {
            sys_exit(3);
        };
        let Ok(qu) = get_link_by_name(&mut cnl, b"uv_ns\0") else {
            sys_exit(4);
        };
        if qu.mtu != 4000 {
            sys_exit(5);
        }
        let Ok(qp) = get_link_by_index(&mut cnl, qu.iflink) else {
            sys_exit(6);
        };
        if qp.ifindex == qu.ifindex || qp.mtu != 4000 {
            sys_exit(7);
        }
        sys_exit(0);
    }
    let _ = sys_close(p_ready[1] as u64);
    let _ = sys_close(p_go[0] as u64);
    let mut rb = [0u8; 1];
    let _ = sys_read(p_ready[0] as u64, rb.as_mut_ptr(), 1);
    let mut r_uvns = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r_uvns
        .attr(IFLA_IFNAME, b"uv_ns\0")
        .u32(IFLA_NET_NS_PID, cpid as u32)
        .u32(IFLA_MTU, 4000)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &vli[..vli_len]);
    t.eq(b"create uv_ns", i64::from(nl.ack(&mut r_uvns)), 0);
    // Neither end should exist in parent netns.
    t.eq(
        b"uv_ns not in parent",
        i64::from(get_link_by_name(&mut nl, b"uv_ns\0").err().unwrap_or(0)),
        ENODEV,
    );
    let _ = sys_write(p_go[1] as u64, b"G".as_ptr(), 1);
    let mut st = 0i32;
    let _ = sys_wait4(cpid, &mut st, 0, 0);
    t.eq(b"uv_ns child ok", i64::from(st), 0);
    let _ = sys_close(p_ready[0] as u64);
    let _ = sys_close(p_go[1] as u64);

    // #19: requested ifindex honored on dummy & veth (primary + peer); EBUSY on collision.
    let mut r_idx = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(123, 0, 0));
    r_idx
        .attr(IFLA_IFNAME, b"idx_d\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &dli[..dli_len]);
    t.eq(b"create dummy idx 123", i64::from(nl.ack(&mut r_idx)), 0);
    t.eq(
        b"dummy got idx 123",
        get_link_by_name(&mut nl, b"idx_d\0").map_or(-1, |q| i64::from(q.ifindex)),
        123,
    );

    let create_veth_idx = |nl: &mut Nl, na: &[u8], ia: u32, nb: &[u8], ib: u32| -> i64 {
        let mut peer_payload = [0u8; 128];
        peer_payload[4..8].copy_from_slice(&ib.to_ne_bytes());
        let mut ppos = 16;
        push_attr(&mut peer_payload, &mut ppos, IFLA_IFNAME, nb);
        let mut info_data = [0u8; 160];
        let mut dpos = 0;
        push_attr(
            &mut info_data,
            &mut dpos,
            VETH_INFO_PEER,
            &peer_payload[..ppos],
        );
        let mut li = [0u8; 256];
        let li_len = build_linkinfo(&mut li, b"veth\0", Some(&info_data[..dpos]));
        let mut r = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(ia, 0, 0));
        r.attr(IFLA_IFNAME, na)
            .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..li_len]);
        i64::from(nl.ack(&mut r))
    };
    t.eq(
        b"create veth idx 124/125",
        create_veth_idx(&mut nl, b"idx_va\0", 124, b"idx_vb\0", 125),
        0,
    );
    t.eq(
        b"veth got idx 124",
        get_link_by_name(&mut nl, b"idx_va\0").map_or(-1, |q| i64::from(q.ifindex)),
        124,
    );
    t.eq(
        b"veth peer got idx 125",
        get_link_by_name(&mut nl, b"idx_vb\0").map_or(-1, |q| i64::from(q.ifindex)),
        125,
    );
    t.eq(
        b"veth dup idx ebusy",
        create_veth_idx(&mut nl, b"idx_da\0", 126, b"idx_db\0", 126),
        EBUSY,
    );
    t.eq(
        b"veth busy peer idx ebusy",
        create_veth_idx(&mut nl, b"idx_ba\0", 127, b"idx_bb\0", 123),
        EBUSY,
    );
    t.eq(
        b"no leftover idx_ba",
        i64::from(get_link_by_name(&mut nl, b"idx_ba\0").err().unwrap_or(0)),
        ENODEV,
    );
    t.eq(b"del idx_d", del_link_by_index(&mut nl, 123), 0);
    t.eq(b"del idx_va", del_link_by_index(&mut nl, 124), 0);

    // Primary veth requesting the next auto-allocated ifindex with auto-allocated peer:
    // Linux veth_newlink registers peer first (claiming next_idx), then dev collides
    // (EBUSY) and rolls back peer so neither end leaks.
    t.eq(b"create probe", create_dummy_req(&mut nl, b"idx_p\0"), 0);
    let next_idx = get_link_by_name(&mut nl, b"idx_p\0").map_or(0, |q| q.ifindex + 1);
    if next_idx > 1 {
        t.eq(
            b"veth req next_idx ebusy",
            create_veth_idx(&mut nl, b"idx_na\0", next_idx, b"idx_nb\0", 0),
            EBUSY,
        );
        t.eq(
            b"veth rollback peer gone",
            i64::from(get_link_by_name(&mut nl, b"idx_nb\0").err().unwrap_or(0)),
            ENODEV,
        );
        t.eq(
            b"veth rollback dev gone",
            i64::from(get_link_by_name(&mut nl, b"idx_na\0").err().unwrap_or(0)),
            ENODEV,
        );
    }
    if let Ok(qp) = get_link_by_name(&mut nl, b"idx_p\0") {
        t.eq(b"del idx_p", del_link_by_index(&mut nl, qp.ifindex), 0);
    }

    // Requesting i32::MAX must not poison subsequent auto-allocated ifindexes.
    let max_idx = i32::MAX as u32;
    let mut r_max = Req::new(
        RTM_NEWLINK,
        NLM_F_CREATE | NLM_F_EXCL,
        &ifinfo(max_idx, 0, 0),
    );
    r_max
        .attr(IFLA_IFNAME, b"idx_max\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &dli[..dli_len]);
    t.eq(b"create dummy i32::MAX", i64::from(nl.ack(&mut r_max)), 0);
    t.eq(
        b"create after max",
        create_dummy_req(&mut nl, b"idx_after\0"),
        0,
    );
    if let Ok(qa) = get_link_by_name(&mut nl, b"idx_after\0") {
        t.ok(
            b"after max positive idx",
            qa.ifindex > 0 && qa.ifindex <= max_idx,
            i64::from(qa.ifindex),
        );
        t.eq(b"del idx_after", del_link_by_index(&mut nl, qa.ifindex), 0);
    } else {
        t.ok(b"get idx_after", false, 0);
    }
    t.eq(b"del idx_max", del_link_by_index(&mut nl, max_idx), 0);

    // #20: IFLA_MASTER rejected on dummy & veth creation, leaving no device behind.
    let mut r_dm = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r_dm.attr(IFLA_IFNAME, b"m_fail\0")
        .u32(IFLA_MASTER, 1)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &dli[..dli_len]);
    t.eq(
        b"dummy master eopnotsupp",
        i64::from(nl.ack(&mut r_dm)),
        EOPNOTSUPP,
    );
    t.eq(
        b"m_fail not created",
        i64::from(get_link_by_name(&mut nl, b"m_fail\0").err().unwrap_or(0)),
        ENODEV,
    );
    let mut r_vm = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    r_vm.attr(IFLA_IFNAME, b"vm_fail\0")
        .u32(IFLA_MASTER, 1)
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &vli[..vli_len]);
    t.eq(
        b"veth master eopnotsupp",
        i64::from(nl.ack(&mut r_vm)),
        EOPNOTSUPP,
    );
    t.eq(
        b"vm_fail not created",
        i64::from(get_link_by_name(&mut nl, b"vm_fail\0").err().unwrap_or(0)),
        ENODEV,
    );

    !t.failed()
}

/// #10 + #11: Moving a netdev to another netns invalidates the cached sysfs
/// dentry in the old netns (ENOENT), emits `remove` uevent to the old netns,
/// and emits `add` uevent to the target netns.
fn test_move_sysfs_uevent() {
    let mut t = T::new(b"VDEV_MOVE_SYSFS_UEVENT");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return t.done();
    };
    t.eq(b"create mvsys0", create_dummy_req(&mut nl, b"mvsys0\0"), 0);
    let Ok(qm) = get_link_by_name(&mut nl, b"mvsys0\0") else {
        t.ok(b"get mvsys0", false, 0);
        return t.done();
    };

    // Prime old netns sysfs dentry cache for /sys/class/net/mvsys0.
    t.eq(
        b"sysfs before move",
        read_sysfs_u32(b"/sys/class/net/mvsys0/ifindex\0").map_or(-1, i64::from),
        i64::from(qm.ifindex),
    );

    // Open uevent listener in init_net before the move.
    let uev_old = sys_socket(AF_NETLINK, SOCK_DGRAM, NETLINK_KOBJECT_UEVENT) as i32;
    let mut usa = [0u8; 12];
    usa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    usa[8..12].copy_from_slice(&1u32.to_ne_bytes()); // group 1
    t.eq(b"uev old bind", sys_bind(uev_old, usa.as_ptr(), 12), 0);

    let mut p_ready = [-1i32; 2];
    let mut p_go = [-1i32; 2];
    t.eq(b"pipe1", sys_pipe2(p_ready.as_mut_ptr(), 0), 0);
    t.eq(b"pipe2", sys_pipe2(p_go.as_mut_ptr(), 0), 0);

    let cpid = sys_fork();
    if cpid == 0 {
        let _ = sys_close(uev_old as u64);
        let _ = sys_close(p_ready[0] as u64);
        let _ = sys_close(p_go[1] as u64);
        if sys_unshare(CLONE_NEWNET) != 0 {
            sys_exit(2);
        }
        let uev_new = sys_socket(AF_NETLINK, SOCK_DGRAM, NETLINK_KOBJECT_UEVENT) as i32;
        if uev_new < 0 || sys_bind(uev_new, usa.as_ptr(), 12) != 0 {
            sys_exit(3);
        }
        let _ = sys_write(p_ready[1] as u64, b"R".as_ptr(), 1);
        let mut b = [0u8; 1];
        let _ = sys_read(p_go[0] as u64, b.as_mut_ptr(), 1);
        let mut ubuf = [0u8; 1024];
        let mut saw_add = false;
        for _ in 0..32 {
            let n = sys_recvfrom(
                uev_new,
                ubuf.as_mut_ptr(),
                ubuf.len(),
                MSG_DONTWAIT,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            );
            if n <= 0 {
                break;
            }
            let s = &ubuf[..n as usize];
            if s.windows(10).any(|w| w == b"ACTION=add")
                && s.windows(16).any(|w| w == b"INTERFACE=mvsys0")
            {
                saw_add = true;
                break;
            }
        }
        let _ = sys_close(uev_new as u64);
        sys_exit(if saw_add { 0 } else { 4 });
    }

    let _ = sys_close(p_ready[1] as u64);
    let _ = sys_close(p_go[0] as u64);
    let mut rb = [0u8; 1];
    let _ = sys_read(p_ready[0] as u64, rb.as_mut_ptr(), 1);

    // Move mvsys0 into child's netns keeping its name.
    let mut mv = Req::new(RTM_SETLINK, 0, &ifinfo(qm.ifindex, 0, 0));
    mv.u32(IFLA_NET_NS_PID, cpid as u32);
    t.eq(b"move mvsys0", i64::from(nl.ack(&mut mv)), 0);

    // #10: Cached dentry in old netns sysfs must now return ENOENT.
    let fd_after = sys_open(b"/sys/class/net/mvsys0/ifindex\0".as_ptr(), O_RDONLY, 0);
    if fd_after >= 0 {
        let _ = sys_close(fd_after as u64);
    }
    t.eq(b"sysfs enoent after move", fd_after, ENOENT);

    // #11: Old netns uevent socket must receive ACTION=remove for mvsys0.
    let mut ubuf = [0u8; 1024];
    let mut saw_remove = false;
    for _ in 0..32 {
        let n = sys_recvfrom(
            uev_old,
            ubuf.as_mut_ptr(),
            ubuf.len(),
            MSG_DONTWAIT,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        if n <= 0 {
            break;
        }
        let s = &ubuf[..n as usize];
        if s.windows(13).any(|w| w == b"ACTION=remove")
            && s.windows(16).any(|w| w == b"INTERFACE=mvsys0")
        {
            saw_remove = true;
            break;
        }
    }
    t.ok(b"old netns remove uevent", saw_remove, 0);

    let _ = sys_write(p_go[1] as u64, b"G".as_ptr(), 1);
    let mut st = 0i32;
    let _ = sys_wait4(cpid, &mut st, 0, 0);
    t.eq(b"new netns add uevent", i64::from(st), 0);

    let _ = sys_close(uev_old as u64);
    let _ = sys_close(p_ready[0] as u64);
    let _ = sys_close(p_go[1] as u64);
    t.done();
}

pub fn run_tests() {
    crate::helpers::println(b"=== Virtual Link (dummy/veth) Tests ===");
    ensure_vdev_modules();
    in_netns(b"VDEV_DUMMY", test_dummy);
    in_netns(b"VDEV_VETH_BASIC", test_veth_basic);
    in_netns(b"VDEV_VETH_XFER", test_veth_xfer);
    test_veth_sysfs();
    in_netns(b"VDEV_RENAME", test_rename);
    test_rename_sysfs_uevent();
    in_netns(b"VDEV_MOVE_NETNS", test_move_netns);
    in_netns(b"VDEV_OPERSTATE", test_operstate);
    test_operstate_sysfs();
    in_netns(b"VDEV_CREATE_DEL_EDGES", test_create_del_edges);
    test_move_sysfs_uevent();
}
