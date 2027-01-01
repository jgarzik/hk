//! Differential tests for loadable `bridge`, `br_netfilter`, and `vxlan`
//! RTNL link types (hk and Linux), each isolated in a fresh network namespace.

use hk_syscall::{Stat, sys_sendto, sys_stat};

use crate::harness::T;
use crate::helpers::{ensure_module, read_file};
use crate::net::device::vdev::ensure_vdev_modules;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;

const RTM_DELLINK: u16 = 17;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
const IFLA_VXLAN_ID: u16 = 1;
const IFLA_VXLAN_PORT: u16 = 15;
const NLA_F_NESTED: u16 = 1 << 15;

fn push_attr(buf: &mut [u8], pos: &mut usize, ty: u16, data: &[u8]) {
    let nla_len = 4 + data.len();
    buf[*pos..*pos + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
    buf[*pos + 2..*pos + 4].copy_from_slice(&ty.to_ne_bytes());
    buf[*pos + 4..*pos + 4 + data.len()].copy_from_slice(data);
    *pos += (nla_len + 3) & !3;
}

fn begin_nest(buf: &mut [u8], pos: &mut usize, ty: u16) -> usize {
    let start = *pos;
    buf[start + 2..start + 4].copy_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
    *pos += 4;
    start
}

fn end_nest(buf: &mut [u8], pos: &mut usize, start: usize) {
    let len = (*pos - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
}

fn finish_hdr(buf: &mut [u8], pos: usize, ty: u16, flags: u16, seq: u32) {
    buf[0..4].copy_from_slice(&(pos as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&ty.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
}

fn each_attr<'a>(mut b: &'a [u8], f: &mut dyn FnMut(u16, &'a [u8])) {
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]);
        if len < 4 || len > b.len() {
            return;
        }
        f(ty, &b[4..len]);
        b = &b[((len + 3) & !3).min(b.len())..];
    }
}

fn send_raw_ack(nl: &mut Nl, msg: &[u8], seq: u32) -> i32 {
    let dst = nladdr(0, 0);
    if sys_sendto(nl.fd, msg, 0, &dst) != msg.len() as i64 {
        return -5;
    }
    nl.wait_ack(seq)
}

struct LinkInfo {
    ifindex: i32,
    master: i32,
    kind: [u8; 16],
    kind_len: usize,
}

fn get_link_by_name(nl: &Nl, name_z: &[u8], seq: u32) -> Option<LinkInfo> {
    let mut buf = [0u8; 128];
    let mut pos = 32;
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, name_z);
    finish_hdr(&mut buf, pos, RTM_GETLINK, NLM_F_REQUEST, seq);
    let dst = nladdr(0, 0);
    if sys_sendto(nl.fd, &buf[..pos], 0, &dst) != pos as i64 {
        return None;
    }
    let mut rx = rxbuf();
    let n = nl.recv(&mut rx, 0);
    if n <= 0 {
        return None;
    }
    let mut out = None;
    each_msg(&rx[..n as usize], &mut |m| {
        if m.ty != RTM_NEWLINK || m.body.len() < 16 {
            return;
        }
        let ifindex = i32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
        let mut master = 0i32;
        let mut kind = [0u8; 16];
        let mut kind_len = 0usize;
        each_attr(&m.body[16..], &mut |aty, adata| {
            let t = aty & 0x3fff;
            if t == IFLA_MASTER && adata.len() >= 4 {
                master = i32::from_ne_bytes([adata[0], adata[1], adata[2], adata[3]]);
            } else if t == IFLA_LINKINFO {
                each_attr(adata, &mut |ity, idata| {
                    if (ity & 0x3fff) == IFLA_INFO_KIND {
                        let z = idata.iter().position(|&b| b == 0).unwrap_or(idata.len());
                        let c = z.min(kind.len());
                        kind[..c].copy_from_slice(&idata[..c]);
                        kind_len = c;
                    }
                });
            }
        });
        out = Some(LinkInfo {
            ifindex,
            master,
            kind,
            kind_len,
        });
    });
    out
}

fn bridge_test(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    ensure_vdev_modules();
    if !t.ok(b"modprobe bridge", ensure_module(c"bridge"), -1)
        || !t.ok(b"modprobe br_netfilter", ensure_module(c"br_netfilter"), -1)
    {
        return !t.failed();
    }
    let mut st = Stat::default();
    t.eq(b"sys_bridge", sys_stat(c"/sys/module/bridge", &mut st), 0);
    t.eq(
        b"sys_br_nf",
        sys_stat(c"/sys/module/br_netfilter", &mut st),
        0,
    );
    let mut sbuf = [0u8; 32];
    let sn = read_file(c"/proc/sys/net/bridge/bridge-nf-call-iptables", &mut sbuf);
    t.ok(b"br_nf_sysctl", sn > 0, sn);

    let Some(mut nl) = Nl::open() else {
        t.ok(b"nl_open", false, -1);
        return !t.failed();
    };

    // 1. Create bridge `brt0`.
    let mut buf = [0u8; 256];
    let mut pos = 32;
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, b"brt0\0");
    let li = begin_nest(&mut buf, &mut pos, IFLA_LINKINFO);
    push_attr(&mut buf, &mut pos, IFLA_INFO_KIND, b"bridge\0");
    end_nest(&mut buf, &mut pos, li);
    finish_hdr(
        &mut buf,
        pos,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        1,
    );
    t.eq(
        b"newlink_bridge",
        i64::from(send_raw_ack(&mut nl, &buf[..pos], 1)),
        0,
    );

    let Some(br) = get_link_by_name(&nl, b"brt0\0", 2) else {
        t.ok(b"getlink_br", false, -1);
        return !t.failed();
    };
    t.ok(b"br_kind", &br.kind[..br.kind_len] == b"bridge", 0);

    // 2. Create veth pair `bv0` <-> `bv1`.
    buf.fill(0);
    pos = 32;
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, b"bv0\0");
    let li = begin_nest(&mut buf, &mut pos, IFLA_LINKINFO);
    push_attr(&mut buf, &mut pos, IFLA_INFO_KIND, b"veth\0");
    let idata = begin_nest(&mut buf, &mut pos, IFLA_INFO_DATA);
    let peer = begin_nest(&mut buf, &mut pos, VETH_INFO_PEER);
    pos += 16; // ifinfomsg
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, b"bv1\0");
    end_nest(&mut buf, &mut pos, peer);
    end_nest(&mut buf, &mut pos, idata);
    end_nest(&mut buf, &mut pos, li);
    finish_hdr(
        &mut buf,
        pos,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        3,
    );
    t.eq(
        b"newlink_veth",
        i64::from(send_raw_ack(&mut nl, &buf[..pos], 3)),
        0,
    );

    let Some(v0) = get_link_by_name(&nl, b"bv0\0", 4) else {
        t.ok(b"getlink_bv0", false, -1);
        return !t.failed();
    };

    // 3. Enslave `bv0` to `brt0` via `IFLA_MASTER`.
    buf.fill(0);
    buf[20..24].copy_from_slice(&v0.ifindex.to_ne_bytes());
    pos = 32;
    push_attr(&mut buf, &mut pos, IFLA_MASTER, &br.ifindex.to_ne_bytes());
    finish_hdr(&mut buf, pos, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 5);
    t.eq(
        b"enslave_bv0",
        i64::from(send_raw_ack(&mut nl, &buf[..pos], 5)),
        0,
    );

    let Some(v0_after) = get_link_by_name(&nl, b"bv0\0", 6) else {
        t.ok(b"getlink_bv0_master", false, -1);
        return !t.failed();
    };
    t.eq(
        b"master_matches",
        i64::from(v0_after.master),
        i64::from(br.ifindex),
    );

    // 4. Tear down `brt0` and `bv0`.
    buf.fill(0);
    buf[20..24].copy_from_slice(&br.ifindex.to_ne_bytes());
    finish_hdr(&mut buf, 32, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, 7);
    t.eq(
        b"dellink_br",
        i64::from(send_raw_ack(&mut nl, &buf[..32], 7)),
        0,
    );

    buf.fill(0);
    buf[20..24].copy_from_slice(&v0.ifindex.to_ne_bytes());
    finish_hdr(&mut buf, 32, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, 8);
    t.eq(
        b"dellink_veth",
        i64::from(send_raw_ack(&mut nl, &buf[..32], 8)),
        0,
    );

    !t.failed()
}

fn vxlan_test(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !t.ok(b"modprobe vxlan", ensure_module(c"vxlan"), -1) {
        return !t.failed();
    }
    let mut st = Stat::default();
    t.eq(b"sys_vxlan", sys_stat(c"/sys/module/vxlan", &mut st), 0);

    let Some(mut nl) = Nl::open() else {
        t.ok(b"nl_open", false, -1);
        return !t.failed();
    };

    let mut buf = [0u8; 256];
    let mut pos = 32;
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, b"vxt0\0");
    let li = begin_nest(&mut buf, &mut pos, IFLA_LINKINFO);
    push_attr(&mut buf, &mut pos, IFLA_INFO_KIND, b"vxlan\0");
    let idata = begin_nest(&mut buf, &mut pos, IFLA_INFO_DATA);
    push_attr(&mut buf, &mut pos, IFLA_VXLAN_ID, &42u32.to_ne_bytes());
    push_attr(&mut buf, &mut pos, IFLA_VXLAN_PORT, &4789u16.to_be_bytes());
    end_nest(&mut buf, &mut pos, idata);
    end_nest(&mut buf, &mut pos, li);
    finish_hdr(
        &mut buf,
        pos,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        1,
    );
    t.eq(
        b"newlink_vxlan",
        i64::from(send_raw_ack(&mut nl, &buf[..pos], 1)),
        0,
    );

    let Some(vx) = get_link_by_name(&nl, b"vxt0\0", 2) else {
        t.ok(b"getlink_vx", false, -1);
        return !t.failed();
    };
    t.ok(b"vx_kind", &vx.kind[..vx.kind_len] == b"vxlan", 0);

    // Bring up then delete.
    buf.fill(0);
    buf[20..24].copy_from_slice(&vx.ifindex.to_ne_bytes());
    buf[24..28].copy_from_slice(&IFF_UP.to_ne_bytes());
    buf[28..32].copy_from_slice(&IFF_UP.to_ne_bytes());
    finish_hdr(&mut buf, 32, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 3);
    t.eq(
        b"vxlan_up",
        i64::from(send_raw_ack(&mut nl, &buf[..32], 3)),
        0,
    );

    buf.fill(0);
    buf[20..24].copy_from_slice(&vx.ifindex.to_ne_bytes());
    finish_hdr(&mut buf, 32, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, 4);
    t.eq(
        b"dellink_vxlan",
        i64::from(send_raw_ack(&mut nl, &buf[..32], 4)),
        0,
    );

    !t.failed()
}

pub fn run_tests() {
    in_netns(b"BRIDGE_BASIC", bridge_test);
    in_netns(b"VXLAN_BASIC", vxlan_test);
}
