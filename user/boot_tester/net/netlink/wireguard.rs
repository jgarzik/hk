//! Differential tests for loadable `wireguard` RTNL + Generic Netlink
//! configuration and X25519 key derivation (hk and Linux).

use hk_syscall::{
    SOCK_CLOEXEC, SOCK_RAW, Stat, sys_bind, sys_close, sys_recv, sys_sendto, sys_socket, sys_stat,
};

use crate::harness::T;
use crate::helpers::ensure_module;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::{
    AF_NETLINK, IFLA_IFNAME, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST,
    NLMSG_DONE, NLMSG_ERROR, Nl, RTM_NEWLINK, each_msg, nladdr, rxbuf,
};

const NETLINK_GENERIC: i32 = 16;
const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const RTM_DELLINK: u16 = 17;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;

const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_PEERS: u16 = 8;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

const PRIV_KEY: [u8; 32] = [0x11; 32];
const PEER_PUB: [u8; 32] = [0x22; 32];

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

fn send_nl(fd: i32, msg: &[u8]) -> bool {
    let dst = nladdr(0, 0);
    sys_sendto(fd, msg, 0, &dst) == msg.len() as i64
}

fn resolve_wg_family(fd: i32) -> u16 {
    let mut buf = [0u8; 128];
    let mut pos = 20usize;
    buf[16] = CTRL_CMD_GETFAMILY;
    buf[17] = 1;
    push_attr(&mut buf, &mut pos, CTRL_ATTR_FAMILY_NAME, b"wireguard\0");
    finish_hdr(&mut buf, pos, GENL_ID_CTRL, NLM_F_REQUEST, 1);
    if !send_nl(fd, &buf[..pos]) {
        return 0;
    }
    let mut rx = rxbuf();
    let n = sys_recv(fd, &mut rx[..], 0);
    if n <= 0 {
        return 0;
    }
    let mut fam = 0u16;
    each_msg(&rx[..n as usize], &mut |m| {
        if m.ty == GENL_ID_CTRL && m.body.len() > 4 {
            each_attr(&m.body[4..], &mut |aty, adata| {
                if (aty & 0x3fff) == CTRL_ATTR_FAMILY_ID && adata.len() >= 2 {
                    fam = u16::from_ne_bytes([adata[0], adata[1]]);
                }
            });
        }
    });
    fam
}

fn wireguard_test(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !t.ok(b"modprobe wireguard", ensure_module(c"wireguard"), -1) {
        return !t.failed();
    }
    let mut st = Stat::default();
    t.eq(
        b"sys_wireguard",
        sys_stat(c"/sys/module/wireguard", &mut st),
        0,
    );

    let Some(mut rtnl) = Nl::open() else {
        t.ok(b"rtnl_open", false, -1);
        return !t.failed();
    };

    // 1. Create `wg0` link via RTNL.
    let mut buf = [0u8; 256];
    let mut pos = 32usize;
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, b"wg0\0");
    let li = begin_nest(&mut buf, &mut pos, IFLA_LINKINFO);
    push_attr(&mut buf, &mut pos, IFLA_INFO_KIND, b"wireguard\0");
    end_nest(&mut buf, &mut pos, li);
    finish_hdr(
        &mut buf,
        pos,
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        1,
    );
    t.ok(b"send_newlink", send_nl(rtnl.fd, &buf[..pos]), -1);
    t.eq(b"newlink_wg", i64::from(rtnl.wait_ack(1)), 0);

    // 2. Open NETLINK_GENERIC and resolve "wireguard" family ID.
    let gfd = sys_socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if !t.ok(b"genl_open", gfd >= 0, gfd) {
        return !t.failed();
    }
    let gfd = gfd as i32;
    let sa = nladdr(0, 0);
    t.eq(b"genl_bind", sys_bind(gfd, &sa), 0);

    let fam = resolve_wg_family(gfd);
    if !t.ok(b"wg_family", fam >= 16, i64::from(fam)) {
        sys_close(gfd as u64);
        return !t.failed();
    }

    // 3. WG_CMD_SET_DEVICE: private key, listen port, one peer with /32 AllowedIP.
    let mut sbuf = [0u8; 512];
    pos = 20;
    sbuf[16] = WG_CMD_SET_DEVICE;
    sbuf[17] = 1;
    push_attr(&mut sbuf, &mut pos, WGDEVICE_A_IFNAME, b"wg0\0");
    push_attr(&mut sbuf, &mut pos, WGDEVICE_A_PRIVATE_KEY, &PRIV_KEY);
    push_attr(
        &mut sbuf,
        &mut pos,
        WGDEVICE_A_LISTEN_PORT,
        &51820u16.to_ne_bytes(),
    );
    let peers = begin_nest(&mut sbuf, &mut pos, WGDEVICE_A_PEERS);
    let p0 = begin_nest(&mut sbuf, &mut pos, 0);
    push_attr(&mut sbuf, &mut pos, WGPEER_A_PUBLIC_KEY, &PEER_PUB);
    let aips = begin_nest(&mut sbuf, &mut pos, WGPEER_A_ALLOWEDIPS);
    let a0 = begin_nest(&mut sbuf, &mut pos, 0);
    push_attr(
        &mut sbuf,
        &mut pos,
        WGALLOWEDIP_A_FAMILY,
        &2u16.to_ne_bytes(),
    );
    push_attr(&mut sbuf, &mut pos, WGALLOWEDIP_A_IPADDR, &[10, 99, 0, 2]);
    push_attr(&mut sbuf, &mut pos, WGALLOWEDIP_A_CIDR_MASK, &[32u8]);
    end_nest(&mut sbuf, &mut pos, a0);
    end_nest(&mut sbuf, &mut pos, aips);
    end_nest(&mut sbuf, &mut pos, p0);
    end_nest(&mut sbuf, &mut pos, peers);
    finish_hdr(&mut sbuf, pos, fam, NLM_F_REQUEST | NLM_F_ACK, 2);

    t.ok(b"send_setdev", send_nl(gfd, &sbuf[..pos]), -1);
    let mut rx = rxbuf();
    let n = sys_recv(gfd, &mut rx[..], 0);
    let mut serr = -5;
    if n > 0 {
        each_msg(&rx[..n as usize], &mut |m| {
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                serr = m.error();
            }
        });
    }
    t.eq(b"setdev_ack", i64::from(serr), 0);

    // 4. WG_CMD_GET_DEVICE dump and verify port, derived public key, and peer.
    let mut gbuf = [0u8; 128];
    pos = 20;
    gbuf[16] = WG_CMD_GET_DEVICE;
    gbuf[17] = 1;
    push_attr(&mut gbuf, &mut pos, WGDEVICE_A_IFNAME, b"wg0\0");
    finish_hdr(&mut gbuf, pos, fam, NLM_F_REQUEST | NLM_F_DUMP, 3);
    t.ok(b"send_getdev", send_nl(gfd, &gbuf[..pos]), -1);

    let mut got_port = 0u16;
    let mut got_pub = [0u8; 32];
    let mut got_peer = false;
    let mut got_aip = false;
    let mut done = false;
    while !done {
        let n = sys_recv(gfd, &mut rx[..], 0);
        if n <= 0 {
            break;
        }
        each_msg(&rx[..n as usize], &mut |m| {
            if m.ty == NLMSG_DONE || m.ty == NLMSG_ERROR {
                done = true;
                return;
            }
            if m.ty == fam && m.body.len() > 4 {
                each_attr(&m.body[4..], &mut |aty, adata| match aty & 0x3fff {
                    WGDEVICE_A_LISTEN_PORT if adata.len() >= 2 => {
                        got_port = u16::from_ne_bytes([adata[0], adata[1]]);
                    }
                    WGDEVICE_A_PUBLIC_KEY if adata.len() == 32 => {
                        got_pub.copy_from_slice(adata);
                    }
                    WGDEVICE_A_PEERS => {
                        each_attr(adata, &mut |_pty, pdata| {
                            each_attr(pdata, &mut |kty, kdata| match kty & 0x3fff {
                                WGPEER_A_PUBLIC_KEY if kdata == PEER_PUB => {
                                    got_peer = true;
                                }
                                WGPEER_A_ALLOWEDIPS => {
                                    each_attr(kdata, &mut |_ity, idata| {
                                        let mut ip_ok = false;
                                        let mut cidr_ok = false;
                                        each_attr(idata, &mut |fty, fdata| match fty & 0x3fff {
                                            WGALLOWEDIP_A_IPADDR if fdata == [10, 99, 0, 2] => {
                                                ip_ok = true;
                                            }
                                            WGALLOWEDIP_A_CIDR_MASK if fdata == [32] => {
                                                cidr_ok = true;
                                            }
                                            _ => {}
                                        });
                                        if ip_ok && cidr_ok {
                                            got_aip = true;
                                        }
                                    });
                                }
                                _ => {}
                            });
                        });
                    }
                    _ => {}
                });
            }
        });
    }
    sys_close(gfd as u64);

    t.eq(b"wg_port", i64::from(got_port), 51820);
    t.ok(
        b"wg_pub_nonzero",
        got_pub != [0u8; 32] && got_pub != PRIV_KEY,
        0,
    );
    t.ok(b"wg_peer", got_peer, 0);
    t.ok(b"wg_aip", got_aip, 0);

    // 5. Delete `wg0`.
    buf.fill(0);
    pos = 32;
    push_attr(&mut buf, &mut pos, IFLA_IFNAME, b"wg0\0");
    finish_hdr(&mut buf, pos, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, 4);
    t.ok(b"send_dellink", send_nl(rtnl.fd, &buf[..pos]), -1);
    t.eq(b"dellink_wg", i64::from(rtnl.wait_ack(4)), 0);

    !t.failed()
}

pub fn run_tests() {
    in_netns(b"WIREGUARD_BASIC", wireguard_test);
}
