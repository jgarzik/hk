//! What the host takes from the wire and how it answers

use super::*;
use crate::net::rtnl_ack::in_netns;
use crate::net::sk::{self, SOL_IP, bind, close, setint};

pub fn run_tests() {
    in_netns(b"ICMP_REPLY_DF", reply_df);
    in_netns(b"ICMP_EE_INFO", ee_info);
}

/// Echo and timestamp replies do no path MTU discovery: no DF, whatever
/// the request had (Linux icmp_init)
fn reply_df(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    for (ty, reply) in [(8u8, 0u8), (13, 14)] {
        let (mut m, mut p, mut r) = ([0u8; 20], [0u8; 64], [0u8; 64]);
        m[0] = ty;
        m[4..8].copy_from_slice(&[0x66, 0, 0, 1]);
        let c = csum(&m);
        m[2..4].copy_from_slice(&c.to_be_bytes());
        let mut ip = Ip::new(IPPROTO_ICMP, PEER, ME);
        ip.frag = 0x4000;
        let k = ip.build(&m, &mut p);
        w.put_ip(&p[..k]);
        let n = w.next(ETH_P_IP, 1000, &mut r, &|d| {
            d[9] == IPPROTO_ICMP && d[20] == reply
        });
        t.eq(b"reply", n as i64, 40);
        t.eq(b"no DF", i64::from(r[6]), 0);
    }
    !t.failed()
}

/// ee_info of IP_RECVERR: the MTU, a parameter problem's pointer, else
/// 0; a reassembly timeout elsewhere is told to nobody (Linux
/// icmp_unreach)
fn ee_info(name: &'static [u8]) -> bool {
    const EAGAIN: i64 = -11;
    let mut t = T::new(name);
    let Some(w) = Wire::new(&mut t) else {
        return false;
    };
    let fd = sk::udp();
    bind(fd, ME, 0);
    t.eq(b"connect", sk::connect(fd, PEER, 6602), 0);
    t.eq(b"IP_RECVERR", setint(fd, SOL_IP, sk::IP_RECVERR, 1), 0);
    let port = sk::port(fd);
    let mut b = [0u8; 64];
    let cases = [
        ((11u8, 1u8), [0u8; 4], None),
        ((12, 0), [20, 1, 2, 3], Some(20)),
        ((3, 1), [1, 2, 3, 4], Some(0)),
        ((3, 4), [9, 9, 5, 0], Some(1280)),
        ((11, 0), [4, 3, 2, 1], Some(0)),
    ];
    for (tc, rest, info) in cases {
        let (mut m, mut p) = ([0u8; 64], [0u8; 96]);
        let k = icmp_err(tc, rest, port, (PEER, 6602), &mut m);
        let k = Ip::new(IPPROTO_ICMP, PEER, ME).build(&m[..k], &mut p);
        w.put_ip(&p[..k]);
        // POLLERR comes unasked
        sk::poll1(fd, 0, if info.is_some() { 1000 } else { 200 });
        let (r, _, ee, _, _) = crate::net::icmp::recv_err(fd, &mut b);
        match (info, ee) {
            (None, _) => {
                t.eq(b"no error", r, EAGAIN);
            }
            (Some(want), Some(e)) => {
                t.eq(b"type", i64::from(e.ty), i64::from(tc.0));
                t.eq(b"ee_info", i64::from(e.info), want);
            }
            (Some(_), None) => {
                t.eq(b"error", r, 0);
            }
        }
    }
    close(fd);
    !t.failed()
}
