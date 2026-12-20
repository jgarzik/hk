//! IPv4 header options (hk and Linux): IP_OPTIONS set and read back
//! as given, carried in a datagram's header with our address recorded
//! (ip_options_build), IP_RECVOPTS / IP_RETOPTS control messages on
//! receive, and an ICMP echo reply echoing a record route with its own
//! entry added (ip_options_echo); malformed sets refused, and options
//! with IP_HDRINCL; the room they take in a datagram that may not be
//! fragmented.

use hk_syscall::{
    AF_INET, IP_MTU_DISCOVER, IP_OPTIONS, IP_RECVERR, IP_RECVOPTS, IP_RETOPTS, SOCK_RAW, SOL_IP,
    TCP_MAXSEG, UDP_SEGMENT, sys_getsockopt, sys_setsockopt, sys_socket,
};

use crate::harness::T;
use crate::helpers::linux_at_least;
use crate::net::device::dev_gone::configure;
use crate::net::device::vdev::create_dummy_req;
use crate::net::ipv4::icmp::recv_err;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::Nl;
use crate::net::sk::*;
use crate::net::tcp::xfer::{accept, listener};

const IPOPT_RR: u8 = 7;

pub fn run_tests() {
    crate::helpers::println(b"=== IP Options Tests ===");
    test_sockopt();
    test_datagram();
    test_echo();
    test_tcp();
    crate::net::device::vdev::ensure_vdev_modules();
    in_netns(b"IPOPT_ROOM", room);
}

/// Options count in the size of a datagram that may not be fragmented
/// (Linux __ip_append_data), corked or not, and of a GSO datagram's
/// segments (udp_send_skb); the error says how much there is room for
fn room(name: &'static [u8]) -> bool {
    const MSG_MORE: i32 = 0x8000;
    const IP_PMTUDISC_PROBE: i32 = 3;
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        t.ok(b"netlink", false, 0);
        return false;
    };
    t.eq(b"create", create_dummy_req(&mut nl, b"io0\0"), 0);
    if configure(&mut t, &mut nl, b"io0\0", [10, 77, 3, 1]).is_none() {
        return false;
    }
    let to = [10, 77, 3, 2];
    let raw = sys_socket(AF_INET, SOCK_RAW, 253) as i32;
    let data = [0u8; 3000];
    // 1500 less the IP header and 8 bytes of options; UDP's header
    for (fd, max) in [(udp(), 1464usize), (raw, 1472)] {
        t.eq(b"options", set_opts(fd, &[1; 8]), 0);
        t.eq(b"probe", setint(fd, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE), 0);
        t.eq(b"recverr", setint(fd, IP_RECVERR, 1), 0);
        let mut go = |why: &[u8], n: usize, flags, want: i64| {
            t.eq(why, send_to(fd, &data[..n], to, 9, flags), want);
        };
        go(b"fits", max, 0, max as i64);
        go(b"cork", 1000, MSG_MORE, 1000);
        go(b"cork fits", max - 1000, 0, max as i64 - 1000);
        go(b"too long", max + 1, 0, EMSGSIZE);
        go(b"cork again", 1000, MSG_MORE, 1000);
        go(b"cork too long", max - 999, 0, EMSGSIZE);
        for _ in 0..2 {
            let (_, _, ee, ..) = recv_err(fd, &mut [0; 8]);
            t.eq(b"room", ee.map_or(-1, |e| i64::from(e.info)), 1492);
        }
        if fd != raw {
            t.eq(b"segment", setint(fd, UDP_SEGMENT, max as i32), 0);
            t.eq(b"GSO fits", send_to(fd, &data, to, 9, 0), 3000);
            t.eq(b"segment + 1", setint(fd, UDP_SEGMENT, max as i32 + 1), 0);
            let r = send_to(fd, &data, to, 9, 0);
            // EINVAL before Linux 6.14
            let old = !linux_at_least(6, 14) && r == EINVAL;
            t.ok(b"GSO too long", r == EMSGSIZE || old, r);
        }
        close(fd);
    }
    !t.failed()
}

fn set_opts(fd: i32, o: &[u8]) -> i64 {
    sys_setsockopt(fd, IP_OPTIONS, o)
}

/// (return, bytes) of IP_OPTIONS
fn get_opts(fd: i32, out: &mut [u8; 40]) -> (i64, usize) {
    let mut len = 40u32;
    let r = sys_getsockopt(fd, IP_OPTIONS, out, &mut len);
    (r, len as usize)
}

/// Linux do_ip_setsockopt / ip_sock_getsockopt: none at first; a set
/// padded to 4 bytes reads back as given; malformed or too long EINVAL
fn test_sockopt() {
    let mut t = T::new(b"IPOPT_SOCKOPT");
    let u = udp();
    let mut b = [0u8; 40];
    t.eq(b"none", get_opts(u, &mut b).1 as i64, 0);
    t.eq(b"set", set_opts(u, &[IPOPT_RR, 7, 4, 0, 0, 0, 0]), 0);
    let (r, n) = get_opts(u, &mut b);
    t.ok(
        b"get",
        r == 0 && n == 8 && b[..8] == [IPOPT_RR, 7, 4, 0, 0, 0, 0, 0],
        n as i64,
    );
    t.eq(b"short", set_opts(u, &[IPOPT_RR, 1]), EINVAL);
    t.eq(
        b"pointer",
        set_opts(u, &[IPOPT_RR, 7, 2, 0, 0, 0, 0]),
        EINVAL,
    );
    t.eq(b"long", set_opts(u, &[1u8; 41]), EINVAL);
    t.eq(b"clear", set_opts(u, &[]), 0);
    t.eq(b"cleared", get_opts(u, &mut b).1 as i64, 0);
    close(u);
    // Linux raw_sendmsg: options, even set empty, with IP_HDRINCL
    let raw = sys_socket(AF_INET, SOCK_RAW, 255) as i32;
    t.eq(b"hdrincl set", set_opts(raw, &[]), 0);
    t.eq(b"hdrincl", send_to(raw, &[0x45; 20], LO, 0, 0), EINVAL);
    close(raw);
    t.done();
}

/// A datagram carries the socket's record route with the sender's
/// address in the first slot and ours (the receiver's) in the second;
/// the receiver sees them as IP_RECVOPTS and IP_RETOPTS
fn test_datagram() {
    let mut t = T::new(b"IPOPT_DATAGRAM");
    let raw = sys_socket(AF_INET, SOCK_RAW, 17) as i32;
    let (r, rp) = udp_lo();
    t.eq(b"recvopts", setint(r, IP_RECVOPTS, 1), 0);
    t.eq(b"retopts", setint(r, IP_RETOPTS, 1), 0);
    let s = udp();
    let rr = [IPOPT_RR, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0];
    t.eq(b"set", set_opts(s, &rr), 0);
    t.eq(b"send", send_to(s, b"opt", LO, rp, 0), 3);
    let want = [IPOPT_RR, 11, 12, 127, 0, 0, 1, 127, 0, 0, 1, 0];
    let mut buf = [0u8; 64];
    let mut seen = false;
    for _ in 0..20 {
        let n = recv(raw, &mut buf, MSG_DONTWAIT);
        if n >= 36 && buf[0] == 0x48 && buf[34..36] == rp.to_be_bytes() {
            seen = buf[20..32] == want;
            break;
        }
        crate::helpers::sleep_ms(10);
    }
    t.ok(b"header", seen, 0);
    let mut ctl = [0u8; 128];
    let (n, _, cl) = recv_msg(r, &mut buf, &mut ctl, MSG_DONTWAIT);
    t.eq(b"recv", n, 3);
    t.ok(
        b"IP_RECVOPTS",
        cmsg_find(&ctl, cl, SOL_IP, IP_RECVOPTS.name()) == Some(&want[..]),
        0,
    );
    t.ok(
        b"IP_RETOPTS",
        cmsg_find(&ctl, cl, SOL_IP, IP_RETOPTS.name()) == Some(&want[..]),
        0,
    );
    close(s);
    close(r);
    close(raw);
    t.done();
}

/// An echo request with a three-slot record route: we record twice as
/// sender and receiver, and the reply echoes it with the third slot
/// filled (Linux icmp_reply -> ip_options_echo, ip_options_build)
fn test_echo() {
    let mut t = T::new(b"IPOPT_ECHO");
    let fd = sys_socket(AF_INET, SOCK_RAW, 1) as i32;
    let rr = [IPOPT_RR, 15, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    t.eq(b"set", set_opts(fd, &rr), 0);
    let mut req = [8u8, 0, 0, 0, 0x77, 0x77, 0, 1];
    let c = crate::net::ipv4::raw::csum(&req);
    req[2..4].copy_from_slice(&c.to_be_bytes());
    t.eq(b"send", send_to(fd, &req, LO, 0, 0), 8);
    let mut buf = [0u8; 128];
    let mut got = None;
    for _ in 0..20 {
        let n = recv(fd, &mut buf, MSG_DONTWAIT);
        if n > 0 {
            let ihl = usize::from(buf[0] & 0xf) * 4;
            if (n as usize) > ihl && buf[ihl] == 0 && buf[ihl + 4..ihl + 6] == [0x77, 0x77] {
                got = Some(ihl);
                break;
            }
            continue;
        }
        crate::helpers::sleep_ms(10);
    }
    let want = [
        IPOPT_RR, 15, 16, 127, 0, 0, 1, 127, 0, 0, 1, 127, 0, 0, 1, 0,
    ];
    t.ok(
        b"reply options",
        got == Some(36) && buf[20..36] == want,
        got.map_or(-1, |i| i as i64),
    );
    close(fd);
    t.done();
}

/// IP_OPTIONS on TCP (Linux `tcp_v4_save_options`, `icsk_ext_hdr_len`,
/// `do_ip_setsockopt(IP_OPTIONS)` -> `icsk_sync_mss`, and `tcp_v4_send_reset`):
/// client sets 12-byte Record Route, connects with TCP_MAXSEG=1000, both ends
/// see MSS reduced by 12 (976), accepted child inherits echoed IP_OPTIONS,
/// segments carry IHL=8 on the wire, data flows bidirectionally, and dynamic
/// IP_OPTIONS changes update TCP_MAXSEG immediately.
fn test_tcp() {
    let mut t = T::new(b"IPOPT_TCP");
    let raw = sys_socket(AF_INET, SOCK_RAW, 6) as i32;
    let (l, p) = listener(4);
    let c = tcp();
    let rr12 = [IPOPT_RR, 11, 4, 0, 0, 0, 0, 0, 0, 0, 0];
    t.eq(b"client set maxseg", setint(c, TCP_MAXSEG, 1000), 0);
    t.eq(b"client set opts", set_opts(c, &rr12), 0);
    t.eq(b"connect", connect(c, LO, p), 0);
    let s = accept(l);

    // Both client and accepted child must account for the 12-byte IP options
    // on top of the 12-byte TCP timestamp option: 1000 - 12 - 12 = 976.
    t.eq(b"client mss", i64::from(getint(c, TCP_MAXSEG).1), 976);
    t.eq(b"server mss", i64::from(getint(s, TCP_MAXSEG).1), 976);

    // Accepted child inherits the echoed Record Route from the SYN.
    let want = [IPOPT_RR, 11, 12, 127, 0, 0, 1, 127, 0, 0, 1, 0];
    let mut ob = [0u8; 40];
    let (gr, gn) = get_opts(s, &mut ob);
    t.ok(
        b"child IP_OPTIONS",
        gr == 0 && gn == 12 && ob[..12] == want,
        gn as i64,
    );

    // Bidirectional data transfer with IP options attached.
    t.eq(b"c->s send", send(c, b"hello-ipopt", 0), 11);
    let mut rb = [0u8; 32];
    let rn = recv(s, &mut rb, 0);
    t.ok(b"c->s recv", rn == 11 && &rb[..11] == b"hello-ipopt", rn);
    t.eq(b"s->c send", send(s, b"world-ipopt", 0), 11);
    let rn2 = recv(c, &mut rb, 0);
    t.ok(b"s->c recv", rn2 == 11 && &rb[..11] == b"world-ipopt", rn2);

    // Verify wire TCP packets carried the 12-byte RR IP option (IHL=8, 0x48).
    let mut seen_syn_or_data = false;
    let mut pkt = [0u8; 128];
    for _ in 0..64 {
        let n = recv(raw, &mut pkt, MSG_DONTWAIT);
        if n < 0 {
            break;
        }
        if n >= 52
            && pkt[0] == 0x48
            && pkt[20..32] == want
            && (pkt[32..34] == p.to_be_bytes() || pkt[34..36] == p.to_be_bytes())
        {
            seen_syn_or_data = true;
            break;
        }
    }
    t.ok(b"wire tcp ipopt", seen_syn_or_data, 0);

    // Dynamic IP_OPTIONS update on established socket updates TCP_MAXSEG.
    t.eq(b"clear opts", set_opts(c, &[]), 0);
    t.eq(b"cleared len", get_opts(c, &mut ob).1 as i64, 0);
    t.eq(b"mss restored", i64::from(getint(c, TCP_MAXSEG).1), 988);

    let rr16 = [IPOPT_RR, 15, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    t.eq(b"set 16b opts", set_opts(c, &rr16), 0);
    t.eq(b"mss shrunk 16", i64::from(getint(c, TCP_MAXSEG).1), 972);

    close(c);
    close(s);
    close(l);
    close(raw);
    t.done();
}
