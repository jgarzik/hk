//! UDP corking and SOL_UDP options over lo (hk and Linux: udp_sendmsg
//! with up->pending, udp_push_pending_frames, udp_lib_setsockopt).
//!
//! - UDP_MSG_MORE: sends with MSG_MORE append to one datagram, sent by
//!   the first send without it; appends ignore their address.
//! - UDP_CORK: data corked while UDP_CORK is set goes out as one
//!   datagram when it is cleared; close drops a corked datagram.
//! - UDP_CORK_NOW: uncorking transmits within setsockopt: over lo the
//!   datagram is at the peer when it returns, for IPv4 and IPv6 (Linux
//!   runs the receive softirq as the transmit enables bottom halves).
//! - UDP_CORK_EMSGSIZE: an append past the largest datagram fails and
//!   drops everything corked.
//! - UDP_CORK_EFAULT: an append from a bad buffer fails and drops
//!   everything corked (do_append_data's udp_flush_pending_frames).
//! - UDP_SEGMENT: a send with a segment size arrives as datagrams of
//!   that size (one GSO skb over lo, segmented at the receiver); too
//!   many segments, or SO_NO_CHECK, is EINVAL.
//! - UDP_GRO_RECV: a socket with UDP_GRO gets that skb whole, its
//!   segment size in a UDP_GRO control message; a lone datagram has none.
//! - UDP_NO_CHECK: SO_NO_CHECK sends a zero checksum field, and such a
//!   datagram is received (udp_send_skb, udp4_csum_init).
//! - UDP_SOL_OPTS: UDP_ENCAP, UDP_NO_CHECK6_*, UDP_GRO round trips.

use crate::harness::T;
use crate::net::sk::*;
use hk_syscall::Span;
use hk_syscall::{
    AF_INET6, SO_NO_CHECK, SOCK_DGRAM, SOL_UDP, SockAddrIn6, UDP_CORK, UDP_ENCAP, UDP_GRO,
    UDP_NO_CHECK6_RX, UDP_NO_CHECK6_TX, UDP_SEGMENT, sys_bind, sys_getsockname, sys_sendto,
    sys_socket,
};

const MSG_MORE: i32 = 0x8000;

pub fn run_tests() {
    crate::helpers::println(b"=== UDP cork Tests ===");
    test_msg_more();
    test_cork();
    test_cork_now();
    test_cork_emsgsize();
    test_cork_efault();
    test_cork_disconnect();
    test_segment();
    test_gro_recv();
    test_no_check();
    test_sol_opts();
}

/// One datagram into `buf`, waiting up to a second: its length or -1
fn recv_wait(fd: i32, buf: &mut [u8]) -> i64 {
    if poll1(fd, 1, 1000).0 != 1 {
        return -1;
    }
    recv(fd, buf, MSG_DONTWAIT)
}

/// Nothing queued after a short wait
fn quiet(fd: i32) -> bool {
    poll1(fd, 1, 50).0 == 0
}

fn test_msg_more() {
    let mut t = T::new(b"UDP_MSG_MORE");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    let (c, pc) = udp_lo();
    t.eq(b"more 1", send_to(a, b"ab", LO, pb, MSG_MORE), 2);
    t.ok(b"held", quiet(b), 0);
    t.eq(b"more 2", send_to(a, b"cd", LO, pb, MSG_MORE), 2);
    // An append's own address is ignored
    t.eq(b"last", send_to(a, b"ef", LO, pc, 0), 2);
    let mut buf = [0u8; 16];
    let n = recv_wait(b, &mut buf);
    t.ok(b"one datagram", n == 6 && &buf[..6] == b"abcdef", n);
    t.ok(b"no more", quiet(b), 0);
    t.ok(b"other quiet", quiet(c), 0);
    for fd in [a, b, c] {
        close(fd);
    }
    t.done();
}

fn test_cork() {
    let mut t = T::new(b"UDP_CORK");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    t.eq(b"cork", setint(a, UDP_CORK, 1), 0);
    t.eq(b"get", i64::from(getint(a, UDP_CORK).1), 1);
    t.eq(b"send 1", send_to(a, b"12", LO, pb, 0), 2);
    t.eq(b"send 2", send_to(a, b"34", LO, pb, 0), 2);
    t.ok(b"held", quiet(b), 0);
    t.eq(b"uncork", setint(a, UDP_CORK, 0), 0);
    t.eq(b"get off", i64::from(getint(a, UDP_CORK).1), 0);
    let mut buf = [0u8; 16];
    let n = recv_wait(b, &mut buf);
    t.ok(b"flushed", n == 4 && &buf[..4] == b"1234", n);
    t.ok(b"no more", quiet(b), 0);
    // Closing drops what is corked
    let x = udp();
    setint(x, UDP_CORK, 1);
    send_to(x, b"lost", LO, pb, 0);
    close(x);
    t.ok(b"close drops", quiet(b), 0);
    close(a);
    close(b);
    t.done();
}

fn test_cork_now() {
    let mut t = T::new(b"UDP_CORK_NOW");
    let mut buf = [0u8; 16];
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    setint(a, UDP_CORK, 1);
    t.eq(b"v4 send", send_to(a, b"12", LO, pb, 0), 2);
    t.eq(b"v4 held", recv(b, &mut buf, MSG_DONTWAIT), EAGAIN);
    t.eq(b"v4 uncork", setint(a, UDP_CORK, 0), 0);
    t.eq(b"v4 there", recv(b, &mut buf, MSG_DONTWAIT), 2);
    close(a);
    close(b);
    let lo6 = |port| SockAddrIn6::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], port, 0);
    let a = sys_socket(AF_INET6, SOCK_DGRAM, 0) as i32;
    let b = sys_socket(AF_INET6, SOCK_DGRAM, 0) as i32;
    t.eq(b"v6 bind", sys_bind(b, &lo6(0)), 0);
    let mut name = lo6(0);
    let mut len = size_of::<SockAddrIn6>() as u32;
    sys_getsockname(b, &mut name, &mut len);
    let pb = u16::from_be(name.sin6_port);
    setint(a, UDP_CORK, 1);
    t.eq(b"v6 send", sys_sendto(a, b"345", 0, &lo6(pb)), 3);
    t.eq(b"v6 held", recv(b, &mut buf, MSG_DONTWAIT), EAGAIN);
    t.eq(b"v6 uncork", setint(a, UDP_CORK, 0), 0);
    t.eq(b"v6 there", recv(b, &mut buf, MSG_DONTWAIT), 3);
    close(a);
    close(b);
    t.done();
}

fn test_cork_emsgsize() {
    let mut t = T::new(b"UDP_CORK_EMSGSIZE");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    let big = [7u8; 60000];
    t.eq(b"first", send_to(a, &big, LO, pb, MSG_MORE), 60000);
    t.eq(
        b"too long",
        send_to(a, &big[..6000], LO, pb, MSG_MORE),
        EMSGSIZE,
    );
    t.eq(b"after", send_to(a, b"z", LO, pb, 0), 1);
    let mut buf = [0u8; 16];
    let n = recv_wait(b, &mut buf);
    t.ok(b"only the new one", n == 1 && buf[0] == b'z', n);
    close(a);
    close(b);
    t.done();
}

fn test_cork_efault() {
    let mut t = T::new(b"UDP_CORK_EFAULT");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    t.eq(b"first", send_to(a, b"ab", LO, pb, MSG_MORE), 2);
    let bad = {
        // SAFETY: nothing is mapped there
        let buf = unsafe { Span::new(core::ptr::without_provenance_mut(1), 4) };
        hk_syscall::sys_send(a, buf, MSG_MORE)
    };
    t.eq(b"bad buffer", bad, EFAULT);
    t.eq(b"after", send_to(a, b"z", LO, pb, 0), 1);
    let mut buf = [0u8; 16];
    let n = recv_wait(b, &mut buf);
    t.ok(b"only the new one", n == 1 && buf[0] == b'z', n);
    t.ok(b"no more", quiet(b), 0);
    close(a);
    close(b);
    t.done();
}

/// A datagram corked on an autobound connected socket, then a
/// disconnect (the port released), then the send that ends it: the send
/// autobinds a new port first (Linux inet_send_prepare), and the cork
/// goes to its corked destination from that port (udp_disconnect keeps
/// the cork, udp_send_skb reads inet_sport)
fn test_cork_disconnect() {
    let mut t = T::new(b"UDP_CORK_DISCONNECT");
    let (b, pb) = udp_lo();
    let a = udp();
    t.eq(b"connect", connect(a, LO, pb), 0);
    t.eq(b"more", send(a, b"ab", MSG_MORE), 2);
    let unspec = hk_syscall::SockAddrIn::new(0, 0, 0);
    t.eq(b"disconnect", hk_syscall::sys_connect(a, &unspec), 0);
    t.eq(b"port released", i64::from(port(a)), 0);
    t.eq(b"last", send_to(a, b"cd", LO, pb, 0), 2);
    let mut buf = [0u8; 16];
    t.ok(b"waited", poll1(b, 1, 1000).0 == 1, 0);
    let (n, ip, p) = recv_from(b, &mut buf, MSG_DONTWAIT);
    t.ok(b"one datagram", n == 4 && &buf[..4] == b"abcd", n);
    t.ok(
        b"from the new port",
        ip == LO && p != 0 && p == port(a),
        i64::from(p),
    );
    close(a);
    close(b);
    t.done();
}

fn test_segment() {
    let mut t = T::new(b"UDP_SEGMENT");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    t.eq(b"set", setint(a, UDP_SEGMENT, 100), 0);
    t.eq(b"get", i64::from(getint(a, UDP_SEGMENT).1), 100);
    let mut data = [0u8; 250];
    for (i, x) in data.iter_mut().enumerate() {
        *x = i as u8;
    }
    t.eq(b"send", send_to(a, &data, LO, pb, 0), 250);
    let mut buf = [0u8; 300];
    for (k, want) in [100usize, 100, 50].into_iter().enumerate() {
        let n = recv_wait(b, &mut buf);
        let first = (k * 100) as u8;
        t.ok(b"segment", n == want as i64 && buf[0] == first, n);
    }
    t.ok(b"no more", quiet(b), 0);
    t.eq(b"too many", setint(a, UDP_SEGMENT, 1), 0);
    t.eq(b"129 segments", send_to(a, &[0u8; 129], LO, pb, 0), EINVAL);
    // Segments need checksums (udp_send_skb: sk_no_check_tx is EINVAL)
    t.eq(b"segment", setint(a, UDP_SEGMENT, 100), 0);
    t.eq(b"no check", setint(a, SO_NO_CHECK, 1), 0);
    t.eq(b"no check send", send_to(a, &data, LO, pb, 0), EINVAL);
    t.eq(b"check", setint(a, SO_NO_CHECK, 0), 0);
    t.ok(b"nothing sent", quiet(b), 0);
    t.eq(b"negative", setint(a, UDP_SEGMENT, -1), EINVAL);
    t.eq(b"too big", setint(a, UDP_SEGMENT, 65536), EINVAL);
    close(a);
    close(b);
    t.done();
}

fn test_gro_recv() {
    let mut t = T::new(b"UDP_GRO_RECV");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    t.eq(b"gro", setint(b, UDP_GRO, 1), 0);
    t.eq(b"segment", setint(a, UDP_SEGMENT, 1000), 0);
    let mut data = [0u8; 4500];
    for (i, x) in data.iter_mut().enumerate() {
        *x = (i % 251) as u8;
    }
    let (mut buf, mut ctl) = ([0u8; 5000], [0u8; 64]);
    for (len, want) in [(4500usize, Some(1000)), (900, None)] {
        t.eq(b"send", send_to(a, &data[..len], LO, pb, 0), len as i64);
        t.ok(b"waited", poll1(b, 1, 1000).0 == 1, 0);
        let (n, _, cl) = recv_msg(b, &mut buf, &mut ctl, MSG_DONTWAIT);
        t.ok(b"whole", n == len as i64 && buf[..len] == data[..len], n);
        let size = cmsg_find(&ctl, cl, SOL_UDP, UDP_GRO.name())
            .and_then(|d| d.try_into().ok())
            .map(i32::from_ne_bytes);
        t.ok(b"cmsg", size == want, size.map_or(-1, i64::from));
    }
    t.ok(b"no more", quiet(b), 0);
    close(a);
    close(b);
    t.done();
}

/// The checksum field of the next UDP datagram to `port` on `raw`
fn udp_check(raw: i32, port: u16) -> Option<u16> {
    let mut b = [0u8; 128];
    for _ in 0..32 {
        let n = recv_wait(raw, &mut b);
        if n < 28 {
            return None;
        }
        let h = usize::from(b[0] & 0xf) * 4;
        if b[h + 2..h + 4] == port.to_be_bytes() {
            return Some(u16::from_be_bytes([b[h + 6], b[h + 7]]));
        }
    }
    None
}

fn test_no_check() {
    let mut t = T::new(b"UDP_NO_CHECK");
    let raw = hk_syscall::sys_socket(2, hk_syscall::SOCK_RAW, 17) as i32;
    t.ok(b"raw", raw >= 0, i64::from(raw));
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    let mut buf = [0u8; 8];
    for (on, want) in [(0, false), (1, true), (0, false)] {
        t.eq(b"set", setint(a, SO_NO_CHECK, on), 0);
        t.eq(b"send", send_to(a, b"nc", LO, pb, 0), 2);
        t.eq(b"received", recv_wait(b, &mut buf), 2);
        let c = udp_check(raw, pb);
        t.ok(
            b"check field",
            c.is_some_and(|c| (c == 0) == want),
            c.map_or(-1, i64::from),
        );
    }
    for fd in [raw, a, b] {
        close(fd);
    }
    t.done();
}

fn test_sol_opts() {
    let mut t = T::new(b"UDP_SOL_OPTS");
    let s = udp();
    t.eq(b"encap l2tp", setint(s, UDP_ENCAP, 3), 0);
    t.eq(b"encap get", i64::from(getint(s, UDP_ENCAP).1), 3);
    t.eq(b"encap bad", setint(s, UDP_ENCAP, 99), ENOPROTOOPT);
    t.eq(b"encap off", setint(s, UDP_ENCAP, 0), 0);
    for opt in [UDP_NO_CHECK6_TX, UDP_NO_CHECK6_RX, UDP_GRO] {
        t.eq(b"default", i64::from(getint(s, opt).1), 0);
        t.eq(b"set", setint(s, opt, 5), 0);
        t.eq(b"bool", i64::from(getint(s, opt).1), 1);
    }
    t.eq(b"unknown", setint(s, no_opt(SOL_UDP, 999), 1), ENOPROTOOPT);
    close(s);
    t.done();
}
