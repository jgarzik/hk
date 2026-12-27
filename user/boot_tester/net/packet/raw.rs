//! AF_PACKET sockets (hk and Linux): creation rules, sockaddr_ll
//! naming, SOCK_RAW/SOCK_DGRAM receive over lo with packet types
//! (OUTGOING then HOST), frame sends both ways, MSG_TRUNC, the bounded
//! receive queue with PACKET_STATISTICS, classic BPF filters with
//! PACKET_AUXDATA, memberships, /proc/net/packet, ENETDOWN when the
//! bound device goes down (PACKET_NETDEV_DOWN, in a new network
//! namespace), and a DHCP exchange on eth0 without an IP address (what
//! busybox udhcpc does).

use hk_syscall::Opt;
use hk_syscall::{
    AF_INET, PACKET_ADD_MEMBERSHIP, PACKET_AUXDATA, PACKET_DROP_MEMBERSHIP, PACKET_STATISTICS,
    SIOCGIFFLAGS, SIOCGIFINDEX, SIOCSIFFLAGS, SO_ATTACH_FILTER, SO_DETACH_FILTER, SO_DOMAIN,
    SO_ERROR, SO_LOCK_FILTER, SO_RCVBUF, SO_RCVTIMEO, SO_TYPE, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM,
    SOL_PACKET, SOL_SOCKET, TCP_CORK, sys_bind, sys_exit, sys_fork, sys_getpeername,
    sys_getsockname, sys_getsockopt, sys_ioctl, sys_recvfrom, sys_sendto, sys_setresuid,
    sys_setsockopt, sys_shutdown, sys_socket, sys_wait4,
};
use hk_syscall::{SockFilter, SockFprog, sys_attach_filter};

use crate::harness::{T, fail_num, pass};
use crate::helpers::sleep_ms;
use crate::helpers::{host_mode, loopback_up, println, skip};
use crate::net::nl::{Nl, addr as nl_addr, net_setup_eth0, set_link_up};
use crate::net::sk::*;
use crate::net::tcp::xfer::{accept, listener, pat, set_timeo};

pub const AF_PACKET: i32 = 17;
const PACKET_MR_PROMISC: u16 = 1;

pub const ETH_P_ALL: u16 = 0x0003;
pub const ETH_P_IP: u16 = 0x0800;
/// IEEE local experimental EtherType: only our test frames use it
pub const ETH_P_TEST: u16 = 0x88b5;

pub const PACKET_HOST: u8 = 0;
const PACKET_BROADCAST: u8 = 1;
pub const PACKET_OUTGOING: u8 = 4;
const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_ETHER: u16 = 1;

pub const ENXIO: i64 = -6;
const ENOENT: i64 = -2;
pub const ENODEV: i64 = -19;
pub const ENETDOWN: i64 = -100;

pub fn run_tests() {
    println(b"=== AF_PACKET Tests ===");
    test_create();
    let lo = ifindex(b"lo");
    test_name(lo);
    test_bind_errors();
    test_lo_all(lo);
    test_lo_dgram(lo);
    test_send(lo);
    test_tx_protocol(lo);
    test_trunc(lo);
    test_peek(lo);
    test_rcvbuf(lo);
    test_filter(lo);
    test_tcp_frags(lo);
    test_opts(lo);
    test_many_memberships(lo);
    test_proc();
    test_netdev_down();
    test_dgram_limit();
    match net_setup_eth0() {
        Ok(eth) => {
            test_eth_errors(eth as i32);
            test_dhcp(eth as i32);
            let _ = net_setup_eth0();
        }
        Err(e) => skip(b"PACKET_DHCP", e.as_bytes()),
    }
}

/// struct sockaddr_ll
#[derive(Clone, Copy, Default)]
pub struct Sll {
    pub protocol: u16,
    pub ifindex: i32,
    pub hatype: u16,
    pub pkttype: u8,
    pub halen: u8,
    pub addr: [u8; 8],
}

impl Sll {
    pub fn new(protocol: u16, ifindex: i32) -> Self {
        Self {
            protocol,
            ifindex,
            ..Default::default()
        }
    }

    pub fn bytes(&self) -> [u8; 20] {
        let mut b = [0u8; 20];
        b[0..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&self.protocol.to_be_bytes());
        b[4..8].copy_from_slice(&self.ifindex.to_ne_bytes());
        b[8..10].copy_from_slice(&self.hatype.to_ne_bytes());
        b[10] = self.pkttype;
        b[11] = self.halen;
        b[12..20].copy_from_slice(&self.addr);
        b
    }

    pub fn parse(b: &[u8; 20]) -> Self {
        let mut addr = [0u8; 8];
        addr.copy_from_slice(&b[12..20]);
        Self {
            protocol: u16::from_be_bytes([b[2], b[3]]),
            ifindex: i32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
            hatype: u16::from_ne_bytes([b[8], b[9]]),
            pkttype: b[10],
            halen: b[11],
            addr,
        }
    }
}

pub fn psock(ty: i32, proto: u16) -> i32 {
    sys_socket(AF_PACKET, ty, i32::from(proto.to_be())) as i32
}

pub fn pbind(fd: i32, proto: u16, ifindex: i32) -> i64 {
    let a = Sll::new(proto, ifindex).bytes();
    sys_bind(fd, &a[..20])
}

/// A socket bound to `proto` on `ifindex`
pub fn bound(ty: i32, proto: u16, ifindex: i32) -> i32 {
    let fd = psock(ty, proto);
    pbind(fd, proto, ifindex);
    fd
}

pub fn sendto_ll(fd: i32, data: &[u8], a: &Sll, alen: u32) -> i64 {
    let b = a.bytes();
    sys_sendto(fd, data, 0, &b[..alen as usize])
}

/// getsockname: (return, length, address)
fn sockname(fd: i32) -> (i64, u32, Sll) {
    let mut b = [0u8; 20];
    let mut len = 20u32;
    let r = sys_getsockname(fd, &mut b, &mut len);
    (r, len, Sll::parse(&b))
}

/// Interface index by name (SIOCGIFINDEX)
pub fn ifindex(name: &[u8]) -> i32 {
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    let fd = udp();
    sys_ioctl(fd, SIOCGIFINDEX, &mut ifr);
    close(fd);
    i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]])
}

/// Receive one frame within `ms`: (length, source address)
pub fn recv_ll(fd: i32, buf: &mut [u8], ms: i32, flags: i32) -> (i64, Sll) {
    let (r, _) = poll1(fd, 1, ms);
    if r != 1 {
        return (EAGAIN, Sll::default());
    }
    let mut a = [0u8; 20];
    let mut len = 20u32;
    let n = sys_recvfrom(fd, &mut *buf, flags | MSG_DONTWAIT, &mut a, &mut len);
    (n, Sll::parse(&a))
}

/// The next frame within `ms` for which `pred(frame, sll)` holds
pub fn find(
    fd: i32,
    buf: &mut [u8],
    ms: u64,
    pred: &dyn Fn(&[u8], &Sll) -> bool,
) -> Option<(usize, Sll)> {
    let end = now_ms() + ms;
    while now_ms() < end {
        let (n, a) = recv_ll(fd, buf, 200, 0);
        if n > 0 && pred(&buf[..n as usize], &a) {
            return Some((n as usize, a));
        }
    }
    None
}

/// A test frame: zero (lo's) destination and source, ETH_P_TEST, `tag`
/// then zero padding to `len`
pub fn test_frame(out: &mut [u8], tag: u8, len: usize) -> &[u8] {
    out[..len].fill(0);
    out[12..14].copy_from_slice(&ETH_P_TEST.to_be_bytes());
    out[14] = tag;
    &out[..len]
}

/// lo up or down (SIOCSIFFLAGS)
fn set_lo(up: bool) -> i64 {
    let mut ifr = [0u8; 40];
    ifr[..2].copy_from_slice(b"lo");
    let fd = udp();
    let mut r = sys_ioctl(fd, SIOCGIFFLAGS, &mut ifr);
    if r == 0 {
        let f = u16::from_ne_bytes([ifr[16], ifr[17]]);
        let f = if up { f | 1 } else { f & !1 };
        ifr[16..18].copy_from_slice(&f.to_ne_bytes());
        r = sys_ioctl(fd, SIOCSIFFLAGS, &mut ifr);
    }
    close(fd);
    r
}

/// A socket bound to a device that goes down gets ENETDOWN (Linux
/// packet_notifier NETDEV_DOWN: sk_err, sk_error_report, the hook
/// unregistered), in a new namespace whose lo can go down
fn test_netdev_down() {
    let pid = sys_fork();
    if pid == 0 {
        if hk_syscall::sys_unshare(hk_syscall::CLONE_NEWNET) != 0 {
            sys_exit(2);
        }
        loopback_up();
        netdev_down(ifindex(b"lo"));
        sys_exit(0);
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    let code = (st >> 8) & 0xff;
    if st & 0x7f == 0 && code == 0 {
        pass(b"PACKET_NETDEV_DOWN_NETNS");
    } else if code == 2 && host_mode() {
        skip(
            b"PACKET_NETDEV_DOWN_NETNS",
            b"unshare(CLONE_NEWNET) not permitted",
        );
    } else {
        fail_num(b"PACKET_NETDEV_DOWN_NETNS:FAIL status=", i64::from(st));
    }
}

/// POLLERR and ENETDOWN once (then EAGAIN) after lo goes down, none
/// for a socket with no protocol; frames again once lo is up (the hook
/// back: Linux NETDEV_UP); a blocked receive woken with ENETDOWN
fn netdev_down(lo: i32) {
    let mut t = T::new(b"PACKET_NETDEV_DOWN");
    let fd = bound(SOCK_RAW, ETH_P_TEST, lo);
    let idle = bound(SOCK_RAW, 0, lo);
    t.eq(b"down", set_lo(false), 0);
    let (_, rev) = poll1(fd, 1, 0);
    t.ok(b"POLLERR", rev & hk_syscall::POLLERR != 0, i64::from(rev));
    let mut buf = [0u8; 128];
    t.eq(b"recv", recv(fd, &mut buf, MSG_DONTWAIT), ENETDOWN);
    t.eq(b"recv again", recv(fd, &mut buf, MSG_DONTWAIT), EAGAIN);
    t.eq(b"no protocol", i64::from(getint(idle, SO_ERROR).1), 0);
    t.eq(b"up", set_lo(true), 0);
    let tx = psock(SOCK_RAW, 0);
    let mut f = [0u8; 64];
    let frame = test_frame(&mut f, 0x5a, 60);
    t.eq(
        b"send",
        sendto_ll(tx, frame, &Sll::new(ETH_P_TEST, lo), 20),
        60,
    );
    let ours = |f: &[u8], _: &Sll| f.len() == 60 && f[14] == 0x5a;
    t.ok(b"rehooked", find(fd, &mut buf, 2000, &ours).is_some(), 0);
    let pid = sys_fork();
    if pid == 0 {
        sleep_ms(200);
        sys_exit(if set_lo(false) == 0 { 0 } else { 1 });
    }
    let tv: [i64; 2] = [5, 0];
    sys_setsockopt(fd, SO_RCVTIMEO, &tv);
    t.eq(b"blocked recv", recv(fd, &mut buf, 0), ENETDOWN);
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"downer", i64::from(st), 0);
    close(tx);
    close(idle);
    close(fd);
    t.done();
}

/// Creation: EPERM without CAP_NET_RAW, ESOCKTNOSUPPORT for stream
fn test_create() {
    let mut t = T::new(b"PACKET_CREATE");
    t.eq(
        b"stream",
        i64::from(psock(SOCK_STREAM, ETH_P_ALL)),
        ESOCKTNOSUPPORT,
    );
    for ty in [SOCK_RAW, SOCK_DGRAM] {
        let fd = psock(ty, ETH_P_ALL);
        t.ok(b"create", fd >= 0, i64::from(fd));
        t.eq(
            b"SO_DOMAIN",
            i64::from(getint(fd, SO_DOMAIN).1),
            i64::from(AF_PACKET),
        );
        t.eq(b"SO_TYPE", i64::from(getint(fd, SO_TYPE).1), i64::from(ty));
        close(fd);
    }
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(90);
        }
        sys_exit(if i64::from(psock(SOCK_RAW, ETH_P_ALL)) == EPERM {
            0
        } else {
            1
        });
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"unprivileged", i64::from(st), 0);
    t.done();
}

/// getsockname: protocol from socket(), the bound device's address
/// after bind (length 12 + halen); no peer
fn test_name(lo: i32) {
    let mut t = T::new(b"PACKET_NAME");
    let fd = psock(SOCK_RAW, ETH_P_ALL);
    let (r, len, a) = sockname(fd);
    t.eq(b"getsockname", r, 0);
    t.eq(b"unbound len", i64::from(len), 12);
    t.eq(b"protocol", i64::from(a.protocol), i64::from(ETH_P_ALL));
    t.eq(b"ifindex", i64::from(a.ifindex), 0);
    t.eq(b"bind lo", pbind(fd, 0, lo), 0);
    let (_, len, a) = sockname(fd);
    t.eq(b"bound len", i64::from(len), 18);
    t.eq(
        b"kept protocol",
        i64::from(a.protocol),
        i64::from(ETH_P_ALL),
    );
    t.eq(b"bound ifindex", i64::from(a.ifindex), i64::from(lo));
    t.eq(b"hatype", i64::from(a.hatype), i64::from(ARPHRD_LOOPBACK));
    t.eq(b"halen", i64::from(a.halen), 6);
    let mut b = [0u8; 20];
    let mut l = 20u32;
    t.eq(
        b"getpeername",
        sys_getpeername(fd, &mut b, &mut l),
        EOPNOTSUPP,
    );
    t.eq(b"shutdown", sys_shutdown(fd, 2), EOPNOTSUPP);
    close(fd);
    t.done();
}

/// bind: short address and wrong family EINVAL, unknown device ENODEV;
/// sends without a device ENXIO, with a short address EINVAL
fn test_bind_errors() {
    let mut t = T::new(b"PACKET_BIND_ERRORS");
    let fd = psock(SOCK_RAW, 0);
    let a = Sll::new(ETH_P_ALL, 1).bytes();
    t.eq(b"short", sys_bind(fd, &a[..10]), EINVAL);
    let mut inet = a;
    inet[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    t.eq(b"family", sys_bind(fd, &inet[..20]), EINVAL);
    t.eq(b"no device", pbind(fd, ETH_P_ALL, 9999), ENODEV);
    let mut f = [0u8; 64];
    let frame = test_frame(&mut f, 0, 60);
    t.eq(b"send unbound", send(fd, frame, 0), ENXIO);
    t.eq(
        b"send short addr",
        sendto_ll(fd, frame, &Sll::new(ETH_P_TEST, 1), 10),
        EINVAL,
    );
    t.eq(
        b"send no device",
        sendto_ll(fd, frame, &Sll::new(ETH_P_TEST, 9999), 20),
        ENXIO,
    );
    close(fd);
    t.done();
}

/// SOCK_RAW ETH_P_ALL on lo sees a UDP datagram twice: as
/// PACKET_OUTGOING when sent, as PACKET_HOST when received, both from
/// the Ethernet header
fn test_lo_all(lo: i32) {
    let mut t = T::new(b"PACKET_LO_ALL");
    let fd = bound(SOCK_RAW, ETH_P_ALL, lo);
    let (u, port) = udp_lo();
    t.eq(b"udp send", send_to(u, b"pktlo", LO, port, 0), 5);
    let mut buf = [0u8; 256];
    let is_ours = |f: &[u8], _: &Sll| {
        f.len() >= 47
            && f[12..14] == ETH_P_IP.to_be_bytes()
            && f[23] == 17
            && f[36..38] == port.to_be_bytes()
            && &f[42..47] == b"pktlo"
    };
    match find(fd, &mut buf, 3000, &is_ours) {
        Some((n, a)) => {
            t.eq(
                b"first outgoing",
                i64::from(a.pkttype),
                i64::from(PACKET_OUTGOING),
            );
            t.eq(b"len", n as i64, 47);
            t.eq(b"sll_protocol", i64::from(a.protocol), i64::from(ETH_P_IP));
            t.eq(b"sll_ifindex", i64::from(a.ifindex), i64::from(lo));
            t.eq(
                b"sll_hatype",
                i64::from(a.hatype),
                i64::from(ARPHRD_LOOPBACK),
            );
            t.eq(b"sll_halen", i64::from(a.halen), 6);
        }
        None => {
            t.ok(b"outgoing copy", false, 0);
        }
    }
    match find(fd, &mut buf, 3000, &is_ours) {
        Some((_, a)) => {
            t.eq(b"then host", i64::from(a.pkttype), i64::from(PACKET_HOST));
        }
        None => {
            t.ok(b"incoming copy", false, 0);
        }
    }
    close(u);
    close(fd);
    t.done();
}

/// SOCK_DGRAM ETH_P_IP: received frames only, from the IP header
fn test_lo_dgram(lo: i32) {
    let mut t = T::new(b"PACKET_LO_DGRAM");
    let fd = bound(SOCK_DGRAM, ETH_P_IP, lo);
    let (u, port) = udp_lo();
    send_to(u, b"dgram", LO, port, 0);
    let mut buf = [0u8; 256];
    let is_ours =
        |f: &[u8], _: &Sll| f.len() >= 33 && f[0] == 0x45 && f[22..24] == port.to_be_bytes();
    match find(fd, &mut buf, 3000, &is_ours) {
        Some((n, a)) => {
            t.eq(b"len", n as i64, 33);
            t.eq(b"pkttype", i64::from(a.pkttype), i64::from(PACKET_HOST));
            t.eq(b"protocol", i64::from(a.protocol), i64::from(ETH_P_IP));
            t.ok(b"payload", &buf[28..33] == b"dgram", 0);
        }
        None => {
            t.ok(b"frame", false, 0);
        }
    }
    // Exactly one copy: no PACKET_OUTGOING for a specific protocol
    t.ok(
        b"single copy",
        find(fd, &mut buf, 300, &is_ours).is_none(),
        0,
    );
    close(u);
    close(fd);
    t.done();
}

/// Sends: SOCK_RAW takes a whole frame (the sender does not see its own
/// outgoing copy, other ETH_P_ALL sockets do); SOCK_DGRAM gets an
/// Ethernet header from sll_addr and sll_protocol (lo's zero source)
fn test_send(lo: i32) {
    let mut t = T::new(b"PACKET_SEND");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let all = bound(SOCK_RAW, ETH_P_ALL, lo);
    let tx = bound(SOCK_RAW, ETH_P_ALL, lo);
    let mut f = [0u8; 64];
    let frame = test_frame(&mut f, 0x51, 60);
    t.eq(b"raw send", send(tx, frame, 0), 60);
    let mut buf = [0u8; 128];
    let tagged = |tag: u8| {
        move |f: &[u8], _: &Sll| {
            f.len() >= 15 && f[12..14] == ETH_P_TEST.to_be_bytes() && f[14] == tag
        }
    };
    match find(rx, &mut buf, 3000, &tagged(0x51)) {
        Some((n, a)) => {
            t.eq(b"raw len", n as i64, 60);
            t.eq(b"raw pkttype", i64::from(a.pkttype), i64::from(PACKET_HOST));
            t.eq(
                b"raw protocol",
                i64::from(a.protocol),
                i64::from(ETH_P_TEST),
            );
        }
        None => {
            t.ok(b"raw frame", false, 0);
        }
    }
    let seen = find(all, &mut buf, 3000, &tagged(0x51)).map(|(_, a)| a.pkttype);
    t.eq(
        b"other socket outgoing",
        i64::from(seen.unwrap_or(99)),
        i64::from(PACKET_OUTGOING),
    );
    let own = find(tx, &mut buf, 1000, &tagged(0x51)).map(|(_, a)| a.pkttype);
    t.eq(
        b"sender sees incoming only",
        i64::from(own.unwrap_or(99)),
        i64::from(PACKET_HOST),
    );

    let d = psock(SOCK_DGRAM, 0);
    let mut to = Sll::new(ETH_P_TEST, lo);
    to.halen = 6;
    to.addr = [2, 0, 0, 0, 0, 1, 0, 0];
    t.eq(b"dgram send", sendto_ll(d, &[0x52, b'h', b'i'], &to, 20), 3);
    match find(rx, &mut buf, 3000, &tagged(0x52)) {
        Some((n, a)) => {
            t.eq(b"dgram frame len", n as i64, 17);
            t.ok(
                b"dest from sll_addr",
                buf[..6] == [2, 0, 0, 0, 0, 1],
                i64::from(buf[0]),
            );
            t.ok(b"lo zero source", buf[6..12] == [0; 6], i64::from(buf[6]));
            t.eq(b"not for lo", i64::from(a.pkttype), 3);
        }
        None => {
            t.ok(b"dgram frame", false, 0);
        }
    }
    let mut short = [0u8; 64];
    t.eq(
        b"raw short",
        send(tx, test_frame(&mut short, 0, 10), 0),
        EINVAL,
    );
    close(d);
    close(tx);
    close(all);
    close(rx);
    t.done();
}

/// MSG_TRUNC: a short buffer gets the head and MSG_TRUNC in msg_flags;
/// the MSG_TRUNC flag returns the real length
fn test_trunc(lo: i32) {
    let mut t = T::new(b"PACKET_TRUNC");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let tx = bound(SOCK_RAW, ETH_P_ALL, lo);
    let mut f = [0u8; 64];
    send(tx, test_frame(&mut f, 0x53, 60), 0);
    send(tx, test_frame(&mut f, 0x54, 60), 0);
    poll1(rx, 1, 3000);
    let mut small = [0u8; 16];
    let mut ctl = [0u8; 8];
    let (n, flags, _) = recv_msg(rx, &mut small, &mut ctl, 0);
    t.eq(b"truncated", n, 16);
    t.ok(b"MSG_TRUNC flag", flags & MSG_TRUNC != 0, i64::from(flags));
    poll1(rx, 1, 3000);
    t.eq(
        b"real length",
        recv(rx, &mut small, MSG_TRUNC | MSG_DONTWAIT),
        60,
    );
    close(tx);
    close(rx);
    t.done();
}

/// MSG_PEEK leaves the frame queued, also when it truncates; the read
/// that follows gets the same frame
fn test_peek(lo: i32) {
    let mut t = T::new(b"PACKET_PEEK");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let tx = bound(SOCK_RAW, ETH_P_ALL, lo);
    let mut f = [0u8; 64];
    send(tx, test_frame(&mut f, 0x55, 60), 0);
    t.eq(b"readable", poll1(rx, 1, 3000).0, 1);
    let mut small = [0u8; 16];
    let mut ctl = [0u8; 8];
    let (n, flags, _) = recv_msg(rx, &mut small, &mut ctl, MSG_PEEK);
    t.ok(
        b"peek short",
        n == 16 && flags & MSG_TRUNC != 0,
        i64::from(flags),
    );
    let mut buf = [0u8; 128];
    let n = recv(rx, &mut buf, MSG_PEEK | MSG_DONTWAIT);
    t.ok(b"peek whole", n == 60 && buf[14] == 0x55, n);
    buf.fill(0);
    let n = recv(rx, &mut buf, MSG_DONTWAIT);
    t.ok(b"read", n == 60 && buf[14] == 0x55, n);
    t.eq(b"consumed", recv(rx, &mut buf, MSG_DONTWAIT), EAGAIN);
    close(tx);
    close(rx);
    t.done();
}

/// A full receive buffer drops frames; PACKET_STATISTICS counts them
/// (packets include drops) and resets on read
fn test_rcvbuf(lo: i32) {
    let mut t = T::new(b"PACKET_RCVBUF");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    setint(rx, SO_RCVBUF, 0);
    let tx = bound(SOCK_RAW, ETH_P_ALL, lo);
    let mut f = [0u8; 1100];
    const N: i64 = 20;
    for i in 0..N {
        send(tx, test_frame(&mut f, i as u8, 1000), 0);
    }
    sleep_ms(200);
    let mut got = 0;
    let mut buf = [0u8; 1100];
    while recv(rx, &mut buf, MSG_DONTWAIT) > 0 {
        got += 1;
    }
    let mut st = [0u32; 2];
    let mut len = 8u32;
    let r = sys_getsockopt(rx, PACKET_STATISTICS, &mut st, &mut len);
    t.eq(b"PACKET_STATISTICS", r, 0);
    t.eq(b"stats len", i64::from(len), 8);
    t.ok(b"some queued", got >= 1, got);
    t.ok(b"bounded", got < N, got);
    t.eq(b"drops", i64::from(st[1]), N - got);
    t.eq(b"packets", i64::from(st[0]), N);
    let r = sys_getsockopt(rx, PACKET_STATISTICS, &mut st, &mut len);
    t.ok(b"reset", r == 0 && st == [0, 0], i64::from(st[0]));
    close(tx);
    close(rx);
    t.done();
}

/// Classic BPF instructions of (code, jt, jf, k)
pub fn insns<const N: usize>(i: [(u16, u8, u8, u32); N]) -> [SockFilter; N] {
    i.map(|(code, jt, jf, k)| SockFilter { code, jt, jf, k })
}

/// Classic BPF: validation errors, drop-all, snap to 20 bytes (the
/// auxdata shows the original length), detach and lock rules
fn test_filter(lo: i32) {
    const RET_K: u16 = 0x06;
    const LD_IMM: u16 = 0x00;
    let mut t = T::new(b"PACKET_FILTER");
    let rx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let tx = bound(SOCK_RAW, ETH_P_ALL, lo);
    let p = insns([(LD_IMM, 0, 0, 1)]);
    t.eq(b"no ret", sys_attach_filter(rx, &p), EINVAL);
    let fp = SockFprog::new(&p);
    // SAFETY: `fp` is longer, and its filter live
    let short =
        unsafe { raw_setsockopt(rx, SOL_SOCKET, SO_ATTACH_FILTER, &raw const fp as u64, 8) };
    t.eq(b"optlen", short, EINVAL);
    t.eq(
        b"detach none",
        sys_setsockopt(rx, SO_DETACH_FILTER, &[0u8; 4]),
        ENOENT,
    );

    let p = insns([(RET_K, 0, 0, 0)]);
    t.eq(b"drop all", sys_attach_filter(rx, &p), 0);
    let mut f = [0u8; 64];
    send(tx, test_frame(&mut f, 0x55, 60), 0);
    let mut buf = [0u8; 128];
    t.eq(b"dropped", recv_ll(rx, &mut buf, 300, 0).0, EAGAIN);

    let p = insns([(RET_K, 0, 0, 20)]);
    t.eq(b"snap 20", sys_attach_filter(rx, &p), 0);
    t.eq(b"auxdata", setint(rx, PACKET_AUXDATA, 1), 0);
    send(tx, test_frame(&mut f, 0x56, 60), 0);
    poll1(rx, 1, 3000);
    let mut ctl = [0u8; 64];
    let (n, _, clen) = recv_msg(rx, &mut buf, &mut ctl, MSG_DONTWAIT);
    t.eq(b"snapped", n, 20);
    match cmsg_find(&ctl, clen, SOL_PACKET, PACKET_AUXDATA.name()) {
        Some(aux) if aux.len() >= 12 => {
            let w = |o: usize| u32::from_ne_bytes([aux[o], aux[o + 1], aux[o + 2], aux[o + 3]]);
            t.eq(b"tp_len", i64::from(w(4)), 60);
            t.eq(b"tp_snaplen", i64::from(w(8)), 20);
            t.ok(b"TP_STATUS_USER", w(0) & 1 != 0, i64::from(w(0)));
        }
        _ => {
            t.ok(b"auxdata cmsg", false, clen as i64);
        }
    }
    t.eq(
        b"detach",
        sys_setsockopt(rx, SO_DETACH_FILTER, &[0u8; 4]),
        0,
    );
    t.eq(b"lock", setint(rx, SO_LOCK_FILTER, 1), 0);
    t.eq(b"locked attach", sys_attach_filter(rx, &p), EPERM);
    t.eq(b"unlock", setint(rx, SO_LOCK_FILTER, 0), EPERM);
    t.eq(b"lock get", i64::from(getint(rx, SO_LOCK_FILTER).1), 1);
    close(tx);
    close(rx);
    t.done();
}

/// A TCP segment made of several writes (paged on both kernels: its
/// payload lies outside the linear part): a filter reads a word deep in
/// the payload, and the captured frame and the peer's receive have every
/// byte
fn test_tcp_frags(lo: i32) {
    const PIECE: usize = 3000;
    const LEN: usize = 4 * PIECE;
    const SEED: usize = 5;
    /// Ethernet, IP and TCP with timestamps
    const HDR: usize = 14 + 20 + 32;
    const DEEP: usize = 8001;
    let mut t = T::new(b"PACKET_TCP_FRAGS");
    let (l, port) = listener(1);
    let c = tcp();
    t.eq(b"connect", connect(c, [127, 0, 0, 1], port), 0);
    let s = accept(l);
    let want = u32::from_be_bytes(core::array::from_fn(|i| pat(SEED, DEEP + i)));
    let p = insns([
        // The destination port, the word at DEEP, all or nothing
        (0x28, 0, 0, 36),
        (0x15, 0, 3, u32::from(port)),
        (0x20, 0, 0, (HDR + DEEP) as u32),
        (0x15, 0, 1, want),
        (0x06, 0, 0, 0x40000),
        (0x06, 0, 0, 0),
    ]);
    let rx = psock(SOCK_RAW, 0);
    t.eq(b"filter", sys_attach_filter(rx, &p), 0);
    t.eq(b"bind", pbind(rx, ETH_P_IP, lo), 0);
    setint(c, TCP_CORK, 1);
    let mut buf = [0u8; HDR + LEN + 1];
    for k in 0..4 {
        for (i, b) in buf[..PIECE].iter_mut().enumerate() {
            *b = pat(SEED, k * PIECE + i);
        }
        t.eq(b"send", send(c, &buf[..PIECE], 0), PIECE as i64);
    }
    setint(c, TCP_CORK, 0);
    let same = |b: &[u8]| b.iter().enumerate().all(|(i, &v)| v == pat(SEED, i));
    buf.fill(0);
    let (n, _) = recv_ll(rx, &mut buf, 3000, 0);
    t.eq(b"one frame", n, (HDR + LEN) as i64);
    t.eq(b"doff", i64::from(buf[46] >> 4), 8);
    t.ok(b"frame bytes", same(&buf[HDR..HDR + LEN]), 0);
    buf.fill(0);
    set_timeo(s, 3000);
    t.eq(b"recv", recv(s, &mut buf[..LEN], MSG_WAITALL), LEN as i64);
    t.ok(b"stream bytes", same(&buf[..LEN]), 0);
    for fd in [rx, s, c, l] {
        close(fd);
    }
    t.done();
}

/// SOL_PACKET options: memberships (counted, dropping a missing one is
/// fine, ENODEV), unknown options ENOPROTOOPT
fn test_opts(lo: i32) {
    let mut t = T::new(b"PACKET_OPTS");
    let fd = psock(SOCK_RAW, ETH_P_ALL);
    let mut mreq = [0u8; 16];
    mreq[0..4].copy_from_slice(&lo.to_ne_bytes());
    mreq[4..6].copy_from_slice(&PACKET_MR_PROMISC.to_ne_bytes());
    let set = |opt: Opt, m: &[u8], len: usize| sys_setsockopt(fd, opt, &m[..len]);
    t.eq(b"add", set(PACKET_ADD_MEMBERSHIP, &mreq, 16), 0);
    t.eq(b"add again", set(PACKET_ADD_MEMBERSHIP, &mreq, 16), 0);
    t.eq(b"short", set(PACKET_ADD_MEMBERSHIP, &mreq, 8), EINVAL);
    t.eq(b"drop", set(PACKET_DROP_MEMBERSHIP, &mreq, 16), 0);
    t.eq(b"drop 2", set(PACKET_DROP_MEMBERSHIP, &mreq, 16), 0);
    t.eq(b"drop none", set(PACKET_DROP_MEMBERSHIP, &mreq, 16), 0);
    mreq[0..4].copy_from_slice(&9999i32.to_ne_bytes());
    t.eq(b"no device", set(PACKET_ADD_MEMBERSHIP, &mreq, 16), ENODEV);
    t.eq(
        b"unknown",
        setint(fd, no_opt(SOL_PACKET, 999), 1),
        ENOPROTOOPT,
    );
    t.eq(b"auxdata get", i64::from(getint(fd, PACKET_AUXDATA).1), 0);
    close(fd);
    t.done();
}

/// /proc/net/packet lists our socket (protocol 0003)
fn test_proc() {
    let mut t = T::new(b"PACKET_PROC");
    let fd = psock(SOCK_RAW, ETH_P_ALL);
    let mut buf = [0u8; 4096];
    let n = crate::proc::sysctl::read_file(c"/proc/net/packet", &mut buf);
    t.ok(b"read", n > 0, n);
    let s = &buf[..n.max(0) as usize];
    t.ok(
        b"header",
        s.starts_with(b"sk ") && contains(s, b"Proto  Iface"),
        0,
    );
    t.ok(b"our socket", contains(s, b" 0003 "), 0);
    close(fd);
    t.done();
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// eth0 sends: SOCK_DGRAM needs a destination address (EINVAL), frames
/// over the MTU are EMSGSIZE
fn test_eth_errors(eth: i32) {
    let mut t = T::new(b"PACKET_ETH_ERRORS");
    let d = bound(SOCK_DGRAM, ETH_P_TEST, eth);
    t.eq(b"dgram no dest", send(d, b"x", 0), EINVAL);
    close(d);
    let r = bound(SOCK_RAW, ETH_P_TEST, eth);
    let mut f = [0u8; 1600];
    t.eq(
        b"over mtu",
        send(r, test_frame(&mut f, 0, 1515), 0),
        EMSGSIZE,
    );
    t.eq(b"mtu", send(r, test_frame(&mut f, 0, 1514), 0), 1514);
    // The tag's 4 bytes more for 802.1Q, not for 802.1AD
    let mut tagged = |ty: u16| {
        test_frame(&mut f, 0, 1518);
        f[12..14].copy_from_slice(&ty.to_be_bytes());
        send(r, &f[..1518], 0)
    };
    t.eq(b"802.1Q", tagged(0x8100), 1518);
    t.eq(b"802.1AD", tagged(0x88a8), EMSGSIZE);
    close(r);
    t.done();
}

/// A SOCK_DGRAM send's link header is not the sender's and does not
/// count beside the MTU (Linux packet_snd's reserve): the limit is the
/// MTU, a tag's 4 bytes more for 802.1Q. On a veth pair, whose driver
/// has no frame limit of its own.
fn test_dgram_limit() {
    let mut t = T::new(b"PACKET_DGRAM_LIMIT");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"open", false, 0);
        return t.done();
    };
    let r = crate::net::device::vdev::create_veth_req(&mut nl, b"pd0\0", b"pd1\0", None);
    t.eq(b"veth", r, 0);
    let (a, b) = (ifindex(b"pd0"), ifindex(b"pd1"));
    for i in [a, b] {
        t.eq(b"up", i64::from(set_link_up(&mut nl, i as u32, true)), 0);
    }
    let d = psock(SOCK_DGRAM, 0);
    let mut to = Sll::new(0x8100, a);
    to.halen = 6;
    to.addr = [2, 0, 0, 0, 0, 1, 0, 0];
    let f = [0u8; 1600];
    t.eq(b"over", sendto_ll(d, &f[..1505], &to, 20), EMSGSIZE);
    t.eq(b"tagged", sendto_ll(d, &f[..1504], &to, 20), 1504);
    to.protocol = ETH_P_TEST;
    t.eq(b"mtu", sendto_ll(d, &f[..1500], &to, 20), 1500);
    t.eq(b"over mtu", sendto_ll(d, &f[..1501], &to, 20), EMSGSIZE);
    close(d);
    let r = crate::net::device::vdev::del_link_by_index(&mut nl, a as u32);
    t.eq(b"del", r, 0);
    t.done();
}

/// As many memberships as the caller wants (Linux packet_mc_add)
fn test_many_memberships(lo: i32) {
    const PACKET_MR_MULTICAST: u16 = 0;
    let mut t = T::new(b"PACKET_MANY_MEMBERSHIPS");
    let fd = psock(SOCK_RAW, 0);
    for i in 0..600u16 {
        let mut m = [0u8; 16];
        m[0..4].copy_from_slice(&lo.to_ne_bytes());
        m[4..6].copy_from_slice(&PACKET_MR_MULTICAST.to_ne_bytes());
        m[6..8].copy_from_slice(&6u16.to_ne_bytes());
        m[8] = 1;
        m[12..14].copy_from_slice(&i.to_ne_bytes());
        let r = sys_setsockopt(fd, PACKET_ADD_MEMBERSHIP, &m);
        if !t.eq(b"add", r, 0) {
            break;
        }
    }
    close(fd);
    t.done();
}

/// busybox udhcpc's filter: UDP to port 68, not a fragment
const UDHCPC_FILTER: [(u16, u8, u8, u32); 9] = [
    (0x30, 0, 0, 9),
    (0x15, 0, 6, 17),
    (0x28, 0, 0, 6),
    (0x45, 4, 0, 0x1fff),
    (0xb1, 0, 0, 0),
    (0x48, 0, 0, 2),
    (0x15, 0, 1, 68),
    (0x06, 0, 0, 0x7fff_ffff),
    (0x06, 0, 0, 0),
];

/// A DHCPDISCOVER from 0.0.0.0:68 to 255.255.255.255:67 into `out`
fn discover(out: &mut [u8; 300], mac: &[u8], xid: u32) {
    out.fill(0);
    let ip = &mut out[..20];
    ip.copy_from_slice(&[
        0x45, 0, 0x01, 0x2c, 0, 1, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255,
    ]);
    let mut s: u32 = 0;
    for c in ip.chunks(2) {
        s += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    ip[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());
    out[20..28].copy_from_slice(&[0, 68, 0, 67, 0x01, 0x18, 0, 0]);
    let b = &mut out[28..];
    b[0..4].copy_from_slice(&[1, 1, 6, 0]);
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[10] = 0x80; // broadcast reply
    b[28..34].copy_from_slice(&mac[..6]);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b[240..244].copy_from_slice(&[53, 1, 1, 255]);
}

/// DHCP over AF_PACKET on eth0 with no IP address: a SOCK_DGRAM
/// ETH_P_IP socket with udhcpc's filter broadcasts a DISCOVER and gets
/// slirp's OFFER of 10.0.2.15; an ETH_P_ALL socket sees the DISCOVER
/// as PACKET_OUTGOING
fn test_dhcp(eth: i32) {
    let mut t = T::new(b"PACKET_DHCP");
    if let Some(mut nl) = Nl::open() {
        nl_addr(&mut nl, false, eth as u32, [10, 0, 2, 15], 24, 0);
    }
    let rx = bound(SOCK_DGRAM, ETH_P_IP, eth);
    let p = insns(UDHCPC_FILTER);
    t.eq(b"udhcpc filter", sys_attach_filter(rx, &p), 0);
    let all = bound(SOCK_RAW, ETH_P_ALL, eth);
    let (_, _, me) = sockname(rx);
    t.eq(b"ether", i64::from(me.hatype), i64::from(ARPHRD_ETHER));
    let xid = 0x4b48_0000 | (now_ms() as u32 & 0xffff);
    let mut pkt = [0u8; 300];
    discover(&mut pkt, &me.addr, xid);
    let mut to = Sll::new(ETH_P_IP, eth);
    to.halen = 6;
    to.addr[..6].copy_from_slice(&[0xff; 6]);
    t.eq(b"send", sendto_ll(rx, &pkt, &to, 20), 300);

    let mut buf = [0u8; 1600];
    let out = find(all, &mut buf, 3000, &|f: &[u8], a: &Sll| {
        a.pkttype == PACKET_OUTGOING
            && f.len() >= 50
            && f[36..38] == [0, 67]
            && f[46..50] == xid.to_be_bytes()
    });
    t.ok(
        b"outgoing DISCOVER",
        out.is_some_and(|(_, _)| buf[..6] == [0xff; 6]),
        0,
    );

    let offer = find(rx, &mut buf, 5000, &|f: &[u8], _: &Sll| {
        f.len() >= 244 && f[28] == 2 && f[32..36] == xid.to_be_bytes()
    });
    match offer {
        Some((_, a)) => {
            t.ok(b"yiaddr", buf[44..48] == [10, 0, 2, 15], i64::from(buf[47]));
            t.ok(
                b"pkttype",
                a.pkttype == PACKET_HOST || a.pkttype == PACKET_BROADCAST,
                i64::from(a.pkttype),
            );
            t.eq(b"protocol", i64::from(a.protocol), i64::from(ETH_P_IP));
            t.eq(b"halen", i64::from(a.halen), 6);
            t.ok(b"server mac", a.addr[..6] != [0; 6], 0);
        }
        None => {
            t.ok(b"OFFER", false, 0);
        }
    }
    close(all);
    close(rx);
    t.done();
}

/// Transmitted frames carry the sender's protocol (Linux skb->protocol
/// from packet_snd: the bound protocol, else the frame's EtherType for
/// SOCK_RAW with ETH_P_ALL), seen by an ETH_P_ALL socket on the
/// outgoing copy; the received copy has the frame's (eth_type_trans)
fn test_tx_protocol(lo: i32) {
    let mut t = T::new(b"PACKET_TX_PROTOCOL");
    let all = bound(SOCK_RAW, ETH_P_ALL, lo);
    let tx = bound(SOCK_RAW, ETH_P_TEST, lo);
    let mut f = [0u8; 64];
    test_frame(&mut f, 0x5c, 60);
    // An EtherType other than the socket's protocol
    frame_retype(&mut f, 0x88b6);
    t.eq(b"send", send(tx, &f[..60], 0), 60);
    let mut buf = [0u8; 128];
    let ours = |b: &[u8], _: &Sll| b.len() == 60 && b[14] == 0x5c && b[12..14] == [0x88, 0xb6];
    let out = find(all, &mut buf, 3000, &ours);
    t.ok(
        b"outgoing first",
        out.is_some_and(|(_, a)| a.pkttype == PACKET_OUTGOING),
        0,
    );
    t.eq(
        b"outgoing protocol",
        i64::from(out.map_or(0, |(_, a)| a.protocol)),
        i64::from(ETH_P_TEST),
    );
    let inc = find(all, &mut buf, 3000, &ours);
    t.eq(
        b"incoming protocol",
        i64::from(inc.map_or(0, |(_, a)| a.protocol)),
        0x88b6,
    );
    let any = psock(SOCK_RAW, 0);
    let tagged = test_frame(&mut f, 0x5d, 60);
    sendto_ll(any, tagged, &Sll::new(ETH_P_ALL, lo), 20);
    let mine = |b: &[u8], _: &Sll| b.len() == 60 && b[14] == 0x5d;
    let out = find(all, &mut buf, 3000, &mine);
    t.eq(
        b"ETH_P_ALL: the frame's",
        i64::from(out.map_or(0, |(_, a)| a.protocol)),
        i64::from(ETH_P_TEST),
    );
    close(any);
    close(tx);
    close(all);
    t.done();
}

/// Set a test frame's EtherType
fn frame_retype(f: &mut [u8], ty: u16) {
    f[12..14].copy_from_slice(&ty.to_be_bytes());
}
