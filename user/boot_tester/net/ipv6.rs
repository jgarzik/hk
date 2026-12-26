//! IPv6 networking test suite (runs identically on hk and reference Linux):
//!
//! - IPV6_LOOPBACK_TCP: `::1` TCP stream, large write/read, half-close, `/proc/net/tcp6`
//! - IPV6_LOOPBACK_UDP: `::1` UDP datagrams, `IPV6_RECVPKTINFO`/`RECVHOPLIMIT`/`RECVTCLASS`
//! - IPV6_DUALSTACK: `IPV6_V6ONLY=0` (`::ffff:127.0.0.1` TCP & UDP) and `IPV6_V6ONLY=1`
//! - IPV6_RTNL: `AF_INET6` `RTM_{NEW,DEL,GET}{ADDR,ROUTE,RULE}`, `RTM_GETNETCONF`, link-local
//! - IPV6_VETH_NDP: cross-netns `veth` NDP resolution, ICMPv6 echo, `ICMP6_FILTER`,
//!   TCP6, and 1280-MTU IPv6 fragmentation/reassembly
//! - IPV6_PROC_DIAG: `/proc/net/*6`, `/proc/sys/net/ipv6/*`, `NETLINK_SOCK_DIAG` `AF_INET6`

use core::ffi::CStr;
use hk_syscall::{
    AF_INET, AF_INET6 as SYS_AF_INET6, CLONE_NEWNET, ECONNREFUSED, ICMP6_FILTER, IPPROTO_ICMPV6,
    IPPROTO_TCP, IPV6_HOPLIMIT, IPV6_PKTINFO, IPV6_RECVHOPLIMIT, IPV6_RECVPKTINFO, IPV6_RECVTCLASS,
    IPV6_TCLASS, IPV6_UNICAST_HOPS, IPV6_V6ONLY, IoOut, MsgIn, O_RDONLY, POLLIN, PollFd, SHUT_WR,
    SO_KEEPALIVE, SO_RCVLOWAT, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, SOL_IPV6,
    SockAddrIn, SockAddrIn6, sys_accept_from, sys_bind, sys_close, sys_connect, sys_exit, sys_fork,
    sys_getpeername, sys_getsockname, sys_listen, sys_open, sys_pipe2, sys_poll, sys_read,
    sys_recv, sys_recvfrom, sys_recvmsg, sys_send, sys_sendto, sys_setsockopt, sys_shutdown,
    sys_socket, sys_unshare, sys_wait4, sys_write,
};

use crate::harness::T;
use crate::helpers::{println, sleep_ms};
use crate::net::device::vdev::ensure_vdev_modules;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk::{EADDRINUSE, EINVAL, LO, close, getint, setint, sin};

pub(super) const LO6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const ANY6: [u8; 16] = [0; 16];
const V4MAPPED_LO: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];

const IFA_FLAGS: u16 = 8;
const IFA_F_NODAD: u32 = 0x02;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const RTM_DELRULE: u16 = 33;
const RTM_NEWNETCONF: u16 = 80;
const RTM_GETNETCONF: u16 = 82;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;
const NLA_F_NESTED: u16 = 1 << 15;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;

pub fn run_tests() {
    println(b"=== IPv6 Tests ===");
    ensure_vdev_modules();
    in_netns(b"IPV6_LOOPBACK_TCP", test_loopback_tcp);
    in_netns(b"IPV6_LOOPBACK_UDP", test_loopback_udp);
    in_netns(b"IPV6_DUALSTACK", test_dualstack);
    in_netns(b"IPV6_RTNL", test_rtnl);
    in_netns(b"IPV6_VETH_NDP", test_veth_ndp_icmp6);
    in_netns(b"IPV6_PROC_DIAG", test_proc_diag);
}

pub(super) fn sin6(addr: [u8; 16], port: u16, scope: u32) -> SockAddrIn6 {
    SockAddrIn6::new(addr, port, scope)
}

pub(super) fn tcp6() -> i32 {
    sys_socket(SYS_AF_INET6, SOCK_STREAM, 0) as i32
}

pub(super) fn udp6() -> i32 {
    sys_socket(SYS_AF_INET6, SOCK_DGRAM, 0) as i32
}

pub(super) fn sockname6(fd: i32) -> (SockAddrIn6, i64) {
    let mut a = SockAddrIn6::any();
    let mut len = size_of::<SockAddrIn6>() as u32;
    let r = sys_getsockname(fd, &mut a, &mut len);
    (a, r)
}

fn peername6(fd: i32) -> (SockAddrIn6, i64) {
    let mut a = SockAddrIn6::any();
    let mut len = size_of::<SockAddrIn6>() as u32;
    let r = sys_getpeername(fd, &mut a, &mut len);
    (a, r)
}

fn read_proc(path: &CStr, buf: &mut [u8]) -> usize {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return 0;
    }
    let mut total = 0;
    while total < buf.len() {
        let n = sys_read(fd as u64, &mut buf[total..]);
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    sys_close(fd as u64);
    total
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

pub(super) fn add_addr6(nl: &mut Nl, ifindex: u32, addr: [u8; 16], prefix: u8) -> i32 {
    let mut r = Req::new(
        RTM_NEWADDR,
        NLM_F_CREATE | NLM_F_EXCL,
        &ifaddr(AF_INET6, prefix, ifindex),
    );
    r.attr(IFA_LOCAL, &addr)
        .attr(IFA_ADDRESS, &addr)
        .u32(IFA_FLAGS, IFA_F_NODAD);
    nl.ack(&mut r)
}

/// RTM_NEWADDR for `addr/64` with the lifetimes `pref` and `valid`,
/// seconds (IFA_CACHEINFO)
fn add_addr6_lft(nl: &mut Nl, ifindex: u32, addr: [u8; 16], pref: u32, valid: u32) -> i32 {
    const IFA_CACHEINFO: u16 = 6;
    let mut ci = [0u8; 16];
    ci[..4].copy_from_slice(&pref.to_ne_bytes());
    ci[4..8].copy_from_slice(&valid.to_ne_bytes());
    let mut r = Req::new(RTM_NEWADDR, NLM_F_CREATE, &ifaddr(AF_INET6, 64, ifindex));
    r.attr(IFA_LOCAL, &addr)
        .attr(IFA_ADDRESS, &addr)
        .attr(IFA_CACHEINFO, &ci);
    nl.ack(&mut r)
}

pub(super) fn del_addr6(nl: &mut Nl, ifindex: u32, addr: [u8; 16], prefix: u8) -> i32 {
    let mut r = Req::new(RTM_DELADDR, 0, &ifaddr(AF_INET6, prefix, ifindex));
    r.attr(IFA_LOCAL, &addr).attr(IFA_ADDRESS, &addr);
    nl.ack(&mut r)
}

fn rtmsg6(dst_len: u8, table: u8, proto: u8, rtype: u8) -> [u8; 12] {
    [AF_INET6, dst_len, 0, 0, table, proto, 0, rtype, 0, 0, 0, 0]
}

fn push_attr(buf: &mut [u8], pos: &mut usize, ty: u16, data: &[u8]) {
    let nla_len = 4 + data.len();
    buf[*pos..*pos + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
    buf[*pos + 2..*pos + 4].copy_from_slice(&ty.to_ne_bytes());
    buf[*pos + 4..*pos + nla_len].copy_from_slice(data);
    *pos += (nla_len + 3) & !3;
}

fn find_link_by_name(nl: &mut Nl, name: &[u8]) -> Option<(u32, u32)> {
    let mut found = None;
    let mut r = Req::new(RTM_GETLINK, 0, &[0u8; 16]);
    nl.dump(&mut r, &mut |m| {
        if m.ty == RTM_NEWLINK && m.attr_str(16, IFLA_IFNAME) == Some(name) && m.body.len() >= 12 {
            let idx = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
            let flags = u32::from_ne_bytes([m.body[8], m.body[9], m.body[10], m.body[11]]);
            found = Some((idx, flags));
        }
    });
    found
}

fn send_all(fd: i32, data: &[u8]) -> bool {
    let mut off = 0;
    while off < data.len() {
        let n = sys_send(fd, &data[off..], 0);
        if n <= 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

fn recv_exact(fd: i32, dst: &mut [u8]) -> bool {
    let mut off = 0;
    while off < dst.len() {
        let n = sys_recv(fd, &mut dst[off..], 0);
        if n <= 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

fn test_loopback_tcp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);

    // Verify ::1 is present on loopback via RTM_GETADDR
    let mut saw_lo6 = false;
    let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
    nl.dump(&mut r, &mut |m| {
        if m.ty == RTM_NEWADDR && m.body[0] == AF_INET6 && m.attr(8, IFA_ADDRESS) == Some(&LO6) {
            saw_lo6 = true;
        }
    });
    t.ok(b"::1 in RTM_GETADDR", saw_lo6, 0);

    let srv = tcp6();
    t.ok(b"srv fd", srv >= 0, i64::from(srv));
    t.eq(b"bind ::1", sys_bind(srv, &sin6(LO6, 0, 0)), 0);
    t.eq(b"listen", sys_listen(srv, 8), 0);
    let (sa, gsr) = sockname6(srv);
    let port = u16::from_be(sa.sin6_port);
    t.eq(b"getsockname", gsr, 0);
    t.eq(b"family", i64::from(sa.sin6_family), i64::from(AF_INET6));
    t.ok(b"addr ::1", sa.sin6_addr == LO6, 0);
    t.ok(b"port>0", port > 0, i64::from(port));

    // Check /proc/net/tcp6 lists the listener
    let mut pbuf = [0u8; 4096];
    let plen = read_proc(c"/proc/net/tcp6", &mut pbuf);
    t.ok(b"/proc/net/tcp6 non-empty", plen > 0, plen as i64);
    t.ok(
        b"/proc/net/tcp6 has header",
        contains(&pbuf[..plen], b"local_address"),
        0,
    );

    let cli = tcp6();
    t.ok(b"cli fd", cli >= 0, i64::from(cli));
    t.eq(b"connect ::1", sys_connect(cli, &sin6(LO6, port, 0)), 0);

    let mut peer = SockAddrIn6::any();
    let mut peer_len = size_of::<SockAddrIn6>() as u32;
    let acc = sys_accept_from(srv, &mut peer, &mut peer_len) as i32;
    t.ok(b"accept", acc >= 0, i64::from(acc));
    t.eq(
        b"peer fam",
        i64::from(peer.sin6_family),
        i64::from(AF_INET6),
    );
    t.ok(b"peer ::1", peer.sin6_addr == LO6, 0);

    let (pn, pnr) = peername6(cli);
    t.eq(b"getpeername", pnr, 0);
    t.eq(
        b"peer port",
        i64::from(u16::from_be(pn.sin6_port)),
        i64::from(port),
    );

    // Stream 16 KiB client -> server and reply server -> client via child sender
    const SZ: usize = 16384;
    let pid = sys_fork();
    if pid == 0 {
        let mut out = [0u8; SZ];
        for (i, b) in out.iter_mut().enumerate() {
            *b = ((i * 31 + 7) & 0xff) as u8;
        }
        let ok1 = send_all(cli, &out);
        let ok2 = sys_shutdown(cli, SHUT_WR) == 0;
        let mut reply = [0u8; 8];
        let ok3 = recv_exact(cli, &mut reply) && &reply == b"PONG_V6!";
        sys_exit(if ok1 && ok2 && ok3 { 0 } else { 1 });
    }

    let mut got = [0u8; SZ];
    t.ok(b"recv 16K", recv_exact(acc, &mut got), 0);
    let mut bad_byte = false;
    for (i, &b) in got.iter().enumerate() {
        if b != ((i * 31 + 7) & 0xff) as u8 {
            bad_byte = true;
            break;
        }
    }
    t.ok(b"16K data match", !bad_byte, 0);
    let mut eof = [0u8; 4];
    t.eq(b"half-close EOF", sys_recv(acc, &mut eof, 0), 0);
    t.ok(b"send reply", send_all(acc, b"PONG_V6!"), 0);

    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"child ok", i64::from(st), 0);

    // Regression: listen() on a connected IPv6 TCP socket must fail with EINVAL,
    // and SO_KEEPALIVE / SO_RCVLOWAT must succeed.
    t.eq(b"listen connected EINVAL", sys_listen(acc, 4), EINVAL);
    t.eq(b"SO_KEEPALIVE on tcp6", setint(acc, SO_KEEPALIVE, 1), 0);
    t.eq(b"SO_RCVLOWAT on tcp6", setint(acc, SO_RCVLOWAT, 4), 0);

    // Regression: duplicate bind on the same [::1]:port without SO_REUSEADDR fails with EADDRINUSE.
    let b1 = tcp6();
    let b2 = tcp6();
    t.eq(b"dup bind 1", sys_bind(b1, &sin6(LO6, 0, 0)), 0);
    let (bsa, _) = sockname6(b1);
    let bport = u16::from_be(bsa.sin6_port);
    t.eq(
        b"dup bind 2 EADDRINUSE",
        sys_bind(b2, &sin6(LO6, bport, 0)),
        EADDRINUSE,
    );
    close(b2);
    close(b1);

    close(acc);
    close(cli);
    close(srv);
    !t.failed()
}

fn test_loopback_udp(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);

    let rx = udp6();
    let tx = udp6();
    t.ok(b"rx/tx fds", rx >= 0 && tx >= 0, 0);
    t.eq(b"bind rx", sys_bind(rx, &sin6(LO6, 0, 0)), 0);
    let (sa, _) = sockname6(rx);
    let port = u16::from_be(sa.sin6_port);
    t.ok(b"udp6 port>0", port > 0, i64::from(port));

    // Enable ancillary reception
    t.eq(b"RECVPKTINFO", setint(rx, IPV6_RECVPKTINFO, 1), 0);
    t.eq(b"RECVHOPLIMIT", setint(rx, IPV6_RECVHOPLIMIT, 1), 0);
    t.eq(b"RECVTCLASS", setint(rx, IPV6_RECVTCLASS, 1), 0);

    // Configure TX hop limit & traffic class
    t.eq(b"UNICAST_HOPS", setint(tx, IPV6_UNICAST_HOPS, 42), 0);
    t.eq(b"TCLASS", setint(tx, IPV6_TCLASS, 0x28), 0);
    t.eq(
        b"get UNICAST_HOPS",
        i64::from(getint(tx, IPV6_UNICAST_HOPS).1),
        42,
    );
    t.eq(b"get TCLASS", i64::from(getint(tx, IPV6_TCLASS).1), 0x28);

    let msg = b"hello-udp6-cmsg";
    t.eq(
        b"sendto",
        sys_sendto(tx, msg, 0, &sin6(LO6, port, 0)),
        msg.len() as i64,
    );

    let mut payload = [0u8; 64];
    let mut from = SockAddrIn6::any();
    let mut ctl = [0u8; 256];
    let iov = [IoOut::new(&mut payload)];
    let mut m = MsgIn::new(&iov).name(&mut from).control(&mut ctl);
    let n = sys_recvmsg(rx, &mut m, 0);
    let clen = m.control_len();
    t.eq(b"recvmsg len", n, msg.len() as i64);
    t.ok(b"payload eq", &payload[..msg.len()] == msg, 0);
    t.ok(b"from ::1", from.sin6_addr == LO6, 0);

    // Parse 64-bit aligned cmsghdrs (16-byte header: usize len, i32 level, i32 type)
    let mut off = 0usize;
    let (mut got_pktinfo, mut got_hl, mut got_tc) = (false, false, false);
    while off + 16 <= clen {
        let len = usize::from_ne_bytes(ctl[off..off + 8].try_into().unwrap_or([0; 8]));
        if len < 16 || off + len > clen {
            break;
        }
        let level = i32::from_ne_bytes(ctl[off + 8..off + 12].try_into().unwrap_or([0; 4]));
        let cty = i32::from_ne_bytes(ctl[off + 12..off + 16].try_into().unwrap_or([0; 4]));
        let data = &ctl[off + 16..off + len];
        if level == SOL_IPV6 {
            if cty == IPV6_PKTINFO.name() && data.len() >= 20 {
                let ifi = i32::from_ne_bytes(data[16..20].try_into().unwrap_or([0; 4]));
                got_pktinfo = data[..16] == LO6 && ifi == 1;
            } else if cty == IPV6_HOPLIMIT.name() && data.len() >= 4 {
                let hl = i32::from_ne_bytes(data[..4].try_into().unwrap_or([0; 4]));
                got_hl = hl == 42;
            } else if cty == IPV6_TCLASS.name() && data.len() >= 4 {
                let tc = i32::from_ne_bytes(data[..4].try_into().unwrap_or([0; 4]));
                got_tc = tc == 0x28;
            }
        }
        off += (len + 7) & !7;
    }
    t.ok(b"cmsg IPV6_PKTINFO", got_pktinfo, 0);
    t.ok(b"cmsg IPV6_HOPLIMIT=42", got_hl, 0);
    t.ok(b"cmsg IPV6_TCLASS=0x28", got_tc, 0);

    // Connected UDP6 send/recv
    t.eq(b"connect udp6", sys_connect(tx, &sin6(LO6, port, 0)), 0);
    t.eq(b"send connected", sys_send(tx, b"conn6", 0), 5);
    let mut b2 = [0u8; 16];
    t.eq(b"recv connected", sys_recv(rx, &mut b2, 0), 5);
    t.ok(b"conn6 eq", &b2[..5] == b"conn6", 0);

    // Regression: UDP6 to a closed port produces ICMPv6 PORT_UNREACH -> ECONNREFUSED.
    close(rx);
    t.eq(b"send closed udp6", sys_send(tx, b"boom", 0), 4);
    sleep_ms(10);
    let mut errbuf = [0u8; 8];
    let rr = sys_recv(tx, &mut errbuf, 0);
    t.eq(b"udp6 port unreach ECONNREFUSED", rr, -ECONNREFUSED);

    close(tx);
    !t.failed()
}

fn test_dualstack(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);

    // 1. Dual-stack TCP6 listener on [::]:0 (IPV6_V6ONLY = 0)
    let srv = tcp6();
    t.eq(b"v6only=0", setint(srv, IPV6_V6ONLY, 0), 0);
    t.eq(b"bind [::]", sys_bind(srv, &sin6(ANY6, 0, 0)), 0);
    t.eq(b"listen", sys_listen(srv, 8), 0);
    let (sa, _) = sockname6(srv);
    let port = u16::from_be(sa.sin6_port);

    // IPv4 client connects to 127.0.0.1:port -> accepted on TCP6 listener as ::ffff:127.0.0.1
    let c4 = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    t.eq(b"v4 connect to v6", sys_connect(c4, &sin(LO, port)), 0);
    let mut p6 = SockAddrIn6::any();
    let mut p6len = size_of::<SockAddrIn6>() as u32;
    let a6 = sys_accept_from(srv, &mut p6, &mut p6len) as i32;
    t.ok(b"accept mapped v4", a6 >= 0, i64::from(a6));
    t.eq(
        b"mapped fam",
        i64::from(p6.sin6_family),
        i64::from(AF_INET6),
    );
    t.ok(b"mapped ::ffff:127.0.0.1", p6.sin6_addr == V4MAPPED_LO, 0);
    t.eq(b"v4->v6 send", sys_send(c4, b"v4to6", 0), 5);
    let mut buf = [0u8; 16];
    t.eq(b"v4->v6 recv", sys_recv(a6, &mut buf, 0), 5);
    t.ok(b"v4to6 eq", &buf[..5] == b"v4to6", 0);
    t.eq(b"v6->v4 send", sys_send(a6, b"v6to4", 0), 5);
    t.eq(b"v6->v4 recv", sys_recv(c4, &mut buf, 0), 5);
    t.ok(b"v6to4 eq", &buf[..5] == b"v6to4", 0);
    close(a6);
    close(c4);

    // IPv6 client connects to [::1]:port on the same dual-stack listener
    let c6 = tcp6();
    t.eq(b"v6 connect", sys_connect(c6, &sin6(LO6, port, 0)), 0);
    let mut p6b = SockAddrIn6::any();
    let mut p6blen = size_of::<SockAddrIn6>() as u32;
    let a6b = sys_accept_from(srv, &mut p6b, &mut p6blen) as i32;
    t.ok(b"accept native v6", a6b >= 0, i64::from(a6b));
    t.ok(b"native ::1", p6b.sin6_addr == LO6, 0);
    close(a6b);
    close(c6);
    close(srv);

    // 2. AF_INET6 client (including pre-bound [::]:0) connecting to ::ffff:127.0.0.1
    let l4 = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    t.eq(b"bind v4", sys_bind(l4, &sin(LO, 0)), 0);
    t.eq(b"listen v4", sys_listen(l4, 4), 0);
    let mut sa4 = SockAddrIn::any();
    let mut sa4len = 16u32;
    sys_getsockname(l4, &mut sa4, &mut sa4len);
    let p4 = u16::from_be(sa4.sin_port);
    let cm = tcp6();
    t.eq(b"pre-bind [::]:0", sys_bind(cm, &sin6(ANY6, 0, 0)), 0);
    t.eq(
        b"v6 connect mapped",
        sys_connect(cm, &sin6(V4MAPPED_LO, p4, 0)),
        0,
    );
    let mut peer4 = SockAddrIn::any();
    let mut peer4len = 16u32;
    let ac4 = sys_accept_from(l4, &mut peer4, &mut peer4len) as i32;
    t.ok(b"v4 accept mapped cli", ac4 >= 0, i64::from(ac4));
    t.eq(b"mapped send", sys_send(cm, b"mapok", 0), 5);
    t.eq(b"mapped recv", sys_recv(ac4, &mut buf, 0), 5);
    t.ok(b"mapok eq", &buf[..5] == b"mapok", 0);
    close(ac4);
    close(cm);
    close(l4);

    // 3. IPV6_V6ONLY = 1 allows AF_INET and AF_INET6 to bind the exact same port
    let s6 = tcp6();
    t.eq(b"v6only=1", setint(s6, IPV6_V6ONLY, 1), 0);
    t.eq(b"bind v6only", sys_bind(s6, &sin6(ANY6, 0, 0)), 0);
    t.eq(b"listen v6only", sys_listen(s6, 4), 0);
    let (sa6, _) = sockname6(s6);
    let shared_port = u16::from_be(sa6.sin6_port);
    let s4 = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    t.eq(
        b"v4 bind same port",
        sys_bind(s4, &sin([0; 4], shared_port)),
        0,
    );
    t.eq(b"v4 listen same port", sys_listen(s4, 4), 0);
    close(s4);
    close(s6);

    // 4. Dual-stack UDP6 receives IPv4 packet as ::ffff:127.0.0.1 and replies
    let u6 = udp6();
    t.eq(b"udp v6only=0", setint(u6, IPV6_V6ONLY, 0), 0);
    t.eq(b"udp6 bind [::]", sys_bind(u6, &sin6(ANY6, 0, 0)), 0);
    let (usa, _) = sockname6(u6);
    let uport = u16::from_be(usa.sin6_port);
    let u4 = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    t.eq(b"u4 bind", sys_bind(u4, &sin(LO, 0)), 0);
    t.eq(
        b"u4->u6 sendto",
        sys_sendto(u4, b"udp4to6", 0, &sin(LO, uport)),
        7,
    );
    let mut ufrom = SockAddrIn6::any();
    let mut ufromlen = size_of::<SockAddrIn6>() as u32;
    let rn = sys_recvfrom(u6, &mut buf, 0, &mut ufrom, &mut ufromlen);
    t.eq(b"u6 recvfrom", rn, 7);
    t.ok(b"u6 from mapped", ufrom.sin6_addr == V4MAPPED_LO, 0);
    t.eq(b"u6->u4 reply", sys_sendto(u6, b"udp6to4", 0, &ufrom), 7);
    t.eq(b"u4 recv reply", sys_recv(u4, &mut buf, 0), 7);
    t.ok(b"udp6to4 eq", &buf[..7] == b"udp6to4", 0);
    close(u4);
    close(u6);

    !t.failed()
}

fn test_rtnl(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);

    // Create dummy link dum6 and bring it up
    let mut li = [0u8; 64];
    let mut lpos = 0;
    push_attr(&mut li, &mut lpos, IFLA_INFO_KIND, b"dummy\0");
    let mut req = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &[0u8; 16]);
    req.attr(IFLA_IFNAME, b"dum6\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li[..lpos]);
    t.eq(b"create dum6", i64::from(nl.ack(&mut req)), 0);
    let Some((didx, _)) = find_link_by_name(&mut nl, b"dum6") else {
        t.ok(b"find dum6", false, 0);
        return false;
    };
    t.eq(b"dum6 up", i64::from(set_link_up(&mut nl, didx, true)), 0);

    // An address valid for no time, or preferred for longer than valid
    let brief: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 0x1f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let r = add_addr6_lft(&mut nl, didx, brief, 0, 0);
    t.eq(b"valid 0", r.into(), -22);
    let r = add_addr6_lft(&mut nl, didx, brief, 10, 5);
    t.eq(b"preferred > valid", r.into(), -22);
    let r = add_addr6_lft(&mut nl, didx, brief, 5, 10);
    t.eq(b"lifetimes", r.into(), 0);

    // Verify link-local fe80:: auto-assigned on dum6
    let mut saw_ll = false;
    for _ in 0..20 {
        let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
        nl.dump(&mut r, &mut |m| {
            if m.ty == RTM_NEWADDR && m.body.len() >= 8 && m.body[0] == AF_INET6 {
                let idx = u32::from_ne_bytes([m.body[4], m.body[5], m.body[6], m.body[7]]);
                if idx == didx
                    && let Some(a) = m.attr(8, IFA_ADDRESS)
                    && a.len() == 16
                    && a[0] == 0xfe
                    && (a[1] & 0xc0) == 0x80
                {
                    saw_ll = true;
                }
            }
        });
        if saw_ll {
            break;
        }
        sleep_ms(10);
    }
    t.ok(b"dum6 auto fe80::", saw_ll, 0);

    // RTM_NEWADDR / RTM_GETADDR / RTM_DELADDR (2001:db8:1::1/64)
    let a1: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    t.eq(b"add addr6", i64::from(add_addr6(&mut nl, didx, a1, 64)), 0);
    let mut saw_a1 = false;
    let mut r = Req::new(RTM_GETADDR, 0, &ifaddr(AF_INET6, 0, 0));
    nl.dump(&mut r, &mut |m| {
        if m.ty == RTM_NEWADDR && m.attr(8, IFA_ADDRESS) == Some(&a1) {
            saw_a1 = true;
        }
    });
    t.ok(b"dump sees a1", saw_a1, 0);

    // RTM_NEWROUTE / RTM_GETROUTE / RTM_DELROUTE (2001:db8:2::/64 dev dum6)
    let pfx: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut rr = Req::new(
        RTM_NEWROUTE,
        NLM_F_CREATE | NLM_F_EXCL,
        &rtmsg6(64, RT_TABLE_MAIN, RTPROT_BOOT, RTN_UNICAST),
    );
    rr.attr(RTA_DST, &pfx).u32(RTA_OIF, didx);
    t.eq(b"add route6", i64::from(nl.ack(&mut rr)), 0);

    let mut saw_rt = false;
    let mut gr = Req::new(RTM_GETROUTE, 0, &rtmsg6(0, 0, 0, 0));
    nl.dump(&mut gr, &mut |m| {
        if m.ty == RTM_NEWROUTE
            && m.body.len() >= 12
            && m.body[0] == AF_INET6
            && m.body[1] == 64
            && m.attr(12, RTA_DST) == Some(&pfx)
        {
            saw_rt = true;
        }
    });
    t.ok(b"dump sees route6", saw_rt, 0);

    // Single RTM_GETROUTE lookup for 2001:db8:2::42 -> oif == didx
    let dst42: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
    ];
    let mut g1 = Req::new(RTM_GETROUTE, 0, &rtmsg6(128, 0, 0, 0));
    g1.attr(RTA_DST, &dst42);
    let seq = nl.send(&mut g1);
    let mut rbuf = rxbuf();
    let rn = nl.recv(&mut rbuf, 0);
    let mut got_oif = 0u32;
    if rn > 0 {
        each_msg(&rbuf[..rn as usize], &mut |m| {
            if m.seq == seq && m.ty == RTM_NEWROUTE {
                got_oif = m.attr_u32(12, RTA_OIF).unwrap_or(0);
            }
        });
    }
    t.eq(b"getroute6 oif", i64::from(got_oif), i64::from(didx));

    let mut dr = Req::new(RTM_DELROUTE, 0, &rtmsg6(64, RT_TABLE_MAIN, 0, RTN_UNICAST));
    dr.attr(RTA_DST, &pfx).u32(RTA_OIF, didx);
    t.eq(b"del route6", i64::from(nl.ack(&mut dr)), 0);

    // RTM_NEWRULE / RTM_GETRULE / RTM_DELRULE (AF_INET6)
    let mut radd = Req::new(
        RTM_NEWRULE,
        NLM_F_CREATE | NLM_F_EXCL,
        &[AF_INET6, 0, 0, 0, 100, 0, 0, 1, 0, 0, 0, 0],
    );
    radd.u32(FRA_PRIORITY, 100)
        .u32(FRA_FWMARK, 7)
        .u32(FRA_TABLE, 100);
    t.eq(b"add rule6", i64::from(nl.ack(&mut radd)), 0);

    let mut saw_rule6 = false;
    let mut rdump = Req::new(RTM_GETRULE, 0, &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    nl.dump(&mut rdump, &mut |m| {
        if m.ty == RTM_NEWRULE
            && m.body.len() >= 12
            && m.body[0] == AF_INET6
            && m.attr_u32(12, FRA_PRIORITY) == Some(100)
        {
            saw_rule6 = true;
        }
    });
    t.ok(b"dump sees rule6", saw_rule6, 0);

    let mut rdel = Req::new(
        RTM_DELRULE,
        0,
        &[AF_INET6, 0, 0, 0, 100, 0, 0, 1, 0, 0, 0, 0],
    );
    rdel.u32(FRA_PRIORITY, 100)
        .u32(FRA_FWMARK, 7)
        .u32(FRA_TABLE, 100);
    t.eq(b"del rule6", i64::from(nl.ack(&mut rdel)), 0);

    // RTM_GETNETCONF (AF_INET6) dump
    let mut nconf = 0i64;
    let mut nc = Req::new(RTM_GETNETCONF, 0, &[AF_INET6, 0, 0, 0]);
    nl.dump(&mut nc, &mut |m| {
        if m.ty == RTM_NEWNETCONF && !m.body.is_empty() && m.body[0] == AF_INET6 {
            nconf += 1;
        }
    });
    t.ok(b"netconf6 dump >= 3", nconf >= 3, nconf);

    t.eq(b"del addr6", i64::from(del_addr6(&mut nl, didx, a1, 64)), 0);
    !t.failed()
}

fn test_veth_ndp_icmp6(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);

    // Two pipes for parent <-> child synchronization
    let mut p2c = [0i32; 2];
    let mut c2p = [0i32; 2];
    t.eq(b"pipe p2c", sys_pipe2(&mut p2c, 0), 0);
    t.eq(b"pipe c2p", sys_pipe2(&mut c2p, 0), 0);

    let a_addr: [u8; 16] = [0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let b_addr: [u8; 16] = [0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    let pid = sys_fork();
    if pid == 0 {
        close(p2c[1]);
        close(c2p[0]);
        if sys_unshare(CLONE_NEWNET) != 0 {
            sys_exit(10);
        }
        // Tell parent our new netns is ready
        let _ = sys_write(c2p[1] as u64, b"R");
        // Wait for parent to create v6b inside our netns
        let mut tok = [0u8; 1];
        if sys_read(p2c[0] as u64, &mut tok) != 1 {
            sys_exit(11);
        }
        let Some(mut cnl) = Nl::open() else {
            sys_exit(12);
        };
        let _ = set_link_up(&mut cnl, 1, true);
        let Some((bidx, _)) = find_link_by_name(&mut cnl, b"v6b") else {
            sys_exit(13);
        };
        if set_link_up(&mut cnl, bidx, true) != 0 {
            sys_exit(14);
        }
        let mut bmtu = Req::new(RTM_NEWLINK, 0, &ifinfo(bidx, 0, 0));
        bmtu.u32(IFLA_MTU, 1280);
        if cnl.ack(&mut bmtu) != 0 {
            sys_exit(14);
        }
        if add_addr6(&mut cnl, bidx, b_addr, 64) != 0 {
            sys_exit(15);
        }

        // Start UDP6 echo (for fragmented 2400B packet) + TCP6 echo server
        let us = udp6();
        let ts = tcp6();
        if us < 0 || ts < 0 {
            sys_exit(16);
        }
        if sys_bind(us, &sin6(b_addr, 5556, 0)) != 0
            || sys_bind(ts, &sin6(b_addr, 5557, 0)) != 0
            || sys_listen(ts, 4) != 0
        {
            sys_exit(17);
        }
        // Signal ready
        let _ = sys_write(c2p[1] as u64, b"G");

        // Serve 1 TCP6 connection + 1 large UDP6 echo (poll both up to 5s)
        let mut tcp_done = false;
        let mut udp_done = false;
        let mut big = [0u8; 3000];
        let mut pfds = [
            PollFd {
                fd: ts,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: us,
                events: POLLIN,
                revents: 0,
            },
        ];
        for _ in 0..50 {
            if tcp_done && udp_done {
                break;
            }
            let pr = sys_poll(&mut pfds, 100);
            if pr <= 0 {
                continue;
            }
            if !tcp_done && pfds[0].revents & POLLIN != 0 {
                let mut pa = SockAddrIn6::any();
                let mut palen = size_of::<SockAddrIn6>() as u32;
                let c = sys_accept_from(ts, &mut pa, &mut palen) as i32;
                if c >= 0 {
                    let mut b = [0u8; 16];
                    let n = sys_recv(c, &mut b, 0);
                    if n > 0 {
                        let _ = sys_send(c, &b[..n as usize], 0);
                    }
                    close(c);
                    tcp_done = true;
                }
            }
            if !udp_done && pfds[1].revents & POLLIN != 0 {
                let mut from = SockAddrIn6::any();
                let mut flen = size_of::<SockAddrIn6>() as u32;
                let n = sys_recvfrom(us, &mut big, 0, &mut from, &mut flen);
                if n > 0 {
                    let _ = sys_sendto(us, &big[..n as usize], 0, &from);
                    udp_done = true;
                }
            }
        }
        // Wait until parent signals exit
        let _ = sys_read(p2c[0] as u64, &mut tok);
        close(us);
        close(ts);
        sys_exit(if tcp_done && udp_done { 0 } else { 18 });
    }

    close(p2c[0]);
    close(c2p[1]);
    let mut tok = [0u8; 1];
    t.eq(b"child ns ready", sys_read(c2p[0] as u64, &mut tok), 1);

    // Build RTM_NEWLINK veth v6a <-> v6b (peer in child netns via IFLA_NET_NS_PID)
    let mut peer_buf = [0u8; 96];
    let mut ppos = 16; // struct ifinfomsg (16 zero bytes)
    push_attr(&mut peer_buf, &mut ppos, IFLA_IFNAME, b"v6b\0");
    push_attr(
        &mut peer_buf,
        &mut ppos,
        IFLA_NET_NS_PID,
        &(pid as u32).to_ne_bytes(),
    );

    let mut data_buf = [0u8; 128];
    let mut dpos = 0;
    push_attr(&mut data_buf, &mut dpos, VETH_INFO_PEER, &peer_buf[..ppos]);

    let mut li_buf = [0u8; 160];
    let mut lpos = 0;
    push_attr(&mut li_buf, &mut lpos, IFLA_INFO_KIND, b"veth\0");
    push_attr(
        &mut li_buf,
        &mut lpos,
        IFLA_INFO_DATA | NLA_F_NESTED,
        &data_buf[..dpos],
    );

    let mut req = Req::new(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &[0u8; 16]);
    req.attr(IFLA_IFNAME, b"v6a\0")
        .attr(IFLA_LINKINFO | NLA_F_NESTED, &li_buf[..lpos]);
    t.eq(b"create veth", i64::from(nl.ack(&mut req)), 0);

    let Some((aidx, _)) = find_link_by_name(&mut nl, b"v6a") else {
        t.ok(b"find v6a", false, 0);
        let _ = sys_write(p2c[1] as u64, b"X");
        return false;
    };
    t.eq(b"v6a up", i64::from(set_link_up(&mut nl, aidx, true)), 0);
    t.eq(
        b"v6a addr",
        i64::from(add_addr6(&mut nl, aidx, a_addr, 64)),
        0,
    );

    let _ = sys_write(p2c[1] as u64, b"S");
    t.eq(b"child srv ready", sys_read(c2p[0] as u64, &mut tok), 1);

    // Wait briefly for carrier up on v6a
    for _ in 0..30 {
        if let Some((_, fl)) = find_link_by_name(&mut nl, b"v6a")
            && fl & IFF_LOWER_UP != 0
        {
            break;
        }
        sleep_ms(10);
    }

    // 1. ICMPv6 Echo Request over SOCK_RAW IPPROTO_ICMPV6 (triggers real NDP!)
    let raw = sys_socket(SYS_AF_INET6, SOCK_RAW, IPPROTO_ICMPV6) as i32;
    t.ok(b"raw icmp6 fd", raw >= 0, i64::from(raw));
    // Set ICMP6_FILTER to pass only Echo Reply (type 129)
    let mut flt = [0xffff_ffffu32; 8];
    flt[129 >> 5] &= !(1u32 << (129 & 31));
    t.eq(
        b"set ICMP6_FILTER",
        sys_setsockopt(raw, ICMP6_FILTER, &flt),
        0,
    );

    let mut echo = [0u8; 16];
    echo[0] = 128; // Echo Request
    echo[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    echo[6..8].copy_from_slice(&1u16.to_be_bytes());
    echo[8..16].copy_from_slice(b"PINGV6!!");
    t.eq(
        b"send echo6",
        sys_sendto(raw, &echo, 0, &sin6(b_addr, 0, 0)),
        16,
    );

    let mut rbuf = [0u8; 64];
    let mut from = SockAddrIn6::any();
    let mut flen = size_of::<SockAddrIn6>() as u32;
    let mut pfd = [PollFd {
        fd: raw,
        events: POLLIN,
        revents: 0,
    }];
    let pr = sys_poll(&mut pfd, 2000);
    t.ok(b"echo6 reply ready", pr > 0, pr);
    if pr > 0 {
        let rn = sys_recvfrom(raw, &mut rbuf, 0, &mut from, &mut flen);
        t.eq(b"echo6 reply len", rn, 16);
        t.eq(b"echo6 type=129", i64::from(rbuf[0]), 129);
        t.ok(b"echo6 payload", &rbuf[8..16] == b"PINGV6!!", 0);
        t.ok(b"echo6 from b_addr", from.sin6_addr == b_addr, 0);
    }

    // Verify ICMP6_FILTER blocks type 129 when bit 129 is set
    let block_all = [0xffff_ffffu32; 8];
    t.eq(
        b"block all ICMP6",
        sys_setsockopt(raw, ICMP6_FILTER, &block_all),
        0,
    );
    echo[6..8].copy_from_slice(&2u16.to_be_bytes());
    let _ = sys_sendto(raw, &echo, 0, &sin6(b_addr, 0, 0));
    pfd[0].revents = 0;
    let pr2 = sys_poll(&mut pfd, 80);
    t.eq(b"filtered echo6 blocked", pr2, 0);
    close(raw);

    // 2. Verify NDP resolved neighbour entry in RTM_GETNEIGH (AF_INET6)
    let mut saw_ndp = false;
    let mut gn = Req::new(
        RTM_GETNEIGH,
        0,
        &[AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    nl.dump(&mut gn, &mut |m| {
        if m.ty == RTM_NEWNEIGH
            && m.body.len() >= 12
            && m.body[0] == AF_INET6
            && m.attr(12, NDA_DST) == Some(&b_addr)
            && m.attr(12, NDA_LLADDR).is_some_and(|l| l.len() == 6)
        {
            saw_ndp = true;
        }
    });
    t.ok(b"NDP entry in RTM_GETNEIGH", saw_ndp, 0);

    // 3. Cross-netns TCP6 over veth
    let tc = tcp6();
    t.eq(
        b"veth tcp6 connect",
        sys_connect(tc, &sin6(b_addr, 5557, 0)),
        0,
    );
    t.eq(b"veth tcp6 send", sys_send(tc, b"veth_tcp6!", 0), 10);
    let mut tb = [0u8; 16];
    t.eq(b"veth tcp6 recv", sys_recv(tc, &mut tb, 0), 10);
    t.ok(b"veth tcp6 echo", &tb[..10] == b"veth_tcp6!", 0);
    close(tc);

    // 4. IPv6 fragmentation + reassembly across veth: lower v6a MTU to 1280, send 2400B UDP6
    let mut mtu_req = Req::new(RTM_NEWLINK, 0, &ifinfo(aidx, 0, 0));
    mtu_req.u32(IFLA_MTU, 1280);
    t.eq(b"set v6a mtu 1280", i64::from(nl.ack(&mut mtu_req)), 0);

    let uc = udp6();
    let mut big_tx = [0u8; 2400];
    for (i, b) in big_tx.iter_mut().enumerate() {
        *b = ((i * 17 + 3) & 0xff) as u8;
    }
    t.eq(
        b"send 2400B frag6",
        sys_sendto(uc, &big_tx, 0, &sin6(b_addr, 5556, 0)),
        2400,
    );
    let mut big_rx = [0u8; 2500];
    let mut upfd = [PollFd {
        fd: uc,
        events: POLLIN,
        revents: 0,
    }];
    let upr = sys_poll(&mut upfd, 2000);
    t.ok(b"frag6 echo ready", upr > 0, upr);
    if upr > 0 {
        let rn = sys_recv(uc, &mut big_rx, 0);
        t.eq(b"frag6 echo len", rn, 2400);
        t.ok(b"frag6 echo data", big_rx[..2400] == big_tx, 0);
    }
    close(uc);

    let _ = sys_write(p2c[1] as u64, b"Q");
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"veth child ok", i64::from(st), 0);
    close(p2c[1]);
    close(c2p[0]);
    !t.failed()
}

fn test_proc_diag(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    let Some(mut nl) = Nl::open() else {
        return false;
    };
    t.eq(b"lo up", i64::from(set_link_up(&mut nl, 1, true)), 0);

    let srv = tcp6();
    t.eq(b"bind tcp6", sys_bind(srv, &sin6(LO6, 0, 0)), 0);
    t.eq(b"listen tcp6", sys_listen(srv, 4), 0);
    let (sa, _) = sockname6(srv);
    let port = u16::from_be(sa.sin6_port);

    let mut buf = [0u8; 4096];
    for (label, path, needle) in [
        (b"if_inet6" as &[u8], c"/proc/net/if_inet6", b"lo" as &[u8]),
        (b"ipv6_route", c"/proc/net/ipv6_route", b"lo"),
        (b"tcp6", c"/proc/net/tcp6", b"local_address"),
        (b"udp6", c"/proc/net/udp6", b"local_address"),
        (b"raw6", c"/proc/net/raw6", b"local_address"),
        (b"snmp6", c"/proc/net/snmp6", b"Ip6InReceives"),
        (b"sockstat6", c"/proc/net/sockstat6", b"TCP6:"),
    ] {
        let n = read_proc(path, &mut buf);
        t.ok(label, n > 0 && contains(&buf[..n], needle), n as i64);
    }

    for (label, path) in [
        (b"sys bindv6only" as &[u8], c"/proc/sys/net/ipv6/bindv6only"),
        (
            b"sys conf/all/fwd",
            c"/proc/sys/net/ipv6/conf/all/forwarding",
        ),
        (b"sys conf/lo/fwd", c"/proc/sys/net/ipv6/conf/lo/forwarding"),
    ] {
        let n = read_proc(path, &mut buf);
        t.ok(label, n > 0, n as i64);
    }

    // NETLINK_SOCK_DIAG AF_INET6 TCP dump sees our listening socket
    let dfd = sys_socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG) as i32;
    t.ok(b"sock_diag fd", dfd >= 0, i64::from(dfd));
    if dfd >= 0 {
        // struct inet_diag_req_v2 (56 bytes)
        let mut req_body = [0u8; 56];
        req_body[0] = AF_INET6;
        req_body[1] = IPPROTO_TCP as u8;
        req_body[4..8].copy_from_slice(&0xffff_ffffu32.to_ne_bytes());
        let mut msg = [0u8; 16 + 56];
        let mlen = msg.len() as u32;
        msg[0..4].copy_from_slice(&mlen.to_ne_bytes());
        msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        msg[16..].copy_from_slice(&req_body);
        let sn = sys_send(dfd, &msg, 0);
        t.eq(b"diag send", sn, msg.len() as i64);

        let mut saw_port = false;
        let mut done = false;
        let mut rbuf = rxbuf();
        while !done {
            let rn = sys_recv(dfd, &mut *rbuf, 0);
            if rn <= 0 {
                break;
            }
            each_msg(&rbuf[..rn as usize], &mut |m| {
                if m.ty == NLMSG_DONE || m.ty == NLMSG_ERROR {
                    done = true;
                } else if m.ty == SOCK_DIAG_BY_FAMILY && m.body.len() >= 52 {
                    // inet_diag_msg: family(0), state(1), timer(2), retrans(3),
                    // id.sport(4..6 BE), id.dport(6..8), id.src(8..24)
                    let fam = m.body[0];
                    let sp = u16::from_be_bytes([m.body[4], m.body[5]]);
                    if fam == AF_INET6 && sp == port && m.body[8..24] == LO6 {
                        saw_port = true;
                    }
                }
            });
        }
        t.ok(b"sock_diag6 sees tcp6 listener", saw_port, i64::from(port));
        close(dfd);
    }

    close(srv);
    !t.failed()
}
