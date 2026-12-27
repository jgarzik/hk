//! ICMP errors delivered to UDP sockets (hk and Linux): port
//! unreachable over lo (connected ECONNREFUSED, unconnected ignored,
//! IP_RECVERR + MSG_ERRQUEUE with sock_extended_err), host unreachable
//! after neighbour resolution fails on eth0, local EMSGSIZE errors, a
//! learned path MTU forgotten after net.ipv4.route.flush.

use core::ffi::CStr;
use hk_syscall::POLLERR;

use crate::harness::T;
use crate::helpers::skip;
use crate::net::nl::net_setup_eth0;
use crate::net::sk::*;

pub const EHOSTUNREACH: i64 = -113;
pub const SO_EE_ORIGIN_LOCAL: u8 = 1;
pub const SO_EE_ORIGIN_ICMP: u8 = 2;

pub fn run_tests() {
    crate::helpers::println(b"=== ICMP Error Tests ===");
    test_refused_connected();
    test_refused_unconnected();
    test_recverr();
    match net_setup_eth0() {
        Ok(_) => {
            test_hostunreach();
            test_local_emsgsize();
            test_pmtu_flush();
        }
        Err(e) => skip(b"ICMP_ETH0", e.as_bytes()),
    }
}

/// A closed lo port (bound then closed)
pub fn closed_port() -> u16 {
    let (fd, p) = udp_lo();
    close(fd);
    p
}

/// sock_extended_err + offender from an IP_RECVERR control message
pub struct Ee {
    pub errno: u32,
    pub origin: u8,
    pub ty: u8,
    pub code: u8,
    pub info: u32,
    pub offender: [u8; 4],
    pub off_family: u16,
}

pub fn ee_of(ctl: &[u8], cl: usize) -> Option<Ee> {
    let d = cmsg_find(ctl, cl, SOL_IP, IP_RECVERR.name())?;
    if d.len() < 32 {
        return None;
    }
    Some(Ee {
        errno: u32::from_ne_bytes([d[0], d[1], d[2], d[3]]),
        origin: d[4],
        ty: d[5],
        code: d[6],
        info: u32::from_ne_bytes([d[8], d[9], d[10], d[11]]),
        off_family: u16::from_ne_bytes([d[16], d[17]]),
        offender: [d[20], d[21], d[22], d[23]],
    })
}

/// recvmsg(MSG_ERRQUEUE): (return, msg_flags, ee, name addr, name port)
pub fn recv_err(fd: i32, buf: &mut [u8]) -> (i64, i32, Option<Ee>, [u8; 4], u16) {
    use hk_syscall::{IoOut, MsgIn, sys_recvmsg};
    let mut ctl = [0u8; 256];
    let mut name = sin(ANY, 0);
    let iov = [IoOut::new(buf)];
    let mut m = MsgIn::new(&iov).name(&mut name).control(&mut ctl);
    let r = sys_recvmsg(fd, &mut m, MSG_ERRQUEUE);
    let (flags, clen) = (m.flags(), m.control_len());
    let ee = if r >= 0 { ee_of(&ctl, clen) } else { None };
    (
        r,
        flags,
        ee,
        name.sin_addr.to_ne_bytes(),
        u16::from_be(name.sin_port),
    )
}

/// Connected UDP to a closed port: the port unreachable makes the next
/// send or receive fail with ECONNREFUSED (once); SO_ERROR reports it
fn test_refused_connected() {
    let mut t = T::new(b"ICMP_REFUSED_CONNECTED");
    // Bind the sender before reserving a closed port so random ephemeral
    // port selection on Linux cannot assign the sender the closed port itself.
    let (c, _) = udp_lo();
    let p = closed_port();
    t.eq(b"connect", connect(c, LO, p), 0);
    t.eq(b"send 1", send(c, b"a", 0), 1);
    t.eq(b"send 2", send(c, b"b", 0), ECONNREFUSED);
    t.eq(b"send 3", send(c, b"c", 0), 1);
    let mut buf = [0u8; 8];
    t.eq(b"recv", recv(c, &mut buf, MSG_DONTWAIT), ECONNREFUSED);
    t.eq(b"recv again", recv(c, &mut buf, MSG_DONTWAIT), EAGAIN);
    send(c, b"d", 0);
    t.eq(b"SO_ERROR", i64::from(getint(c, SO_ERROR).1), 111);
    t.eq(b"SO_ERROR clear", i64::from(getint(c, SO_ERROR).1), 0);
    // Without IP_RECVERR nothing is queued
    t.eq(b"errqueue", recv(c, &mut buf, MSG_ERRQUEUE), EAGAIN);
    close(c);
    t.done();
}

/// Unconnected UDP ignores port unreachable without IP_RECVERR
fn test_refused_unconnected() {
    let mut t = T::new(b"ICMP_REFUSED_UNCONNECTED");
    let (fd, _) = udp_lo();
    let p = closed_port();
    t.eq(b"send 1", send_to(fd, b"a", LO, p, 0), 1);
    t.eq(b"send 2", send_to(fd, b"b", LO, p, 0), 1);
    t.eq(b"SO_ERROR", i64::from(getint(fd, SO_ERROR).1), 0);
    close(fd);
    t.done();
}

/// IP_RECVERR: the error is queued with the original payload and
/// destination; POLLERR until it is read; reading it clears SO_ERROR
fn test_recverr() {
    let mut t = T::new(b"ICMP_RECVERR");
    // Bind `fd` before allocating the closed port so `udp_lo()` cannot draw
    // `p` itself (a self-send yields POLLIN instead of an ICMP Port Unreachable).
    let (fd, _) = udp_lo();
    let p = closed_port();
    t.eq(b"IP_RECVERR", setint(fd, IP_RECVERR, 1), 0);
    t.eq(b"sendto", send_to(fd, b"hello", LO, p, 0), 5);
    let (_, rev) = poll1(fd, 0, 1000);
    t.ok(b"POLLERR", rev & POLLERR != 0, i64::from(rev));
    let mut buf = [0u8; 64];
    let (n, fl, ee, ip, port) = recv_err(fd, &mut buf);
    t.ok(b"payload", n == 5 && &buf[..5] == b"hello", n);
    t.ok(b"MSG_ERRQUEUE", fl & MSG_ERRQUEUE != 0, i64::from(fl));
    t.ok(b"name", ip == LO && port == p, i64::from(port));
    match ee {
        Some(e) => {
            t.eq(b"errno", i64::from(e.errno), 111);
            t.eq(b"origin", i64::from(e.origin), i64::from(SO_EE_ORIGIN_ICMP));
            t.ok(b"type/code", e.ty == 3 && e.code == 3, i64::from(e.ty));
            t.ok(
                b"offender",
                e.off_family == 2 && e.offender == LO,
                i64::from(e.off_family),
            );
        }
        None => {
            t.ok(b"IP_RECVERR cmsg", false, 0);
        }
    }
    t.eq(b"empty", recv(fd, &mut buf, MSG_ERRQUEUE), EAGAIN);
    t.eq(b"SO_ERROR cleared", i64::from(getint(fd, SO_ERROR).1), 0);
    let (_, rev) = poll1(fd, 0, 0);
    t.ok(b"no POLLERR", rev & POLLERR == 0, i64::from(rev));
    // Truncated payload
    send_to(fd, b"hello", LO, p, 0);
    let (n, fl, _, _, _) = recv_err(fd, &mut buf[..2]);
    t.ok(b"trunc", n == 2 && fl & MSG_TRUNC != 0, n);
    close(fd);
    t.done();
}

/// Neighbour resolution fails for an unused on-link address: after
/// ~3 s the socket gets EHOSTUNREACH (ICMP host unreachable from our
/// own address, queued with IP_RECVERR)
fn test_hostunreach() {
    let mut t = T::new(b"ICMP_HOSTUNREACH");
    let fd = udp();
    setint(fd, IP_RECVERR, 1);
    // Dedicated unused on-link IP (distinct from NEIGH_USE's 10.0.2.78 so a
    // deferred RTM_DELNEIGH GC entry cannot short-circuit ARP resolution).
    t.eq(b"connect", connect(fd, [10, 0, 2, 80], 9), 0);
    let start = now_ms();
    t.eq(b"send", send(fd, b"x", 0), 1);
    let tv: [i64; 2] = [8, 0];
    hk_syscall::sys_setsockopt(fd, SO_RCVTIMEO, &tv);
    let mut buf = [0u8; 16];
    let r = recv(fd, &mut buf, 0);
    let el = (now_ms() - start) as i64;
    t.eq(b"recv", r, EHOSTUNREACH);
    t.ok(b"after ~3 s", (2500..7000).contains(&el), el);
    let (n, _, ee, ip, port) = recv_err(fd, &mut buf);
    t.ok(b"queued", n == 1 && ip == [10, 0, 2, 80] && port == 9, n);
    if let Some(e) = ee {
        t.ok(
            b"ee",
            e.errno == 113 && e.ty == 3 && e.code == 1,
            i64::from(e.errno),
        );
        t.ok(
            b"offender",
            e.offender == [10, 0, 2, 15],
            i64::from(e.offender[3]),
        );
    } else {
        t.ok(b"ee", false, 0);
    }
    close(fd);
    t.done();
}

/// IP_PMTUDISC_DO beyond the MTU: EMSGSIZE, queued as a local error
/// with the MTU in ee_info
fn test_local_emsgsize() {
    let mut t = T::new(b"ICMP_LOCAL_EMSGSIZE");
    let fd = udp();
    setint(fd, IP_RECVERR, 1);
    setint(fd, IP_MTU_DISCOVER, 2);
    let data = [0u8; 2000];
    t.eq(b"send", send_to(fd, &data, [10, 0, 2, 2], 9, 0), EMSGSIZE);
    let mut buf = [0u8; 16];
    let (n, fl, ee, ip, _) = recv_err(fd, &mut buf);
    t.ok(
        b"queued",
        n == 0 && fl & MSG_ERRQUEUE != 0 && ip == [10, 0, 2, 2],
        n,
    );
    if let Some(e) = ee {
        t.ok(
            b"ee",
            e.errno == 90 && e.origin == SO_EE_ORIGIN_LOCAL && e.info == 1500,
            i64::from(e.info),
        );
    } else {
        t.ok(b"ee", false, 0);
    }
    close(fd);
    t.done();
}

/// A frag-needed error (next-hop MTU `mtu`) quoting a UDP datagram
/// `src:sport -> dst:dport`, checksummed; returns its length
fn frag_needed(
    out: &mut [u8],
    mtu: u16,
    src: [u8; 4],
    sport: u16,
    dst: [u8; 4],
    dport: u16,
) -> usize {
    out[..36].fill(0);
    out[0] = 3;
    out[1] = 4;
    out[6..8].copy_from_slice(&mtu.to_be_bytes());
    // The quoted IP header: 1400 bytes, DF, UDP
    out[8..20].copy_from_slice(&[0x45, 0, 0x05, 0x78, 0, 1, 0x40, 0, 64, 17, 0, 0]);
    out[20..24].copy_from_slice(&src);
    out[24..28].copy_from_slice(&dst);
    out[28..30].copy_from_slice(&sport.to_be_bytes());
    out[30..32].copy_from_slice(&dport.to_be_bytes());
    out[32..34].copy_from_slice(&1380u16.to_be_bytes());
    let c = crate::net::ipv4::raw::csum(&out[..36]);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    36
}

/// ICMP_PMTU_FLUSH: a frag-needed error for a connected UDP socket's
/// datagram (sent to ourselves over lo) lowers its IP_MTU through a
/// path MTU exception on the default route; after a write to
/// net.ipv4.route.flush (Linux fnhe_genid_bump), and a send that
/// routes again, IP_MTU is the device's again
fn test_pmtu_flush() {
    const DST: [u8; 4] = [203, 0, 113, 77];
    const ME: [u8; 4] = [10, 0, 2, 15];
    let mut t = T::new(b"ICMP_PMTU_FLUSH");
    let u = udp();
    t.eq(b"bind", bind(u, ME, 0), 0);
    t.eq(b"connect", connect(u, DST, 9), 0);
    t.eq(b"mtu before", i64::from(getint(u, IP_MTU).1), 1500);
    let r = sys_socket(AF_INET, hk_syscall::SOCK_RAW, IPPROTO_ICMP) as i32;
    let mut pkt = [0u8; 64];
    let n = frag_needed(&mut pkt, 1280, ME, port(u), DST, 9);
    t.eq(b"inject", send_to(r, &pkt[..n], ME, 0, 0), n as i64);
    let mut mtu = 0;
    for _ in 0..50 {
        mtu = getint(u, IP_MTU).1;
        if mtu != 1500 {
            break;
        }
        crate::helpers::sleep_ms(20);
    }
    t.eq(b"mtu learned", i64::from(mtu), 1280);
    // The error the frag-needed left (EMSGSIZE on Linux) is cleared
    getint(u, SO_ERROR);
    t.eq(
        b"flush",
        write_file(c"/proc/sys/net/ipv4/route/flush", b"1\n"),
        2,
    );
    t.eq(b"send", send(u, b"x", 0), 1);
    t.eq(b"mtu after flush", i64::from(getint(u, IP_MTU).1), 1500);
    close(r);
    close(u);
    t.done();
}

// ============================================================================
// Ping sockets (SOCK_DGRAM, IPPROTO_ICMP)
// ============================================================================

use crate::proc::sysctl::write_file;
use hk_syscall::{
    AF_INET, IP_MTU, IP_MTU_DISCOVER, IP_RECVERR, SO_ERROR, SO_RCVTIMEO, SO_REUSEADDR, SOCK_DGRAM,
    SOL_IP, sys_exit, sys_fork, sys_setresgid, sys_socket, sys_wait4,
};

const PING_RANGE: &CStr = c"/proc/sys/net/ipv4/ping_group_range";
const IPPROTO_ICMP: i32 = 1;

pub fn ping_socket() -> i32 {
    sys_socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) as i32
}

/// An echo request: type 8, code 0, `id`, `seq`, payload
pub fn echo(id: u16, seq: u16, payload: &[u8], out: &mut [u8]) -> usize {
    out[..8].copy_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0]);
    out[4..6].copy_from_slice(&id.to_be_bytes());
    out[6..8].copy_from_slice(&seq.to_be_bytes());
    out[8..8 + payload.len()].copy_from_slice(payload);
    8 + payload.len()
}

/// Wait up to `ms` for a datagram; (len, source)
pub fn recv_wait(fd: i32, buf: &mut [u8], ms: i32) -> (i64, [u8; 4]) {
    let (r, _) = poll1(fd, 1, ms);
    if r != 1 {
        return (EAGAIN, [0; 4]);
    }
    let (n, ip, _) = recv_from(fd, buf, MSG_DONTWAIT);
    (n, ip)
}

pub fn run_ping_tests() {
    crate::helpers::println(b"=== Ping Socket Tests ===");
    test_ping_group();
    if write_file(PING_RANGE, b"0 2147483647") < 0 {
        skip(b"PING", b"cannot set ping_group_range");
        return;
    }
    test_ping_lo();
    test_ping_peek();
    test_ping_rebind();
    test_ping_netns_exit();
    test_ping_errors();
    test_ping_proc();
    match net_setup_eth0() {
        Ok(_) => {
            test_ping_eth0();
            test_ping_unreach();
        }
        Err(e) => skip(b"PING_ETH0", e.as_bytes()),
    }
    write_file(PING_RANGE, b"1 0");
}

/// ping_group_range gates creation by effective group, root included
fn test_ping_group() {
    let mut t = T::new(b"PING_GROUP");
    t.eq(b"default EACCES", i64::from(ping_socket()), EACCES);
    t.eq(b"set 0 0", write_file(PING_RANGE, b"0 0"), 3);
    let fd = ping_socket();
    t.ok(b"root gid 0", fd >= 0, i64::from(fd));
    close(fd);
    fn child(range: &[u8]) -> i32 {
        write_file(PING_RANGE, range);
        let pid = sys_fork();
        if pid == 0 {
            if sys_setresgid(100, 100, 100) != 0 {
                sys_exit(90);
            }
            let fd = ping_socket();
            sys_exit(if fd >= 0 { 0 } else { (-fd) as u64 });
        }
        let mut st = 0;
        sys_wait4(pid, Some(&mut st), 0, None);
        (st >> 8) & 0xff
    }
    t.eq(b"gid 100 outside", i64::from(child(b"0 0")), 13);
    t.eq(b"gid 100 inside", i64::from(child(b"100 100")), 0);
    write_file(PING_RANGE, b"1 0");
    t.done();
}

/// Echo to 127.0.0.1: the kernel sets the identifier to the bound
/// "port" and the reply comes back with it
/// /proc/net/icmp (Linux ping_v4_seq_show): lines padded to 127
/// columns, a bound socket with its identifier as its local port
fn test_ping_proc() {
    let mut t = T::new(b"PING_PROC");
    let fd = ping_socket();
    t.eq(b"bind", bind(fd, LO, 0x4321), 0);
    let mut buf = [0u8; 4096];
    let n = crate::proc::sysctl::read_file(c"/proc/net/icmp", &mut buf);
    t.ok(b"read", n >= 256, n);
    let text = &buf[..n.max(0) as usize];
    t.ok(
        b"header",
        text.starts_with(b"  sl  local_address rem_address   st tx_queue rx_queue")
            && text.len() >= 128
            && text[127] == b'\n',
        0,
    );
    let found = text.chunks(128).any(|l| {
        l.len() == 128
            && l[127] == b'\n'
            && l.windows(30)
                .any(|w| w == b": 0100007F:4321 00000000:0000 ")
    });
    t.ok(b"line", found, 0);
    close(fd);
    t.done();
}

fn test_ping_lo() {
    let mut t = T::new(b"PING_LO");
    let fd = ping_socket();
    let mut req = [0u8; 64];
    let n = echo(0x1234, 7, b"hkping", &mut req);
    t.eq(b"sendto", send_to(fd, &req[..n], LO, 0, 0), n as i64);
    let ident = port(fd);
    t.ok(b"autobound", ident != 0, 0);
    let mut buf = [0u8; 64];
    let (r, ip) = recv_wait(fd, &mut buf, 2000);
    t.eq(b"reply len", r, n as i64);
    t.ok(
        b"reply",
        buf[0] == 0 && buf[1] == 0 && ip == LO,
        i64::from(buf[0]),
    );
    t.eq(
        b"id",
        i64::from(u16::from_be_bytes([buf[4], buf[5]])),
        i64::from(ident),
    );
    t.eq(b"seq", i64::from(u16::from_be_bytes([buf[6], buf[7]])), 7);
    t.ok(b"payload", &buf[8..14] == b"hkping", 0);
    // connect + send
    t.eq(b"connect", connect(fd, LO, 0), 0);
    t.eq(b"send", send(fd, &req[..n], 0), n as i64);
    t.eq(b"reply 2", recv_wait(fd, &mut buf, 2000).0, n as i64);
    close(fd);
    t.done();
}

/// MSG_PEEK leaves the reply queued; a short buffer truncates
/// (MSG_TRUNC in msg_flags); unlike UDP and raw, the MSG_TRUNC flag
/// still returns only what was copied (Linux ping_recvmsg)
fn test_ping_peek() {
    let mut t = T::new(b"PING_PEEK");
    let fd = ping_socket();
    let mut req = [0u8; 64];
    let n = echo(0x4321, 3, b"peekping", &mut req);
    t.eq(b"sendto", send_to(fd, &req[..n], LO, 0, 0), n as i64);
    t.eq(b"readable", poll1(fd, 1, 2000).0, 1);
    let mut small = [0u8; 4];
    let mut ctl = [0u8; 0];
    let (r, fl, _) = recv_msg(fd, &mut small, &mut ctl, MSG_PEEK);
    t.ok(
        b"peek short",
        r == 4 && fl & MSG_TRUNC != 0 && small[0] == 0,
        r,
    );
    t.eq(
        b"peek trunc copied",
        recv(fd, &mut small, MSG_PEEK | MSG_TRUNC),
        4,
    );
    let mut buf = [0u8; 64];
    let r = recv(fd, &mut buf, MSG_DONTWAIT);
    t.ok(b"read", r == n as i64 && &buf[8..16] == b"peekping", r);
    t.eq(b"consumed", recv(fd, &mut buf, MSG_DONTWAIT), EAGAIN);
    close(fd);
    t.done();
}

/// A network namespace whose last user is a bound ping socket: the
/// child leaves with it open, so the namespace goes when the socket's
/// table reference is released a grace period after its close (Linux
/// SOCK_RCU_FREE, then put_net queueing cleanup_net)
fn test_ping_netns_exit() {
    let mut t = T::new(b"PING_NETNS_EXIT");
    for round in 0..8 {
        let pid = sys_fork();
        if pid == 0 {
            if hk_syscall::sys_unshare(hk_syscall::CLONE_NEWNET) != 0 {
                sys_exit(2);
            }
            if write_file(PING_RANGE, b"0 2147483647") < 0 {
                sys_exit(3);
            }
            let fd = ping_socket();
            if fd < 0 || bind(fd, [0; 4], 0) != 0 {
                sys_exit(4);
            }
            sys_exit(0);
        }
        let mut status = 0;
        sys_wait4(pid, Some(&mut status), 0, None);
        if !t.ok(b"child", status == 0, i64::from(status) << 8 | round) {
            break;
        }
    }
    let fd = ping_socket();
    t.ok(b"socket after", fd >= 0, i64::from(fd));
    close(fd);
    t.done();
}

/// A disconnect unhashes an autobound socket (identifier 0); the next
/// send binds it again and its reply comes back
fn test_ping_rebind() {
    let mut t = T::new(b"PING_REBIND");
    let fd = ping_socket();
    let mut req = [0u8; 64];
    let n = echo(0, 1, b"again", &mut req);
    let mut buf = [0u8; 64];
    t.eq(b"send", send_to(fd, &req[..n], LO, 0, 0), n as i64);
    t.eq(b"reply", recv_wait(fd, &mut buf, 2000).0, n as i64);
    t.eq(b"connect", connect(fd, LO, 0), 0);
    t.eq(
        b"device",
        crate::net::socket::disconnect::bind_lo_dev(fd),
        0,
    );
    t.eq(
        b"disconnect",
        crate::net::socket::disconnect::disconnect(fd),
        0,
    );
    t.eq(b"no device", crate::net::socket::disconnect::dev_len(fd), 0);
    t.eq(b"unhashed", i64::from(port(fd)), 0);
    for round in 0..3 {
        t.eq(b"send again", send_to(fd, &req[..n], LO, 0, 0), n as i64);
        let (r, _) = recv_wait(fd, &mut buf, 2000);
        t.ok(
            b"reply again",
            r == n as i64 && &buf[8..13] == b"again",
            round,
        );
        t.ok(b"rebound", port(fd) != 0, 0);
        crate::net::socket::disconnect::disconnect(fd);
    }
    close(fd);
    t.done();
}

/// Argument errors and identifier binding
fn test_ping_errors() {
    let mut t = T::new(b"PING_ERRORS");
    let fd = ping_socket();
    let mut req = [0u8; 16];
    let n = echo(1, 1, b"", &mut req);
    t.eq(b"no dest", send(fd, &req[..n], 0), EDESTADDRREQ);
    t.eq(b"short", send_to(fd, &req[..4], LO, 0, 0), EINVAL);
    req[0] = 13;
    t.eq(b"not echo", send_to(fd, &req[..n], LO, 0, 0), EINVAL);
    close(fd);
    let a = ping_socket();
    t.eq(b"bind", bind(a, LO, 4444), 0);
    t.eq(b"ident", i64::from(port(a)), 4444);
    let b = ping_socket();
    // Ping sockets start with SO_REUSEADDR (INET_PROTOSW_REUSE)
    t.eq(b"reuse default", i64::from(getint(b, SO_REUSEADDR).1), 1);
    setint(b, SO_REUSEADDR, 0);
    t.eq(b"busy", bind(b, ANY, 4444), EADDRINUSE);
    let c = ping_socket();
    t.eq(b"shared", bind(c, ANY, 4444), 0);
    close(c);
    t.eq(b"rebind", bind(a, LO, 4445), EINVAL);
    t.eq(b"nonlocal", bind(b, [10, 9, 8, 7], 0), EADDRNOTAVAIL);
    close(a);
    close(b);
    t.done();
}

/// Echo to our eth0 address, and to the slirp gateway (slirp answers
/// only if the host lets it ping: a timeout is a skip, not a failure)
fn test_ping_eth0() {
    let mut t = T::new(b"PING_ETH0");
    let fd = ping_socket();
    let mut req = [0u8; 64];
    let n = echo(0, 1, b"own", &mut req);
    t.eq(
        b"own send",
        send_to(fd, &req[..n], [10, 0, 2, 15], 0, 0),
        n as i64,
    );
    let mut buf = [0u8; 64];
    let (r, ip) = recv_wait(fd, &mut buf, 2000);
    t.ok(
        b"own reply",
        r == n as i64 && buf[0] == 0 && ip == [10, 0, 2, 15],
        r,
    );
    t.done();
    let n = echo(0, 2, b"gw", &mut req);
    send_to(fd, &req[..n], [10, 0, 2, 2], 0, 0);
    let (r, ip) = recv_wait(fd, &mut buf, 3000);
    if r == EAGAIN {
        skip(
            b"PING_GATEWAY",
            b"slirp did not answer ICMP echo (host ping not permitted)",
        );
    } else {
        let mut t = T::new(b"PING_GATEWAY");
        t.ok(
            b"reply",
            r == n as i64 && buf[0] == 0 && ip == [10, 0, 2, 2],
            r,
        );
        t.done();
    }
    close(fd);
}

/// An echo to an unused on-link address: host unreachable is queued for
/// the ping socket with IP_RECVERR (data: the echo request)
fn test_ping_unreach() {
    let mut t = T::new(b"PING_UNREACH");
    let fd = ping_socket();
    setint(fd, IP_RECVERR, 1);
    let mut req = [0u8; 64];
    let n = echo(0, 3, b"lost", &mut req);
    t.eq(
        b"send",
        send_to(fd, &req[..n], [10, 0, 2, 79], 0, 0),
        n as i64,
    );
    let (r, rev) = poll1(fd, 0, 7000);
    t.ok(b"POLLERR", r == 1 && rev & POLLERR != 0, i64::from(rev));
    let mut buf = [0u8; 64];
    let (m, _, ee, ip, _) = recv_err(fd, &mut buf);
    t.ok(
        b"queued",
        m == n as i64 && buf[0] == 8 && ip == [10, 0, 2, 79],
        m,
    );
    t.ok(b"ee", ee.is_some_and(|e| e.errno == 113 && e.code == 1), 0);
    close(fd);
    t.done();
}
