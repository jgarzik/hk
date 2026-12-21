//! TCP connection management (hk and Linux): listen backlog, half-close,
//! resets (close with unread data, SO_LINGER 0), the TIME_WAIT bind rule,
//! refused and unanswered connects on eth0.

use core::ffi::CStr;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_syscall::Map;
use hk_syscall::Space;
use hk_syscall::{
    AF_INET, SHUT_WR, SO_ERROR, SO_LINGER, SO_RCVBUF, SO_REUSEADDR, SO_SNDTIMEO, SOCK_NONBLOCK,
    SOCK_STREAM, TCP_INFO, sys_exit, sys_fork, sys_getsockopt, sys_listen, sys_setsockopt,
    sys_shutdown, sys_socket,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::sk::*;
use crate::net::tcp::xfer::{accept, listener, set_timeo, wait_child};
use crate::proc::sysctl::{read_file, write_file};

const ECONNRESET: i64 = -104;
const ETIMEDOUT: i64 = -110;
const EHOSTUNREACH: i64 = -113;
const POLLIN: i16 = 1;
const POLLOUT: i16 = 4;
const POLLRDHUP: i16 = 0x2000;
const SYN_RETRIES: &CStr = c"/proc/sys/net/ipv4/tcp_syn_retries";
const PORTS: &CStr = c"/proc/sys/net/ipv4/ip_local_port_range";

pub fn run_tests() {
    crate::helpers::println(b"=== TCP Connection Tests ===");
    test_backlog();
    test_half_close();
    test_connect_race();
    test_connect_states();
    test_recv_after_fin();
    test_rst_unread();
    test_rst_unread_last_ack();
    test_linger0();
    test_time_wait_bind();
    test_listen_race();
    test_time_wait_reuse();
    test_ephemeral_owners();
    test_eth0_refused();
    test_connect_timeout();
    test_lo_route();
    test_connect_unspec();
    test_tcp_oob();
}

/// Connecting to 0.0.0.0:port rewrites the peer address to 127.0.0.1
/// (Linux tcp_v4_connect: daddr = fl4->daddr) so both RST (ECONNREFUSED)
/// and SYN-ACK (ESTABLISHED) match ehash immediately.
fn test_connect_unspec() {
    let mut t = T::new(b"TCP_CONNECT_UNSPEC");
    // Unbound port -> immediate ECONNREFUSED, never hangs
    let c = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    set_timeo(c, 2_000);
    t.eq(b"refused", connect(c, [0, 0, 0, 0], 143), ECONNREFUSED);
    close(c);

    // Listening on 127.0.0.1 -> connect(0.0.0.0:p) connects and reports 127.0.0.1
    let (l, p) = listener(4);
    let c2 = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    set_timeo(c2, 2_000);
    t.eq(b"connect 0.0.0.0", connect(c2, [0, 0, 0, 0], p), 0);
    let s = accept(l);
    t.ok(b"accept", s >= 0, i64::from(s));
    let mut sa = [0u8; 16];
    let mut len = 16u32;
    t.eq(
        b"getpeername",
        hk_syscall::sys_getpeername(c2, &mut sa, &mut len),
        0,
    );
    t.ok(b"peer is 127.0.0.1", sa[4..8] == LO, 0);
    close(s);
    close(c2);
    close(l);
    t.done();
}

/// TCP urgent data (MSG_OOB, SO_OOBINLINE, POLLPRI, SIOCATMARK) on IPv4 and IPv6
fn test_tcp_oob() {
    use hk_syscall::{AF_INET6, Out, POLLPRI, SO_OOBINLINE, SockAddrIn6, cmds, sys_ioctl};
    cmds! {
        unsafe Ioctl {
            SIOCATMARK = 0x8905 => Out<i32>;
        }
    }
    let atmark = |fd: i32| -> i32 {
        let mut v = -1i32;
        let _ = sys_ioctl(fd, SIOCATMARK, &mut v);
        v
    };

    let mut t = T::new(b"TCP_OOB");
    // 1. IPv4 default (SO_OOBINLINE = 0): POLLPRI, recv(MSG_OOB), stop at mark, skip OOB byte
    let (l, p) = listener(4);
    let c = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    t.eq(b"v4 connect", connect(c, LO, p), 0);
    let s = accept(l);
    t.ok(b"v4 accept", s >= 0, i64::from(s));

    t.eq(b"send oob", send(c, b"hello!", MSG_OOB), 6);
    let (pn, pev) = poll1(s, POLLPRI, 500);
    t.ok(b"POLLPRI", pn == 1 && pev & POLLPRI != 0, i64::from(pev));
    let mut ob = [0u8; 4];
    t.eq(b"recv oob", recv(s, &mut ob, MSG_OOB), 1);
    t.eq(b"oob byte", i64::from(ob[0]), i64::from(b'!'));
    t.eq(b"recv oob again", recv(s, &mut ob, MSG_OOB), EINVAL);

    let mut buf = [0u8; 16];
    t.eq(b"recv pre-mark", recv(s, &mut buf, 0), 5);
    t.ok(b"pre-mark data", &buf[..5] == b"hello", 0);
    t.eq(b"atmark=1", i64::from(atmark(s)), 1);

    t.eq(b"send post", send(c, b"world", 0), 5);
    t.eq(b"recv post-mark", recv(s, &mut buf, 0), 5);
    t.ok(b"post-mark skips oob", &buf[..5] == b"world", 0);
    t.eq(b"atmark=0", i64::from(atmark(s)), 0);

    // Standalone 1-byte OOB (SO_OOBINLINE = 0): poll reports POLLPRI without POLLIN,
    // and MSG_PEEK | MSG_DONTWAIT returns EAGAIN (no livelock / no spurious EOF).
    t.eq(b"send 1-byte oob", send(c, b"Z", MSG_OOB), 1);
    let (pn1, pev1) = poll1(s, POLLIN | POLLPRI, 500);
    t.ok(
        b"standalone POLLPRI no POLLIN",
        pn1 == 1 && pev1 & POLLPRI != 0 && pev1 & POLLIN == 0,
        i64::from(pev1),
    );
    t.eq(
        b"standalone peek EAGAIN",
        recv(s, &mut buf, MSG_PEEK | MSG_DONTWAIT),
        EAGAIN,
    );
    t.eq(b"recv 1-byte oob", recv(s, &mut ob, MSG_OOB), 1);
    t.eq(b"1-byte oob val", i64::from(ob[0]), i64::from(b'Z'));
    // Consume/skip the standalone OOB byte
    t.eq(
        b"skip standalone oob",
        recv(s, &mut buf, MSG_DONTWAIT),
        EAGAIN,
    );

    // 2. IPv4 SO_OOBINLINE = 1 (ftplib ABOR pattern)
    let on = 1i32;
    t.eq(b"set oobinline", sys_setsockopt(s, SO_OOBINLINE, &on), 0);
    t.eq(b"send ABOR oob", send(c, b"ABOR\r\n", MSG_OOB), 6);
    t.eq(b"recv inline 1", recv(s, &mut buf, 0), 5);
    t.ok(b"inline part 1", &buf[..5] == b"ABOR\r", 0);
    t.eq(b"inline atmark=1", i64::from(atmark(s)), 1);
    t.eq(b"recv inline 2", recv(s, &mut buf, 0), 1);
    t.eq(b"inline part 2", i64::from(buf[0]), i64::from(b'\n'));
    t.eq(b"inline atmark=0", i64::from(atmark(s)), 0);
    close(s);
    close(c);
    close(l);

    // 3. IPv6 loopback MSG_OOB + SO_OOBINLINE
    let l6 = sys_socket(AF_INET6, SOCK_STREAM, 0) as i32;
    if l6 >= 0 {
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        let sa6 = SockAddrIn6::new(lo6, 0, 0);
        t.eq(b"v6 bind", hk_syscall::sys_bind(l6, &sa6), 0);
        t.eq(b"v6 listen", sys_listen(l6, 4), 0);
        let mut bound = SockAddrIn6::new([0; 16], 0, 0);
        let mut blen = core::mem::size_of::<SockAddrIn6>() as u32;
        t.eq(
            b"v6 getsockname",
            hk_syscall::sys_getsockname(l6, &mut bound, &mut blen),
            0,
        );
        let p6 = u16::from_be(bound.sin6_port);
        let c6 = sys_socket(AF_INET6, SOCK_STREAM, 0) as i32;
        let dst6 = SockAddrIn6::new(lo6, p6, 0);
        t.eq(b"v6 connect", hk_syscall::sys_connect(c6, &dst6), 0);
        let s6 = accept(l6);
        t.ok(b"v6 accept", s6 >= 0, i64::from(s6));
        t.eq(b"v6 oobinline", sys_setsockopt(s6, SO_OOBINLINE, &on), 0);
        t.eq(b"v6 send oob", send(c6, b"ABOR\r\n", MSG_OOB), 6);
        t.eq(b"v6 recv 1", recv(s6, &mut buf, 0), 5);
        t.eq(b"v6 atmark=1", i64::from(atmark(s6)), 1);
        t.eq(b"v6 recv 2", recv(s6, &mut buf, 0), 1);
        t.eq(b"v6 byte", i64::from(buf[0]), i64::from(b'\n'));
        t.eq(b"v6 atmark=0", i64::from(atmark(s6)), 0);
        close(s6);
        close(c6);
        close(l6);
    }
    t.done();
}

/// A SYN over a unicast route out lo to an address not ours arrives
/// locally, finds no socket and is not answered (Linux
/// tcp_v4_send_reset: no RST unless the route was RTN_LOCAL): the
/// connect stays in SYN_SENT
fn test_lo_route() {
    use crate::net::nl::{NLM_F_CREATE, NLM_F_EXCL, Nl, route};
    const SYN_SENT: u8 = 2;
    const VOID: [u8; 4] = [192, 0, 2, 79];
    let mut t = T::new(b"TCP_LO_ROUTE");
    let Some(mut nl) = Nl::open() else {
        t.ok(b"netlink", false, 0);
        return t.done();
    };
    let lo = crate::net::packet::raw::ifindex(b"lo") as u32;
    let r = route(
        &mut nl,
        true,
        VOID,
        32,
        [0; 4],
        lo,
        NLM_F_CREATE | NLM_F_EXCL,
    );
    if !t.eq(b"route add", i64::from(r), 0) {
        return t.done();
    }
    let c = nb_tcp();
    bind(c, LO, 0);
    t.eq(b"connect", connect(c, VOID, 7782), EINPROGRESS);
    t.eq(b"unanswered", poll1(c, POLLOUT, 300).0, 0);
    t.eq(b"syn_sent", i64::from(tcp_state(c)), i64::from(SYN_SENT));
    close(c);
    t.eq(
        b"route del",
        i64::from(route(&mut nl, false, VOID, 32, [0; 4], lo, 0)),
        0,
    );
    t.done();
}

fn nb_tcp() -> i32 {
    sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32
}

/// Connected per poll + SO_ERROR (non-blocking connect finished well)
fn connected(fd: i32) -> bool {
    let (n, ev) = poll1(fd, POLLOUT, 0);
    n == 1 && ev & POLLOUT != 0 && getint(fd, SO_ERROR).1 == 0
}

/// listen(fd, 1) queues at most backlog + 1 completed connections; the
/// other SYNs are dropped and retried, so every client gets accepted
/// once the queue drains
fn test_backlog() {
    let mut t = T::new(b"TCP_BACKLOG");
    let (l, p) = listener(1);
    let mut c = [-1i32; 4];
    for fd in c.iter_mut() {
        *fd = nb_tcp();
        let r = connect(*fd, LO, p);
        t.ok(b"connect", r == EINPROGRESS || r == 0, r);
    }
    sleep_ms(300);
    let up = c.iter().filter(|&&fd| connected(fd)).count();
    t.ok(b"queued", (1..=2).contains(&up), up as i64);
    set_timeo(l, 10_000);
    let mut acc = 0;
    for _ in 0..4 {
        let s = accept(l);
        if s < 0 {
            break;
        }
        acc += 1;
        close(s);
    }
    t.eq(b"all accepted", acc, 4);
    for fd in c {
        close(fd);
    }
    close(l);
    t.done();
}

/// SHUT_WR sends a FIN only: the peer reads EOF (POLLRDHUP) and can
/// still answer; the half-closed side reads the answer, then EOF
fn test_half_close() {
    let mut t = T::new(b"TCP_HALF_CLOSE");
    let (l, p) = listener(4);
    let c = tcp();
    set_timeo(c, 10_000);
    t.eq(b"connect", connect(c, LO, p), 0);
    let s = accept(l);
    set_timeo(s, 10_000);
    send(c, b"request", 0);
    t.eq(b"shutdown", sys_shutdown(c, SHUT_WR), 0);
    let mut b = [0u8; 16];
    t.eq(b"request", recv(s, &mut b[..7], MSG_WAITALL), 7);
    let (n, ev) = poll1(s, POLLIN | POLLRDHUP, 2000);
    t.ok(b"rdhup", n == 1 && ev & POLLRDHUP != 0, i64::from(ev));
    t.eq(b"server eof", recv(s, &mut b, 0), 0);
    t.eq(b"send after shut", send(c, b"x", MSG_NOSIGNAL), EPIPE);
    t.eq(b"answer", send(s, b"response", 0), 8);
    close(s);
    t.eq(b"client reads", recv(c, &mut b[..8], MSG_WAITALL), 8);
    t.ok(b"answer data", &b[..8] == b"response", 0);
    t.eq(b"client eof", recv(c, &mut b, 0), 0);
    close(c);
    close(l);
    t.done();
}

/// Closing with unread data resets the connection: the peer's next
/// read fails with ECONNRESET
fn test_rst_unread() {
    let mut t = T::new(b"TCP_RST_UNREAD");
    let (l, p) = listener(4);
    let c = tcp();
    set_timeo(c, 10_000);
    connect(c, LO, p);
    let s = accept(l);
    send(c, b"never read", 0);
    let (n, _) = poll1(s, POLLIN, 2000);
    t.eq(b"arrived", n, 1);
    close(s);
    let mut b = [0u8; 16];
    t.eq(b"reset", recv(c, &mut b, 0), ECONNRESET);
    t.eq(b"then eof", recv(c, &mut b, 0), 0);
    t.eq(b"send", send(c, b"x", MSG_NOSIGNAL), EPIPE);
    close(c);
    close(l);
    t.done();
}

/// TCP_INFO's tcpi_state
fn tcp_state(fd: i32) -> u8 {
    let mut b = [0u8; 8];
    let mut len = b.len() as u32;
    sys_getsockopt(fd, TCP_INFO, &mut b, &mut len);
    b[0]
}

/// Unread data resets in any state (Linux __tcp_close), here LAST_ACK
/// with the FIN still queued behind data the peer has no room for: the
/// peer sees the RST (ECONNRESET), not a silent close
fn test_rst_unread_last_ack() {
    const TCP_LAST_ACK: u8 = 9;
    let mut t = T::new(b"TCP_RST_UNREAD_LAST_ACK");
    let (l, p) = listener(4);
    let c = tcp();
    setint(c, SO_RCVBUF, 4096);
    set_timeo(c, 10_000);
    connect(c, LO, p);
    let s = accept(l);
    // Fill c's window and s's send buffer: data stays unsent
    let page = [b'd'; 4096];
    let mut n = 0;
    while n < 4096 && send(s, &page, MSG_DONTWAIT) > 0 {
        n += 1;
    }
    send(c, b"never read", 0);
    sys_shutdown(c, SHUT_WR);
    let (n, ev) = poll1(s, POLLIN | POLLRDHUP, 2000);
    t.ok(b"peer fin", n == 1 && ev & POLLRDHUP != 0, i64::from(ev));
    sys_shutdown(s, SHUT_WR);
    t.eq(
        b"last ack",
        i64::from(tcp_state(s)),
        i64::from(TCP_LAST_ACK),
    );
    close(s);
    // POLLERR | POLLHUP come with the RST, whatever is asked for
    let (n, _) = poll1(c, 0, 2000);
    t.eq(b"reset seen", n, 1);
    t.eq(b"ECONNRESET", i64::from(getint(c, SO_ERROR).1), -ECONNRESET);
    close(c);
    close(l);
    t.done();
}

/// SO_LINGER {1, 0}: close aborts with RST
fn test_linger0() {
    let mut t = T::new(b"TCP_LINGER0");
    let (l, p) = listener(4);
    let c = tcp();
    set_timeo(c, 10_000);
    connect(c, LO, p);
    let s = accept(l);
    let lg = [1i32, 0];
    t.eq(b"setsockopt", sys_setsockopt(s, SO_LINGER, &lg), 0);
    close(s);
    let mut b = [0u8; 4];
    t.eq(b"reset", recv(c, &mut b, 0), ECONNRESET);
    close(c);
    close(l);
    t.done();
}

/// The side that closes first keeps the port in TIME_WAIT: binding it
/// needs SO_REUSEADDR (which the closed listener had), and listening
/// there works again
fn test_time_wait_bind() {
    let mut t = T::new(b"TCP_TIME_WAIT_BIND");
    let l = tcp();
    setint(l, SO_REUSEADDR, 1);
    bind(l, LO, 0);
    sys_listen(l, 4);
    let p = port(l);
    let c = tcp();
    set_timeo(c, 10_000);
    connect(c, LO, p);
    let s = accept(l);
    close(s);
    let mut b = [0u8; 4];
    t.eq(b"client eof", recv(c, &mut b, 0), 0);
    close(c);
    close(l);
    sleep_ms(100);
    let n = tcp();
    t.eq(b"bind without REUSEADDR", bind(n, LO, p), EADDRINUSE);
    close(n);
    let r = tcp();
    setint(r, SO_REUSEADDR, 1);
    t.eq(b"bind with REUSEADDR", bind(r, LO, p), 0);
    t.eq(b"listen", sys_listen(r, 4), 0);
    // And it takes connections
    let c2 = tcp();
    t.eq(b"reconnect", connect(c2, LO, p), 0);
    let s2 = accept(r);
    t.ok(b"accept", s2 >= 0, i64::from(s2));
    for f in [c2, s2, r] {
        close(f);
    }
    t.done();
}

/// Both sides came to step `n` of `steps`, this one `me`
fn step(steps: &[AtomicU32; 2], me: usize, n: u32) {
    steps[me].store(n, Ordering::Release);
    while steps[1 - me].load(Ordering::Acquire) < n {
        hk_syscall::sys_sched_yield();
    }
}

/// Round after round, a SO_REUSEADDR socket bound to `p` listens at the
/// same time as the other side's: what listen returned is told through
/// `res`. The rounds both listened in, and those neither did
fn listen_rounds(sh: &[AtomicU32; 4], me: usize, p: u16) -> (u32, u32) {
    const ROUNDS: u32 = 2000;
    let (steps, res) = sh.split_at(2);
    let steps: &[AtomicU32; 2] = steps.try_into().unwrap();
    let (mut both, mut none) = (0, 0);
    for i in 0..ROUNDS {
        let s = tcp();
        setint(s, SO_REUSEADDR, 1);
        let b = bind(s, LO, p);
        step(steps, me, 3 * i + 1);
        let l = if b == 0 { sys_listen(s, 1) } else { b };
        res[me].store(u32::from(l == 0), Ordering::Release);
        step(steps, me, 3 * i + 2);
        let n = res[0].load(Ordering::Acquire) + res[1].load(Ordering::Acquire);
        both += u32::from(n == 2);
        none += u32::from(n == 0);
        close(s);
        step(steps, me, 3 * i + 3);
    }
    (both, none)
}

/// Of two SO_REUSEADDR sockets on one port at most one listens, also
/// when both ask at once (Linux inet_csk_listen_start: TCP_LISTEN is
/// set before get_port looks for a conflict)
fn test_listen_race() {
    let mut vm = Space::new();
    let mut t = T::new(b"TCP_LISTEN_RACE");
    let m = vm.mmap(
        0,
        4096,
        hk_syscall::PROT_READ | hk_syscall::PROT_WRITE,
        hk_syscall::MAP_SHARED | hk_syscall::MAP_ANONYMOUS,
        -1,
        0,
    );
    if !t.ok(b"mmap", m > 0, m) {
        return t.done();
    }
    // SAFETY: a fresh zeroed shared page, mapped until the end
    let sh = unsafe { &*(m as *const [AtomicU32; 4]) };
    let s = tcp();
    bind(s, LO, 0);
    let p = port(s);
    close(s);
    let pid = sys_fork();
    if pid == 0 {
        listen_rounds(sh, 1, p);
        sys_exit(0);
    }
    if t.ok(b"fork", pid > 0, pid) {
        let (both, none) = listen_rounds(sh, 0, p);
        t.eq(b"rounds both listened", i64::from(both), 0);
        // Each may see the other: then neither does (as Linux)
        t.ok(b"some listened", none < 2000, i64::from(none));
        t.eq(b"child", i64::from(wait_child(pid)), 0);
    }
    vm.munmap(m as u64, 4096);
    t.done();
}

/// connect() never takes a port another socket bound, and shares a port
/// it chose only between different four-tuples (Linux
/// __inet_hash_connect)
fn test_ephemeral_owners() {
    let mut t = T::new(b"TCP_EPHEMERAL_OWNERS");
    let mut old = [0u8; 32];
    let n = read_file(PORTS, &mut old);
    let (l1, p1) = listener(4);
    let (l2, p2) = listener(4);
    // Earlier tests leave TIME_WAIT entries on random ephemeral ports
    // (Linux keeps them 60 s), so probe for two free consecutive ports
    let base = free_pair();
    t.ok(b"free ports", base != 0, 0);
    let range = port_range(base);
    t.ok(b"set range", write_file(PORTS, &range.0[..range.1]) > 0, 0);
    let b = tcp();
    t.eq(b"bind", bind(b, LO, base), 0);
    let c1 = tcp();
    t.eq(b"connect 1", connect(c1, LO, p1), 0);
    t.eq(
        b"skips bound port",
        i64::from(port(c1)),
        i64::from(base) + 1,
    );
    let c2 = tcp();
    t.eq(b"same tuple", connect(c2, LO, p1), EADDRNOTAVAIL);
    let c3 = tcp();
    t.eq(b"other peer", connect(c3, LO, p2), 0);
    t.eq(b"port shared", i64::from(port(c3)), i64::from(base) + 1);
    if n > 0 {
        write_file(PORTS, &old[..n as usize]);
    }
    for f in [b, c1, c2, c3, l1, l2] {
        close(f);
    }
    t.done();
}

/// True if a fresh socket can bind 127.0.0.1:port (unconnected sockets
/// release the port immediately on close)
fn port_free(port: u16) -> bool {
    let fd = tcp();
    let ok = bind(fd, LO, port) == 0;
    close(fd);
    ok
}

/// First even port in 40100..41100 where it and its successor are free
fn free_pair() -> u16 {
    (40100u16..41100)
        .step_by(2)
        .find(|&p| port_free(p) && port_free(p + 1))
        .unwrap_or(0)
}

/// "base base+1\n" for ip_local_port_range
fn port_range(base: u16) -> ([u8; 16], usize) {
    let mut buf = [0u8; 16];
    let mut n = put_num(&mut buf, 0, u32::from(base));
    buf[n] = b' ';
    n = put_num(&mut buf, n + 1, u32::from(base) + 1);
    buf[n] = b'\n';
    (buf, n + 1)
}

fn put_num(buf: &mut [u8], at: usize, v: u32) -> usize {
    let mut d = [0u8; 10];
    let (mut v, mut k) = (v, 0);
    loop {
        d[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..k {
        buf[at + i] = d[k - 1 - i];
    }
    at + k
}

/// A closed port behind the slirp gateway: refused (slirp answers RST
/// when the host refuses) or no answer yet; never a success
fn test_eth0_refused() {
    let mut t = T::new(b"TCP_ETH0_REFUSED");
    if crate::net::nl::net_setup_eth0().is_err() {
        t.ok(b"eth0", false, 0);
        return t.done();
    }
    let fd = nb_tcp();
    let r = connect(fd, [10, 0, 2, 2], 1);
    t.ok(b"connect", r == EINPROGRESS || r == ECONNREFUSED, r);
    if r == EINPROGRESS {
        let (n, ev) = poll1(fd, POLLOUT, 5000);
        if n == 1 {
            let e = i64::from(getint(fd, SO_ERROR).1);
            let ok = e == -ECONNREFUSED || e == -ETIMEDOUT;
            if !t.ok(b"refused", ok, e) {
                // Intermittent (BUGS.md): refused is
                // POLLOUT|POLLERR|POLLHUP (0x1c)
                t.eq(b"poll events", i64::from(ev), 0x1c);
            }
        }
    }
    close(fd);
    t.done();
}

/// A connect to an address nobody answers (no ARP reply on eth0) fails
/// with EHOSTUNREACH (neighbour failure) or ETIMEDOUT (SYN retries,
/// lowered to 1 here) within seconds
fn test_connect_timeout() {
    let mut t = T::new(b"TCP_CONNECT_TIMEOUT");
    if crate::net::nl::net_setup_eth0().is_err() {
        t.ok(b"eth0", false, 0);
        return t.done();
    }
    let mut old = [0u8; 8];
    let n = read_file(SYN_RETRIES, &mut old);
    t.ok(b"read sysctl", n > 0, n);
    t.eq(b"set sysctl", write_file(SYN_RETRIES, b"1\n"), 2);
    let pid = sys_fork();
    if pid == 0 {
        let fd = tcp();
        let t0 = now_ms();
        let r = connect(fd, [10, 0, 2, 77], 80);
        let dt = now_ms() - t0;
        let code = match r {
            EHOSTUNREACH => 0,
            ETIMEDOUT => 0,
            _ => 1,
        };
        sys_exit(if dt > 20_000 { 2 } else { code });
    }
    let st = wait_child(pid);
    if n > 0 {
        write_file(SYN_RETRIES, &old[..n as usize]);
    }
    t.eq(b"connect failed in time", i64::from(st), 0);
    t.done();
}

/// Two processes connect one non-blocking socket at once (Linux
/// __inet_stream_connect under lock_sock): one starts the handshake
/// (EINPROGRESS); the other sees it under way (EALREADY) or done (0,
/// EISCONN), never a second start
fn test_connect_race() {
    use core::sync::atomic::Ordering;
    const EALREADY: i64 = -114;
    const EISCONN: i64 = -106;
    let mut t = T::new(b"TCP_CONNECT_RACE");
    let (l, p) = listener(64);
    set_timeo(l, 2_000);
    let page = Map::new(
        4096,
        hk_syscall::PROT_READ | hk_syscall::PROT_WRITE,
        hk_syscall::MAP_SHARED | hk_syscall::MAP_ANONYMOUS,
        -1,
        0,
    )
    .expect("mmap");
    // A go flag and the two results
    let sh = page.ints(0, 3);
    for round in 1..=100 {
        let fd = nb_tcp();
        sh[0].store(0, Ordering::Relaxed);
        let pid = sys_fork();
        if pid == 0 {
            while sh[0].load(Ordering::Acquire) != round {
                hk_syscall::sys_sched_yield();
            }
            sh[2].store(connect(fd, LO, p) as i32, Ordering::Release);
            sys_exit(0);
        }
        sh[0].store(round, Ordering::Release);
        let mine = connect(fd, LO, p);
        wait_child(pid);
        let theirs = i64::from(sh[2].load(Ordering::Acquire));
        let starts = [mine, theirs].iter().filter(|&&r| r == EINPROGRESS).count();
        let known = |r: i64| [EINPROGRESS, EALREADY, EISCONN, 0].contains(&r);
        if starts > 1
            || !known(mine)
            || !known(theirs)
            || (mine != EINPROGRESS && theirs != EINPROGRESS)
        {
            t.ok(b"results", false, mine * 1000 + theirs);
            close(fd);
            break;
        }
        let s = accept(l);
        if s >= 0 {
            close(s);
        }
        close(fd);
    }
    close(l);
    t.done();
}

/// connect() on a socket whose handshake is under way or over (Linux
/// __inet_stream_connect): one that ran out of SO_SNDTIMEO goes on
/// (EINPROGRESS, then EALREADY) and a later call takes its result; a
/// failed one leaves the socket as new; after a reset it is still the
/// connected one
fn test_connect_states() {
    let mut t = T::new(b"TCP_CONNECT_STATES");
    // A full accept queue (backlog 0 holds one): SYNs are dropped
    let (l, p) = listener(0);
    let c1 = tcp();
    t.eq(b"first", connect(c1, LO, p), 0);
    let c = tcp();
    let snd = |fd: i32, ms: i64| {
        let tv = [ms / 1000, ms % 1000 * 1000];
        sys_setsockopt(fd, SO_SNDTIMEO, &tv);
    };
    snd(c, 100);
    t.eq(b"timed out", connect(c, LO, p), EINPROGRESS);
    t.eq(b"still under way", connect(c, LO, p), EALREADY);
    close(accept(l));
    // The SYN goes again after a second
    snd(c, 10_000);
    t.eq(b"its result", connect(c, LO, p), 0);
    t.eq(b"connected", connect(c, LO, p), EISCONN);
    // Reset: still SS_CONNECTED
    let s = accept(l);
    let lg = [1i32, 0];
    sys_setsockopt(s, SO_LINGER, &lg);
    close(s);
    poll1(c, 0, 2000);
    t.eq(b"after a reset", connect(c, LO, p), EISCONN);
    t.eq(b"listen after a reset", sys_listen(c, 1), EINVAL);
    close(c);
    close(c1);
    // A closed port: the failed connect disconnects the socket
    let (dead, dp) = listener(1);
    close(dead);
    for nb in [false, true] {
        let c = if nb { nb_tcp() } else { tcp() };
        let mut r = connect(c, LO, dp);
        if r == EINPROGRESS {
            poll1(c, POLLOUT, 2000);
            r = connect(c, LO, dp);
        }
        t.eq(b"refused", r, ECONNREFUSED);
        t.ok(b"address reset", name(c).0 == ANY, i64::from(name(c).0[0]));
        let r = connect(c, LO, p);
        t.ok(b"used again", r == 0 || r == EINPROGRESS, r);
        close(c);
        close(accept(l));
    }
    close(l);
    t.done();
}

/// The end of the stream stays the end when the connection is reset
/// after the peer's FIN (Linux SOCK_DONE): recv gives 0, not the error
fn test_recv_after_fin() {
    const POLLHUP: i16 = 0x10;
    let mut t = T::new(b"TCP_RECV_AFTER_FIN");
    let (l, p) = listener(1);
    let c = tcp();
    t.eq(b"connect", connect(c, LO, p), 0);
    let s = accept(l);
    sys_shutdown(s, SHUT_WR);
    t.ok(b"FIN", poll1(c, POLLIN, 2000).1 & POLLIN != 0, 0);
    // Unread data at the close: RST
    send(c, b"x", 0);
    poll1(s, POLLIN, 2000);
    close(s);
    t.ok(b"reset", poll1(c, 0, 2000).1 & POLLHUP != 0, 0);
    let mut b = [0u8; 4];
    t.eq(b"recv", recv(c, &mut b, 0), 0);
    t.eq(b"SO_ERROR", i64::from(getint(c, SO_ERROR).1), -EPIPE);
    close(c);
    close(l);
    t.done();
}

const TW_REUSE: &CStr = c"/proc/sys/net/ipv4/tcp_tw_reuse";

/// Connect `c` to `p`, accepted on `l`, then close it first: its tuple
/// is left in TIME_WAIT
fn to_time_wait(t: &mut T, c: i32, l: i32, p: u16) {
    t.eq(b"connect", connect(c, LO, p), 0);
    let s = accept(l);
    close(c);
    poll1(s, POLLIN, 2000);
    close(s);
    sleep_ms(50);
}

/// A connect() may take over its own tuple in TIME_WAIT (Linux
/// tcp_twsk_unique): at once from a port it is bound to, and as an
/// ephemeral port again after a second over loopback (tcp_tw_reuse 2),
/// never with tcp_tw_reuse 0
fn test_time_wait_reuse() {
    let mut t = T::new(b"TCP_TIME_WAIT_REUSE");
    let (l, p) = listener(4);
    // A connect that failed must not leave accept() waiting
    set_timeo(l, 5_000);
    let base = free_pair();
    let bound = |port: u16| {
        let c = tcp();
        setint(c, SO_REUSEADDR, 1);
        (c, bind(c, LO, port))
    };
    let (c, r) = bound(base + 1);
    t.eq(b"bind", r, 0);
    to_time_wait(&mut t, c, l, p);
    let (c, r) = bound(base + 1);
    t.eq(b"bind again", r, 0);
    to_time_wait(&mut t, c, l, p);

    // One ephemeral port: the other of the pair is taken
    let mut old = [0u8; 32];
    let n = read_file(PORTS, &mut old);
    let base = free_pair();
    let (b, r) = bound(base);
    t.eq(b"bind the first", r, 0);
    let range = port_range(base);
    t.ok(b"set range", write_file(PORTS, &range.0[..range.1]) > 0, 0);
    to_time_wait(&mut t, tcp(), l, p);
    sleep_ms(2100);
    t.eq(b"reuse off", write_file(TW_REUSE, b"0\n"), 2);
    let c = tcp();
    t.eq(b"not reused", connect(c, LO, p), EADDRNOTAVAIL);
    t.eq(b"reuse over lo", write_file(TW_REUSE, b"2\n"), 2);
    t.eq(b"reused", connect(c, LO, p), 0);
    t.eq(b"its port", i64::from(port(c)), i64::from(base) + 1);
    let s = accept(l);
    let mut d = [0u8; 4];
    send(c, b"ab", 0);
    t.eq(b"data", recv(s, &mut d, 0), 2);
    if n > 0 {
        write_file(PORTS, &old[..n as usize]);
    }
    for f in [b, c, s, l] {
        close(f);
    }
    t.done();
}
