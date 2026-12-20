//! Socket core tests (hk and Linux): sockfs identity (fstat S_IFSOCK,
//! /proc/self/fd readlink socket:[N]), socket() argument errors,
//! ENOTSOCK/EBADF/ESPIPE, EFAULT per socket syscall, getsockname/
//! getpeername rules, TCP port ownership (bind conflicts, privileged
//! ports, SO_REUSEPORT owner, unique four-tuples, ephemeral port
//! parity), nonblocking connect with SO_ERROR.

use crate::path::Path;
use core::sync::atomic::{AtomicU16, Ordering};
use hk_syscall::Anon;
use hk_syscall::SYS_SOCKETPAIR;
use hk_syscall::{
    AF_INET, SO_ERROR, SO_REUSEADDR, SO_REUSEPORT, SO_TYPE, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM,
    Stat, TCP_INFO, sys_accept, sys_bind, sys_close, sys_connect, sys_exit, sys_fork, sys_fstat,
    sys_getpeername, sys_getsockname, sys_getsockopt, sys_listen, sys_lseek, sys_pipe,
    sys_readlink, sys_sendto, sys_setresuid, sys_setsockopt, sys_socket, sys_socketpair, sys_wait4,
};
use hk_syscall::{
    SYS_GETPEERNAME, SYS_GETSOCKNAME, SYS_RECVMSG, SYS_SENDMSG, Span, sys_recv, syscall6,
};

use crate::harness::T;
use crate::net::sk::*;

pub fn run_tests() {
    crate::helpers::println(b"=== Socket Core Tests ===");
    test_fstat();
    test_proc_fd();
    test_create_errors();
    test_not_socket();
    test_efault();
    test_names();
    test_tcp_bind_rules();
    test_privileged_port();
    test_reuseport_owner();
    test_unique_tuple();
    test_port_parity();
    test_nonblock_refused();
    test_churn();
}

const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;

fn ino(fd: i32) -> (i64, u32, u64) {
    let mut st = Stat::default();
    let r = sys_fstat(fd, &mut st);
    (r, st.st_mode, st.st_ino)
}

/// fstat on a socket: S_IFSOCK, distinct non-zero inode numbers
fn test_fstat() {
    let mut t = T::new(b"SOCKCORE_FSTAT");
    let (a, b) = (udp(), tcp());
    let (r, mode, ia) = ino(a);
    t.eq(b"fstat", r, 0);
    t.eq(b"S_IFSOCK", i64::from(mode & S_IFMT), i64::from(S_IFSOCK));
    let (_, mode_b, ib) = ino(b);
    t.eq(
        b"tcp S_IFSOCK",
        i64::from(mode_b & S_IFMT),
        i64::from(S_IFSOCK),
    );
    t.ok(b"inode numbers", ia != 0 && ib != 0 && ia != ib, ia as i64);
    close(a);
    close(b);
    t.done();
}

/// /proc/self/fd/N of a socket reads socket:[<inode>]
fn test_proc_fd() {
    let mut t = T::new(b"SOCKCORE_PROC_FD");
    let fd = udp();
    let (_, _, i) = ino(fd);
    let path: Path = Path::new().with(b"/proc/self/fd/").with(fd);
    let mut buf = [0u8; 64];
    let r = sys_readlink(&path, &mut buf);
    let mut want = [0u8; 40];
    let w = fmt_socket(&mut want, i);
    t.ok(b"readlink", r == w as i64 && buf[..w] == want[..w], r);
    close(fd);
    t.done();
}

/// "socket:[ino]" into `b`, returns its length
fn fmt_socket(b: &mut [u8], ino: u64) -> usize {
    let pre = b"socket:[";
    b[..8].copy_from_slice(pre);
    let mut n = 8;
    let mut d = [0u8; 20];
    let mut k = 0;
    let mut v = ino;
    loop {
        d[k] = b'0' + (v % 10) as u8;
        k += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while k > 0 {
        k -= 1;
        b[n] = d[k];
        n += 1;
    }
    b[n] = b']';
    n + 1
}

/// socket() argument errors (Linux __sock_create / inet_create)
fn test_create_errors() {
    let mut t = T::new(b"SOCKCORE_CREATE_ERRORS");
    t.eq(
        b"bad flags",
        sys_socket(AF_INET, SOCK_DGRAM | 0x100000, 0),
        EINVAL,
    );
    t.eq(b"type >= SOCK_MAX", sys_socket(AF_INET, 11, 0), EINVAL);
    t.eq(
        b"family 9999",
        sys_socket(9999, SOCK_DGRAM, 0),
        EAFNOSUPPORT,
    );
    t.eq(
        b"stream/udp",
        sys_socket(AF_INET, SOCK_STREAM, 17),
        EPROTONOSUPPORT,
    );
    t.eq(
        b"dgram/tcp",
        sys_socket(AF_INET, SOCK_DGRAM, 6),
        EPROTONOSUPPORT,
    );
    t.eq(b"seqpacket", sys_socket(AF_INET, 5, 0), ESOCKTNOSUPPORT);
    let mut sv = [-1i32; 2];
    t.eq(
        b"socketpair inet",
        sys_socketpair(AF_INET, SOCK_STREAM, 0, &mut sv),
        EOPNOTSUPP,
    );
    let (inet, dgram) = (AF_INET as u64, SOCK_DGRAM as u64);
    // SAFETY: nothing is mapped at `BAD`
    let r = unsafe { syscall6(SYS_SOCKETPAIR, inet, dgram, 0, BAD, 0, 0) };
    t.eq(b"socketpair EFAULT", r, EFAULT);
    t.done();
}

/// Socket calls on non-sockets: ENOTSOCK / EBADF; lseek is ESPIPE
fn test_not_socket() {
    let mut t = T::new(b"SOCKCORE_ENOTSOCK");
    let mut p = [0i32; 2];
    sys_pipe(&mut p);
    let mut a = sin(ANY, 0);
    let mut len = 16u32;
    t.eq(
        b"getsockname pipe",
        sys_getsockname(p[0], &mut a, &mut len),
        ENOTSOCK,
    );
    t.eq(b"bind pipe", bind(p[0], LO, 0), ENOTSOCK);
    t.eq(
        b"getsockname badfd",
        sys_getsockname(999, &mut a, &mut len),
        EBADF,
    );
    let fd = udp();
    t.eq(b"lseek", sys_lseek(fd, 0, 0), ESPIPE);
    t.eq(b"listen udp", sys_listen(fd, 1), EOPNOTSUPP);
    t.eq(b"accept udp", sys_accept(fd), EOPNOTSUPP);
    close(fd);
    close(p[0]);
    close(p[1]);
    t.done();
}

/// Bad user pointers: EFAULT from every socket call
fn test_efault() {
    let mut t = T::new(b"SOCKCORE_EFAULT");
    let (fd, port) = udp_lo();
    let b = bad_span(16);
    let mut len = 16u32;
    // SAFETY: nothing is mapped at `BAD`
    let name = |nr| unsafe { syscall6(nr, fd as u64, BAD, BAD, 0, 0, 0) };
    t.eq(b"bind", sys_bind(fd, b), EFAULT);
    t.eq(b"connect", sys_connect(fd, b), EFAULT);
    t.eq(
        b"sendto buf",
        sys_sendto(fd, bad_span(8), 0, &sin(LO, port)),
        EFAULT,
    );
    t.eq(b"sendto addr", sys_sendto(fd, b"x", 0, b), EFAULT);
    t.eq(
        b"getsockname addr",
        sys_getsockname(fd, b, &mut len),
        EFAULT,
    );
    t.eq(b"getsockname len", name(SYS_GETSOCKNAME), EFAULT);
    // Unconnected: getname fails before the user length is read
    t.eq(b"getpeername len", name(SYS_GETPEERNAME), ENOTCONN);
    let mut v = 1i32;

    t.eq(
        b"setsockopt",
        sys_setsockopt(fd, SO_REUSEADDR, bad_span(4)),
        EFAULT,
    );
    let mut l4 = 4u32;
    t.eq(
        b"getsockopt val",
        sys_getsockopt(fd, SO_TYPE, bad_span(4), &mut l4),
        EFAULT,
    );
    // SAFETY: `v` is ours, and no length is mapped at `BAD`
    let r = unsafe { raw_getsockopt(fd, SO_TYPE, &raw mut v as u64, BAD) };
    t.eq(b"getsockopt len", r, EFAULT);
    // SAFETY: as above
    let msg = |nr| unsafe { syscall6(nr, fd as u64, BAD, 0, 0, 0, 0) };
    t.eq(b"sendmsg", msg(SYS_SENDMSG), EFAULT);
    t.eq(b"recvmsg", msg(SYS_RECVMSG), EFAULT);
    // A fault copying the datagram out consumes it (Linux udp_recvmsg)
    send_to(fd, b"lost", LO, port, 0);
    // (an unmapped address inside user space: access_ok passes)
    // SAFETY: nothing is mapped there
    let hole = unsafe { Span::new(0x4000_0000_0000u64 as *mut u8, 8) };
    t.eq(b"recvfrom buf", sys_recv(fd, hole, 0), EFAULT);
    let mut buf = [0u8; 8];
    t.eq(
        b"datagram consumed",
        recv(fd, &mut buf, MSG_DONTWAIT),
        EAGAIN,
    );
    close(fd);
    t.done();
}

/// getsockname/getpeername: unbound 0.0.0.0:0, ENOTCONN without a
/// peer, short addrlen truncates and reports the real length
fn test_names() {
    let mut t = T::new(b"SOCKCORE_NAMES");
    let fd = udp();
    let (a, p) = name(fd);
    t.ok(b"unbound name", a == ANY && p == 0, i64::from(p));
    let mut s = sin(ANY, 0);
    let mut len = 16u32;
    t.eq(b"no peer", sys_getpeername(fd, &mut s, &mut len), ENOTCONN);
    bind(fd, LO, 0);
    let mut short = [0xffu8; 16];
    let mut l = 4u32;
    let r = sys_getsockname(fd, &mut short, &mut l);
    t.ok(
        b"short addrlen",
        r == 0 && l == 16 && short[4] == 0xff && short[0] == 2,
        i64::from(l),
    );
    close(fd);
    t.done();
}

/// TCP bind rules: duplicate EADDRINUSE; both SO_REUSEADDR share while
/// none listens; a listener blocks REUSEADDR; bind twice EINVAL;
/// non-local EADDRNOTAVAIL; the port is free again after close
fn test_tcp_bind_rules() {
    let mut t = T::new(b"SOCKCORE_TCP_BIND");
    let a = tcp();
    t.eq(b"bind", bind(a, LO, 0), 0);
    let p = port(a);
    let b = tcp();
    t.eq(b"duplicate", bind(b, LO, p), EADDRINUSE);
    t.eq(b"wildcard overlap", bind(b, ANY, p), EADDRINUSE);
    t.eq(b"bind twice", bind(a, LO, 0), EINVAL);
    t.eq(b"non-local", bind(b, [192, 0, 2, 1], 0), EADDRNOTAVAIL);
    close(a);
    close(b);
    let (c, d) = (tcp(), tcp());
    setint(c, SO_REUSEADDR, 1);
    setint(d, SO_REUSEADDR, 1);
    t.eq(b"reuse c", bind(c, LO, p), 0);
    t.eq(b"reuse d", bind(d, LO, p), 0);
    t.eq(b"listen c", sys_listen(c, 1), 0);
    t.eq(b"listen d", sys_listen(d, 1), EADDRINUSE);
    let e = tcp();
    setint(e, SO_REUSEADDR, 1);
    t.eq(b"reuse vs listener", bind(e, LO, p), EADDRINUSE);
    close(c);
    close(d);
    t.eq(b"free after close", bind(e, LO, p), 0);
    close(e);
    t.done();
}

/// Run `f` in a child with uid/euid 65534 (no capabilities); the
/// child's exit status (0 = pass)
fn as_nobody(f: fn() -> u64) -> i32 {
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(90);
        }
        sys_exit(f());
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    st
}

/// Ports below 1024 need CAP_NET_BIND_SERVICE (TCP and UDP)
fn test_privileged_port() {
    let mut t = T::new(b"SOCKCORE_PRIV_PORT");
    fn child() -> u64 {
        let (a, b) = (tcp(), udp());
        let r1 = bind(a, LO, 80);
        let r2 = bind(b, ANY, 81);
        let r3 = bind(a, LO, 0);
        if r1 != EACCES {
            return 1;
        }
        if r2 != EACCES {
            return 2;
        }
        if r3 != 0 {
            return 3;
        }
        0
    }
    t.eq(b"child", i64::from(as_nobody(child)), 0);
    t.done();
}

static SHARED_PORT: AtomicU16 = AtomicU16::new(0);

/// SO_REUSEPORT shares a port only between sockets of the same owner
fn test_reuseport_owner() {
    let mut t = T::new(b"SOCKCORE_REUSEPORT_UID");
    let (a, u) = (tcp(), udp());
    setint(a, SO_REUSEPORT, 1);
    setint(u, SO_REUSEPORT, 1);
    bind(a, LO, 0);
    let p = port(a);
    t.eq(b"udp bind", bind(u, LO, p), 0);
    let (b, v) = (tcp(), udp());
    setint(b, SO_REUSEPORT, 1);
    setint(v, SO_REUSEPORT, 1);
    t.eq(b"same uid tcp", bind(b, LO, p), 0);
    t.eq(b"same uid udp", bind(v, LO, p), 0);
    close(b);
    close(v);
    SHARED_PORT.store(p, Ordering::Relaxed);
    fn child() -> u64 {
        let p = SHARED_PORT.load(Ordering::Relaxed);
        let (x, y) = (tcp(), udp());
        setint(x, SO_REUSEPORT, 1);
        setint(y, SO_REUSEPORT, 1);
        if bind(x, LO, p) != EADDRINUSE {
            return 1;
        }
        if bind(y, LO, p) != EADDRINUSE {
            return 2;
        }
        0
    }
    t.eq(b"other uid", i64::from(as_nobody(child)), 0);
    close(a);
    close(u);
    t.done();
}

/// Two connections cannot share a four-tuple: the second connect from
/// the same (REUSEADDR) local port to the same peer is EADDRNOTAVAIL
fn test_unique_tuple() {
    let mut t = T::new(b"SOCKCORE_UNIQUE_TUPLE");
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 4);
    let lp = port(l);
    let (a, b) = (tcp(), tcp());
    setint(a, SO_REUSEADDR, 1);
    setint(b, SO_REUSEADDR, 1);
    bind(a, LO, 0);
    let p = port(a);
    t.eq(b"bind b", bind(b, LO, p), 0);
    t.eq(b"connect a", connect(a, LO, lp), 0);
    t.eq(b"connect b", connect(b, LO, lp), EADDRNOTAVAIL);
    let c = sys_accept(l) as i32;
    t.ok(b"accept", c >= 0, i64::from(c));
    for f in [a, b, c, l] {
        close(f);
    }
    t.done();
}

/// Ephemeral ports (Linux): bind(0) takes odd ones of the default range
/// (32768-60999), connect() even ones, so a connection never lands on a
/// port a bind(0) listener just gave up
fn test_port_parity() {
    let mut t = T::new(b"SOCKCORE_PORT_PARITY");
    let l = tcp();
    bind(l, LO, 0);
    t.eq(b"listen", sys_listen(l, 16), 0);
    let lp = port(l);
    t.ok(b"listener odd", lp % 2 == 1, i64::from(lp));
    let mut fds = [0i32; 16];
    let (bound, connected) = fds.split_at_mut(8);
    for fd in bound {
        *fd = tcp();
        bind(*fd, LO, 0);
        let p = port(*fd);
        t.ok(b"bind odd", p % 2 == 1, i64::from(p));
    }
    for fd in connected {
        *fd = tcp();
        t.eq(b"connect", connect(*fd, LO, lp), 0);
        let p = port(*fd);
        t.ok(b"connect even", p.is_multiple_of(2), i64::from(p));
    }
    for f in fds {
        close(f);
    }
    close(l);
    t.done();
}

/// Non-blocking connect to a closed port: EINPROGRESS, then poll
/// reports the failure and SO_ERROR reads (and clears) ECONNREFUSED
fn test_nonblock_refused() {
    let mut t = T::new(b"SOCKCORE_CONNECT_REFUSED");
    let probe = tcp();
    bind(probe, LO, 0);
    let dead = port(probe);
    close(probe);
    let fd = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    let r = connect(fd, LO, dead);
    t.ok(b"connect", r == EINPROGRESS || r == ECONNREFUSED, r);
    if r == EINPROGRESS {
        let (pr, ev) = poll1(fd, 4 /* POLLOUT */, 5000);
        t.ok(b"poll", pr == 1 && ev & 4 != 0, i64::from(ev));
        let err = i64::from(getint(fd, SO_ERROR).1);
        if !t.eq(b"SO_ERROR", err, -ECONNREFUSED) {
            refused_diag(fd, dead, ev);
        }
        t.eq(b"SO_ERROR cleared", i64::from(getint(fd, SO_ERROR).1), 0);
    }
    close(fd);
    let b = tcp();
    t.eq(b"blocking refused", connect(b, LO, dead), ECONNREFUSED);
    close(b);
    let _ = sys_close;
    t.done();
}

/// Intermittent (BUGS.md): what a connect to a closed port reached
/// instead of a reset: poll events (refused is POLLOUT|POLLERR|POLLHUP),
/// TCP state, both names, the port range and /proc/net/tcp lines with
/// the dead port
fn refused_diag(fd: i32, dead: u16, ev: i16) {
    use crate::helpers::{print, print_num, println, read_file};
    let num = |n: i64| {
        print(b" ");
        print_num(n);
    };
    let mut info = [0u8; 8];
    let mut len = 8u32;
    sys_getsockopt(fd, TCP_INFO, &mut info, &mut len);
    let lp = port(fd);
    let mut ra = sin(ANY, 0);
    let mut rlen = 16u32;
    sys_getpeername(fd, &mut ra, &mut rlen);
    print(b"  poll ev, tcp state, dead port, local port, peer port:");
    for n in [
        i64::from(ev),
        i64::from(info[0]),
        i64::from(dead),
        i64::from(lp),
        i64::from(u16::from_be(ra.sin_port)),
    ] {
        num(n);
    }
    println(b"");
    let mut mem = Anon::new(512 * 1024).expect("mmap");
    let buf = mem.bytes_mut(0, 512 * 1024);
    let n = read_file(c"/proc/sys/net/ipv4/ip_local_port_range", buf);
    print(b"  range: ");
    println(&buf[..n.max(0) as usize]);
    let n = read_file(c"/proc/net/tcp", buf);
    let mut want = *b":0000 ";
    for i in 0..4 {
        let d = ((dead >> (12 - 4 * i)) & 15) as u8;
        want[1 + i] = if d < 10 { b'0' + d } else { b'A' + d - 10 };
    }
    print(b"  /proc/net/tcp bytes");
    num(n);
    println(b"");
    for l in buf[..n.max(0) as usize].split(|&c| c == b'\n') {
        if l.windows(6).any(|w| w == want) {
            println(&l[..l.len().min(100)]);
        }
    }
}

/// Ports and table entries are released on every close path: a fixed
/// local port is reusable after (a) a refused connect + close, (b)
/// listen + close; (c) many connect/accept/close pairs all succeed
fn test_churn() {
    let mut t = T::new(b"SOCKCORE_CHURN");
    let probe = tcp();
    bind(probe, LO, 0);
    let dead = port(probe);
    close(probe);
    let fixed = {
        let p = tcp();
        bind(p, LO, 0);
        let x = port(p);
        close(p);
        x
    };
    for i in 0..5000 {
        let fd = tcp();
        let b = bind(fd, LO, fixed);
        let c = connect(fd, LO, dead);
        close(fd);
        if !t.eq(b"refused bind", b, 0) || !t.eq(b"refused connect", c, ECONNREFUSED) {
            crate::helpers::print_num(i);
            break;
        }
    }
    for _ in 0..2000 {
        let fd = tcp();
        let b = bind(fd, LO, fixed);
        let l = sys_listen(fd, 4);
        close(fd);
        if !t.eq(b"listen bind", b, 0) || !t.eq(b"listen", l, 0) {
            break;
        }
    }
    let l = tcp();
    bind(l, LO, fixed);
    sys_listen(l, 8);
    let mut buf = [0u8; 4];
    for _ in 0..1000 {
        let c = tcp();
        let r = connect(c, LO, fixed);
        let a = sys_accept(l) as i32;
        if !t.eq(b"pair connect", r, 0) || !t.ok(b"pair accept", a >= 0, i64::from(a)) {
            close(c);
            break;
        }
        close(a);
        let eof = recv(c, &mut buf, 0);
        close(c);
        if !t.eq(b"pair eof", eof, 0) {
            break;
        }
    }
    close(l);
    t.done();
}
