//! Blocking-mode tests (hk and Linux): O_NONBLOCK from fcntl and FIONBIO
//! seen at every call, SOCK_NONBLOCK, SO_RCVTIMEO timeouts, signals
//! (EINTR without SA_RESTART, restart with it, EINTR when a socket
//! timeout is set), FIONREAD/SIOCOUTQ, EPIPE with and without SIGPIPE,
//! TCP accept/poll/WAITALL/PEEK/RDHUP and non-blocking connect, and
//! data written ahead of a close read before EOF.
//!
//! - ANONFD_RDWR: timerfd, signalfd, pidfd and fanotify files are
//!   O_RDWR (Linux timerfd_create, do_signalfd4, pidfs_alloc_file,
//!   fanotify_init), as F_GETFL shows, and a write to one is EINVAL (no
//!   write operation, or too short a fanotify response), not EBADF
//! - FIONBIO_SETFL_RACE: FIONBIO changes O_NONBLOCK alone (Linux
//!   ioctl_fionbio, under f_lock): run against F_SETFL on the same open
//!   file from another process, it never brings back or drops O_APPEND

use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::SigAction;

use hk_syscall::{
    AF_INET, F_GETFD, F_GETFL, F_SETFL, FIONBIO, FIONREAD, O_NONBLOCK, SA_RESTART, SA_RESTORER,
    SHUT_WR, SIGPIPE, SIGUSR1, SIOCOUTQ, SO_ERROR, SO_RCVTIMEO, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_STREAM, sys_accept, sys_accept4, sys_exit, sys_fcntl, sys_fork,
    sys_getppid, sys_ioctl, sys_kill, sys_listen, sys_pipe, sys_read, sys_rt_sigaction,
    sys_setsockopt, sys_shutdown, sys_socket, sys_socketpair, sys_wait4, sys_write,
};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::sk::*;

const POLLIN: i16 = 1;
const POLLOUT: i16 = 4;
const POLLRDHUP: i16 = 0x2000;

pub fn run_tests() {
    crate::helpers::println(b"=== Non-blocking / Timeout Tests ===");
    test_fcntl_nonblock();
    anon_rdwr();
    test_fionbio();
    test_fionbio_race();
    test_sock_nonblock();
    test_rcvtimeo();
    test_signals();
    test_fionread();
    test_epipe();
    test_tcp_accept();
    test_tcp_recv_flags();
    test_tcp_rdhup();
    test_tcp_nb_connect();
    test_eof_after_data();
}

fn anon_rdwr() {
    const O_ACCMODE: i64 = 3;
    const O_RDWR: i64 = 2;
    const EINVAL: i64 = -22;
    let mut t = T::new(b"ANONFD_RDWR");
    let mask = 1u64 << (SIGUSR1 - 1);
    let fds: [(&[u8], i64); 4] = [
        (
            b"timerfd",
            hk_syscall::sys_timerfd_create(hk_syscall::CLOCK_MONOTONIC, 0),
        ),
        (b"signalfd", hk_syscall::sys_signalfd4(-1, &mask, 8, 0)),
        (
            b"pidfd",
            hk_syscall::sys_pidfd_open(hk_syscall::sys_getpid() as i32, 0),
        ),
        (b"fanotify", hk_syscall::sys_fanotify_init(0, 0)),
    ];
    for (name, fd) in fds {
        if !t.ok(name, fd >= 0, fd) {
            continue;
        }
        t.eq(name, sys_fcntl(fd as i32, F_GETFL, 0) & O_ACCMODE, O_RDWR);
        t.eq(name, sys_write(fd as u64, &[0u8; 1]), EINVAL);
        hk_syscall::sys_close(fd as u64);
    }
    t.done();
}

/// fcntl(O_NONBLOCK) on and off takes effect on the next call
fn test_fcntl_nonblock() {
    let mut t = T::new(b"NONBLOCK_FCNTL");
    let (fd, _) = udp_lo();
    let fl = sys_fcntl(fd, F_GETFL, 0);
    t.eq(
        b"F_SETFL",
        sys_fcntl(fd, F_SETFL, (fl as u64) | u64::from(O_NONBLOCK)),
        0,
    );
    let mut buf = [0u8; 4];
    t.eq(b"EAGAIN", recv(fd, &mut buf, 0), EAGAIN);
    sys_fcntl(fd, F_SETFL, fl as u64);
    set_timeo(fd, 100);
    t.eq(b"blocking again (timeout)", recv(fd, &mut buf, 0), EAGAIN);
    close(fd);
    t.done();
}

/// FIONBIO sets the file's O_NONBLOCK
fn test_fionbio() {
    let mut t = T::new(b"NONBLOCK_FIONBIO");
    let (fd, _) = udp_lo();
    let one = 1i32;
    t.eq(b"ioctl", sys_ioctl(fd, FIONBIO, &one), 0);
    t.ok(
        b"F_GETFL",
        sys_fcntl(fd, F_GETFL, 0) & i64::from(O_NONBLOCK) != 0,
        0,
    );
    let mut buf = [0u8; 4];
    t.eq(b"EAGAIN", recv(fd, &mut buf, 0), EAGAIN);
    close(fd);
    t.done();
}

/// A child flips O_NONBLOCK with FIONBIO on the pipe end this process
/// sets and clears O_APPEND on with F_SETFL: each F_GETFL shows the
/// O_APPEND just set
fn test_fionbio_race() {
    const O_APPEND: u64 = 0o2000;
    const ROUNDS: u32 = 300_000;
    let mut t = T::new(b"FIONBIO_SETFL_RACE");
    let mut p = [0i32; 2];
    t.eq(b"pipe", sys_pipe(&mut p), 0);
    let fd = p[1];
    let pid = sys_fork();
    if pid == 0 {
        let (on, off) = (1i32, 0i32);
        loop {
            sys_ioctl(fd, FIONBIO, &on);
            sys_ioctl(fd, FIONBIO, &off);
        }
    }
    let mut lost = 0i64;
    for i in 0..ROUNDS {
        let want = if i % 2 == 0 { O_APPEND } else { 0 };
        sys_fcntl(fd, F_SETFL, want);
        let got = sys_fcntl(fd, F_GETFL, 0) as u64 & O_APPEND;
        if got != want {
            lost += 1;
        }
    }
    sys_kill(pid, 9);
    sys_wait4(pid, None, 0, None);
    close(p[0]);
    close(p[1]);
    t.eq(b"O_APPEND changes lost", lost, 0);
    t.done();
}

/// SOCK_NONBLOCK|SOCK_CLOEXEC at creation
fn test_sock_nonblock() {
    let mut t = T::new(b"NONBLOCK_SOCK_FLAGS");
    let fd = sys_socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) as i32;
    t.ok(
        b"O_NONBLOCK",
        sys_fcntl(fd, F_GETFL, 0) & i64::from(O_NONBLOCK) != 0,
        0,
    );
    t.eq(b"FD_CLOEXEC", sys_fcntl(fd, F_GETFD, 0), 1);
    close(fd);
    t.done();
}

fn set_timeo(fd: i32, ms: u64) {
    let tv = [(ms / 1000) as i64, ((ms % 1000) * 1000) as i64];
    sys_setsockopt(fd, SO_RCVTIMEO, &tv);
}

/// SO_RCVTIMEO: a blocking recv gives up with EAGAIN after ~300 ms
fn test_rcvtimeo() {
    let mut t = T::new(b"NONBLOCK_RCVTIMEO");
    let (fd, _) = udp_lo();
    set_timeo(fd, 300);
    let t0 = now_ms();
    let mut buf = [0u8; 4];
    let r = recv(fd, &mut buf, 0);
    let dt = now_ms() - t0;
    t.eq(b"EAGAIN", r, EAGAIN);
    t.ok(b"elapsed", (290..1500).contains(&dt), dt as i64);
    close(fd);
    t.done();
}

static HITS: AtomicU32 = AtomicU32::new(0);

pub(crate) extern "C" fn on_sig(_s: i32) {
    HITS.store(HITS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

pub(crate) fn sigaction(sig: u32, act: SigAction) {
    sys_rt_sigaction(sig, Some(&act), None);
}

/// Child: after 150 ms signal the parent; after 300 ms send it a datagram
fn signal_then_send(port: u16) -> ! {
    sleep_ms(150);
    sys_kill(sys_getppid(), SIGUSR1);
    sleep_ms(150);
    let fd = udp();
    send_to(fd, b"late", LO, port, 0);
    sys_exit(0)
}

/// One blocking recv while a child signals and then sends
fn recv_with_signal(flags: u64, timeo_ms: u64) -> i64 {
    let (fd, p) = udp_lo();
    if timeo_ms != 0 {
        set_timeo(fd, timeo_ms);
    }
    sigaction(SIGUSR1, SigAction::new(on_sig, flags));
    let pid = sys_fork();
    if pid == 0 {
        signal_then_send(p);
    }
    let mut buf = [0u8; 8];
    let r = recv(fd, &mut buf, 0);
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    sigaction(SIGUSR1, SigAction::DFL.with(SA_RESTORER));
    close(fd);
    r
}

/// Signals: EINTR without SA_RESTART; restarted with SA_RESTART (the
/// later datagram is returned); EINTR with SA_RESTART when SO_RCVTIMEO
/// is set (Linux sock_intr_errno)
fn test_signals() {
    let mut t = T::new(b"NONBLOCK_EINTR");
    HITS.store(0, Ordering::Relaxed);
    t.eq(b"no SA_RESTART", recv_with_signal(0, 0), EINTR);
    t.eq(b"SA_RESTART", recv_with_signal(SA_RESTART, 0), 4);
    t.eq(
        b"SA_RESTART + timeout",
        recv_with_signal(SA_RESTART, 5000),
        EINTR,
    );
    t.eq(b"handler runs", i64::from(HITS.load(Ordering::Relaxed)), 3);
    t.done();
}

/// FIONREAD: UDP = first datagram's size, TCP = queued bytes;
/// SIOCOUTQ is 0 once sent
fn test_fionread() {
    let mut t = T::new(b"NONBLOCK_FIONREAD");
    let (a, _) = udp_lo();
    let (b, pb) = udp_lo();
    send_to(a, &[1u8; 10], LO, pb, 0);
    send_to(a, &[2u8; 20], LO, pb, 0);
    let mut v = -1i32;
    t.eq(b"ioctl", sys_ioctl(b, FIONREAD, &mut v), 0);
    t.eq(b"udp first", i64::from(v), 10);
    sys_ioctl(a, SIOCOUTQ, &mut v);
    t.eq(b"outq", i64::from(v), 0);
    close(a);
    close(b);
    let (l, c, s) = tcp_pair();
    send(c, b"0123456", 0);
    sleep_ms(50);
    sys_ioctl(s, FIONREAD, &mut v);
    t.eq(b"tcp bytes", i64::from(v), 7);
    for f in [l, c, s] {
        close(f);
    }
    t.done();
}

/// A connected TCP pair over lo: (listener, client, server side)
fn tcp_pair() -> (i32, i32, i32) {
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 4);
    let c = tcp();
    connect(c, LO, port(l));
    let s = sys_accept(l) as i32;
    (l, c, s)
}

/// Sending after SHUT_WR: EPIPE; SIGPIPE kills unless MSG_NOSIGNAL or
/// SIGPIPE is ignored (checked in children: init ignores SIGPIPE)
fn test_epipe() {
    let mut t = T::new(b"NONBLOCK_EPIPE");
    let pid = sys_fork();
    if pid == 0 {
        let (_l, c, _s) = tcp_pair();
        sys_shutdown(c, SHUT_WR);
        if send(c, b"x", MSG_NOSIGNAL) != EPIPE {
            sys_exit(1);
        }
        sigaction(SIGPIPE, SigAction::IGN.with(SA_RESTORER));
        if send(c, b"x", 0) != EPIPE {
            sys_exit(2);
        }
        sigaction(SIGPIPE, SigAction::DFL.with(SA_RESTORER));
        send(c, b"x", 0);
        sys_exit(3);
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(
        b"killed by SIGPIPE",
        i64::from(st & 0x7f),
        i64::from(SIGPIPE),
    );
    t.done();
}

/// Non-blocking accept: EAGAIN, then POLLIN on the listener once a
/// connection is pending; accept4 flags land on the new descriptor
fn test_tcp_accept() {
    let mut t = T::new(b"NONBLOCK_ACCEPT");
    let l = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    bind(l, LO, 0);
    sys_listen(l, 4);
    t.eq(b"EAGAIN", sys_accept(l), EAGAIN);
    t.eq(b"poll idle", poll1(l, POLLIN, 0).0, 0);
    let c = tcp();
    connect(c, LO, port(l));
    let (n, ev) = poll1(l, POLLIN, 2000);
    t.ok(b"poll ready", n == 1 && ev & POLLIN != 0, i64::from(ev));
    t.eq(b"accept4 bad flags", sys_accept4(l, 1), EINVAL);
    let s = sys_accept4(l, SOCK_NONBLOCK | SOCK_CLOEXEC) as i32;
    t.ok(b"accept4", s >= 0, i64::from(s));
    t.ok(
        b"new O_NONBLOCK",
        sys_fcntl(s, F_GETFL, 0) & i64::from(O_NONBLOCK) != 0,
        0,
    );
    t.eq(b"new FD_CLOEXEC", sys_fcntl(s, F_GETFD, 0), 1);
    for f in [l, c, s] {
        close(f);
    }
    t.done();
}

/// TCP receive flags: MSG_PEEK leaves data queued; MSG_WAITALL waits
/// for the whole request across several sends (from a child)
fn test_tcp_recv_flags() {
    let mut t = T::new(b"NONBLOCK_TCP_RECV_FLAGS");
    let (l, c, s) = tcp_pair();
    send(c, b"abcd", 0);
    sleep_ms(20);
    let mut buf = [0u8; 16];
    t.eq(b"peek", recv(s, &mut buf, MSG_PEEK), 4);
    t.eq(b"after peek", recv(s, &mut buf, 0), 4);
    let pid = sys_fork();
    if pid == 0 {
        for chunk in [b"0123", b"4567", b"89ab"] {
            sleep_ms(50);
            send(c, chunk, 0);
        }
        sys_exit(0);
    }
    let n = recv(s, &mut buf[..12], MSG_WAITALL);
    t.ok(b"waitall", n == 12 && &buf[..12] == b"0123456789ab", n);
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    for f in [l, c, s] {
        close(f);
    }
    t.done();
}

/// After the peer's SHUT_WR: POLLIN|POLLRDHUP and recv returns 0
fn test_tcp_rdhup() {
    let mut t = T::new(b"NONBLOCK_TCP_RDHUP");
    let (l, c, s) = tcp_pair();
    sys_shutdown(c, SHUT_WR);
    let (n, ev) = poll1(s, POLLIN | POLLRDHUP, 2000);
    t.ok(
        b"poll",
        n == 1 && ev & POLLIN != 0 && ev & POLLRDHUP != 0,
        i64::from(ev),
    );
    let mut buf = [0u8; 4];
    t.eq(b"eof", recv(s, &mut buf, 0), 0);
    t.ok(b"writable", poll1(s, POLLOUT, 0).1 & POLLOUT != 0, 0);
    for f in [l, c, s] {
        close(f);
    }
    t.done();
}

/// Non-blocking connect to a listener: EINPROGRESS (or done at once),
/// then POLLOUT and SO_ERROR 0; the next connect reports completion (0),
/// then EISCONN
fn test_tcp_nb_connect() {
    let mut t = T::new(b"NONBLOCK_CONNECT");
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 4);
    let c = sys_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) as i32;
    let r = connect(c, LO, port(l));
    t.ok(b"connect", r == 0 || r == EINPROGRESS, r);
    let (n, ev) = poll1(c, POLLOUT, 2000);
    t.ok(b"pollout", n == 1 && ev & POLLOUT != 0, i64::from(ev));
    t.eq(b"SO_ERROR", i64::from(getint(c, SO_ERROR).1), 0);
    // Linux SS_CONNECTING: the next connect reports success, then EISCONN
    if r == EINPROGRESS {
        t.eq(b"completion", connect(c, LO, port(l)), 0);
    }
    t.eq(b"again", connect(c, LO, port(l)), EISCONN);
    close(c);
    close(l);
    t.done();
}

/// Rounds per channel kind of NONBLOCK_EOF_AFTER_DATA
const EOF_ROUNDS: usize = 64;

/// A reader spinning in non-blocking reads as the writer writes one
/// byte and closes gets the byte, then EOF: never EOF first (pipe,
/// AF_UNIX stream, TCP loopback). Linux decides EOF with the queue
/// empty under one lock (pipe->mutex, unix_state_lock, lock_sock).
fn test_eof_after_data() {
    let mut t = T::new(b"NONBLOCK_EOF_AFTER_DATA");
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 4);
    let kinds: [&[u8]; 3] = [b"pipe", b"unix", b"tcp"];
    for (k, why) in kinds.iter().enumerate() {
        for _ in 0..EOF_ROUNDS {
            let r = eof_round(k, l);
            if !t.eq(why, r, 1) {
                break;
            }
        }
    }
    close(l);
    t.done();
}

/// A connected (reader, writer) pair of kind `k` (0 pipe, 1 AF_UNIX
/// stream, 2 TCP through listener `l`)
fn eof_pair(k: usize, l: i32) -> (i32, i32) {
    let mut p = [0i32; 2];
    match k {
        0 => {
            sys_pipe(&mut p);
            (p[0], p[1])
        }
        1 => {
            let mut sv = [0i32; 2];
            sys_socketpair(hk_syscall::AF_UNIX, SOCK_STREAM, 0, &mut sv);
            (sv[0], sv[1])
        }
        _ => {
            let c = tcp();
            connect(c, LO, port(l));
            (sys_accept(l) as i32, c)
        }
    }
}

/// One round: 1 = the byte, then EOF; 0 = EOF first; else the error
fn eof_round(k: usize, l: i32) -> i64 {
    let (r, w) = eof_pair(k, l);
    let mut go = [0i32; 2];
    sys_pipe(&mut go);
    let pid = sys_fork();
    if pid == 0 {
        close(r);
        close(go[1]);
        let mut b = [0u8; 1];
        sys_read(go[0] as u64, &mut b);
        sys_write(w as u64, b"x");
        close(w);
        sys_exit(0);
    }
    close(w);
    close(go[0]);
    let fl = sys_fcntl(r, F_GETFL, 0) as u64;
    sys_fcntl(r, F_SETFL, fl | u64::from(O_NONBLOCK));
    sys_write(go[1] as u64, b"g");
    let mut b = [0u8; 2];
    let t0 = now_ms();
    let mut got = loop {
        let n = sys_read(r as u64, &mut b);
        if n != EAGAIN || now_ms() - t0 > 10_000 {
            break n;
        }
    };
    if got == 1 {
        // EOF follows (the close may still be on its way)
        sys_fcntl(r, F_SETFL, fl);
        let n = sys_read(r as u64, &mut b);
        if n != 0 {
            got = if n < 0 { n } else { 100 + n };
        }
    }
    close(go[1]);
    close(r);
    sys_wait4(pid as i64, None, 0, None);
    got
}
