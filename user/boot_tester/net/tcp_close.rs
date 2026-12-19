//! Releasing lingering TCP sockets (hk and Linux): a close or dup2
//! whose SO_LINGER wait blocks never stalls other tasks sharing the
//! descriptor table (CLONE_FILES); an exiting process never lingers.
//! And what a poller on another CPU sees of a connection's reset.

use core::sync::atomic::{AtomicI32, Ordering};

use hk_syscall::{
    sys_clone, sys_close, sys_exit, sys_fcntl, sys_fork, sys_listen, sys_pipe, sys_read, sys_write,
};

use crate::harness::T;
use crate::helpers::msleep;
use crate::net::sk::*;
use crate::net::tcp_xfer::{accept, set_timeo, wait_child};

const CLONE_FILES: u64 = 0x400;
const SIGCHLD: u64 = 17;
const F_DUPFD: i32 = 0;
/// SO_LINGER {1, LINGER_S}
const LINGER_S: i32 = 5;

pub fn run_tests() {
    crate::helpers::println(b"=== TCP Close Tests ===");
    test_close_linger();
    test_linger_forever();
    test_dup2_linger();
    test_exit_linger();
    test_linger_not_orphan();
    test_reset_poll_err();
}

/// The child of test_reset_poll_err: for each round, poll the shared
/// descriptor `sh[1]` (odd rounds asleep, even ones spinning) until it
/// hangs up; the events seen go to `sh[3]`
fn reset_poller(sh: &[AtomicI32], rounds: i32) -> ! {
    for r in 1..=rounds {
        while sh[0].load(Ordering::Acquire) != r {
            hk_syscall::sys_sched_yield();
        }
        let fd = sh[1].load(Ordering::Acquire);
        let ms = if r % 2 == 1 { 5000 } else { 0 };
        sh[2].store(r, Ordering::Release);
        let t0 = now_ms();
        let ev = loop {
            let (n, ev) = poll1(fd, 0, ms);
            if n != 0 || now_ms() - t0 > 5000 {
                break ev;
            }
        };
        sh[3].store(i32::from(ev), Ordering::Release);
        sh[4].store(r, Ordering::Release);
    }
    sys_exit(0);
}

/// A reset publishes the error before the hangup (Linux
/// tcp_done_with_error: sk_err, smp_wmb, then tcp_done): no poller sees
/// POLLHUP without POLLERR, and SO_ERROR is there for it
fn test_reset_poll_err() {
    const ROUNDS: i32 = 2000;
    let mut t = T::new(b"TCP_RESET_POLL_ERR");
    let m = hk_syscall::sys_mmap(
        0,
        4096,
        hk_syscall::PROT_READ | hk_syscall::PROT_WRITE,
        hk_syscall::MAP_SHARED | hk_syscall::MAP_ANONYMOUS,
        -1,
        0,
    );
    // SAFETY: a fresh zeroed MAP_SHARED page, never unmapped: five i32s
    // of it are only used as atomics
    let sh = unsafe { core::slice::from_raw_parts(m as *const AtomicI32, 5) };
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 4);
    let pid = sys_clone(CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if pid == 0 {
        reset_poller(sh, ROUNDS);
    }
    let wait = |i: usize, r: i32| {
        while sh[i].load(Ordering::Acquire) != r {
            hk_syscall::sys_sched_yield();
        }
    };
    let (mut bad, mut ev) = (0i64, 0);
    for r in 1..=ROUNDS {
        let c = tcp();
        connect(c, LO, port(l));
        let s = accept(l);
        sh[1].store(c, Ordering::Release);
        sh[0].store(r, Ordering::Release);
        wait(2, r);
        let lg = [1i32, 0];
        hk_syscall::sys_setsockopt(s, SOL_SOCKET, SO_LINGER, lg.as_ptr() as *const u8, 8);
        close(s);
        wait(4, r);
        let e = sh[3].load(Ordering::Acquire);
        // POLLERR; POLLHUP too unless the poll fell between the two
        if e & 0x8 == 0 {
            bad += 1;
            ev = e;
        }
        t.eq(
            b"SO_ERROR",
            getint(c, SOL_SOCKET, SO_ERROR).1 as i64,
            -ECONNRESET,
        );
        close(c);
    }
    wait_child(pid);
    close(l);
    t.ok(b"rounds without POLLERR", bad == 0, bad);
    t.eq(b"events of the last one", ev as i64, 0);
    t.done();
}

/// A listener whose connections get a small receive buffer
fn small_listener() -> i32 {
    let l = tcp();
    setint(l, SOL_SOCKET, SO_RCVBUF, 4096);
    bind(l, LO, 0);
    sys_listen(l, 4);
    l
}

/// Connect to `l` and fill the connection (the server never reads),
/// so FIN waits behind unacknowledged data; SO_LINGER {1, LINGER_S}
fn stuck_client(l: i32) -> i32 {
    let c = tcp();
    setint(c, SOL_SOCKET, SO_SNDBUF, 4096);
    set_timeo(c, 10_000);
    connect(c, LO, port(l));
    let buf = [0x5au8; 1024];
    let t0 = now_ms();
    while send(c, &buf, MSG_DONTWAIT) > 0 && now_ms() - t0 < 5000 {}
    // Let the window close (the last segments reach the peer)
    msleep(50);
    let lg = [1i32, LINGER_S];
    hk_syscall::sys_setsockopt(c, SOL_SOCKET, SO_LINGER, lg.as_ptr() as *const u8, 8);
    c
}

/// A connection whose client end cannot finish closing: (listener,
/// client, server)
fn stuck_conn() -> (i32, i32, i32) {
    let l = small_listener();
    let c = stuck_client(l);
    (l, c, accept(l))
}

/// A task sharing our descriptor table: once `go` is readable it waits
/// 300 ms (the parent is in its blocking close by then), then times 50
/// dup/close rounds; exit 0 if they took under 1.5 s
fn sibling(go: i32) -> i64 {
    let pid = sys_clone(CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if pid != 0 {
        return pid;
    }
    let mut b = [0u8; 1];
    sys_read(go as u64, b.as_mut_ptr(), 1);
    msleep(300);
    let t0 = now_ms();
    for _ in 0..50 {
        let fd = sys_fcntl(go, F_DUPFD, 0);
        if fd < 0 {
            sys_exit(2);
        }
        sys_close(fd as u64);
    }
    sys_exit(if now_ms() - t0 < 1500 { 0 } else { 1 });
}

/// Run `release` on the client of a stuck connection while a CLONE_FILES
/// sibling uses the table; returns (release result, its ms, sibling
/// status, client fd)
fn with_sibling(release: impl FnOnce(i32) -> i64) -> (i64, u64, i32, i32) {
    let (l, c, s) = stuck_conn();
    let mut p = [-1i32; 2];
    sys_pipe(p.as_mut_ptr());
    let pid = sibling(p[0]);
    sys_write(p[1] as u64, b"g".as_ptr(), 1);
    let t0 = now_ms();
    let r = release(c);
    let ms = now_ms() - t0;
    let st = wait_child(pid);
    close(p[0]);
    close(p[1]);
    close(s);
    close(l);
    (r, ms, st, c)
}

/// close() of a lingering socket blocks for the linger time (Linux
/// sk_stream_wait_close) without holding the descriptor table: the
/// sibling's dup/close calls finish meanwhile
fn test_close_linger() {
    let mut t = T::new(b"TCP_CLOSE_LINGER_SIBLING");
    let (r, ms, st, _) = with_sibling(|c| sys_close(c as u64));
    t.eq(b"close", r, 0);
    t.eq(b"sibling not blocked", st as i64, 0);
    t.ok(b"lingered", ms >= 3000 && ms < 15_000, ms as i64);
    t.done();
}

/// dup2 over a lingering socket releases it like close (Linux do_dup2
/// -> filp_close after unlocking the table)
fn test_dup2_linger() {
    let mut t = T::new(b"TCP_DUP2_LINGER_SIBLING");
    let mut q = [-1i32; 2];
    sys_pipe(q.as_mut_ptr());
    let (r, ms, st, c) = with_sibling(|c| dup2(q[0], c));
    t.ok(b"dup2", r >= 0 && r as i32 == c, r);
    t.eq(b"sibling not blocked", st as i64, 0);
    t.ok(b"lingered", ms >= 3000 && ms < 15_000, ms as i64);
    t.eq(
        b"not a socket now",
        getint(c, SOL_SOCKET, SO_TYPE).0,
        ENOTSOCK,
    );
    close(c);
    close(q[0]);
    close(q[1]);
    t.done();
}

/// _exit with a lingering socket does not wait (Linux inet_release
/// skips the linger time under PF_EXITING): the child is reaped at once
fn test_exit_linger() {
    let mut t = T::new(b"TCP_EXIT_NO_LINGER");
    let l = small_listener();
    let mut p = [-1i32; 2];
    sys_pipe(p.as_mut_ptr());
    let pid = sys_fork();
    if pid == 0 {
        let _c = stuck_client(l);
        sys_write(p[1] as u64, b"x".as_ptr(), 1);
        sys_exit(0);
    }
    set_timeo(l, 10_000);
    let s = accept(l);
    let mut b = [0u8; 1];
    t.eq(b"ready", sys_read(p[0] as u64, b.as_mut_ptr(), 1), 1);
    let t0 = now_ms();
    let st = wait_child(pid);
    let ms = now_ms() - t0;
    t.eq(b"status", st as i64, 0);
    t.ok(b"prompt exit", ms < 2000, ms as i64);
    close(s);
    close(p[0]);
    close(p[1]);
    close(l);
    t.done();
}

/// A negative l_linger waits without limit (Linux sk_setsockopt: an
/// unsigned long of seconds), it does not abort: the peer reads all and
/// the end of the stream
fn test_linger_forever() {
    let mut t = T::new(b"TCP_LINGER_NEGATIVE");
    let l = tcp();
    bind(l, LO, 0);
    sys_listen(l, 1);
    let c = tcp();
    t.eq(b"connect", connect(c, LO, port(l)), 0);
    let s = hk_syscall::sys_accept(l, core::ptr::null_mut(), core::ptr::null_mut()) as i32;
    let v = [1i32, -1];
    let r = hk_syscall::sys_setsockopt(c, SOL_SOCKET, SO_LINGER, v.as_ptr() as *const u8, 8);
    t.eq(b"set", r, 0);
    t.eq(b"send", send(c, b"abc", 0), 3);
    close(c);
    let mut b = [0u8; 8];
    t.eq(b"data", recv(s, &mut b, 0), 3);
    t.eq(b"end", recv(s, &mut b, 0), 0);
    close(s);
    close(l);
    t.done();
}

/// A close that lingers is no orphan until the linger time is over
/// (Linux __tcp_close: tcp_orphan_count_inc after sk_stream_wait_close)
fn test_linger_not_orphan() {
    let orphans = || {
        crate::net::sockstat::Stat::read()
            .and_then(|s| s.get(b"TCP:", b"orphan"))
            .unwrap_or(-1)
    };
    let mut t = T::new(b"TCP_LINGER_NOT_ORPHAN");
    let mut p = [-1i32; 2];
    sys_pipe(p.as_mut_ptr());
    let pid = sys_fork();
    if pid == 0 {
        let (_l, c, _s) = stuck_conn();
        sys_write(p[1] as u64, b"x".as_ptr(), 1);
        let t0 = now_ms();
        close(c);
        sys_exit(u64::from(now_ms() - t0 < 3000));
    }
    let mut b = [0u8; 1];
    sys_read(p[0] as u64, b.as_mut_ptr(), 1);
    let before = orphans();
    msleep(500);
    // Others may end meanwhile
    let during = orphans();
    t.ok(b"sockstat", before >= 0, before);
    t.ok(
        b"orphans while lingering",
        during <= before,
        during - before,
    );
    t.eq(b"lingered", wait_child(pid) as i64, 0);
    close(p[0]);
    close(p[1]);
    t.done();
}

#[cfg(target_arch = "x86_64")]
fn dup2(old: i32, new: i32) -> i64 {
    hk_syscall::sys_dup2(old, new)
}

/// aarch64 has no dup2: dup3 shares its replace path
#[cfg(not(target_arch = "x86_64"))]
fn dup2(old: i32, new: i32) -> i64 {
    hk_syscall::sys_dup3(old, new, 0)
}
