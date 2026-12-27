//! Poll/Select tests
//!
//! Tests:
//! - Test poll() basic functionality with pipes
//! - POLL_PIPE_HUP_DATA: a pipe's read end whose writers are gone reads
//!   POLLHUP also while data is buffered (Linux pipe_poll), with
//!   POLLIN until it is drained; epoll reports the same
//! - POLL_WAKE_KEY: a task in poll for writing on a socket whose send
//!   side is full is not woken by data arriving on it, and one in poll
//!   or select for reading is not woken by room to write (Linux
//!   pollwake: a wakeup whose key names none of the entry's events is
//!   none); its voluntary context switches stand still meanwhile, and
//!   the awaited event ends the wait
//! - Test poll() timeout behavior (immediate, short timeout)
//! - Test poll() POLLNVAL for bad fd
//! - Test select() basic functionality with pipes
//! - Test select() timeout behavior
//! - Test ppoll() with NULL sigmask
//! - Test pselect6() with NULL sigmask

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use hk_syscall::Anon;
use hk_syscall::{
    FdSet, POLLIN, POLLNVAL, POLLOUT, PollFd, Timespec, Timeval, sys_close, sys_pipe2, sys_poll,
    sys_ppoll, sys_pselect6, sys_read, sys_select, sys_write,
};

/// Run all poll/select tests
pub fn run_tests() {
    test_poll_pipe_readable();
    test_poll_hup_data();
    test_poll_events_zero_hup_err();
    test_poll_timeout_zero();
    test_poll_bad_fd();
    test_poll_write_ready();
    test_select_pipe_readable();
    test_select_timeout_zero();
    test_select_sets();
    wake_key();
    test_ppoll_null_sigmask();
    test_ppoll_with_timeout();
    test_pselect6_null_sigmask();
    report_nfds(in_child_nfds());
}

/// poll takes up to RLIMIT_NOFILE entries (EINVAL past it), select any
/// nfds up to the table's size (Linux do_sys_poll, core_sys_select);
/// both past the old fixed 1024. In a child that raises RLIMIT_NOFILE
fn in_child_nfds() -> i64 {
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        hk_syscall::sys_exit(nfds_check() as u64);
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, Some(&mut st), 0, None);
    if st & 0x7f != 0 {
        80
    } else {
        i64::from((st >> 8) & 0xff)
    }
}

fn nfds_check() -> i64 {
    const RLIMIT_NOFILE: u32 = 7;
    const N: usize = 4097;
    let lim = hk_syscall::RLimit {
        rlim_cur: 4096,
        rlim_max: 4096,
    };
    if hk_syscall::sys_setrlimit(RLIMIT_NOFILE, &lim) != 0 {
        return 1;
    }
    let efd = hk_syscall::sys_eventfd2(1, 0) as i32;
    let size = core::mem::size_of::<PollFd>();
    let (0.., Ok(mut buf)) = (efd, Anon::new(N * size)) else {
        return 2;
    };
    let fds = buf.slice_mut::<PollFd>(0, N);
    for f in fds.iter_mut() {
        f.fd = -1;
        f.events = 0;
        f.revents = 0;
    }
    fds[1999].fd = efd;
    fds[1999].events = POLLIN;
    if sys_poll(&mut fds[..2000], 0) != 1 {
        return 3;
    }
    if sys_poll(fds, 0) != -22 {
        return 4;
    }
    // select with nfds 2000 and the eventfd at 1500
    if hk_syscall::sys_dup3(efd, 1500, 0) != 1500 {
        return 5;
    }
    let mut set = [0u64; 32];
    set[1500 / 64] |= 1 << (1500 % 64);
    let mut tv = Timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let r = sys_select(2000, Some(&mut set), None, None, Some(&mut tv));
    if r != 1 || set[1500 / 64] & (1 << (1500 % 64)) == 0 {
        return 6;
    }
    0
}

fn report_nfds(step: i64) {
    print(b"POLL_SELECT_NFDS");
    if step == 0 {
        println(b":OK");
    } else {
        fail_num(b":FAIL step ", step);
    }
}

/// Test poll() with a readable pipe
fn test_poll_pipe_readable() {
    // Create pipe
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"POLL_PIPE_READ:FAIL pipe2 returned ", ret);
        return;
    }

    // Write data to pipe to make it readable
    let data = b"x";
    let wret = sys_write(pipefd[1] as u64, &data[..1]);
    if wret != 1 {
        fail_num(b"POLL_PIPE_READ:FAIL write returned ", wret);
        sys_close(pipefd[0] as u64);
        sys_close(pipefd[1] as u64);
        return;
    }

    // Poll for read readiness with timeout=0 (immediate)
    let mut fds = [PollFd::new(pipefd[0], POLLIN)];
    let ret = sys_poll(&mut fds, 0);

    if ret == 1 && (fds[0].revents & POLLIN) != 0 {
        pass(b"POLL_PIPE_READ");
    } else {
        print(b"POLL_PIPE_READ:FAIL ret=");
        print_num(ret);
        print(b" revents=");
        print_num(i64::from(fds[0].revents));
        println(b"");
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// The read end of a pipe with data left and no writer
fn test_poll_hup_data() {
    use hk_syscall::{EPOLLHUP, EPOLLIN, EpollEvent, POLLHUP};
    let mut t = crate::harness::T::new(b"POLL_PIPE_HUP_DATA");
    let mut p = [0i32; 2];
    t.eq(b"pipe2", sys_pipe2(&mut p, 0), 0);
    t.eq(b"write", sys_write(p[1] as u64, b"x"), 1);
    let poll = |fd: i32| {
        let mut fds = [PollFd::new(fd, POLLIN)];
        let n = sys_poll(&mut fds, 0);
        (n, i64::from(fds[0].revents))
    };
    t.eq(b"writer open", poll(p[0]).1, i64::from(POLLIN));
    sys_close(p[1] as u64);
    let (n, ev) = poll(p[0]);
    t.eq(b"poll ready", n, 1);
    t.eq(b"data and hup", ev, i64::from(POLLIN | POLLHUP));
    let ep = hk_syscall::sys_epoll_create1(0) as i32;
    let want = EpollEvent {
        events: EPOLLIN,
        data: 5,
    };
    t.eq(
        b"epoll add",
        hk_syscall::sys_epoll_ctl(ep, 1, p[0], Some(&want)),
        0,
    );
    let mut got = [EpollEvent { events: 0, data: 0 }; 1];
    t.eq(
        b"epoll wait",
        hk_syscall::sys_epoll_wait(ep, &mut got, 0),
        1,
    );
    let events = got[0].events;
    t.eq(
        b"epoll events",
        i64::from(events),
        i64::from(EPOLLIN | EPOLLHUP),
    );
    sys_close(ep as u64);
    let mut b = [0u8; 4];
    t.eq(b"read", sys_read(p[0] as u64, &mut b), 1);
    t.eq(b"drained", poll(p[0]).1, i64::from(POLLHUP));
    sys_close(p[0] as u64);
    t.done();
}

/// Test poll() with timeout=0 on non-ready fd
fn test_poll_timeout_zero() {
    // Create pipe (no data written, so not readable)
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"POLL_TIMEOUT_ZERO:FAIL pipe2 returned ", ret);
        return;
    }

    // Poll with timeout=0 should return 0 immediately
    let mut fds = [PollFd::new(pipefd[0], POLLIN)];
    let ret = sys_poll(&mut fds, 0);

    if ret == 0 {
        pass(b"POLL_TIMEOUT_ZERO");
    } else {
        fail_num(b"POLL_TIMEOUT_ZERO:FAIL expected 0, got ", ret);
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// Test poll() with bad fd returns POLLNVAL
fn test_poll_bad_fd() {
    // Poll on fd 9999 which should be invalid
    let mut fds = [PollFd::new(9999, POLLIN)];
    let ret = sys_poll(&mut fds, 0);

    // poll returns 1 (one fd with events) and sets POLLNVAL
    if ret == 1 && (fds[0].revents & POLLNVAL) != 0 {
        pass(b"POLL_BAD_FD");
    } else {
        print(b"POLL_BAD_FD:FAIL ret=");
        print_num(ret);
        print(b" revents=");
        print_num(i64::from(fds[0].revents));
        println(b"");
    }
}

/// Test poll() for write readiness on pipe
fn test_poll_write_ready() {
    // Create pipe
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"POLL_WRITE_READY:FAIL pipe2 returned ", ret);
        return;
    }

    // Write end should be immediately writable (buffer not full)
    let mut fds = [PollFd::new(pipefd[1], POLLOUT)];
    let ret = sys_poll(&mut fds, 0);

    if ret == 1 && (fds[0].revents & POLLOUT) != 0 {
        pass(b"POLL_WRITE_READY");
    } else {
        print(b"POLL_WRITE_READY:FAIL ret=");
        print_num(ret);
        print(b" revents=");
        print_num(i64::from(fds[0].revents));
        println(b"");
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// poll(events = 0) ignores POLLIN/POLLOUT but still reports POLLHUP/POLLERR
/// (Linux do_pollfd: filter = events | POLLERR | POLLHUP).
fn test_poll_events_zero_hup_err() {
    let mut t = crate::harness::T::new(b"POLL_EVENTS_ZERO_HUP_ERR");
    let mut p = [0i32; 2];
    t.eq(b"pipe1", sys_pipe2(&mut p, 0), 0);
    // Write data: events=0 must not trigger POLLIN
    t.eq(b"write", sys_write(p[1] as u64, b"x"), 1);
    let mut fds = [PollFd::new(p[0], 0)];
    t.eq(b"read open no event", sys_poll(&mut fds, 0), 0);
    t.eq(b"read open revents", i64::from(fds[0].revents), 0);
    // Close write end: events=0 must report POLLHUP (without POLLIN)
    sys_close(p[1] as u64);
    t.eq(b"read hup", sys_poll(&mut fds, 0), 1);
    t.eq(
        b"read hup revents",
        i64::from(fds[0].revents),
        i64::from(hk_syscall::POLLHUP),
    );
    sys_close(p[0] as u64);

    // Write end: events=0 ignores POLLOUT while reader is open, reports POLLERR when reader closes
    let mut p2 = [0i32; 2];
    t.eq(b"pipe2", sys_pipe2(&mut p2, 0), 0);
    let mut wfds = [PollFd::new(p2[1], 0)];
    t.eq(b"write open no event", sys_poll(&mut wfds, 0), 0);
    t.eq(b"write open revents", i64::from(wfds[0].revents), 0);
    sys_close(p2[0] as u64);
    t.eq(b"write err", sys_poll(&mut wfds, 0), 1);
    t.eq(
        b"write err revents",
        i64::from(wfds[0].revents),
        i64::from(hk_syscall::POLLERR),
    );
    sys_close(p2[1] as u64);
    t.done();
}

/// Test select() with a readable pipe
fn test_select_pipe_readable() {
    // Create pipe
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"SELECT_PIPE_READ:FAIL pipe2 returned ", ret);
        return;
    }

    // Write data to pipe
    let data = b"y";
    let wret = sys_write(pipefd[1] as u64, &data[..1]);
    if wret != 1 {
        fail_num(b"SELECT_PIPE_READ:FAIL write returned ", wret);
        sys_close(pipefd[0] as u64);
        sys_close(pipefd[1] as u64);
        return;
    }

    // Set up read fd_set
    let mut readfds = FdSet::new();
    readfds.set(pipefd[0]);

    // Select with timeout=0
    let mut timeout = Timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let nfds = pipefd[0] + 1;
    let ret = sys_select(
        nfds,
        Some(&mut readfds.bits),
        None,
        None,
        Some(&mut timeout),
    );

    if ret == 1 && readfds.is_set(pipefd[0]) {
        pass(b"SELECT_PIPE_READ");
    } else {
        print(b"SELECT_PIPE_READ:FAIL ret=");
        print_num(ret);
        print(b" fd0=");
        print_num(i64::from(pipefd[0]));
        print(b" fd1=");
        print_num(i64::from(pipefd[1]));
        print(b" nfds=");
        print_num(i64::from(nfds));
        println(b"");
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// Test select() with timeout=0 on non-ready fd
fn test_select_timeout_zero() {
    // Create pipe (no data)
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"SELECT_TIMEOUT_ZERO:FAIL pipe2 returned ", ret);
        return;
    }

    let mut readfds = FdSet::new();
    readfds.set(pipefd[0]);

    let mut timeout = Timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let nfds = pipefd[0] + 1;
    let ret = sys_select(
        nfds,
        Some(&mut readfds.bits),
        None,
        None,
        Some(&mut timeout),
    );

    // Should return 0 (no fds ready)
    if ret == 0 {
        pass(b"SELECT_TIMEOUT_ZERO");
    } else {
        fail_num(b"SELECT_TIMEOUT_ZERO:FAIL expected 0, got ", ret);
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// Test ppoll() with NULL sigmask
fn test_ppoll_null_sigmask() {
    // Create pipe and write data
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"PPOLL_NULL_SIGMASK:FAIL pipe2 returned ", ret);
        return;
    }

    let data = b"z";
    sys_write(pipefd[1] as u64, &data[..1]);

    // ppoll with timeout=0 and NULL sigmask
    let mut fds = [PollFd::new(pipefd[0], POLLIN)];
    let mut timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ret = sys_ppoll(&mut fds, Some(&mut timeout), None, 0);

    if ret == 1 && (fds[0].revents & POLLIN) != 0 {
        pass(b"PPOLL_NULL_SIGMASK");
    } else {
        print(b"PPOLL_NULL_SIGMASK:FAIL ret=");
        print_num(ret);
        print(b" revents=");
        print_num(i64::from(fds[0].revents));
        println(b"");
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// Test ppoll() with a small timeout
fn test_ppoll_with_timeout() {
    // Create pipe (no data)
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"PPOLL_TIMEOUT:FAIL pipe2 returned ", ret);
        return;
    }

    // ppoll with 1ms timeout, no data - should timeout
    let mut fds = [PollFd::new(pipefd[0], POLLIN)];
    let mut timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000, // 1ms
    };
    let ret = sys_ppoll(&mut fds, Some(&mut timeout), None, 0);

    // Should return 0 (timeout, no fds ready)
    if ret == 0 {
        pass(b"PPOLL_TIMEOUT");
    } else {
        fail_num(b"PPOLL_TIMEOUT:FAIL expected 0, got ", ret);
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// Test pselect6() with NULL sigmask
fn test_pselect6_null_sigmask() {
    // Create pipe and write data
    let mut pipefd = [0i32; 2];
    let ret = sys_pipe2(&mut pipefd, 0);
    if ret < 0 {
        fail_num(b"PSELECT6_NULL_SIGMASK:FAIL pipe2 returned ", ret);
        return;
    }

    let data = b"w";
    let w1 = sys_write(pipefd[1] as u64, &data[..1]);
    if w1 != 1 {
        fail_num(b"PSELECT6_NULL_SIGMASK:FAIL write1 returned ", w1);
        sys_close(pipefd[0] as u64);
        sys_close(pipefd[1] as u64);
        return;
    }

    // Drain the pipe to verify we can read
    let mut buf = [0u8; 1];
    let r1 = sys_read(pipefd[0] as u64, &mut buf);
    if r1 != 1 {
        fail_num(b"PSELECT6_NULL_SIGMASK:FAIL read returned ", r1);
        sys_close(pipefd[0] as u64);
        sys_close(pipefd[1] as u64);
        return;
    }

    // Write again for the actual test
    let w2 = sys_write(pipefd[1] as u64, &data[..1]);
    if w2 != 1 {
        fail_num(b"PSELECT6_NULL_SIGMASK:FAIL write2 returned ", w2);
        sys_close(pipefd[0] as u64);
        sys_close(pipefd[1] as u64);
        return;
    }

    let mut readfds = FdSet::new();
    readfds.set(pipefd[0]);

    let mut timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let nfds = pipefd[0] + 1;
    let ret = sys_pselect6(
        nfds,
        Some(&mut readfds.bits),
        None,
        None,
        Some(&mut timeout),
    );

    if ret == 1 && readfds.is_set(pipefd[0]) {
        pass(b"PSELECT6_NULL_SIGMASK");
    } else {
        print(b"PSELECT6_NULL_SIGMASK:FAIL ret=");
        print_num(ret);
        print(b" fd0=");
        print_num(i64::from(pipefd[0]));
        print(b" fd1=");
        print_num(i64::from(pipefd[1]));
        print(b" nfds=");
        print_num(i64::from(nfds));
        println(b"");
    }

    sys_close(pipefd[0] as u64);
    sys_close(pipefd[1] as u64);
}

/// Linux POLLIN_SET, POLLOUT_SET, POLLEX_SET: a hangup is readable
/// only, an error readable and writable, neither exceptional
fn test_select_sets() {
    let mut t = crate::harness::T::new(b"SELECT_HUP_ERR");
    let sel = |fd: i32| {
        let mut sets = [const { FdSet::new() }; 3];
        for s in &mut sets {
            s.set(fd);
        }
        let [r, w, x] = &mut sets;
        let mut tv = Timeval::default();
        let n = sys_select(
            fd + 1,
            Some(&mut r.bits),
            Some(&mut w.bits),
            Some(&mut x.bits),
            Some(&mut tv),
        );
        (
            n,
            sets.iter()
                .enumerate()
                .map(|(i, s)| i64::from(s.is_set(fd)) << i)
                .sum::<i64>(),
        )
    };
    for (end, n, set) in [(0, 1, 1), (1, 2, 3)] {
        let mut p = [-1i32; 2];
        sys_pipe2(&mut p, 0);
        sys_close(p[1 - end] as u64);
        let (got, sets) = sel(p[end]);
        t.eq(b"sets", sets, set);
        t.eq(b"count", got, n);
        sys_close(p[end] as u64);
    }
    t.done();
}

/// Wait on `fd` for `ev` (POLLIN or POLLOUT) by poll or select, 5 s at
/// most: 0 when it came, 1 on the timeout, 2 otherwise
fn wait_ev(fd: i32, ev: i16, select: bool) -> u64 {
    if select {
        let mut set = FdSet::new();
        set.set(fd);
        let mut tv = Timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        let r = if ev == POLLIN {
            sys_select(fd + 1, Some(&mut set.bits), None, None, Some(&mut tv))
        } else {
            sys_select(fd + 1, None, Some(&mut set.bits), None, Some(&mut tv))
        };
        return match r {
            1 if set.is_set(fd) => 0,
            0 => 1,
            _ => 2,
        };
    }
    let mut fds = [PollFd::new(fd, ev)];
    match sys_poll(&mut fds, 5000) {
        1 if fds[0].revents == ev => 0,
        0 => 1,
        _ => 2,
    }
}

/// The voluntary context switches of `pid` so far
fn nvcsw(pid: i64) -> i64 {
    let path = crate::exec::exec_identity::proc_path(pid, b"status");
    crate::helpers::proc_kb(&path, b"voluntary_ctxt_switches:")
}

/// A child waits on `a` for `ev` while the peer `b` makes the other
/// event on it, twenty times: for a POLLOUT waiter (`a`'s send side
/// full) data to read, for a POLLIN waiter room to write (`b` reads the
/// bytes `a` sent, one skb each). Then `b` makes the awaited event.
fn wake_key_case(t: &mut crate::harness::T, a: i32, b: i32, ev: i16, select: bool) {
    use crate::signal::ptrace::exit::stat_state;
    const EAGAIN: i64 = -11;
    const ROUNDS: usize = 20;
    let block = [0u8; 4096];
    let mut buf = [0u8; 4096];
    if ev == POLLOUT {
        let mut w = 0;
        for _ in 0..4096 {
            w = sys_write(a as u64, &block);
            if w < 0 {
                break;
            }
        }
        t.eq(b"send side full", w, EAGAIN);
    } else {
        for _ in 0..ROUNDS {
            t.eq(b"a byte in flight", sys_write(a as u64, &block[..1]), 1);
        }
    }
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        hk_syscall::sys_exit(wait_ev(a, ev, select));
    }
    // Wait until the child is both marked sleeping and has switched out once:
    // set_current_state(Interruptible) becomes visible in /proc/<pid>/stat
    // before __schedule() increments nvcsw, so sampling before that switch
    // counts the initial sleep as a spurious wakeup.
    let mut asleep = false;
    for _ in 0..500 {
        asleep = stat_state(pid) == b'S' && nvcsw(pid) > 0;
        if asleep {
            break;
        }
        crate::helpers::sleep_ms(10);
    }
    t.ok(b"waiter asleep", asleep, i64::from(ev));
    let before = nvcsw(pid);
    for _ in 0..ROUNDS {
        let r = if ev == POLLOUT {
            sys_write(b as u64, &block[..1])
        } else {
            sys_read(b as u64, &mut buf[..1])
        };
        t.eq(b"the other event", r, 1);
        crate::helpers::sleep_ms(2);
    }
    let woken = nvcsw(pid) - before;
    t.ok(b"counted", before >= 0, before);
    t.eq(b"wakeups by the other event", woken, 0);
    if ev == POLLOUT {
        while sys_read(b as u64, &mut buf) > 0 {}
    } else {
        t.eq(b"data for the waiter", sys_write(b as u64, &block[..1]), 1);
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"waiter (1 timed out)", i64::from(st), 0);
    while sys_read(a as u64, &mut buf) > 0 {}
}

fn wake_key() {
    const AF_UNIX: i32 = 1;
    const SOCK_STREAM: i32 = 1;
    let mut t = crate::harness::T::new(b"POLL_WAKE_KEY");
    let mut sv = [-1i32; 2];
    let r =
        hk_syscall::sys_socketpair(AF_UNIX, SOCK_STREAM | hk_syscall::SOCK_NONBLOCK, 0, &mut sv);
    if !t.eq(b"socketpair", r, 0) {
        return t.done();
    }
    let [a, b] = sv;
    // select for writing is woken by data too: its key holds POLLPRI,
    // as a socket's readable wakeup does
    for (ev, select) in [(POLLOUT, false), (POLLIN, false), (POLLIN, true)] {
        wake_key_case(&mut t, a, b, ev, select);
    }
    sys_close(a as u64);
    sys_close(b as u64);
    t.done();
}
