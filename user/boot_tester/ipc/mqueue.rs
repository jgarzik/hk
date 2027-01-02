//! POSIX Message Queue tests
//!
//! Tests:
//! - Test mq_open creates a new queue
//! - Test mq_open opens existing queue
//! - Test mq_open with O_CREAT|O_EXCL returns EEXIST
//! - Test mq_open without O_CREAT returns ENOENT
//! - Test mq_unlink removes queue
//! - Test mq_send and mq_receive
//! - Test mq_priority ordering
//! - MQ_FIFO: within one priority messages come out in the order sent,
//!   interleaved priorities each keep theirs, and a drained queue
//!   orders new messages the same way (Linux msg_tree: a FIFO per
//!   priority, an emptied priority's node cached)
//! - Test mq_nonblock returns EAGAIN
//! - Test mq_getsetattr
//! - Test mq_close fd
//! - Test mq_emsgsize
//! - MQ_NOTIFY_OWNER_EXIT: a child's registration on an inherited
//!   descriptor ends when it exits (Linux mqueue_flush_file on its
//!   close), so the parent may register (no EBUSY)
//! - MQ_LEN_UNSIGNED: message lengths compare as size_t: a send of
//!   SIZE_MAX bytes is EMSGSIZE, a receive into SIZE_MAX bytes is not
//! - MQ_RLIMIT: a queue charges its creator's real uid maxmsg * (msgsize +
//!   overhead) bytes against RLIMIT_MSGQUEUE (EMFILE past it), and an
//!   unprivileged user meets queues_max (ENOSPC) (Linux
//!   mqueue_get_inode, mqueue_create_attr)
//! - MQ_NOTIFY_SIGNO: SIGEV_SIGNAL needs a signal, 1.._NSIG (EINVAL;
//!   0 since Linux 7.3), checked before the descriptor (EBADF) (Linux
//!   do_mq_notify)

use crate::harness::{R, check, fail_num, pass, report_r};
use crate::helpers::{print, print_num, println};
use crate::path::{Padded, Path};
use core::ffi::CStr;
use hk_syscall::{BPF_K, BPF_RET, bpf_stmt, sys_attach_filter};
use hk_syscall::{
    MqAttr, O_CREAT, O_EXCL, O_NONBLOCK, O_RDWR, SO_DETACH_FILTER, SO_RCVBUF, Span, sys_close,
    sys_mq_getsetattr, sys_mq_open, sys_mq_timedreceive, sys_mq_timedsend, sys_mq_unlink, sys_read,
    sys_recv, sys_write,
};

// Error codes
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const EACCES: i64 = -13;
const EMSGSIZE: i64 = -90;

// Access modes for future tests

/// Run all mqueue tests
pub fn run_tests() {
    test_mq_open_create();
    test_mq_open_existing();
    test_mq_open_excl();
    test_mq_open_enoent();
    test_mq_unlink();
    test_mq_send_receive();
    test_mq_priority_ordering();
    report_r(b"MQ_FIFO", mq_fifo());
    test_mq_nonblock_eagain();
    test_mq_getsetattr();
    test_mq_close_fd();
    test_mq_emsgsize();
    test_mq_name_slash();
    test_mq_name_toolong();
    test_mq_attr_limits();
    test_mq_notify_owner_exit();
    test_mq_notify_signo();
    test_mq_notify_thread();
    test_mq_read_status();
    test_mq_len_unsigned();
    test_mq_rlimit();
    crate::harness::report_step(b"IPC_HARDEN", ipc_harden());
}

fn test_mq_len_unsigned() {
    let name = c"mq_len_unsigned";
    let attr = MqAttr::new(4, 64);
    let flags = O_RDWR as i32 | O_CREAT as i32 | O_NONBLOCK as i32;
    let fd = sys_mq_open(name, flags, 0o600, Some(&attr)) as i32;
    let b = [0u8; 8];
    // SAFETY: longer than a message may be: refused before it is read
    let s = sys_mq_timedsend(
        fd,
        unsafe { Span::new(b.as_ptr().cast_mut(), usize::MAX) },
        0,
        None,
    );
    let mut rb = [0u8; 64];
    // SAFETY: a message has at most the 64 bytes of `rb`
    let r = sys_mq_timedreceive(
        fd,
        unsafe { Span::new(rb.as_mut_ptr(), usize::MAX) },
        None,
        None,
    );
    sys_close(fd as u64);
    sys_mq_unlink(name);
    crate::harness::verdict(
        b"MQ_LEN_UNSIGNED",
        fd >= 0 && s == EMSGSIZE && r == EAGAIN,
        s * 1000 + r,
    );
}

/// In a child as uid 4242: [the 1st and 2nd default queue under a
/// 100000-byte RLIMIT_MSGQUEUE, the first refusal among 300 tiny
/// queues, how many came before it]
fn mq_rlimit_child() -> i64 {
    use hk_syscall::{RLIMIT_MSGQUEUE, RLimit, sys_setresuid, sys_setrlimit};
    let lim = RLimit {
        rlim_cur: 100_000,
        rlim_max: 100_000,
    };
    if sys_setrlimit(RLIMIT_MSGQUEUE, &lim) != 0 || sys_setresuid(4242, 4242, 4242) != 0 {
        return 1;
    }
    let flags = O_RDWR as i32 | O_CREAT as i32;
    // One default queue (10 * (8192 + 96) = 82880 bytes) fits, two not
    let a = sys_mq_open(c"mq_rl_a", flags, 0o600, None);
    let b = sys_mq_open(c"mq_rl_b", flags, 0o600, None);
    sys_mq_unlink(c"mq_rl_a");
    sys_mq_unlink(c"mq_rl_b");
    if a < 0 || b != -24 {
        return 2;
    }
    sys_close(a as u64);
    // queues_max (256 in the namespace): tiny queues until refused
    let attr = MqAttr::new(1, 1);
    let name = |i: u32| -> Path { Path::new().with(b"mq_rl_").with(Padded(i, 3)) };
    let mut first_err = 0;
    let mut made = 0;
    for i in 0..300u32 {
        let fd = sys_mq_open(&name(i), flags, 0o600, Some(&attr));
        if fd < 0 {
            first_err = fd;
            break;
        }
        sys_close(fd as u64);
        made += 1;
    }
    for i in 0..made {
        sys_mq_unlink(&name(i));
    }
    const ENOSPC: i64 = -28;
    if first_err != ENOSPC || made == 0 || made > 256 {
        return 3;
    }
    0
}

fn test_mq_rlimit() {
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        hk_syscall::sys_exit(mq_rlimit_child() as u64);
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, Some(&mut st), 0, None);
    crate::harness::report_step(
        b"MQ_RLIMIT",
        i64::from(st >> 8) + i64::from(st & 0x7f) * 100,
    );
}

/// SIGEV_NONE on `fd`: mq_notify's result
fn notify_none(fd: i32) -> i64 {
    let sev = hk_syscall::SigEvent {
        sigev_notify: 1, // SIGEV_NONE
        ..hk_syscall::SigEvent::default()
    };
    hk_syscall::sys_mq_notify(fd, Some(&sev))
}

fn test_mq_notify_signo() {
    use hk_syscall::{SigEvent, sys_mq_notify};
    let mut t = crate::harness::T::new(b"MQ_NOTIFY_SIGNO");
    let name = c"test_mq_notify_signo";
    let attr = MqAttr::new(4, 64);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o600, Some(&attr)) as i32;
    if t.ok(b"open", fd >= 0, i64::from(fd)) {
        t.eq(
            b"99",
            sys_mq_notify(fd, Some(&SigEvent::signal(99))),
            EINVAL,
        );
        // Signal 0 is EINVAL since Linux 7.3 (accepted, never sent,
        // before)
        let zero = if crate::helpers::linux_at_least(7, 3) {
            EINVAL
        } else {
            0
        };
        t.eq(b"0", sys_mq_notify(fd, Some(&SigEvent::signal(0))), zero);
        sys_mq_notify(fd, None);
        t.eq(
            b"-1",
            sys_mq_notify(fd, Some(&SigEvent::signal(-1))),
            EINVAL,
        );
        t.eq(
            b"bad fd 99",
            sys_mq_notify(9999, Some(&SigEvent::signal(99))),
            EINVAL,
        );
        t.eq(
            b"bad fd",
            sys_mq_notify(9999, Some(&SigEvent::signal(10))),
            EBADF,
        );
        t.eq(
            b"sigusr1",
            sys_mq_notify(fd, Some(&SigEvent::signal(10))),
            0,
        );
        t.eq(b"unregister", sys_mq_notify(fd, None), 0);
        sys_close(fd as u64);
        sys_mq_unlink(name);
    }
    t.done();
}

/// `mq_notify(SIGEV_THREAD)` (`NETLINK_NOTIFY_COOKIE`): error validation
/// (`EFAULT`, `EBADF`, `ENOTSOCK`, `EINVAL`, `EBUSY`), `NOTIFY_WOKENUP (1)`
/// on message arrival into empty queue, `NOTIFY_REMOVED (2)` on explicit
/// unregister and on owner exit, and `NOTIFY:2 SIGNO:0` in queue status read.
fn test_mq_notify_thread() {
    use hk_syscall::{AF_INET, SOCK_DGRAM, SOCK_RAW, SigEvent, SigVal, sys_mq_notify, sys_socket};
    const AF_NETLINK: i32 = 16;
    const MSG_DONTWAIT: i32 = 0x40;
    const SIGEV_THREAD: i32 = 2;
    const NETLINK_USERSOCK: i32 = 2;
    const NOTIFY_WOKENUP: u8 = 1;
    const NOTIFY_REMOVED: u8 = 2;
    const EFAULT: i64 = -14;
    const EBUSY: i64 = -16;
    const ENOTSOCK: i64 = -88;

    let mut t = crate::harness::T::new(b"MQ_NOTIFY_THREAD");
    let name = c"test_mq_notify_thread";
    let attr = MqAttr::new(4, 64);
    let fd = sys_mq_open(
        name,
        O_RDWR as i32 | O_CREAT as i32 | O_NONBLOCK as i32,
        0o600,
        Some(&attr),
    ) as i32;
    let nl = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK) as i32;
    let udp = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    if !t.ok(b"open", fd >= 0 && nl >= 0 && udp >= 0, i64::from(nl)) {
        t.done();
        return;
    }

    let mut cookie = *b"hk-mq-notify-cookie-0123456789a\0";
    let make_sev = |sock_fd: i32, ptr: u64| SigEvent {
        sigev_value: SigVal { sival_ptr: ptr },
        sigev_signo: sock_fd,
        sigev_notify: SIGEV_THREAD,
        ..SigEvent::default()
    };

    // Validation error cases (Linux do_mq_notify + netlink_getsockbyfd).
    t.eq(
        b"bad cookie ptr",
        sys_mq_notify(fd, Some(&make_sev(nl, 0))),
        EFAULT,
    );
    t.eq(
        b"bad nl fd",
        sys_mq_notify(fd, Some(&make_sev(9999, cookie.as_ptr() as u64))),
        EBADF,
    );
    t.eq(
        b"non-sock fd",
        sys_mq_notify(fd, Some(&make_sev(fd, cookie.as_ptr() as u64))),
        ENOTSOCK,
    );
    t.eq(
        b"non-nl sock",
        sys_mq_notify(fd, Some(&make_sev(udp, cookie.as_ptr() as u64))),
        EINVAL,
    );
    t.eq(
        b"bad mqdes",
        sys_mq_notify(9999, Some(&make_sev(nl, cookie.as_ptr() as u64))),
        EBADF,
    );

    // Register SIGEV_THREAD; duplicate registration returns EBUSY.
    t.eq(
        b"register",
        sys_mq_notify(fd, Some(&make_sev(nl, cookie.as_ptr() as u64))),
        0,
    );
    t.eq(
        b"double register",
        sys_mq_notify(fd, Some(&make_sev(nl, cookie.as_ptr() as u64))),
        EBUSY,
    );

    // Status read reports NOTIFY:2 and SIGNO:0 (Linux mqueue_read_file).
    let mut sbuf = [0u8; 128];
    let sn = sys_read(fd as u64, &mut sbuf);
    let stxt = if sn > 0 { &sbuf[..sn as usize] } else { &[] };
    t.ok(
        b"status notify=2",
        stxt.windows(8).any(|w| w == b"NOTIFY:2") && stxt.windows(7).any(|w| w == b"SIGNO:0"),
        sn,
    );

    // Send into empty queue -> netlink receives 32-byte cookie with byte[31] == NOTIFY_WOKENUP.
    t.eq(b"send msg", sys_mq_timedsend(fd, b"hi", 0, None), 0);
    let mut rbuf = [0u8; 64];
    let rn = sys_recv(nl, &mut rbuf, MSG_DONTWAIT);
    t.ok(
        b"wokenup cookie",
        rn == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_WOKENUP,
        rn,
    );

    // Drain message so queue is empty again.
    let mut mbuf = [0u8; 64];
    t.eq(b"drain", sys_mq_timedreceive(fd, &mut mbuf, None, None), 2);

    // Register again and explicitly unregister -> NOTIFY_REMOVED (2).
    cookie[0] = b'R';
    t.eq(
        b"re-register",
        sys_mq_notify(fd, Some(&make_sev(nl, cookie.as_ptr() as u64))),
        0,
    );
    t.eq(b"unregister", sys_mq_notify(fd, None), 0);
    let rn2 = sys_recv(nl, &mut rbuf, MSG_DONTWAIT);
    t.ok(
        b"removed cookie",
        rn2 == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_REMOVED,
        rn2,
    );

    // Owner exit delivers NOTIFY_REMOVED (2) via mqueue_flush_file.
    cookie[0] = b'X';
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        let r = sys_mq_notify(fd, Some(&make_sev(nl, cookie.as_ptr() as u64)));
        hk_syscall::sys_exit(if r == 0 { 0 } else { 1 });
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"child exit", i64::from(st), 0);
    let rn3 = sys_recv(nl, &mut rbuf, MSG_DONTWAIT);
    t.ok(
        b"exit removed cookie",
        rn3 == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_REMOVED,
        rn3,
    );

    // Attached socket filter must NOT drop SIGEV_THREAD notifications (Linux netlink_sendskb).
    let drop_all = [bpf_stmt(BPF_RET | BPF_K, 0)];
    t.eq(b"nl attach drop", sys_attach_filter(nl, &drop_all), 0);
    cookie[0] = b'F';
    t.eq(
        b"reg with filter",
        sys_mq_notify(fd, Some(&make_sev(nl, cookie.as_ptr() as u64))),
        0,
    );
    t.eq(b"send with filter", sys_mq_timedsend(fd, b"go", 0, None), 0);
    let rnf = sys_recv(nl, &mut rbuf, MSG_DONTWAIT);
    t.ok(
        b"filter bypassed",
        rnf == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_WOKENUP,
        rnf,
    );
    let zero = 0i32;
    let _ = hk_syscall::sys_setsockopt(nl, SO_DETACH_FILTER, &zero);
    let _ = sys_mq_timedreceive(fd, &mut mbuf, None, None);

    // Full netlink buffer at registration time blocks until room is freed
    // (Linux do_mq_notify -> netlink_attachskb), never losing the cookie.
    let nl2 = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK) as i32;
    let nl_tx = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK) as i32;
    let rcvbuf: i32 = 4096;
    let _ = hk_syscall::sys_setsockopt(nl2, SO_RCVBUF, &rcvbuf);
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    t.eq(b"nl2 bind", hk_syscall::sys_bind(nl2, &sa), 0);
    let mut salen = 12u32;
    let _ = hk_syscall::sys_getsockname(nl2, &mut sa, &mut salen);
    let filler = [0x55u8; 512];
    let mut filled = 0usize;
    for _ in 0..256 {
        let r = hk_syscall::sys_sendto(nl_tx, &filler, MSG_DONTWAIT, &sa);
        if r == EAGAIN {
            break;
        }
        filled += 1;
    }
    t.ok(b"nl2 filled", filled > 0 && filled < 256, filled as i64);

    // Child sleeps briefly then drains nl2; parent blocks in mq_notify until drained.
    let dpid = hk_syscall::sys_fork();
    if dpid == 0 {
        let ts = hk_syscall::Timespec {
            tv_sec: 0,
            tv_nsec: 30_000_000,
        };
        let _ = hk_syscall::sys_nanosleep(&ts, None);
        let mut dbuf = [0u8; 512];
        while sys_recv(nl2, &mut dbuf, MSG_DONTWAIT) > 0 {}
        hk_syscall::sys_exit(0);
    }
    cookie[0] = b'B';
    t.eq(
        b"reg after drain",
        sys_mq_notify(fd, Some(&make_sev(nl2, cookie.as_ptr() as u64))),
        0,
    );
    let mut dst = 0i32;
    hk_syscall::sys_wait4(dpid, Some(&mut dst), 0, None);
    t.eq(b"drain child", i64::from(dst), 0);
    t.eq(b"send after full", sys_mq_timedsend(fd, b"ok", 0, None), 0);
    let rnb = sys_recv(nl2, &mut rbuf, MSG_DONTWAIT);
    t.ok(
        b"full-buf cookie",
        rnb == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_WOKENUP,
        rnb,
    );
    sys_close(nl_tx as u64);
    sys_close(nl2 as u64);

    sys_close(udp as u64);
    sys_close(nl as u64);
    sys_close(fd as u64);
    sys_mq_unlink(name);
    t.done();
}

fn test_mq_notify_owner_exit() {
    let name = c"test_mq_notify_exit";
    let attr = MqAttr::new(4, 64);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o600, Some(&attr)) as i32;
    if fd < 0 {
        println(b"MQ_NOTIFY_OWNER_EXIT:FAIL open");
        return;
    }
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        hk_syscall::sys_exit(if notify_none(fd) == 0 { 0 } else { 1 });
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, Some(&mut st), 0, None);
    let r = notify_none(fd);
    if st == 0 && r == 0 {
        pass(b"MQ_NOTIFY_OWNER_EXIT");
    } else {
        print(b"MQ_NOTIFY_OWNER_EXIT:FAIL child status ");
        print_num(i64::from(st));
        print(b" parent ");
        print_num(r);
        println(b"");
    }
    sys_close(fd as u64);
    sys_mq_unlink(name);
}

/// A message size above the hard maximum is rejected before any
/// allocation (Linux mq_attr_ok), so a huge msgsize can never drive a
/// giant kernel allocation. The hard cap applies to everyone, so this
/// runs as root and agrees with Linux.
fn test_mq_attr_limits() {
    let name = c"mq_attr_lim";
    let huge = MqAttr {
        mq_flags: 0,
        mq_maxmsg: 10,
        mq_msgsize: (16 * 1024 * 1024) + 1, // one past HARD_MSGSIZEMAX
        mq_curmsgs: 0,
        __reserved: [0; 4],
    };
    let r = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&huge));
    if r >= 0 {
        sys_close(r as u64);
        sys_mq_unlink(name);
    }
    if r == EINVAL {
        pass(b"MQ_MSGSIZE_LIMIT");
    } else {
        fail_num(b"MQ_MSGSIZE_LIMIT:FAIL r=", r);
    }
}

/// Test mq_open creates a new queue
fn test_mq_open_create() {
    let name = c"test_mq_create";

    // Create a new queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));

    if fd < 0 {
        print(b"MQ_OPEN_CREATE:FAIL: returned ");
        print_num(fd);
        return;
    }

    // Clean up
    sys_close(fd as u64);
    sys_mq_unlink(name);

    pass(b"MQ_OPEN_CREATE");
}

/// Test mq_open opens existing queue
fn test_mq_open_existing() {
    let name = c"test_mq_existing";

    // Create the queue first
    let attr = MqAttr::new(10, 256);
    let fd1 = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd1 < 0 {
        print(b"MQ_OPEN_EXISTING:FAIL: create returned ");
        print_num(fd1);
        return;
    }

    // Open the same queue again (without O_CREAT)
    let fd2 = sys_mq_open(name, O_RDWR as i32, 0, None);
    if fd2 < 0 {
        print(b"MQ_OPEN_EXISTING:FAIL: reopen returned ");
        print_num(fd2);
        sys_close(fd1 as u64);
        sys_mq_unlink(name);
        return;
    }

    // Both should be valid (different fds)
    if fd1 != fd2 && fd2 >= 0 {
        pass(b"MQ_OPEN_EXISTING");
    } else {
        print(b"MQ_OPEN_EXISTING:FAIL: fd1=");
        print_num(fd1);
        print(b" fd2=");
        print_num(fd2);
    }

    sys_close(fd1 as u64);
    sys_close(fd2 as u64);
    sys_mq_unlink(name);
}

/// Test mq_open with O_CREAT|O_EXCL returns EEXIST if queue exists
fn test_mq_open_excl() {
    let name = c"test_mq_excl";

    // Create the queue first
    let attr = MqAttr::new(10, 256);
    let fd1 = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd1 < 0 {
        print(b"MQ_OPEN_EXCL:FAIL: first create returned ");
        print_num(fd1);
        return;
    }

    // Try to create again with O_EXCL - should fail
    let fd2 = sys_mq_open(
        name,
        O_RDWR as i32 | O_CREAT as i32 | O_EXCL as i32,
        0o644,
        Some(&attr),
    );
    if fd2 == EEXIST {
        pass(b"MQ_OPEN_EXCL");
    } else {
        print(b"MQ_OPEN_EXCL:FAIL: expected -17, got ");
        print_num(fd2);
    }

    sys_close(fd1 as u64);
    sys_mq_unlink(name);
}

/// Test mq_open without O_CREAT returns ENOENT for non-existent queue
fn test_mq_open_enoent() {
    let name = c"test_mq_nonexistent";

    // Try to open non-existent queue without O_CREAT
    let fd = sys_mq_open(name, O_RDWR as i32, 0, None);
    if fd == ENOENT {
        pass(b"MQ_OPEN_ENOENT");
    } else {
        print(b"MQ_OPEN_ENOENT:FAIL: expected -2, got ");
        print_num(fd);
        if fd >= 0 {
            sys_close(fd as u64);
            sys_mq_unlink(name);
        }
    }
}

/// Test mq_unlink removes queue
fn test_mq_unlink() {
    let name = c"test_mq_unlink";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd < 0 {
        print(b"MQ_UNLINK:FAIL: create returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Unlink it
    let ret = sys_mq_unlink(name);
    if ret != 0 {
        print(b"MQ_UNLINK:FAIL: unlink returned ");
        print_num(ret);
        return;
    }

    // Try to open again - should fail with ENOENT
    let fd2 = sys_mq_open(name, O_RDWR as i32, 0, None);
    if fd2 == ENOENT {
        pass(b"MQ_UNLINK");
    } else {
        print(b"MQ_UNLINK:FAIL: reopen expected -2, got ");
        print_num(fd2);
        if fd2 >= 0 {
            sys_close(fd2 as u64);
            sys_mq_unlink(name);
        }
    }
}

/// Test mq_send and mq_receive
fn test_mq_send_receive() {
    let name = c"test_mq_sendrecv";
    let msg = b"Hello, mqueue!";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd < 0 {
        print(b"MQ_SEND_RECEIVE:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Send message
    let ret = sys_mq_timedsend(fd as i32, msg, 0, None);
    if ret != 0 {
        print(b"MQ_SEND_RECEIVE:FAIL: send returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name);
        return;
    }

    // Receive message
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(fd as i32, &mut buf, Some(&mut prio), None);
    if ret < 0 {
        print(b"MQ_SEND_RECEIVE:FAIL: receive returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name);
        return;
    }

    // Verify message
    if ret as usize == msg.len() && &buf[..msg.len()] == msg {
        pass(b"MQ_SEND_RECEIVE");
    } else {
        print(b"MQ_SEND_RECEIVE:FAIL: message mismatch, len=");
        print_num(ret);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name);
}

/// Test mq_priority ordering (higher priority received first)
fn test_mq_priority_ordering() {
    let name = c"test_mq_priority";
    let msg_lo = b"low priority";
    let msg_hi = b"high priority";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd < 0 {
        print(b"MQ_PRIORITY:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Send low priority first
    let ret = sys_mq_timedsend(fd as i32, msg_lo, 1, None);
    if ret != 0 {
        print(b"MQ_PRIORITY:FAIL: send low returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name);
        return;
    }

    // Send high priority second
    let ret = sys_mq_timedsend(fd as i32, msg_hi, 10, None);
    if ret != 0 {
        print(b"MQ_PRIORITY:FAIL: send high returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name);
        return;
    }

    // Receive - should get high priority first
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(fd as i32, &mut buf, Some(&mut prio), None);
    if ret < 0 {
        print(b"MQ_PRIORITY:FAIL: receive returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name);
        return;
    }

    // Should be high priority message (prio=10)
    if prio == 10 && ret as usize == msg_hi.len() && &buf[..msg_hi.len()] == msg_hi {
        pass(b"MQ_PRIORITY");
    } else {
        print(b"MQ_PRIORITY:FAIL: expected prio=10, got ");
        print_num(i64::from(prio));
    }

    sys_close(fd as u64);
    sys_mq_unlink(name);
}

/// Send `(prio, tag)` pairs, then receive them all: the tags in the
/// order received, or the failing call's result
fn mq_round(fd: i32, sends: &[(u32, u8)], out: &mut [u8]) -> Result<(), i64> {
    for &(prio, tag) in sends {
        let r = sys_mq_timedsend(fd, &tag, prio, None);
        if r != 0 {
            return Err(r);
        }
    }
    for slot in out.iter_mut() {
        let mut prio = 0u32;
        let mut buf = [0u8; 16];
        let r = sys_mq_timedreceive(fd, &mut buf, Some(&mut prio), None);
        if r != 1 {
            return Err(r);
        }
        *slot = buf[0];
    }
    Ok(())
}

fn mq_fifo() -> R {
    let name = c"hk_mq_fifo";
    let attr = MqAttr::new(10, 16);
    let fd = sys_mq_open(name, (O_CREAT | O_RDWR) as i32, 0o600, Some(&attr)) as i32;
    check(b"open", fd >= 0, i64::from(fd))?;
    let sends = [
        (3, b'a'),
        (1, b'b'),
        (3, b'c'),
        (1, b'd'),
        (3, b'e'),
        (2, b'f'),
    ];
    let mut first = [0u8; 6];
    let mut again = [0u8; 4];
    let r1 = mq_round(fd, &sends, &mut first);
    let r2 = mq_round(
        fd,
        &[(5, b'w'), (5, b'x'), (0, b'y'), (5, b'z')],
        &mut again,
    );
    sys_close(fd as u64);
    sys_mq_unlink(name);
    check(b"round 1", r1.is_ok(), r1.err().unwrap_or(0))?;
    check(b"order 1", &first == b"acefbd", i64::from(first[0]))?;
    check(b"round 2", r2.is_ok(), r2.err().unwrap_or(0))?;
    check(b"order 2", &again == b"wxzy", i64::from(again[0]))
}

/// Test mq_nonblock returns EAGAIN on empty queue
fn test_mq_nonblock_eagain() {
    let name = c"test_mq_nonblock";

    // Create queue with O_NONBLOCK
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(
        name,
        O_RDWR as i32 | O_CREAT as i32 | O_NONBLOCK as i32,
        0o644,
        Some(&attr),
    );
    if fd < 0 {
        print(b"MQ_NONBLOCK:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Try to receive from empty queue - should return EAGAIN
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(fd as i32, &mut buf, Some(&mut prio), None);
    if ret == EAGAIN {
        pass(b"MQ_NONBLOCK");
    } else {
        print(b"MQ_NONBLOCK:FAIL: expected -11, got ");
        print_num(ret);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name);
}

/// Test mq_getsetattr
fn test_mq_getsetattr() {
    let name = c"test_mq_attr";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd < 0 {
        print(b"MQ_GETSETATTR:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Get current attributes
    let mut old_attr = MqAttr::default();
    let ret = sys_mq_getsetattr(fd as i32, None, Some(&mut old_attr));
    if ret != 0 {
        print(b"MQ_GETSETATTR:FAIL: getattr returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name);
        return;
    }

    // Verify attributes match what we set
    if old_attr.mq_maxmsg == 10 && old_attr.mq_msgsize == 256 {
        pass(b"MQ_GETSETATTR");
    } else {
        print(b"MQ_GETSETATTR:FAIL: maxmsg=");
        print_num(old_attr.mq_maxmsg);
        print(b" msgsize=");
        print_num(old_attr.mq_msgsize);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name);
}

/// Test mq operations on closed fd returns EBADF
fn test_mq_close_fd() {
    let name = c"test_mq_close";

    // Create and immediately close
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd < 0 {
        print(b"MQ_CLOSE_FD:FAIL: create returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Try to use closed fd - should return EBADF
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(fd as i32, &mut buf, Some(&mut prio), None);
    if ret == EBADF {
        pass(b"MQ_CLOSE_FD");
    } else {
        print(b"MQ_CLOSE_FD:FAIL: expected -9, got ");
        print_num(ret);
    }

    sys_mq_unlink(name);
}

/// Test mq_send with message too large returns EMSGSIZE
fn test_mq_emsgsize() {
    let name = c"test_mq_msgsize";

    // Create queue with small message size
    let attr = MqAttr::new(10, 16); // Only 16 bytes max
    let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    if fd < 0 {
        print(b"MQ_EMSGSIZE:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Try to send message larger than max
    let msg = b"This message is way too long for the queue!";
    let ret = sys_mq_timedsend(fd as i32, msg, 0, None);
    if ret == EMSGSIZE {
        pass(b"MQ_EMSGSIZE");
    } else {
        print(b"MQ_EMSGSIZE:FAIL: expected -90, got ");
        print_num(ret);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name);
}

/// Test raw mq_open/mq_unlink reject names containing '/'
///
/// The raw syscall takes the name without the leading '/' (libc strips it).
/// A '/' anywhere in the name is rejected with EACCES (ipc/mqueue.c ->
/// lookup_noperm_common() in fs/namei.c).
fn test_mq_name_slash() {
    let names: [&CStr; 3] = [c"/test_mq_slash", c"test/mq_slash", c".."];
    for name in names {
        let fd = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o600, None);
        if fd != EACCES {
            fail_num(b"MQ_NAME_SLASH:FAIL: mq_open expected -13, got ", fd);
            if fd >= 0 {
                sys_close(fd as u64);
                sys_mq_unlink(name);
            }
            return;
        }
    }
    let ret = sys_mq_unlink(c"/test_mq_slash");
    if ret != EACCES {
        fail_num(b"MQ_NAME_SLASH:FAIL: mq_unlink expected -13, got ", ret);
        return;
    }
    pass(b"MQ_NAME_SLASH");
}

/// A name longer than NAME_MAX is ENAMETOOLONG for mq_open and
/// mq_unlink (Linux: getname, then the lookup in the mqueue root)
fn test_mq_name_toolong() {
    let name = (0..300).fold(Path::<301>::new(), |n, _| n.with(b"q"));
    let name = &*name;
    let attr = MqAttr {
        mq_flags: 0,
        mq_maxmsg: 4,
        mq_msgsize: 64,
        mq_curmsgs: 0,
        __reserved: [0; 4],
    };
    let o = sys_mq_open(name, O_RDWR as i32 | O_CREAT as i32, 0o644, Some(&attr));
    let u = sys_mq_unlink(name);
    if o >= 0 {
        sys_close(o as u64);
    }
    if o == -36 && u == -36 {
        pass(b"MQ_NAME_TOOLONG");
    } else {
        print(b"MQ_NAME_TOOLONG:FAIL open=");
        print_num(o);
        print(b" unlink=");
        print_num(u);
        println(b"");
    }
}

/// read() on a queue descriptor returns its status line (Linux
/// mqueue_read_file: "QSIZE:<bytes queued> NOTIFY:..."), leaving the
/// messages queued; write() is EINVAL
fn test_mq_read_status() {
    let name = c"hk_mq_status";
    let fd = sys_mq_open(name, (O_CREAT | O_RDWR) as i32, 0o600, None) as i32;
    let msg = *b"hello";
    sys_mq_timedsend(fd, &msg, 0, None);
    let mut buf = [0u8; 128];
    let n = sys_read(fd as u64, &mut buf);
    let w = sys_write(fd as u64, &msg);
    let mut attr = MqAttr::default();
    sys_mq_getsetattr(fd, None, Some(&mut attr));
    sys_close(fd as u64);
    sys_mq_unlink(name);
    let line = &buf[..n.max(0) as usize];
    if line.starts_with(b"QSIZE:5 ") && line.ends_with(b"\n") && w == EINVAL && attr.mq_curmsgs == 1
    {
        pass(b"MQ_READ_STATUS");
    } else {
        print(b"MQ_READ_STATUS:FAIL read ");
        print_num(n);
        print(b" write ");
        print_num(w);
        print(b" curmsgs ");
        print_num(attr.mq_curmsgs);
        println(b"");
    }
}

/// Ring 2 differential IPC hardening checks (SysV shm/msg + POSIX mqueue):
/// 1. CLONE_NEWIPC isolates POSIX mqueue names.
/// 2. mq_open applies umask and strips bits above 0o777.
/// 3. mq_open(O_CREAT|O_EXCL) hitting EMFILE does not leak an orphaned queue.
/// 4. mq_open with O_ACCMODE==3 grants neither send nor receive (EBADF).
/// 5. mq_getsetattr rejects unknown mq_flags bits (EINVAL).
/// 6. mq_timedsend/mq_timedreceive ignore invalid abs_timeout when non-blocking
///    or completing immediately.
/// 7. mq_notify does not fire/consume when a receiver is already blocked.
/// 8. shmget(existing, 0, 0) succeeds; shmget(missing, 0, 0) returns ENOENT.
/// 9. shmdt rejects mid-segment offset and preserves adjacent attachments.
/// 10. shmat with SHM_RND rounding < PAGE_SIZE down to 0 picks an address
///     (or EINVAL with SHM_REMAP).
/// 11. shmctl(SHM_LOCK/SHM_UNLOCK) toggles SHM_LOCKED (0o2000) and rejects
///     unprivileged RLIMIT_MEMLOCK==0 with EPERM.
/// 12. msgrcv rejects invalid MSG_COPY combinations with EINVAL.
fn ipc_harden() -> i64 {
    use hk_syscall::{
        CLONE_NEWIPC, IPC_CREAT, IPC_EXCL, IPC_NOWAIT, IPC_PRIVATE, RLIMIT_MEMLOCK, RLIMIT_NOFILE,
        RLimit, SIGUSR1, SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SigEvent, Timespec, msg, shm, sys_exit,
        sys_fork, sys_mq_notify, sys_msgctl, sys_msgget, sys_msgrcv, sys_rt_sigprocmask,
        sys_rt_sigtimedwait, sys_setresuid, sys_setrlimit, sys_shmctl, sys_shmget, sys_umask,
        sys_unshare, sys_wait4, syscall6,
    };

    const EPERM: i64 = -1;
    const EMFILE: i64 = -24;
    const SHM_RND: i32 = 0o20000;
    const SHM_REMAP: i32 = 0o40000;
    const SHM_LOCK: u64 = 11;
    const SHM_UNLOCK: u64 = 12;
    const SHM_LOCKED: u64 = 0o2000;
    const MSG_EXCEPT: i32 = 0o20000;
    const MSG_COPY: i32 = 0o40000;
    const SIG_BLOCK: i32 = 0;

    // 1. Per-IPC-namespace mqueue isolation
    let ns_q = c"r2_mq_ns_iso";
    let _ = sys_mq_unlink(ns_q);
    let pfd = sys_mq_open(ns_q, (O_CREAT | O_EXCL | O_RDWR) as i32, 0o600, None);
    if pfd < 0 {
        return 1;
    }
    let pid = sys_fork();
    if pid == 0 {
        if sys_unshare(CLONE_NEWIPC) != 0 {
            sys_exit(2);
        }
        // Parent's queue must not be visible in the new IPC namespace.
        if sys_mq_open(ns_q, O_RDWR as i32, 0, None) != ENOENT {
            sys_exit(3);
        }
        // Creating the same name in the child IPC namespace must succeed.
        let cfd = sys_mq_open(ns_q, (O_CREAT | O_EXCL | O_RDWR) as i32, 0o600, None);
        if cfd < 0 {
            sys_exit(4);
        }
        sys_close(cfd as u64);
        if sys_mq_unlink(ns_q) != 0 {
            sys_exit(5);
        }
        sys_exit(0);
    }
    let mut ws = 0;
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
        sys_close(pfd as u64);
        let _ = sys_mq_unlink(ns_q);
        return if ws != 0 {
            i64::from((ws >> 8) & 0xff)
        } else {
            6
        };
    }
    sys_close(pfd as u64);
    let _ = sys_mq_unlink(ns_q);

    // 2. mq_open applies umask (0o077 turns 0o666 into 0o600)
    let um_q = c"r2_mq_umask";
    let _ = sys_mq_unlink(um_q);
    let old_um = sys_umask(0o077);
    let ufd = sys_mq_open(um_q, (O_CREAT | O_EXCL | O_RDWR) as i32, 0o666, None);
    let _ = sys_umask(old_um as u32);
    if ufd < 0 {
        return 10;
    }
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(1000, 1000, 1000) != 0 {
            sys_exit(11);
        }
        if sys_mq_open(um_q, O_RDWR as i32, 0, None) != EACCES {
            sys_exit(12);
        }
        sys_exit(0);
    }
    ws = 0;
    sys_close(ufd as u64);
    let _ = sys_wait4(pid, Some(&mut ws), 0, None);
    let _ = sys_mq_unlink(um_q);
    if pid < 0 || ws != 0 {
        return if ws != 0 {
            i64::from((ws >> 8) & 0xff)
        } else {
            13
        };
    }

    // 3. EMFILE on mq_open(O_CREAT|O_EXCL) must not leave an orphaned queue
    let em_q = c"r2_mq_emfile";
    let _ = sys_mq_unlink(em_q);
    let pid = sys_fork();
    if pid == 0 {
        let lim = RLimit {
            rlim_cur: 3,
            rlim_max: 3,
        };
        if sys_setrlimit(RLIMIT_NOFILE, &lim) != 0 {
            sys_exit(14);
        }
        let r = sys_mq_open(em_q, (O_CREAT | O_EXCL | O_RDWR) as i32, 0o600, None);
        if r != EMFILE {
            sys_exit(15);
        }
        sys_exit(0);
    }
    ws = 0;
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
        let _ = sys_mq_unlink(em_q);
        return if ws != 0 {
            i64::from((ws >> 8) & 0xff)
        } else {
            16
        };
    }
    // Queue must not exist after EMFILE failure in child.
    let ok_fd = sys_mq_open(em_q, (O_CREAT | O_EXCL | O_RDWR) as i32, 0o600, None);
    if ok_fd < 0 {
        let _ = sys_mq_unlink(em_q);
        return 17;
    }
    sys_close(ok_fd as u64);
    let _ = sys_mq_unlink(em_q);

    // 4-6. O_ACCMODE == 3, mq_getsetattr unknown flags, non-blocking invalid timeout
    let fl_q = c"r2_mq_flags";
    let _ = sys_mq_unlink(fl_q);
    let attr = MqAttr::new(4, 32);
    let fd3 = sys_mq_open(fl_q, (O_CREAT | O_EXCL) as i32 | 3, 0o600, Some(&attr));
    if fd3 < 0 {
        return 20;
    }
    let msg_b = *b"hi";
    let mut rx_b = [0u8; 32];
    if sys_mq_timedsend(fd3 as i32, &msg_b, 0, None) != EBADF {
        sys_close(fd3 as u64);
        let _ = sys_mq_unlink(fl_q);
        return 21;
    }
    if sys_mq_timedreceive(fd3 as i32, &mut rx_b, None, None) != EBADF {
        sys_close(fd3 as u64);
        let _ = sys_mq_unlink(fl_q);
        return 22;
    }
    // Unknown mq_flags bit -> EINVAL
    let bad_attr = MqAttr {
        mq_flags: 0x1_0000,
        ..MqAttr::default()
    };
    if sys_mq_getsetattr(fd3 as i32, Some(&bad_attr), None) != EINVAL {
        sys_close(fd3 as u64);
        let _ = sys_mq_unlink(fl_q);
        return 23;
    }
    sys_close(fd3 as u64);

    // Linux validates `abs_timeout` up front even on O_NONBLOCK queues (EINVAL).
    let fdrw = sys_mq_open(fl_q, (O_RDWR | O_NONBLOCK) as i32, 0, None);
    if fdrw < 0 {
        let _ = sys_mq_unlink(fl_q);
        return 24;
    }
    let bad_ts = Timespec {
        tv_sec: 0,
        tv_nsec: 2_000_000_000,
    };
    if sys_mq_timedsend(fdrw as i32, &msg_b, 0, Some(&bad_ts)) != EINVAL {
        sys_close(fdrw as u64);
        let _ = sys_mq_unlink(fl_q);
        return 25;
    }
    if sys_mq_timedreceive(fdrw as i32, &mut rx_b, None, Some(&bad_ts)) != EINVAL {
        sys_close(fdrw as u64);
        let _ = sys_mq_unlink(fl_q);
        return 26;
    }
    sys_close(fdrw as u64);
    let _ = sys_mq_unlink(fl_q);

    // 7. mq_notify must NOT fire/consume when a receiver is already blocked
    let nq = c"r2_mq_notify_wait";
    let _ = sys_mq_unlink(nq);
    let pid = sys_fork();
    if pid == 0 {
        let nfd = sys_mq_open(nq, (O_CREAT | O_EXCL | O_RDWR) as i32, 0o600, Some(&attr));
        if nfd < 0 {
            sys_exit(30);
        }
        // Block SIGUSR1 so rt_sigtimedwait can observe delivery cleanly.
        let mask: u64 = 1u64 << (SIGUSR1 - 1);
        let mut old_mask = 0u64;
        if sys_rt_sigprocmask(SIG_BLOCK, Some(&mask), Some(&mut old_mask)) != 0 {
            sys_exit(31);
        }
        let sev = SigEvent::signal(SIGUSR1 as i32);
        if sys_mq_notify(nfd as i32, Some(&sev)) != 0 {
            sys_exit(32);
        }
        let rcv = sys_fork();
        if rcv == 0 {
            let mut b = [0u8; 32];
            let n = sys_mq_timedreceive(nfd as i32, &mut b, None, None);
            sys_exit(if n == 2 && &b[..2] == b"m1" { 0 } else { 33 });
        }
        if rcv < 0 {
            sys_exit(34);
        }
        // Give child time to block in mq_timedreceive.
        let slp = Timespec {
            tv_sec: 0,
            tv_nsec: 40_000_000,
        };
        let _ = hk_syscall::sys_nanosleep(&slp, None);
        if sys_mq_timedsend(nfd as i32, b"m1", 0, None) != 0 {
            sys_exit(35);
        }
        let mut rws = 0;
        if sys_wait4(rcv, Some(&mut rws), 0, None) != rcv || rws != 0 {
            sys_exit(36);
        }
        // Notification must NOT have fired for m1 (rt_sigtimedwait 0 timeout -> EAGAIN).
        let zero_ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let sw1 = sys_rt_sigtimedwait(&mask, None, Some(&zero_ts));
        if sw1 != EAGAIN {
            sys_exit(37);
        }
        // Now with no blocked receiver, sending m2 MUST fire the still-registered notification!
        if sys_mq_timedsend(nfd as i32, b"m2", 0, None) != 0 {
            sys_exit(38);
        }
        let wait_ts = Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        let sw2 = sys_rt_sigtimedwait(&mask, None, Some(&wait_ts));
        let _ = sys_close(nfd as u64);
        let _ = sys_mq_unlink(nq);
        sys_exit(if sw2 == i64::from(SIGUSR1) { 0 } else { 39 });
    }
    ws = 0;
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
        let _ = sys_mq_unlink(nq);
        return if ws != 0 {
            i64::from((ws >> 8) & 0xff)
        } else {
            40
        };
    }

    // 8. shmget(existing, 0, 0) succeeds; shmget(missing, 0, 0) -> ENOENT
    let key: i32 = 0x5232_4950;
    let old = sys_shmget(key, 0, 0);
    if old >= 0 {
        let _ = sys_shmctl(old as i32, shm::IPC_RMID, 0);
    }
    if sys_shmget(key, 0, 0) != ENOENT {
        return 41;
    }
    let shmid = sys_shmget(key, 8192, IPC_CREAT | IPC_EXCL | 0o600);
    if shmid < 0 {
        return 42;
    }
    if sys_shmget(key, 0, 0) != shmid {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 43;
    }

    // 9. shmdt rejects mid-segment offset and preserves adjacent attachments
    let mut vm = hk_syscall::Space::new();
    let a1 = vm.shmat(shmid as i32, 0, 0);
    if a1 < 0 {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 44;
    }
    // Unmap the first page of the 2-page attachment; second page has offset 4096 != 0.
    if vm.munmap(a1 as u64, 4096) != 0 {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 45;
    }
    // Attach the same segment adjacently right after a1+8192 (if free).
    let a2 = vm.shmat(shmid as i32, (a1 as u64) + 8192, 0);
    // shmdt(a1 + 4096) MUST fail EINVAL (offset != 0) and leave a2 intact!
    // SAFETY: `shmdt` only inspects the VMA table at `a1 + 4096`.
    let dt_mid = unsafe { syscall6(SYS_SHMDT, (a1 as u64) + 4096, 0, 0, 0, 0, 0) };
    if dt_mid != EINVAL {
        let _ = vm.munmap((a1 as u64) + 4096, 4096);
        if a2 >= 0 {
            let _ = vm.shmdt(a2 as u64);
        }
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 46;
    }
    let _ = vm.munmap((a1 as u64) + 4096, 4096);
    if a2 >= 0 && vm.shmdt(a2 as u64) != 0 {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 47;
    }

    // 10. shmat with SHM_RND rounding < PAGE_SIZE down to 0: EINVAL with
    //     SHM_REMAP, and EPERM for unprivileged callers without CAP_SYS_RAWIO.
    // SAFETY: invalid SHM_RND|SHM_REMAP on addr=1 must fail EINVAL without mapping.
    let bad_rnd = unsafe {
        syscall6(
            SYS_SHMAT,
            shmid as u64,
            1,
            (SHM_RND | SHM_REMAP) as u64,
            0,
            0,
            0,
        )
    };
    if bad_rnd != EINVAL {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 48;
    }
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(1000, 1000, 1000) != 0 {
            sys_exit(49);
        }
        let s_u = sys_shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600);
        if s_u < 0 {
            sys_exit(49);
        }
        // SAFETY: unprivileged fixed attach at rounded-down addr=0 fails EPERM.
        let r = unsafe { syscall6(SYS_SHMAT, s_u as u64, 1, SHM_RND as u64, 0, 0, 0) };
        let _ = sys_shmctl(s_u as i32, shm::IPC_RMID, 0);
        sys_exit(if r == EPERM { 0 } else { 49 });
    }
    ws = 0;
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 49;
    }

    // 11. shmctl(SHM_LOCK/SHM_UNLOCK) toggles SHM_LOCKED and checks RLIMIT_MEMLOCK
    let mut ds = [0u64; 14];
    // SAFETY: `SHM_LOCK` takes no user pointer.
    let lk = unsafe { syscall6(SYS_SHMCTL, shmid as u64, SHM_LOCK, 0, 0, 0, 0) };
    if lk != 0
        || sys_shmctl(shmid as i32, shm::IPC_STAT, &mut ds) != 0
        || ((ds[2] >> 32) & SHM_LOCKED) == 0
    {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 50;
    }
    // SAFETY: `SHM_UNLOCK` takes no user pointer.
    let ulk = unsafe { syscall6(SYS_SHMCTL, shmid as u64, SHM_UNLOCK, 0, 0, 0, 0) };
    if ulk != 0
        || sys_shmctl(shmid as i32, shm::IPC_STAT, &mut ds) != 0
        || ((ds[2] >> 32) & SHM_LOCKED) != 0
    {
        let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
        return 51;
    }
    let pid = sys_fork();
    if pid == 0 {
        let zlim = RLimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if sys_setrlimit(RLIMIT_MEMLOCK, &zlim) != 0 || sys_setresuid(1000, 1000, 1000) != 0 {
            sys_exit(52);
        }
        let s2 = sys_shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600);
        if s2 < 0 {
            sys_exit(53);
        }
        // SAFETY: `SHM_LOCK` takes no user pointer.
        let r = unsafe { syscall6(SYS_SHMCTL, s2 as u64, SHM_LOCK, 0, 0, 0, 0) };
        let _ = sys_shmctl(s2 as i32, shm::IPC_RMID, 0);
        sys_exit(if r == EPERM { 0 } else { 54 });
    }
    ws = 0;
    let _ = sys_shmctl(shmid as i32, shm::IPC_RMID, 0);
    if pid < 0 || sys_wait4(pid, Some(&mut ws), 0, None) != pid || ws != 0 {
        return if ws != 0 {
            i64::from((ws >> 8) & 0xff)
        } else {
            55
        };
    }

    // 12. msgrcv invalid MSG_COPY combinations -> EINVAL
    let msqid = sys_msgget(IPC_PRIVATE, IPC_CREAT | 0o600);
    if msqid < 0 {
        return 60;
    }
    let mut mbuf = [0u8; 32];
    let r1 = sys_msgrcv(msqid as i32, &mut mbuf, 16, 0, MSG_COPY);
    let r2 = sys_msgrcv(
        msqid as i32,
        &mut mbuf,
        16,
        0,
        MSG_COPY | IPC_NOWAIT | MSG_EXCEPT,
    );
    let _ = sys_msgctl(msqid as i32, msg::IPC_RMID, 0);
    if r1 != EINVAL || r2 != EINVAL {
        return 61;
    }

    0
}
