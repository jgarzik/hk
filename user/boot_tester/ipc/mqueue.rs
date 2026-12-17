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
//! - MQ_RLIMIT: a queue charges its creator's real uid maxmsg * (msgsize
//!   + overhead) bytes against RLIMIT_MSGQUEUE (EMFILE past it), and an
//!   unprivileged user meets queues_max (ENOSPC) (Linux
//!   mqueue_get_inode, mqueue_create_attr)
//! - MQ_NOTIFY_SIGNO: SIGEV_SIGNAL needs a signal, 1.._NSIG (EINVAL;
//!   0 since Linux 7.3), checked before the descriptor (EBADF) (Linux
//!   do_mq_notify)

use crate::harness::{R, check, fail_num, pass, report_r};
use crate::helpers::{print, print_num, println};
use hk_syscall::{
    MqAttr, O_CREAT, O_EXCL, O_NONBLOCK, O_RDWR, sys_close, sys_mq_getsetattr, sys_mq_open,
    sys_mq_timedreceive, sys_mq_timedsend, sys_mq_unlink, sys_read, sys_write,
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
#[allow(dead_code)]
const O_RDONLY: i32 = 0;
#[allow(dead_code)]
const O_WRONLY: i32 = 1;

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
}

fn test_mq_len_unsigned() {
    let name = b"mq_len_unsigned\0";
    let attr = MqAttr::new(4, 64);
    let flags = O_RDWR as i32 | O_CREAT as i32 | O_NONBLOCK as i32;
    let fd = sys_mq_open(name.as_ptr(), flags, 0o600, &attr) as i32;
    let b = [0u8; 8];
    let s = sys_mq_timedsend(fd, b.as_ptr(), usize::MAX, 0, core::ptr::null());
    let mut rb = [0u8; 64];
    let r = sys_mq_timedreceive(
        fd,
        rb.as_mut_ptr(),
        usize::MAX,
        core::ptr::null_mut(),
        core::ptr::null(),
    );
    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());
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
    let a = sys_mq_open(b"mq_rl_a\0".as_ptr(), flags, 0o600, core::ptr::null());
    let b = sys_mq_open(b"mq_rl_b\0".as_ptr(), flags, 0o600, core::ptr::null());
    sys_mq_unlink(b"mq_rl_a\0".as_ptr());
    sys_mq_unlink(b"mq_rl_b\0".as_ptr());
    if a < 0 || b != -24 {
        return 2;
    }
    sys_close(a as u64);
    // queues_max (256 in the namespace): tiny queues until refused
    let attr = MqAttr::new(1, 1);
    let mut name = *b"mq_rl_000\0";
    let mut first_err = 0;
    let mut made = 0;
    for i in 0..300u32 {
        name[6] = b'0' + (i / 100) as u8;
        name[7] = b'0' + (i / 10 % 10) as u8;
        name[8] = b'0' + (i % 10) as u8;
        let fd = sys_mq_open(name.as_ptr(), flags, 0o600, &attr);
        if fd < 0 {
            first_err = fd;
            break;
        }
        sys_close(fd as u64);
        made += 1;
    }
    for i in 0..made {
        name[6] = b'0' + (i / 100) as u8;
        name[7] = b'0' + (i / 10 % 10) as u8;
        name[8] = b'0' + (i % 10) as u8;
        sys_mq_unlink(name.as_ptr());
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
    hk_syscall::sys_wait4(pid, &mut st, 0, 0);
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
    hk_syscall::sys_mq_notify(fd, &sev)
}

fn test_mq_notify_signo() {
    use hk_syscall::{SigEvent, sys_mq_notify};
    let mut t = crate::harness::T::new(b"MQ_NOTIFY_SIGNO");
    let name = b"test_mq_notify_signo\0";
    let attr = MqAttr::new(4, 64);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o600, &attr) as i32;
    if t.ok(b"open", fd >= 0, i64::from(fd)) {
        t.eq(b"99", sys_mq_notify(fd, &SigEvent::signal(99)), EINVAL);
        // Signal 0 is EINVAL since Linux 7.3 (accepted, never sent,
        // before)
        let zero = if crate::helpers::linux_at_least(7, 3) {
            EINVAL
        } else {
            0
        };
        t.eq(b"0", sys_mq_notify(fd, &SigEvent::signal(0)), zero);
        sys_mq_notify(fd, core::ptr::null());
        t.eq(b"-1", sys_mq_notify(fd, &SigEvent::signal(-1)), EINVAL);
        t.eq(
            b"bad fd 99",
            sys_mq_notify(9999, &SigEvent::signal(99)),
            EINVAL,
        );
        t.eq(b"bad fd", sys_mq_notify(9999, &SigEvent::signal(10)), EBADF);
        t.eq(b"sigusr1", sys_mq_notify(fd, &SigEvent::signal(10)), 0);
        t.eq(b"unregister", sys_mq_notify(fd, core::ptr::null()), 0);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
    }
    t.done();
}

/// `mq_notify(SIGEV_THREAD)` (`NETLINK_NOTIFY_COOKIE`): error validation
/// (`EFAULT`, `EBADF`, `ENOTSOCK`, `EINVAL`, `EBUSY`), `NOTIFY_WOKENUP (1)`
/// on message arrival into empty queue, `NOTIFY_REMOVED (2)` on explicit
/// unregister and on owner exit, and `NOTIFY:2 SIGNO:0` in queue status read.
fn test_mq_notify_thread() {
    use hk_syscall::{
        AF_INET, SOCK_DGRAM, SOCK_RAW, SigEvent, SigVal, sys_mq_notify, sys_recvfrom, sys_socket,
    };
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
    let name = b"test_mq_notify_thread\0";
    let attr = MqAttr::new(4, 64);
    let fd = sys_mq_open(
        name.as_ptr(),
        O_RDWR as i32 | O_CREAT as i32 | O_NONBLOCK as i32,
        0o600,
        &attr,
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
        sys_mq_notify(fd, &make_sev(nl, 0)),
        EFAULT,
    );
    t.eq(
        b"bad nl fd",
        sys_mq_notify(fd, &make_sev(9999, cookie.as_ptr() as u64)),
        EBADF,
    );
    t.eq(
        b"non-sock fd",
        sys_mq_notify(fd, &make_sev(fd, cookie.as_ptr() as u64)),
        ENOTSOCK,
    );
    t.eq(
        b"non-nl sock",
        sys_mq_notify(fd, &make_sev(udp, cookie.as_ptr() as u64)),
        EINVAL,
    );
    t.eq(
        b"bad mqdes",
        sys_mq_notify(9999, &make_sev(nl, cookie.as_ptr() as u64)),
        EBADF,
    );

    // Register SIGEV_THREAD; duplicate registration returns EBUSY.
    t.eq(
        b"register",
        sys_mq_notify(fd, &make_sev(nl, cookie.as_ptr() as u64)),
        0,
    );
    t.eq(
        b"double register",
        sys_mq_notify(fd, &make_sev(nl, cookie.as_ptr() as u64)),
        EBUSY,
    );

    // Status read reports NOTIFY:2 and SIGNO:0 (Linux mqueue_read_file).
    let mut sbuf = [0u8; 128];
    let sn = sys_read(fd as u64, sbuf.as_mut_ptr(), sbuf.len() as u64);
    let stxt = if sn > 0 { &sbuf[..sn as usize] } else { &[] };
    t.ok(
        b"status notify=2",
        stxt.windows(8).any(|w| w == b"NOTIFY:2") && stxt.windows(7).any(|w| w == b"SIGNO:0"),
        sn,
    );

    // Send into empty queue -> netlink receives 32-byte cookie with byte[31] == NOTIFY_WOKENUP.
    t.eq(
        b"send msg",
        sys_mq_timedsend(fd, b"hi".as_ptr(), 2, 0, core::ptr::null()),
        0,
    );
    let mut rbuf = [0u8; 64];
    let rn = sys_recvfrom(
        nl,
        rbuf.as_mut_ptr(),
        rbuf.len(),
        MSG_DONTWAIT,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    t.ok(
        b"wokenup cookie",
        rn == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_WOKENUP,
        rn,
    );

    // Drain message so queue is empty again.
    let mut mbuf = [0u8; 64];
    t.eq(
        b"drain",
        sys_mq_timedreceive(
            fd,
            mbuf.as_mut_ptr(),
            mbuf.len(),
            core::ptr::null_mut(),
            core::ptr::null(),
        ),
        2,
    );

    // Register again and explicitly unregister -> NOTIFY_REMOVED (2).
    cookie[0] = b'R';
    t.eq(
        b"re-register",
        sys_mq_notify(fd, &make_sev(nl, cookie.as_ptr() as u64)),
        0,
    );
    t.eq(b"unregister", sys_mq_notify(fd, core::ptr::null()), 0);
    let rn2 = sys_recvfrom(
        nl,
        rbuf.as_mut_ptr(),
        rbuf.len(),
        MSG_DONTWAIT,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    t.ok(
        b"removed cookie",
        rn2 == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_REMOVED,
        rn2,
    );

    // Owner exit delivers NOTIFY_REMOVED (2) via mqueue_flush_file.
    cookie[0] = b'X';
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        let r = sys_mq_notify(fd, &make_sev(nl, cookie.as_ptr() as u64));
        hk_syscall::sys_exit(if r == 0 { 0 } else { 1 });
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, &mut st, 0, 0);
    t.eq(b"child exit", i64::from(st), 0);
    let rn3 = sys_recvfrom(
        nl,
        rbuf.as_mut_ptr(),
        rbuf.len(),
        MSG_DONTWAIT,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    t.ok(
        b"exit removed cookie",
        rn3 == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_REMOVED,
        rn3,
    );

    // Attached socket filter must NOT drop SIGEV_THREAD notifications (Linux netlink_sendskb).
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        _pad: [u8; 6],
        filter: *const SockFilter,
    }
    const SOL_SOCKET: i32 = 1;
    const SO_RCVBUF: i32 = 8;
    const SO_ATTACH_FILTER: i32 = 26;
    const SO_DETACH_FILTER: i32 = 27;
    let drop_insn = [SockFilter {
        code: 0x06, // RET_K
        jt: 0,
        jf: 0,
        k: 0,
    }];
    let fp = SockFprog {
        len: 1,
        _pad: [0; 6],
        filter: drop_insn.as_ptr(),
    };
    t.eq(
        b"nl attach drop",
        hk_syscall::sys_setsockopt(
            nl,
            SOL_SOCKET,
            SO_ATTACH_FILTER,
            &fp as *const _ as *const u8,
            core::mem::size_of::<SockFprog>() as u32,
        ),
        0,
    );
    cookie[0] = b'F';
    t.eq(
        b"reg with filter",
        sys_mq_notify(fd, &make_sev(nl, cookie.as_ptr() as u64)),
        0,
    );
    t.eq(
        b"send with filter",
        sys_mq_timedsend(fd, b"go".as_ptr(), 2, 0, core::ptr::null()),
        0,
    );
    let rnf = sys_recvfrom(
        nl,
        rbuf.as_mut_ptr(),
        rbuf.len(),
        MSG_DONTWAIT,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    t.ok(
        b"filter bypassed",
        rnf == 32 && rbuf[..31] == cookie[..31] && rbuf[31] == NOTIFY_WOKENUP,
        rnf,
    );
    let zero = 0i32;
    let _ = hk_syscall::sys_setsockopt(
        nl,
        SOL_SOCKET,
        SO_DETACH_FILTER,
        &zero as *const i32 as *const u8,
        4,
    );
    let _ = sys_mq_timedreceive(
        fd,
        mbuf.as_mut_ptr(),
        mbuf.len(),
        core::ptr::null_mut(),
        core::ptr::null(),
    );

    // Full netlink buffer at registration time blocks until room is freed
    // (Linux do_mq_notify -> netlink_attachskb), never losing the cookie.
    let nl2 = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK) as i32;
    let nl_tx = sys_socket(AF_NETLINK, SOCK_RAW, NETLINK_USERSOCK) as i32;
    let rcvbuf: i32 = 4096;
    let _ = hk_syscall::sys_setsockopt(
        nl2,
        SOL_SOCKET,
        SO_RCVBUF,
        &rcvbuf as *const i32 as *const u8,
        4,
    );
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    t.eq(b"nl2 bind", hk_syscall::sys_bind(nl2, sa.as_ptr(), 12), 0);
    let mut salen = 12u32;
    let _ = hk_syscall::sys_getsockname(nl2, sa.as_mut_ptr(), &mut salen);
    let filler = [0x55u8; 512];
    let mut filled = 0usize;
    for _ in 0..256 {
        let r = hk_syscall::sys_sendto(
            nl_tx,
            filler.as_ptr(),
            filler.len(),
            MSG_DONTWAIT,
            sa.as_ptr(),
            12,
        );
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
        let _ = hk_syscall::sys_nanosleep(&ts, core::ptr::null_mut());
        let mut dbuf = [0u8; 512];
        while sys_recvfrom(
            nl2,
            dbuf.as_mut_ptr(),
            dbuf.len(),
            MSG_DONTWAIT,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        ) > 0
        {}
        hk_syscall::sys_exit(0);
    }
    cookie[0] = b'B';
    t.eq(
        b"reg after drain",
        sys_mq_notify(fd, &make_sev(nl2, cookie.as_ptr() as u64)),
        0,
    );
    let mut dst = 0i32;
    hk_syscall::sys_wait4(dpid, &mut dst, 0, 0);
    t.eq(b"drain child", i64::from(dst), 0);
    t.eq(
        b"send after full",
        sys_mq_timedsend(fd, b"ok".as_ptr(), 2, 0, core::ptr::null()),
        0,
    );
    let rnb = sys_recvfrom(
        nl2,
        rbuf.as_mut_ptr(),
        rbuf.len(),
        MSG_DONTWAIT,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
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
    sys_mq_unlink(name.as_ptr());
    t.done();
}

fn test_mq_notify_owner_exit() {
    let name = b"test_mq_notify_exit\0";
    let attr = MqAttr::new(4, 64);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o600, &attr) as i32;
    if fd < 0 {
        println(b"MQ_NOTIFY_OWNER_EXIT:FAIL open");
        return;
    }
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        hk_syscall::sys_exit(if notify_none(fd) == 0 { 0 } else { 1 });
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, &mut st, 0, 0);
    let r = notify_none(fd);
    if st == 0 && r == 0 {
        pass(b"MQ_NOTIFY_OWNER_EXIT");
    } else {
        print(b"MQ_NOTIFY_OWNER_EXIT:FAIL child status ");
        print_num(st as i64);
        print(b" parent ");
        print_num(r);
        println(b"");
    }
    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());
}

/// A message size above the hard maximum is rejected before any
/// allocation (Linux mq_attr_ok), so a huge msgsize can never drive a
/// giant kernel allocation. The hard cap applies to everyone, so this
/// runs as root and agrees with Linux.
fn test_mq_attr_limits() {
    let name = b"mq_attr_lim\0";
    let huge = MqAttr {
        mq_flags: 0,
        mq_maxmsg: 10,
        mq_msgsize: (16 * 1024 * 1024) + 1, // one past HARD_MSGSIZEMAX
        mq_curmsgs: 0,
        __reserved: [0; 4],
    };
    let r = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &huge);
    if r >= 0 {
        sys_close(r as u64);
        sys_mq_unlink(name.as_ptr());
    }
    if r == EINVAL as i64 {
        pass(b"MQ_MSGSIZE_LIMIT");
    } else {
        fail_num(b"MQ_MSGSIZE_LIMIT:FAIL r=", r);
    }
}

/// Test mq_open creates a new queue
fn test_mq_open_create() {
    let name = b"test_mq_create\0";

    // Create a new queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);

    if fd < 0 {
        print(b"MQ_OPEN_CREATE:FAIL: returned ");
        print_num(fd);
        return;
    }

    // Clean up
    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());

    pass(b"MQ_OPEN_CREATE");
}

/// Test mq_open opens existing queue
fn test_mq_open_existing() {
    let name = b"test_mq_existing\0";

    // Create the queue first
    let attr = MqAttr::new(10, 256);
    let fd1 = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd1 < 0 {
        print(b"MQ_OPEN_EXISTING:FAIL: create returned ");
        print_num(fd1);
        return;
    }

    // Open the same queue again (without O_CREAT)
    let fd2 = sys_mq_open(name.as_ptr(), O_RDWR as i32, 0, core::ptr::null());
    if fd2 < 0 {
        print(b"MQ_OPEN_EXISTING:FAIL: reopen returned ");
        print_num(fd2);
        sys_close(fd1 as u64);
        sys_mq_unlink(name.as_ptr());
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
    sys_mq_unlink(name.as_ptr());
}

/// Test mq_open with O_CREAT|O_EXCL returns EEXIST if queue exists
fn test_mq_open_excl() {
    let name = b"test_mq_excl\0";

    // Create the queue first
    let attr = MqAttr::new(10, 256);
    let fd1 = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd1 < 0 {
        print(b"MQ_OPEN_EXCL:FAIL: first create returned ");
        print_num(fd1);
        return;
    }

    // Try to create again with O_EXCL - should fail
    let fd2 = sys_mq_open(
        name.as_ptr(),
        O_RDWR as i32 | O_CREAT as i32 | O_EXCL as i32,
        0o644,
        &attr,
    );
    if fd2 == EEXIST {
        pass(b"MQ_OPEN_EXCL");
    } else {
        print(b"MQ_OPEN_EXCL:FAIL: expected -17, got ");
        print_num(fd2);
    }

    sys_close(fd1 as u64);
    sys_mq_unlink(name.as_ptr());
}

/// Test mq_open without O_CREAT returns ENOENT for non-existent queue
fn test_mq_open_enoent() {
    let name = b"test_mq_nonexistent\0";

    // Try to open non-existent queue without O_CREAT
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32, 0, core::ptr::null());
    if fd == ENOENT {
        pass(b"MQ_OPEN_ENOENT");
    } else {
        print(b"MQ_OPEN_ENOENT:FAIL: expected -2, got ");
        print_num(fd);
        if fd >= 0 {
            sys_close(fd as u64);
            sys_mq_unlink(name.as_ptr());
        }
    }
}

/// Test mq_unlink removes queue
fn test_mq_unlink() {
    let name = b"test_mq_unlink\0";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd < 0 {
        print(b"MQ_UNLINK:FAIL: create returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Unlink it
    let ret = sys_mq_unlink(name.as_ptr());
    if ret != 0 {
        print(b"MQ_UNLINK:FAIL: unlink returned ");
        print_num(ret);
        return;
    }

    // Try to open again - should fail with ENOENT
    let fd2 = sys_mq_open(name.as_ptr(), O_RDWR as i32, 0, core::ptr::null());
    if fd2 == ENOENT {
        pass(b"MQ_UNLINK");
    } else {
        print(b"MQ_UNLINK:FAIL: reopen expected -2, got ");
        print_num(fd2);
        if fd2 >= 0 {
            sys_close(fd2 as u64);
            sys_mq_unlink(name.as_ptr());
        }
    }
}

/// Test mq_send and mq_receive
fn test_mq_send_receive() {
    let name = b"test_mq_sendrecv\0";
    let msg = b"Hello, mqueue!";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd < 0 {
        print(b"MQ_SEND_RECEIVE:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Send message
    let ret = sys_mq_timedsend(fd as i32, msg.as_ptr(), msg.len(), 0, core::ptr::null());
    if ret != 0 {
        print(b"MQ_SEND_RECEIVE:FAIL: send returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
        return;
    }

    // Receive message
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(
        fd as i32,
        buf.as_mut_ptr(),
        buf.len(),
        &mut prio,
        core::ptr::null(),
    );
    if ret < 0 {
        print(b"MQ_SEND_RECEIVE:FAIL: receive returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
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
    sys_mq_unlink(name.as_ptr());
}

/// Test mq_priority ordering (higher priority received first)
fn test_mq_priority_ordering() {
    let name = b"test_mq_priority\0";
    let msg_lo = b"low priority";
    let msg_hi = b"high priority";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd < 0 {
        print(b"MQ_PRIORITY:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Send low priority first
    let ret = sys_mq_timedsend(
        fd as i32,
        msg_lo.as_ptr(),
        msg_lo.len(),
        1,
        core::ptr::null(),
    );
    if ret != 0 {
        print(b"MQ_PRIORITY:FAIL: send low returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
        return;
    }

    // Send high priority second
    let ret = sys_mq_timedsend(
        fd as i32,
        msg_hi.as_ptr(),
        msg_hi.len(),
        10,
        core::ptr::null(),
    );
    if ret != 0 {
        print(b"MQ_PRIORITY:FAIL: send high returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
        return;
    }

    // Receive - should get high priority first
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(
        fd as i32,
        buf.as_mut_ptr(),
        buf.len(),
        &mut prio,
        core::ptr::null(),
    );
    if ret < 0 {
        print(b"MQ_PRIORITY:FAIL: receive returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
        return;
    }

    // Should be high priority message (prio=10)
    if prio == 10 && ret as usize == msg_hi.len() && &buf[..msg_hi.len()] == msg_hi {
        pass(b"MQ_PRIORITY");
    } else {
        print(b"MQ_PRIORITY:FAIL: expected prio=10, got ");
        print_num(prio as i64);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());
}

/// Send `(prio, tag)` pairs, then receive them all: the tags in the
/// order received, or the failing call's result
fn mq_round(fd: i32, sends: &[(u32, u8)], out: &mut [u8]) -> Result<(), i64> {
    for &(prio, tag) in sends {
        let r = sys_mq_timedsend(fd, &tag, 1, prio, core::ptr::null());
        if r != 0 {
            return Err(r);
        }
    }
    for slot in out.iter_mut() {
        let mut prio = 0u32;
        let mut buf = [0u8; 16];
        let r = sys_mq_timedreceive(
            fd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut prio,
            core::ptr::null(),
        );
        if r != 1 {
            return Err(r);
        }
        *slot = buf[0];
    }
    Ok(())
}

fn mq_fifo() -> R {
    let name = b"hk_mq_fifo\0";
    let attr = MqAttr::new(10, 16);
    let fd = sys_mq_open(name.as_ptr(), (O_CREAT | O_RDWR) as i32, 0o600, &attr) as i32;
    check(b"open", fd >= 0, fd as i64)?;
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
    sys_mq_unlink(name.as_ptr());
    check(b"round 1", r1.is_ok(), r1.err().unwrap_or(0))?;
    check(b"order 1", &first == b"acefbd", first[0] as i64)?;
    check(b"round 2", r2.is_ok(), r2.err().unwrap_or(0))?;
    check(b"order 2", &again == b"wxzy", again[0] as i64)
}

/// Test mq_nonblock returns EAGAIN on empty queue
fn test_mq_nonblock_eagain() {
    let name = b"test_mq_nonblock\0";

    // Create queue with O_NONBLOCK
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(
        name.as_ptr(),
        O_RDWR as i32 | O_CREAT as i32 | O_NONBLOCK as i32,
        0o644,
        &attr,
    );
    if fd < 0 {
        print(b"MQ_NONBLOCK:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Try to receive from empty queue - should return EAGAIN
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(
        fd as i32,
        buf.as_mut_ptr(),
        buf.len(),
        &mut prio,
        core::ptr::null(),
    );
    if ret == EAGAIN {
        pass(b"MQ_NONBLOCK");
    } else {
        print(b"MQ_NONBLOCK:FAIL: expected -11, got ");
        print_num(ret);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());
}

/// Test mq_getsetattr
fn test_mq_getsetattr() {
    let name = b"test_mq_attr\0";

    // Create queue
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd < 0 {
        print(b"MQ_GETSETATTR:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Get current attributes
    let mut old_attr = MqAttr::default();
    let ret = sys_mq_getsetattr(fd as i32, core::ptr::null(), &mut old_attr);
    if ret != 0 {
        print(b"MQ_GETSETATTR:FAIL: getattr returned ");
        print_num(ret);
        sys_close(fd as u64);
        sys_mq_unlink(name.as_ptr());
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
    sys_mq_unlink(name.as_ptr());
}

/// Test mq operations on closed fd returns EBADF
fn test_mq_close_fd() {
    let name = b"test_mq_close\0";

    // Create and immediately close
    let attr = MqAttr::new(10, 256);
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd < 0 {
        print(b"MQ_CLOSE_FD:FAIL: create returned ");
        print_num(fd);
        return;
    }
    sys_close(fd as u64);

    // Try to use closed fd - should return EBADF
    let mut buf = [0u8; 256];
    let mut prio: u32 = 0;
    let ret = sys_mq_timedreceive(
        fd as i32,
        buf.as_mut_ptr(),
        buf.len(),
        &mut prio,
        core::ptr::null(),
    );
    if ret == EBADF {
        pass(b"MQ_CLOSE_FD");
    } else {
        print(b"MQ_CLOSE_FD:FAIL: expected -9, got ");
        print_num(ret);
    }

    sys_mq_unlink(name.as_ptr());
}

/// Test mq_send with message too large returns EMSGSIZE
fn test_mq_emsgsize() {
    let name = b"test_mq_msgsize\0";

    // Create queue with small message size
    let attr = MqAttr::new(10, 16); // Only 16 bytes max
    let fd = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    if fd < 0 {
        print(b"MQ_EMSGSIZE:FAIL: create returned ");
        print_num(fd);
        return;
    }

    // Try to send message larger than max
    let msg = b"This message is way too long for the queue!";
    let ret = sys_mq_timedsend(fd as i32, msg.as_ptr(), msg.len(), 0, core::ptr::null());
    if ret == EMSGSIZE {
        pass(b"MQ_EMSGSIZE");
    } else {
        print(b"MQ_EMSGSIZE:FAIL: expected -90, got ");
        print_num(ret);
    }

    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());
}

/// Test raw mq_open/mq_unlink reject names containing '/'
///
/// The raw syscall takes the name without the leading '/' (libc strips it).
/// A '/' anywhere in the name is rejected with EACCES (ipc/mqueue.c ->
/// lookup_noperm_common() in fs/namei.c).
fn test_mq_name_slash() {
    let names: [&[u8]; 3] = [b"/test_mq_slash\0", b"test/mq_slash\0", b"..\0"];
    for name in names {
        let fd = sys_mq_open(
            name.as_ptr(),
            O_RDWR as i32 | O_CREAT as i32,
            0o600,
            core::ptr::null(),
        );
        if fd != EACCES {
            fail_num(b"MQ_NAME_SLASH:FAIL: mq_open expected -13, got ", fd);
            if fd >= 0 {
                sys_close(fd as u64);
                sys_mq_unlink(name.as_ptr());
            }
            return;
        }
    }
    let ret = sys_mq_unlink(b"/test_mq_slash\0".as_ptr());
    if ret != EACCES {
        fail_num(b"MQ_NAME_SLASH:FAIL: mq_unlink expected -13, got ", ret);
        return;
    }
    pass(b"MQ_NAME_SLASH");
}

/// A name longer than NAME_MAX is ENAMETOOLONG for mq_open and
/// mq_unlink (Linux: getname, then the lookup in the mqueue root)
fn test_mq_name_toolong() {
    let mut name = [b'q'; 301];
    name[300] = 0;
    let attr = MqAttr {
        mq_flags: 0,
        mq_maxmsg: 4,
        mq_msgsize: 64,
        mq_curmsgs: 0,
        __reserved: [0; 4],
    };
    let o = sys_mq_open(name.as_ptr(), O_RDWR as i32 | O_CREAT as i32, 0o644, &attr);
    let u = sys_mq_unlink(name.as_ptr());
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
    let name = b"hk_mq_status\0";
    let fd = sys_mq_open(
        name.as_ptr(),
        (O_CREAT | O_RDWR) as i32,
        0o600,
        core::ptr::null(),
    ) as i32;
    let msg = *b"hello";
    sys_mq_timedsend(fd, msg.as_ptr(), msg.len(), 0, core::ptr::null());
    let mut buf = [0u8; 128];
    let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
    let w = sys_write(fd as u64, msg.as_ptr(), msg.len() as u64);
    let mut attr = MqAttr::default();
    sys_mq_getsetattr(fd, core::ptr::null(), &mut attr);
    sys_close(fd as u64);
    sys_mq_unlink(name.as_ptr());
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
