//! O_ASYNC / SIGIO (Linux fasync_helper, kill_fasync, send_sigio)
//!
//! - SIGIO_PIPE: a pipe with O_ASYNC and an owner raises SIGIO when data
//!   arrives
//! - SIGIO_SETSIG: with F_SETSIG the chosen signal comes with POLL_IN,
//!   si_band, si_fd
//! - SIGIO_FIOASYNC: FIOASYNC sets O_ASYNC and arms the file
//! - SIGIO_WRITER: a read makes room: the writer gets POLL_OUT
//! - SIGIO_READ_EINTR: a blocking read a signal interrupts adds no
//!   SIGIO for the writers to what was pending while it slept; one that
//!   gives up with EAGAIN signals them (pipe_read returns -ERESTARTSYS
//!   before its final kill_fasync)
//! - SIGIO_SPLICE_OUT: a splice from the pipe to a file signals the
//!   writers only once it frees a buffer (Linux iter_file_splice_write,
//!   splice_from_pipe_end's need_wakeup)
//! - SIGIO_FIFO: an O_RDWR FIFO raises SIGIO on input
//! - SIGIO_CLOSE: a dup keeps the entry (si_fd stays the armed fd); the
//!   last close removes it
//! - SIGIO_PGRP: F_SETOWN -pgrp signals every process of the group
//! - SIGIO_PERM: an unprivileged owner setter cannot signal a root
//!   process (sigio_perm), but can signal itself
//! - SIGIO_SOCKET: a socketpair end raises SIGIO on input
//! - SIGIO_SOCK_OUT: room in the send buffer signals POLL_OUT only after
//!   a send found none (SOCKWQ_ASYNC_NOSPACE)
//! - SIGIO_TCP: a listener gets POLL_IN for a connection, a nonblocking
//!   connect POLL_OUT once established, the accepted socket POLL_IN
//! - SIGIO_TCP_DISCONNECT: tcp_disconnect reports an error (POLL_ERR,
//!   si_band POLLERR): a listener's shutdown(SHUT_RD) with SO_ERROR 0,
//!   a connection's connect(AF_UNSPEC) with SO_ERROR ECONNRESET
//! - SIGIO_TTY: FIOASYNC on a tty sets O_ASYNC and, with no owner,
//!   makes the caller's process (or the tty's foreground group) owner
//! - SIGIO_NOTIFY: an inotify file keeps O_ASYNC (fsnotify_fasync), a
//!   fanotify file does not (no fasync)
//! - SIGIO_NO_FASYNC: a file without fasync: FIOASYNC is ENOTTY, F_SETFL
//!   keeps no O_ASYNC
//! - SIGIO_OWNER_EX: F_SETOWN_EX / F_GETOWN_EX round trip a thread owner
//! - SIGIO_PGRP_KILL: a fatal F_SETSIG signal to a process group kills
//!   its leader and a two-thread member; a member in a ptrace stop
//!   keeps the stop until kill(-pgrp, SIGKILL), which its tracer's wait
//!   reports

use crate::path::Path;
use crate::thread::Thread;
use core::ffi::CStr;
use core::sync::atomic::{AtomicI64, Ordering};
use hk_syscall::{SA_RESTORER, SigAction, Timespec};

use crate::helpers::{print, print_num, println, sleep_ms};
use crate::io::fd::nonblock::{on_sig, sigaction};
use hk_syscall::{
    AF_INET, AF_UNIX, F_GETFL, F_GETOWN, F_GETOWN_EX, F_SETFL, F_SETOWN, F_SETOWN_EX, F_SETSIG,
    FIOASYNC, FOwnerEx, O_CREAT, O_NONBLOCK, O_RDWR, O_TRUNC, PTRACE_TRACEME, SIGUSR1, SO_ERROR,
    SOCK_STREAM, SigInfo, SockAddrIn, Zeroable, htonl, make_ipv4, sys_accept, sys_bind, sys_close,
    sys_connect, sys_dup, sys_exit, sys_fanotify_init, sys_fcntl, sys_fork, sys_getpid,
    sys_getppid, sys_getsockname, sys_gettid, sys_inotify_init1, sys_ioctl, sys_listen, sys_mknod,
    sys_open, sys_pipe2, sys_read, sys_rt_sigprocmask, sys_rt_sigtimedwait, sys_setpgid,
    sys_setresuid, sys_setsid, sys_socket, sys_socketpair, sys_splice, sys_tkill, sys_unlink,
    sys_wait4, sys_write,
};
use hk_syscall::{SHUT_RD, sys_getsockopt, sys_shutdown};
use hk_syscall::{sys_kill, sys_ptrace};

const F_OWNER_TID: i32 = 0;
const O_ASYNC: u64 = 0o20000;
const O_NOCTTY: u32 = 0o400;
const SIG_BLOCK: i32 = 0;
const SIG_SETMASK: i32 = 2;
const SIGPIPE: u32 = 13;
const SIGIO: u32 = 29;
const SIGRT: u32 = 41;
const POLL_IN: i32 = 1;
const POLL_OUT: i32 = 2;
const ENOTTY: i64 = -25;
const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const S_IFIFO: u32 = 0o010000;

pub fn run_tests() {
    test_pipe_sigio();
    test_setsig_info();
    test_fioasync();
    test_writer();
    test_read_eintr();
    test_splice_out();
    test_fifo();
    test_close();
    test_pgrp();
    test_perm();
    test_socket_sigio();
    test_sock_out();
    test_tcp();
    test_tcp_disconnect();
    test_tty();
    test_notify();
    test_no_fasync();
    test_owner_ex();
    test_pgrp_kill();
}

fn bit(sig: u32) -> u64 {
    1 << (sig - 1)
}

fn block(mask: u64) -> u64 {
    let mut old = 0u64;
    sys_rt_sigprocmask(SIG_BLOCK, Some(&mask), Some(&mut old));
    old
}

fn setmask(mask: u64) {
    sys_rt_sigprocmask(SIG_SETMASK, Some(&mask), None);
}

/// sigtimedwait with a timeout in seconds; the signal or -errno
fn wait_sig(mask: u64, secs: i64, info: &mut SigInfo) -> i64 {
    let ts = Timespec {
        tv_sec: secs,
        tv_nsec: 0,
    };
    sys_rt_sigtimedwait(&mask, Some(info), Some(&ts))
}

/// `sig` within `secs` seconds: the signal or -errno
fn take_wait(sig: u32, secs: i64) -> i64 {
    let mut info = SigInfo::zeroed();
    wait_sig(bit(sig), secs, &mut info)
}

/// A pending `sig`, without waiting: the signal or -errno
fn take(sig: u32) -> i64 {
    take_wait(sig, 0)
}

/// O_ASYNC with owner `who` (F_SETOWN)
fn arm_to(fd: i32, who: i64) -> i64 {
    let r = sys_fcntl(fd, F_SETOWN, who as u64);
    if r != 0 {
        return r;
    }
    let fl = sys_fcntl(fd, F_GETFL, 0) as u64;
    sys_fcntl(fd, F_SETFL, fl | O_ASYNC)
}

/// O_ASYNC with this process as owner
fn arm(fd: i32) -> i64 {
    arm_to(fd, sys_getpid())
}

fn report(name: &[u8], ok: bool, vals: &[(&[u8], i64)]) {
    print(name);
    if ok {
        println(b":OK");
        return;
    }
    print(b":FAIL");
    for (k, v) in vals {
        print(b" ");
        print(k);
        print(b"=");
        print_num(*v);
    }
    println(b"");
}

/// Run `f` in a forked child: its exit code (-1 if fork/wait failed or
/// it was killed)
fn in_child(f: fn() -> i32) -> i64 {
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f() as u64)
    }
    if pid < 0 {
        return -1;
    }
    let mut st = 0i32;
    if sys_wait4(pid, Some(&mut st), 0, None) != pid || st & 0x7f != 0 {
        return -1;
    }
    i64::from((st >> 8) & 0xff)
}

fn pipe() -> [i32; 2] {
    let mut p = [0i32; 2];
    sys_pipe2(&mut p, 0);
    p
}

fn close2(p: [i32; 2]) {
    sys_close(p[0] as u64);
    sys_close(p[1] as u64);
}

fn test_pipe_sigio() {
    let old = block(bit(SIGIO));
    let p = pipe();
    let armed = arm(p[0]);
    let flag = sys_fcntl(p[0], F_GETFL, 0) as u64 & O_ASYNC;
    sys_write(p[1] as u64, b"x");
    let got = take_wait(SIGIO, 2);
    close2(p);
    setmask(old);
    let ok = armed == 0 && flag != 0 && got == i64::from(SIGIO);
    report(
        b"SIGIO_PIPE",
        ok,
        &[(b"armed", armed), (b"flag", flag as i64), (b"got", got)],
    );
}

/// F_SETSIG: the signal carries POLL_IN, si_band POLLIN|POLLRDNORM and
/// si_fd (struct _sigpoll: si_band at 16, si_fd at 24)
fn test_setsig_info() {
    let old = block(bit(SIGRT) | bit(SIGIO));
    let p = pipe();
    arm(p[0]);
    let set = sys_fcntl(p[0], F_SETSIG, u64::from(SIGRT));
    sys_write(p[1] as u64, b"x");
    let mut info = SigInfo::zeroed();
    let got = wait_sig(bit(SIGRT), 2, &mut info);
    let plain = take(SIGIO);
    close2(p);
    setmask(old);
    let band = i64::from(info.si_pid);
    let fd = info.si_status;
    let ok = set == 0
        && got == i64::from(SIGRT)
        && info.si_code == POLL_IN
        && band == 0x41
        && fd == p[0]
        && plain == EAGAIN;
    report(
        b"SIGIO_SETSIG",
        ok,
        &[
            (b"got", got),
            (b"code", i64::from(info.si_code)),
            (b"band", band),
            (b"fd", i64::from(fd)),
            (b"plain", plain),
        ],
    );
}

/// FIOASYNC turns O_ASYNC on (and off) through ->fasync
fn test_fioasync() {
    let old = block(bit(SIGIO));
    let p = pipe();
    sys_fcntl(p[0], F_SETOWN, sys_getpid() as u64);
    let on = 1i32;
    let ioc = sys_ioctl(p[0], FIOASYNC, &on);
    let flag = sys_fcntl(p[0], F_GETFL, 0) as u64 & O_ASYNC;
    sys_write(p[1] as u64, b"x");
    let got = take(SIGIO);
    let off = 0i32;
    let ioc2 = sys_ioctl(p[0], FIOASYNC, &off);
    let flag2 = sys_fcntl(p[0], F_GETFL, 0) as u64 & O_ASYNC;
    sys_write(p[1] as u64, b"x");
    let none = take(SIGIO);
    close2(p);
    setmask(old);
    let ok = ioc == 0 && flag != 0 && got == i64::from(SIGIO) && ioc2 == 0 && flag2 == 0;
    let ok = ok && none == EAGAIN;
    report(
        b"SIGIO_FIOASYNC",
        ok,
        &[
            (b"ioc", ioc),
            (b"flag", flag as i64),
            (b"got", got),
            (b"off", ioc2),
            (b"flag2", flag2 as i64),
            (b"none", none),
        ],
    );
}

/// The write end armed: a read of the pipe signals POLL_OUT
fn test_writer() {
    let old = block(bit(SIGRT) | bit(SIGIO));
    let p = pipe();
    arm(p[1]);
    sys_fcntl(p[1], F_SETSIG, u64::from(SIGRT));
    sys_write(p[1] as u64, b"x");
    let mut b = [0u8; 1];
    sys_read(p[0] as u64, &mut b);
    let mut info = SigInfo::zeroed();
    let got = wait_sig(bit(SIGRT), 2, &mut info);
    close2(p);
    setmask(old);
    let band = i64::from(info.si_pid);
    // POLLOUT | POLLWRNORM | POLLWRBAND
    let ok = got == i64::from(SIGRT) && info.si_code == POLL_OUT && band == 0x304;
    report(
        b"SIGIO_WRITER",
        ok,
        &[
            (b"got", got),
            (b"code", i64::from(info.si_code)),
            (b"band", band),
        ],
    );
}

/// The reading thread, for the child to signal
static READER: AtomicI64 = AtomicI64::new(0);

/// `sig` pending, process-wide or for its main thread, in
/// /proc/`pid`/status (ShdPnd, SigPnd); None if unreadable
fn proc_pending(pid: i64, sig: u32) -> Option<bool> {
    let path: Path = Path::new().with(b"/proc/").with(pid).with(b"/status");
    let mut buf = [0u8; 2048];
    let len = crate::helpers::read_file(&path, &mut buf);
    if len <= 0 {
        return None;
    }
    let mut seen = 0;
    let mut pending = false;
    for l in buf[..len as usize].split(|&c| c == b'\n') {
        let Some(hex) = l
            .strip_prefix(b"ShdPnd:")
            .or_else(|| l.strip_prefix(b"SigPnd:"))
        else {
            continue;
        };
        let mut set = 0u64;
        for &c in hex.iter().filter(|c| c.is_ascii_hexdigit()) {
            set = set << 4 | u64::from((c as char).to_digit(16).unwrap_or(0));
        }
        pending |= set & bit(sig) != 0;
        seen += 1;
    }
    (seen == 2).then_some(pending)
}

/// Child: once the reader is blocked in read, report whether its
/// process has SIGIO pending (exit 1; 0 not, 2 unknown), then signal
/// the reading thread
fn kick_reader() -> i32 {
    sleep_ms(150);
    let r = match proc_pending(sys_getppid(), SIGIO) {
        Some(true) => 1,
        Some(false) => 0,
        None => 2,
    };
    sys_tkill(READER.load(Ordering::Relaxed), SIGUSR1);
    r
}

/// The write end armed: a read interrupted in its wait sends no
/// POLL_OUT of its own (Linux before 6.15 sends one before each sleep,
/// ee5eda8ea595 removed it: whatever was pending while it slept is all
/// that is pending after); a nonblocking read finding nothing does
fn test_read_eintr() {
    // SIGUSR1 thread-directed and unblocked here, whatever the
    // process's other threads and earlier masks
    let old = block(bit(SIGIO));
    setmask((old | bit(SIGIO)) & !bit(SIGUSR1));
    let p = pipe();
    arm(p[1]);
    sigaction(SIGUSR1, SigAction::new(on_sig, 0));
    READER.store(sys_gettid(), Ordering::Relaxed);
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(kick_reader() as u64)
    }
    let mut b = [0u8; 1];
    let intr = sys_read(p[0] as u64, &mut b);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    // SIGIO pending while the read slept: 1 yes, 0 no
    let asleep = if st & 0x7f == 0 {
        i64::from((st >> 8) & 0xff)
    } else {
        -1
    };
    sigaction(SIGUSR1, SigAction::DFL.with(SA_RESTORER));
    let after = take(SIGIO);
    let fl = sys_fcntl(p[0], F_GETFL, 0) as u64;
    sys_fcntl(p[0], F_SETFL, fl | u64::from(O_NONBLOCK));
    let again = sys_read(p[0] as u64, &mut b);
    let got = take(SIGIO);
    close2(p);
    setmask(old);
    let same = match asleep {
        0 => after == EAGAIN,
        1 => after == i64::from(SIGIO),
        _ => false,
    };
    let ok = pid > 0 && intr == EINTR && same && again == EAGAIN;
    let ok = ok && got == i64::from(SIGIO);
    report(
        b"SIGIO_READ_EINTR",
        ok,
        &[
            (b"intr", intr),
            (b"asleep", asleep),
            (b"after", after),
            (b"again", again),
            (b"got", got),
        ],
    );
}

/// The write end armed: splicing half a buffer to a file sends no
/// POLL_OUT, splicing the rest (the buffer freed) does
fn test_splice_out() {
    const PATH: &CStr = c"/tmp/sigio_splice";
    let old = block(bit(SIGIO));
    let p = pipe();
    let out = sys_open(PATH, O_CREAT | O_RDWR | O_TRUNC, 0o600) as i32;
    arm(p[1]);
    sys_write(p[1] as u64, b"abcdefgh");
    let half = sys_splice(p[0], None, out, None, 4, 0);
    let none = take(SIGIO);
    let rest = sys_splice(p[0], None, out, None, 4, 0);
    let got = take(SIGIO);
    sys_close(out as u64);
    sys_unlink(PATH);
    close2(p);
    setmask(old);
    let ok = out >= 0 && half == 4 && none == EAGAIN && rest == 4 && got == i64::from(SIGIO);
    report(
        b"SIGIO_SPLICE_OUT",
        ok,
        &[
            (b"out", i64::from(out)),
            (b"half", half),
            (b"none", none),
            (b"rest", rest),
            (b"got", got),
        ],
    );
}

fn test_fifo() {
    const PATH: &CStr = c"/tmp/sigio_fifo";
    sys_unlink(PATH);
    let mk = sys_mknod(PATH, S_IFIFO | 0o666, 0);
    let fd = sys_open(PATH, O_RDWR | O_NONBLOCK, 0) as i32;
    let old = block(bit(SIGIO));
    let armed = arm(fd);
    sys_write(fd as u64, b"x");
    let got = take(SIGIO);
    sys_close(fd as u64);
    sys_unlink(PATH);
    setmask(old);
    let ok = mk == 0 && armed == 0 && got == i64::from(SIGIO);
    report(
        b"SIGIO_FIFO",
        ok,
        &[(b"mknod", mk), (b"armed", armed), (b"got", got)],
    );
}

/// A dup keeps the entry, which still names the armed fd; once the last
/// descriptor is closed nothing is signalled (the write then finds no
/// reader: EPIPE and a blocked SIGPIPE)
fn test_close() {
    let old = block(bit(SIGRT) | bit(SIGIO) | bit(SIGPIPE));
    let p = pipe();
    arm(p[0]);
    sys_fcntl(p[0], F_SETSIG, u64::from(SIGRT));
    let d = sys_dup(p[0]);
    sys_close(p[0] as u64);
    sys_write(p[1] as u64, b"x");
    let mut info = SigInfo::zeroed();
    let got = wait_sig(bit(SIGRT), 0, &mut info);
    sys_close(d as u64);
    sys_write(p[1] as u64, b"x");
    let after = take(SIGRT);
    let plain = take(SIGIO);
    take(SIGPIPE);
    sys_close(p[1] as u64);
    setmask(old);
    let fd = info.si_status;
    let ok = got == i64::from(SIGRT) && fd == p[0] && after == EAGAIN && plain == EAGAIN;
    report(
        b"SIGIO_CLOSE",
        ok,
        &[
            (b"got", got),
            (b"fd", i64::from(fd)),
            (b"after", after),
            (b"plain", plain),
        ],
    );
}

/// The group's other member: SIGIO arrives (exit 0)
fn pgrp_member() -> i32 {
    if take_wait(SIGIO, 3) == i64::from(SIGIO) {
        0
    } else {
        1
    }
}

/// In a new group: owner -pgrp; a second member of the group and this
/// process both get SIGIO
fn pgrp_leader() -> i32 {
    let me = sys_getpid();
    if sys_setpgid(0, 0) != 0 {
        return 10;
    }
    block(bit(SIGIO));
    let p = pipe();
    if arm_to(p[0], -me) != 0 {
        return 11;
    }
    if sys_fcntl(p[0], F_GETOWN, 0) != -me {
        return 12;
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(pgrp_member() as u64)
    }
    sys_write(p[1] as u64, b"x");
    let mine = take(SIGIO);
    let mut st = 0i32;
    if sys_wait4(pid, Some(&mut st), 0, None) != pid || st != 0 {
        return 13;
    }
    if mine != i64::from(SIGIO) {
        return 14;
    }
    0
}

fn test_pgrp() {
    let r = in_child(pgrp_leader);
    report(b"SIGIO_PGRP", r == 0, &[(b"exit", r)]);
}

/// A root child waits for the go byte, then checks no SIGIO came (exit 0)
fn perm_target(go: i32) -> i32 {
    let mut b = [0u8; 1];
    sys_read(go as u64, &mut b);
    if take(SIGIO) == EAGAIN { 0 } else { 1 }
}

/// Unprivileged, set a root process as owner: sigio_perm refuses it;
/// owning it ourselves works
fn perm_setter() -> i32 {
    block(bit(SIGIO));
    let go = pipe();
    let p = pipe();
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(perm_target(go[0]) as u64)
    }
    if sys_setresuid(1000, 1000, 1000) != 0 {
        return 20;
    }
    if arm_to(p[0], pid) != 0 {
        return 21;
    }
    sys_write(p[1] as u64, b"x");
    sys_write(go[1] as u64, b"g");
    let mut st = 0i32;
    if sys_wait4(pid, Some(&mut st), 0, None) != pid || st != 0 {
        return 22;
    }
    if arm_to(p[0], sys_getpid()) != 0 {
        return 23;
    }
    sys_write(p[1] as u64, b"x");
    if take(SIGIO) != i64::from(SIGIO) {
        return 24;
    }
    0
}

fn test_perm() {
    let r = in_child(perm_setter);
    report(b"SIGIO_PERM", r == 0, &[(b"exit", r)]);
}

fn test_socket_sigio() {
    let old = block(bit(SIGIO));
    let mut sv = [0i32; 2];
    sys_socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv);
    let armed = arm(sv[0]);
    sys_write(sv[1] as u64, b"x");
    let got = take_wait(SIGIO, 2);
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    setmask(old);
    report(
        b"SIGIO_SOCKET",
        armed == 0 && got == i64::from(SIGIO),
        &[(b"armed", armed), (b"got", got)],
    );
}

/// Every queued `sig` taken (0 left)
fn drain_sig(sig: u32) {
    while take(sig) == i64::from(sig) {}
}

fn set_nonblock(fd: i32) {
    let fl = sys_fcntl(fd, F_GETFL, 0) as u64;
    sys_fcntl(fd, F_SETFL, fl | u64::from(O_NONBLOCK));
}

/// A reader freeing room raises no POLL_OUT until a send hit a full
/// buffer; then the drain does
fn test_sock_out() {
    let old = block(bit(SIGRT) | bit(SIGIO));
    let mut sv = [0i32; 2];
    sys_socketpair(AF_UNIX, SOCK_STREAM, 0, &mut sv);
    arm(sv[0]);
    sys_fcntl(sv[0], F_SETSIG, u64::from(SIGRT));
    let mut buf = [0u8; 1024];
    sys_write(sv[0] as u64, &buf[..1]);
    sys_read(sv[1] as u64, &mut buf[..1]);
    let early = take(SIGRT);
    set_nonblock(sv[0]);
    set_nonblock(sv[1]);
    let mut full = 0;
    for _ in 0..4096 {
        full = sys_write(sv[0] as u64, &buf);
        if full < 0 {
            break;
        }
    }
    while sys_read(sv[1] as u64, &mut buf) > 0 {}
    let mut info = SigInfo::zeroed();
    let got = wait_sig(bit(SIGRT), 2, &mut info);
    drain_sig(SIGRT);
    sys_close(sv[0] as u64);
    sys_close(sv[1] as u64);
    setmask(old);
    let band = i64::from(info.si_pid);
    let ok = early == EAGAIN
        && full == EAGAIN
        && got == i64::from(SIGRT)
        && info.si_code == POLL_OUT
        && band == 0x304
        && info.si_status == sv[0];
    report(
        b"SIGIO_SOCK_OUT",
        ok,
        &[
            (b"early", early),
            (b"full", full),
            (b"got", got),
            (b"code", i64::from(info.si_code)),
            (b"band", band),
        ],
    );
}

/// Wait up to 2 s for SIGRT with `code` from `fd`
fn wait_from(fd: i32, code: i32) -> bool {
    for _ in 0..8 {
        let mut info = SigInfo::zeroed();
        let ts = Timespec {
            tv_sec: 0,
            tv_nsec: 250_000_000,
        };
        let m = bit(SIGRT);
        let r = sys_rt_sigtimedwait(&m, Some(&mut info), Some(&ts));
        if r == i64::from(SIGRT) && info.si_status == fd && info.si_code == code {
            return true;
        }
    }
    false
}

/// O_ASYNC with SIGRT
fn arm_rt(fd: i32) {
    arm(fd);
    sys_fcntl(fd, F_SETSIG, u64::from(SIGRT));
}

fn test_tcp() {
    let old = block(bit(SIGRT) | bit(SIGIO));
    let l = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    let mut a = SockAddrIn::new(AF_INET as u16, 0, htonl(make_ipv4(127, 0, 0, 1)));
    let alen = core::mem::size_of::<SockAddrIn>() as u32;
    sys_bind(l, &a);
    sys_listen(l, 4);
    let mut n = alen;
    sys_getsockname(l, &mut a, &mut n);
    arm_rt(l);
    let c = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    set_nonblock(c);
    arm_rt(c);
    sys_connect(c, &a);
    // Either order: the listener's POLL_IN, the client's POLL_OUT
    let mut lis = false;
    let mut conn = false;
    for _ in 0..16 {
        let mut info = SigInfo::zeroed();
        let ts = Timespec {
            tv_sec: 0,
            tv_nsec: 250_000_000,
        };
        let m = bit(SIGRT);
        let r = sys_rt_sigtimedwait(&m, Some(&mut info), Some(&ts));
        if r == i64::from(SIGRT) {
            lis |= info.si_status == l && info.si_code == POLL_IN;
            conn |= info.si_status == c && info.si_code == POLL_OUT;
        }
        if lis && conn {
            break;
        }
    }
    let s = sys_accept(l) as i32;
    arm_rt(s);
    sys_write(c as u64, b"x");
    let data = wait_from(s, POLL_IN);
    drain_sig(SIGRT);
    sys_close(s as u64);
    sys_close(c as u64);
    sys_close(l as u64);
    drain_sig(SIGRT);
    setmask(old);
    report(
        b"SIGIO_TCP",
        lis && conn && data,
        &[
            (b"listener", i64::from(lis)),
            (b"connect", i64::from(conn)),
            (b"data", i64::from(data)),
        ],
    );
}

const AF_UNSPEC: u16 = 0;
const POLL_ERR: i32 = 4;
const POLLERR: i64 = 8;
const ECONNRESET: i64 = 104;

/// SO_ERROR of `fd` (taken), or -errno
fn so_error(fd: i32) -> i64 {
    let mut v = 0i32;
    let mut n = 4u32;
    let r = sys_getsockopt(fd, SO_ERROR, &mut v, &mut n);
    if r < 0 { r } else { i64::from(v) }
}

/// The next SIGRT within 2 s as (si_code, si_band, si_fd), or (-errno,
/// 0, 0)
fn next_rt() -> (i64, i64, i64) {
    let mut info = SigInfo::zeroed();
    let r = wait_sig(bit(SIGRT), 2, &mut info);
    if r != i64::from(SIGRT) {
        return (r, 0, 0);
    }
    // si_band (a long) shares si_pid's offset; si_fd is si_status's
    let band = i64::from(info.si_pid);
    (i64::from(info.si_code), band, i64::from(info.si_status))
}

/// Linux tcp_disconnect ends with sk_error_report whatever the state:
/// SIGIO POLL_ERR, the pending error ECONNRESET for a connection
fn test_tcp_disconnect() {
    let old = block(bit(SIGRT) | bit(SIGIO));
    let l = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    let mut a = SockAddrIn::new(AF_INET as u16, 0, htonl(make_ipv4(127, 0, 0, 1)));
    let alen = core::mem::size_of::<SockAddrIn>() as u32;
    sys_bind(l, &a);
    sys_listen(l, 4);
    let mut n = alen;
    sys_getsockname(l, &mut a, &mut n);
    let c = sys_socket(AF_INET, SOCK_STREAM, 0) as i32;
    let conn = sys_connect(c, &a);
    let s = sys_accept(l) as i32;
    arm_rt(l);
    arm_rt(c);
    drain_sig(SIGRT);
    let shut = sys_shutdown(l, SHUT_RD);
    let (lcode, lband, lfd) = next_rt();
    let lerr = so_error(l);
    let none = SockAddrIn::new(AF_UNSPEC, 0, 0);
    let unspec = sys_connect(c, &none);
    let (ccode, cband, cfd) = next_rt();
    let cerr = so_error(c);
    let extra = take(SIGRT);
    sys_close(s as u64);
    sys_close(c as u64);
    sys_close(l as u64);
    drain_sig(SIGRT);
    setmask(old);
    let ok = conn == 0
        && s >= 0
        && shut == 0
        && (lcode, lband, lfd) == (i64::from(POLL_ERR), POLLERR, i64::from(l))
        && lerr == 0
        && unspec == 0
        && (ccode, cband, cfd) == (i64::from(POLL_ERR), POLLERR, i64::from(c))
        && cerr == ECONNRESET
        && extra == EAGAIN;
    report(
        b"SIGIO_TCP_DISCONNECT",
        ok,
        &[
            (b"conn", conn),
            (b"shut", shut),
            (b"lcode", lcode),
            (b"lband", lband),
            (b"lerr", lerr),
            (b"unspec", unspec),
            (b"ccode", ccode),
            (b"cband", cband),
            (b"cerr", cerr),
            (b"extra", extra),
        ],
    );
}

/// The serial tty (ttyS0 on x86, ttyAMA0 on arm64)
fn open_serial() -> i32 {
    let fl = O_RDWR | O_NOCTTY | O_NONBLOCK;
    let fd = sys_open(c"/dev/ttyS0", fl, 0);
    if fd >= 0 {
        return fd as i32;
    }
    sys_open(c"/dev/ttyAMA0", fl, 0) as i32
}

/// In a new session (no controlling tty): exit 0 if FIOASYNC armed the
/// tty with an owner, and disarming cleared the flag
fn tty_child() -> i32 {
    sys_setsid();
    let fd = open_serial();
    if fd < 0 {
        return 30;
    }
    let on = 1i32;
    if sys_ioctl(fd, FIOASYNC, &on) != 0 {
        return 31;
    }
    if sys_fcntl(fd, F_GETFL, 0) as u64 & O_ASYNC == 0 {
        return 32;
    }
    let own = sys_fcntl(fd, F_GETOWN, 0);
    if own != sys_getpid() && own >= 0 {
        return 33;
    }
    let off = 0i32;
    sys_ioctl(fd, FIOASYNC, &off);
    if sys_fcntl(fd, F_GETFL, 0) as u64 & O_ASYNC != 0 {
        return 34;
    }
    sys_close(fd as u64);
    0
}

fn test_tty() {
    let r = in_child(tty_child);
    report(b"SIGIO_TTY", r == 0, &[(b"exit", r)]);
}

/// F_SETFL O_ASYNC sticks on `fd` (it has fasync)
fn keeps_async(fd: i32) -> bool {
    let fl = sys_fcntl(fd, F_GETFL, 0) as u64;
    sys_fcntl(fd, F_SETFL, fl | O_ASYNC);
    let on = sys_fcntl(fd, F_GETFL, 0) as u64 & O_ASYNC != 0;
    sys_close(fd as u64);
    on
}

fn test_notify() {
    let ino = keeps_async(sys_inotify_init1(0) as i32);
    let fan = keeps_async(sys_fanotify_init(0, 0) as i32);
    report(
        b"SIGIO_NOTIFY",
        ino && !fan,
        &[(b"inotify", i64::from(ino)), (b"fanotify", i64::from(fan))],
    );
}

/// A regular tmpfs file has no fasync
fn test_no_fasync() {
    let fd = sys_open(c"/tmp/sigio_file", O_RDWR | O_CREAT, 0o644) as i32;
    let on = 1i32;
    let ioc = sys_ioctl(fd, FIOASYNC, &on);
    let fl = sys_fcntl(fd, F_GETFL, 0) as u64;
    let set = sys_fcntl(fd, F_SETFL, fl | O_ASYNC);
    let after = sys_fcntl(fd, F_GETFL, 0) as u64 & O_ASYNC;
    sys_close(fd as u64);
    sys_unlink(c"/tmp/sigio_file");
    let ok = ioc == ENOTTY && set == 0 && after == 0;
    report(
        b"SIGIO_NO_FASYNC",
        ok,
        &[(b"fioasync", ioc), (b"setfl", set), (b"flag", after as i64)],
    );
}

fn test_owner_ex() {
    let p = pipe();
    let tid = sys_gettid() as i32;
    let set = FOwnerEx {
        kind: F_OWNER_TID,
        pid: tid,
    };
    let r = sys_fcntl(p[0], F_SETOWN_EX, &set);
    let mut get = FOwnerEx { kind: -1, pid: -1 };
    let g = sys_fcntl(p[0], F_GETOWN_EX, &mut get);
    close2(p);
    let ok = r == 0 && g == 0 && get.kind == F_OWNER_TID && get.pid == tid;
    report(
        b"SIGIO_OWNER_EX",
        ok,
        &[
            (b"set", r),
            (b"get", g),
            (b"kind", i64::from(get.kind)),
            (b"pid", i64::from(get.pid)),
        ],
    );
}

const SIGKILL: u32 = 9;
const SIGTERM: u32 = 15;
const SIGSTOP: u32 = 19;
const WNOHANG: i32 = 1;

static KILL_THREAD: Thread = Thread::new();

/// A thread that sleeps on a pipe no one writes (`fd`)
extern "C" fn pgrp_kill_sleeper(fd: u64) -> ! {
    let mut b = [0u8; 1];
    sys_read(fd, &mut b);
    sys_exit(71)
}

/// The group's leader: owner -pgrp with F_SETSIG SIGTERM; on the go
/// byte, input makes the group's SIGIO, which kills it (exit 50 if it
/// lives)
fn pgrp_kill_leader(go: [i32; 2]) -> i32 {
    setmask(0);
    let me = sys_getpid();
    let p = pipe();
    if arm_to(p[0], -me) != 0 || sys_fcntl(p[0], F_SETSIG, u64::from(SIGTERM)) != 0 {
        return 51;
    }
    let mut b = [0u8; 1];
    sys_read(go[0] as u64, &mut b);
    sys_write(p[1] as u64, b"x");
    50
}

/// A member with two threads, both asleep; `ready` written once the
/// second is made (exit 70 if it lives)
fn pgrp_kill_threads(pg: i64, ready: [i32; 2]) -> i32 {
    setmask(0);
    sys_setpgid(0, pg as u64);
    let q = pipe();
    let tid = KILL_THREAD.start(pgrp_kill_sleeper, q[0] as u64);
    if tid < 0 {
        return 72;
    }
    sys_write(ready[1] as u64, b"r");
    let mut b = [0u8; 1];
    sys_read(q[0] as u64, &mut b);
    70
}

/// A member in a ptrace stop for its parent (exit 60 if resumed)
fn pgrp_kill_traced(pg: i64) -> ! {
    sys_setpgid(0, pg as u64);
    sys_ptrace(PTRACE_TRACEME, 0, 0, 0);
    sys_kill(sys_getpid(), SIGSTOP);
    sys_exit(60)
}

/// Reap `pid` within 5 s: the signal that killed it, -(status) for an
/// exit, -1000 if it did not end
fn killed_by(pid: i64) -> i64 {
    let mut st = 0i32;
    for _ in 0..500 {
        let r = sys_wait4(pid, Some(&mut st), WNOHANG, None);
        if r == pid {
            return if st & 0x7f != 0 {
                i64::from(st & 0x7f)
            } else {
                -i64::from(st)
            };
        }
        if r < 0 {
            return r;
        }
        crate::helpers::sleep_ms(10);
    }
    -1000
}

/// SIGIO_PGRP_KILL: a fatal F_SETSIG signal sent to a process group by
/// SIGIO kills the leader and a two-thread member, while a member in a
/// ptrace stop keeps its stop ('t'); kill(-pgrp, SIGKILL) then ends
/// the stop, its tracer's wait reporting the kill (Linux send_sigio,
/// __kill_pgrp_info under tasklist_lock, complete_signal's group kill)
fn test_pgrp_kill() {
    let mut t = crate::harness::T::new(b"SIGIO_PGRP_KILL");
    let go = pipe();
    let ready = pipe();
    let l = sys_fork();
    if l == 0 {
        sys_setpgid(0, 0);
        sys_exit(pgrp_kill_leader(go) as u64)
    }
    sys_setpgid(l as u64, l as u64);
    let m = sys_fork();
    if m == 0 {
        sys_exit(pgrp_kill_threads(l, ready) as u64)
    }
    sys_setpgid(m as u64, l as u64);
    let tr = sys_fork();
    if tr == 0 {
        pgrp_kill_traced(l)
    }
    sys_setpgid(tr as u64, l as u64);
    let mut st = 0i32;
    let w = sys_wait4(tr, Some(&mut st), 0, None);
    let stop = if w == tr {
        i64::from((st >> 8) & 0xff)
    } else {
        w
    };
    t.eq(b"stop", stop, i64::from(SIGSTOP));
    let mut b = [0u8; 1];
    t.eq(b"ready", sys_read(ready[0] as u64, &mut b), 1);
    sys_write(go[1] as u64, b"g");
    let mk = killed_by(m);
    t.eq(b"threads", mk, i64::from(SIGTERM));
    let state = crate::signal::ptrace::exit::stat_state(tr);
    t.eq(b"traced", i64::from(state), i64::from(b't'));
    t.eq(b"kill", sys_kill(-l, SIGKILL), 0);
    let tk = killed_by(tr);
    t.eq(b"traced killed", tk, i64::from(SIGKILL));
    let lk = killed_by(l);
    t.eq(b"leader", lk, i64::from(SIGTERM));
    // What a failed run left
    for (p, k) in [(l, lk), (m, mk), (tr, tk)] {
        if k < 0 {
            crate::helpers::reap(p);
        }
    }
    close2(go);
    close2(ready);
    t.done();
}
