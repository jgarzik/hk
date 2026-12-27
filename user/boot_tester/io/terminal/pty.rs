//! Unix98 PTY and N_TTY input tests (run on both hk and Linux)
//!
//! Tests:
//! - PTY_DEVPTS: newinstance devpts mount (DEVPTS_SUPER_MAGIC 0x1cd1),
//!   ptmx open, TIOCGPTN, TIOCGPTLCK/TIOCSPTLCK, locked slave EIO,
//!   getdents64 listing, TIOCGPTPEER, /dev/ptmx + sibling /dev/pts mount,
//!   and node removal on last master close.
//! - PTY_NTTY_CANON: N_TTY canonical line editing (VERASE backspace echo,
//!   ICRNL, ONLCR echo, VKILL, VEOF partial + zero-byte EOF).
//! - PTY_NTTY_RAW: N_TTY non-canonical mode (!ICANON & !ECHO), VMIN
//!   threshold, and VMIN=0/VTIME=1 read timeout.
//! - PTY_NTTY_ISIG: N_TTY ISIG delivery (VINTR Ctrl-C -> SIGINT to the
//!   slave's foreground process group).
//! - PTY_WINSZ_CLOSE: TIOCSWINSZ propagation from master to slave with
//!   SIGWINCH, slave close drain -> EIO + POLLHUP on master, and master
//!   close hangup -> EOF + POLLHUP on slave.
//! - PTY_LEADER_EXIT: a session leader's exit does not hang up a pty
//!   (Linux disassociate_ctty: only other drivers' ttys): the
//!   foreground group gets SIGHUP and no SIGCONT, and the slave's open
//!   descriptors keep working
//! - PTY_NTTY_VDISABLE: a control character set to 0 is disabled (Linux
//!   __DISABLED_CHAR): with IXON and no START/STOP an input NUL is data;
//!   VEOL2 ends a line only under IEXTEN; ECHONL echoes the newline
//!   only, not VEOL
//! - PTY_NB_READ: input written to the master is there for the slave's
//!   next poll and non-blocking read (Linux n_tty_poll and n_tty_read
//!   flush the port's buffer work first)
//! - PTY_URING_POLL: an io_uring poll of the slave completes while input
//!   keeps arriving, and the input still reaches the slave: the poll's
//!   completion work and the port's buffer work do not wait for each
//!   other (Linux runs the buffer work on its own unbound workqueue)

use crate::path::Path;
use core::sync::atomic::{AtomicU32, Ordering};
use hk_syscall::SigAction;

use crate::harness::{R, check, report_r};
use crate::helpers::sleep_ms;
use crate::io::fd::nonblock::sigaction;
use crate::uring::Ring;
use hk_syscall::{
    IORING_OP_POLL_ADD, In, Int, IoUringSqe, LinuxStatFs, O_RDONLY, O_RDWR, Out, POLLHUP, POLLIN,
    PollFd, cmds, sys_close, sys_exit, sys_fork, sys_getdents64, sys_ioctl, sys_mkdir, sys_mount,
    sys_open, sys_pipe, sys_poll, sys_read, sys_rmdir, sys_setsid, sys_statfs, sys_umount2,
    sys_wait4, sys_write,
};

const O_NOCTTY: u32 = 0o400;
const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;

// SAFETY: numbers and arguments as in Linux include/uapi/asm-
// generic/ioctls.h
cmds! {
    unsafe Ioctl {
        TCGETS = 0x5401 => Out<[u8; 36]>;
        TCSETS = 0x5402 => In<[u8; 36]>;
        TIOCGWINSZ = 0x5413 => Out<[u16; 4]>;
        TIOCSWINSZ = 0x5414 => In<[u16; 4]>;
        TIOCGPTN = 0x8004_5430 => Out<u32>;
        TIOCSPTLCK = 0x4004_5431 => In<i32>;
        TIOCGPTLCK = 0x8004_5439 => Out<i32>;
        TIOCGPTPEER = 0x5441 => Int;
    }
}

const ENOENT: i64 = -2;
const EINTR: i64 = -4;
const EIO: i64 = -5;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;

const SIGHUP: u32 = 1;
const SIGINT: u32 = 2;
const SIGCONT: u32 = 18;
const SIGWINCH: u32 = 28;

// struct termios offsets (asm-generic, 36 bytes)
const T_SIZE: usize = 36;
const C_IFLAG: usize = 0;
const C_OFLAG: usize = 4;
const C_LFLAG: usize = 12;
const C_CC: usize = 17;
const VTIME: usize = 5;
const VMIN: usize = 6;

const ICRNL: u32 = 0x100;
const OPOST: u32 = 0x01;
const ISIG: u32 = 0x001;
const ICANON: u32 = 0x002;
const ECHO: u32 = 0x008;

static SIG_COUNT: AtomicU32 = AtomicU32::new(0);

extern "C" fn sig_inc(_sig: i32) {
    SIG_COUNT.store(SIG_COUNT.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn set_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

/// `<prefix><n>`
fn fmt_pts_path(prefix: &[u8], n: u32) -> Path {
    Path::new().with(prefix).with(n)
}

/// Read up to `buf.len()` bytes with a poll timeout per read (ms).
fn read_exact_timed(fd: u64, buf: &mut [u8], timeout_ms: i32) -> i64 {
    let mut got = 0usize;
    while got < buf.len() {
        let mut pfd = PollFd {
            fd: fd as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), timeout_ms);
        if pr == EINTR {
            continue;
        }
        if pr <= 0 {
            break;
        }
        let r = sys_read(fd, &mut buf[got..]);
        if r == EINTR {
            continue;
        }
        if r <= 0 {
            return if got > 0 { got as i64 } else { r };
        }
        got += r as usize;
    }
    got as i64
}

/// Ensure `/dev/pts` is mounted with `devpts` so `/dev/ptmx` works.
pub(super) fn ensure_devpts() -> Result<(), i64> {
    let r = sys_mkdir(c"/dev/pts", 0o755);
    if r < 0 && r != EEXIST {
        return Err(r);
    }
    let m = sys_mount(
        Some(c"devpts"),
        c"/dev/pts",
        Some(c"devpts"),
        0,
        Some(c"mode=0620,ptmxmode=0666"),
    );
    if m < 0 && m != EBUSY {
        return Err(m);
    }
    Ok(())
}

/// Allocate an unlocked `(master_fd, slave_fd, pty_num)` pair via `/dev/ptmx`.
pub(super) fn open_pty_pair() -> Result<(u64, u64, u32), i64> {
    let m = sys_open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
    if m < 0 {
        return Err(m);
    }
    let mut idx: u32 = u32::MAX;
    let r = sys_ioctl(m as i32, TIOCGPTN, &mut idx);
    if r < 0 {
        sys_close(m as u64);
        return Err(r);
    }
    let unlock: i32 = 0;
    let r = sys_ioctl(m as i32, TIOCSPTLCK, &unlock);
    if r < 0 {
        sys_close(m as u64);
        return Err(r);
    }
    let path = fmt_pts_path(b"/dev/pts/", idx);
    let s = sys_open(&path, O_RDWR | O_NOCTTY, 0);
    if s < 0 {
        sys_close(m as u64);
        return Err(s);
    }
    Ok((m as u64, s as u64, idx))
}

/// Scan `dir_fd` via getdents64 and check whether both `a` and `b` exist.
fn dir_has_names(dir_fd: u64, a: &[u8], b: &[u8]) -> bool {
    let mut buf = [0u8; 1024];
    let mut saw_a = false;
    let mut saw_b = false;
    loop {
        let n = sys_getdents64(dir_fd, &mut buf);
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        let end = n as usize;
        while off + 19 <= end {
            let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
            if reclen == 0 || off + reclen > end {
                break;
            }
            let name_bytes = &buf[off + 19..off + reclen];
            let nlen = name_bytes
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(name_bytes.len());
            let name = &name_bytes[..nlen];
            if name == a {
                saw_a = true;
            }
            if name == b {
                saw_b = true;
            }
            off += reclen;
        }
    }
    saw_a && saw_b
}

pub fn run_tests() {
    report_r(b"PTY_DEVPTS", test_devpts());
    report_r(b"PTY_NTTY_CANON", test_ntty_canon());
    report_r(b"PTY_NTTY_RAW", test_ntty_raw());
    report_r(b"PTY_NTTY_ISIG", test_ntty_isig());
    report_r(b"PTY_WINSZ_CLOSE", test_winsz_close());
    report_r(b"PTY_LEADER_EXIT", test_leader_exit());
    report_r(b"PTY_NTTY_VDISABLE", test_ntty_vdisable());
    report_r(b"PTY_NB_READ", test_nb_read());
    // Run in an isolated child so Linux's async io_ring_exit_work (TWA_SIGNAL)
    // does not interrupt subsequent non-restarting waits on PID 1.
    crate::harness::isolated(b"PTY_URING_POLL", || {
        report_r(b"PTY_URING_POLL", test_uring_poll());
    });
}

static HUPS: AtomicU32 = AtomicU32::new(0);
static CONTS: AtomicU32 = AtomicU32::new(0);

extern "C" fn hup_inc(_sig: i32) {
    HUPS.store(HUPS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

extern "C" fn cont_inc(_sig: i32) {
    CONTS.store(CONTS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

/// The leader's child, in the foreground group of the pty `s`: 0 if it
/// gets one SIGHUP, no SIGCONT, and can still write to the slave
fn leader_child(s: u64, ready: u64) -> u64 {
    HUPS.store(0, Ordering::Relaxed);
    CONTS.store(0, Ordering::Relaxed);
    sigaction(SIGHUP, SigAction::new(hup_inc, 0));
    sigaction(SIGCONT, SigAction::new(cont_inc, 0));
    let _ = sys_write(ready, b"R");
    sys_close(ready);
    for _ in 0..300 {
        if HUPS.load(Ordering::Relaxed) != 0 {
            break;
        }
        crate::helpers::sleep_ms(10);
    }
    // A SIGCONT that followed the SIGHUP would be here by now
    crate::helpers::sleep_ms(100);
    let w = sys_write(s, b"x");
    u64::from(HUPS.load(Ordering::Relaxed) != 1)
        | u64::from(CONTS.load(Ordering::Relaxed) != 0) << 1
        | u64::from(w != 1) << 2
}

fn test_leader_exit() -> R {
    use hk_syscall::{PR_SET_CHILD_SUBREAPER, sys_prctl};
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    // `keep`: a descriptor of the slave outside the session
    let (m, keep, idx) = open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;
    let mut pfd = [0i32; 2];
    let pr = sys_pipe(&mut pfd);
    check(b"pipe", pr == 0, pr)?;
    // The leader's child comes to us when the leader exits
    let r = sys_prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    check(b"subreaper", r == 0, r)?;

    let leader = sys_fork();
    check(b"fork", leader >= 0, leader)?;
    if leader == 0 {
        sys_close(m);
        sys_close(keep);
        if sys_setsid() < 0 {
            sys_exit(10);
        }
        // No O_NOCTTY: the session's controlling tty
        let s = sys_open(&fmt_pts_path(b"/dev/pts/", idx), O_RDWR, 0);
        if s < 0 {
            sys_exit(11);
        }
        let child = sys_fork();
        if child == 0 {
            sys_close(pfd[0] as u64);
            sys_exit(leader_child(s as u64, pfd[1] as u64));
        }
        sys_close(pfd[1] as u64);
        // Exit once the child has its handlers
        let mut ready = [0u8; 1];
        let rn = sys_read(pfd[0] as u64, &mut ready);
        sys_exit(if child > 0 && rn == 1 { 0 } else { 12 });
    }
    sys_close(pfd[0] as u64);
    sys_close(pfd[1] as u64);

    let mut st = 0i32;
    let wr = sys_wait4(leader, Some(&mut st), 0, None);
    let mut cst = -1i32;
    let cw = sys_wait4(-1, Some(&mut cst), 0, None);
    let kw = sys_write(keep, b"y");
    let _ = sys_prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0);
    sys_close(keep);
    sys_close(m);
    check(b"leader", wr == leader && st == 0, i64::from(st))?;
    check(b"child reaped", cw > 0, cw)?;
    // 1: SIGHUP count, 2: a SIGCONT, 4: its write failed
    check(b"child", cst == 0, i64::from(cst >> 8))?;
    check(b"write after the leader's exit", kw == 1, kw)?;
    Ok(())
}

fn test_ntty_vdisable() -> R {
    const IXON: u32 = 0o2000;
    const ECHONL: u32 = 0o100;
    const IEXTEN: u32 = 0o100000;
    const VSTART: usize = 8;
    const VSTOP: usize = 9;
    const VEOL: usize = 11;
    const VEOL2: usize = 16;
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;

    let res = (|| -> R {
        let mut t = [0u8; T_SIZE];
        let r = sys_ioctl(s as i32, TCGETS, &mut t);
        check(b"TCGETS", r == 0, r)?;

        // Raw, IXON with START and STOP disabled: NUL is input
        let iflag = (u32_at(&t, C_IFLAG) & !ICRNL) | IXON;
        let oflag = u32_at(&t, C_OFLAG) & !OPOST;
        let lflag = u32_at(&t, C_LFLAG) & !(ICANON | ECHO | ISIG | IEXTEN);
        set_u32(&mut t, C_IFLAG, iflag);
        set_u32(&mut t, C_OFLAG, oflag);
        set_u32(&mut t, C_LFLAG, lflag);
        t[C_CC + VMIN] = 1;
        t[C_CC + VTIME] = 0;
        t[C_CC + VSTART] = 0;
        t[C_CC + VSTOP] = 0;
        let r = sys_ioctl(s as i32, TCSETS, &t);
        check(b"TCSETS ixon", r == 0, r)?;
        let w = sys_write(m, b"\0a");
        check(b"write NUL", w == 2, w)?;
        let mut buf = [0xffu8; 2];
        let n = read_exact_timed(s, &mut buf, 500);
        check(b"NUL read", n == 2 && buf == [0, b'a'], n)?;
        // Output was not stopped by it
        let w = sys_write(s, b"o");
        check(b"slave write", w == 1, w)?;
        let mut o = [0u8; 1];
        let n = read_exact_timed(m, &mut o, 500);
        check(b"output flows", n == 1 && o[0] == b'o', n)?;

        // Canonical, ECHONL without ECHO, no IEXTEN: VEOL ends a line
        // and is not echoed, VEOL2 is an ordinary character
        set_u32(&mut t, C_LFLAG, (lflag | ICANON | ECHONL) & !ECHO);
        t[C_CC + VEOL] = b'!';
        t[C_CC + VEOL2] = b'#';
        let r = sys_ioctl(s as i32, TCSETS, &t);
        check(b"TCSETS canon", r == 0, r)?;
        let w = sys_write(m, b"a#b!");
        check(b"write line", w == 4, w)?;
        // One read: one line
        let mut pfd = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 500);
        check(b"line ready", pr == 1, pr)?;
        let mut line = [0u8; 8];
        let n = sys_read(s, &mut line);
        check(b"VEOL2 without IEXTEN", n == 4 && &line[..4] == b"a#b!", n)?;
        let w = sys_write(m, b"\n");
        check(b"write newline", w == 1, w)?;
        let mut echo = [0u8; 4];
        let n = read_exact_timed(m, &mut echo, 200);
        check(
            b"ECHONL echoes the newline only",
            n == 1 && echo[0] == b'\n',
            n,
        )?;
        Ok(())
    })();

    sys_close(s);
    sys_close(m);
    res
}

fn test_nb_read() -> R {
    use hk_syscall::{F_SETFL, O_NONBLOCK, sys_fcntl};
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;

    let res = (|| -> R {
        let mut t = [0u8; T_SIZE];
        let r = sys_ioctl(s as i32, TCGETS, &mut t);
        check(b"TCGETS", r == 0, r)?;
        let lflag = u32_at(&t, C_LFLAG) & !(ICANON | ECHO | ISIG);
        set_u32(&mut t, C_LFLAG, lflag);
        t[C_CC + VMIN] = 1;
        t[C_CC + VTIME] = 0;
        let r = sys_ioctl(s as i32, TCSETS, &t);
        check(b"TCSETS raw", r == 0, r)?;
        let r = sys_fcntl(s as i32, F_SETFL, u64::from(O_RDWR | O_NONBLOCK));
        check(b"O_NONBLOCK", r == 0, r)?;

        for i in 0..400i64 {
            let w = sys_write(m, b"z");
            check(b"write", w == 1, w)?;
            // Even rounds poll first, odd ones read at once
            if i % 2 == 0 {
                let mut pfd = PollFd {
                    fd: s as i32,
                    events: POLLIN,
                    revents: 0,
                };
                let pr = sys_poll(core::slice::from_mut(&mut pfd), 0);
                check(b"poll sees the input", pr == 1, i)?;
            }
            let mut b = [0u8; 4];
            let n = sys_read(s, &mut b);
            check(
                b"non-blocking read",
                n == 1 && b[0] == b'z',
                if n == 1 { i } else { n },
            )?;
        }
        Ok(())
    })();

    sys_close(s);
    sys_close(m);
    res
}

/// Raw mode on `s` with `VMIN` = `vmin` and no `VTIME`
fn set_raw(s: u64, vmin: u8) -> i64 {
    let mut t = [0u8; T_SIZE];
    let r = sys_ioctl(s as i32, TCGETS, &mut t);
    if r != 0 {
        return r;
    }
    let iflag = u32_at(&t, C_IFLAG) & !ICRNL;
    let oflag = u32_at(&t, C_OFLAG) & !OPOST;
    let lflag = u32_at(&t, C_LFLAG) & !(ICANON | ECHO | ISIG);
    set_u32(&mut t, C_IFLAG, iflag);
    set_u32(&mut t, C_OFLAG, oflag);
    set_u32(&mut t, C_LFLAG, lflag);
    t[C_CC + VMIN] = vmin;
    t[C_CC + VTIME] = 0;
    sys_ioctl(s as i32, TCSETS, &t)
}

/// The CQE of the one request on `r`, waited for up to `ms`
fn cqe_within(r: &Ring, ms: u64) -> Option<i32> {
    for _ in 0..ms / 10 {
        if let Some(c) = r.pop() {
            return Some(c.res);
        }
        sleep_ms(10);
    }
    r.pop().map(|c| c.res)
}

/// Each byte wakes the poll's wait entry while the master's next write
/// queues the port's buffer work again, so the poll's completion work
/// polls a tty whose buffer work is pending
fn test_uring_poll() -> R {
    const MIN: u8 = 255;
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;
    let res = (|| -> R {
        let r = set_raw(s, MIN);
        check(b"raw vmin=255", r == 0, r)?;
        let mut ring = Ring::simple(4).map_err(|e| (b"ring" as &[u8], e))?;
        let mut p = IoUringSqe::new(IORING_OP_POLL_ADD, s as i32, 1);
        p.op_flags = POLLIN as u32;
        ring.push(p);
        let n = ring.enter(1, 0, 0);
        check(b"submit", n == 1, n)?;
        for _ in 0..usize::from(MIN) {
            let w = sys_write(m, b"x");
            check(b"write", w == 1, w)?;
        }
        let got = cqe_within(&ring, 2000).map_or(-1, i64::from);
        check(
            b"poll ends readable",
            got > 0 && got & i64::from(POLLIN) != 0,
            got,
        )?;
        // The buffer work still runs: every byte reaches the slave
        // (VMIN 1 for the reads: Linux hands out 64 bytes a read, and a
        // poll does not see the rest while it is below VMIN)
        let r = set_raw(s, 1);
        check(b"raw vmin=1", r == 0, r)?;
        let mut buf = [0u8; MIN as usize];
        let n = read_exact_timed(s, &mut buf, 2000);
        check(b"read all", n == i64::from(MIN), n)
    })();
    sys_close(s);
    sys_close(m);
    res
}

fn test_devpts() -> R {
    let mp = c"/tmp/ptytest";
    let r = sys_mkdir(mp, 0o755);
    check(b"mkdir", r == 0 || r == EEXIST, r)?;

    let m = sys_mount(
        Some(c"devpts"),
        mp,
        Some(c"devpts"),
        0,
        Some(c"newinstance,mode=0620,ptmxmode=0666"),
    );
    check(b"mount devpts", m == 0, m)?;

    let res = (|| -> R {
        let mut st = LinuxStatFs::default();
        let sr = sys_statfs(mp, &mut st);
        check(b"statfs", sr == 0, sr)?;
        check(b"statfs magic", st.f_type == DEVPTS_SUPER_MAGIC, st.f_type)?;

        let master = sys_open(c"/tmp/ptytest/ptmx", O_RDWR | O_NOCTTY, 0);
        check(b"open ptmx", master >= 0, master)?;

        let mut idx: u32 = 99;
        let r = sys_ioctl(master as i32, TIOCGPTN, &mut idx);
        check(b"TIOCGPTN", r == 0 && idx == 0, i64::from(idx))?;

        let mut locked: i32 = -1;
        let r = sys_ioctl(master as i32, TIOCGPTLCK, &mut locked);
        check(
            b"TIOCGPTLCK initial",
            r == 0 && locked == 1,
            i64::from(locked),
        )?;

        // Slave open and TIOCGPTPEER must fail with EIO while locked
        let bad = sys_open(c"/tmp/ptytest/0", O_RDWR | O_NOCTTY, 0);
        check(b"locked slave open EIO", bad == EIO, bad)?;
        let bad_peer = sys_ioctl(master as i32, TIOCGPTPEER, u64::from(O_RDWR | O_NOCTTY));
        check(b"locked TIOCGPTPEER EIO", bad_peer == EIO, bad_peer)?;

        // Unlock
        let zero: i32 = 0;
        let r = sys_ioctl(master as i32, TIOCSPTLCK, &zero);
        check(b"TIOCSPTLCK(0)", r == 0, r)?;
        let r = sys_ioctl(master as i32, TIOCGPTLCK, &mut locked);
        check(
            b"TIOCGPTLCK unlocked",
            r == 0 && locked == 0,
            i64::from(locked),
        )?;

        // Directory listing contains "ptmx" and "0"
        let dfd = sys_open(mp, O_RDONLY, 0);
        check(b"open devpts dir", dfd >= 0, dfd)?;
        let listed = dir_has_names(dfd as u64, b"ptmx", b"0");
        sys_close(dfd as u64);
        check(b"readdir ptmx and 0", listed, 0)?;

        // TIOCGPTPEER opens slave directly
        let peer = sys_ioctl(master as i32, TIOCGPTPEER, u64::from(O_RDWR | O_NOCTTY));
        check(b"TIOCGPTPEER", peer >= 0, peer)?;
        sys_close(peer as u64);

        // Open slave by path and test slave -> master OPOST/ONLCR write
        let slave = sys_open(c"/tmp/ptytest/0", O_RDWR | O_NOCTTY, 0);
        check(b"open slave 0", slave >= 0, slave)?;
        let w = sys_write(slave as u64, b"ok\n");
        check(b"slave write", w == 3, w)?;
        let mut rbuf = [0u8; 4];
        let n = read_exact_timed(master as u64, &mut rbuf, 500);
        check(b"master read ONLCR", n == 4 && &rbuf == b"ok\r\n", n)?;

        sys_close(slave as u64);
        sys_close(master as u64);

        // Node /tmp/ptytest/0 must disappear after last master close
        let gone = sys_open(c"/tmp/ptytest/0", O_RDWR | O_NOCTTY, 0);
        check(b"slave node removed", gone == ENOENT, gone)?;
        Ok(())
    })();

    let u = sys_umount2(mp, 0);
    let _ = sys_rmdir(mp);
    res?;
    check(b"umount devpts", u == 0, u)?;

    // Also verify /dev/ptmx resolving sibling /dev/pts mount
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _idx) = open_pty_pair().map_err(|e| (b"open /dev/ptmx pair" as &[u8], e))?;
    let w = sys_write(s, b"Z");
    let mut b1 = [0u8; 1];
    let n = read_exact_timed(m, &mut b1, 500);
    sys_close(s);
    sys_close(m);
    check(b"/dev/ptmx roundtrip", w == 1 && n == 1 && b1[0] == b'Z', n)?;
    Ok(())
}

fn test_ntty_canon() -> R {
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;

    let res = (|| -> R {
        // 1. Canonical line editing: "abx" + VERASE (0x7f) + "c" + CR (ICRNL -> NL)
        let input = b"abx\x7fc\r";
        let w = sys_write(m, input);
        check(b"master write canon", w == input.len() as i64, w)?;

        let mut line = [0u8; 4];
        let n = read_exact_timed(s, &mut line, 500);
        check(b"slave read edited line", n == 4 && &line == b"abc\n", n)?;

        // Echo on master: "abx" + "\x08 \x08" + "c" + "\r\n" (9 bytes)
        let want_echo = b"abx\x08 \x08c\r\n";
        let mut echo = [0u8; 9];
        let en = read_exact_timed(m, &mut echo, 500);
        check(
            b"echo bytes",
            en == want_echo.len() as i64 && &echo == want_echo,
            en,
        )?;

        // 2. VKILL (0x15 Ctrl-U) wipes line before "good\n"
        let kill_in = b"junk\x15good\n";
        let w = sys_write(m, kill_in);
        check(b"master write vkill", w == kill_in.len() as i64, w)?;
        let mut kbuf = [0u8; 5];
        let kn = read_exact_timed(s, &mut kbuf, 500);
        check(b"slave read after vkill", kn == 5 && &kbuf == b"good\n", kn)?;

        // 3. VEOF (0x04 Ctrl-D): flushes partial line without newline, then 0-byte EOF
        let w = sys_write(m, b"part\x04");
        check(b"master write partial eof", w == 5, w)?;
        let mut pbuf = [0u8; 4];
        let pn = read_exact_timed(s, &mut pbuf, 500);
        check(b"slave read partial eof", pn == 4 && &pbuf == b"part", pn)?;

        let w = sys_write(m, b"\x04");
        check(b"master write empty eof", w == 1, w)?;
        let mut pfd = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 500);
        check(
            b"poll eof ready",
            pr == 1 && (pfd.revents & POLLIN) != 0,
            pr,
        )?;
        let mut zbuf = [0u8; 8];
        let zn = sys_read(s, &mut zbuf);
        check(b"slave read 0 on VEOF", zn == 0, zn)?;
        Ok(())
    })();

    sys_close(s);
    sys_close(m);
    res
}

fn test_ntty_raw() -> R {
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;

    let res = (|| -> R {
        let mut t = [0u8; T_SIZE];
        let r = sys_ioctl(s as i32, TCGETS, &mut t);
        check(b"TCGETS", r == 0, r)?;

        // Raw mode, VMIN=3, VTIME=0
        let iflag = u32_at(&t, C_IFLAG) & !ICRNL;
        let oflag = u32_at(&t, C_OFLAG) & !OPOST;
        let lflag = u32_at(&t, C_LFLAG) & !(ICANON | ECHO | ISIG);
        set_u32(&mut t, C_IFLAG, iflag);
        set_u32(&mut t, C_OFLAG, oflag);
        set_u32(&mut t, C_LFLAG, lflag);
        t[C_CC + VMIN] = 3;
        t[C_CC + VTIME] = 0;
        let r = sys_ioctl(s as i32, TCSETS, &t);
        check(b"TCSETS raw vmin=3", r == 0, r)?;

        // Write 2 bytes: below VMIN=3 so poll must not report readable yet
        let w = sys_write(m, b"12");
        check(b"write 2 bytes", w == 2, w)?;
        let mut pfd = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 30);
        check(b"poll below VMIN=3", pr == 0, pr)?;

        // 3rd byte satisfies VMIN=3
        let w = sys_write(m, b"3");
        check(b"write 3rd byte", w == 1, w)?;
        let mut rbuf = [0u8; 3];
        let n = read_exact_timed(s, &mut rbuf, 500);
        check(b"read raw VMIN=3", n == 3 && &rbuf == b"123", n)?;

        // No echo on master
        let mut mpfd = PollFd {
            fd: m as i32,
            events: POLLIN,
            revents: 0,
        };
        let mpr = sys_poll(core::slice::from_mut(&mut mpfd), 20);
        check(b"no echo in raw mode", mpr == 0, mpr)?;

        // VMIN=0, VTIME=1 (100ms): read with no input times out and returns 0
        t[C_CC + VMIN] = 0;
        t[C_CC + VTIME] = 1;
        let r = sys_ioctl(s as i32, TCSETS, &t);
        check(b"TCSETS vmin=0 vtime=1", r == 0, r)?;
        let mut tbuf = [0u8; 8];
        let tn = sys_read(s, &mut tbuf);
        check(b"raw VTIME=1 timeout read=0", tn == 0, tn)?;
        Ok(())
    })();

    sys_close(s);
    sys_close(m);
    res
}

fn test_ntty_isig() -> R {
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let m = sys_open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
    check(b"open ptmx", m >= 0, m)?;
    let mut idx: u32 = 0;
    let r = sys_ioctl(m as i32, TIOCGPTN, &mut idx);
    check(b"TIOCGPTN", r == 0, r)?;
    let zero: i32 = 0;
    let r = sys_ioctl(m as i32, TIOCSPTLCK, &zero);
    check(b"TIOCSPTLCK", r == 0, r)?;

    let mut pfd = [0i32; 2];
    let pr = sys_pipe(&mut pfd);
    check(b"pipe", pr == 0, pr)?;

    let pid = sys_fork();
    check(b"fork", pid >= 0, pid)?;
    if pid == 0 {
        sys_close(m as u64);
        sys_close(pfd[0] as u64);
        if sys_setsid() < 0 {
            sys_exit(10);
        }
        let spath = fmt_pts_path(b"/dev/pts/", idx);
        // Open WITHOUT O_NOCTTY so this slave becomes the session's controlling tty
        let s = sys_open(&spath, O_RDWR, 0);
        if s < 0 {
            sys_exit(11);
        }
        SIG_COUNT.store(0, Ordering::Relaxed);
        sigaction(SIGINT, SigAction::new(sig_inc, 0));
        let _ = sys_write(pfd[1] as u64, b"R");
        sys_close(pfd[1] as u64);

        // Wait up to 1s for SIGINT (poll returns EINTR when signal runs)
        let mut dummy = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let _ = sys_poll(core::slice::from_mut(&mut dummy), 1000);
        sys_close(s as u64);
        let code = if SIG_COUNT.load(Ordering::Relaxed) >= 1 {
            0
        } else {
            13
        };
        sys_exit(code);
    }

    sys_close(pfd[1] as u64);
    let mut ready = [0u8; 1];
    let rn = sys_read(pfd[0] as u64, &mut ready);
    sys_close(pfd[0] as u64);

    // Send VINTR (Ctrl-C) from master
    let w = sys_write(m as u64, b"\x03");
    let mut status: i32 = 0;
    let wr = sys_wait4(pid, Some(&mut status), 0, None);
    sys_close(m as u64);

    check(b"child ready", rn == 1, rn)?;
    check(b"write Ctrl-C", w == 1, w)?;
    check(
        b"child caught SIGINT",
        wr == pid && status == 0,
        i64::from(status),
    )?;
    Ok(())
}

fn test_winsz_close() -> R {
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;

    // 1. TIOCSWINSZ on master propagates to slave and sends SIGWINCH
    {
        let m = sys_open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
        check(b"open ptmx winsz", m >= 0, m)?;
        let mut idx: u32 = 0;
        let r = sys_ioctl(m as i32, TIOCGPTN, &mut idx);
        check(b"TIOCGPTN winsz", r == 0, r)?;
        let zero: i32 = 0;
        let r = sys_ioctl(m as i32, TIOCSPTLCK, &zero);
        check(b"TIOCSPTLCK winsz", r == 0, r)?;

        let mut pfd = [0i32; 2];
        let pr = sys_pipe(&mut pfd);
        check(b"pipe winsz", pr == 0, pr)?;

        let pid = sys_fork();
        check(b"fork winsz", pid >= 0, pid)?;
        if pid == 0 {
            sys_close(m as u64);
            sys_close(pfd[0] as u64);
            if sys_setsid() < 0 {
                sys_exit(20);
            }
            let spath = fmt_pts_path(b"/dev/pts/", idx);
            let s = sys_open(&spath, O_RDWR, 0);
            if s < 0 {
                sys_exit(21);
            }
            SIG_COUNT.store(0, Ordering::Relaxed);
            sigaction(SIGWINCH, SigAction::new(sig_inc, 0));
            let _ = sys_write(pfd[1] as u64, b"R");
            sys_close(pfd[1] as u64);

            let mut dummy = PollFd {
                fd: s as i32,
                events: POLLIN,
                revents: 0,
            };
            let _ = sys_poll(core::slice::from_mut(&mut dummy), 1000);
            let mut ws = [0u16; 4];
            let gr = sys_ioctl(s as i32, TIOCGWINSZ, &mut ws);
            sys_close(s as u64);
            if gr == 0 && SIG_COUNT.load(Ordering::Relaxed) >= 1 && ws[0] == 40 && ws[1] == 120 {
                sys_exit(0);
            }
            sys_exit(23);
        }

        sys_close(pfd[1] as u64);
        let mut ready = [0u8; 1];
        let rn = sys_read(pfd[0] as u64, &mut ready);
        sys_close(pfd[0] as u64);

        let ws: [u16; 4] = [40, 120, 0, 0];
        let sr = sys_ioctl(m as i32, TIOCSWINSZ, &ws);
        let mut status: i32 = 0;
        let wr = sys_wait4(pid, Some(&mut status), 0, None);
        sys_close(m as u64);

        check(b"TIOCSWINSZ", rn == 1 && sr == 0, sr)?;
        check(
            b"slave SIGWINCH + TIOCGWINSZ",
            wr == pid && status == 0,
            i64::from(status),
        )?;
    }

    // 2. Slave writes then closes -> master drains bytes then gets EIO & POLLHUP
    {
        let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty drain" as &[u8], e))?;
        let w = sys_write(s, b"tail\n");
        sys_close(s);
        check(b"slave write tail", w == 5, w)?;

        let mut buf = [0u8; 16];
        let mut got = 0usize;
        let mut end_err = 0i64;
        for _ in 0..8 {
            let r = sys_read(m, &mut buf[got..]);
            if r > 0 {
                got += r as usize;
            } else {
                end_err = r;
                break;
            }
        }
        let mut pfd = PollFd {
            fd: m as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 100);
        sys_close(m);

        check(
            b"master drained tail",
            got == 6 && &buf[..6] == b"tail\r\n",
            got as i64,
        )?;
        check(b"master EIO after drain", end_err == EIO, end_err)?;
        check(
            b"master POLLHUP",
            pr == 1 && (pfd.revents & POLLHUP) != 0,
            i64::from(pfd.revents),
        )?;
    }

    // 3. Master closes -> slave gets EOF (0) and POLLHUP; index stays reserved until slave closes
    {
        let (m, s, idx1) = open_pty_pair().map_err(|e| (b"open pty hup" as &[u8], e))?;
        sys_close(m);
        let mut pfd = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 100);
        let mut b = [0u8; 8];
        let r = sys_read(s, &mut b);

        // Allocate another pty while hung-up slave `s` is still open: must not reuse `idx1`
        let m2 = sys_open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
        let mut idx2: u32 = u32::MAX;
        if m2 >= 0 {
            let _ = sys_ioctl(m2 as i32, TIOCGPTN, &mut idx2);
            sys_close(m2 as u64);
        }
        sys_close(s);

        check(
            b"slave POLLHUP on master close",
            pr == 1 && (pfd.revents & POLLHUP) != 0,
            i64::from(pfd.revents),
        )?;
        check(b"slave EOF on master close", r == 0, r)?;
        check(
            b"index not reused while slave open",
            m2 >= 0 && idx2 != idx1,
            i64::from(idx2),
        )?;
    }

    // 4. Hung-up pty slave (session-leader exit) still notifies master with EIO + POLLHUP
    {
        let m = sys_open(c"/dev/ptmx", O_RDWR | O_NOCTTY, 0);
        check(b"open ptmx leader-exit", m >= 0, m)?;
        let mut idx: u32 = 0;
        let r = sys_ioctl(m as i32, TIOCGPTN, &mut idx);
        check(b"TIOCGPTN leader-exit", r == 0, r)?;
        let zero: i32 = 0;
        let r = sys_ioctl(m as i32, TIOCSPTLCK, &zero);
        check(b"TIOCSPTLCK leader-exit", r == 0, r)?;

        let pid = sys_fork();
        check(b"fork leader-exit", pid >= 0, pid)?;
        if pid == 0 {
            sys_close(m as u64);
            if sys_setsid() < 0 {
                sys_exit(30);
            }
            let spath = fmt_pts_path(b"/dev/pts/", idx);
            let s = sys_open(&spath, O_RDWR, 0);
            if s < 0 {
                sys_exit(31);
            }
            // Exit while holding controlling slave open -> disassociate_ctty hangs up slave,
            // then process exit closes the hung-up slave fd.
            sys_exit(0);
        }
        let mut status: i32 = 0;
        let wr = sys_wait4(pid, Some(&mut status), 0, None);
        let mut pfd = PollFd {
            fd: m as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 500);
        let mut b = [0u8; 8];
        let rr = sys_read(m as u64, &mut b);
        sys_close(m as u64);

        check(
            b"leader exited cleanly",
            wr == pid && status == 0,
            i64::from(status),
        )?;
        check(
            b"master POLLHUP after leader exit",
            pr == 1 && (pfd.revents & POLLHUP) != 0,
            i64::from(pfd.revents),
        )?;
        check(b"master EIO after leader exit", rr == EIO, rr)?;
    }

    Ok(())
}
