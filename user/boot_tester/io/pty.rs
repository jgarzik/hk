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

use core::sync::atomic::{AtomicU32, Ordering};

use crate::harness::{R, check, report_r};
use crate::io::nonblock::sigaction;
use hk_syscall::{
    LinuxStatFs, O_RDONLY, O_RDWR, POLLHUP, POLLIN, PollFd, sys_close, sys_exit, sys_fork,
    sys_getdents64, sys_ioctl, sys_mkdir, sys_mount, sys_open, sys_pipe, sys_poll, sys_read,
    sys_rmdir, sys_setsid, sys_statfs, sys_umount2, sys_wait4, sys_write,
};

const O_NOCTTY: u32 = 0o400;
const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TIOCGWINSZ: u64 = 0x5413;
const TIOCSWINSZ: u64 = 0x5414;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const TIOCGPTLCK: u64 = 0x8004_5439;
const TIOCGPTPEER: u64 = 0x5441;

const ENOENT: i64 = -2;
const EINTR: i64 = -4;
const EIO: i64 = -5;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;

const SIGINT: u32 = 2;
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

/// Format `<prefix><n>\0` into `buf` and return the slice including NUL.
fn fmt_pts_path<'a>(buf: &'a mut [u8; 64], prefix: &[u8], n: u32) -> &'a [u8] {
    let mut len = prefix.len();
    buf[..len].copy_from_slice(prefix);
    let mut digits = [0u8; 16];
    let mut dlen = 0;
    let mut v = n;
    if v == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while v > 0 {
            digits[dlen] = b'0' + (v % 10) as u8;
            v /= 10;
            dlen += 1;
        }
    }
    for i in (0..dlen).rev() {
        buf[len] = digits[i];
        len += 1;
    }
    buf[len] = 0;
    &buf[..len + 1]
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
        let pr = sys_poll(&mut pfd, 1, timeout_ms);
        if pr == EINTR {
            continue;
        }
        if pr <= 0 {
            break;
        }
        let r = sys_read(fd, buf[got..].as_mut_ptr(), (buf.len() - got) as u64);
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
    let r = sys_mkdir(b"/dev/pts\0".as_ptr(), 0o755);
    if r < 0 && r != EEXIST {
        return Err(r);
    }
    let m = sys_mount(
        b"devpts\0".as_ptr(),
        b"/dev/pts\0".as_ptr(),
        b"devpts\0".as_ptr(),
        0,
        b"mode=0620,ptmxmode=0666\0".as_ptr() as u64,
    );
    if m < 0 && m != EBUSY {
        return Err(m);
    }
    Ok(())
}

/// Allocate an unlocked `(master_fd, slave_fd, pty_num)` pair via `/dev/ptmx`.
pub(super) fn open_pty_pair() -> Result<(u64, u64, u32), i64> {
    let m = sys_open(b"/dev/ptmx\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
    if m < 0 {
        return Err(m);
    }
    let mut idx: u32 = u32::MAX;
    let r = sys_ioctl(m as i32, TIOCGPTN, (&raw mut idx) as u64);
    if r < 0 {
        sys_close(m as u64);
        return Err(r);
    }
    let unlock: i32 = 0;
    let r = sys_ioctl(m as i32, TIOCSPTLCK, (&raw const unlock) as u64);
    if r < 0 {
        sys_close(m as u64);
        return Err(r);
    }
    let mut pbuf = [0u8; 64];
    let path = fmt_pts_path(&mut pbuf, b"/dev/pts/", idx);
    let s = sys_open(path.as_ptr(), O_RDWR | O_NOCTTY, 0);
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
        let n = sys_getdents64(dir_fd, buf.as_mut_ptr(), buf.len() as u64);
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
}

fn test_devpts() -> R {
    let mp = b"/tmp/ptytest\0";
    let r = sys_mkdir(mp.as_ptr(), 0o755);
    check(b"mkdir", r == 0 || r == EEXIST, r)?;

    let m = sys_mount(
        b"devpts\0".as_ptr(),
        mp.as_ptr(),
        b"devpts\0".as_ptr(),
        0,
        b"newinstance,mode=0620,ptmxmode=0666\0".as_ptr() as u64,
    );
    check(b"mount devpts", m == 0, m)?;

    let res = (|| -> R {
        let mut st = LinuxStatFs::default();
        let sr = sys_statfs(mp.as_ptr(), &mut st);
        check(b"statfs", sr == 0, sr)?;
        check(b"statfs magic", st.f_type == DEVPTS_SUPER_MAGIC, st.f_type)?;

        let master = sys_open(b"/tmp/ptytest/ptmx\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        check(b"open ptmx", master >= 0, master)?;

        let mut idx: u32 = 99;
        let r = sys_ioctl(master as i32, TIOCGPTN, (&raw mut idx) as u64);
        check(b"TIOCGPTN", r == 0 && idx == 0, idx as i64)?;

        let mut locked: i32 = -1;
        let r = sys_ioctl(master as i32, TIOCGPTLCK, (&raw mut locked) as u64);
        check(b"TIOCGPTLCK initial", r == 0 && locked == 1, locked as i64)?;

        // Slave open and TIOCGPTPEER must fail with EIO while locked
        let bad = sys_open(b"/tmp/ptytest/0\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        check(b"locked slave open EIO", bad == EIO, bad)?;
        let bad_peer = sys_ioctl(master as i32, TIOCGPTPEER, u64::from(O_RDWR | O_NOCTTY));
        check(b"locked TIOCGPTPEER EIO", bad_peer == EIO, bad_peer)?;

        // Unlock
        let zero: i32 = 0;
        let r = sys_ioctl(master as i32, TIOCSPTLCK, (&raw const zero) as u64);
        check(b"TIOCSPTLCK(0)", r == 0, r)?;
        let r = sys_ioctl(master as i32, TIOCGPTLCK, (&raw mut locked) as u64);
        check(b"TIOCGPTLCK unlocked", r == 0 && locked == 0, locked as i64)?;

        // Directory listing contains "ptmx" and "0"
        let dfd = sys_open(mp.as_ptr(), O_RDONLY, 0);
        check(b"open devpts dir", dfd >= 0, dfd)?;
        let listed = dir_has_names(dfd as u64, b"ptmx", b"0");
        sys_close(dfd as u64);
        check(b"readdir ptmx and 0", listed, 0)?;

        // TIOCGPTPEER opens slave directly
        let peer = sys_ioctl(master as i32, TIOCGPTPEER, u64::from(O_RDWR | O_NOCTTY));
        check(b"TIOCGPTPEER", peer >= 0, peer)?;
        sys_close(peer as u64);

        // Open slave by path and test slave -> master OPOST/ONLCR write
        let slave = sys_open(b"/tmp/ptytest/0\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        check(b"open slave 0", slave >= 0, slave)?;
        let w = sys_write(slave as u64, b"ok\n".as_ptr(), 3);
        check(b"slave write", w == 3, w)?;
        let mut rbuf = [0u8; 4];
        let n = read_exact_timed(master as u64, &mut rbuf, 500);
        check(b"master read ONLCR", n == 4 && &rbuf == b"ok\r\n", n)?;

        sys_close(slave as u64);
        sys_close(master as u64);

        // Node /tmp/ptytest/0 must disappear after last master close
        let gone = sys_open(b"/tmp/ptytest/0\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        check(b"slave node removed", gone == ENOENT, gone)?;
        Ok(())
    })();

    let u = sys_umount2(mp.as_ptr(), 0);
    let _ = sys_rmdir(mp.as_ptr());
    res?;
    check(b"umount devpts", u == 0, u)?;

    // Also verify /dev/ptmx resolving sibling /dev/pts mount
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let (m, s, _idx) = open_pty_pair().map_err(|e| (b"open /dev/ptmx pair" as &[u8], e))?;
    let w = sys_write(s, b"Z".as_ptr(), 1);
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
        let w = sys_write(m, input.as_ptr(), input.len() as u64);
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
        let w = sys_write(m, kill_in.as_ptr(), kill_in.len() as u64);
        check(b"master write vkill", w == kill_in.len() as i64, w)?;
        let mut kbuf = [0u8; 5];
        let kn = read_exact_timed(s, &mut kbuf, 500);
        check(b"slave read after vkill", kn == 5 && &kbuf == b"good\n", kn)?;

        // 3. VEOF (0x04 Ctrl-D): flushes partial line without newline, then 0-byte EOF
        let w = sys_write(m, b"part\x04".as_ptr(), 5);
        check(b"master write partial eof", w == 5, w)?;
        let mut pbuf = [0u8; 4];
        let pn = read_exact_timed(s, &mut pbuf, 500);
        check(b"slave read partial eof", pn == 4 && &pbuf == b"part", pn)?;

        let w = sys_write(m, b"\x04".as_ptr(), 1);
        check(b"master write empty eof", w == 1, w)?;
        let mut pfd = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(&mut pfd, 1, 500);
        check(
            b"poll eof ready",
            pr == 1 && (pfd.revents & POLLIN) != 0,
            pr,
        )?;
        let mut zbuf = [0u8; 8];
        let zn = sys_read(s, zbuf.as_mut_ptr(), zbuf.len() as u64);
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
        let r = sys_ioctl(s as i32, TCGETS, t.as_mut_ptr() as u64);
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
        let r = sys_ioctl(s as i32, TCSETS, t.as_ptr() as u64);
        check(b"TCSETS raw vmin=3", r == 0, r)?;

        // Write 2 bytes: below VMIN=3 so poll must not report readable yet
        let w = sys_write(m, b"12".as_ptr(), 2);
        check(b"write 2 bytes", w == 2, w)?;
        let mut pfd = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(&mut pfd, 1, 30);
        check(b"poll below VMIN=3", pr == 0, pr)?;

        // 3rd byte satisfies VMIN=3
        let w = sys_write(m, b"3".as_ptr(), 1);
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
        let mpr = sys_poll(&mut mpfd, 1, 20);
        check(b"no echo in raw mode", mpr == 0, mpr)?;

        // VMIN=0, VTIME=1 (100ms): read with no input times out and returns 0
        t[C_CC + VMIN] = 0;
        t[C_CC + VTIME] = 1;
        let r = sys_ioctl(s as i32, TCSETS, t.as_ptr() as u64);
        check(b"TCSETS vmin=0 vtime=1", r == 0, r)?;
        let mut tbuf = [0u8; 8];
        let tn = sys_read(s, tbuf.as_mut_ptr(), tbuf.len() as u64);
        check(b"raw VTIME=1 timeout read=0", tn == 0, tn)?;
        Ok(())
    })();

    sys_close(s);
    sys_close(m);
    res
}

fn test_ntty_isig() -> R {
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;
    let m = sys_open(b"/dev/ptmx\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
    check(b"open ptmx", m >= 0, m)?;
    let mut idx: u32 = 0;
    let r = sys_ioctl(m as i32, TIOCGPTN, (&raw mut idx) as u64);
    check(b"TIOCGPTN", r == 0, r)?;
    let zero: i32 = 0;
    let r = sys_ioctl(m as i32, TIOCSPTLCK, (&raw const zero) as u64);
    check(b"TIOCSPTLCK", r == 0, r)?;

    let mut pfd = [0i32; 2];
    let pr = sys_pipe(pfd.as_mut_ptr());
    check(b"pipe", pr == 0, pr)?;

    let pid = sys_fork();
    check(b"fork", pid >= 0, pid)?;
    if pid == 0 {
        sys_close(m as u64);
        sys_close(pfd[0] as u64);
        if sys_setsid() < 0 {
            sys_exit(10);
        }
        let mut pathbuf = [0u8; 64];
        let spath = fmt_pts_path(&mut pathbuf, b"/dev/pts/", idx);
        // Open WITHOUT O_NOCTTY so this slave becomes the session's controlling tty
        let s = sys_open(spath.as_ptr(), O_RDWR, 0);
        if s < 0 {
            sys_exit(11);
        }
        SIG_COUNT.store(0, Ordering::Relaxed);
        sigaction(SIGINT, sig_inc as *const () as usize as u64, 0);
        let _ = sys_write(pfd[1] as u64, b"R".as_ptr(), 1);
        sys_close(pfd[1] as u64);

        // Wait up to 1s for SIGINT (poll returns EINTR when signal runs)
        let mut dummy = PollFd {
            fd: s as i32,
            events: POLLIN,
            revents: 0,
        };
        let _ = sys_poll(&mut dummy, 1, 1000);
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
    let rn = sys_read(pfd[0] as u64, ready.as_mut_ptr(), 1);
    sys_close(pfd[0] as u64);

    // Send VINTR (Ctrl-C) from master
    let w = sys_write(m as u64, b"\x03".as_ptr(), 1);
    let mut status: i32 = 0;
    let wr = sys_wait4(pid, &mut status, 0, 0);
    sys_close(m as u64);

    check(b"child ready", rn == 1, rn)?;
    check(b"write Ctrl-C", w == 1, w)?;
    check(
        b"child caught SIGINT",
        wr == pid && status == 0,
        status as i64,
    )?;
    Ok(())
}

fn test_winsz_close() -> R {
    ensure_devpts().map_err(|e| (b"mount /dev/pts" as &[u8], e))?;

    // 1. TIOCSWINSZ on master propagates to slave and sends SIGWINCH
    {
        let m = sys_open(b"/dev/ptmx\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        check(b"open ptmx winsz", m >= 0, m)?;
        let mut idx: u32 = 0;
        let r = sys_ioctl(m as i32, TIOCGPTN, (&raw mut idx) as u64);
        check(b"TIOCGPTN winsz", r == 0, r)?;
        let zero: i32 = 0;
        let r = sys_ioctl(m as i32, TIOCSPTLCK, (&raw const zero) as u64);
        check(b"TIOCSPTLCK winsz", r == 0, r)?;

        let mut pfd = [0i32; 2];
        let pr = sys_pipe(pfd.as_mut_ptr());
        check(b"pipe winsz", pr == 0, pr)?;

        let pid = sys_fork();
        check(b"fork winsz", pid >= 0, pid)?;
        if pid == 0 {
            sys_close(m as u64);
            sys_close(pfd[0] as u64);
            if sys_setsid() < 0 {
                sys_exit(20);
            }
            let mut pathbuf = [0u8; 64];
            let spath = fmt_pts_path(&mut pathbuf, b"/dev/pts/", idx);
            let s = sys_open(spath.as_ptr(), O_RDWR, 0);
            if s < 0 {
                sys_exit(21);
            }
            SIG_COUNT.store(0, Ordering::Relaxed);
            sigaction(SIGWINCH, sig_inc as *const () as usize as u64, 0);
            let _ = sys_write(pfd[1] as u64, b"R".as_ptr(), 1);
            sys_close(pfd[1] as u64);

            let mut dummy = PollFd {
                fd: s as i32,
                events: POLLIN,
                revents: 0,
            };
            let _ = sys_poll(&mut dummy, 1, 1000);
            let mut ws = [0u16; 4];
            let gr = sys_ioctl(s as i32, TIOCGWINSZ, ws.as_mut_ptr() as u64);
            sys_close(s as u64);
            if gr == 0 && SIG_COUNT.load(Ordering::Relaxed) >= 1 && ws[0] == 40 && ws[1] == 120 {
                sys_exit(0);
            }
            sys_exit(23);
        }

        sys_close(pfd[1] as u64);
        let mut ready = [0u8; 1];
        let rn = sys_read(pfd[0] as u64, ready.as_mut_ptr(), 1);
        sys_close(pfd[0] as u64);

        let ws: [u16; 4] = [40, 120, 0, 0];
        let sr = sys_ioctl(m as i32, TIOCSWINSZ, ws.as_ptr() as u64);
        let mut status: i32 = 0;
        let wr = sys_wait4(pid, &mut status, 0, 0);
        sys_close(m as u64);

        check(b"TIOCSWINSZ", rn == 1 && sr == 0, sr)?;
        check(
            b"slave SIGWINCH + TIOCGWINSZ",
            wr == pid && status == 0,
            status as i64,
        )?;
    }

    // 2. Slave writes then closes -> master drains bytes then gets EIO & POLLHUP
    {
        let (m, s, _) = open_pty_pair().map_err(|e| (b"open pty drain" as &[u8], e))?;
        let w = sys_write(s, b"tail\n".as_ptr(), 5);
        sys_close(s);
        check(b"slave write tail", w == 5, w)?;

        let mut buf = [0u8; 16];
        let mut got = 0usize;
        let mut end_err = 0i64;
        for _ in 0..8 {
            let r = sys_read(m, buf[got..].as_mut_ptr(), (buf.len() - got) as u64);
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
        let pr = sys_poll(&mut pfd, 1, 100);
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
            pfd.revents as i64,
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
        let pr = sys_poll(&mut pfd, 1, 100);
        let mut b = [0u8; 8];
        let r = sys_read(s, b.as_mut_ptr(), b.len() as u64);

        // Allocate another pty while hung-up slave `s` is still open: must not reuse `idx1`
        let m2 = sys_open(b"/dev/ptmx\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        let mut idx2: u32 = u32::MAX;
        if m2 >= 0 {
            let _ = sys_ioctl(m2 as i32, TIOCGPTN, (&raw mut idx2) as u64);
            sys_close(m2 as u64);
        }
        sys_close(s);

        check(
            b"slave POLLHUP on master close",
            pr == 1 && (pfd.revents & POLLHUP) != 0,
            pfd.revents as i64,
        )?;
        check(b"slave EOF on master close", r == 0, r)?;
        check(
            b"index not reused while slave open",
            m2 >= 0 && idx2 != idx1,
            idx2 as i64,
        )?;
    }

    // 4. Hung-up pty slave (session-leader exit) still notifies master with EIO + POLLHUP
    {
        let m = sys_open(b"/dev/ptmx\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
        check(b"open ptmx leader-exit", m >= 0, m)?;
        let mut idx: u32 = 0;
        let r = sys_ioctl(m as i32, TIOCGPTN, (&raw mut idx) as u64);
        check(b"TIOCGPTN leader-exit", r == 0, r)?;
        let zero: i32 = 0;
        let r = sys_ioctl(m as i32, TIOCSPTLCK, (&raw const zero) as u64);
        check(b"TIOCSPTLCK leader-exit", r == 0, r)?;

        let pid = sys_fork();
        check(b"fork leader-exit", pid >= 0, pid)?;
        if pid == 0 {
            sys_close(m as u64);
            if sys_setsid() < 0 {
                sys_exit(30);
            }
            let mut pathbuf = [0u8; 64];
            let spath = fmt_pts_path(&mut pathbuf, b"/dev/pts/", idx);
            let s = sys_open(spath.as_ptr(), O_RDWR, 0);
            if s < 0 {
                sys_exit(31);
            }
            // Exit while holding controlling slave open -> disassociate_ctty hangs up slave,
            // then process exit closes the hung-up slave fd.
            sys_exit(0);
        }
        let mut status: i32 = 0;
        let wr = sys_wait4(pid, &mut status, 0, 0);
        let mut pfd = PollFd {
            fd: m as i32,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(&mut pfd, 1, 500);
        let mut b = [0u8; 8];
        let rr = sys_read(m as u64, b.as_mut_ptr(), b.len() as u64);
        sys_close(m as u64);

        check(
            b"leader exited cleanly",
            wr == pid && status == 0,
            status as i64,
        )?;
        check(
            b"master POLLHUP after leader exit",
            pr == 1 && (pfd.revents & POLLHUP) != 0,
            pfd.revents as i64,
        )?;
        check(b"master EIO after leader exit", rr == EIO, rr)?;
    }

    Ok(())
}
