//! TTY mode ioctl tests (termios2, termio, exclusive mode), on the
//! console: hk has no ptys yet, and the serial console behaves alike
//! on hk and Linux. Every test puts the console's settings back
//!
//! Tests:
//! - TTY_TERMIOS2: TCGETS2's struct termios2 starts with TCGETS's
//!   struct termios; its speeds are the ones the baud bits name (Linux
//!   set_termios loads them: tty_termios_baud_rate,
//!   tty_termios_input_baud_rate); a TCSETS2 change (VEOL2) reads back
//!   whole through TCGETS2 and shows in TCGETS; an input speed (CIBAUD)
//!   set through TCSETS shows in c_ispeed
//! - TTY_TERMIO: TCGETA's struct termio holds the flags' low halves,
//!   the line discipline and the first 8 control characters, its tail
//!   padding zero; TCSETAW replaces those and keeps the flags' high
//!   halves (Linux user_termio_to_kernel_termios)
//! - TTY_EXCL: TIOCEXCL sets exclusive mode (TIOCGEXCL reads 1): an
//!   open by a process without CAP_SYS_ADMIN is EBUSY, one with it
//!   works (Linux tty_reopen); TIOCNXCL clears it (TIOCGEXCL 0) and the
//!   open works again. CAP_SYS_ADMIN is dropped by capset, the uid kept:
//!   /dev/console is 0600 root on Linux, so another uid's open would be
//!   EACCES before the tty sees it
//! - TTY_EXCL_CTTY: in exclusive mode an open of /dev/tty without
//!   CAP_SYS_ADMIN is EBUSY as well (Linux tty_open_current_tty calls
//!   tty_reopen), one with it works; after TIOCNXCL it works again

use super::tty::{block_hup_cont, dev_tty, in_child, open_ctty, report};
use crate::harness::{R, check, report_r};
use hk_syscall::{
    CapUserData, CapUserHeader, O_RDWR, POLLHUP, POLLIN, PollFd, sys_capget, sys_capset, sys_close,
    sys_ioctl, sys_open, sys_poll, sys_read, sys_setsid, sys_write,
};

const O_NOCTTY: u32 = 0o400;
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const TCGETA: u64 = 0x5405;
const TCSETAW: u64 = 0x5407;
const TCGETS2: u64 = 0x802C_542A;
const TCSETS2: u64 = 0x402C_542B;
const TIOCEXCL: u64 = 0x540C;
const TIOCNXCL: u64 = 0x540D;
const TIOCGEXCL: u64 = 0x8004_5440;
const TIOCNOTTY: u64 = 0x5422;
const TCSBRK: u64 = 0x5409;
const TIOCMGET: u64 = 0x5415;
const TIOCMBIS: u64 = 0x5416;
const TIOCMBIC: u64 = 0x5417;
const TIOCMSET: u64 = 0x5418;
const TIOCGSOFTCAR: u64 = 0x5419;
const TIOCSSOFTCAR: u64 = 0x541A;
const TIOCVHANGUP: u64 = 0x5437;
const TIOCGLCKTRMIOS: u64 = 0x5456;
const TIOCSLCKTRMIOS: u64 = 0x5457;
const EPERM: i64 = -1;
const EIO: i64 = -5;
const EBUSY: i64 = -16;
const ENOTTY: i64 = -25;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_CHECKPOINT_RESTORE: u32 = 40;

const TIOCM_DTR: u32 = 0x002;
const TIOCM_RTS: u32 = 0x004;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_CTS: u32 = 0x020;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_CAR: u32 = 0x040;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_RI: u32 = 0x080;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_DSR: u32 = 0x100;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_OUT1: u32 = 0x2000;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_OUT2: u32 = 0x4000;
#[cfg(not(target_arch = "aarch64"))]
const TIOCM_LOOP: u32 = 0x8000;

/// struct termios, termios2 and termio sizes; offsets in them
const T_SIZE: usize = 36;
const T2_SIZE: usize = 44;
const TIO_SIZE: usize = 18;
const C_CFLAG: usize = 8;
const C_LFLAG: usize = 12;
const C_LINE: usize = 16;
const C_CC: usize = 17;
const C_ISPEED: usize = 36;
const C_OSPEED: usize = 40;
const TIO_LINE: usize = 8;
const TIO_CC: usize = 9;
const NCC: usize = 8;
const VINTR: usize = 0;
const VEOF: usize = 4;
const VSWTC: usize = 7;
const VEOL2: usize = 16;
const CBAUD: u32 = 0x100f;
const CBAUDEX: u32 = 0x1000;
const B9600: u32 = 0x000d;
const B115200: u32 = 0x1002;
#[cfg(not(target_arch = "aarch64"))]
const B230400: u32 = 0x1003;
#[cfg(target_arch = "aarch64")]
const B2000000: u32 = 0x100b;
const BOTHER: u32 = 0x1000;
const CSIZE: u32 = 0x0030;
const CS7: u32 = 0x0020;
const CSTOPB: u32 = 0x0040;
const PARENB: u32 = 0x0100;
const PARODD: u32 = 0x0200;
const CLOCAL: u32 = 0x0800;
const ADDRB: u32 = 0x2000_0000;
const ICANON: u32 = 0x0002;
const ECHO: u32 = 0x0008;
const IBSHIFT: u32 = 16;

/// Run the tty mode ioctl tests
pub fn run_tests() {
    test_termios2();
    test_termio();
    test_excl();
    test_excl_ctty();
    test_lcktrmios();
    test_uart_termios();
    test_modem();
    test_vhangup();
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn set_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}

/// The speed a Bfoo value names (Linux baud_table)
fn baud(cbaud: u32) -> u32 {
    const T: [u32; 31] = [
        0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
        115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000,
        2500000, 3000000, 3500000, 4000000,
    ];
    let i = if cbaud & CBAUDEX != 0 {
        (cbaud & !CBAUDEX) + 15
    } else {
        cbaud
    } as usize;
    T.get(i).copied().unwrap_or(0)
}

/// termios2's speeds match its baud bits (BOTHER: any)
fn speeds_ok(t2: &[u8]) -> bool {
    let cflag = u32_at(t2, C_CFLAG);
    let (ob, ib) = (cflag & CBAUD, (cflag >> IBSHIFT) & CBAUD);
    let ospeed = u32_at(t2, C_OSPEED);
    let ispeed = u32_at(t2, C_ISPEED);
    let o_ok = ob == BOTHER || ospeed == baud(ob);
    let i_ok = match ib {
        0 => ispeed == ospeed,
        BOTHER => true,
        b => ispeed == baud(b),
    };
    o_ok && i_ok
}

fn open_console() -> i32 {
    sys_open(b"/dev/console\0".as_ptr(), O_RDWR | O_NOCTTY, 0) as i32
}

fn get<const N: usize>(fd: i32, cmd: u64, b: &mut [u8; N]) -> i64 {
    sys_ioctl(fd, cmd, b.as_mut_ptr() as u64)
}

fn set<const N: usize>(fd: i32, cmd: u64, b: &[u8; N]) -> i64 {
    sys_ioctl(fd, cmd, b.as_ptr() as u64)
}

fn test_termios2() {
    const NAME: &[u8] = b"TTY_TERMIOS2";
    let fd = open_console();
    if fd < 0 {
        return report_r(NAME, Err((b"open", i64::from(fd))));
    }
    let mut orig = [0u8; T2_SIZE];
    let r = termios2_steps(fd, &mut orig);
    set(fd, TCSETS2, &orig);
    sys_close(fd as u64);
    report_r(NAME, r);
}

fn termios2_steps(fd: i32, orig: &mut [u8; T2_SIZE]) -> R {
    let mut t = [0u8; T_SIZE];
    let g = get(fd, TCGETS, &mut t);
    check(b"tcgets", g == 0, g)?;
    let g = get(fd, TCGETS2, orig);
    check(b"tcgets2", g == 0, g)?;
    check(b"same", orig[..T_SIZE] == t, 0)?;
    check(
        b"speeds",
        speeds_ok(orig),
        i64::from(u32_at(orig, C_OSPEED)),
    )?;
    // A control character through TCSETS2
    let mut w = *orig;
    w[C_CC + VEOL2] = 0x0b;
    let s = set(fd, TCSETS2, &w);
    check(b"tcsets2", s == 0, s)?;
    let mut got = [0u8; T2_SIZE];
    get(fd, TCGETS2, &mut got);
    check(b"readback", got == w, i64::from(got[C_CC + VEOL2]))?;
    get(fd, TCGETS, &mut t);
    check(
        b"tcgets veol2",
        t[C_CC + VEOL2] == 0x0b,
        i64::from(t[C_CC + VEOL2]),
    )?;
    // An input speed through the old TCSETS loads c_ispeed
    let cflag = u32_at(orig, C_CFLAG);
    if cflag & CBAUD != BOTHER && cflag & (CBAUD << IBSHIFT) == 0 {
        t.copy_from_slice(&orig[..T_SIZE]);
        set_u32(&mut t, C_CFLAG, cflag | ((cflag & CBAUD) << IBSHIFT));
        let s = set(fd, TCSETS, &t);
        check(b"tcsets cibaud", s == 0, s)?;
        get(fd, TCGETS2, &mut got);
        let ib = (u32_at(&got, C_CFLAG) >> IBSHIFT) & CBAUD;
        check(b"cibaud", ib == cflag & CBAUD, i64::from(ib))?;
        let isp = u32_at(&got, C_ISPEED);
        check(b"ispeed", isp == baud(cflag & CBAUD), i64::from(isp))?;
    }
    Ok(())
}

fn test_termio() {
    const NAME: &[u8] = b"TTY_TERMIO";
    let fd = open_console();
    if fd < 0 {
        return report_r(NAME, Err((b"open", i64::from(fd))));
    }
    let mut orig = [0u8; T_SIZE];
    let g = get(fd, TCGETS, &mut orig);
    let r = check(b"tcgets", g == 0, g).and_then(|()| termio_steps(fd, &orig));
    set(fd, TCSETS, &orig);
    sys_close(fd as u64);
    report_r(NAME, r);
}

fn termio_steps(fd: i32, orig: &[u8; T_SIZE]) -> R {
    let mut v = [0xaau8; TIO_SIZE];
    let g = get(fd, TCGETA, &mut v);
    check(b"tcgeta", g == 0, g)?;
    for i in 0..4 {
        let want = u32_at(orig, i * 4) as u16;
        let got = u16_at(&v, i * 2);
        check(b"flag", got == want, i64::from(got))?;
    }
    check(b"line", v[TIO_LINE] == orig[C_LINE], i64::from(v[TIO_LINE]))?;
    check(b"cc", v[TIO_CC..TIO_CC + NCC] == orig[C_CC..C_CC + NCC], 0)?;
    check(b"pad", v[TIO_SIZE - 1] == 0, i64::from(v[TIO_SIZE - 1]))?;
    // A high cflag half (CIBAUD) for TCSETAW to keep
    let cflag = u32_at(orig, C_CFLAG);
    let hi = (cflag & CBAUD) << IBSHIFT;
    let mut t = *orig;
    set_u32(&mut t, C_CFLAG, cflag | hi);
    let s = set(fd, TCSETS, &t);
    check(b"tcsets", s == 0, s)?;
    v[TIO_CC + VSWTC] = 0x05;
    let s = set(fd, TCSETAW, &v);
    check(b"tcsetaw", s == 0, s)?;
    let mut got = [0u8; T_SIZE];
    get(fd, TCGETS, &mut got);
    let c = u32_at(&got, C_CFLAG);
    check(b"high kept", c == cflag | hi, i64::from(c))?;
    check(
        b"vswtc",
        got[C_CC + VSWTC] == 0x05,
        i64::from(got[C_CC + VSWTC]),
    )?;
    Ok(())
}

/// Drop CAP_SYS_ADMIN from the effective set; 0 if done
fn drop_sys_admin() -> i32 {
    let mut h = CapUserHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut d = [CapUserData::default(); 2];
    if sys_capget(&mut h, d.as_mut_ptr()) != 0 {
        return 1;
    }
    d[0].effective &= !(1 << CAP_SYS_ADMIN);
    if sys_capset(&h, d.as_ptr()) != 0 {
        return 2;
    }
    0
}

/// In a child without CAP_SYS_ADMIN: the open's result as exit code
/// 0 (opened), 1 (EBUSY), else 2+
fn open_unprivileged() -> i64 {
    in_child(|| {
        if drop_sys_admin() != 0 {
            return 3;
        }
        match i64::from(open_console()) {
            EBUSY => 1,
            f if f >= 0 => 0,
            _ => 2,
        }
    })
}

/// In a child without CAP_SYS_ADMIN: /dev/tty's open as exit code 0
/// (opened), 1 (EBUSY), else 2+
fn dev_tty_unprivileged() -> i64 {
    in_child(|| {
        if drop_sys_admin() != 0 {
            return 3;
        }
        match dev_tty() {
            0 => 0,
            EBUSY => 1,
            _ => 2,
        }
    })
}

fn gexcl(fd: i32) -> i64 {
    let mut v = -1i32;
    let r = sys_ioctl(fd, TIOCGEXCL, (&raw mut v) as u64);
    if r < 0 { r } else { i64::from(v) }
}

fn test_excl() {
    const NAME: &[u8] = b"TTY_EXCL";
    let fd = open_console();
    if fd < 0 {
        return report_r(NAME, Err((b"open", i64::from(fd))));
    }
    let r = excl_steps(fd);
    sys_ioctl(fd, TIOCNXCL, 0);
    sys_close(fd as u64);
    report_r(NAME, r);
}

fn excl_steps(fd: i32) -> R {
    let g = gexcl(fd);
    check(b"initial", g == 0, g)?;
    let s = sys_ioctl(fd, TIOCEXCL, 0);
    check(b"tiocexcl", s == 0, s)?;
    let g = gexcl(fd);
    check(b"set", g == 1, g)?;
    let c = open_unprivileged();
    check(b"unprivileged ebusy", c == 1, c)?;
    let fd2 = open_console();
    check(b"admin open", fd2 >= 0, i64::from(fd2))?;
    sys_close(fd2 as u64);
    let s = sys_ioctl(fd, TIOCNXCL, 0);
    check(b"tiocnxcl", s == 0, s)?;
    let g = gexcl(fd);
    check(b"cleared", g == 0, g)?;
    let c = open_unprivileged();
    check(b"unprivileged open", c == 0, c)
}

fn test_excl_ctty() {
    let code = in_child(excl_ctty_child);
    report(b"TTY_EXCL_CTTY", code == 0, code);
}

/// In a new session whose controlling tty is put in exclusive mode:
/// 0, or the failing step
fn excl_ctty_child() -> i32 {
    // Queued console output would be flushed (arm64: the console tty)
    sys_ioctl(1, TCSBRK, 1);
    block_hup_cont();
    sys_setsid();
    let fd = open_ctty();
    if fd < 0 {
        return 2;
    }
    let fd = fd as i32;
    if sys_ioctl(fd, TIOCEXCL, 0) != 0 {
        return 3;
    }
    let busy = dev_tty_unprivileged();
    let admin = dev_tty();
    sys_ioctl(fd, TIOCNXCL, 0);
    let after = dev_tty_unprivileged();
    sys_ioctl(fd, TIOCNOTTY, 0);
    sys_close(fd as u64);
    match (busy, admin, after) {
        (1, 0, 0) => 0,
        (1, 0, a) => 30 + a as i32,
        (1, a, _) => 40 - a as i32,
        (b, _, _) => 10 + b as i32,
    }
}

fn open_uart() -> i32 {
    #[cfg(target_arch = "aarch64")]
    let path = b"/dev/ttyAMA0\0";
    #[cfg(not(target_arch = "aarch64"))]
    let path = b"/dev/ttyS1\0";
    sys_open(path.as_ptr(), O_RDWR | O_NOCTTY, 0) as i32
}

/// Drop CAP_SYS_ADMIN and CAP_CHECKPOINT_RESTORE from effective set
fn drop_lck_caps() -> i32 {
    let mut h = CapUserHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut d = [CapUserData::default(); 2];
    if sys_capget(&mut h, d.as_mut_ptr()) != 0 {
        return 1;
    }
    d[0].effective &= !(1 << CAP_SYS_ADMIN);
    d[1].effective &= !(1 << (CAP_CHECKPOINT_RESTORE - 32));
    if sys_capset(&h, d.as_ptr()) != 0 {
        return 2;
    }
    0
}

fn test_lcktrmios() {
    const NAME: &[u8] = b"TTY_LCKTRMIOS";
    let fd = open_console();
    if fd < 0 {
        return report_r(NAME, Err((b"open", i64::from(fd))));
    }
    let mut orig = [0u8; T2_SIZE];
    let zero = [0u8; T_SIZE];
    let r = get(fd, TCGETS2, &mut orig);
    let res = check(b"tcgets2", r == 0, r).and_then(|()| lcktrmios_steps(fd, &orig));
    let _ = set(fd, TIOCSLCKTRMIOS, &zero);
    let _ = set(fd, TCSETS2, &orig);
    sys_close(fd as u64);
    report_r(NAME, res);
}

fn lcktrmios_steps(fd: i32, orig: &[u8; T2_SIZE]) -> R {
    let mut lck = [0xaau8; T_SIZE];
    let g = get(fd, TIOCGLCKTRMIOS, &mut lck);
    check(b"glck initial", g == 0, g)?;
    check(b"glck zero", lck == [0u8; T_SIZE], 0)?;

    // Unprivileged TIOCSLCKTRMIOS must fail with EPERM
    let perm_rc = in_child(|| {
        if drop_lck_caps() != 0 {
            return 2;
        }
        let cfd = open_console();
        if cfd < 0 {
            return 3;
        }
        let z = [0u8; T_SIZE];
        let rc = match set(cfd, TIOCSLCKTRMIOS, &z) {
            EPERM => 0,
            _ => 1,
        };
        sys_close(cfd as u64);
        rc
    });
    check(b"unpriv eperm", perm_rc == 0, perm_rc)?;

    // Lock ECHO in c_lflag and VINTR in c_cc
    let mut mask = [0u8; T_SIZE];
    set_u32(&mut mask, C_LFLAG, ECHO);
    mask[C_CC + VINTR] = 1;
    let s = set(fd, TIOCSLCKTRMIOS, &mask);
    check(b"slck", s == 0, s)?;
    let g = get(fd, TIOCGLCKTRMIOS, &mut lck);
    check(b"glck readback", g == 0 && lck == mask, g)?;

    // Try to flip ECHO, ICANON, VINTR, VEOF, and set ADDRB
    let mut want = [0u8; T_SIZE];
    want.copy_from_slice(&orig[..T_SIZE]);
    let orig_lflag = u32_at(orig, C_LFLAG);
    let orig_cflag = u32_at(orig, C_CFLAG);
    set_u32(&mut want, C_LFLAG, orig_lflag ^ (ECHO | ICANON));
    set_u32(&mut want, C_CFLAG, orig_cflag | ADDRB);
    want[C_CC + VINTR] = orig[C_CC + VINTR].wrapping_add(1);
    want[C_CC + VEOF] = orig[C_CC + VEOF].wrapping_add(1);
    let s = set(fd, TCSETS, &want);
    check(b"tcsets locked", s == 0, s)?;

    let mut got = [0u8; T_SIZE];
    let g = get(fd, TCGETS, &mut got);
    check(b"tcgets after", g == 0, g)?;
    let got_lflag = u32_at(&got, C_LFLAG);
    let got_cflag = u32_at(&got, C_CFLAG);
    check(
        b"echo locked",
        (got_lflag & ECHO) == (orig_lflag & ECHO),
        i64::from(got_lflag),
    )?;
    check(
        b"icanon changed",
        (got_lflag & ICANON) != (orig_lflag & ICANON),
        i64::from(got_lflag),
    )?;
    check(
        b"vintr locked",
        got[C_CC + VINTR] == orig[C_CC + VINTR],
        i64::from(got[C_CC + VINTR]),
    )?;
    check(
        b"veof changed",
        got[C_CC + VEOF] == want[C_CC + VEOF],
        i64::from(got[C_CC + VEOF]),
    )?;
    check(
        b"addrb reset",
        (got_cflag & ADDRB) == (orig_cflag & ADDRB),
        i64::from(got_cflag),
    )?;
    Ok(())
}

fn test_uart_termios() {
    const NAME: &[u8] = b"TTY_UART_TERMIOS";
    let fd = open_uart();
    if fd < 0 {
        return report_r(NAME, Err((b"open", i64::from(fd))));
    }
    let mut orig = [0u8; T2_SIZE];
    let g = get(fd, TCGETS2, &mut orig);
    let res = check(b"tcgets2", g == 0, g).and_then(|()| uart_termios_steps(fd, &orig));
    let _ = set(fd, TCSETS2, &orig);
    sys_close(fd as u64);
    report_r(NAME, res);
}

fn uart_termios_steps(fd: i32, orig: &[u8; T2_SIZE]) -> R {
    let mut w = *orig;
    let base_cflag =
        u32_at(orig, C_CFLAG) & !(CBAUD | (CBAUD << IBSHIFT) | CSIZE | CSTOPB | PARENB | PARODD);
    // Program B9600 7O2
    set_u32(
        &mut w,
        C_CFLAG,
        base_cflag | B9600 | CS7 | PARENB | PARODD | CSTOPB,
    );
    let s = set(fd, TCSETS2, &w);
    check(b"set 9600 7o2", s == 0, s)?;
    let mut got = [0u8; T2_SIZE];
    get(fd, TCGETS2, &mut got);
    let gc = u32_at(&got, C_CFLAG);
    check(b"b9600", (gc & CBAUD) == B9600, i64::from(gc))?;
    check(
        b"ospeed 9600",
        u32_at(&got, C_OSPEED) == 9600,
        i64::from(u32_at(&got, C_OSPEED)),
    )?;
    check(
        b"7o2 bits",
        (gc & (CSIZE | PARENB | PARODD | CSTOPB)) == (CS7 | PARENB | PARODD | CSTOPB),
        i64::from(gc),
    )?;

    // Set B115200 first, then request an out-of-range baud -> must fall back to B115200
    set_u32(&mut w, C_CFLAG, base_cflag | B115200 | CSIZE);
    let s = set(fd, TCSETS2, &w);
    check(b"set 115200", s == 0, s)?;
    #[cfg(target_arch = "aarch64")]
    let too_fast = B2000000; // > 24 MHz / 16 = 1.5 Mbps
    #[cfg(not(target_arch = "aarch64"))]
    let too_fast = B230400; // > 1.8432 MHz / 16 = 115200 bps
    set_u32(&mut w, C_CFLAG, base_cflag | too_fast | CSIZE);
    let s = set(fd, TCSETS2, &w);
    check(b"set too fast", s == 0, s)?;
    get(fd, TCGETS2, &mut got);
    check(
        b"clamped to old 115200",
        (u32_at(&got, C_CFLAG) & CBAUD) == B115200 && u32_at(&got, C_OSPEED) == 115200,
        i64::from(u32_at(&got, C_OSPEED)),
    )?;

    // On x86 16550A, test BOTHER custom speed & BOTHER -> exact Bfoo encoding
    #[cfg(not(target_arch = "aarch64"))]
    {
        set_u32(&mut w, C_CFLAG, base_cflag | BOTHER | CSIZE);
        set_u32(&mut w, C_OSPEED, 50_000);
        set_u32(&mut w, C_ISPEED, 50_000);
        let s = set(fd, TCSETS2, &w);
        check(b"set bother 50000", s == 0, s)?;
        get(fd, TCGETS2, &mut got);
        check(
            b"bother 50000",
            (u32_at(&got, C_CFLAG) & CBAUD) == BOTHER && u32_at(&got, C_OSPEED) == 50_000,
            i64::from(u32_at(&got, C_OSPEED)),
        )?;

        set_u32(&mut w, C_CFLAG, base_cflag | BOTHER | CSIZE);
        set_u32(&mut w, C_OSPEED, 115_200);
        set_u32(&mut w, C_ISPEED, 115_200);
        let s = set(fd, TCSETS2, &w);
        check(b"set bother 115200", s == 0, s)?;
        get(fd, TCGETS2, &mut got);
        check(
            b"bother snaps to b115200",
            (u32_at(&got, C_CFLAG) & CBAUD) == B115200 && u32_at(&got, C_OSPEED) == 115_200,
            i64::from(u32_at(&got, C_CFLAG)),
        )?;
    }

    Ok(())
}

fn test_modem() {
    const NAME: &[u8] = b"TTY_MODEM";
    // 1. PTY (master and slave) must return ENOTTY for TIOCMGET and TIOCMSET
    if let Err(e) = super::pty::ensure_devpts() {
        return report_r(NAME, Err((b"ensure devpts", e)));
    }
    let (ptm, pts, _) = match super::pty::open_pty_pair() {
        Ok(p) => p,
        Err(e) => return report_r(NAME, Err((b"open pty", e))),
    };
    let mut m: u32 = 0;
    let m_get = sys_ioctl(ptm as i32, TIOCMGET, (&raw mut m) as u64);
    let m_set = sys_ioctl(ptm as i32, TIOCMSET, (&raw const m) as u64);
    let s_get = sys_ioctl(pts as i32, TIOCMGET, (&raw mut m) as u64);
    let s_set = sys_ioctl(pts as i32, TIOCMSET, (&raw const m) as u64);
    sys_close(pts);
    sys_close(ptm);
    if m_get != ENOTTY {
        return report_r(NAME, Err((b"ptm tiocmget enotty", m_get)));
    }
    if m_set != ENOTTY {
        return report_r(NAME, Err((b"ptm tiocmset enotty", m_set)));
    }
    if s_get != ENOTTY {
        return report_r(NAME, Err((b"pts tiocmget enotty", s_get)));
    }
    if s_set != ENOTTY {
        return report_r(NAME, Err((b"pts tiocmset enotty", s_set)));
    }

    // 2. Hardware UART modem lines
    let fd = open_uart();
    if fd < 0 {
        return report_r(NAME, Err((b"open uart", i64::from(fd))));
    }
    let mut orig_m: u32 = 0;
    let g = sys_ioctl(fd, TIOCMGET, (&raw mut orig_m) as u64);
    let mut orig_t = [0u8; T2_SIZE];
    let gt = get(fd, TCGETS2, &mut orig_t);
    let res = check(b"tiocmget", g == 0, g)
        .and_then(|()| check(b"tcgets2", gt == 0, gt))
        .and_then(|()| modem_steps(fd, orig_m, &orig_t));
    let _ = set(fd, TCSETS2, &orig_t);
    let _ = sys_ioctl(fd, TIOCMSET, (&raw const orig_m) as u64);
    sys_close(fd as u64);
    report_r(NAME, res);
}

fn modem_steps(fd: i32, orig_m: u32, orig_t: &[u8; T2_SIZE]) -> R {
    check(
        b"dtr+rts raised on open",
        (orig_m & (TIOCM_DTR | TIOCM_RTS)) == (TIOCM_DTR | TIOCM_RTS),
        i64::from(orig_m),
    )?;

    #[cfg(not(target_arch = "aarch64"))]
    {
        // 16550A loopback: DTR->DSR, RTS->CTS, OUT1->RI, OUT2->CAR
        let all = TIOCM_LOOP | TIOCM_DTR | TIOCM_RTS | TIOCM_OUT1 | TIOCM_OUT2;
        let s = sys_ioctl(fd, TIOCMSET, (&raw const all) as u64);
        check(b"tiocmset loop all", s == 0, s)?;
        let mut got: u32 = 0;
        let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
        let want_in = TIOCM_DSR | TIOCM_CTS | TIOCM_RI | TIOCM_CAR;
        check(
            b"loop all high",
            g == 0 && (got & (all | want_in)) == (all | want_in),
            i64::from(got),
        )?;

        let clr = TIOCM_RTS | TIOCM_OUT2;
        let s = sys_ioctl(fd, TIOCMBIC, (&raw const clr) as u64);
        check(b"tiocmbic rts+out2", s == 0, s)?;
        let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
        check(
            b"loop rts+car cleared",
            g == 0
                && (got & (TIOCM_RTS | TIOCM_CTS | TIOCM_OUT2 | TIOCM_CAR)) == 0
                && (got & (TIOCM_DTR | TIOCM_DSR)) == (TIOCM_DTR | TIOCM_DSR),
            i64::from(got),
        )?;

        let s = sys_ioctl(fd, TIOCMBIS, (&raw const clr) as u64);
        check(b"tiocmbis rts+out2", s == 0, s)?;
        let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
        check(
            b"loop rts+car restored",
            g == 0
                && (got & (TIOCM_RTS | TIOCM_CTS | TIOCM_OUT2 | TIOCM_CAR))
                    == (TIOCM_RTS | TIOCM_CTS | TIOCM_OUT2 | TIOCM_CAR),
            i64::from(got),
        )?;

        // Turn loopback off before testing B0
        let _ = sys_ioctl(fd, TIOCMSET, (&raw const orig_m) as u64);
    }

    #[cfg(target_arch = "aarch64")]
    {
        let clr = TIOCM_DTR;
        let s = sys_ioctl(fd, TIOCMBIC, (&raw const clr) as u64);
        check(b"tiocmbic dtr", s == 0, s)?;
        let mut got: u32 = 0;
        let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
        check(
            b"dtr cleared",
            g == 0 && (got & TIOCM_DTR) == 0 && (got & TIOCM_RTS) != 0,
            i64::from(got),
        )?;
        let s = sys_ioctl(fd, TIOCMBIS, (&raw const clr) as u64);
        check(b"tiocmbis dtr", s == 0, s)?;
        let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
        check(
            b"dtr restored",
            g == 0 && (got & (TIOCM_DTR | TIOCM_RTS)) == (TIOCM_DTR | TIOCM_RTS),
            i64::from(got),
        )?;
    }

    // B0 transition clears DTR/RTS; restoring non-B0 re-raises them
    let mut b0 = *orig_t;
    set_u32(&mut b0, C_CFLAG, u32_at(orig_t, C_CFLAG) & !CBAUD);
    set_u32(&mut b0, C_OSPEED, 0);
    let s = set(fd, TCSETS2, &b0);
    check(b"set b0", s == 0, s)?;
    let mut got: u32 = 0;
    let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
    check(
        b"b0 clears dtr+rts",
        g == 0 && (got & (TIOCM_DTR | TIOCM_RTS)) == 0,
        i64::from(got),
    )?;
    let s = set(fd, TCSETS2, orig_t);
    check(b"restore from b0", s == 0, s)?;
    let g = sys_ioctl(fd, TIOCMGET, (&raw mut got) as u64);
    check(
        b"non-b0 raises dtr+rts",
        g == 0 && (got & (TIOCM_DTR | TIOCM_RTS)) == (TIOCM_DTR | TIOCM_RTS),
        i64::from(got),
    )?;
    Ok(())
}

fn check_hung(fd: i32) -> R {
    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    let pr = sys_poll(&mut pfd, 1, 200);
    check(
        b"poll hup",
        pr > 0 && (pfd.revents & POLLHUP) != 0,
        i64::from(pfd.revents),
    )?;
    let mut buf = [0u8; 8];
    let rr = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
    check(b"read eof", rr == 0, rr)?;
    let wr = sys_write(fd as u64, b"x".as_ptr(), 1);
    check(b"write eio", wr == EIO, wr)?;
    Ok(())
}

fn test_vhangup() {
    const NAME: &[u8] = b"TTY_VHANGUP";
    let res = vhangup_steps();
    report_r(NAME, res);
}

fn vhangup_steps() -> R {
    // 1. Unprivileged TIOCVHANGUP must fail with EPERM
    let perm_rc = in_child(|| {
        if drop_sys_admin() != 0 {
            return 2;
        }
        let cfd = open_console();
        if cfd < 0 {
            return 3;
        }
        let rc = match sys_ioctl(cfd, TIOCVHANGUP, 0) {
            EPERM => 0,
            _ => 1,
        };
        sys_close(cfd as u64);
        rc
    });
    check(b"unpriv eperm", perm_rc == 0, perm_rc)?;

    // 2. Root TIOCVHANGUP on a Unix98 pty slave hangs up open slave fds
    super::pty::ensure_devpts().map_err(|e| (b"ensure devpts" as &[u8], e))?;
    let (ptm, pts, _) = super::pty::open_pty_pair().map_err(|e| (b"open pty" as &[u8], e))?;
    let r = sys_ioctl(pts as i32, TIOCVHANGUP, 0);
    let check_res = check(b"pty vhangup", r == 0, r).and_then(|()| check_hung(pts as i32));
    sys_close(pts);
    sys_close(ptm);
    check_res?;

    // 3. Root TIOCVHANGUP on hardware UART ttyS1 (x86-64) hangs up the fd,
    //    and a fresh reopen succeeds
    #[cfg(not(target_arch = "aarch64"))]
    {
        let fd = sys_open(b"/dev/ttyS1\0".as_ptr(), O_RDWR | O_NOCTTY, 0) as i32;
        check(b"open ttyS1", fd >= 0, i64::from(fd))?;
        let r = sys_ioctl(fd, TIOCVHANGUP, 0);
        let h = check(b"ttyS1 vhangup", r == 0, r).and_then(|()| check_hung(fd));
        sys_close(fd as u64);
        h?;

        let fd2 = sys_open(b"/dev/ttyS1\0".as_ptr(), O_RDWR | O_NOCTTY, 0) as i32;
        check(b"reopen ttyS1", fd2 >= 0, i64::from(fd2))?;
        let mut t = [0u8; T_SIZE];
        let g = get(fd2, TCGETS, &mut t);
        sys_close(fd2 as u64);
        check(b"reopen tcgets", g == 0, g)?;
    }

    // 4. TIOCGSOFTCAR / TIOCSSOFTCAR toggle CLOCAL cleanly on the hardware UART
    let ufd = open_uart();
    check(b"open uart softcar", ufd >= 0, i64::from(ufd))?;
    let mut orig_sc: i32 = -1;
    let g0 = sys_ioctl(ufd, TIOCGSOFTCAR, (&raw mut orig_sc) as u64);
    let sc_res = check(b"gsoftcar", g0 == 0, g0).and_then(|()| {
        let off: i32 = 0;
        let s0 = sys_ioctl(ufd, TIOCSSOFTCAR, (&raw const off) as u64);
        check(b"ssoftcar 0", s0 == 0, s0)?;
        let mut cur: i32 = -1;
        let g1 = sys_ioctl(ufd, TIOCGSOFTCAR, (&raw mut cur) as u64);
        check(b"gsoftcar 0", g1 == 0 && cur == 0, i64::from(cur))?;
        let mut t = [0u8; T_SIZE];
        get(ufd, TCGETS, &mut t);
        check(b"clocal cleared", (u32_at(&t, C_CFLAG) & CLOCAL) == 0, 0)?;

        let on: i32 = 1;
        let s1 = sys_ioctl(ufd, TIOCSSOFTCAR, (&raw const on) as u64);
        check(b"ssoftcar 1", s1 == 0, s1)?;
        let g2 = sys_ioctl(ufd, TIOCGSOFTCAR, (&raw mut cur) as u64);
        check(b"gsoftcar 1", g2 == 0 && cur == 1, i64::from(cur))?;
        get(ufd, TCGETS, &mut t);
        check(b"clocal set", (u32_at(&t, C_CFLAG) & CLOCAL) != 0, 0)
    });
    if orig_sc >= 0 {
        let _ = sys_ioctl(ufd, TIOCSSOFTCAR, (&raw const orig_sc) as u64);
    }
    sys_close(ufd as u64);
    sc_res
}
