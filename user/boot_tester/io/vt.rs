//! Virtual terminal differential tests (`VT_NODES`, `VT_IOCTLS`, ...).
//!
//! Runs identically on both hk and reference Linux (x86-64 and arm64).

use hk_syscall::{O_RDONLY, O_RDWR, Stat, sys_close, sys_ioctl, sys_open, sys_stat, sys_write};

use crate::harness::{R, check, report_r};

const O_NOCTTY: u32 = 0o400;

const KDGKBTYPE: u64 = 0x4B33;
const KDGETMODE: u64 = 0x4B3B;
const KDGKBMODE: u64 = 0x4B44;
const VT_OPENQRY: u64 = 0x5600;
const VT_GETSTATE: u64 = 0x5603;
const TIOCGWINSZ: u64 = 0x5413;

const KB_101: u8 = 0x02;
const KD_TEXT: i32 = 0x00;
const K_UNICODE: i32 = 0x03;
const ENOTTY: i64 = -25;
const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;

#[repr(C)]
#[derive(Default)]
struct VtStat {
    v_active: u16,
    v_signal: u16,
    v_state: u16,
}

#[repr(C)]
#[derive(Default)]
struct Winsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

fn major(rdev: u64) -> u64 {
    ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff)
}

fn minor(rdev: u64) -> u64 {
    (rdev & 0xff) | ((rdev >> 12) & !0xff)
}

fn check_chr(path: &[u8], exp_maj: u64, exp_min: u64, tag: &'static [u8]) -> R {
    let mut st = Stat::default();
    let r = sys_stat(path.as_ptr(), &mut st);
    check(tag, r == 0, r)?;
    check(tag, (st.st_mode & S_IFMT) == S_IFCHR, i64::from(st.st_mode))?;
    let maj = major(st.st_rdev);
    let min = minor(st.st_rdev);
    check(
        tag,
        maj == exp_maj && min == exp_min,
        (maj << 16 | min) as i64,
    )?;
    Ok(())
}

fn test_vt_nodes() -> R {
    check_chr(b"/dev/tty0\0", 4, 0, b"stat_tty0")?;
    check_chr(b"/dev/tty1\0", 4, 1, b"stat_tty1")?;
    check_chr(b"/dev/tty63\0", 4, 63, b"stat_tty63")?;
    Ok(())
}

fn test_vt_ioctls_p1() -> R {
    let fd0 = sys_open(b"/dev/tty0\0".as_ptr(), O_RDONLY | O_NOCTTY, 0);
    check(b"open_tty0", fd0 >= 0, fd0)?;

    // KDGKBTYPE -> KB_101 on tty0
    let mut kbtype: u8 = 0;
    let r = sys_ioctl(fd0 as i32, KDGKBTYPE, (&raw mut kbtype) as u64);
    check(
        b"kdgkbtype",
        r == 0 && kbtype == KB_101,
        if r != 0 { r } else { i64::from(kbtype) },
    )?;

    // KDGKBTYPE on serial console (fd 1 = /dev/console -> ttyS0 or ttyAMA0) must be ENOTTY
    let mut s_kb: u8 = 0;
    let r = sys_ioctl(1, KDGKBTYPE, (&raw mut s_kb) as u64);
    check(b"kdgkbtype_serial_enotty", r == ENOTTY, r)?;

    // KDGETMODE -> KD_TEXT
    let mut kdmode: i32 = -1;
    let r = sys_ioctl(fd0 as i32, KDGETMODE, (&raw mut kdmode) as u64);
    check(
        b"kdgetmode",
        r == 0 && kdmode == KD_TEXT,
        if r != 0 { r } else { i64::from(kdmode) },
    )?;

    // KDGKBMODE -> K_UNICODE
    let mut kbmode: i32 = -1;
    let r = sys_ioctl(fd0 as i32, KDGKBMODE, (&raw mut kbmode) as u64);
    check(
        b"kdgkbmode",
        r == 0 && kbmode == K_UNICODE,
        if r != 0 { r } else { i64::from(kbmode) },
    )?;

    // VT_GETSTATE: v_active == 1, bit 0 (tty0) and bit 1 (tty1, via fd0) set
    let mut st = VtStat {
        v_active: 0,
        v_signal: 0x1234,
        v_state: 0,
    };
    let r = sys_ioctl(fd0 as i32, VT_GETSTATE, (&raw mut st) as u64);
    check(
        b"vt_getstate",
        r == 0 && st.v_active == 1 && (st.v_state & 0x3) == 0x3,
        r,
    )?;

    // VT_OPENQRY: tty1 is open via fd0, so first free VT must be >= 2
    let mut next_vt: i32 = 0;
    let r = sys_ioctl(fd0 as i32, VT_OPENQRY, (&raw mut next_vt) as u64);
    check(
        b"vt_openqry",
        r == 0 && (2..=63).contains(&next_vt),
        i64::from(next_vt),
    )?;

    // Open tty2, verify TIOCGWINSZ and C0 write
    let fd2 = sys_open(b"/dev/tty2\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
    check(b"open_tty2", fd2 >= 0, fd2)?;
    let mut ws = Winsize::default();
    let r = sys_ioctl(fd2 as i32, TIOCGWINSZ, (&raw mut ws) as u64);
    check(
        b"tty2_winsize",
        r == 0 && ws.ws_col >= 80 && ws.ws_row >= 25,
        r,
    )?;

    let msg = b"hello\tVT\r\nline2\x08!\n";
    let wn = sys_write(fd2 as u64, msg.as_ptr(), msg.len() as u64);
    check(b"tty2_write", wn == msg.len() as i64, wn)?;

    // While tty2 is open, VT_GETSTATE bit 2 must be set and VT_OPENQRY >= 3
    let mut st2 = VtStat::default();
    let r = sys_ioctl(fd0 as i32, VT_GETSTATE, (&raw mut st2) as u64);
    check(
        b"vt_getstate_tty2",
        r == 0 && (st2.v_state & (1 << 2)) != 0,
        i64::from(st2.v_state),
    )?;
    let mut next_vt2: i32 = 0;
    let r = sys_ioctl(fd0 as i32, VT_OPENQRY, (&raw mut next_vt2) as u64);
    check(
        b"vt_openqry_tty2",
        r == 0 && next_vt2 >= 3,
        i64::from(next_vt2),
    )?;

    let _ = sys_close(fd2 as u64);
    let _ = sys_close(fd0 as u64);
    Ok(())
}

pub fn run_tests() {
    report_r(b"VT_NODES", test_vt_nodes());
    report_r(b"VT_IOCTLS", test_vt_ioctls_p1());
}
