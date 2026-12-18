//! Virtual terminal differential tests (`VT_NODES`, `VT_IOCTLS`, ...).
//!
//! Runs identically on both hk and reference Linux (x86-64 and arm64).

use hk_syscall::{
    O_NONBLOCK, O_RDONLY, O_RDWR, Stat, Timespec, sys_close, sys_ioctl, sys_lseek, sys_nanosleep,
    sys_open, sys_read, sys_stat, sys_write,
};

use crate::harness::{R, check, report_r};

const O_NOCTTY: u32 = 0o400;
const SEEK_SET: i32 = 0;

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const KDGKBTYPE: u64 = 0x4B33;
const KDGETMODE: u64 = 0x4B3B;
const KDGKBMODE: u64 = 0x4B44;
const VT_OPENQRY: u64 = 0x5600;
const VT_GETSTATE: u64 = 0x5603;
const TIOCGWINSZ: u64 = 0x5413;

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 19],
}

impl Default for Termios {
    fn default() -> Self {
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; 19],
        }
    }
}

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
    check_chr(b"/dev/vcs\0", 7, 0, b"stat_vcs")?;
    check_chr(b"/dev/vcsu\0", 7, 64, b"stat_vcsu")?;
    check_chr(b"/dev/vcsa\0", 7, 128, b"stat_vcsa")?;
    check_chr(b"/dev/vcs1\0", 7, 1, b"stat_vcs1")?;
    check_chr(b"/dev/vcsu1\0", 7, 65, b"stat_vcsu1")?;
    check_chr(b"/dev/vcsa1\0", 7, 129, b"stat_vcsa1")?;

    // Opening /dev/tty2 allocates VC 2 and creates /dev/vcs2, vcsu2, vcsa2.
    let fd2 = sys_open(b"/dev/tty2\0".as_ptr(), O_RDWR | O_NOCTTY, 0);
    check(b"open_tty2_nodes", fd2 >= 0, fd2)?;
    let res = (|| -> R {
        check_chr(b"/dev/vcs2\0", 7, 2, b"stat_vcs2")?;
        check_chr(b"/dev/vcsu2\0", 7, 66, b"stat_vcsu2")?;
        check_chr(b"/dev/vcsa2\0", 7, 130, b"stat_vcsa2")?;
        Ok(())
    })();
    let _ = sys_close(fd2 as u64);
    res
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

fn write_all(fd: i64, data: &[u8]) -> R {
    let n = sys_write(fd as u64, data.as_ptr(), data.len() as u64);
    check(b"vt_write_all", n == data.len() as i64, n)
}

fn read_vcsa_cell(
    fd: i64,
    cols: usize,
    row: usize,
    col: usize,
) -> Result<(u8, u8), (&'static [u8], i64)> {
    let off = 4 + (row * cols + col) * 2;
    let r = sys_lseek(fd as i32, off as i64, SEEK_SET);
    check(b"vcsa_seek", r == off as i64, r)?;
    let mut b = [0u8; 2];
    let n = sys_read(fd as u64, b.as_mut_ptr(), 2);
    check(b"vcsa_read", n == 2, n)?;
    Ok((b[0], b[1]))
}

fn read_vcsa_hdr(fd: i64) -> Result<[u8; 4], (&'static [u8], i64)> {
    let r = sys_lseek(fd as i32, 0, SEEK_SET);
    check(b"vcsa_hdr_seek", r == 0, r)?;
    let mut h = [0u8; 4];
    let n = sys_read(fd as u64, h.as_mut_ptr(), 4);
    check(b"vcsa_hdr_read", n == 4, n)?;
    Ok(h)
}

fn read_vcsu_cell(
    fd: i64,
    cols: usize,
    row: usize,
    col: usize,
) -> Result<u32, (&'static [u8], i64)> {
    let off = (row * cols + col) * 4;
    let r = sys_lseek(fd as i32, off as i64, SEEK_SET);
    check(b"vcsu_seek", r == off as i64, r)?;
    let mut b = [0u8; 4];
    let n = sys_read(fd as u64, b.as_mut_ptr(), 4);
    check(b"vcsu_read", n == 4, n)?;
    Ok(u32::from_le_bytes(b))
}

fn read_tty_resp(fd: i64, dst: &mut [u8]) -> usize {
    let mut got = 0usize;
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    for _ in 0..50 {
        let n = sys_read(fd as u64, dst[got..].as_mut_ptr(), (dst.len() - got) as u64);
        if n > 0 {
            got += n as usize;
            if got >= dst.len() || dst[..got].contains(&b'R') || dst[..got].contains(&b'c') {
                break;
            }
        } else {
            let _ = sys_nanosleep(&raw const ts, core::ptr::null_mut());
        }
    }
    got
}

fn test_vt_esc() -> R {
    let fd = sys_open(b"/dev/tty2\0".as_ptr(), O_RDWR | O_NOCTTY | O_NONBLOCK, 0);
    check(b"esc_open_tty2", fd >= 0, fd)?;
    let fda = sys_open(b"/dev/vcsa2\0".as_ptr(), O_RDWR, 0);
    check(b"esc_open_vcsa2", fda >= 0, fda)?;
    let fdu = sys_open(b"/dev/vcsu2\0".as_ptr(), O_RDONLY, 0);
    check(b"esc_open_vcsu2", fdu >= 0, fdu)?;

    let res = (|| -> R {
        // Put tty2 in raw mode so DSR/DA responses come straight back without line buffering/echo.
        let mut orig = Termios::default();
        let r = sys_ioctl(fd as i32, TCGETS, (&raw mut orig) as u64);
        check(b"esc_tcgets", r == 0, r)?;
        let mut raw = orig;
        raw.c_lflag &= !(0o000002 | 0o000010 | 0o000001); // !(ICANON | ECHO | ISIG)
        raw.c_iflag &= !(0o000400 | 0o000100 | 0o000200);
        let r = sys_ioctl(fd as i32, TCSETS, (&raw const raw) as u64);
        check(b"esc_tcsets", r == 0, r)?;

        let mut ws = Winsize::default();
        let r = sys_ioctl(fd as i32, TIOCGWINSZ, (&raw mut ws) as u64);
        check(b"esc_winsize", r == 0, r)?;
        let hdr = read_vcsa_hdr(fda)?;
        check(
            b"esc_hdr_geom",
            usize::from(hdr[0]) == usize::from(ws.ws_row)
                && usize::from(hdr[1]) == usize::from(ws.ws_col),
            i64::from(hdr[0]) << 8 | i64::from(hdr[1]),
        )?;
        let cols = usize::from(ws.ws_col);

        // 1. Reset + clear + home + CUP + plain text
        write_all(fd, b"\x1bc\x1b[2J\x1b[HHello\x1b[2;4HXY")?;
        check(
            b"esc_hello_0",
            read_vcsa_cell(fda, cols, 0, 0)?.0 == b'H',
            0,
        )?;
        check(b"esc_cup_xy", read_vcsa_cell(fda, cols, 1, 3)?.0 == b'X', 0)?;
        check(b"esc_cup_y", read_vcsa_cell(fda, cols, 1, 4)?.0 == b'Y', 0)?;
        let h = read_vcsa_hdr(fda)?;
        check(b"esc_cur_pos", h[2] == 5 && h[3] == 1, i64::from(h[2]))?;

        // 2. SGR: bold, red fg (31 -> VGA 4), blue bg (44 -> VGA 1<<4), reverse, bright green (92 -> 0x0a), 38;5;196 (0x0c)
        write_all(
            fd,
            b"\x1b[3;1H\x1b[0;1mB\x1b[0;31mR\x1b[0;44mU\x1b[0;7mV\x1b[0;92mG\x1b[0;38;5;196mC\x1b[0m",
        )?;
        check(
            b"sgr_bold",
            read_vcsa_cell(fda, cols, 2, 0)? == (b'B', 0x0f),
            0,
        )?;
        check(
            b"sgr_red",
            read_vcsa_cell(fda, cols, 2, 1)? == (b'R', 0x04),
            0,
        )?;
        check(
            b"sgr_blue_bg",
            read_vcsa_cell(fda, cols, 2, 2)? == (b'U', 0x17),
            0,
        )?;
        check(
            b"sgr_rev",
            read_vcsa_cell(fda, cols, 2, 3)? == (b'V', 0x70),
            0,
        )?;
        check(
            b"sgr_bright_g",
            read_vcsa_cell(fda, cols, 2, 4)? == (b'G', 0x0a),
            0,
        )?;
        check(
            b"sgr_256_red",
            read_vcsa_cell(fda, cols, 2, 5)? == (b'C', 0x0c),
            0,
        )?;

        // 3. EL, ECH, ICH, DCH on row 4 (1-based 5)
        write_all(fd, b"\x1b[5;1HABCDEF\x1b[5;3H\x1b[2@\x1b[5;1H")?;
        check(
            b"esc_ich",
            read_vcsa_cell(fda, cols, 4, 2)?.0 == b' '
                && read_vcsa_cell(fda, cols, 4, 4)?.0 == b'C',
            0,
        )?;
        write_all(fd, b"\x1b[5;3H\x1b[2P")?;
        check(b"esc_dch", read_vcsa_cell(fda, cols, 4, 2)?.0 == b'C', 0)?;
        write_all(fd, b"\x1b[5;2H\x1b[2X")?;
        check(
            b"esc_ech",
            read_vcsa_cell(fda, cols, 4, 1)?.0 == b' '
                && read_vcsa_cell(fda, cols, 4, 3)?.0 == b'D',
            0,
        )?;
        write_all(fd, b"\x1b[5;4H\x1b[K")?;
        check(
            b"esc_el",
            read_vcsa_cell(fda, cols, 4, 3)?.0 == b' '
                && read_vcsa_cell(fda, cols, 4, 0)?.0 == b'A',
            0,
        )?;

        // 4. DECSTBM (rows 7..9, 1-based) + IND/RI + IL/DL
        write_all(fd, b"\x1b[7;9r\x1b[7;1HL1\x1b[8;1HL2\x1b[9;1HL3\x1bD")?;
        check(
            b"esc_stbm_ind",
            read_vcsa_cell(fda, cols, 6, 1)?.0 == b'2'
                && read_vcsa_cell(fda, cols, 8, 0)?.0 == b' ',
            0,
        )?;
        write_all(fd, b"\x1b[7;1H\x1bM")?;
        check(
            b"esc_stbm_ri",
            read_vcsa_cell(fda, cols, 6, 0)?.0 == b' '
                && read_vcsa_cell(fda, cols, 7, 1)?.0 == b'2',
            0,
        )?;
        write_all(fd, b"\x1b[7;1H\x1b[M")?;
        check(b"esc_dl", read_vcsa_cell(fda, cols, 6, 1)?.0 == b'2', 0)?;
        write_all(fd, b"\x1b[7;1H\x1b[L")?;
        check(
            b"esc_il",
            read_vcsa_cell(fda, cols, 6, 0)?.0 == b' '
                && read_vcsa_cell(fda, cols, 7, 1)?.0 == b'2',
            0,
        )?;
        write_all(fd, b"\x1b[r")?; // reset scroll region

        // 5. DECSC / DECRC (ESC 7 / ESC 8)
        write_all(fd, b"\x1b[11;6H\x1b7\x1b[1;1H\x1b8Z")?;
        check(b"esc_sc_rc", read_vcsa_cell(fda, cols, 10, 5)?.0 == b'Z', 0)?;

        // 6. Tabs: clear all (3g), set tab at col 5 (ESC H), jump via \t
        write_all(fd, b"\x1b[3g\x1b[12;6H\x1bH\x1b[12;1H\tT")?;
        check(
            b"esc_hts_tbc",
            read_vcsa_cell(fda, cols, 11, 5)?.0 == b'T',
            0,
        )?;

        // 7. DEC Special Graphics in non-UTF-8 mode (ESC%@ ESC(0 q ESC(B ESC%G)
        //    plus UTF-8 "─" (U+2500 -> CP437 0xC4) and "é" (U+00E9).
        write_all(
            fd,
            b"\x1b[13;1H\x1b%@\x1b(0q\x1b(B\x1b%G\xe2\x94\x80\xc3\xa9",
        )?;
        let acs_glyph = read_vcsa_cell(fda, cols, 12, 0)?.0;
        let u_box = read_vcsu_cell(fdu, cols, 12, 1)?;
        let u_e = read_vcsu_cell(fdu, cols, 12, 2)?;
        check(b"esc_acs_c4", acs_glyph == 0xc4, i64::from(acs_glyph))?;
        check(b"esc_utf8_u2500", u_box == 0x2500, i64::from(u_box))?;
        check(b"esc_utf8_e", u_e == 0x00e9, i64::from(u_e))?;

        // 8. DSR 6n response -> "\x1b[14;5R"
        write_all(fd, b"\x1b[14;5H\x1b[6n")?;
        let mut rbuf = [0u8; 32];
        let rn = read_tty_resp(fd, &mut rbuf);
        check(
            b"esc_dsr_6n",
            rn >= 7 && &rbuf[..7] == b"\x1b[14;5R",
            rn as i64,
        )?;

        // 9. DA response -> "\x1b[?6c"
        write_all(fd, b"\x1b[c")?;
        let mut dabuf = [0u8; 32];
        let dn = read_tty_resp(fd, &mut dabuf);
        check(b"esc_da", dn >= 5 && &dabuf[..5] == b"\x1b[?6c", dn as i64)?;

        // 10. vcsa2 write + read-back
        let off = 4 + (14 * cols) * 2;
        let r = sys_lseek(fda as i32, off as i64, SEEK_SET);
        check(b"vcsa_w_seek", r == off as i64, r)?;
        let pair = [b'Q', 0x2f];
        let wn = sys_write(fda as u64, pair.as_ptr(), 2);
        check(b"vcsa_write", wn == 2, wn)?;
        check(
            b"vcsa_w_readback",
            read_vcsa_cell(fda, cols, 14, 0)? == (b'Q', 0x2f),
            0,
        )?;

        let _ = sys_ioctl(fd as i32, TCSETS, (&raw const orig) as u64);
        Ok(())
    })();

    let _ = sys_close(fdu as u64);
    let _ = sys_close(fda as u64);
    let _ = sys_close(fd as u64);
    res
}

pub fn run_tests() {
    report_r(b"VT_NODES", test_vt_nodes());
    report_r(b"VT_IOCTLS", test_vt_ioctls_p1());
    report_r(b"VT_ESC", test_vt_esc());
}
