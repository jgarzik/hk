//! Virtual terminal differential tests (`VT_NODES`, `VT_IOCTLS`, ...).
//!
//! Runs identically on both hk and reference Linux (x86-64 and arm64).

use core::ffi::CStr;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

use hk_syscall::Space;
use hk_syscall::{
    Deep, In, Int, KDGKBMODE, MAP_PRIVATE, MAP_SHARED, O_NONBLOCK, O_RDONLY, O_RDWR, Out, POLLIN,
    POLLPRI, PROT_READ, PROT_WRITE, PollFd, SA_RESTORER, SIG_SETMASK, SIG_UNBLOCK, Stat, Timespec,
    UI_DEV_CREATE, UI_DEV_DESTROY, UI_SET_EVBIT, VT_ACTIVATE, VT_WAITACTIVE, cmds, sys_close,
    sys_delete_module, sys_exit, sys_fork, sys_ioctl, sys_ioctl_deep, sys_lseek, sys_nanosleep,
    sys_open, sys_poll, sys_read, sys_rt_sigaction, sys_rt_sigprocmask, sys_stat, sys_wait4,
    sys_write,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, run_modprobe};
use crate::net::sk::EINTR;
use crate::signal::signals::restorer_addr;

const O_NOCTTY: u32 = 0o400;
const SEEK_SET: i32 = 0;

// SAFETY: numbers and arguments as in Linux include/uapi/asm-
// generic/ioctls.h, linux/kd.h, linux/vt.h, drm/drm.h and drm_mode.h,
// linux/uinput.h
cmds! {
    unsafe Ioctl {
        TCGETS = 0x5401 => Out<Termios>;
        TCSETS = 0x5402 => In<Termios>;
        KDGKBTYPE = 0x4B33 => Out<u8>;
        KDSETMODE = 0x4B3A => Int;
        KDGETMODE = 0x4B3B => Out<i32>;
        TIOCLINUX = 0x541C => Deep<[u8; 2]>;
        VT_OPENQRY = 0x5600 => Out<i32>;
        VT_GETMODE = 0x5601 => Out<VtMode>;
        VT_SETMODE = 0x5602 => In<VtMode>;
        VT_GETSTATE = 0x5603 => Out<VtStat>;
        VT_RELDISP = 0x5605 => Int;
        VT_DISALLOCATE = 0x5608 => Int;
        VT_RESIZE = 0x5609 => In<VtSizes>;
        VT_LOCKSWITCH = 0x560B => Int;
        VT_UNLOCKSWITCH = 0x560C => Int;
        VT_WAITEVENT = 0x560E => Out<VtEvent>;
        TIOCGWINSZ = 0x5413 => Out<Winsize>;
        KIOCSOUND = 0x4B2F => Int;
        KDMKTONE = 0x4B30 => Int;
        GIO_SCRNMAP = 0x4B40 => Out<[u8; 256]>;
        PIO_SCRNMAP = 0x4B41 => In<[u8; 256]>;
        GIO_UNIMAP = 0x4B66 => Deep<UnimapDesc>;
        PIO_UNIMAP = 0x4B67 => Deep<UnimapDesc>;
        PIO_UNIMAPCLR = 0x4B68 => In<UnimapInit>;
        GIO_UNISCRNMAP = 0x4B69 => Out<[u16; 256]>;
        PIO_UNISCRNMAP = 0x4B6A => In<[u16; 256]>;
        GIO_CMAP = 0x4B70 => Out<[u8; 48]>;
        PIO_CMAP = 0x4B71 => In<[u8; 48]>;
        KDFONTOP = 0x4B72 => Deep<ConsoleFontOp>;
        VT_GETHIFONTMASK = 0x560D => Out<u16>;
        DRM_IOCTL_VERSION = iowr(b'd', 0x00, size_of::<DrmVersion>()) => Deep<DrmVersion>;
        DRM_IOCTL_GET_CAP = iowr(b'd', 0x0c, size_of::<DrmGetCap>()) => Out<DrmGetCap>;
        DRM_IOCTL_MODE_GETRESOURCES = iowr(b'd', 0xa0, size_of::<DrmModeCardRes>()) => Deep<DrmModeCardRes>;
        DRM_IOCTL_MODE_GETCRTC = iowr(b'd', 0xa1, size_of::<DrmModeCrtc>()) => Out<DrmModeCrtc>;
        DRM_IOCTL_MODE_SETCRTC = iowr(b'd', 0xa2, size_of::<DrmModeCrtc>()) => Deep<DrmModeCrtc>;
        DRM_IOCTL_MODE_GETENCODER = iowr(b'd', 0xa6, size_of::<DrmModeGetEncoder>()) => Out<DrmModeGetEncoder>;
        DRM_IOCTL_MODE_GETCONNECTOR = iowr(b'd', 0xa7, size_of::<DrmModeGetConnector>()) => Deep<DrmModeGetConnector>;
        DRM_IOCTL_MODE_ADDFB = iowr(b'd', 0xae, size_of::<DrmModeFbCmd>()) => Out<DrmModeFbCmd>;
        DRM_IOCTL_MODE_RMFB = iowr(b'd', 0xaf, size_of::<u32>()) => Out<u32>;
        DRM_IOCTL_MODE_DIRTYFB = iowr(b'd', 0xb1, size_of::<DrmModeFbDirtyCmd>()) => Deep<DrmModeFbDirtyCmd>;
        DRM_IOCTL_MODE_CREATE_DUMB = iowr(b'd', 0xb2, size_of::<DrmModeCreateDumb>()) => Out<DrmModeCreateDumb>;
        DRM_IOCTL_MODE_MAP_DUMB = iowr(b'd', 0xb3, size_of::<DrmModeMapDumb>()) => Out<DrmModeMapDumb>;
        DRM_IOCTL_MODE_DESTROY_DUMB = iowr(b'd', 0xb4, size_of::<DrmModeDestroyDumb>()) => Out<DrmModeDestroyDumb>;
        UI_DEV_SETUP = iow(b'U', 3, size_of::<UinputSetup>()) => In<UinputSetup>;
        UI_SET_SNDBIT = iow(b'U', 106, 4) => Int;
    }
}

const KD_FONT_OP_SET: u32 = 0;
const KD_FONT_OP_GET: u32 = 1;
const KD_FONT_OP_SET_DEFAULT: u32 = 2;
const KD_FONT_OP_COPY: u32 = 3;
#[cfg(target_arch = "x86_64")]
const KD_FONT_FLAG_DONT_RECALC: u32 = 1;

const ENOMEM: i64 = -12;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;

const fn ioc(dir: u64, ty: u8, nr: u8, size: usize) -> u64 {
    (dir << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | (nr as u64)
}
const fn iow(ty: u8, nr: u8, size: usize) -> u64 {
    ioc(1, ty, nr, size)
}
const fn iowr(ty: u8, nr: u8, size: usize) -> u64 {
    ioc(3, ty, nr, size)
}

// DRM / KMS ioctl constants and ABI structs (Linux include/uapi/drm/drm.h & drm_mode.h)
const DRM_CAP_DUMB_BUFFER: u64 = 1;

#[repr(C)]
#[derive(Default)]
struct DrmVersion {
    version_major: i32,
    version_minor: i32,
    version_patchlevel: i32,
    _pad: u32,
    name_len: u64,
    name: u64,
    date_len: u64,
    date: u64,
    desc_len: u64,
    desc: u64,
}

#[repr(C)]
#[derive(Default)]
struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmModeModeinfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    type_: u32,
    name: [u8; 32],
}

#[repr(C)]
#[derive(Default)]
struct DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeModeinfo,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeGetEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeGetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeFbCmd {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmClipRect {
    x1: u16,
    y1: u16,
    x2: u16,
    y2: u16,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeFbDirtyCmd {
    fb_id: u32,
    flags: u32,
    color: u32,
    num_clips: u32,
    clips_ptr: u64,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeCreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Default)]
struct DrmModeDestroyDumb {
    handle: u32,
}

const EV_SND: u16 = 0x12;
const SND_BELL: u16 = 1;
const SND_TONE: u16 = 2;
const BUS_VIRTUAL: u16 = 0x06;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ConsoleFontOp {
    op: u32,
    flags: u32,
    width: u32,
    height: u32,
    charcount: u32,
    data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Unipair {
    unicode: u16,
    fontpos: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UnimapDesc {
    entry_ct: u16,
    pad: [u16; 3],
    entries: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UnimapInit {
    advised_hashsize: u16,
    advised_hashstep: u16,
    advised_hashlevel: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputId {
    bustype: u16,
    vendor: u16,
    product: u16,
    version: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UinputSetup {
    id: InputId,
    name: [u8; 80],
    ff_effects_max: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct InputEvent {
    tv_sec: i64,
    tv_usec: i64,
    type_: u16,
    code: u16,
    value: i32,
}
hk_syscall::pod!(InputEvent {
    tv_sec,
    tv_usec,
    type_,
    code,
    value
});

const KD_GRAPHICS: i32 = 0x01;
const VT_AUTO: u8 = 0x00;
const VT_PROCESS: u8 = 0x01;
const VT_ACKACQ: u64 = 0x02;
const VT_EVENT_SWITCH: u32 = 0x0001;
const SIGUSR1: u32 = 10;
const SIGUSR2: u32 = 12;
const ENOENT: i64 = -2;
const EBUSY: i64 = -16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VtMode {
    mode: u8,
    waitv: u8,
    relsig: i16,
    acqsig: i16,
    frsig: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VtEvent {
    event: u32,
    oldev: u32,
    newev: u32,
    pad: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VtSizes {
    v_rows: u16,
    v_cols: u16,
    v_scrollsize: u16,
}

#[repr(C)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

static VT_REL_HITS: AtomicU32 = AtomicU32::new(0);
static VT_ACQ_HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_vt_rel(_: i32) {
    VT_REL_HITS.store(VT_REL_HITS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

extern "C" fn on_vt_acq(_: i32) {
    VT_ACQ_HITS.store(VT_ACQ_HITS.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

fn install_vt_sig(sig: u32, handler: extern "C" fn(i32)) {
    let a = SigAction {
        handler: handler as *const () as u64,
        flags: SA_RESTORER,
        restorer: restorer_addr(),
        mask: 0,
    };
    let _ = sys_rt_sigaction(sig, &a as *const SigAction as u64, 0, 8);
}

fn sleep_ms(ms: i64) {
    let ts = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    let _ = sys_nanosleep(&ts, None);
}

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

fn check_chr(path: &CStr, exp_maj: u64, exp_min: u64, tag: &'static [u8]) -> R {
    let mut st = Stat::default();
    let r = sys_stat(path, &mut st);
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
    check_chr(c"/dev/tty0", 4, 0, b"stat_tty0")?;
    check_chr(c"/dev/tty1", 4, 1, b"stat_tty1")?;
    check_chr(c"/dev/tty63", 4, 63, b"stat_tty63")?;
    check_chr(c"/dev/vcs", 7, 0, b"stat_vcs")?;
    check_chr(c"/dev/vcsu", 7, 64, b"stat_vcsu")?;
    check_chr(c"/dev/vcsa", 7, 128, b"stat_vcsa")?;
    check_chr(c"/dev/vcs1", 7, 1, b"stat_vcs1")?;
    check_chr(c"/dev/vcsu1", 7, 65, b"stat_vcsu1")?;
    check_chr(c"/dev/vcsa1", 7, 129, b"stat_vcsa1")?;

    // Opening /dev/tty2 allocates VC 2 and creates /dev/vcs2, vcsu2, vcsa2.
    let fd2 = sys_open(c"/dev/tty2", O_RDWR | O_NOCTTY, 0);
    check(b"open_tty2_nodes", fd2 >= 0, fd2)?;
    let res = (|| -> R {
        check_chr(c"/dev/vcs2", 7, 2, b"stat_vcs2")?;
        check_chr(c"/dev/vcsu2", 7, 66, b"stat_vcsu2")?;
        check_chr(c"/dev/vcsa2", 7, 130, b"stat_vcsa2")?;
        Ok(())
    })();
    let _ = sys_close(fd2 as u64);
    res
}

fn test_vt_ioctls_p1() -> R {
    let fd0 = sys_open(c"/dev/tty0", O_RDONLY | O_NOCTTY, 0);
    check(b"open_tty0", fd0 >= 0, fd0)?;

    // KDGKBTYPE -> KB_101 on tty0
    let mut kbtype: u8 = 0;
    let r = sys_ioctl(fd0 as i32, KDGKBTYPE, &mut kbtype);
    check(
        b"kdgkbtype",
        r == 0 && kbtype == KB_101,
        if r != 0 { r } else { i64::from(kbtype) },
    )?;

    // KDGKBTYPE on serial console (fd 1 = /dev/console -> ttyS0 or ttyAMA0) must be ENOTTY
    let mut s_kb: u8 = 0;
    let r = sys_ioctl(1, KDGKBTYPE, &mut s_kb);
    check(b"kdgkbtype_serial_enotty", r == ENOTTY, r)?;

    // KDGETMODE -> KD_TEXT
    let mut kdmode: i32 = -1;
    let r = sys_ioctl(fd0 as i32, KDGETMODE, &mut kdmode);
    check(
        b"kdgetmode",
        r == 0 && kdmode == KD_TEXT,
        if r != 0 { r } else { i64::from(kdmode) },
    )?;

    // KDGKBMODE -> K_UNICODE
    let mut kbmode: i32 = -1;
    let r = sys_ioctl(fd0 as i32, KDGKBMODE, &mut kbmode);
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
    let r = sys_ioctl(fd0 as i32, VT_GETSTATE, &mut st);
    check(
        b"vt_getstate",
        r == 0 && st.v_active == 1 && (st.v_state & 0x3) == 0x3,
        r,
    )?;

    // VT_OPENQRY: tty1 is open via fd0, so first free VT must be >= 2
    let mut next_vt: i32 = 0;
    let r = sys_ioctl(fd0 as i32, VT_OPENQRY, &mut next_vt);
    check(
        b"vt_openqry",
        r == 0 && (2..=63).contains(&next_vt),
        i64::from(next_vt),
    )?;

    // Open tty2, verify TIOCGWINSZ and C0 write
    let fd2 = sys_open(c"/dev/tty2", O_RDWR | O_NOCTTY, 0);
    check(b"open_tty2", fd2 >= 0, fd2)?;
    let mut ws = Winsize::default();
    let r = sys_ioctl(fd2 as i32, TIOCGWINSZ, &mut ws);
    check(
        b"tty2_winsize",
        r == 0 && ws.ws_col >= 80 && ws.ws_row >= 25,
        r,
    )?;

    let msg = b"hello\tVT\r\nline2\x08!\n";
    let wn = sys_write(fd2 as u64, msg);
    check(b"tty2_write", wn == msg.len() as i64, wn)?;

    // While tty2 is open, VT_GETSTATE bit 2 must be set and VT_OPENQRY >= 3
    let mut st2 = VtStat::default();
    let r = sys_ioctl(fd0 as i32, VT_GETSTATE, &mut st2);
    check(
        b"vt_getstate_tty2",
        r == 0 && (st2.v_state & (1 << 2)) != 0,
        i64::from(st2.v_state),
    )?;
    let mut next_vt2: i32 = 0;
    let r = sys_ioctl(fd0 as i32, VT_OPENQRY, &mut next_vt2);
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
    let n = sys_write(fd as u64, data);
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
    let n = sys_read(fd as u64, &mut b);
    check(b"vcsa_read", n == 2, n)?;
    Ok((b[0], b[1]))
}

fn read_vcsa_hdr(fd: i64) -> Result<[u8; 4], (&'static [u8], i64)> {
    let r = sys_lseek(fd as i32, 0, SEEK_SET);
    check(b"vcsa_hdr_seek", r == 0, r)?;
    let mut h = [0u8; 4];
    let n = sys_read(fd as u64, &mut h);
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
    let n = sys_read(fd as u64, &mut b);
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
        let n = sys_read(fd as u64, &mut dst[got..]);
        if n > 0 {
            got += n as usize;
            if got >= dst.len() || dst[..got].contains(&b'R') || dst[..got].contains(&b'c') {
                break;
            }
        } else {
            let _ = sys_nanosleep(&ts, None);
        }
    }
    got
}

fn test_vt_esc() -> R {
    let fd = sys_open(c"/dev/tty2", O_RDWR | O_NOCTTY | O_NONBLOCK, 0);
    check(b"esc_open_tty2", fd >= 0, fd)?;
    let fda = sys_open(c"/dev/vcsa2", O_RDWR, 0);
    check(b"esc_open_vcsa2", fda >= 0, fda)?;
    let fdu = sys_open(c"/dev/vcsu2", O_RDONLY, 0);
    check(b"esc_open_vcsu2", fdu >= 0, fdu)?;

    let res = (|| -> R {
        // Put tty2 in raw mode so DSR/DA responses come straight back without line buffering/echo.
        let mut orig = Termios::default();
        let r = sys_ioctl(fd as i32, TCGETS, &mut orig);
        check(b"esc_tcgets", r == 0, r)?;
        let mut raw = orig;
        raw.c_lflag &= !(0o000002 | 0o000010 | 0o000001); // !(ICANON | ECHO | ISIG)
        raw.c_iflag &= !(0o000400 | 0o000100 | 0o000200);
        let r = sys_ioctl(fd as i32, TCSETS, &raw);
        check(b"esc_tcsets", r == 0, r)?;

        let mut ws = Winsize::default();
        let r = sys_ioctl(fd as i32, TIOCGWINSZ, &mut ws);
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
        let wn = sys_write(fda as u64, &pair[..2]);
        check(b"vcsa_write", wn == 2, wn)?;
        check(
            b"vcsa_w_readback",
            read_vcsa_cell(fda, cols, 14, 0)? == (b'Q', 0x2f),
            0,
        )?;

        let _ = sys_ioctl(fd as i32, TCSETS, &orig);
        Ok(())
    })();

    let _ = sys_close(fdu as u64);
    let _ = sys_close(fda as u64);
    let _ = sys_close(fd as u64);
    res
}

fn read_tty0_active(fd: i64, buf: &mut [u8; 16]) -> Result<usize, (&'static [u8], i64)> {
    let r = sys_lseek(fd as i32, 0, SEEK_SET);
    check(b"active_seek", r == 0, r)?;
    let n = sys_read(fd as u64, &mut *buf);
    check(b"active_read", n > 0, n)?;
    Ok(n as usize)
}

fn test_vt_switch() -> R {
    let fd0 = sys_open(c"/dev/tty0", O_RDWR | O_NOCTTY, 0);
    check(b"sw_open_tty0", fd0 >= 0, fd0)?;
    let fd1 = sys_open(c"/dev/tty1", O_RDWR | O_NOCTTY, 0);
    check(b"sw_open_tty1", fd1 >= 0, fd1)?;
    let act = sys_open(c"/sys/class/tty/tty0/active", O_RDONLY, 0);
    check(b"sw_open_active", act >= 0, act)?;

    let res = (|| -> R {
        // 1. Initial /sys/class/tty/tty0/active == "tty1\n"
        let mut abuf = [0u8; 16];
        let n = read_tty0_active(act, &mut abuf)?;
        check(b"sw_active_init", &abuf[..n] == b"tty1\n", n as i64)?;

        // 2. VT_ACTIVATE(3) + VT_WAITACTIVE(3) + sysfs active poll & read + TIOCL_GETFGCONSOLE
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 3);
        check(b"sw_act3", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 3);
        check(b"sw_wait3", r == 0, r)?;

        let mut pfd = PollFd {
            fd: act as i32,
            events: POLLPRI,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), 500);
        check(
            b"sw_active_poll",
            pr == 1 && (pfd.revents & POLLPRI) != 0,
            i64::from(pfd.revents),
        )?;
        let n = read_tty0_active(act, &mut abuf)?;
        check(b"sw_active_tty3", &abuf[..n] == b"tty3\n", n as i64)?;

        // SAFETY: this subcommand reads no more than the two bytes
        let mut fg_sub = [12u8, 0]; // TIOCL_GETFGCONSOLE
        let fg = unsafe { sys_ioctl_deep(fd0 as i32, TIOCLINUX, &mut fg_sub) };
        check(b"sw_tiocl_fg", fg == 2, fg)?;

        // 3. VT_WAITEVENT(VT_EVENT_SWITCH) across fork (tty3 -> tty4)
        // Note: on Linux, VT_WAITACTIVE(3) can observe fg_console==2 slightly
        // before complete_change_console() posts the 1->3 VT_EVENT_SWITCH;
        // consume that trailing event if it arrives first.
        let pid = sys_fork();
        check(b"sw_fork_ev", pid >= 0, pid)?;
        if pid == 0 {
            sleep_ms(120);
            let _ = sys_ioctl(fd0 as i32, VT_ACTIVATE, 4);
            sys_exit(0);
        }
        let mut ev = VtEvent::default();
        let mut r = 0i64;
        for _ in 0..2 {
            ev = VtEvent {
                event: VT_EVENT_SWITCH,
                ..VtEvent::default()
            };
            r = sys_ioctl(fd0 as i32, VT_WAITEVENT, &mut ev);
            if r != 0 || ev.newev == 4 {
                break;
            }
        }
        let mut wst: i32 = 0;
        let _ = sys_wait4(pid, Some(&mut wst), 0, None);
        check(
            b"sw_waitevent",
            r == 0 && ev.event == VT_EVENT_SWITCH && ev.oldev == 3 && ev.newev == 4,
            if r != 0 {
                r
            } else {
                i64::from(ev.oldev << 8 | ev.newev)
            },
        )?;

        // 4. VT_LOCKSWITCH blocks VT_ACTIVATE; VT_UNLOCKSWITCH re-enables it
        let r = sys_ioctl(fd0 as i32, VT_LOCKSWITCH, 0);
        check(b"sw_lock", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 1);
        check(b"sw_act_locked", r == 0, r)?;
        sleep_ms(50);
        let mut fg_sub2 = [12u8, 0];
        // SAFETY: this subcommand reads no more than the two bytes
        let fg2 = unsafe { sys_ioctl_deep(fd0 as i32, TIOCLINUX, &mut fg_sub2) };
        check(b"sw_still_tty4", fg2 == 3, fg2)?;
        let r = sys_ioctl(fd0 as i32, VT_UNLOCKSWITCH, 0);
        check(b"sw_unlock", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 1);
        check(b"sw_act1_back", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 1);
        check(b"sw_wait1_back", r == 0, r)?;

        // 5. VT_PROCESS handshake: refuse (0), allow (1), acquire (VT_ACKACQ)
        VT_REL_HITS.store(0, Ordering::Relaxed);
        VT_ACQ_HITS.store(0, Ordering::Relaxed);
        let unblock_mask: u64 = (1u64 << (SIGUSR1 - 1)) | (1u64 << (SIGUSR2 - 1));
        let mut saved_mask: u64 = 0;
        let _ = sys_rt_sigprocmask(
            SIG_UNBLOCK,
            (&raw const unblock_mask) as u64,
            (&raw mut saved_mask) as u64,
            8,
        );
        install_vt_sig(SIGUSR1, on_vt_rel);
        install_vt_sig(SIGUSR2, on_vt_acq);

        let mode_proc = VtMode {
            mode: VT_PROCESS,
            waitv: 0,
            relsig: SIGUSR1 as i16,
            acqsig: SIGUSR2 as i16,
            frsig: 0,
        };
        let r = sys_ioctl(fd1 as i32, VT_SETMODE, &mode_proc);
        check(b"sw_setmode_proc", r == 0, r)?;
        let mut got_mode = VtMode::default();
        let r = sys_ioctl(fd1 as i32, VT_GETMODE, &mut got_mode);
        check(
            b"sw_getmode_proc",
            r == 0 && got_mode.mode == VT_PROCESS && got_mode.relsig == SIGUSR1 as i16,
            r,
        )?;

        // Trigger switch to tty2 -> must signal SIGUSR1 and hold on tty1
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 2);
        check(b"sw_proc_act2", r == 0, r)?;
        for _ in 0..50 {
            if VT_REL_HITS.load(Ordering::Relaxed) >= 1 {
                break;
            }
            sleep_ms(10);
        }
        check(
            b"sw_proc_relsig1",
            VT_REL_HITS.load(Ordering::Relaxed) >= 1,
            i64::from(VT_REL_HITS.load(Ordering::Relaxed)),
        )?;
        // Refuse switch (VT_RELDISP(0)) -> remains on tty1
        let r = sys_ioctl(fd1 as i32, VT_RELDISP, 0);
        check(b"sw_proc_refuse", r == 0, r)?;
        sleep_ms(30);
        let mut fg_sub3 = [12u8, 0];
        // SAFETY: this subcommand reads no more than the two bytes
        check(
            b"sw_proc_stayed1",
            unsafe { sys_ioctl_deep(fd0 as i32, TIOCLINUX, &mut fg_sub3) } == 0,
            0,
        )?;

        // Request switch to tty2 again -> allow (VT_RELDISP(1))
        let prev_rel = VT_REL_HITS.load(Ordering::Relaxed);
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 2);
        check(b"sw_proc_act2_b", r == 0, r)?;
        for _ in 0..50 {
            if VT_REL_HITS.load(Ordering::Relaxed) > prev_rel {
                break;
            }
            sleep_ms(10);
        }
        check(
            b"sw_proc_relsig2",
            VT_REL_HITS.load(Ordering::Relaxed) > prev_rel,
            0,
        )?;
        let r = sys_ioctl(fd1 as i32, VT_RELDISP, 1);
        check(b"sw_proc_allow", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 2);
        check(b"sw_proc_wait2", r == 0, r)?;

        // Switch back to tty1 -> must deliver acqsig (SIGUSR2); acknowledge with VT_ACKACQ
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 1);
        check(b"sw_proc_act1", r == 0, r)?;
        // The wait can end with EINTR: the acquire signal comes to this
        // process, and before the event that ends the wait
        let mut r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 1);
        if r == EINTR {
            r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 1);
        }
        check(b"sw_proc_wait1", r == 0, r)?;
        for _ in 0..50 {
            if VT_ACQ_HITS.load(Ordering::Relaxed) >= 1 {
                break;
            }
            sleep_ms(10);
        }
        check(
            b"sw_proc_acqsig",
            VT_ACQ_HITS.load(Ordering::Relaxed) >= 1,
            i64::from(VT_ACQ_HITS.load(Ordering::Relaxed)),
        )?;
        let r = sys_ioctl(fd1 as i32, VT_RELDISP, VT_ACKACQ);
        check(b"sw_proc_ackacq", r == 0, r)?;

        // Restore tty1 to VT_AUTO, SIG_DFL handlers, and original sigmask
        let mode_auto = VtMode {
            mode: VT_AUTO,
            ..VtMode::default()
        };
        let r = sys_ioctl(fd1 as i32, VT_SETMODE, &mode_auto);
        let dfl = SigAction {
            handler: 0,
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        let _ = sys_rt_sigaction(SIGUSR1, &dfl as *const SigAction as u64, 0, 8);
        let _ = sys_rt_sigaction(SIGUSR2, &dfl as *const SigAction as u64, 0, 8);
        let _ = sys_rt_sigprocmask(SIG_SETMASK, (&raw const saved_mask) as u64, 0, 8);
        check(b"sw_setmode_auto", r == 0, r)?;

        // 6. Dead-pid VT_PROCESS fallback resets tty2 to VT_AUTO + KD_TEXT on switch
        let cpid = sys_fork();
        check(b"sw_fork_dead", cpid >= 0, cpid)?;
        if cpid == 0 {
            let cfd2 = sys_open(c"/dev/tty2", O_RDWR | O_NOCTTY, 0);
            if cfd2 >= 0 {
                let m = VtMode {
                    mode: VT_PROCESS,
                    waitv: 0,
                    relsig: SIGUSR1 as i16,
                    acqsig: SIGUSR2 as i16,
                    frsig: 0,
                };
                let _ = sys_ioctl(cfd2 as i32, VT_SETMODE, &m);
                let _ = sys_ioctl(cfd2 as i32, KDSETMODE, KD_GRAPHICS as u64);
                let _ = sys_close(cfd2 as u64);
            }
            sys_exit(0);
        }
        let mut cwst: i32 = 0;
        let _ = sys_wait4(cpid, Some(&mut cwst), 0, None);
        // Switching to tty2 triggers acqsig to dead pid -> kernel resets tty2 to VT_AUTO + KD_TEXT
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 2);
        check(b"sw_dead_act2", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 2);
        check(b"sw_dead_wait2", r == 0, r)?;
        let fd2 = sys_open(c"/dev/tty2", O_RDWR | O_NOCTTY, 0);
        check(b"sw_dead_open2", fd2 >= 0, fd2)?;
        let mut m2 = VtMode::default();
        let mut kd2: i32 = -1;
        let r1 = sys_ioctl(fd2 as i32, VT_GETMODE, &mut m2);
        let r2 = sys_ioctl(fd2 as i32, KDGETMODE, &mut kd2);
        check(
            b"sw_dead_reset",
            r1 == 0 && r2 == 0 && m2.mode == VT_AUTO && kd2 == KD_TEXT,
            i64::from(m2.mode) << 8 | i64::from(kd2),
        )?;

        // 7. KDSETMODE(KD_GRAPHICS) -> KDGETMODE -> KDSETMODE(KD_TEXT)
        let r = sys_ioctl(fd2 as i32, KDSETMODE, KD_GRAPHICS as u64);
        check(b"sw_kd_gfx", r == 0, r)?;
        let mut kdg: i32 = -1;
        let r = sys_ioctl(fd2 as i32, KDGETMODE, &mut kdg);
        check(
            b"sw_kd_get_gfx",
            r == 0 && kdg == KD_GRAPHICS,
            i64::from(kdg),
        )?;
        let r = sys_ioctl(fd2 as i32, KDSETMODE, KD_TEXT as u64);
        check(b"sw_kd_text", r == 0, r)?;
        let _ = sys_close(fd2 as u64);

        // Return to tty1 before disallocate checks
        let r = sys_ioctl(fd0 as i32, VT_ACTIVATE, 1);
        check(b"sw_ret1", r == 0, r)?;
        let r = sys_ioctl(fd0 as i32, VT_WAITACTIVE, 1);
        check(b"sw_wait_ret1", r == 0, r)?;

        // 8. VT_RESIZE roundtrip (save original winsize, resize to 80x25, restore)
        let mut orig_ws = Winsize::default();
        let r = sys_ioctl(fd1 as i32, TIOCGWINSZ, &mut orig_ws);
        check(b"sw_orig_ws", r == 0, r)?;
        let sz = VtSizes {
            v_rows: 25,
            v_cols: 80,
            v_scrollsize: 0,
        };
        let r = sys_ioctl(fd0 as i32, VT_RESIZE, &sz);
        check(b"sw_resize_80x25", r == 0, r)?;
        let mut cur_ws = Winsize::default();
        let r = sys_ioctl(fd1 as i32, TIOCGWINSZ, &mut cur_ws);
        check(
            b"sw_resize_check",
            r == 0 && cur_ws.ws_col == 80 && cur_ws.ws_row == 25,
            i64::from(cur_ws.ws_col),
        )?;
        let orig_sz = VtSizes {
            v_rows: orig_ws.ws_row,
            v_cols: orig_ws.ws_col,
            v_scrollsize: 0,
        };
        let _ = sys_ioctl(fd0 as i32, VT_RESIZE, &orig_sz);

        // 9. VT_DISALLOCATE removes unused VC 4 & /dev/vcs4; busy VC 1 returns EBUSY
        let mut st_v4 = Stat::default();
        check(
            b"sw_vcs4_exists",
            sys_stat(c"/dev/vcs4", &mut st_v4) == 0,
            0,
        )?;
        let r = sys_ioctl(fd0 as i32, VT_DISALLOCATE, 4);
        check(b"sw_disalloc4", r == 0, r)?;
        let r = sys_stat(c"/dev/vcs4", &mut st_v4);
        check(b"sw_vcs4_gone", r == ENOENT, r)?;
        let r = sys_ioctl(fd0 as i32, VT_DISALLOCATE, 1);
        check(b"sw_disalloc1_busy", r == EBUSY, r)?;

        // 10. TIOCLINUX kmsg_redirect set/get/restore
        // SAFETY: this subcommand reads no more than the two bytes
        let mut km_set = [11u8, 2u8]; // TIOCL_SETKMSGREDIRECT -> VC 2
        let r = unsafe { sys_ioctl_deep(fd0 as i32, TIOCLINUX, &mut km_set) };
        check(b"sw_kmsg_set", r == 0, r)?;
        // SAFETY: this subcommand reads no more than the two bytes
        let mut km_get = [17u8, 0]; // TIOCL_GETKMSGREDIRECT
        let r = unsafe { sys_ioctl_deep(fd0 as i32, TIOCLINUX, &mut km_get) };
        check(
            b"sw_kmsg_get",
            r == 0 && km_get[0] == 2,
            i64::from(km_get[0]),
        )?;
        let mut km_rst = [11u8, 0u8];
        // SAFETY: this subcommand reads no more than the two bytes
        let _ = unsafe { sys_ioctl_deep(fd0 as i32, TIOCLINUX, &mut km_rst) };

        Ok(())
    })();

    let _ = sys_close(act as u64);
    let _ = sys_close(fd1 as u64);
    let _ = sys_close(fd0 as u64);
    res
}

/// Poll `ufd` up to `timeout_ms` for an `(EV_SND, SND_TONE, val)` event matching `pred`.
fn wait_snd_tone<F: Fn(i32) -> bool>(ufd: i32, timeout_ms: i32, pred: F) -> Option<i32> {
    let mut elapsed = 0i32;
    let step = 20i32;
    while elapsed < timeout_ms {
        let mut pfd = PollFd {
            fd: ufd,
            events: POLLIN,
            revents: 0,
        };
        let pr = sys_poll(core::slice::from_mut(&mut pfd), step);
        if pr > 0 && (pfd.revents & POLLIN) != 0 {
            let mut ev = InputEvent::default();
            loop {
                let n = sys_read(ufd as u64, &mut ev);
                if n != size_of::<InputEvent>() as i64 {
                    break;
                }
                if ev.type_ == EV_SND && ev.code == SND_TONE && pred(ev.value) {
                    return Some(ev.value);
                }
            }
        }
        elapsed += step;
    }
    None
}

/// Phase 7.V P8 differential test: colormap (`GIO_CMAP`/`PIO_CMAP`),
/// screen-maps (`GIO_SCRNMAP`/`PIO_SCRNMAP`/`GIO_UNISCRNMAP`/`PIO_UNISCRNMAP`),
/// Unicode-to-font unimaps (`GIO_UNIMAP`/`PIO_UNIMAP`/`PIO_UNIMAPCLR`),
/// console fonts (`KDFONTOP`, `VT_GETHIFONTMASK`), and PC speaker tone
/// (`KIOCSOUND`/`KDMKTONE` via `/dev/uinput` `EV_SND`).
fn test_vt_p8() -> R {
    let fd0 = sys_open(c"/dev/tty0", O_RDWR | O_NOCTTY, 0);
    check(b"p8_open_tty0", fd0 >= 0, fd0)?;

    let res: R = (|| {
        // 1. GIO_CMAP / PIO_CMAP roundtrip + restore
        let mut orig_cmap = [0u8; 48];
        let r = sys_ioctl(fd0 as i32, GIO_CMAP, &mut orig_cmap);
        check(b"p8_gio_cmap", r == 0, r)?;
        let mut mod_cmap = orig_cmap;
        mod_cmap[0] ^= 0x55;
        mod_cmap[47] ^= 0xAA;
        let r = sys_ioctl(fd0 as i32, PIO_CMAP, &mod_cmap);
        check(b"p8_pio_cmap", r == 0, r)?;
        let mut got_cmap = [0u8; 48];
        let r = sys_ioctl(fd0 as i32, GIO_CMAP, &mut got_cmap);
        check(
            b"p8_cmap_rt",
            r == 0 && got_cmap[0] == mod_cmap[0] && got_cmap[47] == mod_cmap[47],
            r,
        )?;
        let _ = sys_ioctl(fd0 as i32, PIO_CMAP, &orig_cmap);

        // 2. GIO_UNISCRNMAP / PIO_SCRNMAP / GIO_SCRNMAP / PIO_UNISCRNMAP roundtrip + restore
        let mut orig_umap = [0u16; 256];
        let r = sys_ioctl(fd0 as i32, GIO_UNISCRNMAP, &mut orig_umap);
        check(b"p8_gio_uniscrnmap", r == 0, r)?;

        let mut smap_in = [0u8; 256];
        for (i, b) in smap_in.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        let r = sys_ioctl(fd0 as i32, PIO_SCRNMAP, &smap_in);
        check(b"p8_pio_scrnmap", r == 0, r)?;

        let mut umap_mid = [0u16; 256];
        let r = sys_ioctl(fd0 as i32, GIO_UNISCRNMAP, &mut umap_mid);
        check(
            b"p8_uniscrnmap_after_old",
            r == 0 && umap_mid[0] == 0xF001 && umap_mid[64] == 0xF041,
            i64::from(umap_mid[0]),
        )?;

        let mut smap_out = [0u8; 256];
        let r = sys_ioctl(fd0 as i32, GIO_SCRNMAP, &mut smap_out);
        check(
            b"p8_gio_scrnmap",
            r == 0 && smap_out[0] == 1 && smap_out[64] == 65,
            i64::from(smap_out[0]),
        )?;

        let mut umap_custom = orig_umap;
        umap_custom[65] = 0x2603; // snowman
        let r = sys_ioctl(fd0 as i32, PIO_UNISCRNMAP, &umap_custom);
        check(b"p8_pio_uniscrnmap", r == 0, r)?;
        let mut umap_got = [0u16; 256];
        let r = sys_ioctl(fd0 as i32, GIO_UNISCRNMAP, &mut umap_got);
        check(
            b"p8_uniscrnmap_rt",
            r == 0 && umap_got[65] == 0x2603,
            i64::from(umap_got[65]),
        )?;
        let _ = sys_ioctl(fd0 as i32, PIO_UNISCRNMAP, &orig_umap);

        // 3. GIO_UNIMAP / PIO_UNIMAPCLR / PIO_UNIMAP roundtrip + restore
        let mut probe_desc = UnimapDesc::default();
        // SAFETY: `entries` holds `entry_ct` pairs
        let r = unsafe { sys_ioctl_deep(fd0 as i32, GIO_UNIMAP, &mut probe_desc) };
        check(
            b"p8_gio_unimap_probe",
            r == ENOMEM && probe_desc.entry_ct >= 256,
            if r != ENOMEM {
                r
            } else {
                i64::from(probe_desc.entry_ct)
            },
        )?;
        let orig_ct = usize::from(probe_desc.entry_ct);
        check(b"p8_unimap_ct_cap", orig_ct <= 1024, orig_ct as i64)?;
        let mut orig_pairs = [Unipair::default(); 1024];
        let mut save_desc = UnimapDesc {
            entry_ct: orig_pairs.len() as u16,
            pad: [0; 3],
            entries: orig_pairs.as_mut_ptr() as u64,
        };
        // SAFETY: `entries` holds `entry_ct` pairs
        let r = unsafe { sys_ioctl_deep(fd0 as i32, GIO_UNIMAP, &mut save_desc) };
        check(
            b"p8_gio_unimap_save",
            r == 0 && usize::from(save_desc.entry_ct) == orig_ct,
            r,
        )?;

        let init = UnimapInit::default();
        let r = sys_ioctl(fd0 as i32, PIO_UNIMAPCLR, &init);
        check(b"p8_pio_unimapclr", r == 0, r)?;

        let mut tmp_pairs = [Unipair::default(); 16];
        let mut clr_desc = UnimapDesc {
            entry_ct: tmp_pairs.len() as u16,
            pad: [0; 3],
            entries: tmp_pairs.as_mut_ptr() as u64,
        };
        // SAFETY: `entries` holds `entry_ct` pairs
        let r = unsafe { sys_ioctl_deep(fd0 as i32, GIO_UNIMAP, &mut clr_desc) };
        check(
            b"p8_unimap_empty",
            r == 0 && clr_desc.entry_ct == 0,
            i64::from(clr_desc.entry_ct),
        )?;

        let custom_pairs = [
            Unipair {
                unicode: 0x0041,
                fontpos: 65,
            },
            Unipair {
                unicode: 0x2603,
                fontpos: 1,
            },
        ];
        let mut set_desc = UnimapDesc {
            entry_ct: custom_pairs.len() as u16,
            pad: [0; 3],
            entries: custom_pairs.as_ptr() as u64,
        };
        // SAFETY: `entries` holds `entry_ct` pairs
        let r = unsafe { sys_ioctl_deep(fd0 as i32, PIO_UNIMAP, &mut set_desc) };
        check(b"p8_pio_unimap", r == 0, r)?;

        let mut get_desc = UnimapDesc {
            entry_ct: tmp_pairs.len() as u16,
            pad: [0; 3],
            entries: tmp_pairs.as_mut_ptr() as u64,
        };
        // SAFETY: `entries` holds `entry_ct` pairs
        let r = unsafe { sys_ioctl_deep(fd0 as i32, GIO_UNIMAP, &mut get_desc) };
        let mut has_a = false;
        let mut has_snow = false;
        for p in tmp_pairs.iter().take(usize::from(get_desc.entry_ct)) {
            if p.unicode == 0x0041 && p.fontpos == 65 {
                has_a = true;
            }
            if p.unicode == 0x2603 && p.fontpos == 1 {
                has_snow = true;
            }
        }
        check(
            b"p8_unimap_rt",
            r == 0 && get_desc.entry_ct == 2 && has_a && has_snow,
            i64::from(get_desc.entry_ct),
        )?;

        // Restore original unimap
        let _ = sys_ioctl(fd0 as i32, PIO_UNIMAPCLR, &init);
        let mut rest_desc = UnimapDesc {
            entry_ct: orig_ct as u16,
            pad: [0; 3],
            entries: orig_pairs.as_ptr() as u64,
        };
        // SAFETY: `entries` holds `entry_ct` pairs
        let _ = unsafe { sys_ioctl_deep(fd0 as i32, PIO_UNIMAP, &mut rest_desc) };

        // 4. VT_GETHIFONTMASK + KDFONTOP
        let mut himask: u16 = 0xFFFF;
        let r = sys_ioctl(fd0 as i32, VT_GETHIFONTMASK, &mut himask);
        check(b"p8_hifontmask", r == 0 && himask == 0, i64::from(himask))?;

        let mut copy_op = ConsoleFontOp {
            op: KD_FONT_OP_COPY,
            flags: 0,
            width: 0,
            height: 0,
            charcount: 0,
            data: 0,
        };
        // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
        // glyphs
        let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut copy_op) };
        check(b"p8_font_copy_einval", r == EINVAL, r)?;

        #[cfg(target_arch = "x86_64")]
        {
            // x86-64 vgacon, or fbcon on a firmware framebuffer (UEFI):
            // GET -> modify glyph 1 -> SET -> GET verify -> restore
            let mut font_buf = [0u8; 32 * 512];
            let mut fop = ConsoleFontOp {
                op: KD_FONT_OP_GET,
                flags: 0,
                width: 8,
                height: 32,
                charcount: 512,
                data: font_buf.as_mut_ptr() as u64,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut fop) };
            check(
                b"p8_font_get",
                r == 0 && fop.width == 8 && fop.height == 16 && fop.charcount == 256,
                if r != 0 { r } else { i64::from(fop.height) },
            )?;

            let orig_byte = font_buf[32];
            let mut mod_buf = [0u8; 32 * 256];
            mod_buf.copy_from_slice(&font_buf[..32 * 256]);
            mod_buf[32] ^= 0x55;
            let mut sop = ConsoleFontOp {
                op: KD_FONT_OP_SET,
                flags: KD_FONT_FLAG_DONT_RECALC,
                width: 8,
                height: 16,
                charcount: 256,
                data: mod_buf.as_mut_ptr() as u64,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut sop) };
            check(b"p8_font_set", r == 0, r)?;

            let mut chk_buf = [0u8; 32 * 512];
            let mut gop = ConsoleFontOp {
                op: KD_FONT_OP_GET,
                flags: 0,
                width: 8,
                height: 32,
                charcount: 512,
                data: chk_buf.as_mut_ptr() as u64,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut gop) };
            check(
                b"p8_font_rt",
                r == 0 && chk_buf[32] == (orig_byte ^ 0x55),
                i64::from(chk_buf[32]),
            )?;

            // Restore original font
            let mut rop = ConsoleFontOp {
                op: KD_FONT_OP_SET,
                flags: KD_FONT_FLAG_DONT_RECALC,
                width: 8,
                height: 16,
                charcount: 256,
                data: font_buf.as_mut_ptr() as u64,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let _ = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut rop) };

            // SET_DEFAULT: ENOSYS on vgacon (as Linux), 0 on fbcon
            let fb = c"/sys/bus/platform/devices/simple-framebuffer/modalias";
            let mut st = Stat::default();
            let want = if sys_stat(fb, &mut st) == 0 {
                0
            } else {
                ENOSYS
            };
            let mut dop = ConsoleFontOp {
                op: KD_FONT_OP_SET_DEFAULT,
                flags: 0,
                width: 0,
                height: 0,
                charcount: 0,
                data: 0,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut dop) };
            check(b"p8_font_setdef", r == want, r)?;
        }

        #[cfg(not(target_arch = "x86_64"))]
        {
            // arm64 dummycon: KDFONTOP GET/SET_DEFAULT return ENOSYS
            let mut fop = ConsoleFontOp {
                op: KD_FONT_OP_GET,
                flags: 0,
                width: 8,
                height: 32,
                charcount: 256,
                data: 0,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut fop) };
            check(b"p8_dummy_font_enosys", r == ENOSYS, r)?;
            let mut dop = ConsoleFontOp {
                op: KD_FONT_OP_SET_DEFAULT,
                flags: 0,
                width: 0,
                height: 0,
                charcount: 0,
                data: 0,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut dop) };
            check(b"p8_dummy_setdef_enosys", r == ENOSYS, r)?;
            let _ = KD_FONT_OP_SET;
        }

        // 5. KIOCSOUND & KDMKTONE via /dev/uinput EV_SND device
        let ufd = sys_open(c"/dev/uinput", O_RDWR | O_NONBLOCK, 0);
        if ufd >= 0 {
            let sres: R = (|| {
                let r = sys_ioctl(ufd as i32, UI_SET_EVBIT, u64::from(EV_SND));
                check(b"p8_ui_ev_snd", r == 0, r)?;
                let r = sys_ioctl(ufd as i32, UI_SET_SNDBIT, u64::from(SND_TONE));
                check(b"p8_ui_snd_tone", r == 0, r)?;
                let r = sys_ioctl(ufd as i32, UI_SET_SNDBIT, u64::from(SND_BELL));
                check(b"p8_ui_snd_bell", r == 0, r)?;
                let mut name = [0u8; 80];
                let tag = b"hk-p8-spkr";
                name[..tag.len()].copy_from_slice(tag);
                let setup = UinputSetup {
                    id: InputId {
                        bustype: BUS_VIRTUAL,
                        vendor: 0x1234,
                        product: 0x5678,
                        version: 1,
                    },
                    name,
                    ff_effects_max: 0,
                };
                let r = sys_ioctl(ufd as i32, UI_DEV_SETUP, &setup);
                check(b"p8_ui_setup", r == 0, r)?;
                let r = sys_ioctl(ufd as i32, UI_DEV_CREATE, 0);
                check(b"p8_ui_create", r == 0, r)?;

                // KIOCSOUND(1193) -> ~1000 Hz
                let r = sys_ioctl(fd0 as i32, KIOCSOUND, 1193);
                check(b"p8_kiocsound_on", r == 0, r)?;
                let tone = wait_snd_tone(ufd as i32, 400, |v| (990..=1010).contains(&v));
                check(
                    b"p8_kiocsound_ev",
                    tone.is_some(),
                    i64::from(tone.unwrap_or(-1)),
                )?;

                // KIOCSOUND(0) -> stop (0 Hz)
                let r = sys_ioctl(fd0 as i32, KIOCSOUND, 0);
                check(b"p8_kiocsound_off", r == 0, r)?;
                let off = wait_snd_tone(ufd as i32, 400, |v| v == 0);
                check(
                    b"p8_kiocsound_off_ev",
                    off.is_some(),
                    i64::from(off.unwrap_or(-1)),
                )?;

                // KDMKTONE: 60ms at divisor 2711 (~440 Hz) -> start 440, then auto-stop 0
                let arg = (60u64 << 16) | 2711u64;
                let r = sys_ioctl(fd0 as i32, KDMKTONE, arg);
                check(b"p8_kdmktone", r == 0, r)?;
                let on2 = wait_snd_tone(ufd as i32, 400, |v| (435..=445).contains(&v));
                check(
                    b"p8_kdmktone_on",
                    on2.is_some(),
                    i64::from(on2.unwrap_or(-1)),
                )?;
                let auto_off = wait_snd_tone(ufd as i32, 600, |v| v == 0);
                check(
                    b"p8_kdmktone_autostop",
                    auto_off.is_some(),
                    i64::from(auto_off.unwrap_or(-1)),
                )?;

                Ok(())
            })();
            let _ = sys_ioctl(fd0 as i32, KIOCSOUND, 0);
            let _ = sys_ioctl(ufd as i32, UI_DEV_DESTROY, 0);
            let _ = sys_close(ufd as u64);
            sres?;
        }

        Ok(())
    })();

    let _ = sys_close(fd0 as u64);
    res
}

/// Phase 7.V P9 test: loadable `virtio_gpu.ko` 2D DRM/KMS + `VM_MIXEDMAP`
/// dumb-buffer `mmap` + `DIRTYFB` + `fbcon` takeover + `rmmod` fallback.
///
/// Runs on hk (both x86-64 and arm64); skipped on reference Linux host mode
/// where `virtio-gpu.ko` is not packaged in the initramfs.
fn test_virtio_gpu() -> R {
    let mut vm = Space::new();
    if host_mode() {
        return Ok(());
    }

    // Load `virtio_gpu.ko` via VirtIO modalias (device ID 16 = 0x10).
    let loaded = run_modprobe(c"virtio:d00000010v00001AF4");
    check(b"vgpu_modprobe", loaded, 0)?;

    let res: R = (|| {
        let drm_fd = sys_open(c"/dev/dri/card0", O_RDWR, 0);
        check(b"vgpu_open_card0", drm_fd >= 0, drm_fd)?;

        let inner: R = (|| {
            // 1. DRM_IOCTL_VERSION -> "virtio_gpu"
            let mut name_buf = [0u8; 32];
            let mut ver = DrmVersion {
                name_len: name_buf.len() as u64,
                name: name_buf.as_mut_ptr() as u64,
                ..Default::default()
            };
            // SAFETY: `name` is `name_len` bytes long; the other lengths are 0
            let r = unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_VERSION, &mut ver) };
            check(
                b"vgpu_version",
                r == 0 && ver.name_len == 10 && &name_buf[..10] == b"virtio_gpu",
                if r != 0 { r } else { ver.name_len as i64 },
            )?;

            // 2. DRM_IOCTL_GET_CAP(DUMB_BUFFER) == 1
            let mut cap = DrmGetCap {
                capability: DRM_CAP_DUMB_BUFFER,
                value: 0,
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_GET_CAP, &mut cap);
            check(b"vgpu_cap_dumb", r == 0 && cap.value == 1, cap.value as i64)?;

            // 3. GETRESOURCES -> 1 connector, 1 encoder, 1 CRTC
            let mut conn_ids = [0u32; 4];
            let mut enc_ids = [0u32; 4];
            let mut crtc_ids = [0u32; 4];
            let mut mres = DrmModeCardRes {
                connector_id_ptr: conn_ids.as_mut_ptr() as u64,
                encoder_id_ptr: enc_ids.as_mut_ptr() as u64,
                crtc_id_ptr: crtc_ids.as_mut_ptr() as u64,
                count_connectors: 4,
                count_encoders: 4,
                count_crtcs: 4,
                ..Default::default()
            };
            // SAFETY: each array holds the count given for it, none is given for frame
            // buffers
            let r =
                unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_GETRESOURCES, &mut mres) };
            check(
                b"vgpu_getres",
                r == 0
                    && mres.count_connectors == 1
                    && mres.count_crtcs == 1
                    && mres.count_encoders == 1,
                if r != 0 {
                    r
                } else {
                    i64::from(mres.count_connectors)
                },
            )?;

            // 4. GETCONNECTOR + GETENCODER + GETCRTC
            let mut modes = [DrmModeModeinfo::default(); 4];
            let mut conn = DrmModeGetConnector {
                connector_id: conn_ids[0],
                modes_ptr: modes.as_mut_ptr() as u64,
                count_modes: 4,
                ..Default::default()
            };
            // SAFETY: `modes` holds `count_modes`; the other counts are 0
            let r =
                unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_GETCONNECTOR, &mut conn) };
            check(
                b"vgpu_getconn",
                r == 0
                    && conn.connection == 1
                    && conn.count_modes >= 1
                    && modes[0].hdisplay >= 640
                    && modes[0].vdisplay >= 480,
                if r != 0 {
                    r
                } else {
                    i64::from(modes[0].hdisplay)
                },
            )?;

            let mut enc = DrmModeGetEncoder {
                encoder_id: enc_ids[0],
                ..Default::default()
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_GETENCODER, &mut enc);
            check(b"vgpu_getenc", r == 0 && enc.crtc_id == crtc_ids[0], r)?;

            let mut crtc = DrmModeCrtc {
                crtc_id: crtc_ids[0],
                ..Default::default()
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_GETCRTC, &mut crtc);
            check(b"vgpu_getcrtc", r == 0 && crtc.crtc_id == crtc_ids[0], r)?;

            // Negative CREATE_DUMB (mismatched bpp) must fail with -EINVAL.
            let mut bad_dumb = DrmModeCreateDumb {
                width: 64,
                height: 64,
                bpp: 16,
                ..Default::default()
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_CREATE_DUMB, &mut bad_dumb);
            check(b"vgpu_create_dumb_bad_bpp", r == EINVAL, r)?;

            // 5. CREATE_DUMB (256x256x32) -> MAP_DUMB -> mmap -> pixel write/readback
            let mut dumb = DrmModeCreateDumb {
                width: 256,
                height: 256,
                bpp: 32,
                ..Default::default()
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_CREATE_DUMB, &mut dumb);
            check(
                b"vgpu_create_dumb",
                r == 0 && dumb.handle != 0 && dumb.pitch == 1024 && dumb.size >= 256 * 1024,
                if r != 0 { r } else { dumb.size as i64 },
            )?;

            let mut map = DrmModeMapDumb {
                handle: dumb.handle,
                pad: 0,
                offset: 0,
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_MAP_DUMB, &mut map);
            check(b"vgpu_map_dumb", r == 0 && map.offset != 0, r)?;

            // Negative mmap checks: MAP_PRIVATE, oversize (page-aligned & +1), bad offsets.
            let priv_r = vm.mmap(
                0,
                dumb.size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE,
                drm_fd as i32,
                map.offset,
            );
            check(b"vgpu_mmap_private_einval", priv_r == EINVAL, priv_r)?;
            let over_r = vm.mmap(
                0,
                dumb.size + 4096,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                map.offset,
            );
            check(b"vgpu_mmap_oversize_einval", over_r == EINVAL, over_r)?;
            let over1_r = vm.mmap(
                0,
                dumb.size + 1,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                map.offset,
            );
            check(b"vgpu_mmap_oversize1_einval", over1_r == EINVAL, over1_r)?;
            let bad_off0 = vm.mmap(
                0,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                0,
            );
            check(b"vgpu_mmap_off0_einval", bad_off0 == EINVAL, bad_off0)?;
            let bad_off_mid = vm.mmap(
                0,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                map.offset + 4096,
            );
            check(b"vgpu_mmap_mid_einval", bad_off_mid == EINVAL, bad_off_mid)?;
            // Valid sub-buffer partial mmap (single page at exact map.offset).
            let part_addr = vm.mmap(
                0,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                map.offset,
            );
            check(b"vgpu_mmap_partial", part_addr > 0, part_addr)?;
            let _ = vm.munmap(part_addr as u64, 4096);

            let addr = vm.mmap(
                0,
                dumb.size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                map.offset,
            );
            check(b"vgpu_mmap", addr > 0, addr)?;
            let map_res: R = (|| {
                // SAFETY: `addr..addr + dumb.size` is a valid RW mapping of the dumb buffer.
                unsafe {
                    let p0 = addr as *mut u32;
                    let p_last = (addr as usize + dumb.size as usize - 4) as *mut u32;
                    core::ptr::write_volatile(p0, 0x00FF_55AA);
                    core::ptr::write_volatile(p_last, 0x0033_CC77);
                    let v0 = core::ptr::read_volatile(p0);
                    let v1 = core::ptr::read_volatile(p_last);
                    check(
                        b"vgpu_mmap_rw",
                        v0 == 0x00FF_55AA && v1 == 0x0033_CC77,
                        i64::from(v0),
                    )?;
                }

                // 6. Negative ADDFB checks + valid ADDFB -> SETCRTC -> DIRTYFB -> RMFB
                let mut bad_fb = DrmModeFbCmd {
                    width: 512,
                    height: 256,
                    pitch: dumb.pitch,
                    bpp: 32,
                    depth: 24,
                    handle: dumb.handle,
                    fb_id: 0,
                };
                let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_ADDFB, &mut bad_fb);
                check(b"vgpu_addfb_bad_width", r == EINVAL, r)?;
                bad_fb.width = 256;
                bad_fb.pitch = dumb.pitch + 64;
                let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_ADDFB, &mut bad_fb);
                check(b"vgpu_addfb_bad_pitch", r == EINVAL, r)?;

                let mut fb = DrmModeFbCmd {
                    width: 256,
                    height: 256,
                    pitch: dumb.pitch,
                    bpp: 32,
                    depth: 24,
                    handle: dumb.handle,
                    fb_id: 0,
                };
                let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_ADDFB, &mut fb);
                check(b"vgpu_addfb", r == 0 && fb.fb_id != 0, r)?;

                let mut set_c = DrmModeCrtc {
                    set_connectors_ptr: (&raw const conn_ids[0]) as u64,
                    count_connectors: 1,
                    crtc_id: crtc_ids[0],
                    fb_id: fb.fb_id,
                    x: 0,
                    y: 0,
                    gamma_size: 0,
                    mode_valid: 1,
                    mode: modes[0],
                };
                // SAFETY: the one connector counted is there
                let r =
                    unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_SETCRTC, &mut set_c) };
                check(b"vgpu_setcrtc", r == 0, r)?;

                // Multi-fd isolation + lastclose check:
                // 1. A second fd cannot map, destroy, addfb, dirtyfb, rmfb, or mmap fd1's objects.
                // 2. Objects created on fd2 are freed immediately when fd2 closes.
                // 3. Closing fd2 must not reset fd1's active CRTC.
                let drm_fd2 = sys_open(c"/dev/dri/card0", O_RDWR, 0);
                check(b"vgpu_open_card0_dup", drm_fd2 >= 0, drm_fd2)?;
                let mut steal_map = DrmModeMapDumb {
                    handle: dumb.handle,
                    pad: 0,
                    offset: 0,
                };
                let r = sys_ioctl(drm_fd2 as i32, DRM_IOCTL_MODE_MAP_DUMB, &mut steal_map);
                check(b"vgpu_iso_map_dumb", r == ENOENT, r)?;
                let steal_mmap = vm.mmap(
                    0,
                    dumb.size,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    drm_fd2 as i32,
                    map.offset,
                );
                check(b"vgpu_iso_mmap", steal_mmap == EINVAL, steal_mmap)?;
                let mut steal_rm = fb.fb_id;
                let r = sys_ioctl(drm_fd2 as i32, DRM_IOCTL_MODE_RMFB, &mut steal_rm);
                check(b"vgpu_iso_rmfb", r == ENOENT, r)?;
                let mut steal_destroy = DrmModeDestroyDumb {
                    handle: dumb.handle,
                };
                let r = sys_ioctl(
                    drm_fd2 as i32,
                    DRM_IOCTL_MODE_DESTROY_DUMB,
                    &mut steal_destroy,
                );
                check(b"vgpu_iso_destroy_dumb", r == ENOENT, r)?;
                // Create a buffer on fd2 and close fd2 without destroying it (released on close).
                let mut fd2_dumb = DrmModeCreateDumb {
                    width: 64,
                    height: 64,
                    bpp: 32,
                    ..Default::default()
                };
                let r = sys_ioctl(drm_fd2 as i32, DRM_IOCTL_MODE_CREATE_DUMB, &mut fd2_dumb);
                check(b"vgpu_fd2_create_dumb", r == 0 && fd2_dumb.handle != 0, r)?;
                let _ = sys_close(drm_fd2 as u64);

                let mut crtc_chk = DrmModeCrtc {
                    crtc_id: crtc_ids[0],
                    ..Default::default()
                };
                let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_GETCRTC, &mut crtc_chk);
                check(
                    b"vgpu_multifd_no_premature_lastclose",
                    r == 0 && crtc_chk.fb_id == fb.fb_id && crtc_chk.mode_valid != 0,
                    if r != 0 { r } else { i64::from(crtc_chk.fb_id) },
                )?;

                // KD_GRAPHICS -> KD_TEXT on foreground VT must restore fbcon scanout
                // even while drm_fd remains open.
                let tty_fd = sys_open(c"/dev/tty0", O_RDWR | O_NOCTTY, 0);
                check(b"vgpu_open_tty0_kd", tty_fd >= 0, tty_fd)?;
                let r1 = sys_ioctl(tty_fd as i32, KDSETMODE, 1); // KD_GRAPHICS
                let r2 = sys_ioctl(tty_fd as i32, KDSETMODE, 0); // KD_TEXT
                let _ = sys_close(tty_fd as u64);
                check(b"vgpu_kdsetmode_cycle", r1 == 0 && r2 == 0, r1 | r2)?;
                let mut restored = false;
                for _ in 0..50 {
                    let mut c = DrmModeCrtc {
                        crtc_id: crtc_ids[0],
                        ..Default::default()
                    };
                    if sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_GETCRTC, &mut c) == 0 && c.fb_id == 0
                    {
                        restored = true;
                        break;
                    }
                    let ts = Timespec {
                        tv_sec: 0,
                        tv_nsec: 10_000_000,
                    };
                    let _ = sys_nanosleep(&ts, None);
                }
                check(b"vgpu_kd_text_restores_scanout", restored, 0)?;

                // Re-bind client FB for subsequent DIRTYFB + RMFB checks.
                // SAFETY: the one connector counted is there
                let r =
                    unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_SETCRTC, &mut set_c) };
                check(b"vgpu_setcrtc_rebind", r == 0, r)?;

                let clip = DrmClipRect {
                    x1: 0,
                    y1: 0,
                    x2: 64,
                    y2: 64,
                };
                // Negative DIRTYFB checks matching Linux drm_mode_dirtyfb_ioctl:
                // bad fb_id -> ENOENT, num_clips==0 && clips_ptr!=0 -> EINVAL,
                // ANNOTATE_COPY with odd num_clips -> EINVAL.
                let mut dirty_bad_fb = DrmModeFbDirtyCmd {
                    fb_id: 0xDEAD,
                    flags: 0,
                    color: 0,
                    num_clips: 0,
                    clips_ptr: 0,
                };
                // SAFETY: `clips_ptr` is 0 or a live array of at least `num_clips`
                let r = unsafe {
                    sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_DIRTYFB, &mut dirty_bad_fb)
                };
                check(b"vgpu_dirtyfb_bad_fb", r == ENOENT, r)?;

                let mut dirty_bad_ptr = DrmModeFbDirtyCmd {
                    fb_id: fb.fb_id,
                    flags: 0,
                    color: 0,
                    num_clips: 0,
                    clips_ptr: (&raw const clip) as u64,
                };
                // SAFETY: `clips_ptr` is 0 or a live array of at least `num_clips`
                let r = unsafe {
                    sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_DIRTYFB, &mut dirty_bad_ptr)
                };
                check(b"vgpu_dirtyfb_zero_clips_nonnull", r == EINVAL, r)?;

                let mut dirty_odd_copy = DrmModeFbDirtyCmd {
                    fb_id: fb.fb_id,
                    flags: 1, // DRM_MODE_FB_DIRTY_ANNOTATE_COPY
                    color: 0,
                    num_clips: 1,
                    clips_ptr: (&raw const clip) as u64,
                };
                // SAFETY: `clips_ptr` is 0 or a live array of at least `num_clips`
                let r = unsafe {
                    sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_DIRTYFB, &mut dirty_odd_copy)
                };
                check(b"vgpu_dirtyfb_copy_odd", r == EINVAL, r)?;

                let mut dirty_clip = DrmModeFbDirtyCmd {
                    fb_id: fb.fb_id,
                    flags: 0,
                    color: 0,
                    num_clips: 1,
                    clips_ptr: (&raw const clip) as u64,
                };
                // SAFETY: `clips_ptr` is 0 or a live array of at least `num_clips`
                let r = unsafe {
                    sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_DIRTYFB, &mut dirty_clip)
                };
                check(b"vgpu_dirtyfb_clip", r == 0, r)?;

                let mut dirty_full = DrmModeFbDirtyCmd {
                    fb_id: fb.fb_id,
                    flags: 0,
                    color: 0,
                    num_clips: 0,
                    clips_ptr: 0,
                };
                // SAFETY: `clips_ptr` is 0 or a live array of at least `num_clips`
                let r = unsafe {
                    sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_DIRTYFB, &mut dirty_full)
                };
                check(b"vgpu_dirtyfb_full", r == 0, r)?;

                let mut rm_id = fb.fb_id;
                let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_RMFB, &mut rm_id);
                check(b"vgpu_rmfb", r == 0, r)?;

                // GETCRTC after RMFB must clear fb_id and mode_valid.
                let mut crtc_after = DrmModeCrtc {
                    crtc_id: crtc_ids[0],
                    ..Default::default()
                };
                let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_GETCRTC, &mut crtc_after);
                check(
                    b"vgpu_getcrtc_after_rmfb",
                    r == 0 && crtc_after.fb_id == 0 && crtc_after.mode_valid == 0,
                    if r != 0 {
                        r
                    } else {
                        i64::from(crtc_after.mode_valid)
                    },
                )?;
                Ok(())
            })();
            let _ = vm.munmap(addr as u64, dumb.size);
            let mut destroy = DrmModeDestroyDumb {
                handle: dumb.handle,
            };
            let _ = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy);
            map_res?;

            // Post-DESTROY_DUMB mmap at stale offset must return -EINVAL.
            let stale_r = vm.mmap(
                0,
                dumb.size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                drm_fd as i32,
                map.offset,
            );
            check(b"vgpu_mmap_destroyed_einval", stale_r == EINVAL, stale_r)?;

            // 7. Verify fbcon took over /dev/tty0 (`KDFONTOP SET_DEFAULT` returns 0 on fbcon)
            let fd0 = sys_open(c"/dev/tty0", O_RDWR | O_NOCTTY, 0);
            check(b"vgpu_open_tty0", fd0 >= 0, fd0)?;
            let mut dop = ConsoleFontOp {
                op: KD_FONT_OP_SET_DEFAULT,
                flags: 0,
                width: 0,
                height: 0,
                charcount: 0,
                data: 0,
            };
            // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
            // glyphs
            let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut dop) };
            let _ = sys_close(fd0 as u64);
            check(
                b"vgpu_fbcon_active",
                r == 0 && dop.width == 8 && dop.height == 16,
                r,
            )?;

            Ok(())
        })();

        let _ = sys_close(drm_fd as u64);
        inner
    })();

    // 8. Unload `virtio_gpu` and verify `/dev/dri/card0` is removed & fallback Consw restored.
    let rm_rc = sys_delete_module(c"virtio_gpu", 0);
    res?;
    check(b"vgpu_rmmod", rm_rc == 0, rm_rc)?;

    let mut st = Stat::default();
    let st_rc = sys_stat(c"/dev/dri/card0", &mut st);
    check(b"vgpu_card0_gone", st_rc == ENOENT, st_rc)?;

    let fd0 = sys_open(c"/dev/tty0", O_RDWR | O_NOCTTY, 0);
    check(b"vgpu_tty0_after", fd0 >= 0, fd0)?;
    let mut dop = ConsoleFontOp {
        op: KD_FONT_OP_SET_DEFAULT,
        flags: 0,
        width: 0,
        height: 0,
        charcount: 0,
        data: 0,
    };
    // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
    // glyphs
    let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut dop) };
    let _ = sys_close(fd0 as u64);
    check(b"vgpu_fallback_restored", r == ENOSYS, r)?;
    Ok(())
}

/// Loadable `simpledrm.ko` lifecycle test:
/// - Without a firmware framebuffer (headless `make check`/`check-arm`),
///   `modprobe simpledrm` fails cleanly with `-ENODEV` and leaves no card.
/// - With a firmware framebuffer (`simple-framebuffer` platform device, e.g.
///   `qemu-gfx` / UEFI GOP), verifies DRM/KMS ioctls (`VERSION == "simpledrm"`,
///   `CREATE_DUMB` + `VM_MIXEDMAP` `mmap` + `ADDFB` + `SETCRTC` + `DIRTYFB`),
///   `fbcon` preservation, `rmmod`, and modalias reload.
fn test_simpledrm() -> R {
    let mut vm = Space::new();
    if host_mode() {
        return Ok(());
    }

    let mut st = Stat::default();
    let has_fb = sys_stat(
        c"/sys/bus/platform/devices/simple-framebuffer/modalias",
        &mut st,
    ) == 0;
    if !has_fb {
        let loaded = run_modprobe(c"simpledrm");
        check(b"simpledrm_no_fb_enodev", !loaded, 0)?;
        let st_rc = sys_stat(c"/dev/dri/card0", &mut st);
        check(b"simpledrm_no_card0", st_rc == ENOENT, st_rc)?;
        return Ok(());
    }

    if sys_stat(c"/dev/dri/card0", &mut st) != 0 {
        let loaded = run_modprobe(c"platform:simple-framebuffer");
        check(b"simpledrm_modprobe", loaded, 0)?;
    }

    let drm_fd = sys_open(c"/dev/dri/card0", O_RDWR, 0);
    check(b"simpledrm_open_card0", drm_fd >= 0, drm_fd)?;

    let res: R = (|| {
        let mut name_buf = [0u8; 32];
        let mut ver = DrmVersion {
            name_len: name_buf.len() as u64,
            name: name_buf.as_mut_ptr() as u64,
            ..Default::default()
        };
        // SAFETY: `name` is `name_len` bytes long; the other lengths are 0
        let r = unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_VERSION, &mut ver) };
        check(
            b"simpledrm_version",
            r == 0 && ver.name_len == 9 && &name_buf[..9] == b"simpledrm",
            if r != 0 { r } else { ver.name_len as i64 },
        )?;

        let mut cap = DrmGetCap {
            capability: DRM_CAP_DUMB_BUFFER,
            value: 0,
        };
        let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_GET_CAP, &mut cap);
        check(
            b"simpledrm_cap_dumb",
            r == 0 && cap.value == 1,
            cap.value as i64,
        )?;

        let mut conn_ids = [0u32; 4];
        let mut enc_ids = [0u32; 4];
        let mut crtc_ids = [0u32; 4];
        let mut mres = DrmModeCardRes {
            connector_id_ptr: conn_ids.as_mut_ptr() as u64,
            encoder_id_ptr: enc_ids.as_mut_ptr() as u64,
            crtc_id_ptr: crtc_ids.as_mut_ptr() as u64,
            count_connectors: 4,
            count_encoders: 4,
            count_crtcs: 4,
            ..Default::default()
        };
        // SAFETY: each array holds the count given for it, none is given for frame
        // buffers
        let r = unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_GETRESOURCES, &mut mres) };
        check(
            b"simpledrm_getres",
            r == 0
                && mres.count_connectors == 1
                && mres.count_crtcs == 1
                && mres.count_encoders == 1,
            r,
        )?;

        let mut dumb = DrmModeCreateDumb::default();
        let mut chosen_bpp = 0u32;
        for bpp in [32u32, 24, 16] {
            let mut try_dumb = DrmModeCreateDumb {
                width: 256,
                height: 256,
                bpp,
                ..Default::default()
            };
            if sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_CREATE_DUMB, &mut try_dumb) == 0 {
                dumb = try_dumb;
                chosen_bpp = bpp;
                break;
            }
        }
        let expected_pitch = (256 * (chosen_bpp / 8) + 3) & !3;
        check(
            b"simpledrm_create_dumb",
            chosen_bpp != 0
                && dumb.handle != 0
                && dumb.pitch == expected_pitch
                && dumb.size >= u64::from(expected_pitch) * 256,
            i64::from(chosen_bpp),
        )?;

        let mut map = DrmModeMapDumb {
            handle: dumb.handle,
            pad: 0,
            offset: 0,
        };
        let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_MAP_DUMB, &mut map);
        check(b"simpledrm_map_dumb", r == 0 && map.offset != 0, r)?;

        let addr = vm.mmap(
            0,
            dumb.size,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            drm_fd as i32,
            map.offset,
        );
        check(b"simpledrm_mmap", addr > 0, addr)?;
        let map_res: R = (|| {
            let ptr = addr as *mut u32;
            unsafe {
                core::ptr::write_volatile(ptr, 0x0011_88FF);
                core::ptr::write_volatile(ptr.add(63), 0x00FF_4422);
            }

            let mut fb = DrmModeFbCmd {
                fb_id: 0,
                width: 256,
                height: 256,
                pitch: dumb.pitch,
                bpp: chosen_bpp,
                depth: if chosen_bpp == 16 { 16 } else { 24 },
                handle: dumb.handle,
            };
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_ADDFB, &mut fb);
            check(b"simpledrm_addfb", r == 0 && fb.fb_id != 0, r)?;

            let mut crtc = DrmModeCrtc {
                set_connectors_ptr: conn_ids.as_ptr() as u64,
                count_connectors: 1,
                crtc_id: crtc_ids[0],
                fb_id: fb.fb_id,
                ..Default::default()
            };
            // SAFETY: the one connector counted is there
            let r = unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_SETCRTC, &mut crtc) };
            check(b"simpledrm_setcrtc", r == 0, r)?;

            let clip = DrmClipRect {
                x1: 0,
                y1: 0,
                x2: 256,
                y2: 16,
            };
            let mut dirty = DrmModeFbDirtyCmd {
                fb_id: fb.fb_id,
                flags: 0,
                color: 0,
                num_clips: 1,
                clips_ptr: (&raw const clip) as u64,
            };
            // SAFETY: `clips_ptr` is 0 or a live array of at least `num_clips`
            let r = unsafe { sys_ioctl_deep(drm_fd as i32, DRM_IOCTL_MODE_DIRTYFB, &mut dirty) };
            check(b"simpledrm_dirtyfb", r == 0, r)?;

            let mut rm_id = fb.fb_id;
            let r = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_RMFB, &mut rm_id);
            check(b"simpledrm_rmfb", r == 0, r)?;
            Ok(())
        })();

        let _ = vm.munmap(addr as u64, dumb.size);
        let mut destroy = DrmModeDestroyDumb {
            handle: dumb.handle,
        };
        let d_rc = sys_ioctl(drm_fd as i32, DRM_IOCTL_MODE_DESTROY_DUMB, &mut destroy);
        map_res?;
        check(b"simpledrm_destroy_dumb", d_rc == 0, d_rc)?;
        Ok(())
    })();

    let _ = sys_close(drm_fd as u64);
    res?;

    let rm_rc = sys_delete_module(c"simpledrm", 0);
    check(b"simpledrm_rmmod", rm_rc == 0, rm_rc)?;
    let st_rc = sys_stat(c"/dev/dri/card0", &mut st);
    check(b"simpledrm_card0_gone", st_rc == ENOENT, st_rc)?;

    // Boot fbcon remains active after unloading simpledrm.
    let fd0 = sys_open(c"/dev/tty0", O_RDWR | O_NOCTTY, 0);
    check(b"simpledrm_tty0_after", fd0 >= 0, fd0)?;
    let mut dop = ConsoleFontOp {
        op: KD_FONT_OP_SET_DEFAULT,
        flags: 0,
        width: 0,
        height: 0,
        charcount: 0,
        data: 0,
    };
    // SAFETY: `data` is 0, or a live buffer of 32 bytes for each of `charcount`
    // glyphs
    let r = unsafe { sys_ioctl_deep(fd0 as i32, KDFONTOP, &mut dop) };
    let _ = sys_close(fd0 as u64);
    check(b"simpledrm_fbcon_stays", r == 0, r)?;

    let reloaded = run_modprobe(c"platform:simple-framebuffer");
    check(b"simpledrm_reload", reloaded, 0)?;
    let st_rc = sys_stat(c"/dev/dri/card0", &mut st);
    check(b"simpledrm_card0_back", st_rc == 0, st_rc)?;
    // Leave `/dev/dri/card0` clear so `test_virtio_gpu()` can bind card0 cleanly
    // when both firmware FB and virtio-gpu are present on the same boot.
    let _ = sys_delete_module(c"simpledrm", 0);
    Ok(())
}

pub fn run_tests() {
    report_r(b"VT_NODES", test_vt_nodes());
    report_r(b"VT_IOCTLS", test_vt_ioctls_p1());
    report_r(b"VT_ESC", test_vt_esc());
    report_r(b"VT_SWITCH", test_vt_switch());
    report_r(b"VT_P8", test_vt_p8());
    report_r(b"SIMPLEDRM", test_simpledrm());
    report_r(b"VIRTIO_GPU", test_virtio_gpu());
}
