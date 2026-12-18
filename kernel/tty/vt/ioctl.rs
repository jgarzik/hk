//! VT and keyboard ioctls (Linux `drivers/tty/vt/vt_ioctl.c`, `vt.c` `tioclinux`).
//!
//! Implements discovery/state ioctls, VT switching, mode, resize, disallocate,
//! lockswitch, event waiting, `TIOCLINUX` subcodes, and full `KD*` keyboard,
//! keymap, function string, diacritic, LED, and repeat-rate ioctls.

use core::sync::atomic::Ordering;

use crate::fs::File;
use crate::task::{CAP_SYS_ADMIN, CAP_SYS_TTY_CONFIG, capable};
use crate::tty::Tty;
use crate::uaccess::{get_user, put_user};
use crate::util::error::KernelError;

use super::font::{
    con_clear_unimap, con_font_op, con_get_cmap, con_get_scrnmap, con_get_unimap,
    con_get_uniscrnmap, con_set_cmap, con_set_scrnmap, con_set_unimap, con_set_uniscrnmap,
};
use super::keyboard::{
    kd_mksound, shift_state, vt_do_diacrit, vt_do_kbkeycode_ioctl, vt_do_kdgetled,
    vt_do_kdgkb_ioctl, vt_do_kdgkbled, vt_do_kdgkbmeta, vt_do_kdgkbmode, vt_do_kdkbdrep,
    vt_do_kdsetled, vt_do_kdsigaccept, vt_do_kdsk_ioctl, vt_do_kdskbled, vt_do_kdskbmeta,
    vt_do_kdskbmode,
};
use super::switch::{
    VtEvent, do_blank_screen_locked, do_unblank_screen_locked, is_blanked, set_console,
    set_vesa_blank_mode, vt_disallocate, vt_event_wait, vt_kdsetmode_locked, vt_reldisp_locked,
    vt_resize_all, vt_waitactive,
};
use super::vc::{VT_AUTO, VT_PROCESS, VtMode};
use super::{CONSOLE_SEM, FG_CONSOLE, MAX_NR_CONSOLES, VC_TABLE, vc_allocate_locked, vt_in_use};

// =============================================================================
// Linux uapi ioctl numbers (include/uapi/linux/kd.h, vt.h, ioctls.h, tiocl.h)
// =============================================================================

/// Start sound generation (`0` = off, else `PIT_TICK_RATE / arg` Hz).
pub const KIOCSOUND: u32 = 0x4B2F;
/// Generate timed tone (`(ms << 16) | divisor`, `PIT_TICK_RATE / divisor` Hz).
pub const KDMKTONE: u32 = 0x4B30;
/// Get current LED lights (`LED_SCR` | `LED_NUM` | `LED_CAP`).
pub const KDGETLED: u32 = 0x4B31;
/// Set current LED lights (`<= 7` enters `LED_SHOW_IOCTL`; `> 7` reverts to flags).
pub const KDSETLED: u32 = 0x4B32;
/// Get keyboard type (returns `KB_101`).
pub const KDGKBTYPE: u32 = 0x4B33;
/// Set display mode (`KD_TEXT` / `KD_GRAPHICS`).
pub const KDSETMODE: u32 = 0x4B3A;
/// Get display mode (`KD_TEXT` / `KD_GRAPHICS`).
pub const KDGETMODE: u32 = 0x4B3B;
/// Get keyboard mode (`K_RAW` / `K_XLATE` / `K_MEDIUMRAW` / `K_UNICODE` / `K_OFF`).
pub const KDGKBMODE: u32 = 0x4B44;
/// Get 8-bit screen map (`E_TABSZ = 256` bytes).
pub const GIO_SCRNMAP: u32 = 0x4B40;
/// Set 8-bit screen map (`E_TABSZ = 256` bytes).
pub const PIO_SCRNMAP: u32 = 0x4B41;
/// Set keyboard mode.
pub const KDSKBMODE: u32 = 0x4B45;
/// Get one keymap entry (`struct kbentry`).
pub const KDGKBENT: u32 = 0x4B46;
/// Set one keymap entry (`struct kbentry`).
pub const KDSKBENT: u32 = 0x4B47;
/// Get one function-key string (`struct kbsentry`).
pub const KDGKBSENT: u32 = 0x4B48;
/// Set one function-key string (`struct kbsentry`).
pub const KDSKBSENT: u32 = 0x4B49;
/// Get 8-bit accent/diacritic table (`struct kbdiacrs`).
pub const KDGKBDIACR: u32 = 0x4B4A;
/// Set 8-bit accent/diacritic table (`struct kbdiacrs`).
pub const KDSKBDIACR: u32 = 0x4B4B;
/// Read scancode->keycode mapping (`struct kbkeycode`).
pub const KDGETKEYCODE: u32 = 0x4B4C;
/// Write scancode->keycode mapping (`struct kbkeycode`).
pub const KDSETKEYCODE: u32 = 0x4B4D;
/// Register signal for `K_SPAWNCONSOLE`.
pub const KDSIGACCEPT: u32 = 0x4B4E;
/// Get/set keyboard autorepeat delay and period (`struct kbd_repeat`).
pub const KDKBDREP: u32 = 0x4B52;
/// Get meta key mode (`K_METABIT` / `K_ESCPREFIX`).
pub const KDGKBMETA: u32 = 0x4B62;
/// Set meta key mode (`K_METABIT` / `K_ESCPREFIX`).
pub const KDSKBMETA: u32 = 0x4B63;
/// Get keyboard LED flags (`K_SCROLLLOCK`/`K_NUMLOCK`/`K_CAPSLOCK` + defaults).
pub const KDGKBLED: u32 = 0x4B64;
/// Set keyboard LED flags.
pub const KDSKBLED: u32 = 0x4B65;
/// Get Unicode-to-font mapping table (`struct unimapdesc`).
pub const GIO_UNIMAP: u32 = 0x4B66;
/// Put Unicode-to-font mapping table (`struct unimapdesc`).
pub const PIO_UNIMAP: u32 = 0x4B67;
/// Clear Unicode-to-font mapping table.
pub const PIO_UNIMAPCLR: u32 = 0x4B68;
/// Get 16-bit Unicode screen map (`256 * u16`).
pub const GIO_UNISCRNMAP: u32 = 0x4B69;
/// Set 16-bit Unicode screen map (`256 * u16`).
pub const PIO_UNISCRNMAP: u32 = 0x4B6A;
/// Get 16-color VGA palette colormap (`48` bytes).
pub const GIO_CMAP: u32 = 0x4B70;
/// Set 16-color VGA palette colormap (`48` bytes).
pub const PIO_CMAP: u32 = 0x4B71;
/// Console font operations (`struct console_font_op`).
pub const KDFONTOP: u32 = 0x4B72;
/// Standard PC PIT oscillator rate (Hz, Linux `PIT_TICK_RATE`).
const PIT_TICK_RATE: u64 = 1_193_182;
/// Get Unicode accent/diacritic table (`struct kbdiacrsuc`).
pub const KDGKBDIACRUC: u32 = 0x4BFA;
/// Set Unicode accent/diacritic table (`struct kbdiacrsuc`).
pub const KDSKBDIACRUC: u32 = 0x4BFB;

/// Linux console sub-ioctl (`TIOCLINUX`).
pub const TIOCLINUX: u32 = 0x541C;

/// `TIOCLINUX` subcodes (`include/uapi/linux/tiocl.h`).
const TIOCL_UNBLANKSCREEN: u8 = 4;
const TIOCL_GETSHIFTSTATE: u8 = 6;
const TIOCL_GETMOUSEREPORTING: u8 = 7;
const TIOCL_SETVESABLANK: u8 = 10;
const TIOCL_SETKMSGREDIRECT: u8 = 11;
const TIOCL_GETFGCONSOLE: u8 = 12;
const TIOCL_SCROLLCONSOLE: u8 = 13;
const TIOCL_BLANKSCREEN: u8 = 14;
const TIOCL_BLANKEDSCREEN: u8 = 15;
const TIOCL_GETKMSGREDIRECT: u8 = 17;

/// Query first available (not-in-use) VT number (`1..=63`, or `-1`).
pub const VT_OPENQRY: u32 = 0x5600;
/// Get VT switching mode (`struct vt_mode`).
pub const VT_GETMODE: u32 = 0x5601;
/// Set VT switching mode (`struct vt_mode`).
pub const VT_SETMODE: u32 = 0x5602;
/// Get active VT and bitmask of in-use VTs (`struct vt_stat`).
pub const VT_GETSTATE: u32 = 0x5603;
/// Release/acknowledge display during `VT_PROCESS` switch.
pub const VT_RELDISP: u32 = 0x5605;
/// Request switch to 1-based VT `arg`.
pub const VT_ACTIVATE: u32 = 0x5606;
/// Sleep interruptibly until 1-based VT `arg` is foreground.
pub const VT_WAITACTIVE: u32 = 0x5607;
/// Disallocate unused VT `arg` (`0` = all unused VTs > 1).
pub const VT_DISALLOCATE: u32 = 0x5608;
/// Resize all allocated VCs (`struct vt_sizes`).
pub const VT_RESIZE: u32 = 0x5609;
/// Extended resize of all allocated VCs (`struct vt_consize`).
pub const VT_RESIZEX: u32 = 0x560A;
/// Disallow VT switching (`CAP_SYS_TTY_CONFIG`).
pub const VT_LOCKSWITCH: u32 = 0x560B;
/// Allow VT switching (`CAP_SYS_TTY_CONFIG`).
pub const VT_UNLOCKSWITCH: u32 = 0x560C;
/// Return high font mask (`0` for 256-glyph fonts).
pub const VT_GETHIFONTMASK: u32 = 0x560D;
/// Wait for a VT event (`struct vt_event`).
pub const VT_WAITEVENT: u32 = 0x560E;
/// Atomically set mode and activate a VT (`struct vt_setactivate`).
pub const VT_SETACTIVATE: u32 = 0x560F;
/// Get console size and cursor position (`_IOR('V', 0x10, struct vt_consizecsrpos)`).
pub const VT_GETCONSIZECSRPOS: u32 = 0x8008_5610;

/// Linux `KB_101` (include/uapi/linux/kd.h).
pub const KB_101: u8 = 0x02;

/// Linux `struct vt_sizes` (include/uapi/linux/vt.h).
#[repr(C)]
#[derive(Clone, Copy)]
struct VtSizes {
    v_rows: u16,
    v_cols: u16,
    v_scrollsize: u16,
}

/// Linux `struct vt_consize` (include/uapi/linux/vt.h).
#[repr(C)]
#[derive(Clone, Copy)]
struct VtConsize {
    v_rows: u16,
    v_cols: u16,
    v_vlin: u16,
    v_clin: u16,
    v_vcol: u16,
    v_ccol: u16,
}

/// Linux `struct vt_setactivate` (include/uapi/linux/vt.h).
#[repr(C)]
#[derive(Clone, Copy)]
struct VtSetActivate {
    console: u32,
    mode: VtMode,
}

/// Linux `struct vt_consizecsrpos` (include/uapi/linux/vt.h).
#[repr(C)]
#[derive(Clone, Copy)]
struct VtConSizeCsrPos {
    con_rows: u16,
    con_cols: u16,
    csr_row: u16,
    csr_col: u16,
}

crate::pod!(
    VtSizes { v_rows, v_cols, v_scrollsize };
    VtConsize { v_rows, v_cols, v_vlin, v_clin, v_vcol, v_ccol };
    VtSetActivate { console, mode };
    VtConSizeCsrPos { con_rows, con_cols, csr_row, csr_col };
);

/// True if `tty` is the calling process's controlling terminal.
fn is_caller_ctty(tty: &Tty) -> bool {
    crate::tty::jobctrl::current_tty().is_some_and(|t| core::ptr::eq(t.as_ptr(), tty))
}

/// Current task's `Arc<Pid>` for `VT_PROCESS` signal ownership (Linux `get_pid(task_pid(current))`).
fn current_task_pid() -> Option<alloc::sync::Arc<crate::task::pid::Pid>> {
    let me = crate::task::percpu::current();
    crate::task::tasklist::TASKLIST
        .read()
        .view(&me)?
        .thread_pid()
}

/// Handle `TIOCLINUX` subcommands (Linux `drivers/tty/vt/vt.c` `tioclinux`).
fn tioclinux(tty: &Tty, arg: u64) -> Result<i64, KernelError> {
    if !is_caller_ctty(tty) && !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let subcode: u8 = get_user(arg)?;
    match subcode {
        TIOCL_UNBLANKSCREEN => {
            let g = CONSOLE_SEM.lock();
            do_unblank_screen_locked(&g);
            Ok(0)
        }
        TIOCL_GETSHIFTSTATE => {
            put_user(arg, shift_state())?;
            Ok(0)
        }
        TIOCL_GETMOUSEREPORTING => {
            put_user(arg, 0u8)?;
            Ok(0)
        }
        TIOCL_SETVESABLANK => {
            let mode: u8 = get_user(arg.wrapping_add(1))?;
            set_vesa_blank_mode(mode)?;
            Ok(0)
        }
        TIOCL_SETKMSGREDIRECT => {
            if !capable(CAP_SYS_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            let target: u8 = get_user(arg.wrapping_add(1))?;
            let mut g = CONSOLE_SEM.lock();
            g.kmsg_redirect = if usize::from(target) <= MAX_NR_CONSOLES {
                usize::from(target)
            } else {
                0
            };
            Ok(0)
        }
        TIOCL_GETKMSGREDIRECT => {
            let target = CONSOLE_SEM.lock().kmsg_redirect as u8;
            put_user(arg, target)?;
            Ok(0)
        }
        TIOCL_GETFGCONSOLE => Ok(FG_CONSOLE.load(Ordering::Acquire) as i64),
        TIOCL_SCROLLCONSOLE => {
            let lines: i32 = get_user(arg.wrapping_add(4))?;
            let g = CONSOLE_SEM.lock();
            let fg = FG_CONSOLE.load(Ordering::Acquire);
            let vc = VC_TABLE.lock()[fg].clone();
            if let Some(vc) = vc {
                // SAFETY: `CONSOLE_SEM` is held.
                let sw = unsafe { vc.ctl() }.sw;
                let st = vc.draw.lock();
                sw.con_scrolldelta(&st, lines);
            }
            drop(g);
            Ok(0)
        }
        TIOCL_BLANKSCREEN => {
            let g = CONSOLE_SEM.lock();
            do_blank_screen_locked(&g, false);
            Ok(0)
        }
        TIOCL_BLANKEDSCREEN => Ok(i64::from(is_blanked())),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Dispatch a VT/KD ioctl on virtual console `vc_idx` (`0..63`).
pub fn vt_ioctl(
    vc_idx: usize,
    tty: &Tty,
    _file: &File,
    cmd: u32,
    arg: u64,
) -> Result<i64, KernelError> {
    let perm = is_caller_ctty(tty) || capable(CAP_SYS_TTY_CONFIG);

    match cmd {
        KDGKBTYPE => {
            put_user(arg, KB_101)?;
            Ok(0)
        }
        KIOCSOUND => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let hz = PIT_TICK_RATE
                .checked_div(arg)
                .map_or(0, |v| v.min(u64::from(u32::MAX)) as u32);
            kd_mksound(hz, 0);
            Ok(0)
        }
        KDMKTONE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let ms = ((arg >> 16) & 0xffff) as u32;
            let count = if ms != 0 { arg & 0xffff } else { 0 };
            let hz = PIT_TICK_RATE
                .checked_div(count)
                .map_or(0, |v| v.min(u64::from(u32::MAX)) as u32);
            kd_mksound(hz, ms);
            Ok(0)
        }
        KDFONTOP => {
            con_font_op(vc_idx, arg, perm)?;
            Ok(0)
        }
        GIO_CMAP => {
            con_get_cmap(arg)?;
            Ok(0)
        }
        PIO_CMAP => {
            con_set_cmap(arg, perm)?;
            Ok(0)
        }
        GIO_SCRNMAP => {
            con_get_scrnmap(arg)?;
            Ok(0)
        }
        PIO_SCRNMAP => {
            con_set_scrnmap(arg, perm)?;
            Ok(0)
        }
        GIO_UNISCRNMAP => {
            con_get_uniscrnmap(arg)?;
            Ok(0)
        }
        PIO_UNISCRNMAP => {
            con_set_uniscrnmap(arg, perm)?;
            Ok(0)
        }
        GIO_UNIMAP => {
            con_get_unimap(vc_idx, arg, perm)?;
            Ok(0)
        }
        PIO_UNIMAP => {
            con_set_unimap(vc_idx, arg, perm)?;
            Ok(0)
        }
        PIO_UNIMAPCLR => {
            con_clear_unimap(vc_idx, arg, perm)?;
            Ok(0)
        }
        KDGETLED => {
            put_user(arg, vt_do_kdgetled())?;
            Ok(0)
        }
        KDSETLED => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            vt_do_kdsetled(vc_idx, arg);
            Ok(0)
        }
        KDGKBLED => {
            put_user(arg, vt_do_kdgkbled(vc_idx))?;
            Ok(0)
        }
        KDSKBLED => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            vt_do_kdskbled(vc_idx, arg)?;
            Ok(0)
        }
        KDGETMODE => {
            let mode = super::vc_kd_mode(vc_idx);
            put_user(arg, i32::from(mode))?;
            Ok(0)
        }
        KDSETMODE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let g = CONSOLE_SEM.lock();
            vt_kdsetmode_locked(vc_idx, arg, &g)?;
            Ok(0)
        }
        KDGKBMODE => {
            put_user(arg, vt_do_kdgkbmode(vc_idx))?;
            Ok(0)
        }
        KDSKBMODE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            vt_do_kdskbmode(vc_idx, arg)?;
            tty.flush_input();
            Ok(0)
        }
        KDGKBMETA => {
            put_user(arg, vt_do_kdgkbmeta(vc_idx))?;
            Ok(0)
        }
        KDSKBMETA => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            vt_do_kdskbmeta(vc_idx, arg)?;
            Ok(0)
        }
        KDGKBENT => {
            vt_do_kdsk_ioctl(vc_idx, false, arg, perm)?;
            Ok(0)
        }
        KDSKBENT => {
            vt_do_kdsk_ioctl(vc_idx, true, arg, perm)?;
            Ok(0)
        }
        KDGKBSENT => {
            vt_do_kdgkb_ioctl(false, arg, perm)?;
            Ok(0)
        }
        KDSKBSENT => {
            vt_do_kdgkb_ioctl(true, arg, perm)?;
            Ok(0)
        }
        KDGKBDIACR => {
            vt_do_diacrit(false, false, arg, perm)?;
            Ok(0)
        }
        KDSKBDIACR => {
            vt_do_diacrit(true, false, arg, perm)?;
            Ok(0)
        }
        KDGKBDIACRUC => {
            vt_do_diacrit(false, true, arg, perm)?;
            Ok(0)
        }
        KDSKBDIACRUC => {
            vt_do_diacrit(true, true, arg, perm)?;
            Ok(0)
        }
        KDGETKEYCODE => {
            vt_do_kbkeycode_ioctl(false, arg, perm)?;
            Ok(0)
        }
        KDSETKEYCODE => {
            vt_do_kbkeycode_ioctl(true, arg, perm)?;
            Ok(0)
        }
        KDKBDREP => {
            vt_do_kdkbdrep(arg)?;
            Ok(0)
        }
        KDSIGACCEPT => {
            vt_do_kdsigaccept(arg, perm, current_task_pid())?;
            Ok(0)
        }
        TIOCLINUX => tioclinux(tty, arg),
        VT_GETMODE => {
            let mode = {
                let _g = CONSOLE_SEM.lock();
                let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
                    return Err(KernelError::NoDeviceOrAddress);
                };
                // SAFETY: `CONSOLE_SEM` is held.
                unsafe { vc.ctl() }.vt_mode
            };
            put_user(arg, mode)?;
            Ok(0)
        }
        VT_SETMODE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let mut mode: VtMode = get_user(arg)?;
            if mode.mode != VT_AUTO && mode.mode != VT_PROCESS {
                return Err(KernelError::InvalidArgument);
            }
            mode.frsig = 0;
            let pid = current_task_pid();
            {
                let _g = CONSOLE_SEM.lock();
                let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
                    return Err(KernelError::NoDeviceOrAddress);
                };
                // SAFETY: `CONSOLE_SEM` is held.
                let ctl = unsafe { vc.ctl_mut() };
                ctl.vt_mode = mode;
                ctl.vt_pid = pid;
                ctl.vt_newvt = None;
            }
            Ok(0)
        }
        VT_GETSTATE => {
            // Linux struct vt_stat { u16 v_active; u16 v_signal; u16 v_state; }
            // Linux writes v_active (offset 0) and v_state (offset 4) without
            // overwriting v_signal (offset 2).
            let active = (FG_CONSOLE.load(Ordering::Acquire) + 1) as u16;
            put_user(arg, active)?;
            let mut state: u16 = 1; // /dev/tty0 is always open (bit 0)
            {
                let _g = CONSOLE_SEM.lock();
                let mut mask: u16 = 2;
                let mut i = 0usize;
                while i < MAX_NR_CONSOLES && mask != 0 {
                    if vt_in_use(i) {
                        state |= mask;
                    }
                    i += 1;
                    mask <<= 1;
                }
            }
            put_user(arg.wrapping_add(4), state)?;
            Ok(0)
        }
        VT_OPENQRY => {
            let found = {
                let _g = CONSOLE_SEM.lock();
                let mut res: i32 = -1;
                for i in 0..MAX_NR_CONSOLES {
                    if !vt_in_use(i) {
                        res = (i + 1) as i32;
                        break;
                    }
                }
                res
            };
            put_user(arg, found)?;
            Ok(0)
        }
        VT_RELDISP => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let mut g = CONSOLE_SEM.lock();
            vt_reldisp_locked(vc_idx, arg, &mut g)?;
            Ok(0)
        }
        VT_ACTIVATE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            if arg == 0 || arg > MAX_NR_CONSOLES as u64 {
                return Err(KernelError::NoDeviceOrAddress);
            }
            let target = (arg - 1) as usize;
            {
                let mut g = CONSOLE_SEM.lock();
                let _ = vc_allocate_locked(target, &mut g)?;
            }
            set_console(target);
            Ok(0)
        }
        VT_SETACTIVATE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let mut vsa: VtSetActivate = get_user(arg)?;
            if vsa.console == 0 || vsa.console > MAX_NR_CONSOLES as u32 {
                return Err(KernelError::NoDeviceOrAddress);
            }
            if vsa.mode.mode != VT_AUTO && vsa.mode.mode != VT_PROCESS {
                return Err(KernelError::InvalidArgument);
            }
            vsa.mode.frsig = 0;
            let target = (vsa.console - 1) as usize;
            let pid = current_task_pid();
            {
                let mut g = CONSOLE_SEM.lock();
                let nvc = vc_allocate_locked(target, &mut g)?;
                // SAFETY: `CONSOLE_SEM` is held.
                let ctl = unsafe { nvc.ctl_mut() };
                ctl.vt_mode = vsa.mode;
                ctl.vt_pid = pid;
                ctl.vt_newvt = None;
            }
            set_console(target);
            Ok(0)
        }
        VT_WAITACTIVE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            if arg == 0 || arg > MAX_NR_CONSOLES as u64 {
                return Err(KernelError::NoDeviceOrAddress);
            }
            vt_waitactive(arg as usize)?;
            Ok(0)
        }
        VT_DISALLOCATE => {
            if arg > MAX_NR_CONSOLES as u64 {
                return Err(KernelError::NoDeviceOrAddress);
            }
            vt_disallocate(arg as usize)?;
            Ok(0)
        }
        VT_RESIZE => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let sz: VtSizes = get_user(arg)?;
            vt_resize_all(usize::from(sz.v_cols), usize::from(sz.v_rows))?;
            Ok(0)
        }
        VT_RESIZEX => {
            if !perm {
                return Err(KernelError::NotPermitted);
            }
            let mut v: VtConsize = get_user(arg)?;
            if v.v_clin > 32 {
                return Err(KernelError::InvalidArgument);
            }
            if v.v_clin != 0 && v.v_vlin != 0 {
                let rows = v.v_vlin / v.v_clin;
                if v.v_rows != rows {
                    if v.v_rows != 0 {
                        return Err(KernelError::InvalidArgument);
                    }
                    v.v_rows = rows;
                }
            }
            if v.v_vcol != 0 && v.v_ccol != 0 {
                let cols = v.v_vcol / v.v_ccol;
                if v.v_cols != cols {
                    if v.v_cols != 0 {
                        return Err(KernelError::InvalidArgument);
                    }
                    v.v_cols = cols;
                }
            }
            vt_resize_all(usize::from(v.v_cols), usize::from(v.v_rows))?;
            Ok(0)
        }
        VT_LOCKSWITCH => {
            if !capable(CAP_SYS_TTY_CONFIG) {
                return Err(KernelError::NotPermitted);
            }
            CONSOLE_SEM.lock().lock_switch = true;
            Ok(0)
        }
        VT_UNLOCKSWITCH => {
            if !capable(CAP_SYS_TTY_CONFIG) {
                return Err(KernelError::NotPermitted);
            }
            CONSOLE_SEM.lock().lock_switch = false;
            Ok(0)
        }
        VT_GETHIFONTMASK => {
            let mask = {
                let _g = CONSOLE_SEM.lock();
                VC_TABLE.lock()[vc_idx]
                    .as_ref()
                    .map_or(0u16, |vc| vc.draw.lock().hi_font_mask)
            };
            put_user(arg, mask)?;
            Ok(0)
        }
        VT_WAITEVENT => {
            let req: VtEvent = get_user(arg)?;
            let ev = vt_event_wait(req.event)?;
            put_user(arg, ev)?;
            Ok(0)
        }
        VT_GETCONSIZECSRPOS => {
            let info = {
                let _g = CONSOLE_SEM.lock();
                let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
                    return Err(KernelError::NoDeviceOrAddress);
                };
                let st = vc.draw.lock();
                VtConSizeCsrPos {
                    con_rows: st.rows as u16,
                    con_cols: st.cols as u16,
                    csr_row: st.y as u16,
                    csr_col: st.x as u16,
                }
            };
            put_user(arg, info)?;
            Ok(0)
        }
        _ => Err(KernelError::NotTty),
    }
}

/// Expose `switch` helper for P6 keyboard Alt-Fn / Alt-Left/Right VT switches.
#[allow(dead_code)]
pub fn request_console_switch(vc_idx: usize) {
    set_console(vc_idx);
}
