//! VT and keyboard ioctls (Linux `drivers/tty/vt/vt_ioctl.c`).
//!
//! P1 implements the core discovery/state ioctls (`KDGKBTYPE`, `VT_GETSTATE`,
//! `VT_OPENQRY`, `KDGKBMODE`, `KDGETMODE`). P4 and P6 extend this module with
//! VT switching, mode changes, `TIOCLINUX`, and full keyboard/keymap ioctls.

use core::sync::atomic::Ordering;

use crate::fs::File;
use crate::uaccess::put_user;
use crate::util::error::KernelError;

use super::{CONSOLE_SEM, FG_CONSOLE, MAX_NR_CONSOLES, vt_in_use};

// =============================================================================
// Linux uapi ioctl numbers (include/uapi/linux/kd.h, include/uapi/linux/vt.h)
// =============================================================================

/// Get keyboard type (returns `KB_101`).
pub const KDGKBTYPE: u32 = 0x4B33;
/// Get display mode (`KD_TEXT` / `KD_GRAPHICS`).
pub const KDGETMODE: u32 = 0x4B3B;
/// Get keyboard mode (`K_RAW` / `K_XLATE` / `K_MEDIUMRAW` / `K_UNICODE` / `K_OFF`).
pub const KDGKBMODE: u32 = 0x4B44;

/// Query first available (not-in-use) VT number (`1..=63`, or `-1`).
pub const VT_OPENQRY: u32 = 0x5600;
/// Get active VT and bitmask of in-use VTs (`struct vt_stat`).
pub const VT_GETSTATE: u32 = 0x5603;

/// Linux `KB_101` (include/uapi/linux/kd.h).
pub const KB_101: u8 = 0x02;
/// Linux `K_UNICODE` (default keyboard mode when `default_utf8=1`).
pub const K_UNICODE: i32 = 0x03;

/// Dispatch a VT/KD ioctl on virtual console `vc_idx` (`0..63`).
pub fn vt_ioctl(vc_idx: usize, _file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    match cmd {
        KDGKBTYPE => {
            put_user(arg, KB_101)?;
            Ok(0)
        }
        KDGETMODE => {
            let mode = super::vc_kd_mode(vc_idx);
            put_user(arg, i32::from(mode))?;
            Ok(0)
        }
        KDGKBMODE => {
            // Full per-VC keyboard mode state arrives in P6; default matches
            // Linux `default_utf8=1` (`K_UNICODE`).
            put_user(arg, K_UNICODE)?;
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
        _ => Err(KernelError::NotTty),
    }
}
