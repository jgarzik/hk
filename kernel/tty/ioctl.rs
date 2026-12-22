//! TTY ioctl handlers
//!
//! This module implements TTY-specific ioctl operations following
//! the Linux kernel ABI exactly.
//!
//! Reference: include/uapi/asm-generic/ioctls.h

use super::termios::{CLOCAL, KTermios, N_TTY, TIOCM_WRITABLE, Termio, Termios, Winsize};
use super::{Tty, jobctrl};
use crate::fs::File;
use crate::uaccess::{UserPtr, ioctl_read, ioctl_write};
use crate::util::error::KernelError;

// =============================================================================
// TTY ioctl numbers (from include/uapi/asm-generic/ioctls.h)
// =============================================================================

/// Get termios structure
pub const TCGETS: u32 = 0x5401;
/// Set termios structure (immediately)
pub const TCSETS: u32 = 0x5402;
/// Set termios structure (after drain)
pub const TCSETSW: u32 = 0x5403;
/// Set termios structure (after flush)
pub const TCSETSF: u32 = 0x5404;
/// Get termios2 (struct termios2 with the speeds: _IOR('T', 0x2A))
pub const TCGETS2: u32 = 0x802C_542A;
/// Set termios2 (immediately)
pub const TCSETS2: u32 = 0x402C_542B;
/// Set termios2 (after drain)
pub const TCSETSW2: u32 = 0x402C_542C;
/// Set termios2 (after drain, flushing input)
pub const TCSETSF2: u32 = 0x402C_542D;
/// Get termios using termio struct (old interface)
pub const TCGETA: u32 = 0x5405;
/// Set termios using termio struct
pub const TCSETA: u32 = 0x5406;
/// Set termios using termio struct (after drain)
pub const TCSETAW: u32 = 0x5407;
/// Set termios using termio struct (after flush)
pub const TCSETAF: u32 = 0x5408;
/// Send break
pub const TCSBRK: u32 = 0x5409;
/// Software flow control
pub const TCXONC: u32 = 0x540A;
/// Flush queues
pub const TCFLSH: u32 = 0x540B;

/// TCXONC arguments (asm-generic/termbits.h)
const TCOOFF: u64 = 0;
const TCOON: u64 = 1;
const TCIOFF: u64 = 2;
const TCION: u64 = 3;
/// Set exclusive mode
pub const TIOCEXCL: u32 = 0x540C;
/// Clear exclusive mode
pub const TIOCNXCL: u32 = 0x540D;
/// Get exclusive mode (_IOR('T', 0x40, int))
pub const TIOCGEXCL: u32 = 0x8004_5440;
/// Set controlling terminal
pub const TIOCSCTTY: u32 = 0x540E;
/// Get foreground process group
pub const TIOCGPGRP: u32 = 0x540F;
/// Set foreground process group
pub const TIOCSPGRP: u32 = 0x5410;
/// Get output queue size
pub const TIOCOUTQ: u32 = 0x5411;
/// Simulate terminal input
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCSTI: u32 = 0x5412;
/// Get window size
pub const TIOCGWINSZ: u32 = 0x5413;
/// Set window size
pub const TIOCSWINSZ: u32 = 0x5414;
/// Get modem bits
pub const TIOCMGET: u32 = 0x5415;
/// Set modem bits
pub const TIOCMBIS: u32 = 0x5416;
/// Clear modem bits
pub const TIOCMBIC: u32 = 0x5417;
/// Set modem bits
pub const TIOCMSET: u32 = 0x5418;
/// Get software carrier flag
pub const TIOCGSOFTCAR: u32 = 0x5419;
/// Set software carrier flag
pub const TIOCSSOFTCAR: u32 = 0x541A;
/// Get number of bytes in input queue
pub const FIONREAD: u32 = crate::fs::ioctl::FIONREAD.raw();
/// Alias for FIONREAD
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCINQ: u32 = FIONREAD;
/// Get serial port settings (struct serial_struct)
pub const TIOCGSERIAL: u32 = 0x541E;
/// Set serial port settings
pub const TIOCSSERIAL: u32 = 0x541F;
/// Give up controlling terminal
pub const TIOCNOTTY: u32 = 0x5422;
/// Set line discipline
pub const TIOCSETD: u32 = 0x5423;
/// Get line discipline
pub const TIOCGETD: u32 = 0x5424;
/// Send break (timed)
pub const TCSBRKP: u32 = 0x5425;
/// Get session ID
pub const TIOCGSID: u32 = 0x5429;
/// Set/clear non-blocking I/O
#[expect(dead_code, reason = "Linux uapi constant")]
pub const FIONBIO: u32 = crate::fs::ioctl::FIONBIO.raw();
/// Send break
pub const TIOCSBRK: u32 = 0x5427;
/// Clear break
pub const TIOCCBRK: u32 = 0x5428;
/// Get pty number (_IOR('T', 0x30, unsigned int))
pub const TIOCGPTN: u32 = 0x8004_5430;
/// Lock/unlock pty (_IOW('T', 0x31, int))
pub const TIOCSPTLCK: u32 = 0x4004_5431;
/// Simulate hangup on the tty (Linux TIOCVHANGUP)
pub const TIOCVHANGUP: u32 = 0x5437;
/// Get pty lock state (_IOR('T', 0x39, int))
pub const TIOCGPTLCK: u32 = 0x8004_5439;
/// Safely open the slave end of a pty (_IO('T', 0x41))
pub const TIOCGPTPEER: u32 = 0x5441;
/// Get locked termios bitmask (Linux TIOCGLCKTRMIOS)
pub const TIOCGLCKTRMIOS: u32 = 0x5456;
/// Set locked termios bitmask (Linux TIOCSLCKTRMIOS)
pub const TIOCSLCKTRMIOS: u32 = 0x5457;

/// Wait until the output is sent (Linux tty_wait_until_sent); a
/// pending signal ends the call with EINTR
fn drain(tty: &Tty) -> Result<(), KernelError> {
    tty.wait_until_sent(0);
    if crate::sync::waitqueue::signal_pending() {
        return Err(KernelError::Interrupted);
    }
    Ok(())
}

/// A command Linux tty_ioctl and tty_jobctrl_ioctl handle themselves,
/// not passing it on to the driver (uart_ioctl) and line discipline
fn tty_own(cmd: u32) -> bool {
    matches!(
        cmd,
        TIOCGWINSZ
            | TIOCSWINSZ
            | TIOCEXCL
            | TIOCNXCL
            | TIOCGEXCL
            | TIOCGETD
            | TIOCSETD
            | TIOCVHANGUP
            | TIOCSBRK
            | TIOCCBRK
            | TCSBRK
            | TCSBRKP
            | TIOCMGET
            | TIOCMSET
            | TIOCMBIC
            | TIOCMBIS
            | TIOCGSERIAL
            | TIOCSSERIAL
            | TIOCSCTTY
            | TIOCNOTTY
            | TIOCGPGRP
            | TIOCSPGRP
            | TIOCGSID
            | TIOCGPTN
            | TIOCSPTLCK
            | TIOCGPTLCK
            | TIOCGPTPEER
    )
}

/// The driver's part of a break or modem line command (Linux
/// uart_break_ctl, uart_tiocmget, uart_tiocmset): EIO while the tty's
/// I/O fails
fn hw(tty: &Tty) -> Result<(), KernelError> {
    if tty.io_error() {
        return Err(KernelError::Io);
    }
    Ok(())
}

/// A tty's ioctl (Linux tty_ioctl, tty_jobctrl_ioctl and
/// n_tty_ioctl_helper); `arg` is a user pointer for most commands
pub fn tty_ioctl(tty: &Tty, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    // While the tty's I/O fails, what reaches the driver's ioctl does
    // too, line discipline commands included (Linux uart_ioctl's
    // TTY_IO_ERROR check); TCFLSH's input flush comes first
    if !tty_own(cmd) && tty.io_error() {
        if cmd == TCFLSH && matches!(arg, 0 | 2) {
            tty.flush_input();
        }
        return Err(KernelError::Io);
    }
    // A background process may not change the tty (Linux
    // tty_check_change in set_termios, n_tty_ioctl_helper, tty_ioctl)
    if matches!(
        cmd,
        TCSETS
            | TCSETSW
            | TCSETSF
            | TCSETS2
            | TCSETSW2
            | TCSETSF2
            | TCSETA
            | TCSETAW
            | TCSETAF
            | TCFLSH
            | TCXONC
            | TCSBRK
            | TCSBRKP
            | TIOCSBRK
            | TIOCCBRK
    ) {
        jobctrl::check_change(tty, crate::signal::SIGTTOU)?;
    }
    match cmd {
        TCGETS => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_read(arg, || Ok(real.get_termios().termios()))
        }
        TCGETS2 => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_read(arg, || Ok(real.get_termios()))
        }
        TCGETA => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_read(arg, || Ok(real.get_termios().termio()))
        }
        TCSETS | TCSETSW | TCSETSF | TCSETS2 | TCSETSW2 | TCSETSF2 | TCSETA | TCSETAW | TCSETAF => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            set_termios(real, cmd, arg)
        }
        TIOCGLCKTRMIOS => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_read(arg, || Ok(real.get_termios_locked()))
        }
        TIOCSLCKTRMIOS => {
            if !crate::task::capable(crate::task::CAP_SYS_ADMIN)
                && !crate::task::capable(crate::task::CAP_CHECKPOINT_RESTORE)
            {
                return Err(KernelError::NotPermitted);
            }
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_write::<Termios>(arg, |locked| {
                real.set_termios_locked(locked);
                Ok(())
            })
        }
        TIOCGWINSZ => ioctl_read(arg, || Ok(tty.get_winsize())),
        TIOCSWINSZ => ioctl_write::<Winsize>(arg, |ws| tty.resize(ws)),
        FIONREAD => ioctl_read(arg, || {
            Ok(i32::try_from(tty.bytes_available()).unwrap_or(i32::MAX))
        }),
        TIOCOUTQ => ioctl_read(arg, || {
            Ok(tty.chars_in_buffer().min(i32::MAX as usize) as i32)
        }),
        TIOCGPGRP => ioctl_read(arg, || Ok(pid_i32(jobctrl::tiocgpgrp(tty)?))),
        TIOCSPGRP => ioctl_write::<i32>(arg, |pgrp| jobctrl::tiocspgrp(tty, pgrp)),
        TIOCGSID => ioctl_read(arg, || Ok(pid_i32(jobctrl::tiocgsid(tty)?))),
        TIOCSCTTY => {
            if tty.is_pty_master() {
                return Err(KernelError::NotPermitted);
            }
            // The file's tty (Linux file_tty)
            jobctrl::tiocsctty(super::Redirect::tty(file)?, file, arg == 1)?;
            Ok(0)
        }
        TIOCNOTTY => {
            jobctrl::tiocnotty(tty)?;
            Ok(0)
        }
        TIOCGETD => ioctl_read(arg, || Ok(i32::from(N_TTY))),
        TIOCSETD => ioctl_write::<i32>(arg, |ldisc| match ldisc {
            0 => Ok(()), // N_TTY, the only one
            _ => Err(KernelError::InvalidArgument),
        }),
        TIOCVHANGUP => {
            if !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
                return Err(KernelError::NotPermitted);
            }
            tty.hangup(false);
            Ok(0)
        }
        TCFLSH => {
            match arg {
                0 => tty.flush_input(),  // TCIFLUSH
                1 => tty.flush_output(), // TCOFLUSH
                2 => {
                    // TCIOFLUSH
                    tty.flush_input();
                    tty.flush_output();
                }
                _ => return Err(KernelError::InvalidArgument),
            }
            Ok(0)
        }
        // A break (TCSBRK 0, TCSBRKP) is not sent: drain only (tcdrain
        // is TCSBRK 1), then the driver's break (Linux send_break)
        TCSBRK | TCSBRKP => {
            drain(tty)?;
            if cmd == TCSBRKP || arg == 0 {
                hw(tty)?;
            }
            Ok(0)
        }
        TCXONC => tcxonc(tty, arg),
        TIOCGSERIAL => ioctl_read(arg, || tty.get_serial()),
        TIOCSSERIAL => ioctl_write::<super::SerialStruct>(arg, |ss| tty.set_serial(&ss)),
        TIOCSBRK | TIOCCBRK => hw(tty).map(|()| 0),
        TIOCEXCL | TIOCNXCL => {
            tty.set_exclusive(cmd == TIOCEXCL);
            Ok(0)
        }
        TIOCGEXCL => ioctl_read(arg, || Ok(i32::from(tty.exclusive()))),
        // Modem control lines (Linux tty_tiocmget, tty_tiocmset)
        TIOCMGET => {
            let val = tty.driver.tiocmget(tty)?;
            ioctl_read(arg, || Ok(val))
        }
        TIOCMBIS | TIOCMBIC | TIOCMSET => {
            if !tty.driver.has_modem() {
                return Err(KernelError::NotTty);
            }
            let val = UserPtr::<u32>::new(arg).read()?;
            let (set, clear) = match cmd {
                TIOCMBIS => (val, 0),
                TIOCMBIC => (0, val),
                _ => (val, !val),
            };
            tty.driver
                .tiocmset(tty, set & TIOCM_WRITABLE, clear & TIOCM_WRITABLE)?;
            Ok(0)
        }
        // Soft carrier is CLOCAL (Linux tty_mode_ioctl -> tty_change_softcar)
        TIOCGSOFTCAR => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_read(arg, || {
                Ok(i32::from(real.get_termios().c_cflag & CLOCAL != 0))
            })
        }
        TIOCSSOFTCAR => {
            let peer = pty_real_tty(tty);
            let real = peer.as_deref().unwrap_or(tty);
            ioctl_write::<i32>(arg, |v| real.change_softcar(v != 0))
        }
        _ => tty.driver.ioctl(tty, file, cmd, arg),
    }
}

/// Linux `tty_mode_ioctl`: on a Unix98 pty master, mode ioctls (`TCGETS*`,
/// `TCSETS*`, `TCGETA`, `TCSETA*`, `TIOC[GS]LCKTRMIOS`) target `tty->link`
/// (the slave).
fn pty_real_tty(tty: &Tty) -> Option<alloc::sync::Arc<Tty>> {
    if tty.is_pty_master() {
        tty.pty().and_then(|e| e.peer())
    } else {
        None
    }
}

/// TCSETS*, TCSETS*2, TCSETA* (Linux set_termios): the user's struct
/// termios, termios2 or termio over the tty's settings, the speeds
/// loaded from the baud bits; the W and F forms wait for the output to
/// drain, the F forms then flush input
fn set_termios(tty: &Tty, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let mut k = tty.get_termios();
    match cmd {
        TCSETS | TCSETSW | TCSETSF => k.set_termios(&UserPtr::<Termios>::new(arg).read()?),
        TCSETA | TCSETAW | TCSETAF => k.set_termio(&UserPtr::<Termio>::new(arg).read()?),
        _ => k = UserPtr::<KTermios>::new(arg).read()?,
    }
    k.set_speeds();
    if !matches!(cmd, TCSETS | TCSETS2 | TCSETA) {
        drain(tty)?;
    }
    if matches!(cmd, TCSETSF | TCSETSF2 | TCSETAF) {
        tty.flush_input();
    }
    tty.set_termios(k);
    Ok(0)
}

/// TCXONC (Linux n_tty_ioctl_helper): stop or restart output, or send
/// the STOP or START character unless disabled (_POSIX_VDISABLE, 0)
fn tcxonc(tty: &Tty, arg: u64) -> Result<i64, KernelError> {
    use crate::tty::termios::{VSTART, VSTOP};
    let xchar = |i: usize| {
        let ch = tty.get_termios().c_cc[i];
        if ch != 0 {
            tty.send_xchar(ch);
        }
    };
    match arg {
        TCOOFF => tty.tcooff(),
        TCOON => tty.tcoon(),
        TCIOFF => xchar(VSTOP),
        TCION => xchar(VSTART),
        _ => return Err(KernelError::InvalidArgument),
    }
    Ok(0)
}

/// A pid as the user's pid_t
fn pid_i32(p: u32) -> i32 {
    i32::try_from(p).unwrap_or(0)
}
