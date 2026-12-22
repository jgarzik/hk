//! Hardware and virtual TTY driver interface (Linux `tty_operations`).

use crate::fs::File;
use crate::util::error::KernelError;

use super::core::{Tty, TtyPort};
use super::serial_core::SerialStruct;
use super::termios::{KTermios, Termios, Winsize};

/// TTY driver trait - hardware interface (Linux `tty_operations`).
///
/// Received bytes come from the driver's interrupt handler through
/// [`super::flip::receive`].
pub trait TtyDriver: Send + Sync {
    /// Queue bytes for the hardware (Linux `tty_operations.write`): the
    /// count taken, maybe short; the driver calls `tty.write_wakeup`
    /// once there is room again.
    fn write(&self, tty: &Tty, data: &[u8]) -> Result<usize, KernelError>;

    /// Stop output (Linux `tty_operations.stop`), under `Tty.flow`.
    fn stop(&self) {}

    /// Restart output (Linux `tty_operations.start`), under `Tty.flow`;
    /// the caller wakes writers.
    fn start(&self) {}

    /// Send a flow control character ahead of queued output, stopped
    /// or not (Linux `tty_operations.send_xchar`).
    fn send_xchar(&self, tty: &Tty, ch: u8);

    /// The line discipline is nearly full: ask the sender to pause
    /// (Linux `tty_operations.throttle`; a UART sends STOP under IXOFF).
    fn throttle(&self, tty: &Tty) {
        let _ = tty;
    }

    /// There is room again (Linux `tty_operations.unthrottle`; a UART
    /// sends START under IXOFF).
    fn unthrottle(&self, tty: &Tty) {
        let _ = tty;
    }

    /// Wait until the transmitter is empty.
    fn flush(&self) {}

    /// Bytes `write` takes now (Linux `write_room`).
    fn write_room(&self) -> usize {
        usize::MAX
    }

    /// Bytes queued, not yet sent (Linux `chars_in_buffer`).
    fn chars_in_buffer(&self) -> usize {
        0
    }

    /// Drop the queued bytes (Linux `flush_buffer`).
    fn flush_buffer(&self) {}

    /// Bring the port up at an open of a port that is not (Linux
    /// `tty_port_operations.activate`, `uart_port_activate`), under the
    /// tty's `port`: true if up; false if not but the open goes on, the
    /// tty's I/O failing (Linux's 1: a port of unknown type, or one
    /// that did not start for `CAP_SYS_ADMIN`, `admin`); else the error
    /// the open fails with.
    fn activate(&self, tty: &Tty, admin: bool) -> Result<bool, KernelError> {
        let _ = (tty, admin);
        Ok(true)
    }

    /// Driver-specific first-open installation (Linux `tty_operations.install`),
    /// called under `files` when opening a tty with no existing opens.
    fn install(&self, tty: &Tty) -> Result<(), KernelError> {
        let _ = tty;
        Ok(())
    }

    /// Driver-specific last-close teardown (Linux `tty_operations.cleanup`),
    /// called under `files` when the last open file on `tty` is released.
    fn uninstall(&self, tty: &Tty) {
        let _ = tty;
    }

    /// Driver-specific ioctl fall-through after core TTY ioctls (Linux
    /// `tty_operations.ioctl`); default returns `ENOTTY`.
    fn ioctl(&self, tty: &Tty, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let _ = (tty, file, cmd, arg);
        Err(KernelError::NotTty)
    }

    /// Resize hook called from `TIOCSWINSZ` (Linux `tty_operations.resize`).
    /// Default updates `ctrl.winsize` and sends `SIGWINCH`.
    fn resize(&self, tty: &Tty, ws: Winsize) -> Result<(), KernelError> {
        tty.do_resize(ws);
        Ok(())
    }

    /// Initial termios for a freshly initialized tty (Linux
    /// `tty_driver.init_termios`).
    fn init_termios(&self) -> Termios {
        Termios::cooked()
    }

    /// Apply termios changes to hardware (Linux `tty_operations.set_termios`).
    /// Called under `ldata` (Linux `termios_rwsem`); `new` may be modified in
    /// place to reflect actual hardware capabilities. Default preserves
    /// hardware bits from `old` (`tty_termios_copy_hw`).
    fn set_termios(&self, tty: &Tty, new: &mut KTermios, old: &KTermios) {
        let _ = tty;
        new.copy_hw(old);
    }

    /// True if this driver supports modem control lines (`TIOCMGET`/`TIOCMSET`).
    fn has_modem(&self) -> bool {
        false
    }

    /// Read modem control and status lines (Linux `tty_operations.tiocmget`).
    fn tiocmget(&self, tty: &Tty) -> Result<i32, KernelError> {
        let _ = tty;
        Err(KernelError::NotTty)
    }

    /// Set/clear modem control lines (Linux `tty_operations.tiocmset`).
    fn tiocmset(&self, tty: &Tty, set: u32, clear: u32) -> Result<(), KernelError> {
        let _ = (tty, set, clear);
        Err(KernelError::NotTty)
    }

    /// True if carrier (DCD) is raised (Linux `tty_port_operations.carrier_raised`).
    #[cfg_attr(not(test), expect(dead_code, reason = "implemented by UartTty"))]
    fn carrier_raised(&self) -> bool {
        true
    }

    /// A hangup with no `/dev/console` file open (Linux `uart_hangup`,
    /// `uart_shutdown`), under the tty's `port`: queued output is dropped
    /// and its buffer freed; `up`: the port was up, and now goes down;
    /// `drop_dtr`: lower DTR/RTS before shutdown (Linux `!tty || C_HUPCL(tty)`).
    fn hangup(&self, up: bool, drop_dtr: bool) {
        let _ = (up, drop_dtr);
    }

    /// The port's device goes (`true`) or comes back (`false`), under the
    /// tty's `port` (Linux `uart_state.uart_port`).
    #[cfg_attr(
        all(target_arch = "aarch64", not(test)),
        expect(dead_code, reason = "x86-64 only")
    )]
    fn detach(&self, gone: bool) {
        let _ = gone;
    }

    /// The tty's last close (Linux `tty_port_shutdown`), under the tty's
    /// `port`: `down`, the port was up and is not a console
    /// (`port->console`), so it goes down and its output buffer is freed
    /// (`uart_tty_port_shutdown`); `drop_dtr`, lower DTR/RTS when `HUPCL`
    /// is set (Linux `tty_port_shutdown_locked`); either way the tty's
    /// flow control state goes with the tty.
    fn shutdown(&self, down: bool, drop_dtr: bool) {
        let _ = (down, drop_dtr);
    }

    /// Run after the port's last close releases `Tty.files` and `Tty.port`
    /// (used by ptys to hang up the peer or remove the devpts node without
    /// nesting two `Tty.files` locks).
    fn post_close(&self) {}

    /// The console write (Linux `console->write`): bytes straight to the
    /// hardware, LF as CR LF, then a wait until the transmitter is
    /// empty. A UART takes its port lock (`serial_core::UartPort`).
    fn console_write(&self, data: &[u8]);

    /// Deferred console kick from scheduler tick (interrupt context, no lock
    /// held; used by consoles like USB serial whose writes queue for a thread).
    fn console_kick(&self) {}

    /// `TIOCGSERIAL` (Linux `tty_operations.get_serial`), under the tty's
    /// `port`: `ENOTTY` if the driver has none.
    fn get_serial(&self, port: &TtyPort) -> Result<SerialStruct, KernelError> {
        let _ = port;
        Err(KernelError::NotTty)
    }

    /// `TIOCSSERIAL` (Linux `tty_operations.set_serial`), under the tty's
    /// `port`; `users`: the port's opens (`0`: hung up, not active).
    fn set_serial(
        &self,
        tty: &Tty,
        port: &mut TtyPort,
        ss: &SerialStruct,
        users: usize,
    ) -> Result<(), KernelError> {
        let _ = (tty, port, ss, users);
        Err(KernelError::NotTty)
    }
}
