//! TTY Subsystem
//!
//! This module implements the TTY (teletype) layer, which sits between
//! the character device layer and hardware drivers.
//!
//! ## Architecture (per tty.txt)
//!
//! ```text
//! User space read/write
//!        ↓
//! Character device (/dev/ttyS0, /dev/ttyUSB0)
//!        ↓
//! TTY core (this module) - manages Tty struct, termios
//!        ↓
//! Line discipline - transforms byte streams (echo, editing)
//!        ↓
//! TTY driver - talks to hardware (serial UART, USB CDC-ACM)
//!        ↓
//! Hardware
//! ```
//!
//! ## Current Implementation
//!
//! - N_TTY, the only line discipline (`n_tty`), cooked by default
//! - Input from the UART interrupt through flip buffers (`flip`)
//! - Controlling ttys and job control (`jobctrl`), ioctls (`ioctl`)
//! - Serial ttys: 16550 ttyS* on x86, PL011 ttyAMA0 on arm64
//! - /dev/tty, /dev/console, and a Tty as a kernel console

pub mod console_dev;
pub mod flip;
pub mod ioctl;
pub mod jobctrl;
pub mod n_tty;
pub mod pty;
pub mod serial_core;
pub mod termios;
pub mod tty_dev;
pub mod vt;

use alloc::borrow::Cow;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use crate::base::{Class, DevNode, Device, DeviceInfo, device_create};

use crate::sync::IrqSpinlock;
use crate::sync::spin::Mutex;
use crate::sync::waitqueue::WaitQueue;

use crate::console::ConsoleDriver;
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId};
use crate::fs::flags::O_NOCTTY;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::fasync::{
    FasyncList, POLL_IN, POLL_OUT, PidType, f_setown_pid, fasync_helper, kill_fasync,
};
use crate::io::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::task::pid::Pid;
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};

// Re-export commonly used types
pub use serial_core::SerialStruct;
pub use termios::{
    B115200,
    BRKINT,
    CLOCAL,
    CREAD,
    CS5,
    CS6,
    CS7,
    CS8,
    // c_cflag bits
    CSIZE,
    CSTOPB,
    ECHO,
    ECHOCTL,
    ECHOE,
    ECHOK,
    ECHOKE,
    ECHONL,
    HUPCL,
    ICANON,
    // c_iflag bits
    ICRNL,
    IEXTEN,
    IGNBRK,
    IGNCR,
    IGNPAR,
    INLCR,
    INPCK,
    // c_lflag bits
    ISIG,
    ISTRIP,
    IXOFF,
    IXON,
    // line disciplines
    N_TTY,
    NOFLSH,
    OCRNL,
    ONLCR,
    // c_oflag bits
    OPOST,
    PARENB,
    PARMRK,
    PARODD,
    TOSTOP,
    VEOF,
    VERASE,
    // c_cc indices
    VINTR,
    VKILL,
    VMIN,
    VQUIT,
    VSTART,
    VSTOP,
    VSUSP,
    VTIME,
};
pub use termios::{KTermios, Termios, Winsize};

/// TTY driver trait - hardware interface (Linux tty_operations)
///
/// Received bytes come from the driver's interrupt handler through
/// `flip::receive`.
pub trait TtyDriver: Send + Sync {
    /// Queue bytes for the hardware (Linux tty_operations.write): the
    /// count taken, maybe short; the driver calls `tty.write_wakeup`
    /// once there is room again
    fn write(&self, tty: &Tty, data: &[u8]) -> Result<usize, KernelError>;

    /// Stop output (Linux tty_operations.stop), under `Tty.flow`
    fn stop(&self) {}

    /// Restart output (Linux tty_operations.start), under `Tty.flow`;
    /// the caller wakes writers
    fn start(&self) {}

    /// Send a flow control character ahead of queued output, stopped
    /// or not (Linux tty_operations.send_xchar)
    fn send_xchar(&self, tty: &Tty, ch: u8);

    /// The line discipline is nearly full: ask the sender to pause
    /// (Linux tty_operations.throttle; a UART sends STOP under IXOFF)
    fn throttle(&self, tty: &Tty) {
        let _ = tty;
    }

    /// There is room again (Linux tty_operations.unthrottle; a UART
    /// sends START under IXOFF)
    fn unthrottle(&self, tty: &Tty) {
        let _ = tty;
    }

    /// Wait until the transmitter is empty
    fn flush(&self) {}

    /// Bytes `write` takes now (Linux write_room)
    fn write_room(&self) -> usize {
        usize::MAX
    }

    /// Bytes queued, not yet sent (Linux chars_in_buffer)
    fn chars_in_buffer(&self) -> usize {
        0
    }

    /// Drop the queued bytes (Linux flush_buffer)
    fn flush_buffer(&self) {}

    /// Bring the port up at an open of a port that is not (Linux
    /// tty_port_operations.activate, uart_port_activate), under the
    /// tty's `port`: true if up; false if not but the open goes on, the
    /// tty's I/O failing (Linux's 1: a port of unknown type, or one
    /// that did not start for CAP_SYS_ADMIN, `admin`); else the error
    /// the open fails with
    fn activate(&self, tty: &Tty, admin: bool) -> Result<bool, KernelError> {
        let _ = (tty, admin);
        Ok(true)
    }

    /// Driver-specific first-open installation (Linux tty_operations.install),
    /// called under `files` when opening a tty with no existing opens.
    fn install(&self, tty: &Tty) -> Result<(), KernelError> {
        let _ = tty;
        Ok(())
    }

    /// Driver-specific last-close teardown (Linux tty_operations.cleanup),
    /// called under `files` when the last open file on `tty` is released.
    fn uninstall(&self, tty: &Tty) {
        let _ = tty;
    }

    /// Driver-specific ioctl fall-through after core TTY ioctls (Linux
    /// tty_operations.ioctl); default returns ENOTTY.
    fn ioctl(&self, tty: &Tty, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let _ = (tty, file, cmd, arg);
        Err(KernelError::NotTty)
    }

    /// Resize hook called from TIOCSWINSZ (Linux tty_operations.resize).
    /// Default updates `ctrl.winsize` and sends SIGWINCH.
    fn resize(&self, tty: &Tty, ws: Winsize) -> Result<(), KernelError> {
        tty.do_resize(ws);
        Ok(())
    }

    /// Initial termios for a freshly initialized tty (Linux
    /// tty_driver.init_termios).
    fn init_termios(&self) -> Termios {
        Termios::cooked()
    }

    /// Apply termios changes to hardware (Linux tty_operations.set_termios).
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

    /// Read modem control and status lines (Linux tty_operations.tiocmget).
    fn tiocmget(&self, tty: &Tty) -> Result<i32, KernelError> {
        let _ = tty;
        Err(KernelError::NotTty)
    }

    /// Set/clear modem control lines (Linux tty_operations.tiocmset).
    fn tiocmset(&self, tty: &Tty, set: u32, clear: u32) -> Result<(), KernelError> {
        let _ = (tty, set, clear);
        Err(KernelError::NotTty)
    }

    /// True if carrier (DCD) is raised (Linux tty_port_operations.carrier_raised).
    fn carrier_raised(&self) -> bool {
        true
    }

    /// A hangup with no /dev/console file open (Linux uart_hangup,
    /// uart_shutdown), under the tty's `port`: queued output is dropped
    /// and its buffer freed; `up`: the port was up, and now goes down;
    /// `drop_dtr`: lower DTR/RTS before shutdown (Linux `!tty || C_HUPCL(tty)`)
    fn hangup(&self, up: bool, drop_dtr: bool) {
        let _ = (up, drop_dtr);
    }

    /// The port's device goes (true) or comes back (false), under the
    /// tty's `port` (Linux uart_state.uart_port)
    fn detach(&self, gone: bool) {
        let _ = gone;
    }

    /// The tty's last close (Linux tty_port_shutdown), under the tty's
    /// `port`: `down`, the port was up and is not a console
    /// (port->console), so it goes down and its output buffer is freed
    /// (uart_tty_port_shutdown); `drop_dtr`, lower DTR/RTS when `HUPCL`
    /// is set (Linux `tty_port_shutdown_locked`); either way the tty's
    /// flow control state goes with the tty
    fn shutdown(&self, down: bool, drop_dtr: bool) {
        let _ = (down, drop_dtr);
    }

    /// Run after the port's last close releases `Tty.files` and `Tty.port`
    /// (used by ptys to hang up the peer or remove the devpts node without
    /// nesting two `Tty.files` locks).
    fn post_close(&self) {}

    /// The console write (Linux console->write): bytes straight to the
    /// hardware, LF as CR LF, then a wait until the transmitter is
    /// empty. A UART takes its port lock (`serial_core::UartPort`)
    fn console_write(&self, data: &[u8]);

    /// Deferred console kick from scheduler tick (interrupt context, no lock
    /// held; used by consoles like USB serial whose writes queue for a thread)
    fn console_kick(&self) {}

    /// TIOCGSERIAL (Linux tty_operations.get_serial), under the tty's
    /// `port`: ENOTTY if the driver has none
    fn get_serial(&self, port: &TtyPort) -> Result<SerialStruct, KernelError> {
        let _ = port;
        Err(KernelError::NotTty)
    }

    /// TIOCSSERIAL (Linux tty_operations.set_serial), under the tty's
    /// `port`; `users`: the port's opens (0: hung up, not active)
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

/// A port's state (Linux struct tty_port: close_delay and
/// closing_wait in ticks, set by TIOCSSERIAL; the initialized flag)
pub struct TtyPort {
    /// The port is up: from the open that activated it to the close,
    /// hangup or port move that took it down (Linux
    /// TTY_PORT_INITIALIZED)
    pub initialized: bool,
    /// Delay after a close with an open waiting for carrier (Linux
    /// tty_port_close_end; hk has no blocked opens, so it is only kept)
    pub close_delay: u32,
    /// How long a last close waits for output to drain; 0 for as long
    /// as it takes (ASYNC_CLOSING_WAIT_INF), ASYNC_CLOSING_WAIT_NONE
    /// for not at all
    pub closing_wait: u32,
}

impl TtyPort {
    /// Linux tty_port_init: close_delay 0.5 s, closing_wait 30 s
    const fn new() -> Self {
        Self {
            initialized: false,
            close_delay: (50 * 1000 / 100 / crate::task::percpu::TICK_MS) as u32,
            closing_wait: (3000 * 1000 / 100 / crate::task::percpu::TICK_MS) as u32,
        }
    }
}

/// A tty's open files (Linux tty->count and tty_files) and its port's
/// opens (Linux port->count: not those a hangup took away)
struct TtyFiles {
    list: Vec<Arc<Redirect>>,
    port_count: usize,
    /// Hung up, not opened since (Linux TTY_HUPPED)
    hupped: bool,
}

impl TtyFiles {
    const fn new() -> Self {
        Self {
            list: Vec::new(),
            port_count: 0,
            hupped: false,
        }
    }
}

/// Output flow control (Linux tty->flow)
struct Flow {
    /// Output is stopped
    stopped: bool,
    /// ... by TCOOFF, which only TCOON undoes
    tco_stopped: bool,
}

/// Job control state (Linux tty->ctrl and winsize)
struct TtyCtrl {
    /// Window size
    winsize: Winsize,
    /// The session whose controlling tty this is
    session: Option<Arc<Pid>>,
    /// Foreground process group
    pgrp: Option<Arc<Pid>>,
}

impl TtyCtrl {
    const fn new() -> Self {
        Self {
            winsize: Winsize::default_console(),
            session: None,
            pgrp: None,
        }
    }
}

/// Reference to either a static hardware TTY or a dynamically allocated
/// TTY (e.g., Unix98 pty master/slave).
#[derive(Clone)]
pub enum TtyRef {
    Static(&'static Tty),
    Dyn(Arc<Tty>),
}

impl TtyRef {
    #[inline]
    pub fn as_ptr(&self) -> *const Tty {
        match self {
            Self::Static(t) => core::ptr::from_ref(*t),
            Self::Dyn(a) => Arc::as_ptr(a),
        }
    }
}

impl core::ops::Deref for TtyRef {
    type Target = Tty;
    #[inline]
    fn deref(&self) -> &Tty {
        match self {
            Self::Static(t) => t,
            Self::Dyn(a) => a,
        }
    }
}

/// Reference to either a static hardware driver or a dynamic driver (pty).
pub enum TtyDriverRef {
    Static(&'static dyn TtyDriver),
    Dyn(Arc<dyn TtyDriver>),
}

impl core::ops::Deref for TtyDriverRef {
    type Target = dyn TtyDriver + 'static;
    #[inline]
    fn deref(&self) -> &(dyn TtyDriver + 'static) {
        match self {
            Self::Static(d) => *d,
            Self::Dyn(a) => a.as_ref(),
        }
    }
}

/// TTY device instance
///
/// Combines the driver, line discipline, and termios into a single
/// device that can be accessed via the character device interface.
pub struct Tty {
    /// Device name (e.g., "ttyS0", "ttyUSB0")
    name: Cow<'static, str>,
    /// Device number (/dev node)
    dev: DevId,
    /// Terminal settings
    pub termios: Mutex<KTermios>,
    /// Locked termios bitmask (Linux `tty->termios_locked`, TIOCGLCKTRMIOS/TIOCSLCKTRMIOS)
    termios_locked: Mutex<Termios>,
    /// Hardware or virtual driver
    driver: TtyDriverRef,
    /// N_TTY input state (sleeping: Linux termios_rwsem's role for the
    /// line discipline; input echoes and signals under it)
    ldata: crate::sync::Mutex<n_tty::NTtyData>,
    /// `ldata`'s heads, for poll and readers' wait conditions without it
    avail: n_tty::Avail,
    /// Bytes from the driver's interrupt handler
    flip: IrqSpinlock<flip::Flip>,
    /// Per-port flip work item on `SYSTEM_WQ` (Linux `tty_bufhead.work`)
    pub(super) flip_work: spin::Once<Arc<IrqSpinlock<crate::task::workqueue::Work>>>,
    /// Serializes feeding the flip buffer to the line discipline with
    /// input flushes (Linux tty_bufhead.lock, a mutex) and owns the
    /// `FLIP_SIZE` drain scratch buffer off the kernel stack.
    buf_lock: crate::sync::Mutex<flip::DrainBuf>,
    /// Readers and pollers wait here for input (Linux read_wait)
    read_wait: WaitQueue,
    /// Writers, pollers and tcdrain wait here for the driver's room
    /// (Linux write_wait)
    write_wait: WaitQueue,
    /// One reader at a time, so a canonical line goes whole to one
    /// reader though it is copied out in pieces (Linux
    /// n_tty_data.atomic_read_lock)
    read_lock: crate::sync::Mutex<()>,
    /// One writer at a time, held across a whole write(2) so another's
    /// bytes never land inside it (Linux tty->atomic_write_lock)
    write_lock: crate::sync::Mutex<()>,
    /// Serializes N_TTY output with its echo, so a byte pair (CR NL)
    /// checked for room goes out whole (Linux n_tty_data.output_lock)
    output_lock: crate::sync::Mutex<()>,
    /// Session, foreground group, window size
    ctrl: Mutex<TtyCtrl>,
    /// O_ASYNC files (Linux tty->fasync)
    fasync: FasyncList,
    /// Output flow control (Linux tty->flow, under flow.lock)
    flow: Mutex<Flow>,
    /// The driver is throttled (Linux TTY_THROTTLED under
    /// throttle_mutex)
    throttle: crate::sync::Mutex<bool>,
    /// A last close is draining output: input only does flow control
    /// (Linux tty->closing)
    closing: AtomicBool,
    /// A write could not finish with O_ASYNC files listening: the next
    /// wakeup sends them SIGIO (Linux TTY_DO_WRITE_WAKEUP)
    do_write_wakeup: AtomicBool,
    /// That SIGIO is due from an interrupt handler: the flip work sends it
    wakeup_due: AtomicBool,
    /// A carrier-loss (DCD drop) hangup is due from IRQ/modem status: the
    /// flip work runs `hangup(false)` in thread context with no lock held
    /// (Linux `tty_hangup` via `system_wq`)
    hangup_due: AtomicBool,
    /// Open files and the port's opens (Linux tty_lock: tty->count,
    /// tty_files, port->count): held across an open, a release (the
    /// port's last close drains output) and a hangup
    files: crate::sync::Mutex<TtyFiles>,
    /// Lock-free count of open files on this tty (mirrors `files.list.len()`).
    open_count: AtomicU32,
    /// Exclusive mode: a reopen without CAP_SYS_ADMIN is EBUSY (Linux
    /// TTY_EXCLUSIVE, TIOCEXCL); set and cleared by ioctl with no lock,
    /// tested by an open and cleared by the last release under `files`
    exclusive: AtomicBool,
    /// A hangup is under way: readers stop (Linux TTY_HUPPING)
    hupping: AtomicBool,
    /// The port is down or failed to come up: read, write and the
    /// hardware ioctls fail with EIO (Linux TTY_IO_ERROR); an open of
    /// a port that is down clears it, as does the last release (Linux
    /// frees the tty_struct)
    io_error: AtomicBool,
    /// Port state (Linux tty_port, under port->mutex)
    port: crate::sync::Mutex<TtyPort>,
    /// Peer side of a pty closed (Linux TTY_OTHER_CLOSED)
    other_closed: AtomicBool,
    /// Unix98 pty end descriptor (None for hardware ttys)
    pty: Option<Arc<pty::PtyEnd>>,
    /// Owning loadable module (for dynamically registered module ttys such as `ftdi_sio`).
    /// Placed last so `driver` (`ModTtyDriver` / `drop_ctx`) drops before `Arc<Module>` unmaps `.ko`.
    owner: Option<Arc<crate::module::Module>>,
}

impl Tty {
    /// Create a new TTY with the given driver (const fn for static init)
    pub const fn new(name: &'static str, dev: DevId, driver: &'static dyn TtyDriver) -> Self {
        Self::new_inner(
            name,
            dev,
            TtyDriverRef::Static(driver),
            Termios::cooked(),
            None,
            TtyPort::new(),
        )
    }

    /// Allocate one end of a Unix98 pty pair directly on the heap, initializing
    /// every field in place so the ~14 KiB `Tty` (including `NTtyData` and
    /// `Flip`) never touches the kernel stack.
    pub fn alloc_pty(
        name: &'static str,
        dev: DevId,
        driver: Arc<dyn TtyDriver>,
        termios: Termios,
        end: Arc<pty::PtyEnd>,
    ) -> Result<Arc<Self>, KernelError> {
        let mut port = TtyPort::new();
        port.closing_wait = u32::from(serial_core::ASYNC_CLOSING_WAIT_NONE);
        Self::alloc_in_place(
            Cow::Borrowed(name),
            dev,
            driver,
            termios,
            Some(end),
            port,
            None,
        )
    }

    /// Allocate a dynamically registered hardware/module TTY (e.g. `ttyUSB0`
    /// from `ftdi_sio.ko`) directly on the heap without placing ~14 KiB on the
    /// stack, and initialize its per-port flip work item.
    pub fn alloc_dyn(
        name: alloc::string::String,
        dev: DevId,
        driver: Arc<dyn TtyDriver>,
        owner: Option<Arc<crate::module::Module>>,
    ) -> Result<Arc<Self>, KernelError> {
        let termios = driver.init_termios();
        let tty = Self::alloc_in_place(
            Cow::Owned(name),
            dev,
            driver,
            termios,
            None,
            TtyPort::new(),
            owner,
        )?;
        flip::register_dyn(&tty)?;
        Ok(tty)
    }

    fn alloc_in_place(
        name: Cow<'static, str>,
        dev: DevId,
        driver: Arc<dyn TtyDriver>,
        termios: Termios,
        pty: Option<Arc<pty::PtyEnd>>,
        port: TtyPort,
        owner: Option<Arc<crate::module::Module>>,
    ) -> Result<Arc<Self>, KernelError> {
        let mut arc = crate::util::kalloc::try_arc_uninit::<Self>()?;
        let p = Arc::get_mut(&mut arc)
            .expect("alloc_in_place: fresh Arc is unshared")
            .as_mut_ptr();
        let icanon = termios.c_lflag & termios::ICANON != 0;
        // SAFETY: `p` is an unshared, writable allocation of `Tty`. Every field
        // is initialized below (verified exhaustively by the destructuring check).
        unsafe {
            (&raw mut (*p).name).write(name);
            (&raw mut (*p).dev).write(dev);
            (&raw mut (*p).termios).write(Mutex::new(KTermios::from_termios(termios)));
            (&raw mut (*p).termios_locked).write(Mutex::new(Termios::zero()));
            (&raw mut (*p).driver).write(TtyDriverRef::Dyn(driver));
            crate::sync::Mutex::init_at(&raw mut (*p).ldata, |d| {
                n_tty::NTtyData::init_at(d, icanon);
            });
            (&raw mut (*p).avail).write(n_tty::Avail::with_icanon(icanon));
            IrqSpinlock::init_at(&raw mut (*p).flip, |d| {
                flip::Flip::init_at(d);
            });
            (&raw mut (*p).flip_work).write(spin::Once::new());
            crate::sync::Mutex::init_at(&raw mut (*p).buf_lock, |d| {
                flip::DrainBuf::init_at(d);
            });
            (&raw mut (*p).read_wait).write(WaitQueue::new());
            (&raw mut (*p).write_wait).write(WaitQueue::new());
            (&raw mut (*p).read_lock).write(crate::sync::Mutex::new(()));
            (&raw mut (*p).write_lock).write(crate::sync::Mutex::new(()));
            (&raw mut (*p).output_lock).write(crate::sync::Mutex::new(()));
            (&raw mut (*p).ctrl).write(Mutex::new(TtyCtrl::new()));
            (&raw mut (*p).fasync).write(FasyncList::new());
            (&raw mut (*p).flow).write(Mutex::new(Flow {
                stopped: false,
                tco_stopped: false,
            }));
            (&raw mut (*p).throttle).write(crate::sync::Mutex::new(false));
            (&raw mut (*p).closing).write(AtomicBool::new(false));
            (&raw mut (*p).do_write_wakeup).write(AtomicBool::new(false));
            (&raw mut (*p).wakeup_due).write(AtomicBool::new(false));
            (&raw mut (*p).hangup_due).write(AtomicBool::new(false));
            (&raw mut (*p).files).write(crate::sync::Mutex::new(TtyFiles::new()));
            (&raw mut (*p).open_count).write(AtomicU32::new(0));
            (&raw mut (*p).exclusive).write(AtomicBool::new(false));
            (&raw mut (*p).hupping).write(AtomicBool::new(false));
            (&raw mut (*p).io_error).write(AtomicBool::new(false));
            (&raw mut (*p).port).write(crate::sync::Mutex::new(port));
            (&raw mut (*p).other_closed).write(AtomicBool::new(false));
            (&raw mut (*p).pty).write(pty);
            (&raw mut (*p).owner).write(owner);
            // Compile-time check that every field of `Tty` was initialized above.
            let _ = |t: &Self| {
                let Self {
                    name: _,
                    dev: _,
                    termios: _,
                    termios_locked: _,
                    driver: _,
                    ldata: _,
                    avail: _,
                    flip: _,
                    flip_work: _,
                    buf_lock: _,
                    read_wait: _,
                    write_wait: _,
                    read_lock: _,
                    write_lock: _,
                    output_lock: _,
                    ctrl: _,
                    fasync: _,
                    flow: _,
                    throttle: _,
                    closing: _,
                    do_write_wakeup: _,
                    wakeup_due: _,
                    hangup_due: _,
                    files: _,
                    open_count: _,
                    exclusive: _,
                    hupping: _,
                    io_error: _,
                    port: _,
                    other_closed: _,
                    pty: _,
                    owner: _,
                } = t;
            };
            Ok(arc.assume_init())
        }
    }

    const fn new_inner(
        name: &'static str,
        dev: DevId,
        driver: TtyDriverRef,
        termios: Termios,
        pty: Option<Arc<pty::PtyEnd>>,
        port: TtyPort,
    ) -> Self {
        Self {
            name: Cow::Borrowed(name),
            dev,
            termios: Mutex::new(KTermios::from_termios(termios)),
            termios_locked: Mutex::new(Termios::zero()),
            driver,
            ldata: crate::sync::Mutex::new(n_tty::NTtyData::new()),
            avail: n_tty::Avail::new(),
            flip: IrqSpinlock::new(flip::Flip::new()),
            flip_work: spin::Once::new(),
            buf_lock: crate::sync::Mutex::new(flip::DrainBuf::new()),
            read_lock: crate::sync::Mutex::new(()),
            write_lock: crate::sync::Mutex::new(()),
            output_lock: crate::sync::Mutex::new(()),
            read_wait: WaitQueue::new(),
            write_wait: WaitQueue::new(),
            ctrl: Mutex::new(TtyCtrl::new()),
            fasync: FasyncList::new(),
            flow: Mutex::new(Flow {
                stopped: false,
                tco_stopped: false,
            }),
            throttle: crate::sync::Mutex::new(false),
            closing: AtomicBool::new(false),
            do_write_wakeup: AtomicBool::new(false),
            wakeup_due: AtomicBool::new(false),
            hangup_due: AtomicBool::new(false),
            files: crate::sync::Mutex::new(TtyFiles::new()),
            open_count: AtomicU32::new(0),
            exclusive: AtomicBool::new(false),
            hupping: AtomicBool::new(false),
            io_error: AtomicBool::new(false),
            port: crate::sync::Mutex::new(port),
            other_closed: AtomicBool::new(false),
            pty,
            owner: None,
        }
    }

    /// True if at least one file descriptor is currently open on this tty (lock-free).
    #[inline]
    pub fn is_open(&self) -> bool {
        self.open_count.load(Ordering::Acquire) > 0
    }

    /// Owning loadable module, if this tty was created by a `.ko` driver.
    pub fn owner(&self) -> Option<Arc<crate::module::Module>> {
        self.owner.clone()
    }

    /// Unix98 pty end info, if this tty is a pty master or slave
    pub fn pty(&self) -> Option<&Arc<pty::PtyEnd>> {
        self.pty.as_ref()
    }

    /// True if this tty is a Unix98 pty master (never a controlling tty)
    pub fn is_pty_master(&self) -> bool {
        self.pty.as_ref().is_some_and(|e| e.is_master)
    }

    /// Set or clear Linux TTY_OTHER_CLOSED
    pub fn set_other_closed(&self, on: bool) {
        self.other_closed.store(on, Ordering::Release);
    }

    /// Peer side of a pty closed (Linux TTY_OTHER_CLOSED)
    pub fn other_closed(&self) -> bool {
        self.other_closed.load(Ordering::Acquire)
    }

    /// Wake both readers/pollers and writers
    pub fn wake_all(&self) {
        self.read_wait.wake_all();
        self.write_wait.wake_all();
    }

    /// Mark the tty's I/O failing or not (Linux TTY_IO_ERROR)
    pub fn set_io_error(&self, on: bool) {
        self.io_error.store(on, Ordering::Release);
    }

    /// The tty's I/O fails (Linux tty_io_error)
    pub fn io_error(&self) -> bool {
        self.io_error.load(Ordering::Acquire)
    }

    /// Set or clear exclusive mode (Linux TIOCEXCL, TIOCNXCL)
    pub fn set_exclusive(&self, on: bool) {
        self.exclusive.store(on, Ordering::Release);
    }

    /// In exclusive mode (Linux TIOCGEXCL)
    pub fn exclusive(&self) -> bool {
        self.exclusive.load(Ordering::Acquire)
    }

    /// Device name (/dev node)
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Device number
    pub fn dev(&self) -> DevId {
        self.dev
    }

    /// Take the write lock (Linux tty_write_lock): EAGAIN if taken and
    /// O_NONBLOCK, else a signal ends the wait
    fn lock_write(&self, file: &File) -> Result<crate::sync::MutexGuard<'_, ()>, KernelError> {
        if file.get_flags() & crate::fs::flags::O_NONBLOCK != 0 {
            self.write_lock.try_lock().ok_or(KernelError::WouldBlock)
        } else {
            self.write_lock.lock_interruptible()
        }
    }

    /// Write directly to driver (bypassing line discipline): the count
    /// it took
    pub fn driver_write(&self, data: &[u8]) -> Result<usize, KernelError> {
        self.driver.write(self, data)
    }

    /// Linux __stop_tty, under `flow`
    fn stop_locked(&self, f: &mut Flow) {
        if f.stopped {
            return;
        }
        f.stopped = true;
        self.driver.stop();
    }

    /// Linux __start_tty, under `flow`: true if writers are to be woken
    /// (Linux tty_wakeup there; here after `flow` is released)
    fn start_locked(&self, f: &mut Flow) -> bool {
        if !f.stopped || f.tco_stopped {
            return false;
        }
        f.stopped = false;
        self.driver.start();
        true
    }

    /// Stop output (Linux stop_tty): a STOP character under IXON
    pub(crate) fn stop_tty(&self) {
        let mut f = self.flow.lock();
        self.stop_locked(&mut f);
    }

    /// Restart output unless TCOOFF holds it, waking writers (Linux
    /// start_tty)
    pub(crate) fn start_tty(&self) {
        let wake = {
            let mut f = self.flow.lock();
            self.start_locked(&mut f)
        };
        if wake {
            self.write_wakeup();
        }
    }

    /// Output is stopped, not by TCOOFF (IXANY's test: Linux
    /// flow.stopped && !flow.tco_stopped)
    pub(crate) fn stopped_by_input(&self) -> bool {
        let f = self.flow.lock();
        f.stopped && !f.tco_stopped
    }

    /// Throttle the driver once (Linux tty_throttle_safe)
    pub(crate) fn throttle(&self) {
        let mut th = self.throttle.lock();
        if !*th {
            *th = true;
            self.driver.throttle(self);
        }
    }

    /// True if the driver is currently throttled
    pub(crate) fn is_throttled(&self) -> bool {
        *self.throttle.lock()
    }

    /// Unthrottle a throttled driver (Linux tty_unthrottle_safe)
    pub(crate) fn unthrottle(&self) {
        let mut th = self.throttle.lock();
        if *th {
            *th = false;
            self.driver.unthrottle(self);
        }
    }

    /// TCOOFF (Linux n_tty_ioctl_helper's TCXONC): output stops until
    /// TCOON
    pub fn tcooff(&self) {
        let mut f = self.flow.lock();
        if !f.tco_stopped {
            f.tco_stopped = true;
            self.stop_locked(&mut f);
        }
    }

    /// TCOON: output restarts, writers are woken
    pub fn tcoon(&self) {
        let wake = {
            let mut f = self.flow.lock();
            f.tco_stopped && {
                f.tco_stopped = false;
                self.start_locked(&mut f)
            }
        };
        if wake {
            self.write_wakeup();
        }
    }

    /// Send `ch` ahead of queued output (Linux tty_send_xchar through
    /// the driver's send_xchar, under termios_rwsem: `ldata` here)
    pub fn send_xchar(&self, ch: u8) {
        let _ld = n_tty::ldata(self);
        self.driver.send_xchar(self, ch);
    }

    /// Bytes the driver takes now (Linux tty_write_room)
    pub fn write_room(&self) -> usize {
        self.driver.write_room()
    }

    /// The driver has room again or sent everything (Linux tty_wakeup):
    /// the line discipline's write wakeup if a write asked for it, then
    /// writers, pollers and tcdrain woken; any context, no port lock
    /// held. Signals cannot be sent from an interrupt handler (3.7), so
    /// there the port's flip work sends the SIGIO
    pub fn write_wakeup(&self) {
        if self.do_write_wakeup.load(Ordering::Acquire) {
            if crate::sync::in_interrupt() {
                self.wakeup_due.store(true, Ordering::Release);
                flip::kick_wakeup(self);
            } else {
                self.ldisc_write_wakeup();
            }
        }
        self.write_wait.wake_all();
    }

    /// N_TTY's write wakeup (Linux n_tty_write_wakeup): SIGIO POLL_OUT
    /// to the O_ASYNC files, once per write that asked
    fn ldisc_write_wakeup(&self) {
        self.do_write_wakeup.store(false, Ordering::Release);
        kill_fasync(&self.fasync, crate::signal::SIGIO, POLL_OUT);
    }

    /// Flip work: a write wakeup due from an interrupt handler
    pub(crate) fn deferred_wakeup(&self) {
        if self.wakeup_due.swap(false, Ordering::AcqRel)
            && self.do_write_wakeup.load(Ordering::Acquire)
        {
            self.ldisc_write_wakeup();
        }
    }

    pub(super) fn has_wakeup_due(&self) -> bool {
        self.wakeup_due.load(Ordering::Acquire)
    }

    /// Carrier (DCD) dropped while `!CLOCAL`: defer `hangup(false)` to
    /// `SYSTEM_WQ` via this port's flip work (Linux `uart_handle_dcd_change`
    /// -> `tty_hangup`). Safe from IRQ context; caller must hold no tty/port lock.
    pub fn carrier_lost(&self) {
        self.hangup_due.store(true, Ordering::Release);
        flip::kick_hangup(self);
    }

    /// Flip work: execute a deferred carrier-loss hangup with no lock held
    pub(crate) fn deferred_hangup(&self) {
        if self.hangup_due.swap(false, Ordering::AcqRel) {
            self.hangup(false);
        }
    }

    pub(super) fn has_hangup_due(&self) -> bool {
        self.hangup_due.load(Ordering::Acquire)
    }

    /// A write stopped short (Linux n_tty_write's break_out): with
    /// O_ASYNC files listening, the next wakeup signals them
    pub(crate) fn want_write_wakeup(&self) {
        if self.fasync.armed() {
            self.do_write_wakeup.store(true, Ordering::Release);
        }
    }

    /// Sleep until the driver takes `n` bytes or `hung` (Linux
    /// n_tty_write's wait on write_wait): EAGAIN if `nonblock`,
    /// ERESTARTSYS on a signal
    pub fn wait_room(
        &self,
        n: usize,
        nonblock: bool,
        hung: &dyn Fn() -> bool,
    ) -> Result<(), KernelError> {
        if self.write_room() >= n {
            return Ok(());
        }
        if nonblock {
            return Err(KernelError::WouldBlock);
        }
        self.write_wait
            .wait_event_interruptible(|| self.write_room() >= n || hung())
    }

    /// A hangup is under way (Linux TTY_HUPPING)
    pub(crate) fn hupping(&self) -> bool {
        self.hupping.load(Ordering::Acquire)
    }

    // =========================================================================
    // Methods for ioctl support
    // =========================================================================

    /// Get a copy of the termios structure
    pub fn get_termios(&self) -> KTermios {
        *self.termios.lock()
    }

    /// Overwrite `termios` directly (leaf spinlock; used by `UartPort::port_startup`
    /// under `port` mutex, where `ldata` must not be taken)
    pub(crate) fn store_termios_raw(&self, termios: KTermios) {
        *self.termios.lock() = termios;
    }

    /// Apply `driver.init_termios()` to a static tty during boot registration
    pub(crate) fn init_driver_termios(&self) {
        let t = KTermios::from_termios(self.driver.init_termios());
        let icanon = t.c_lflag & termios::ICANON != 0;
        let mut ld = n_tty::ldata(self);
        *self.termios.lock() = t;
        ld.set_icanon(icanon);
    }

    /// Get the locked termios bitmask (Linux `copy_termios_locked`)
    pub fn get_termios_locked(&self) -> Termios {
        *self.termios_locked.lock()
    }

    /// Set the locked termios bitmask (Linux `TIOCSLCKTRMIOS` under `termios_rwsem`)
    pub fn set_termios_locked(&self, locked: Termios) {
        let _ld = n_tty::ldata(self);
        *self.termios_locked.lock() = locked;
    }

    /// Set the termios structure (Linux `tty_set_termios`): enforces
    /// `termios_locked`, resets any `ADDRB` change, invokes
    /// `driver.set_termios`, and applies N_TTY `ICANON`/`IXON` changes.
    pub fn set_termios(&self, mut new: KTermios) {
        let mut ld = n_tty::ldata(self);
        let old = *self.termios.lock();
        let locked = *self.termios_locked.lock();
        new.unset_locked(&old, &locked);
        // Linux tty_set_termios: ADDRB is changed only through rs485_config()
        new.c_cflag ^= (new.c_cflag ^ old.c_cflag) & termios::ADDRB;
        self.driver.set_termios(self, &mut new, &old);
        *self.termios.lock() = new;
        let canon = new.c_lflag & termios::ICANON != 0;
        let ixon_off = old.c_iflag & IXON != 0 && new.c_iflag & IXON == 0;
        ld.set_icanon(canon);
        // Linux n_tty_set_termios: output stopped by STOP restarts once
        // IXON is cleared (not output stopped by TCOOFF)
        if ixon_off && !self.flow.lock().tco_stopped {
            self.start_tty();
            n_tty::process_echoes(self, &mut ld);
        }
        drop(ld);
        self.read_wait.wake_all();
    }

    /// Change CLOCAL soft-carrier flag and notify the driver (Linux
    /// `tty_change_softcar`)
    pub fn change_softcar(&self, enable: bool) -> Result<(), KernelError> {
        let bit = if enable { termios::CLOCAL } else { 0 };
        let _ld = n_tty::ldata(self);
        let old = *self.termios.lock();
        let mut new = old;
        new.c_cflag = (new.c_cflag & !termios::CLOCAL) | bit;
        self.driver.set_termios(self, &mut new, &old);
        *self.termios.lock() = new;
        if new.c_cflag & termios::CLOCAL != bit {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Change termios in place (used by unit tests). Under ldata, so
    /// input, reads and polls see the old settings or the new ones with
    /// the ICANON change applied, never half; readers and pollers are woken.
    pub fn update_termios(&self, f: impl FnOnce(&mut KTermios)) {
        let mut ld = n_tty::ldata(self);
        let (canon, ixon_off) = {
            let mut t = self.termios.lock();
            let old = t.c_iflag;
            f(&mut t);
            (
                t.c_lflag & termios::ICANON != 0,
                old & IXON != 0 && t.c_iflag & IXON == 0,
            )
        };
        ld.set_icanon(canon);
        // Linux n_tty_set_termios: output stopped by STOP restarts once
        // IXON is cleared (not output stopped by TCOOFF)
        if ixon_off && !self.flow.lock().tco_stopped {
            self.start_tty();
            n_tty::process_echoes(self, &mut ld);
        }
        drop(ld);
        self.read_wait.wake_all();
    }

    /// Get the window size
    pub fn get_winsize(&self) -> Winsize {
        self.ctrl.lock().winsize
    }

    /// Update this tty's own window size and signal its foreground pgrp
    /// (Linux `tty_do_resize`)
    pub fn do_resize(&self, ws: Winsize) {
        let pgrp = {
            let mut c = self.ctrl.lock();
            if c.winsize == ws {
                return;
            }
            c.winsize = ws;
            c.pgrp.clone()
        };
        if let Some(pg) = pgrp {
            crate::signal::kill_pgrp_pid(&pg, crate::signal::SIGWINCH);
        }
    }

    /// Set the window size through the driver's resize hook (Linux
    /// `tiocswinsz` -> `tty->ops->resize` / `tty_do_resize`).
    pub fn resize(&self, ws: Winsize) -> Result<(), KernelError> {
        self.driver.resize(self, ws)
    }

    /// Bytes a read can return (TIOCINQ)
    pub fn bytes_available(&self) -> usize {
        n_tty::ldata(self).inq()
    }

    /// The foreground process group
    pub fn pgrp(&self) -> Option<Arc<Pid>> {
        self.ctrl.lock().pgrp.clone()
    }

    /// Linux __tty_fasync: a newly armed file without an owner gets the
    /// foreground group, or the caller's process when there is none
    fn tty_fasync(&self, file: &File, fd: i32, on: bool) -> Result<(), KernelError> {
        if let Some(r) = file.private_ref::<Redirect>() {
            r.file
                .store(core::ptr::from_ref(file).cast_mut(), Ordering::Release);
        }
        if !fasync_helper(&self.fasync, file, fd, on)? || !on {
            return Ok(());
        }
        let (pid, kind) = match self.pgrp() {
            Some(pg) => (pg, PidType::Pgrp),
            None => {
                let me = crate::task::percpu::current_tid();
                let pid = u32::try_from(me)
                    .ok()
                    .and_then(|n| crate::task::pid::find_pid(&crate::ns::INIT_PID_NS, n))
                    .ok_or(KernelError::NoProcess)?;
                (pid, PidType::Tgid)
            }
        };
        f_setown_pid(file, pid, kind, false)
    }

    /// SIGIO for input to the O_ASYNC files (Linux n_tty's kill_fasync
    /// POLL_IN), under `ldata` (Linux: under termios_rwsem)
    pub(crate) fn kill_input(&self) {
        kill_fasync(&self.fasync, crate::signal::SIGIO, POLL_IN);
    }

    /// Get the line discipline number
    pub fn get_line_discipline(&self) -> u8 {
        // Currently always N_TTY (0)
        N_TTY
    }

    /// Wait for output to be sent (Linux tty_wait_until_sent): the
    /// queue empty, then the transmitter; a signal or `timeout` ticks
    /// (0: none) end the wait
    pub fn wait_until_sent(&self, timeout: u64) {
        let t = if timeout == 0 {
            crate::task::percpu::MAX_SCHEDULE_TIMEOUT
        } else {
            timeout
        };
        let left = self
            .write_wait
            .wait_event_interruptible_timeout(|| self.driver.chars_in_buffer() == 0, t);
        if matches!(left, Ok(n) if n > 0) {
            self.driver.flush();
        }
    }

    /// A file opened the tty (Linux tty_open: tty_reopen's tty->count,
    /// tty_add_file, the port's open, TTY_HUPPED cleared, under
    /// tty_lock); then it may become the controlling tty. In exclusive
    /// mode a reopen, by any path, needs CAP_SYS_ADMIN (Linux
    /// tty_reopen: EBUSY), the file left unlisted and not pointed at
    /// the tty. A listed file is pointed at it: a later failure (the
    /// activation) fails the open, and the file's release undoes it
    /// (Linux tty_open's tty_release)
    fn opened(&self, r: Arc<Redirect>, file: &File, via: Via) -> Result<(), KernelError> {
        let tty = r.tty.clone();
        let mut f = self.files.lock();
        if !f.list.is_empty()
            && self.exclusive()
            && !crate::task::capable(crate::task::CAP_SYS_ADMIN)
        {
            return Err(KernelError::Busy);
        }
        if f.list.is_empty() {
            self.driver.install(self)?;
        }
        let any: Arc<dyn core::any::Any + Send + Sync> = r.clone();
        file.private.call_once(|| any);
        f.list.push(r);
        self.open_count
            .store(f.list.len() as u32, Ordering::Release);
        f.port_count += 1;
        self.port_open()?;
        f.hupped = false;
        if via == Via::Node && file.get_flags() & O_NOCTTY == 0 {
            jobctrl::open_set_tty(tty, file);
        }
        Ok(())
    }

    /// The port's part of an open (Linux tty_port_open): a port that is
    /// not up is brought up, the tty's I/O error cleared first (and set
    /// again if it does not come up); under `files`
    fn port_open(&self) -> Result<(), KernelError> {
        let mut port = self.port.lock();
        if port.initialized {
            return Ok(());
        }
        self.set_io_error(false);
        let admin = crate::task::capable(crate::task::CAP_SYS_ADMIN);
        match self.driver.activate(self, admin) {
            Ok(true) => {
                port.initialized = true;
                Ok(())
            }
            // Linux uart_open: tty_port_open's 1 is a successful open
            Ok(false) => {
                self.set_io_error(true);
                Ok(())
            }
            Err(e) => {
                self.set_io_error(true);
                Err(e)
            }
        }
    }

    /// A file of the tty is released (Linux tty_release). The port's
    /// last open closes it (uart_close -> tty_port_close), unless a
    /// hangup took this file's open away; the tty's last file makes it
    /// start afresh, as Linux frees the tty_struct: flow control, the
    /// write wakeup, input and the controlling session go; termios
    /// stays (the driver's saved termios)
    fn release(&self, r: &Arc<Redirect>) {
        let mut notify_post_close = false;
        {
            let mut f = self.files.lock();
            f.list.retain(|x| !Arc::ptr_eq(x, r));
            self.open_count
                .store(f.list.len() as u32, Ordering::Release);
            if !r.hung.load(Ordering::Acquire) && f.port_count > 0 {
                f.port_count -= 1;
                if f.port_count == 0 {
                    self.close_port();
                    notify_post_close = true;
                }
            }
            if f.list.is_empty() {
                if !notify_post_close && f.hupped && self.pty.is_some() {
                    // Last open of a hung-up pty (e.g. slave hung up by session-leader
                    // exit or vhangup): still notify the peer side as Linux pty_close does.
                    self.driver.shutdown(true, false);
                    notify_post_close = true;
                }
                f.hupped = false;
                self.set_io_error(false);
                self.set_exclusive(false);
                jobctrl::session_clear_tty(self);
                *self.flow.lock() = Flow {
                    stopped: false,
                    tco_stopped: false,
                };
                self.do_write_wakeup.store(false, Ordering::Release);
                self.wakeup_due.store(false, Ordering::Release);
                self.hangup_due.store(false, Ordering::Release);
                *self.throttle.lock() = false;
                self.closing.store(false, Ordering::Release);
                self.driver.uninstall(self);
            }
        }
        if notify_post_close {
            self.driver.post_close();
        }
    }

    /// The port's last close (Linux tty_port_close_start,
    /// tty_port_shutdown): output stopped by TCOOFF is dropped, the
    /// rest drains for up to closing_wait (none: not at all; 0: as long
    /// as it takes), input is dropped, then the port shuts down unless
    /// it is a console
    fn close_port(&self) {
        self.closing.store(true, Ordering::Release);
        let tco = self.flow.lock().tco_stopped;
        if tco {
            self.flush_output();
        }
        let wait = self.port.lock().closing_wait;
        if wait != u32::from(serial_core::ASYNC_CLOSING_WAIT_NONE) {
            self.wait_until_sent(u64::from(wait));
        }
        self.flush_input();
        let console = crate::console::console_ttys()
            .iter()
            .flatten()
            .any(|t| core::ptr::eq(t.as_ptr(), self));
        let mut port = self.port.lock();
        let down = !console && port.initialized;
        if down {
            port.initialized = false;
        }
        let drop_dtr = (self.get_termios().c_cflag & HUPCL) != 0;
        self.driver.shutdown(down, drop_dtr);
        if !console {
            self.set_io_error(true);
        }
    }

    /// The port's device goes (Linux serial_core_remove_one_port,
    /// after the hangup and unregister_console): a port still up, kept
    /// so by /dev/console files a hangup leaves alone, goes down
    /// without a tty (uart_shutdown(NULL)): those files' writes take
    /// nothing from now on, and their I/O error is not set
    pub fn port_remove(&self) {
        let mut port = self.port.lock();
        if core::mem::replace(&mut port.initialized, false) {
            // Linux serial_core_remove_one_port -> uart_shutdown(NULL):
            // `!tty || C_HUPCL(tty)` always lowers DTR/RTS when detached.
            self.driver.hangup(true, true);
        }
        // Linux state->uart_port = NULL: opens ENXIO, TIOCSSERIAL EIO,
        // TIOCGSERIAL ENODEV from now on
        self.driver.detach(true);
    }

    /// The port's device comes (again) (Linux serial_core_add_one_port:
    /// state->uart_port set under port->mutex)
    pub fn port_add(&self) {
        let _port = self.port.lock();
        self.driver.detach(false);
    }

    /// TIOCGSERIAL (Linux tty_tiocgserial)
    pub fn get_serial(&self) -> Result<SerialStruct, KernelError> {
        self.driver.get_serial(&self.port.lock())
    }

    /// TIOCSSERIAL (Linux tty_set_serial -> uart_set_info_user): under
    /// the files (Linux tty_port_users under port->mutex), ldata
    /// (termios_rwsem, write) and the port mutex
    pub fn set_serial(&self, ss: &SerialStruct) -> Result<(), KernelError> {
        let f = self.files.lock();
        let _ld = n_tty::ldata(self);
        let mut port = self.port.lock();
        self.driver.set_serial(self, &mut port, ss, f.port_count)
    }

    /// Hang the tty up (Linux __tty_hangup; `exit_session`: its session
    /// leader is exiting, tty_vhangup_session). Its files but those of
    /// /dev/console become hung up (Linux hung_up_tty_fops: read 0,
    /// write EIO, poll POLLHUP, ioctl EIO) and leave the O_ASYNC list;
    /// the session leader gets SIGHUP and SIGCONT (and with
    /// `exit_session` the foreground group SIGHUP); input and output
    /// are flushed and the line discipline starts afresh; the tty has
    /// no session any more. With a /dev/console file open the port
    /// stays open (Linux closes it once per hung file), else it is hung
    /// up (uart_hangup) and has no opens left
    pub fn hangup(&self, exit_session: bool) {
        let mut f = self.files.lock();
        // Not open (Linux: no tty_struct to hang up), or hung up and
        // not opened since (TTY_HUPPED). Still detach any session ctty so
        // tearing down a dynamic tty (`hk_tty_destroy`) never leaks a
        // zombie `SignalStruct.ctty` reference pinning the owning module.
        if f.list.is_empty() || f.hupped {
            jobctrl::detach_session(self);
            return;
        }
        self.hupping.store(true, Ordering::Release);
        let (mut cons, mut closecount) = (false, 0);
        for r in &f.list {
            if r.console {
                cons = true;
                continue;
            }
            if r.hung.swap(true, Ordering::AcqRel) {
                continue;
            }
            closecount += 1;
            r.fasync_off(self);
        }
        let (session, pgrp) = jobctrl::hangup_take(self);
        jobctrl::signal_session_leader(self, session, pgrp, exit_session);
        // Linux tty_ldisc_hangup: the line discipline's and the
        // driver's buffers flushed, a pending write wakeup run, readers
        // and writers woken, the line discipline reset (reinit or kill)
        self.flush_input();
        self.driver.flush_buffer();
        if self.do_write_wakeup.load(Ordering::Acquire) {
            self.ldisc_write_wakeup();
        }
        self.write_wait.wake_all();
        self.read_wait.wake_all();
        n_tty::ldata(self).reinit();
        *self.throttle.lock() = false;
        self.do_write_wakeup.store(false, Ordering::Release);
        self.wakeup_due.store(false, Ordering::Release);
        self.hangup_due.store(false, Ordering::Release);
        if cons {
            f.port_count = f.port_count.saturating_sub(closecount);
        } else {
            // Linux uart_hangup -> uart_shutdown(tty), tty_port_hangup
            let mut port = self.port.lock();
            self.set_io_error(true);
            let up = core::mem::replace(&mut port.initialized, false);
            let drop_dtr = (self.get_termios().c_cflag & HUPCL) != 0;
            self.driver.hangup(up, drop_dtr);
            drop(port);
            f.port_count = 0;
        }
        f.hupped = true;
        self.hupping.store(false, Ordering::Release);
    }

    /// Bytes queued for the hardware (Linux tty_chars_in_buffer)
    pub fn chars_in_buffer(&self) -> usize {
        self.driver.chars_in_buffer()
    }

    /// Flush the input buffer
    /// Drop all received input, the flip buffer's too (Linux
    /// tty_buffer_flush): under buf_lock, so bytes being fed to the line
    /// discipline are not added after the flush
    pub fn flush_input(&self) {
        let _b = self.buf_lock.lock();
        self.flip.lock().clear();
        n_tty::ldata(self).reset();
    }

    /// Drop the queued output (Linux tty_driver_flush_buffer), waking
    /// writers
    pub fn flush_output(&self) {
        self.driver.flush_buffer();
        self.write_wakeup();
    }
}

// Implement CharDevice for Tty
impl CharDevice for Tty {
    fn name(&self) -> &str {
        &self.name
    }

    /// tty_fops has tty_poll
    fn can_poll(&self) -> bool {
        true
    }

    /// A background reader gets SIGTTIN (Linux job_control); a hung up
    /// file reads end of file (Linux hung_up_tty_read)
    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        if tty_hung_up_p(file) {
            return Ok(0);
        }
        // Linux tty_read
        if self.io_error() {
            return Err(KernelError::Io);
        }
        jobctrl::check_change(self, crate::signal::SIGTTIN)?;
        n_tty::read(self, file, to)
    }

    /// Under the write lock to the end (Linux iterate_tty_write); with
    /// TOSTOP a background writer gets SIGTTOU (Linux n_tty_write); a
    /// hung up file EIO (Linux hung_up_tty_write)
    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        // Linux hung_up_tty_write, file_tty_write
        if tty_hung_up_p(file) || self.io_error() {
            return Err(KernelError::Io);
        }
        let _writer = self.lock_write(file)?;
        if self.get_termios().c_lflag & TOSTOP != 0 {
            jobctrl::check_change(self, crate::signal::SIGTTOU)?;
        }
        let nonblock = file.get_flags() & crate::fs::flags::O_NONBLOCK != 0;
        n_tty::write(self, from, nonblock, &|| tty_hung_up_p(file))
    }

    /// A hung up file: ENOTTY for TIOCSPGRP, else EIO (Linux
    /// hung_up_tty_ioctl)
    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let raw = cmd.raw();
        if tty_hung_up_p(file) {
            return Err(if raw == ioctl::TIOCSPGRP {
                KernelError::NotTty
            } else {
                KernelError::Io
            });
        }
        ioctl::tty_ioctl(self, file, raw, arg)
    }

    /// A hung up file: ENOTTY (Linux hung_up_tty_fasync)
    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        if tty_hung_up_p(file) {
            return Some(Err(KernelError::NotTty));
        }
        Some(self.tty_fasync(file, fd, on))
    }

    /// Writable while the driver has room and little queued (Linux
    /// n_tty_poll); a hung up file is everything (Linux
    /// hung_up_tty_poll)
    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        if tty_hung_up_p(file) {
            return POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDNORM | POLLWRNORM;
        }
        if let Some(pt) = pt {
            pt.poll_wait(&self.read_wait);
            pt.poll_wait(&self.write_wait);
        }
        let mut mask = 0;
        if self.chars_in_buffer() < serial_core::WAKEUP_CHARS && self.write_room() > 0 {
            mask |= POLLOUT | POLLWRNORM;
        }
        if n_tty::poll_in(self) {
            mask |= POLLIN | POLLRDNORM;
        }
        if self.other_closed() {
            mask |= POLLHUP;
        }
        mask
    }
}

// Implement ConsoleDriver for Tty
// This allows a TTY to be used as a kernel console
impl ConsoleDriver for Tty {
    fn name(&self) -> &str {
        &self.name
    }

    /// Bytes straight to the hardware (no line discipline), LF as CR LF,
    /// then a wait until the transmitter is empty (Linux
    /// serial8250_console_write, pl011_console_write): what a console
    /// write prints is out before it returns
    fn write(&self, data: &[u8]) {
        self.driver.console_write(data);
    }

    fn flush(&self) {
        self.driver.flush();
    }

    fn kick(&self) {
        self.driver.console_kick();
    }

    fn tty(&'static self) -> Option<&'static Tty> {
        Some(self)
    }
}

/// Every tty (the serial ports')
pub fn all() -> &'static [&'static Tty] {
    crate::arch::serial_ttys()
}

/// How a file reached its tty (Linux tty_open)
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    /// The tty's own node (tty_open_by_driver): it may become the
    /// controlling tty
    Node,
    /// /dev/console (tty_open_by_driver via console_device): a hangup
    /// leaves the file be
    Console,
    /// /dev/tty, the controlling tty (tty_open_current_tty)
    Current,
    /// /dev/ptmx, Unix98 pty master (never becomes a controlling tty)
    Master,
}

/// An open file of a tty, its private data (Linux points the file at
/// the tty, tty_file_private): listed on the tty (`TtyFiles`) from its
/// open to its release
pub(crate) struct Redirect {
    tty: TtyRef,
    /// Opened through /dev/console (Linux redirected_tty_write): a
    /// hangup leaves it be
    console: bool,
    /// Hung up (Linux f_op = hung_up_tty_fops): set under `Tty.files`
    hung: AtomicBool,
    /// The file, recorded by its first fasync call (the file is in its
    /// final place by then), for a hangup to take it off the O_ASYNC
    /// list; null if it never armed
    file: AtomicPtr<File>,
    /// Pins the owning `.ko` module while this tty file stays open (including
    /// opens via `/dev/console` or `/dev/tty`).
    _mod_ref: Option<crate::module::ModuleRef>,
}

impl Redirect {
    /// The tty `file` was pointed at
    pub(crate) fn tty(file: &File) -> Result<TtyRef, KernelError> {
        file.private_ref::<Redirect>()
            .map(|r| r.tty.clone())
            .ok_or(KernelError::Io)
    }

    /// Open `tty` through `file`: list the file on the tty and point
    /// it there (Linux tty->count, tty_add_file), reached `via` its
    /// node, /dev/console or /dev/tty. The release of a file whose
    /// open failed before it was listed finds nothing to drop; one
    /// that failed later drops it as any release
    pub(crate) fn open(file: &File, tty: TtyRef, via: Via) -> Result<(), KernelError> {
        let mod_ref = match tty.owner() {
            Some(m) => Some(crate::module::try_module_get(&m).ok_or(KernelError::NoDevice)?),
            None => None,
        };
        let r = try_arc(Redirect {
            tty: tty.clone(),
            console: via == Via::Console,
            hung: AtomicBool::new(false),
            file: AtomicPtr::new(core::ptr::null_mut()),
            _mod_ref: mod_ref,
        })?;
        tty.opened(r, file, via)
    }

    /// The release of a file opened by `open` (Linux tty_release)
    pub(crate) fn release(file: &File) {
        if let Some(r) = file.private_arc::<Redirect>() {
            r.tty.release(&r);
        }
    }

    /// Take the file off `tty`'s O_ASYNC list (Linux __tty_hangup's
    /// __tty_fasync(-1, filp, 0)), under `Tty.files`
    fn fasync_off(&self, tty: &Tty) {
        let p = self.file.load(Ordering::Acquire);
        if p.is_null() {
            return;
        }
        // SAFETY: `p` is this file's address, taken in its fasync call
        // (made on the file in its final allocation); the file's
        // release unlists this Redirect under `Tty.files`, which the
        // caller holds with it listed, so the file is not yet released
        // and its memory is live
        let file = unsafe { &*p };
        let _ = fasync_helper(&tty.fasync, file, -1, false);
    }
}

/// The file was hung up (Linux tty_hung_up_p)
pub(crate) fn tty_hung_up_p(file: &File) -> bool {
    file.private_ref::<Redirect>()
        .is_some_and(|r| r.hung.load(Ordering::Acquire))
}

/// A static tty as a registered character device
struct TtyChar(&'static Tty);

impl CharDevice for TtyChar {
    fn name(&self) -> &str {
        &self.0.name
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        Redirect::open(file, TtyRef::Static(self.0), Via::Node)
    }

    fn release(&self, file: &File) {
        Redirect::release(file);
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        CharDevice::read(self.0, file, to)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        CharDevice::write(self.0, file, from)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        CharDevice::ioctl(self.0, file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        CharDevice::fasync(self.0, file, fd, on)
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        CharDevice::poll(self.0, file, pt)
    }
}

/// Initialize TTY character devices in the chardev registry
///
/// This registers serial TTYs for each architecture plus special devices
/// like /dev/console and /dev/tty.
/// Called from init_vfs() after heap is available.
pub fn init_tty_chardevs() {
    use crate::fs::chardev::{major, register_chardev};

    // The serial ports (Linux uart_register_driver), fed by per-port flip
    // work on SYSTEM_WQ
    flip::init();
    crate::console::init_null_console();
    vt::con_init();
    for &tty in crate::arch::serial_ttys() {
        tty.init_driver_termios();
        let _ = register_chardev(tty.dev, arc_nofail(TtyChar(tty)));
    }

    // Register /dev/tty (major 5, minor 0) - controlling terminal
    let tty_dev = arc_nofail(tty_dev::TtyCharDevice);
    let _ = register_chardev(DevId::new(major::TTYAUX, 0), tty_dev);

    // Register /dev/console (major 5, minor 1) - kernel console
    let console_dev = arc_nofail(console_dev::ConsoleCharDevice);
    let _ = register_chardev(DevId::new(major::TTYAUX, 1), console_dev);

    // Register /dev/ptmx (major 5, minor 2) - Unix98 pty multiplexer
    let ptmx_dev = arc_nofail(pty::PtmxCharDevice);
    let _ = register_chardev(DevId::new(major::TTYAUX, 2), ptmx_dev);

    TTY_CLASS.register();
    for (name, minor) in [("tty", 0), ("console", 1), ("ptmx", 2)] {
        let d = device_create(DeviceInfo {
            class: Some(&TTY_CLASS),
            devt: Some(DevId::new(major::TTYAUX, minor)),
            ..DeviceInfo::named(name)
        });
        if minor == 1
            && let Ok(d) = d
            && let Ok(a) =
                d.create_file(b"active", 0o444, crate::fs::kernfs::show(show_cons_active))
        {
            CONS_ACTIVE.call_once(|| a);
        }
    }
    vt::vty_init();
}

/// /sys/class/tty/console/active (spin::Once, set at boot)
static CONS_ACTIVE: spin::Once<Arc<crate::fs::kernfs::KNode>> = spin::Once::new();

/// Linux show_cons_active: the enabled consoles' ttys, last registered
/// first
fn show_cons_active(out: &mut crate::fs::kernfs::SysBuf) {
    let ttys = crate::console::console_ttys();
    let mut first = true;
    for t in ttys.iter().rev().flatten() {
        if !first {
            out.bytes(b" ");
        }
        out.bytes(t.name().as_bytes());
        first = false;
    }
    out.bytes(b"\n");
}

/// The console list changed: wake pollers of console/active (Linux
/// sysfs_notify in register_console/unregister_console)
pub fn console_active_changed() {
    if let Some(a) = CONS_ACTIVE.get() {
        a.notify();
    }
}

/// A dynamically allocated tty (`Arc<Tty>`) as a registered character device.
pub struct TtyCharDyn(pub Arc<Tty>);

impl CharDevice for TtyCharDyn {
    fn name(&self) -> &str {
        &self.0.name
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn owner(&self) -> Option<Arc<crate::module::Module>> {
        self.0.owner()
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        Redirect::open(file, TtyRef::Dyn(self.0.clone()), Via::Node)
    }

    fn release(&self, file: &File) {
        Redirect::release(file);
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        CharDevice::read(&*self.0, file, to)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        CharDevice::write(&*self.0, file, from)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        CharDevice::ioctl(&*self.0, file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        CharDevice::fasync(&*self.0, file, fd, on)
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        CharDevice::poll(&*self.0, file, pt)
    }
}

/// Wrapper implementing [`ConsoleDriver`] for a dynamically allocated [`Arc<Tty>`].
pub struct DynTtyConsole(pub Arc<Tty>);

impl ConsoleDriver for DynTtyConsole {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn write(&self, data: &[u8]) {
        self.0.driver.console_write(data);
    }

    fn flush(&self) {
        self.0.driver.flush();
    }

    fn kick(&self) {
        self.0.driver.console_kick();
    }

    fn tty_ref(&self) -> Option<TtyRef> {
        Some(TtyRef::Dyn(self.0.clone()))
    }
}

/// The class device of a dynamically allocated port's tty, below the port's device.
pub fn tty_register_device_dyn(tty: &Arc<Tty>, parent: &Arc<Device>) -> Option<Arc<Device>> {
    device_create(DeviceInfo {
        parent: Some(parent),
        class: Some(&TTY_CLASS),
        devt: Some(tty.dev),
        ..DeviceInfo::named(tty.name())
    })
    .ok()
}

/// Initialize a dynamically-bound tty's termios and register its character
/// device (used by pluggable drivers such as USB serial `ttyUSB0`).
pub fn register_tty_chardev(tty: &'static Tty) {
    tty.init_driver_termios();
    let _ = crate::fs::chardev::register_chardev(tty.dev, arc_nofail(TtyChar(tty)));
}

/// The class device of a port's tty, below the port's device (Linux
/// tty_port_register_device)
pub fn tty_register_device(tty: &'static Tty, parent: &Arc<Device>) -> Option<Arc<Device>> {
    device_create(DeviceInfo {
        parent: Some(parent),
        class: Some(&TTY_CLASS),
        devt: Some(tty.dev),
        ..DeviceInfo::named(tty.name())
    })
    .ok()
}

/// The tty class (Linux tty_class)
pub static TTY_CLASS: Class = Class::new("tty", Some(tty_devnode));

/// Linux tty_devnode: /dev/tty and /dev/ptmx are 0666
fn tty_devnode(d: &Device) -> Option<DevNode> {
    let dt = d.devt?;
    if dt.major == crate::fs::chardev::major::TTYAUX && (dt.minor == 0 || dt.minor == 2) {
        return Some(DevNode {
            name: alloc::string::String::from(&*d.name()),
            mode: 0o666,
        });
    }
    None
}

// =============================================================================
// vhangup syscall
// =============================================================================

/// vhangup(2): hang up the caller's controlling tty, if any (Linux
/// tty_vhangup_self); EPERM without CAP_SYS_TTY_CONFIG
pub fn sys_vhangup() -> crate::util::error::KernelResult<()> {
    use crate::task::{CAP_SYS_TTY_CONFIG, capable};
    if !capable(CAP_SYS_TTY_CONFIG) {
        return Err(KernelError::NotPermitted);
    }
    if let Some(tty) = jobctrl::current_tty() {
        tty.hangup(false);
    }
    Ok(())
}
