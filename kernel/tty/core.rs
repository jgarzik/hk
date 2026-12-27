//! Core `Tty` object, port state, CharDevice I/O, hangup, and `vhangup(2)`.

use alloc::borrow::Cow;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId};
use crate::fs::flags::O_NOCTTY;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::fasync::{
    FasyncList, POLL_IN, POLL_OUT, PidType, f_setown_pid, fasync_helper, kill_fasync,
};
use crate::io::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Spinlock};
use crate::task::pid::Pid;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::driver::TtyDriver;
use super::redirect::{Redirect, Via, tty_hung_up_p};
use super::termios::{HUPCL, IXON, KTermios, TOSTOP, Termios, Winsize};
use super::{flip, ioctl, jobctrl, n_tty, pty};

/// Writers are woken when fewer bytes than this are queued (Linux
/// `WAKEUP_CHARS`).
pub(super) use hk_abi::drv::HK_TTY_WAKEUP_CHARS as WAKEUP_CHARS;

/// `closing_wait` sentinel meaning do not wait for output to drain on
/// close (Linux `uapi/linux/serial.h`).
pub(super) const ASYNC_CLOSING_WAIT_NONE: u16 = 65535;

/// `struct serial_struct` (Linux `uapi/linux/serial.h`), `TIOCGSERIAL` and
/// `TIOCSSERIAL`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SerialStruct {
    pub type_: i32,
    pub line: i32,
    pub port: u32,
    pub irq: i32,
    pub flags: i32,
    pub xmit_fifo_size: i32,
    pub custom_divisor: i32,
    pub baud_base: i32,
    /// Centiseconds
    pub close_delay: u16,
    pub io_type: u8,
    pub reserved_char: u8,
    pub hub6: i32,
    /// Centiseconds; `ASYNC_CLOSING_WAIT_INF` or `ASYNC_CLOSING_WAIT_NONE`
    pub closing_wait: u16,
    pub closing_wait2: u16,
    pub(super) _pad0: u32,
    pub iomem_base: u64,
    pub iomem_reg_shift: u16,
    pub(super) _pad1: u16,
    pub port_high: u32,
    pub iomap_base: u64,
}
crate::pod!(SerialStruct {
    type_,
    line,
    port,
    irq,
    flags,
    xmit_fifo_size,
    custom_divisor,
    baud_base,
    close_delay,
    io_type,
    reserved_char,
    hub6,
    closing_wait,
    closing_wait2,
    _pad0,
    iomem_base,
    iomem_reg_shift,
    _pad1,
    port_high,
    iomap_base,
});

/// A port's state (Linux `struct tty_port`: `close_delay` and
/// `closing_wait` in ticks, set by `TIOCSSERIAL`; the `initialized` flag).
pub struct TtyPort {
    /// The port is up: from the open that activated it to the close,
    /// hangup or port move that took it down (Linux `TTY_PORT_INITIALIZED`).
    pub initialized: bool,
    /// Delay after a close with an open waiting for carrier (Linux
    /// `tty_port_close_end`; hk has no blocked opens, so it is only kept).
    pub close_delay: u32,
    /// How long a last close waits for output to drain; `0` for as long
    /// as it takes (`ASYNC_CLOSING_WAIT_INF`), `ASYNC_CLOSING_WAIT_NONE`
    /// for not at all.
    pub closing_wait: u32,
}

impl TtyPort {
    /// Linux `tty_port_init`: `close_delay` 0.5 s, `closing_wait` 30 s.
    pub(super) const fn new() -> Self {
        Self {
            initialized: false,
            close_delay: (50 * 1000 / 100 / crate::task::sched::TICK_MS) as u32,
            closing_wait: (3000 * 1000 / 100 / crate::task::sched::TICK_MS) as u32,
        }
    }
}

/// A tty's open files (Linux `tty->count` and `tty_files`) and its port's
/// opens (Linux `port->count`: not those a hangup took away).
struct TtyFiles {
    list: Vec<Arc<Redirect>>,
    port_count: usize,
    /// Hung up, not opened since (Linux `TTY_HUPPED`).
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

/// Output flow control (Linux `tty->flow`).
struct Flow {
    /// Output is stopped.
    stopped: bool,
    /// ... by `TCOOFF`, which only `TCOON` undoes.
    tco_stopped: bool,
}

/// Job control state (Linux `tty->ctrl` and `winsize`).
pub(super) struct TtyCtrl {
    /// Window size.
    pub(super) winsize: Winsize,
    /// The session whose controlling tty this is.
    pub(super) session: Option<Arc<Pid>>,
    /// Foreground process group.
    pub(super) pgrp: Option<Arc<Pid>>,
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

/// TTY device instance.
///
/// Combines the driver, line discipline, and termios into a single
/// device that can be accessed via the character device interface.
/// All large internal buffers (`NTtyData`, `Flip`, `DrainBuf`) are heap-boxed
/// so `Tty` stays small (< 1 KiB) and constructs cleanly in safe Rust.
pub struct Tty {
    /// Device name (e.g., `"ttyS0"`, `"ttyUSB0"`).
    name: Cow<'static, str>,
    /// Device number (`/dev` node).
    dev: DevId,
    /// Terminal settings.
    pub termios: Spinlock<KTermios>,
    /// Locked termios bitmask (Linux `tty->termios_locked`, `TIOCGLCKTRMIOS`/`TIOCSLCKTRMIOS`).
    termios_locked: Spinlock<Termios>,
    /// Hardware or virtual driver.
    pub(super) driver: Arc<dyn TtyDriver>,
    /// N_TTY input state (sleeping: Linux `termios_rwsem`'s role for the
    /// line discipline; input echoes and signals under it).
    pub(super) ldata: crate::sync::Mutex<n_tty::NTtyData>,
    /// `ldata`'s heads, for poll and readers' wait conditions without it.
    pub(super) avail: n_tty::Avail,
    /// Bytes from the driver's interrupt handler.
    pub(super) flip: IrqSpinlock<flip::Flip>,
    /// Per-port flip work item on `SYSTEM_UNBOUND_WQ` (Linux `tty_bufhead.work`).
    pub(super) flip_work: spin::Once<Arc<IrqSpinlock<crate::task::workqueue::Work>>>,
    /// Hangup work item on `SYSTEM_WQ` (Linux `tty->hangup_work`).
    pub(super) hangup_work: spin::Once<Arc<IrqSpinlock<crate::task::workqueue::Work>>>,
    /// Serializes feeding the flip buffer to the line discipline with
    /// input flushes (Linux `tty_bufhead.lock`, a mutex) and owns the
    /// `FLIP_SIZE` drain scratch buffer off the kernel stack.
    pub(super) buf_lock: crate::sync::Mutex<flip::DrainBuf>,
    /// Readers and pollers wait here for input (Linux `read_wait`).
    pub(super) read_wait: WaitQueue,
    /// Writers, pollers and `tcdrain` wait here for the driver's room
    /// (Linux `write_wait`).
    pub(super) write_wait: WaitQueue,
    /// One reader at a time, so a canonical line goes whole to one
    /// reader though it is copied out in pieces (Linux
    /// `n_tty_data.atomic_read_lock`).
    pub(super) read_lock: crate::sync::Mutex<()>,
    /// One writer at a time, held across a whole `write(2)` so another's
    /// bytes never land inside it (Linux `tty->atomic_write_lock`).
    write_lock: crate::sync::Mutex<()>,
    /// Serializes N_TTY output with its echo, so a byte pair (`CR NL`)
    /// checked for room goes out whole (Linux `n_tty_data.output_lock`).
    pub(super) output_lock: crate::sync::Mutex<()>,
    /// Session, foreground group, window size.
    pub(super) ctrl: Spinlock<TtyCtrl>,
    /// `O_ASYNC` files (Linux `tty->fasync`).
    pub(super) fasync: FasyncList,
    /// Output flow control (Linux `tty->flow`, under `flow.lock`).
    flow: Spinlock<Flow>,
    /// The driver is throttled (Linux `TTY_THROTTLED` under `throttle_mutex`).
    throttle: crate::sync::Mutex<bool>,
    /// A last close is draining output: input only does flow control
    /// (Linux `tty->closing`).
    pub(super) closing: AtomicBool,
    /// A write could not finish with `O_ASYNC` files listening: the next
    /// wakeup sends them `SIGIO` (Linux `TTY_DO_WRITE_WAKEUP`).
    do_write_wakeup: AtomicBool,
    /// That `SIGIO` is due from an interrupt handler: the flip work sends it.
    wakeup_due: AtomicBool,
    /// A carrier-loss (DCD drop) hangup is due from IRQ/modem status: the
    /// hangup work runs `hangup(false)` in thread context with no lock held
    /// (Linux `tty_hangup` via `system_wq`).
    hangup_due: AtomicBool,
    /// Open files and the port's opens (Linux `tty_lock`: `tty->count`,
    /// `tty_files`, `port->count`): held across an open, a release (the
    /// port's last close drains output) and a hangup.
    files: crate::sync::Mutex<TtyFiles>,
    /// Lock-free count of open files on this tty (mirrors `files.list.len()`).
    open_count: AtomicU32,
    /// Exclusive mode: a reopen without `CAP_SYS_ADMIN` is `EBUSY` (Linux
    /// `TTY_EXCLUSIVE`, `TIOCEXCL`); set and cleared by ioctl with no lock,
    /// tested by an open and cleared by the last release under `files`.
    exclusive: AtomicBool,
    /// A hangup is under way: readers stop (Linux `TTY_HUPPING`).
    hupping: AtomicBool,
    /// The port is down or failed to come up: read, write and the
    /// hardware ioctls fail with `EIO` (Linux `TTY_IO_ERROR`); an open of
    /// a port that is down clears it, as does the last release (Linux
    /// frees the `tty_struct`).
    io_error: AtomicBool,
    /// Port state (Linux `tty_port`, under `port->mutex`).
    pub(super) port: crate::sync::Mutex<TtyPort>,
    /// Peer side of a pty closed (Linux `TTY_OTHER_CLOSED`).
    other_closed: AtomicBool,
    /// Unix98 pty end descriptor (`None` for hardware ttys).
    pty: Option<Arc<pty::PtyEnd>>,
    /// Owning loadable module (for dynamically registered module ttys such as `ftdi_sio`).
    /// Placed last so `driver` (`ModTtyDriver` / `drop_ctx`) drops before `Arc<Module>` unmaps `.ko`.
    owner: Option<Arc<crate::module::Module>>,
}

// Keep `Tty` small so safe heap construction never pressures the kernel stack.
#[cfg(not(feature = "lockdep"))]
const _: () = assert!(core::mem::size_of::<Tty>() <= 1024);
#[cfg(feature = "lockdep")]
const _: () = assert!(core::mem::size_of::<Tty>() <= 2048);

impl Tty {
    /// Allocate a boot-time or test TTY as an [`Arc<Tty>`] and initialize its
    /// flip work item. Panics only on out-of-memory during boot.
    pub fn new_arc(name: &'static str, dev: DevId, driver: Arc<dyn TtyDriver>) -> Arc<Self> {
        Self::alloc_dyn(name, dev, driver, None).expect("Tty::new_arc: OOM")
    }

    /// Allocate one end of a Unix98 pty pair on the heap.
    pub fn alloc_pty(
        name: &'static str,
        dev: DevId,
        driver: Arc<dyn TtyDriver>,
        termios: Termios,
        end: Arc<pty::PtyEnd>,
    ) -> Result<Arc<Self>, KernelError> {
        let mut port = TtyPort::new();
        port.closing_wait = u32::from(ASYNC_CLOSING_WAIT_NONE);
        Self::try_new(
            Cow::Borrowed(name),
            dev,
            driver,
            termios,
            Some(end),
            port,
            None,
        )
    }

    /// Allocate a hardware, VT, or loadable-module TTY on the heap using the
    /// driver's `init_termios()`, and initialize its per-port flip work item.
    pub fn alloc_dyn(
        name: impl Into<Cow<'static, str>>,
        dev: DevId,
        driver: Arc<dyn TtyDriver>,
        owner: Option<Arc<crate::module::Module>>,
    ) -> Result<Arc<Self>, KernelError> {
        let termios = driver.init_termios();
        let tty = Self::try_new(
            name.into(),
            dev,
            driver,
            termios,
            None,
            TtyPort::new(),
            owner,
        )?;
        flip::register(&tty)?;
        Ok(tty)
    }

    fn try_new(
        name: Cow<'static, str>,
        dev: DevId,
        driver: Arc<dyn TtyDriver>,
        termios: Termios,
        pty: Option<Arc<pty::PtyEnd>>,
        port: TtyPort,
        owner: Option<Arc<crate::module::Module>>,
    ) -> Result<Arc<Self>, KernelError> {
        let icanon = termios.c_lflag & super::termios::ICANON != 0;
        let ldata = n_tty::NTtyData::try_new(icanon)?;
        let flip = flip::Flip::try_new()?;
        let drain = flip::DrainBuf::try_new()?;
        try_arc(Self {
            name,
            dev,
            termios: Spinlock::new(KTermios::from_termios(termios)),
            termios_locked: Spinlock::new(Termios::zero()),
            driver,
            ldata: crate::sync::Mutex::new(ldata),
            avail: n_tty::Avail::with_icanon(icanon),
            flip: IrqSpinlock::new(flip),
            flip_work: spin::Once::new(),
            hangup_work: spin::Once::new(),
            buf_lock: crate::sync::Mutex::new(drain),
            read_wait: WaitQueue::new(),
            write_wait: WaitQueue::new(),
            read_lock: crate::sync::Mutex::new(()),
            write_lock: crate::sync::Mutex::new(()),
            output_lock: crate::sync::Mutex::new(()),
            ctrl: Spinlock::new(TtyCtrl::new()),
            fasync: FasyncList::new(),
            flow: Spinlock::new(Flow {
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
            owner,
        })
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

    /// Unix98 pty end info, if this tty is a pty master or slave.
    pub fn pty(&self) -> Option<&Arc<pty::PtyEnd>> {
        self.pty.as_ref()
    }

    /// True if this tty is a Unix98 pty master (never a controlling tty).
    pub fn is_pty_master(&self) -> bool {
        self.pty.as_ref().is_some_and(|e| e.is_master)
    }

    /// Set or clear Linux `TTY_OTHER_CLOSED`.
    pub fn set_other_closed(&self, on: bool) {
        self.other_closed.store(on, Ordering::Release);
    }

    /// Peer side of a pty closed (Linux `TTY_OTHER_CLOSED`).
    pub fn other_closed(&self) -> bool {
        self.other_closed.load(Ordering::Acquire)
    }

    /// Wake both readers/pollers and writers.
    pub fn wake_all(&self) {
        self.read_wait.wake_all();
        self.write_wait.wake_all();
    }

    /// Mark the tty's I/O failing or not (Linux `TTY_IO_ERROR`).
    pub fn set_io_error(&self, on: bool) {
        self.io_error.store(on, Ordering::Release);
    }

    /// The tty's I/O fails (Linux `tty_io_error`).
    pub fn io_error(&self) -> bool {
        self.io_error.load(Ordering::Acquire)
    }

    /// Set or clear exclusive mode (Linux `TIOCEXCL`, `TIOCNXCL`).
    pub fn set_exclusive(&self, on: bool) {
        self.exclusive.store(on, Ordering::Release);
    }

    /// In exclusive mode (Linux `TIOCGEXCL`).
    pub fn exclusive(&self) -> bool {
        self.exclusive.load(Ordering::Acquire)
    }

    /// Device name (`/dev` node).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Device number.
    pub fn dev(&self) -> DevId {
        self.dev
    }

    /// Take the write lock (Linux `tty_write_lock`): `EAGAIN` if taken and
    /// `O_NONBLOCK`, else a signal ends the wait.
    fn lock_write(&self, file: &File) -> Result<crate::sync::MutexGuard<'_, ()>, KernelError> {
        if file.get_flags() & crate::fs::flags::O_NONBLOCK != 0 {
            self.write_lock.try_lock().ok_or(KernelError::WouldBlock)
        } else {
            self.write_lock.lock_interruptible()
        }
    }

    /// Write directly to driver (bypassing line discipline): the count it took.
    pub fn driver_write(&self, data: &[u8]) -> Result<usize, KernelError> {
        self.driver.write(self, data)
    }

    /// Linux `__stop_tty`, under `flow`.
    fn stop_locked(&self, f: &mut Flow) {
        if f.stopped {
            return;
        }
        f.stopped = true;
        self.driver.stop();
    }

    /// Linux `__start_tty`, under `flow`: true if writers are to be woken
    /// (Linux `tty_wakeup` there; here after `flow` is released).
    fn start_locked(&self, f: &mut Flow) -> bool {
        if !f.stopped || f.tco_stopped {
            return false;
        }
        f.stopped = false;
        self.driver.start();
        true
    }

    /// Stop output (Linux `stop_tty`): a STOP character under `IXON`.
    pub(crate) fn stop_tty(&self) {
        let mut f = self.flow.lock();
        self.stop_locked(&mut f);
    }

    /// Restart output unless `TCOOFF` holds it, waking writers (Linux `start_tty`).
    pub(crate) fn start_tty(&self) {
        let wake = {
            let mut f = self.flow.lock();
            self.start_locked(&mut f)
        };
        if wake {
            self.write_wakeup();
        }
    }

    /// Output is stopped, not by `TCOOFF` (`IXANY`'s test: Linux
    /// `flow.stopped && !flow.tco_stopped`).
    pub(crate) fn stopped_by_input(&self) -> bool {
        let f = self.flow.lock();
        f.stopped && !f.tco_stopped
    }

    /// Throttle the driver once (Linux `tty_throttle_safe`).
    pub(crate) fn throttle(&self) {
        let mut th = self.throttle.lock();
        if !*th {
            *th = true;
            self.driver.throttle(self);
        }
    }

    /// True if the driver is currently throttled.
    pub(crate) fn is_throttled(&self) -> bool {
        *self.throttle.lock()
    }

    /// Unthrottle a throttled driver (Linux `tty_unthrottle_safe`).
    pub(crate) fn unthrottle(&self) {
        let mut th = self.throttle.lock();
        if *th {
            *th = false;
            self.driver.unthrottle(self);
        }
    }

    /// `TCOOFF` (Linux `n_tty_ioctl_helper`'s `TCXONC`): output stops until `TCOON`.
    pub fn tcooff(&self) {
        let mut f = self.flow.lock();
        if !f.tco_stopped {
            f.tco_stopped = true;
            self.stop_locked(&mut f);
        }
    }

    /// `TCOON`: output restarts, writers are woken.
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

    /// Send `ch` ahead of queued output (Linux `tty_send_xchar` through
    /// the driver's `send_xchar`, under `termios_rwsem`: `ldata` here).
    pub fn send_xchar(&self, ch: u8) {
        let _ld = n_tty::ldata(self);
        self.driver.send_xchar(self, ch);
    }

    /// Bytes the driver takes now (Linux `tty_write_room`).
    pub fn write_room(&self) -> usize {
        self.driver.write_room()
    }

    /// The driver has room again or sent everything (Linux `tty_wakeup`):
    /// the line discipline's write wakeup if a write asked for it, then
    /// writers, pollers and `tcdrain` woken; any context, no port lock
    /// held. Signals cannot be sent from an interrupt handler, so there
    /// the port's flip work sends the `SIGIO`.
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

    /// N_TTY's write wakeup (Linux `n_tty_write_wakeup`): `SIGIO POLL_OUT`
    /// to the `O_ASYNC` files, once per write that asked.
    fn ldisc_write_wakeup(&self) {
        self.do_write_wakeup.store(false, Ordering::Release);
        kill_fasync(&self.fasync, crate::signal::SIGIO, POLL_OUT);
    }

    /// Flip work: a write wakeup due from an interrupt handler.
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
    /// thread context via this tty's hangup work (Linux `uart_handle_dcd_change`
    /// -> `tty_hangup`). Safe from IRQ context; caller must hold no tty/port lock.
    pub fn carrier_lost(&self) {
        self.hangup_due.store(true, Ordering::Release);
        flip::kick_hangup(self);
    }

    /// Hangup work: execute a deferred carrier-loss hangup with no lock held.
    pub(crate) fn deferred_hangup(&self) {
        if self.hangup_due.swap(false, Ordering::AcqRel) {
            self.hangup(false);
        }
    }

    pub(super) fn has_hangup_due(&self) -> bool {
        self.hangup_due.load(Ordering::Acquire)
    }

    /// A write stopped short (Linux `n_tty_write`'s `break_out`): with
    /// `O_ASYNC` files listening, the next wakeup signals them.
    pub(crate) fn want_write_wakeup(&self) {
        if self.fasync.armed() {
            self.do_write_wakeup.store(true, Ordering::Release);
        }
    }

    /// Sleep until the driver takes `n` bytes or `hung` (Linux
    /// `n_tty_write`'s wait on `write_wait`): `EAGAIN` if `nonblock`,
    /// `ERESTARTSYS` on a signal.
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

    /// A hangup is under way (Linux `TTY_HUPPING`).
    pub(crate) fn hupping(&self) -> bool {
        self.hupping.load(Ordering::Acquire)
    }

    // Methods for ioctl support

    /// Get a copy of the termios structure.
    pub fn get_termios(&self) -> KTermios {
        *self.termios.lock()
    }

    /// Overwrite `termios` directly (leaf spinlock; used by `UartPort::port_startup`
    /// under `port` mutex, where `ldata` must not be taken).
    pub(crate) fn store_termios_raw(&self, termios: KTermios) {
        *self.termios.lock() = termios;
    }

    /// Get the locked termios bitmask (Linux `copy_termios_locked`).
    pub fn get_termios_locked(&self) -> Termios {
        *self.termios_locked.lock()
    }

    /// Set the locked termios bitmask (Linux `TIOCSLCKTRMIOS` under `termios_rwsem`).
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
        new.c_cflag ^= (new.c_cflag ^ old.c_cflag) & super::termios::ADDRB;
        self.driver.set_termios(self, &mut new, &old);
        *self.termios.lock() = new;
        let canon = new.c_lflag & super::termios::ICANON != 0;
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

    /// Change `CLOCAL` soft-carrier flag and notify the driver (Linux
    /// `tty_change_softcar`).
    pub fn change_softcar(&self, enable: bool) -> Result<(), KernelError> {
        let bit = if enable { super::termios::CLOCAL } else { 0 };
        let _ld = n_tty::ldata(self);
        let old = *self.termios.lock();
        let mut new = old;
        new.c_cflag = (new.c_cflag & !super::termios::CLOCAL) | bit;
        self.driver.set_termios(self, &mut new, &old);
        *self.termios.lock() = new;
        if new.c_cflag & super::termios::CLOCAL != bit {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Get the window size.
    pub fn get_winsize(&self) -> Winsize {
        self.ctrl.lock().winsize
    }

    /// Update this tty's own window size and signal its foreground pgrp
    /// (Linux `tty_do_resize`).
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

    /// Bytes a read can return (`TIOCINQ`).
    pub fn bytes_available(&self) -> usize {
        n_tty::ldata(self).inq()
    }

    /// The foreground process group.
    pub fn pgrp(&self) -> Option<Arc<Pid>> {
        self.ctrl.lock().pgrp.clone()
    }

    /// Linux `__tty_fasync`: a newly armed file without an owner gets the
    /// foreground group, or the caller's process when there is none.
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
                let me = crate::task::current::current_tid();
                let pid = u32::try_from(me)
                    .ok()
                    .and_then(|n| crate::task::pid::find_pid(crate::ns::init_pid_ns(), n))
                    .ok_or(KernelError::NoProcess)?;
                (pid, PidType::Tgid)
            }
        };
        f_setown_pid(file, pid, kind, false)
    }

    /// `SIGIO` for input to the `O_ASYNC` files (Linux `n_tty`'s `kill_fasync`
    /// `POLL_IN`), under `ldata` (Linux: under `termios_rwsem`).
    pub(crate) fn kill_input(&self) {
        kill_fasync(&self.fasync, crate::signal::SIGIO, POLL_IN);
    }

    /// Wait for output to be sent (Linux `tty_wait_until_sent`): the
    /// queue empty, then the transmitter; a signal or `timeout` ticks
    /// (`0`: none) end the wait.
    pub fn wait_until_sent(&self, timeout: u64) {
        let t = if timeout == 0 {
            crate::task::sched::MAX_SCHEDULE_TIMEOUT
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

    /// A file opened the tty (Linux `tty_open`: `tty_reopen`'s `tty->count`,
    /// `tty_add_file`, the port's open, `TTY_HUPPED` cleared, under
    /// `tty_lock`); then it may become the controlling tty. In exclusive
    /// mode a reopen, by any path, needs `CAP_SYS_ADMIN` (Linux
    /// `tty_reopen`: `EBUSY`), the file left unlisted and not pointed at
    /// the tty. If port activation fails, `opened` drops `files` and calls
    /// `self.release(&r)` itself before returning the error (Linux
    /// `tty_open` calls `tty_release`), because `File::__fput` invokes
    /// `FileOps::release` only once `FMode::OPENED` is set.
    pub(super) fn opened(
        &self,
        r: Arc<Redirect>,
        file: &File,
        via: Via,
    ) -> Result<(), KernelError> {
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
        f.list.push(r.clone());
        self.open_count
            .store(f.list.len() as u32, Ordering::Release);
        f.port_count += 1;
        if let Err(e) = self.port_open() {
            drop(f);
            self.release(&r);
            return Err(e);
        }
        f.hupped = false;
        if via == Via::Node && file.get_flags() & O_NOCTTY == 0 {
            jobctrl::open_set_tty(tty, file);
        }
        Ok(())
    }

    /// The port's part of an open (Linux `tty_port_open`): a port that is
    /// not up is brought up, the tty's I/O error cleared first (and set
    /// again if it does not come up); under `files`.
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

    /// A file of the tty is released (Linux `tty_release`). The port's
    /// last open closes it (`uart_close` -> `tty_port_close`), unless a
    /// hangup took this file's open away; the tty's last file makes it
    /// start afresh, as Linux frees the `tty_struct`: flow control, the
    /// write wakeup, input and the controlling session go; termios
    /// stays (the driver's saved termios).
    pub(super) fn release(&self, r: &Arc<Redirect>) {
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

    /// The port's last close (Linux `tty_port_close_start`,
    /// `tty_port_shutdown`): output stopped by `TCOOFF` is dropped, the
    /// rest drains for up to `closing_wait` (none: not at all; `0`: as long
    /// as it takes), input is dropped, then the port shuts down unless
    /// it is a console.
    fn close_port(&self) {
        self.closing.store(true, Ordering::Release);
        let tco = self.flow.lock().tco_stopped;
        if tco {
            self.flush_output();
        }
        let wait = self.port.lock().closing_wait;
        if wait != u32::from(ASYNC_CLOSING_WAIT_NONE) {
            self.wait_until_sent(u64::from(wait));
        }
        self.flush_input();
        let console = crate::printk::console::console_ttys()
            .iter()
            .flatten()
            .any(|t| core::ptr::eq(Arc::as_ptr(t), self));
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

    /// The port's device goes (Linux `serial_core_remove_one_port`,
    /// after the hangup and `unregister_console`): a port still up, kept
    /// so by `/dev/console` files a hangup leaves alone, goes down
    /// without a tty (`uart_shutdown(NULL)`): those files' writes take
    /// nothing from now on, and their I/O error is not set.
    #[cfg_attr(
        all(target_arch = "aarch64", not(test)),
        expect(dead_code, reason = "x86-64 only")
    )]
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

    /// The port's device comes (again) (Linux `serial_core_add_one_port`:
    /// `state->uart_port` set under `port->mutex`).
    #[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
    pub fn port_add(&self) {
        let _port = self.port.lock();
        self.driver.detach(false);
    }

    /// `TIOCGSERIAL` (Linux `tty_tiocgserial`).
    pub fn get_serial(&self) -> Result<SerialStruct, KernelError> {
        self.driver.get_serial(&self.port.lock())
    }

    /// `TIOCSSERIAL` (Linux `tty_set_serial` -> `uart_set_info_user`): under
    /// the files (Linux `tty_port_users` under `port->mutex`), `ldata`
    /// (`termios_rwsem`, write) and the port mutex.
    pub fn set_serial(&self, ss: &SerialStruct) -> Result<(), KernelError> {
        let f = self.files.lock();
        let _ld = n_tty::ldata(self);
        let mut port = self.port.lock();
        self.driver.set_serial(self, &mut port, ss, f.port_count)
    }

    /// Hang the tty up (Linux `__tty_hangup`; `exit_session`: its session
    /// leader is exiting, `tty_vhangup_session`). Its files except those of
    /// `/dev/console` become hung up (Linux `hung_up_tty_fops`: read 0,
    /// write `EIO`, poll `POLLHUP`, ioctl `EIO`) and leave the `O_ASYNC` list;
    /// the session leader gets `SIGHUP` and `SIGCONT` (and with
    /// `exit_session` the foreground group `SIGHUP`); input and output
    /// are flushed and the line discipline starts afresh; the tty has
    /// no session any more. With a `/dev/console` file open the port
    /// stays open (Linux closes it once per hung file), else it is hung
    /// up (`uart_hangup`) and has no opens left.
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

    /// Bytes queued for the hardware (Linux `tty_chars_in_buffer`).
    pub fn chars_in_buffer(&self) -> usize {
        self.driver.chars_in_buffer()
    }

    /// Drop all received input, the flip buffer's too (Linux
    /// `tty_buffer_flush`): under `buf_lock`, so bytes being fed to the line
    /// discipline are not added after the flush.
    pub fn flush_input(&self) {
        let _b = self.buf_lock.lock();
        self.flip.lock().clear();
        n_tty::ldata(self).reset();
    }

    /// Drop the queued output (Linux `tty_driver_flush_buffer`), waking writers.
    pub fn flush_output(&self) {
        self.driver.flush_buffer();
        self.write_wakeup();
    }
}

/// The tty's side of its nodes' operations (`TtyCharNode` calls these
/// with the tty a file was pointed at). It is not a char device by
/// itself: its poll is [`Tty::poll`], which takes the tty borrowed from
/// the file.
impl CharDevice for Tty {
    /// A background reader gets `SIGTTIN` (Linux `job_control`); a hung up
    /// file reads end of file (Linux `hung_up_tty_read`).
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

    /// Under the write lock to the end (Linux `iterate_tty_write`); with
    /// `TOSTOP` a background writer gets `SIGTTOU` (Linux `n_tty_write`); a
    /// hung up file `EIO` (Linux `hung_up_tty_write`).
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

    /// A hung up file: `ENOTTY` for `TIOCSPGRP`, else `EIO` (Linux
    /// `hung_up_tty_ioctl`).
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

    /// A hung up file: `ENOTTY` (Linux `hung_up_tty_fasync`).
    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        if tty_hung_up_p(file) {
            return Some(Err(KernelError::NotTty));
        }
        Some(self.tty_fasync(file, fd, on))
    }
}

impl Tty {
    /// Writable while the driver has room and little queued (Linux
    /// `n_tty_poll`); a hung up file is everything (Linux
    /// `hung_up_tty_poll`).
    ///
    /// `self` is borrowed for `'f` from the file's `Redirect`, which holds
    /// the tty: its queues live while the file does.
    pub(super) fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        if tty_hung_up_p(file) {
            return POLLIN | POLLOUT | POLLERR | POLLHUP | POLLRDNORM | POLLWRNORM;
        }
        if let Some(pt) = pt {
            pt.poll_wait(&self.read_wait);
            pt.poll_wait(&self.write_wait);
        }
        let mut mask = 0;
        // Input still in the port's buffer goes to the line discipline
        // before the answer (Linux n_tty_poll: tty_buffer_flush_work)
        if n_tty::poll_in(self) || {
            flip::flush_work(self);
            n_tty::poll_in(self)
        } {
            mask |= POLLIN | POLLRDNORM;
        }
        // The hangup and the output room are read after the wait for
        // the buffer work, as Linux n_tty_poll reads them: a hangup that
        // came meanwhile is reported, not a writable tty
        if self.other_closed() || tty_hung_up_p(file) {
            mask |= POLLHUP;
        }
        if self.chars_in_buffer() < WAKEUP_CHARS && self.write_room() > 0 {
            mask |= POLLOUT | POLLWRNORM;
        }
        mask
    }
}

/// `vhangup(2)`: hang up the caller's controlling tty, if any (Linux
/// `tty_vhangup_self`); `EPERM` without `CAP_SYS_TTY_CONFIG`.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::dentry::{Dentry, DentryRef};
    use crate::fs::inode::{Inode, InodeMode, NULL_INODE_OPS};
    use crate::time::Timespec;
    use core::sync::atomic::AtomicUsize;

    struct FailActivateDriver {
        installs: AtomicUsize,
        uninstalls: AtomicUsize,
    }

    impl TtyDriver for FailActivateDriver {
        fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
            Ok(data.len())
        }
        fn send_xchar(&self, _tty: &Tty, _ch: u8) {}
        fn console_write(&self, _data: &[u8]) {}
        fn install(&self, _tty: &Tty) -> Result<(), KernelError> {
            self.installs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn uninstall(&self, _tty: &Tty) {
            self.uninstalls.fetch_add(1, Ordering::SeqCst);
        }
        fn activate(&self, _tty: &Tty, _admin: bool) -> Result<bool, KernelError> {
            Err(KernelError::NoDeviceOrAddress)
        }
    }

    /// Regression test: if `port_open` (`driver.activate`) fails inside
    /// `Tty::opened`, `opened` must release the `Redirect` itself so
    /// `open_count`, `port_count`, `files.list`, and `driver.uninstall` all
    /// roll back cleanly (since `File::__fput` skips `release` when
    /// `FMode::OPENED` is unset).
    #[test]
    fn failed_port_open_releases_redirect_and_uninstalls() {
        let drv = Arc::new(FailActivateDriver {
            installs: AtomicUsize::new(0),
            uninstalls: AtomicUsize::new(0),
        });
        let tty = Tty::new_arc("test0", DevId::new(4, 64), drv.clone());
        let inode = Inode::alloc(Inode::new(
            200,
            InodeMode::chardev(0o600),
            0,
            0,
            0,
            Timespec::ZERO,
            None,
            &NULL_INODE_OPS,
        ))
        .expect("alloc test tty inode");
        let dentry = DentryRef::new(Dentry::new_root(inode, alloc::sync::Weak::new())).unwrap();
        let file = File::try_alloc(
            dentry,
            None,
            crate::fs::file::flags::O_RDWR,
            &crate::fs::file::CHAR_FILE_OPS,
        )
        .expect("alloc test FileRef");

        let err = Redirect::open(&file, tty.clone(), Via::Node).unwrap_err();
        assert_eq!(err, KernelError::NoDeviceOrAddress);

        let weak_redirect = Arc::downgrade(
            &file
                .private_arc::<Redirect>()
                .expect("file.private holds Redirect until file drops"),
        );

        assert_eq!(drv.installs.load(Ordering::SeqCst), 1);
        assert_eq!(drv.uninstalls.load(Ordering::SeqCst), 1);
        assert_eq!(tty.open_count.load(Ordering::Acquire), 0);
        {
            let f = tty.files.lock();
            assert!(f.list.is_empty());
            assert_eq!(f.port_count, 0);
        }
        // Close `file` synchronously (with `FMode::OPENED` never set, so
        // `FileOps::release` does not run): `Redirect` must not be pinned by
        // `tty.files.list` and must free immediately.
        crate::fs::file::fput_close_sync(file);
        assert!(
            weak_redirect.upgrade().is_none(),
            "failed tty open leaked Redirect"
        );
    }
}
