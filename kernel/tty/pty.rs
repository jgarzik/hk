//! Unix98 pseudo-terminals (Linux drivers/tty/pty.c)
//!
//! Opening `/dev/ptmx` (5:2) or `<devpts>/ptmx` allocates a new pty index in
//! the resolved `devpts` superblock, creates a linked `(master, slave)` pair
//! of `Tty`s, registers `/dev/pts/<N>` (136:N), and attaches the file to the
//! master end (`Via::Master`: never becomes a controlling tty).
//!
//! Data written to either side is pushed into the peer's flip buffer
//! (`tty::flip::receive_partial`), avoiding any cross-tty mutex nesting under
//! `output_lock`. The port's flip work on `SYSTEM_WQ` feeds the peer's `N_TTY`
//! line discipline and
//! wakes writers via `unthrottle` -> `peer.write_wakeup()`.
//!
//! Closing the last master fd marks `master_closed` under `files`/`port`, then
//! in `post_close()` (outside all `Tty` locks) kills `/dev/pts/<N>`, frees the
//! devpts index, and hangs up the slave. Closing the last slave fd sets
//! `TTY_OTHER_CLOSED` (`other_closed`) on the master under `files`/`port`,
//! then in `post_close()` synchronously flushes pending bytes into the
//! master's `N_TTY` buffer and wakes master readers/pollers.

use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Once;

use crate::fs::chardev::{CharDevice, DevId, major};
use crate::fs::flags::O_CLOEXEC;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::{File, Path};
use crate::io::poll::PollTable;
use crate::sync::Mutex;
use crate::uaccess::{ioctl_read, ioctl_write};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::ioctl::{TIOCGPTLCK, TIOCGPTN, TIOCGPTPEER, TIOCSPTLCK};
use super::{Redirect, Termios, Tty, TtyDriver, TtyRef, Via, flip};

/// Shared state of a Unix98 pty pair. Holds `Weak<Tty>` (never strong `Arc`)
/// to avoid reference cycles through `Tty.driver`. Frees its devpts index on
/// `Drop`, ensuring the index is not reused while either master or slave is
/// still open (Linux `pty_unix98_remove` / `devpts_kill_index`).
pub struct PtyPair {
    index: u32,
    /// Linux TTY_PTY_LOCK: starts locked until TIOCSPTLCK(0) (unlockpt)
    locked: AtomicBool,
    master_closed: AtomicBool,
    pool: Weak<crate::fs::filesystems::devpts::PtsIda>,
    /// Slave `(mnt, dentry)` path; keeps the devpts mount active while master
    /// is open and is dropped synchronously in master `post_close` (Linux
    /// `pts_mount` / `devpts_mntput`).
    peer_path: Mutex<Option<Path>>,
    master: Once<Weak<Tty>>,
    slave: Once<Weak<Tty>>,
}

impl Drop for PtyPair {
    fn drop(&mut self) {
        crate::fs::filesystems::devpts::pty_free_index(&self.pool, self.index);
    }
}

impl PtyPair {
    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }

    pub fn master(&self) -> Option<Arc<Tty>> {
        self.master.get().and_then(Weak::upgrade)
    }

    pub fn slave(&self) -> Option<Arc<Tty>> {
        self.slave.get().and_then(Weak::upgrade)
    }
}

/// Tag stored on `Tty.pty` identifying which end of a `PtyPair` this `Tty` is.
pub struct PtyEnd {
    pub pair: Arc<PtyPair>,
    pub is_master: bool,
}

impl PtyEnd {
    pub fn peer(&self) -> Option<Arc<Tty>> {
        if self.is_master {
            self.pair.slave()
        } else {
            self.pair.master()
        }
    }
}

/// `TtyDriver` for one side of a Unix98 pty pair.
struct PtyDriver {
    pair: Arc<PtyPair>,
    is_master: bool,
    stopped: AtomicBool,
}

impl PtyDriver {
    fn peer(&self) -> Option<Arc<Tty>> {
        if self.is_master {
            self.pair.slave()
        } else {
            self.pair.master()
        }
    }
}

impl TtyDriver for PtyDriver {
    fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
        if self.pair.master_closed.load(Ordering::Acquire) {
            return Err(KernelError::Io);
        }
        if self.stopped.load(Ordering::Acquire) || data.is_empty() {
            return Ok(0);
        }
        let Some(peer) = self.peer() else {
            return Err(KernelError::Io);
        };
        if !self.is_master && peer.io_error() {
            return Err(KernelError::Io);
        }
        Ok(flip::receive_partial(&peer, data))
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    fn start(&self) {
        self.stopped.store(false, Ordering::Release);
    }

    fn send_xchar(&self, tty: &Tty, ch: u8) {
        let _ = self.write(tty, &[ch]);
    }

    fn write_room(&self) -> usize {
        if self.pair.master_closed.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire) {
            return 0;
        }
        self.peer().map_or(0, |p| flip::room(&p))
    }

    fn chars_in_buffer(&self) -> usize {
        self.peer().map_or(0, |p| flip::len(&p))
    }

    fn unthrottle(&self, _tty: &Tty) {
        // Our flip buffer just drained; wake writers blocked on the peer side
        if let Some(peer) = self.peer() {
            peer.write_wakeup();
        }
    }

    fn activate(&self, _tty: &Tty, _admin: bool) -> Result<bool, KernelError> {
        if !self.is_master {
            if self.pair.master_closed.load(Ordering::Acquire) {
                return Err(KernelError::Io);
            }
            if let Some(master) = self.pair.master() {
                master.set_other_closed(false);
            }
        }
        Ok(true)
    }

    fn ioctl(&self, tty: &Tty, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        ioctl(tty, file, cmd, arg)
    }

    fn resize(&self, tty: &Tty, ws: super::termios::Winsize) -> Result<(), KernelError> {
        tty.do_resize(ws);
        if let Some(peer) = self.peer() {
            peer.do_resize(ws);
        }
        Ok(())
    }

    fn init_termios(&self) -> Termios {
        if self.is_master {
            Termios::pty_master()
        } else {
            Termios::cooked()
        }
    }

    fn set_termios(
        &self,
        _tty: &Tty,
        new: &mut super::termios::KTermios,
        _old: &super::termios::KTermios,
    ) {
        // Linux pty_set_termios: always 8-bit, no parity, receiver enabled
        new.c_cflag &= !(super::termios::CSIZE | super::termios::PARENB);
        new.c_cflag |= super::termios::CS8 | super::termios::CREAD;
    }

    fn shutdown(&self, down: bool, _drop_dtr: bool) {
        if !down {
            return;
        }
        // Only atomic state changes here (`files` and `port` are held).
        // Cross-tty hangup / devpts removal / flip flush run in `post_close`.
        if self.is_master {
            self.pair.master_closed.store(true, Ordering::Release);
        } else if let Some(master) = self.pair.master() {
            master.set_other_closed(true);
        }
    }

    fn post_close(&self) {
        if self.is_master {
            let slave = self.pair.slave();
            let path = self.pair.peer_path.lock().take();
            let dentry = path.as_ref().map(|p| p.dentry.clone());
            crate::fs::filesystems::devpts::pty_unlink(dentry);
            drop(path);
            if let Some(s) = slave {
                s.hangup(false);
            }
        } else if let Some(master) = self.pair.master() {
            // Flush any bytes the slave wrote before closing into master's
            // N_TTY buffer so master drains them before seeing EIO / POLLHUP.
            flip::flush_now(&master);
            master.wake_all();
        }
    }

    fn console_write(&self, _data: &[u8]) {}
}

/// Handle Unix98 pty ioctls (Linux pty_unix98_ioctl + ptm_open_peer)
pub(super) fn ioctl(tty: &Tty, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let Some(end) = tty.pty() else {
        return Err(KernelError::NotTty);
    };
    match cmd {
        TIOCGPTN => {
            if !end.is_master {
                return Err(KernelError::NotTty);
            }
            ioctl_read(arg, || Ok(end.pair.index()))
        }
        TIOCSPTLCK => {
            if !end.is_master {
                return Err(KernelError::NotTty);
            }
            ioctl_write::<i32>(arg, |v| {
                end.pair.locked.store(v != 0, Ordering::Release);
                Ok(())
            })
        }
        TIOCGPTLCK => {
            if !end.is_master {
                return Err(KernelError::NotTty);
            }
            ioctl_read(arg, || Ok(i32::from(end.pair.is_locked())))
        }
        TIOCGPTPEER => {
            if !end.is_master {
                return Err(KernelError::Io);
            }
            open_peer(file, &end.pair, arg as u32)
        }
        _ => Err(KernelError::NotTty),
    }
}

/// TIOCGPTPEER (Linux ptm_open_peer): open the slave end directly from the
/// master fd without path lookup or DAC checks on `/dev/pts/<N>`.
fn open_peer(_master_file: &File, pair: &Arc<PtyPair>, raw_flags: u32) -> Result<i64, KernelError> {
    if pair.master_closed.load(Ordering::Acquire) || pair.is_locked() {
        return Err(KernelError::Io);
    }
    let path = pair.peer_path.lock().clone().ok_or(KernelError::Io)?;
    let cloexec = if raw_flags & O_CLOEXEC != 0 {
        crate::task::FD_CLOEXEC
    } else {
        0
    };
    let slave_file = crate::fs::open::dentry_open_chrdev(&path, raw_flags)?;
    let fd = crate::fs::io::fd_install(slave_file, cloexec)?;
    Ok(i64::from(fd))
}

/// `/dev/ptmx` (5:2) character device (Linux ptmx_open)
pub struct PtmxCharDevice;

impl CharDevice for PtmxCharDevice {
    fn name(&self) -> &str {
        "ptmx"
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let (mnt, sb) = crate::fs::filesystems::devpts::resolve_sb(file)?;
        let (idx, pool) = crate::fs::filesystems::devpts::pty_alloc_index(&sb)?;
        // Once `pair` is built, its `Drop` owns freeing `idx`.
        let pair = match try_arc(PtyPair {
            index: idx,
            locked: AtomicBool::new(true),
            master_closed: AtomicBool::new(false),
            pool: pool.clone(),
            peer_path: Mutex::new(None),
            master: Once::new(),
            slave: Once::new(),
        }) {
            Ok(p) => p,
            Err(e) => {
                crate::fs::filesystems::devpts::pty_free_index(&pool, idx);
                return Err(e);
            }
        };

        let m_drv: Arc<dyn TtyDriver> = try_arc(PtyDriver {
            pair: pair.clone(),
            is_master: true,
            stopped: AtomicBool::new(false),
        })?;
        let s_drv: Arc<dyn TtyDriver> = try_arc(PtyDriver {
            pair: pair.clone(),
            is_master: false,
            stopped: AtomicBool::new(false),
        })?;
        let m_end = try_arc(PtyEnd {
            pair: pair.clone(),
            is_master: true,
        })?;
        let s_end = try_arc(PtyEnd {
            pair: pair.clone(),
            is_master: false,
        })?;

        let master = Tty::alloc_pty(
            "ptm",
            DevId::new(major::TTYAUX, 2),
            m_drv,
            Termios::pty_master(),
            m_end,
        )?;
        let slave = Tty::alloc_pty(
            "pts",
            crate::fs::filesystems::devpts::slave_dev_id(idx),
            s_drv,
            Termios::cooked(),
            s_end,
        )?;
        pair.master.call_once(|| Arc::downgrade(&master));
        pair.slave.call_once(|| Arc::downgrade(&slave));

        flip::register_dyn(&master)?;
        flip::register_dyn(&slave)?;

        let dentry = crate::fs::filesystems::devpts::pty_create_node(&sb, idx, &pair, &slave)?;
        *pair.peer_path.lock() = Some(Path::new(mnt, dentry));

        if let Err(e) = Redirect::open(file, TtyRef::Dyn(master), Via::Master) {
            pair.master_closed.store(true, Ordering::Release);
            let path = pair.peer_path.lock().take();
            let dentry = path.as_ref().map(|p| p.dentry.clone());
            crate::fs::filesystems::devpts::pty_unlink(dentry);
            drop(path);
            return Err(e);
        }
        Ok(())
    }

    fn release(&self, file: &File) {
        Redirect::release(file);
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::read(&*tty, file, to)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::write(&*tty, file, from)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::ioctl(&*tty, file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::fasync(&*t, file, fd, on),
            Err(e) => Some(Err(e)),
        }
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::poll(&*t, file, pt),
            Err(_) => crate::io::poll::POLLERR,
        }
    }
}

/// `/dev/pts/<N>` (136:N) character device (Linux pts_unix98_lookup + pty_open)
pub struct PtsCharDevice;

impl CharDevice for PtsCharDevice {
    fn name(&self) -> &str {
        "pts"
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::Io)?;
        let pair = crate::fs::filesystems::devpts::inode_pty(&inode).ok_or(KernelError::Io)?;
        if pair.master_closed.load(Ordering::Acquire) || pair.is_locked() {
            return Err(KernelError::Io);
        }
        let slave = pair.slave().ok_or(KernelError::Io)?;
        Redirect::open(file, TtyRef::Dyn(slave), Via::Node)
    }

    fn release(&self, file: &File) {
        Redirect::release(file);
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::read(&*tty, file, to)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::write(&*tty, file, from)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::ioctl(&*tty, file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::fasync(&*t, file, fd, on),
            Err(e) => Some(Err(e)),
        }
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::poll(&*t, file, pt),
            Err(_) => crate::io::poll::POLLERR,
        }
    }
}

static PTS_DEV: Once<Arc<dyn CharDevice>> = Once::new();

/// Singleton `/dev/pts/<N>` character device handler for major 136..=143
pub fn pts_chardev() -> Arc<dyn CharDevice> {
    PTS_DEV
        .call_once(|| crate::util::kalloc::arc_nofail(PtsCharDevice) as Arc<dyn CharDevice>)
        .clone()
}
