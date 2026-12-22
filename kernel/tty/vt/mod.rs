//! Virtual Terminal Subsystem (`tty/vt/`, Linux `drivers/tty/vt/`).
//!
//! Provides 63 virtual consoles (`/dev/tty1..tty63`, major 4, minors 1..=63),
//! `/dev/tty0` (major 4, minor 0, following the current foreground console),
//! the `Consw` renderer interface (`dummycon`, and later `vgacon`/`fbcon`),
//! and the `vt` kernel console driver (`console=tty0` / `console=ttyN`).

pub mod console;
pub mod consolemap;
pub mod consw;
pub mod dummycon;
pub mod font;
pub mod ioctl;
pub mod keyboard;
pub mod keymap;
pub mod parse;
pub mod switch;
pub mod vc;
pub mod vcs;

use alloc::format;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use crate::base::{DeviceInfo, device_create};
use crate::console::{ConsoleFlags, register_console};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId, major, register_chardev};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::PollTable;
use crate::sync::IrqSpinlock;
use crate::sync::Spinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::tty::{
    Redirect, Termios, Tty, TtyDriver, TtyRef, Via, Winsize, termios::IUTF8, tty_class,
};
use crate::util::error::KernelError;
use crate::util::kalloc::arc_nofail;

use self::consw::Consw;
use self::dummycon::DUMMY_CON;
use self::vc::{DEFAULT_PALETTE, KD_TEXT, Vc};

/// Maximum number of virtual consoles (Linux `MAX_NR_CONSOLES`, `tty1..tty63`).
pub const MAX_NR_CONSOLES: usize = 63;

/// Max bytes processed under one `Vc.draw` hold in `con_write`.
const CON_WRITE_CHUNK: usize = 512;

/// Private zero-sized token ensuring [`VtGlobal`] can only be constructed by
/// [`VtGlobal::new`] for the singleton [`CONSOLE_SEM`].
struct VtGlobalSealed;

/// Global VT control state guarded by [`CONSOLE_SEM`].
///
/// # Invariants
/// Exactly one `VtGlobal` exists, inside the static [`CONSOLE_SEM`].
pub struct VtGlobal {
    /// Pending foreground console switch target.
    pub want_console: Option<usize>,
    /// Previous foreground console index.
    pub last_console: usize,
    /// Active `Consw` backend per VC.
    pub con_driver_map: [&'static dyn Consw; MAX_NR_CONSOLES],
    /// Default `Consw` for newly allocated VCs (Linux `conswitchp`).
    pub conswitchp: &'static dyn Consw,
    /// `kmsg` printk redirection (`0` = follow `fg_console`, `1..=63` = VC `n - 1`).
    pub kmsg_redirect: usize,
    /// Console switching locked via `VT_LOCKSWITCH`.
    pub lock_switch: bool,
    /// Global default 16-color RGB palette (`GIO_CMAP`/`PIO_CMAP`).
    pub default_cmap: [u8; 48],
    /// Shared active-renderer Unicode-to-font map (`GIO_UNIMAP`/`PIO_UNIMAP`,
    /// `None` = default CP437; cleared on renderer takeover).
    pub unimap: Option<Arc<alloc::vec::Vec<(u16, u16)>>>,
    _sealed: VtGlobalSealed,
}

impl VtGlobal {
    const fn new() -> Self {
        Self {
            want_console: None,
            last_console: 0,
            con_driver_map: [&DUMMY_CON; MAX_NR_CONSOLES],
            conswitchp: &DUMMY_CON,
            kmsg_redirect: 0,
            lock_switch: false,
            default_cmap: DEFAULT_PALETTE,
            unimap: None,
            _sealed: VtGlobalSealed,
        }
    }
}

// SAFETY: `VtGlobal` contains a private `VtGlobalSealed` field and
// `VtGlobal::new()` is private and called exactly once to construct the
// singleton `CONSOLE_SEM`, whose `ConsoleSemGuard` enforces exclusive access.
unsafe impl crate::sync::UniqueOwner for VtGlobal {}

/// IRQ-safe sleeping semaphore protecting VT global state (Linux `console_sem`).
///
/// Thread callers acquire with [`lock`](Self::lock) (sleeping); IRQ and
/// `printk` callers use [`try_lock`](Self::try_lock) only. Dropping the guard
/// drains `VT_PRINTK_PENDING` before releasing (Linux `console_unlock`).
pub struct ConsoleSem {
    held: IrqSpinlock<bool>,
    wq: WaitQueue,
    data: UnsafeCell<VtGlobal>,
}

// SAFETY: `data` is exclusively accessed while `held == true`.
unsafe impl Sync for ConsoleSem {}

impl ConsoleSem {
    const fn new() -> Self {
        Self {
            held: IrqSpinlock::new(false),
            wq: WaitQueue::new(),
            data: UnsafeCell::new(VtGlobal::new()),
        }
    }

    /// Acquire `CONSOLE_SEM` in thread context (sleeps if contended).
    pub fn lock(&self) -> ConsoleSemGuard<'_> {
        crate::sync::might_sleep();
        loop {
            {
                let mut h = self.held.lock();
                if !*h {
                    *h = true;
                    return ConsoleSemGuard { sem: self };
                }
            }
            self.wq.wait_event(|| !*self.held.lock());
        }
    }

    /// Try to acquire `CONSOLE_SEM` without sleeping (safe from any context, including IRQ).
    pub fn try_lock(&self) -> Option<ConsoleSemGuard<'_>> {
        let mut h = self.held.lock();
        if *h {
            return None;
        }
        *h = true;
        Some(ConsoleSemGuard { sem: self })
    }
}

/// Guard holding [`CONSOLE_SEM`]; drains queued `printk` output on `Drop`.
pub struct ConsoleSemGuard<'a> {
    sem: &'a ConsoleSem,
}

impl Deref for ConsoleSemGuard<'_> {
    type Target = VtGlobal;
    #[inline]
    fn deref(&self) -> &VtGlobal {
        // SAFETY: serialized by `sem.held == true`.
        unsafe { &*self.sem.data.get() }
    }
}

impl DerefMut for ConsoleSemGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut VtGlobal {
        // SAFETY: serialized by `sem.held == true`.
        unsafe { &mut *self.sem.data.get() }
    }
}

impl Drop for ConsoleSemGuard<'_> {
    fn drop(&mut self) {
        // Linux console_unlock drain protocol: drain pending printk bytes before
        // releasing, then re-check after release and retry if a concurrent
        // printk queued more bytes.
        loop {
            console::drain_pending_locked(self);
            {
                let mut h = self.sem.held.lock();
                *h = false;
            }
            self.sem.wq.wake_one();
            if !console::has_pending() {
                break;
            }
            let mut h = self.sem.held.lock();
            if *h {
                break;
            }
            *h = true;
        }
    }
}

/// Global console lock (Linux `console_sem`).
pub static CONSOLE_SEM: ConsoleSem = ConsoleSem::new();

/// Allocated VC table (written under `CONSOLE_SEM`, read via lock/try_lock + `Arc::clone`).
pub static VC_TABLE: IrqSpinlock<[Option<Arc<Vc>>; MAX_NR_CONSOLES]> =
    IrqSpinlock::new([const { None }; MAX_NR_CONSOLES]);

/// Current foreground VC index (`0..63`; `tty1` is `0`).
pub static FG_CONSOLE: AtomicUsize = AtomicUsize::new(0);

/// Lazily allocated `Tty` instances for `tty1..tty63` (live for kernel lifetime).
static VT_TTYS: Spinlock<[Option<Arc<Tty>>; MAX_NR_CONSOLES]> =
    Spinlock::new([const { None }; MAX_NR_CONSOLES]);

/// Lock-free pointers to live VT `Tty`s for IRQ keyboard input lookup.
static VT_TTY_PTRS: [AtomicPtr<Tty>; MAX_NR_CONSOLES] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_NR_CONSOLES];

/// Return the live `&'static Tty` for VC `vc_idx` if already allocated (IRQ-safe).
#[inline]
pub fn vt_tty_ptr(vc_idx: usize) -> Option<&'static Tty> {
    if vc_idx >= MAX_NR_CONSOLES {
        return None;
    }
    let p = VT_TTY_PTRS[vc_idx].load(Ordering::Acquire);
    if p.is_null() {
        None
    } else {
        // SAFETY: `VT_TTYS[vc_idx]` holds an `Arc<Tty>` for the kernel lifetime once set.
        Some(unsafe { &*p })
    }
}

/// Return true if VC `vc_idx` is allocated and has at least one open tty fd
/// (Linux `vt_in_use`, called under `CONSOLE_SEM`).
pub fn vt_in_use(vc_idx: usize) -> bool {
    if vc_idx >= MAX_NR_CONSOLES {
        return false;
    }
    let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
        return false;
    };
    vc.bound.load(Ordering::Acquire) || vt_tty_ptr(vc_idx).is_some_and(Tty::is_open)
}

/// Return true if VC `vc_idx` is busy (in use or currently foreground;
/// Linux `vt_busy`, called under `CONSOLE_SEM`).
pub fn vt_busy(vc_idx: usize) -> bool {
    vt_in_use(vc_idx) || vc_idx == FG_CONSOLE.load(Ordering::Acquire)
}

/// Return the current `KD_TEXT` / `KD_GRAPHICS` mode of VC `vc_idx`.
pub fn vc_kd_mode(vc_idx: usize) -> u8 {
    if vc_idx >= MAX_NR_CONSOLES {
        return KD_TEXT;
    }
    VC_TABLE.lock()[vc_idx]
        .as_ref()
        .map_or(KD_TEXT, |v| v.kd_mode.load(Ordering::Acquire))
}

/// Allocate VC `vc_idx` under `CONSOLE_SEM` if not already allocated (Linux `vc_allocate`).
pub fn vc_allocate_locked(vc_idx: usize, g: &mut VtGlobal) -> Result<Arc<Vc>, KernelError> {
    if vc_idx >= MAX_NR_CONSOLES {
        return Err(KernelError::NoDeviceOrAddress);
    }
    if let Some(existing) = VC_TABLE.lock()[vc_idx].clone() {
        return Ok(existing);
    }
    let sw = g.con_driver_map[vc_idx];
    let vc = Vc::try_new(vc_idx, sw)?;
    {
        let mut st = vc.draw.lock();
        st.palette = g.default_cmap;
        st.unimap = g.unimap.clone();
    }
    VC_TABLE.lock()[vc_idx] = Some(vc.clone());
    if vc_idx >= 1 {
        vcs::vcs_make_sysfs(vc_idx);
    }
    Ok(vc)
}

/// Get or lazily allocate the `Arc<Tty>` for VC `vc_idx` (`0..63`, `tty1..tty63`).
pub fn vt_tty_get_or_alloc(vc_idx: usize) -> Result<Arc<Tty>, KernelError> {
    if vc_idx >= MAX_NR_CONSOLES {
        return Err(KernelError::NoDeviceOrAddress);
    }
    if let Some(existing) = VT_TTYS.lock()[vc_idx].clone() {
        return Ok(existing);
    }
    let name = format!("tty{}", vc_idx + 1);
    let dev = DevId::new(major::TTY, (vc_idx + 1) as u16);
    let drv: Arc<dyn TtyDriver> = crate::util::kalloc::try_arc(VtTtyDriver { vc_idx })?;
    let tty = Tty::alloc_dyn(name, dev, drv, None)?;
    let mut table = VT_TTYS.lock();
    if let Some(existing) = table[vc_idx].clone() {
        return Ok(existing);
    }
    VT_TTY_PTRS[vc_idx].store(Arc::as_ptr(&tty).cast_mut(), Ordering::Release);
    table[vc_idx] = Some(tty.clone());
    Ok(tty)
}

/// Write `data` to virtual console `vc_idx` (Linux `do_con_write`).
pub fn con_write(vc_idx: usize, data: &[u8]) -> usize {
    if vc_idx >= MAX_NR_CONSOLES || data.is_empty() {
        return 0;
    }
    for chunk in data.chunks(CON_WRITE_CHUNK) {
        let mut resp = parse::RespBuf::new();
        {
            let g = CONSOLE_SEM.lock();
            let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
                return data.len();
            };
            let fg = FG_CONSOLE.load(Ordering::Acquire);
            let sw = vc.ctl(&g).sw;
            let visible = vc_idx == fg;
            let mut st = vc.draw.lock();
            let draw_sw = visible.then_some(sw);
            parse::write_parsed(&mut st, chunk, draw_sw, &mut resp);
            if visible {
                st.flush_to(sw);
            }
            drop(st);
            drop(g);
        }
        if !resp.as_slice().is_empty()
            && let Some(tty) = vt_tty_ptr(vc_idx)
        {
            crate::tty::flip::receive(tty, resp.as_slice());
        }
    }
    data.len()
}

/// Per-VC `TtyDriver` implementation (Linux `con_ops`).
struct VtTtyDriver {
    vc_idx: usize,
}

impl TtyDriver for VtTtyDriver {
    fn init_termios(&self) -> Termios {
        let mut t = Termios::cooked();
        // Linux default_utf8=1: VT ttys start with IUTF8 set.
        t.c_iflag |= IUTF8;
        t
    }

    fn install(&self, tty: &Tty) -> Result<(), KernelError> {
        let (cols, rows) = {
            let mut g = CONSOLE_SEM.lock();
            let vc = vc_allocate_locked(self.vc_idx, &mut g)?;
            vc.bound.store(true, Ordering::Release);
            let st = vc.draw.lock();
            (st.cols as u16, st.rows as u16)
        };
        tty.do_resize(Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        Ok(())
    }

    fn uninstall(&self, _tty: &Tty) {
        let _g = CONSOLE_SEM.lock();
        if let Some(vc) = VC_TABLE.lock()[self.vc_idx].clone() {
            vc.bound.store(false, Ordering::Release);
        }
    }

    fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
        Ok(con_write(self.vc_idx, data))
    }

    fn send_xchar(&self, _tty: &Tty, _ch: u8) {}

    fn ioctl(&self, tty: &Tty, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        ioctl::vt_ioctl(self.vc_idx, tty, file, cmd, arg)
    }

    fn resize(&self, tty: &Tty, ws: Winsize) -> Result<(), KernelError> {
        let cols = usize::from(ws.ws_col);
        let rows = usize::from(ws.ws_row);
        if cols > 0 && rows > 0 {
            let (max_cols, max_rows) = {
                let g = CONSOLE_SEM.lock();
                if let Some(vc) = VC_TABLE.lock()[self.vc_idx].clone() {
                    vc.ctl(&g).sw.default_size()
                } else {
                    g.con_driver_map[self.vc_idx].default_size()
                }
            };
            if cols > max_cols || rows > max_rows {
                return Err(KernelError::InvalidArgument);
            }
            let bufs = vc::VcState::alloc_buffers(cols, rows)?;
            let old = {
                let g = CONSOLE_SEM.lock();
                let vc = VC_TABLE.lock()[self.vc_idx].clone();
                let dropped = if let Some(vc) = vc {
                    let sw = vc.ctl(&g).sw;
                    let (sw_cols, sw_rows) = sw.default_size();
                    if cols > sw_cols || rows > sw_rows {
                        drop(g);
                        drop(bufs);
                        return Err(KernelError::InvalidArgument);
                    }
                    let mut st = vc.draw.lock();
                    let old_b = st.resize_with_buffers(cols, rows, bufs.0, bufs.1);
                    let _ = sw.con_resize(&mut st, cols, rows);
                    if self.vc_idx == FG_CONSOLE.load(Ordering::Acquire) {
                        st.flush_to(sw);
                    }
                    old_b
                } else {
                    bufs
                };
                drop(g);
                dropped
            };
            drop(old);
        }
        tty.do_resize(ws);
        Ok(())
    }

    fn console_write(&self, data: &[u8]) {
        use crate::console::ConsoleDriver;
        console::VT_CONSOLE.write(data);
    }
}

/// `/dev/tty0` (major 4, minor 0): opens the current foreground virtual console
/// and may become the caller's controlling terminal (only `/dev/console` is noctty).
struct Vt0CharDevice;

impl CharDevice for Vt0CharDevice {
    fn name(&self) -> &str {
        "tty0"
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let fg = FG_CONSOLE.load(Ordering::Acquire);
        let tty = vt_tty_get_or_alloc(fg)?;
        Redirect::open(file, TtyRef::Dyn(tty), Via::Node)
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

/// `/dev/tty1..tty63` (major 4, minor 1..=63): opens VC `vc_idx`.
struct VtCharDevice {
    vc_idx: usize,
}

impl CharDevice for VtCharDevice {
    fn name(&self) -> &str {
        "tty"
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let tty = vt_tty_get_or_alloc(self.vc_idx)?;
        Redirect::open(file, TtyRef::Dyn(tty), Via::Node)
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

/// Return the current default `Consw` backend (`conswitchp`).
pub fn current_conswitchp() -> &'static dyn Consw {
    CONSOLE_SEM.lock().conswitchp
}

/// Take over virtual consoles `first..=last` with renderer `sw` (Linux
/// `do_take_over_console` / `do_bind_con_driver`).
///
/// Resizes already-allocated VCs to `sw.default_size()`, notifies bound ttys
/// (`SIGWINCH` via `tty.do_resize`), and redraws the foreground console.
pub fn do_take_over_console(sw: &'static dyn Consw, first: usize, last: usize) -> bool {
    let last = last.min(MAX_NR_CONSOLES - 1);
    if first > last {
        return false;
    }
    let mut resized: alloc::vec::Vec<(usize, u16, u16)> = alloc::vec::Vec::new();
    let _ = resized.try_reserve_exact(last - first + 1);

    {
        let mut g = CONSOLE_SEM.lock();
        if !sw.con_startup() {
            return false;
        }
        if first == 0 && last == MAX_NR_CONSOLES - 1 {
            g.conswitchp = sw;
            // New renderer brings its own default font; discard stale custom unimap.
            g.unimap = None;
        }
        for slot in &mut g.con_driver_map[first..=last] {
            *slot = sw;
        }
        let (new_cols, new_rows) = sw.default_size();
        let fg = FG_CONSOLE.load(Ordering::Acquire);

        for vc_idx in first..=last {
            let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
                continue;
            };
            // Pre-allocate resize buffers outside `vc.draw` (under `CONSOLE_SEM` only).
            let bufs = vc::VcState::alloc_buffers(new_cols, new_rows).ok();
            let mut old_bufs = None;
            let (final_cols, final_rows, old_unimap) = {
                let ctl = vc.ctl_mut(&mut g);
                let old_sw = ctl.sw;
                ctl.sw = sw;
                let mut st = vc.draw.lock();
                old_sw.con_deinit(&mut st);
                st.sw = sw;
                let old_um = st.unimap.take();
                if let Some((ns, nu)) = bufs {
                    old_bufs = Some(st.resize_with_buffers(new_cols, new_rows, ns, nu));
                }
                sw.con_init(&mut st, false);
                st.mark_dirty_all();
                if vc_idx == fg {
                    let _ = sw.con_switch(&st);
                    st.flush_to(sw);
                }
                (st.cols as u16, st.rows as u16, old_um)
            };
            drop(old_bufs);
            drop(old_unimap);
            if resized.len() < resized.capacity() {
                resized.push((vc_idx, final_cols, final_rows));
            }
        }
    }

    // Notify bound ttys after releasing `CONSOLE_SEM` (respects lock order).
    for &(vc_idx, cols, rows) in &resized {
        if let Some(tty) = vt_tty_ptr(vc_idx) {
            tty.do_resize(Winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            });
        }
    }
    true
}

/// Force a full redraw of the current foreground VC (e.g. DRM lastclose / `KD_TEXT`).
pub fn redraw_fg() {
    let g = CONSOLE_SEM.lock();
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    let vc = VC_TABLE.lock()[fg].clone();
    if let Some(vc) = vc {
        let sw = vc.ctl(&g).sw;
        let mut st = vc.draw.lock();
        if !st.kd_graphics {
            let _ = sw.con_blank(&st, consw::BlankMode::Unblank);
            st.mark_dirty_all();
            st.flush_to(sw);
        }
    }
    drop(g);
}

/// Initialize the VT subsystem and register the `vt` kernel console (Linux `con_init`).
///
/// Called post-heap before `init_tty_chardevs()`. Probes the platform startup
/// renderer (`vgacon` on x86-64 when no linear boot framebuffer is present,
/// falling back to `dummycon`), allocates VC 1 (`tty1`), and registers
/// `VT_CONSOLE` per `console=tty0`/`console=ttyN` command-line rules.
pub fn con_init() {
    switch::init();
    let arch_sw = crate::arch::startup_consw();
    let sw: &'static dyn Consw = if arch_sw.con_startup() {
        arch_sw
    } else {
        let _ = DUMMY_CON.con_startup();
        &DUMMY_CON
    };
    {
        let mut g = CONSOLE_SEM.lock();
        g.conswitchp = sw;
        g.con_driver_map = [sw; MAX_NR_CONSOLES];
        match vc_allocate_locked(0, &mut g) {
            Ok(vc) => {
                let mut st = vc.draw.lock();
                let _ = sw.con_switch(&st);
                st.flush_to(sw);
            }
            Err(e) => {
                crate::printkln!("vt: failed to allocate VC 1: {:?}", e);
                return;
            }
        }
    }
    let _ = vt_tty_get_or_alloc(0);

    // Determine which `console=ttyN` index (if any) was requested on cmdline.
    if let Some(idx) = crate::cmdline::vt_console_index() {
        console::set_console_index(idx);
    }
    crate::console::register_panic_flush(console::console_flush_on_panic);
    register_console(&console::VT_CONSOLE, ConsoleFlags::PRINTBUFFER);
}

/// `/sys/class/tty/tty0/active` kernfs node (wakes pollers on VT switch).
static TTY0_ACTIVE: spin::Once<Arc<crate::fs::filesystems::kernfs::KNode>> = spin::Once::new();

fn show_tty0_active(out: &mut crate::fs::filesystems::kernfs::SysBuf) {
    let fg = FG_CONSOLE.load(Ordering::Acquire) + 1;
    let s = format!("tty{}\n", fg);
    out.bytes(s.as_bytes());
}

/// Wake pollers of `/sys/class/tty/tty0/active` (Linux `sysfs_notify` on switch).
pub fn tty0_active_changed() {
    if let Some(a) = TTY0_ACTIVE.get() {
        a.notify();
    }
}

/// Register `/dev/tty0` and `/dev/tty1..tty63` character devices and sysfs
/// class entries (Linux `vty_init`). Called from `tty::init_tty_chardevs()`.
pub fn vty_init() {
    let _ = register_chardev(DevId::new(major::TTY, 0), arc_nofail(Vt0CharDevice));
    if let Ok(d) = device_create(DeviceInfo {
        class: Some(tty_class().clone()),
        devt: Some(DevId::new(major::TTY, 0)),
        ..DeviceInfo::named("tty0")
    }) && let Ok(a) = d.create_file(
        b"active",
        0o444,
        crate::fs::filesystems::kernfs::show(show_tty0_active),
    ) {
        TTY0_ACTIVE.call_once(|| a);
    }

    for vc_idx in 0..MAX_NR_CONSOLES {
        let minor = (vc_idx + 1) as u16;
        let _ = register_chardev(
            DevId::new(major::TTY, minor),
            arc_nofail(VtCharDevice { vc_idx }),
        );
        let name = format!("tty{}", minor);
        let _ = device_create(DeviceInfo {
            class: Some(tty_class().clone()),
            devt: Some(DevId::new(major::TTY, minor)),
            ..DeviceInfo::named(&name)
        });
    }
    vcs::vcs_init();
}
