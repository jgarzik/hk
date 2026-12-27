//! TTY and console (`tty/`, `printk/console.rs`) exports for loadable `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use crate::base::core::Device;
use crate::export_symbol;
use crate::fs::chardev::{self, DevId};
use crate::printk::console::{self, ConsoleFlags, ConsoleReg};
use crate::tty::termios::{KTermios, Termios};
use crate::tty::{self, Tty, TtyConsole, TtyDriver, tty_chardev};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::super::drv_abi::*;
use super::{DropCtx, device_arc_borrow, errno_to_err, owner_upgrade, set_err, str_from_raw};

// TTY and Console (`tty/`, `printk/console.rs`)

struct ModTtyDriver {
    ops: HkTtyOps,
    serial_termios: bool,
}

// SAFETY: module warrants TTY driver context is Send + Sync.
unsafe impl Send for ModTtyDriver {}
// SAFETY: module warrants TTY driver context is Send + Sync.
unsafe impl Sync for ModTtyDriver {}

impl Drop for ModTtyDriver {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: module drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl TtyDriver for ModTtyDriver {
    fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
        let mut written = 0usize;
        // SAFETY: `data` and `written` are valid for the duration of `write`.
        let rc =
            unsafe { (self.ops.write)(self.ops.ctx, data.as_ptr(), data.len(), &raw mut written) };
        if rc == 0 {
            Ok(written)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn stop(&self) {
        if let Some(f) = self.ops.stop {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }

    fn start(&self) {
        if let Some(f) = self.ops.start {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }

    fn send_xchar(&self, _tty: &Tty, ch: u8) {
        if let Some(f) = self.ops.send_xchar {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx, ch) };
        }
    }

    fn write_room(&self) -> usize {
        match self.ops.write_room {
            // SAFETY: module callback contract.
            Some(f) => unsafe { f(self.ops.ctx) },
            None => usize::MAX,
        }
    }

    fn chars_in_buffer(&self) -> usize {
        match self.ops.chars_in_buffer {
            // SAFETY: module callback contract.
            Some(f) => unsafe { f(self.ops.ctx) },
            None => 0,
        }
    }

    fn flush_buffer(&self) {
        if let Some(f) = self.ops.flush_buffer {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }

    fn shutdown(&self, down: bool, drop_dtr: bool) {
        if let Some(f) = self.ops.shutdown {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx, down, drop_dtr) };
        }
    }

    fn activate(&self, _tty: &Tty, admin: bool) -> Result<bool, KernelError> {
        let Some(f) = self.ops.activate else {
            return Ok(true);
        };
        let mut up = true;
        // SAFETY: module callback contract.
        let rc = unsafe { f(self.ops.ctx, admin, &raw mut up) };
        if rc == 0 {
            Ok(up)
        } else {
            Err(errno_to_err(rc))
        }
    }

    fn init_termios(&self) -> Termios {
        if self.serial_termios {
            Termios::serial()
        } else {
            Termios::cooked()
        }
    }

    fn set_termios(&self, _tty: &Tty, new: &mut KTermios, old: &KTermios) {
        let Some(f) = self.ops.set_termios else {
            new.copy_hw(old);
            return;
        };
        let mut new_abi = HkTtyTermios {
            c_cflag: new.c_cflag,
            c_ispeed: new.c_ispeed,
            c_ospeed: new.c_ospeed,
        };
        let old_abi = HkTtyTermios {
            c_cflag: old.c_cflag,
            c_ispeed: old.c_ispeed,
            c_ospeed: old.c_ospeed,
        };
        // SAFETY: `new_abi` and `old_abi` are valid stack locals; `Tty::set_termios`
        // holds only `Tty.ldata` (sleeping Mutex), never a spinlock.
        unsafe { f(self.ops.ctx, &raw mut new_abi, &raw const old_abi) };
        new.c_cflag = new_abi.c_cflag;
        new.c_ispeed = new_abi.c_ispeed;
        new.c_ospeed = new_abi.c_ospeed;
        if new_abi.c_ospeed != new.baud() || new_abi.c_ispeed != new.input_baud() {
            new.encode_baud_rate(new_abi.c_ispeed, new_abi.c_ospeed);
        }
    }

    fn console_write(&self, data: &[u8]) {
        if let Some(f) = self.ops.console_write {
            // SAFETY: `data` is readable for `data.len()` bytes.
            unsafe { f(self.ops.ctx, data.as_ptr(), data.len()) };
        }
    }

    fn console_kick(&self) {
        if let Some(f) = self.ops.console_kick {
            // SAFETY: module callback contract.
            unsafe { f(self.ops.ctx) };
        }
    }
}

struct ModTtyHandle {
    tty: Arc<Tty>,
    devt: DevId,
    cls_dev: Option<Arc<Device>>,
}

/// Allocate a dynamic TTY, register its chardev `(major, minor)`, and create its
/// `/sys/class/tty/<name>` device under `parent`.
///
/// # Safety
/// `name[..name_len]` and `ops` must be valid; `parent` and `owner` may be null.
/// `err_out` must be null or valid for a write of an `i32`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_create(
    name: *const u8,
    name_len: usize,
    major: u16,
    minor: u16,
    parent: *const HkDevice,
    owner: *const HkModWeak,
    serial_termios: bool,
    ops: *const HkTtyOps,
    err_out: *mut i32,
) -> *mut HkTtyHandle {
    if ops.is_null() {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let mut ctx_guard = DropCtx {
        ptr: ops_val.ctx,
        drop_fn: ops_val.drop_ctx,
    };
    // SAFETY: caller contract.
    let tname = match unsafe { str_from_raw(name, name_len) } {
        Ok(s) => String::from(s),
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    // SAFETY: caller contract.
    let owner_arc = unsafe { owner_upgrade(owner) };
    ctx_guard.disarm();
    let drv = match try_arc(ModTtyDriver {
        ops: ops_val,
        serial_termios,
    }) {
        Ok(a) => a,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let Some(devt) = DevId::try_new(major, u32::from(minor)) else {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, KernelError::InvalidArgument) };
        return core::ptr::null_mut();
    };
    let tty = match Tty::alloc_dyn(tname, devt, drv, owner_arc) {
        Ok(t) => t,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    let cdev = match try_arc(tty_chardev(tty.clone())) {
        Ok(c) => c,
        Err(e) => {
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            return core::ptr::null_mut();
        }
    };
    if let Err(e) = chardev::register_chardev(devt, cdev) {
        // SAFETY: `err_out` is null or writable (the caller's contract)
        unsafe { set_err(err_out, e) };
        return core::ptr::null_mut();
    }
    let cls_dev = if parent.is_null() {
        None
    } else {
        // SAFETY: caller contract.
        let p = unsafe { device_arc_borrow(parent) };
        tty::tty_register_device(&tty, &p)
    };
    let cls_dev_rollback = cls_dev.clone();
    match try_box(ModTtyHandle { tty, devt, cls_dev }) {
        Ok(h) => Box::into_raw(h).cast::<HkTtyHandle>(),
        Err(e) => {
            if let Some(d) = cls_dev_rollback {
                d.del();
            }
            chardev::unregister_chardev(devt);
            // SAFETY: `err_out` is null or writable (the caller's contract)
            unsafe { set_err(err_out, e) };
            core::ptr::null_mut()
        }
    }
}
export_symbol!(hk_tty_create);

/// Hang up `tty`'s open files.
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_hangup(tty: *const HkTtyHandle) {
    if !tty.is_null() {
        // SAFETY: caller contract.
        unsafe { &*tty.cast::<ModTtyHandle>() }.tty.hangup(false);
    }
}
export_symbol!(hk_tty_hangup);

/// Wake writers waiting for room on `tty`.
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_write_wakeup(tty: *const HkTtyHandle) {
    if !tty.is_null() {
        // SAFETY: caller contract.
        unsafe { &*tty.cast::<ModTtyHandle>() }.tty.write_wakeup();
    }
}
export_symbol!(hk_tty_write_wakeup);

/// Flush any pending hangup and flip work on `tty`.
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_flush_flip(tty: *const HkTtyHandle) {
    if !tty.is_null() {
        // SAFETY: caller contract.
        tty::flip::flush_works(&unsafe { &*tty.cast::<ModTtyHandle>() }.tty);
    }
}
export_symbol!(hk_tty_flush_flip);

/// Remove `tty`'s class device, hang up opens, unregister its chardev, flush
/// hangup and flip work, and release the handle.
///
/// # Safety
/// `tty` must be null or an owned pointer returned by `hk_tty_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_tty_destroy(tty: *mut HkTtyHandle) {
    if tty.is_null() {
        return;
    }
    // SAFETY: caller contract.
    let h = unsafe { Box::from_raw(tty.cast::<ModTtyHandle>()) };
    if let Some(d) = h.cls_dev {
        d.del();
    }
    h.tty.hangup(false);
    chardev::unregister_chardev(h.devt);
    tty::flip::flush_works(&h.tty);
}
export_symbol!(hk_tty_destroy);

struct ModConsoleHandle {
    _reg: ConsoleReg,
}

/// Register a dynamic TTY handle as a kernel console (`register_console`).
///
/// # Safety
/// `tty` must be a valid `*const HkTtyHandle`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_console_register_tty(
    tty: *const HkTtyHandle,
    flags: u16,
) -> *mut HkConsoleHandle {
    if tty.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let t = unsafe { &*tty.cast::<ModTtyHandle>() }.tty.clone();
    let Ok(con_arc) = try_arc(TtyConsole(t)) else {
        return core::ptr::null_mut();
    };
    let cflags = ConsoleFlags::from_bits_truncate(flags);
    let (reg, _primary) = console::register_dynamic_console(con_arc, cflags);
    match try_box(ModConsoleHandle { _reg: reg }) {
        Ok(h) => Box::into_raw(h).cast::<HkConsoleHandle>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_console_register_tty);

/// Unregister a dynamic console returned by `hk_console_register_tty`.
///
/// # Safety
/// `con` must be null or an owned pointer returned by `hk_console_register_tty`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_console_unregister(con: *mut HkConsoleHandle) {
    if con.is_null() {
        return;
    }
    // SAFETY: caller contract.
    drop(unsafe { Box::from_raw(con.cast::<ModConsoleHandle>()) });
}
export_symbol!(hk_console_unregister);

/// Defer a console `kick()` to the next scheduler tick (safe in any context).
#[unsafe(no_mangle)]
pub extern "C" fn hk_console_defer_kick() {
    console::console_defer_kick();
}
export_symbol!(hk_console_defer_kick);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tty::termios::{B115200, CBAUD, CS5, CS8, CSIZE, CSTOPB, PARENB};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    struct RecordedTermios {
        calls: AtomicUsize,
        seen_old_ospeed: AtomicU32,
        seen_new_ospeed: AtomicU32,
        seen_new_cflag: AtomicU32,
    }

    impl RecordedTermios {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                seen_old_ospeed: AtomicU32::new(0),
                seen_new_ospeed: AtomicU32::new(0),
                seen_new_cflag: AtomicU32::new(0),
            }
        }
    }

    /// # Safety
    /// Test callback; ignores inputs and reports all bytes written.
    unsafe extern "C" fn dummy_write(
        _ctx: *mut c_void,
        _data: *const u8,
        len: usize,
        written_out: *mut usize,
    ) -> i32 {
        // SAFETY: `written_out` is a valid stack pointer from `ModTtyDriver::write`.
        unsafe { *written_out = len };
        0
    }

    /// # Safety
    /// `ctx` must point to a live `RecordedTermios`; `new` and `old` must be valid.
    unsafe extern "C" fn fake_usb_set_termios(
        ctx: *mut c_void,
        new: *mut HkTtyTermios,
        old: *const HkTtyTermios,
    ) {
        // SAFETY: test passes a `&RecordedTermios` leaked/borrowed for the duration of the test,
        // and `ModTtyDriver::set_termios` passes valid stack references for `new` and `old`.
        let rec = unsafe { &*ctx.cast::<RecordedTermios>() };
        // SAFETY: valid stack pointer from `ModTtyDriver::set_termios`.
        let new_ref = unsafe { &mut *new };
        // SAFETY: valid stack pointer from `ModTtyDriver::set_termios`.
        let old_ref = unsafe { &*old };

        rec.calls.fetch_add(1, Ordering::SeqCst);
        rec.seen_old_ospeed
            .store(old_ref.c_ospeed, Ordering::SeqCst);
        rec.seen_new_ospeed
            .store(new_ref.c_ospeed, Ordering::SeqCst);
        rec.seen_new_cflag.store(new_ref.c_cflag, Ordering::SeqCst);

        // Mirror ftdi_sio hardware clamping: promote CS5 to CS8 and clamp baud to 3_000_000.
        if (new_ref.c_cflag & CSIZE) == CS5 {
            new_ref.c_cflag = (new_ref.c_cflag & !CSIZE) | CS8;
        }
        if new_ref.c_ospeed > 3_000_000 {
            new_ref.c_ospeed = 3_000_000;
            new_ref.c_ispeed = 3_000_000;
        }
    }

    /// Regression test: `Tty::set_termios` forwards baud and data-format changes
    /// through `ModTtyDriver` to the module's `HkTtyOps.set_termios` callback
    /// and propagates hardware-clamped settings back to the TTY; when no callback
    /// is provided, hardware flags stay unchanged (`copy_hw`).
    #[test]
    fn mod_tty_driver_set_termios_forwards_baud_and_format() {
        let rec = Box::new(RecordedTermios::new());
        let rec_ptr = core::ptr::from_ref(rec.as_ref())
            .cast_mut()
            .cast::<c_void>();

        let drv = Arc::new(ModTtyDriver {
            ops: HkTtyOps {
                ctx: rec_ptr,
                write: dummy_write,
                stop: None,
                start: None,
                send_xchar: None,
                write_room: None,
                chars_in_buffer: None,
                flush_buffer: None,
                shutdown: None,
                activate: None,
                set_termios: Some(fake_usb_set_termios),
                console_write: None,
                console_kick: None,
                drop_ctx: None,
            },
            serial_termios: true,
        });
        let tty = Tty::alloc_dyn("ttyUSB_test", DevId::new(188, 0), drv, None).unwrap();

        // Change baud to 115200, parity on, 2 stop bits, and CS5 (hardware promotes to CS8).
        let mut req = tty.get_termios();
        req.c_cflag = (req.c_cflag & !(CBAUD | CSIZE)) | B115200 | CS5 | PARENB | CSTOPB;
        req.c_ospeed = 115_200;
        req.c_ispeed = 115_200;
        tty.set_termios(req);

        assert_eq!(rec.calls.load(Ordering::SeqCst), 1);
        assert_eq!(rec.seen_new_ospeed.load(Ordering::SeqCst), 115_200);
        assert_eq!(rec.seen_new_cflag.load(Ordering::SeqCst) & CSIZE, CS5);

        let cur = tty.get_termios();
        assert_eq!(cur.baud(), 115_200);
        assert_eq!(cur.c_cflag & CSIZE, CS8);
        assert_ne!(cur.c_cflag & PARENB, 0);
        assert_ne!(cur.c_cflag & CSTOPB, 0);

        // Request an out-of-range speed (5_000_000): driver clamps to 3_000_000 and
        // `ModTtyDriver::set_termios` re-encodes the clamped baud rate on `Tty`.
        let mut hi = cur;
        hi.encode_baud_rate(5_000_000, 5_000_000);
        tty.set_termios(hi);

        assert_eq!(rec.calls.load(Ordering::SeqCst), 2);
        assert_eq!(rec.seen_old_ospeed.load(Ordering::SeqCst), 115_200);
        assert_eq!(rec.seen_new_ospeed.load(Ordering::SeqCst), 5_000_000);
        let cur2 = tty.get_termios();
        assert_eq!(cur2.baud(), 3_000_000);
        assert_eq!(cur2.input_baud(), 3_000_000);

        // Without a `set_termios` callback, hardware flags/speed stay at the old values.
        let drv_none = Arc::new(ModTtyDriver {
            ops: HkTtyOps {
                ctx: core::ptr::null_mut(),
                write: dummy_write,
                stop: None,
                start: None,
                send_xchar: None,
                write_room: None,
                chars_in_buffer: None,
                flush_buffer: None,
                shutdown: None,
                activate: None,
                set_termios: None,
                console_write: None,
                console_kick: None,
                drop_ctx: None,
            },
            serial_termios: true,
        });
        let tty_none = Tty::alloc_dyn("ttyUSB_noop", DevId::new(188, 1), drv_none, None).unwrap();
        let orig = tty_none.get_termios();
        let mut changed = orig;
        changed.c_cflag = (changed.c_cflag & !CBAUD) | B115200 | PARENB;
        changed.c_ospeed = 115_200;
        tty_none.set_termios(changed);
        let after = tty_none.get_termios();
        assert_eq!(
            after.c_cflag & (CBAUD | PARENB),
            orig.c_cflag & (CBAUD | PARENB)
        );
        assert_eq!(after.baud(), orig.baud());

        // Drop `tty` before `rec` so `drv` never outlives `rec_ptr`.
        drop(tty);
        drop(rec);
    }
}
