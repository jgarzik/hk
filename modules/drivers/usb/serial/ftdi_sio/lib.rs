//! Loadable FTDI USB Serial Converter Driver (`ftdi_sio.ko`, Linux `drivers/usb/serial/ftdi_sio.c`).
//!
//! Binds FTDI FT232 (`0403:6001`) interfaces on `USB_BUS`, exposes the first
//! bound port as `/dev/ttyUSB0` (major 188, minor 0) pinned to `ModuleOwner`,
//! and registers it as a dynamic kernel console (`HK_CON_PRINTBUFFER`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

/// Heap-backed ring buffer for TTY/console output (`N` must be power of two).
pub struct Kfifo<const N: usize> {
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    len: usize,
}

impl<const N: usize> Kfifo<N> {
    pub fn try_new() -> Result<Self, i32> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(N).map_err(|_| -12)?;
        buf.resize(N, 0);
        Ok(Self {
            buf,
            head: 0,
            tail: 0,
            len: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn reset(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    pub fn push(&mut self, data: &[u8]) -> usize {
        let free = N - self.len;
        let n = data.len().min(free);
        for &b in &data[..n] {
            self.buf[self.head] = b;
            self.head = (self.head + 1) % N;
        }
        self.len += n;
        n
    }

    pub fn pop(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        for slot in &mut out[..n] {
            *slot = self.buf[self.tail];
            self.tail = (self.tail + 1) % N;
        }
        self.len -= n;
        n
    }
}

/// Queue console output with a CR after each LF (Linux `usb_console_write`).
pub fn console_push<const N: usize>(fifo: &mut Kfifo<N>, data: &[u8]) {
    for line in data.split_inclusive(|&b| b == b'\n') {
        fifo.push(line);
        if line.ends_with(b"\n") {
            fifo.push(b"\r");
        }
    }
}

#[cfg(not(test))]
mod ko {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

    use hk_mod::chardev::major;
    use hk_mod::dev::{DeviceRef, device_name_raw};
    use hk_mod::drv_abi::{HkDevice, HkDriver, HkDriverOps, HkTtyOps};
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ENXIO, ModResult};
    use hk_mod::sync::{IrqSpinlock, ModuleOwner, with_gfp_atomic};
    use hk_mod::tty::{
        ConsoleHandle, HK_CON_PRINTBUFFER, TtyHandle, WAKEUP_CHARS, console_defer_kick,
    };
    use hk_mod::work::{Work, flush_system_wq};
    use hk_mod::{try_arc, try_box};
    use hk_usb_abi::{
        EndpointType, HkUsbIntfInfo, HkUsbUrb, UsbDeviceId, UsbError, hk_usb_driver_register,
        hk_usb_driver_unregister, hk_usb_intf_from_device, hk_usb_intf_info, hk_usb_intf_put,
        hk_usb_urb_fill, hk_usb_urb_get, hk_usb_urb_new, hk_usb_urb_poison, hk_usb_urb_put,
        hk_usb_urb_status, hk_usb_urb_submit,
    };

    use super::{Kfifo, console_push};

    const FTDI_VID: u16 = 0x0403;
    const FTDI_8U232AM_PID: u16 = 0x6001;
    const WRITE_FIFO_SIZE: usize = 4096;
    const BULK_OUT_SIZE: usize = 256;

    /// Owned handle to a write `Urb` exported by `usbcore.ko`.
    struct UrbHandle {
        raw: *mut HkUsbUrb,
    }

    // SAFETY: `HkUsbUrb` is an `Arc<Urb>` (`Send + Sync`) inside `usbcore.ko`.
    unsafe impl Send for UrbHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for UrbHandle {}

    impl Clone for UrbHandle {
        fn clone(&self) -> Self {
            // SAFETY: `self.raw` is a live owned handle.
            let raw = unsafe { hk_usb_urb_get(self.raw) };
            Self { raw }
        }
    }

    impl Drop for UrbHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: releases one owned reference.
                unsafe { hk_usb_urb_put(self.raw) };
            }
        }
    }

    struct PortState {
        out: Option<(u8, u8)>,
        fifo: Kfifo<WRITE_FIFO_SIZE>,
        urb: Option<UrbHandle>,
        tty: Option<Arc<TtyHandle>>,
        busy: bool,
        stopped: bool,
        x_char: u8,
    }

    struct FtdiGlobals {
        port: IrqSpinlock<PortState>,
        write_work: Work,
        err_once: AtomicBool,
        owner: ModuleOwner,
    }

    static GLOBALS: AtomicPtr<FtdiGlobals> = AtomicPtr::new(core::ptr::null_mut());
    static FTDI_DRV: AtomicPtr<HkDriver> = AtomicPtr::new(core::ptr::null_mut());

    fn globals() -> Option<&'static FtdiGlobals> {
        let p = GLOBALS.load(Ordering::Acquire);
        if p.is_null() {
            None
        } else {
            // SAFETY: initialized in `ftdi_init` and freed in `ftdi_exit` after driver unregister & flush.
            Some(unsafe { &*p })
        }
    }

    fn write_error(e: UsbError) {
        if let Some(g) = globals()
            && !g.err_once.swap(true, Ordering::Relaxed)
        {
            hk_mod::printkln!(
                "ftdi_sio: write_bulk_callback - nonzero urb status: {:?}",
                e
            );
        }
    }

    fn write_start() {
        let Some(g) = globals() else {
            return;
        };
        let mut chunk = [0u8; BULK_OUT_SIZE];
        let (urb, tty, n, wake) = {
            let mut p = g.port.lock();
            if p.busy || p.out.is_none() || p.urb.is_none() {
                return;
            }
            let (n, wake) = if p.x_char != 0 {
                chunk[0] = p.x_char;
                p.x_char = 0;
                (1, false)
            } else {
                if p.stopped {
                    return;
                }
                let n = p.fifo.pop(&mut chunk);
                if n == 0 {
                    return;
                }
                (n, p.fifo.len() < WAKEUP_CHARS)
            };
            p.busy = true;
            // Clone `urb` and `tty` only on the non-returning path so neither
            // handle is ever dropped while holding `g.port` (`IrqSpinlock`).
            let Some(urb) = p.urb.clone() else {
                p.busy = false;
                return;
            };
            let tty = p.tty.clone();
            (urb, tty, n, wake)
        };
        if wake && let Some(ref t) = tty {
            t.write_wakeup();
        }
        let mut filled = 0usize;
        // SAFETY: `urb.raw` is live; `chunk[..n]` is readable.
        let fill_rc = unsafe { hk_usb_urb_fill(urb.raw, chunk.as_ptr(), n, &raw mut filled) };
        let res = UsbError::from_code(fill_rc).and_then(|()| {
            // SAFETY: `urb.raw` is live.
            UsbError::from_code(unsafe { hk_usb_urb_submit(urb.raw) })
        });
        if let Err(e) = res {
            g.port.lock().busy = false;
            if let Some(ref t) = tty {
                t.write_wakeup();
            }
            if e != UsbError::Rejected {
                write_error(e);
            }
        }
    }

    /// # Safety
    /// Invoked from `usbcore`'s `usb_bh` bottom half (non-sleeping).
    unsafe extern "C" fn write_bulk_callback(_ctx: *mut c_void, urb: *const HkUsbUrb) {
        let Some(g) = globals() else {
            return;
        };
        g.port.lock().busy = false;
        // SAFETY: `urb` is live for this callback.
        let st = UsbError::from_code(unsafe { hk_usb_urb_status(urb) });
        match st {
            Err(UsbError::Killed | UsbError::Shutdown) => return,
            Err(e) => write_error(e),
            Ok(()) => {}
        }
        with_gfp_atomic(write_start);
    }

    // ========================================================================
    // Dynamic TTY & console callbacks (`HkTtyOps`)
    // ========================================================================

    /// # Safety
    /// Invoked by kernel TTY core on write to `/dev/ttyUSB0`.
    unsafe extern "C" fn tty_write(
        _ctx: *mut c_void,
        data: *const u8,
        len: usize,
        written_out: *mut usize,
    ) -> i32 {
        let Some(g) = globals() else {
            return EIO;
        };
        let slice = if len == 0 {
            &[][..]
        } else {
            // SAFETY: kernel provides readable `data[..len]`.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        let (n, start) = {
            let mut p = g.port.lock();
            if p.out.is_none() {
                return EIO;
            }
            let n = p.fifo.push(slice);
            (n, n > 0 && !p.busy && !p.stopped)
        };
        if start {
            g.write_work.queue_system();
        }
        // SAFETY: `written_out` is writable.
        unsafe { *written_out = n };
        0
    }

    /// # Safety
    /// Invoked by kernel TTY core on flow-control stop.
    unsafe extern "C" fn tty_stop(_ctx: *mut c_void) {
        if let Some(g) = globals() {
            g.port.lock().stopped = true;
        }
    }

    /// # Safety
    /// Invoked by kernel TTY core on flow-control start.
    unsafe extern "C" fn tty_start(_ctx: *mut c_void) {
        let Some(g) = globals() else {
            return;
        };
        let start = {
            let mut p = g.port.lock();
            p.stopped = false;
            !p.busy && (p.x_char != 0 || !p.fifo.is_empty())
        };
        if start {
            g.write_work.queue_system();
        }
    }

    /// # Safety
    /// Invoked by kernel TTY core to queue an out-of-band flow-control byte.
    unsafe extern "C" fn tty_send_xchar(_ctx: *mut c_void, ch: u8) {
        let Some(g) = globals() else {
            return;
        };
        let start = {
            let mut p = g.port.lock();
            if p.out.is_none() {
                return;
            }
            p.x_char = ch;
            ch != 0 && !p.busy
        };
        if start {
            g.write_work.queue_system();
        }
    }

    /// # Safety
    /// Invoked by kernel TTY core to query available TX buffer bytes.
    unsafe extern "C" fn tty_write_room(_ctx: *mut c_void) -> usize {
        let Some(g) = globals() else {
            return 0;
        };
        let p = g.port.lock();
        if p.out.is_some() {
            WRITE_FIFO_SIZE - p.fifo.len()
        } else {
            0
        }
    }

    /// # Safety
    /// Invoked by kernel TTY core to query pending TX bytes.
    unsafe extern "C" fn tty_chars_in_buffer(_ctx: *mut c_void) -> usize {
        globals().map_or(0, |g| g.port.lock().fifo.len())
    }

    /// # Safety
    /// Invoked by kernel TTY core to discard queued TX bytes.
    unsafe extern "C" fn tty_flush_buffer(_ctx: *mut c_void) {
        if let Some(g) = globals() {
            g.port.lock().fifo.reset();
        }
    }

    /// # Safety
    /// Invoked by kernel TTY core on final close.
    unsafe extern "C" fn tty_shutdown(_ctx: *mut c_void, _down: bool, _drop_dtr: bool) {
        if let Some(g) = globals() {
            g.port.lock().stopped = false;
        }
    }

    /// # Safety
    /// Invoked by kernel TTY core on first open.
    unsafe extern "C" fn tty_activate(_ctx: *mut c_void, _admin: bool, up_out: *mut bool) -> i32 {
        let Some(g) = globals() else {
            return ENXIO;
        };
        if g.port.lock().out.is_none() {
            return ENXIO;
        }
        // SAFETY: `up_out` is writable.
        unsafe { *up_out = true };
        0
    }

    /// # Safety
    /// Invoked by kernel console subsystem (any context, under `OUTPUT_LOCK`).
    unsafe extern "C" fn tty_console_write(_ctx: *mut c_void, data: *const u8, len: usize) {
        let Some(g) = globals() else {
            return;
        };
        let slice = if len == 0 {
            &[][..]
        } else {
            // SAFETY: kernel provides readable `data[..len]`.
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        let mut p = g.port.lock();
        if p.out.is_none() {
            return;
        }
        console_push(&mut p.fifo, slice);
        drop(p);
        console_defer_kick();
    }

    /// # Safety
    /// Invoked from kernel timer tick to drain queued console output.
    unsafe extern "C" fn tty_console_kick(_ctx: *mut c_void) {
        let Some(g) = globals() else {
            return;
        };
        let start = {
            let p = g.port.lock();
            !p.busy && (p.x_char != 0 || (!p.stopped && !p.fifo.is_empty()))
        };
        if start {
            g.write_work.queue_system();
        }
    }

    // ========================================================================
    // USB driver probe / remove
    // ========================================================================

    struct BoundFtdi {
        slot_id: u8,
        bulk_out_ep: u8,
        console: Option<ConsoleHandle>,
        tty: Option<Arc<TtyHandle>>,
    }

    /// # Safety
    /// Invoked by `usbcore.ko` when an FT232 interface binds.
    unsafe extern "C" fn ftdi_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match ftdi_probe_inner(dev) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    #[inline(never)]
    fn ftdi_probe_inner(dev: *const HkDevice) -> ModResult<Box<BoundFtdi>> {
        let g = globals().ok_or(ENODEV)?;
        // SAFETY: `dev` is live during `probe`.
        let intf_raw = unsafe { hk_usb_intf_from_device(dev) };
        if intf_raw.is_null() {
            return Err(ENODEV);
        }
        let mut info = HkUsbIntfInfo::default();
        // SAFETY: `intf_raw` and `info` are valid.
        let ok = unsafe { hk_usb_intf_info(intf_raw, &raw mut info) };
        if !ok {
            // SAFETY: release owned `intf_raw`.
            unsafe { hk_usb_intf_put(intf_raw) };
            return Err(ENODEV);
        }
        // SAFETY: `dev` is live.
        let dname = unsafe { device_name_raw(dev) };
        if !info.has_bulk_eps {
            hk_mod::printkln!("ftdi_sio {}: no bulk endpoints", dname);
            // SAFETY: release owned `intf_raw`.
            unsafe { hk_usb_intf_put(intf_raw) };
            return Err(ENODEV);
        }
        // SAFETY: `intf_raw` is live; `write_bulk_callback` lives until `ftdi_exit`.
        let urb_raw = unsafe {
            hk_usb_urb_new(
                intf_raw,
                EndpointType::Bulk,
                info.bulk_out_ep & 0x0f,
                core::ptr::null(),
                BULK_OUT_SIZE,
                write_bulk_callback,
                core::ptr::null_mut(),
                None,
            )
        };
        // SAFETY: release owned `intf_raw` now that the URB holds its own `UsbHcd`.
        unsafe { hk_usb_intf_put(intf_raw) };
        if urb_raw.is_null() {
            return Err(ENOMEM);
        }
        let urb = UrbHandle { raw: urb_raw };

        hk_mod::printkln!(
            "ftdi_sio {}: FTDI USB Serial Device converter, bulk in {:#04x}, out {:#04x}",
            dname,
            info.bulk_in_ep,
            info.bulk_out_ep
        );

        // Claim port 0 if available.
        let claimed = {
            let mut p = g.port.lock();
            if p.out.is_some() {
                false
            } else {
                p.out = Some((info.slot_id, info.bulk_out_ep));
                p.fifo.reset();
                p.urb = Some(urb);
                p.busy = false;
                p.stopped = false;
                p.x_char = 0;
                true
            }
        };

        let (tty, console) = if claimed {
            // SAFETY: `dev` is live during `probe`.
            let parent_ref = unsafe { DeviceRef::from_borrowed_raw(dev) };
            let tty_ops = HkTtyOps {
                ctx: core::ptr::null_mut(),
                write: tty_write,
                stop: Some(tty_stop),
                start: Some(tty_start),
                send_xchar: Some(tty_send_xchar),
                write_room: Some(tty_write_room),
                chars_in_buffer: Some(tty_chars_in_buffer),
                flush_buffer: Some(tty_flush_buffer),
                shutdown: Some(tty_shutdown),
                activate: Some(tty_activate),
                console_write: Some(tty_console_write),
                console_kick: Some(tty_console_kick),
                drop_ctx: None,
            };
            // SAFETY: callbacks live until `ftdi_exit`; `g.owner` pins `ftdi_sio.ko`
            // while `/dev/ttyUSB0` is open.
            let tty_res = unsafe {
                TtyHandle::create_raw(
                    "ttyUSB0",
                    major::TTYUSB,
                    0,
                    parent_ref.as_ref(),
                    Some(&g.owner),
                    true,
                    tty_ops,
                )
            };
            match tty_res.and_then(try_arc) {
                Ok(t) => {
                    g.port.lock().tty = Some(t.clone());
                    let con = t.register_console(HK_CON_PRINTBUFFER).ok();
                    (Some(t), con)
                }
                Err(e) => {
                    hk_mod::printkln!("ftdi_sio {}: ttyUSB0 create failed: {e}", dname);
                    let mut p = g.port.lock();
                    p.out = None;
                    let old_urb = p.urb.take();
                    drop(p);
                    drop(old_urb);
                    (None, None)
                }
            }
        } else {
            (None, None)
        };

        let bound = BoundFtdi {
            slot_id: info.slot_id,
            bulk_out_ep: info.bulk_out_ep,
            console,
            tty,
        };
        let boxed = match try_box(bound) {
            Ok(b) => b,
            Err(e) => {
                // `bound` was moved into `try_box` and dropped on OOM (unregistering
                // console and dropping our local `tty` ref); clear `g.port` if this
                // probe claimed it so no orphaned `tty`/`urb` remains behind.
                let (old_tty, old_urb) = {
                    let mut p = g.port.lock();
                    if p.out == Some((info.slot_id, info.bulk_out_ep)) {
                        p.out = None;
                        p.busy = false;
                        p.stopped = false;
                        p.x_char = 0;
                        p.fifo.reset();
                        (p.tty.take(), p.urb.take())
                    } else {
                        (None, None)
                    }
                };
                if let Some(ref t) = old_tty {
                    t.hangup();
                }
                if let Some(u) = old_urb {
                    // SAFETY: poison any URB before dropping.
                    unsafe { hk_usb_urb_poison(u.raw) };
                    drop(u);
                }
                drop(old_tty);
                return Err(e);
            }
        };
        Ok(boxed)
    }

    /// # Safety
    /// Invoked on unbind/disconnect of an FTDI interface.
    unsafe extern "C" fn ftdi_remove(bound: *mut c_void) {
        if bound.is_null() {
            return;
        }
        let Some(g) = globals() else {
            return;
        };
        // SAFETY: `bound` is a live `BoundFtdi` exclusively unbinding.
        let b = unsafe { &mut *bound.cast::<BoundFtdi>() };
        if g.port.lock().out != Some((b.slot_id, b.bulk_out_ep)) {
            return;
        }
        // 1. Unregister console FIRST (drains any concurrent `console_write`/`console_kick`).
        drop(b.console.take());
        // 2. Hang up open tty sessions.
        if let Some(ref t) = b.tty {
            t.hangup();
        }
        // 3. Detach port state and take the write URB.
        let (urb, tty_in_port) = {
            let mut p = g.port.lock();
            p.out = None;
            p.fifo.reset();
            p.stopped = false;
            p.x_char = 0;
            (p.urb.take(), p.tty.take())
        };
        if let Some(ref t) = b.tty {
            t.write_wakeup();
        }
        // 4. Poison write URB and wait for giveback completion.
        if let Some(u) = urb {
            // SAFETY: sleepable thread context; `u.raw` is live.
            unsafe { hk_usb_urb_poison(u.raw) };
            drop(u);
        }
        // 5. Flush deferred write work and TTY flip buffer before destroying TTY.
        g.write_work.flush();
        if let Some(ref t) = b.tty {
            t.flush_flip();
        }
        drop(tty_in_port);
        drop(b.tty.take());
    }

    /// # Safety
    /// Invoked once when `BoundFtdi` drops.
    unsafe extern "C" fn ftdi_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(bound.cast::<BoundFtdi>())) };
        }
    }

    static FTDI_IDS: [UsbDeviceId; 1] = [UsbDeviceId::device(FTDI_VID, FTDI_8U232AM_PID)];

    extern "C" fn ftdi_init() -> i32 {
        let init = || -> ModResult<()> {
            let owner = ModuleOwner::capture();
            let port = IrqSpinlock::try_new(
                PortState {
                    out: None,
                    fifo: Kfifo::try_new()?,
                    urb: None,
                    tty: None,
                    busy: false,
                    stopped: false,
                    x_char: 0,
                },
                3,
            )?;
            let write_work = Work::try_new(write_start)?;
            let g = try_box(FtdiGlobals {
                port,
                write_work,
                err_once: AtomicBool::new(false),
                owner,
            })?;
            GLOBALS.store(Box::into_raw(g), Ordering::Release);

            let ops = HkDriverOps {
                ctx: core::ptr::null_mut(),
                probe: ftdi_probe,
                remove: Some(ftdi_remove),
                shutdown: None,
                drop_bound: Some(ftdi_drop_bound),
                drop_ctx: None,
            };
            let name = b"ftdi_sio";
            // SAFETY: `FTDI_IDS` is static; callbacks live until `ftdi_exit`.
            let drv = unsafe {
                hk_usb_driver_register(
                    name.as_ptr(),
                    name.len(),
                    name.as_ptr(),
                    name.len(),
                    FTDI_IDS.as_ptr(),
                    FTDI_IDS.len(),
                    &raw const ops,
                )
            };
            if drv.is_null() {
                let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
                if !p.is_null() {
                    // SAFETY: reclaim `g` on registration failure.
                    unsafe { drop(Box::from_raw(p)) };
                }
                return Err(ENOMEM);
            }
            FTDI_DRV.store(drv, Ordering::Release);
            Ok(())
        };
        match init() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    extern "C" fn ftdi_exit() {
        let drv = FTDI_DRV.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !drv.is_null() {
            // SAFETY: unregisters driver and runs `ftdi_remove` on any bound port.
            unsafe { hk_usb_driver_unregister(drv) };
        }
        flush_system_wq();
        let p = GLOBALS.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `ftdi_init`.
            unsafe { drop(Box::from_raw(p)) };
        }
        hk_mod::printkln!("ftdi_sio: unloaded");
    }

    hk_mod::define_module! {
        name: "ftdi_sio",
        license: "MIT",
        description: "FTDI USB Serial converter (ttyUSB0) driver",
        alias: "usb:v0403p6001d*dc*dsc*dp*ic*isc*ip*",
        init: ftdi_init,
        exit: Some(ftdi_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::{Kfifo, console_push};

    #[test]
    fn console_cr_after_lf() {
        let mut f = Kfifo::<64>::try_new().unwrap();
        console_push(&mut f, b"a\nb\n\nc");
        let mut b = [0u8; 64];
        let n = f.pop(&mut b);
        assert_eq!(&b[..n], b"a\n\rb\n\r\n\rc");
    }
}
