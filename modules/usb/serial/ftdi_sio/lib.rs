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

/// Linux `c_cflag` bits (`include/uapi/asm-generic/termbits.h`).
pub const CSIZE: u32 = 0x30;
pub const CS5: u32 = 0x00;
pub const CS6: u32 = 0x10;
pub const CS7: u32 = 0x20;
pub const CS8: u32 = 0x30;
pub const CSTOPB: u32 = 0x40;
pub const PARENB: u32 = 0x100;
pub const PARODD: u32 = 0x200;
pub const CMSPAR: u32 = 0x4000_0000;

/// FTDI vendor control requests (Linux `drivers/usb/serial/ftdi_sio.h`).
pub const FTDI_REQ_TYPE_OUT: u8 = 0x40;
pub const FTDI_SIO_SET_BAUDRATE_REQUEST: u8 = 0x03;
pub const FTDI_SIO_SET_DATA_REQUEST: u8 = 0x04;

/// Minimum and maximum representable baud rates for FT232 (48 MHz / 16 base).
pub const FTDI_MIN_BAUD: u32 = 184;
pub const FTDI_MAX_BAUD: u32 = 3_000_000;

/// Encode a requested baud rate into FTDI FT232 `(wValue, wIndex)` divisor
/// words (Linux `ftdi_232bm_baud_base_to_divisor`, 48 MHz clock base).
///
/// A requested baud of `0` defaults to `9600`; non-zero rates outside
/// `[FTDI_MIN_BAUD, FTDI_MAX_BAUD]` are clamped.
pub fn ftdi_baud_divisor(baud: u32) -> (u16, u16) {
    const DIVFRAC: [u32; 8] = [0, 3, 2, 4, 1, 5, 6, 7];
    const BASE_DIV2: u64 = 24_000_000; // 48 MHz / 2 = 3 MHz * 8 (1/8-step fixed point)
    const MAX_DIVISOR3: u32 = (0x3FFF << 3) | 7;

    let clamped = if baud == 0 {
        9600
    } else {
        baud.clamp(FTDI_MIN_BAUD, FTDI_MAX_BAUD)
    };
    let b = u64::from(clamped);
    let divisor3 = ((BASE_DIV2 + b / 2) / b).clamp(8, u64::from(MAX_DIVISOR3)) as u32;
    let mut encoded = (divisor3 >> 3) | (DIVFRAC[(divisor3 & 7) as usize] << 14);
    // Hardware special cases (FTDI AN232B-05 / Linux `ftdi_232bm_baud_base_to_divisor`).
    if encoded == 1 {
        encoded = 0; // 3,000,000 baud
    } else if encoded == 0x4001 {
        encoded = 1; // 2,000,000 baud
    }
    ((encoded & 0xFFFF) as u16, ((encoded >> 16) & 0xFFFF) as u16)
}

/// Encode termios `c_cflag` data bits, parity, and stop bits into the FTDI
/// `FTDI_SIO_SET_DATA_REQUEST` `wValue` word (Linux `ftdi_set_termios`).
///
/// FT232 supports 7 or 8 data bits; `CS5`/`CS6` are promoted to 8 data bits.
pub fn ftdi_data_bits_val(c_cflag: u32) -> u16 {
    const PARITY_NONE: u16 = 0x0 << 8;
    const PARITY_ODD: u16 = 0x1 << 8;
    const PARITY_EVEN: u16 = 0x2 << 8;
    const PARITY_MARK: u16 = 0x3 << 8;
    const PARITY_SPACE: u16 = 0x4 << 8;
    const STOP_BITS_1: u16 = 0x0 << 11;
    const STOP_BITS_2: u16 = 0x2 << 11;

    let data_bits: u16 = match c_cflag & CSIZE {
        CS7 => 7,
        _ => 8,
    };
    let parity = if c_cflag & PARENB != 0 {
        if c_cflag & CMSPAR != 0 {
            if c_cflag & PARODD != 0 {
                PARITY_MARK
            } else {
                PARITY_SPACE
            }
        } else if c_cflag & PARODD != 0 {
            PARITY_ODD
        } else {
            PARITY_EVEN
        }
    } else {
        PARITY_NONE
    };
    let stop_bits = if c_cflag & CSTOPB != 0 {
        STOP_BITS_2
    } else {
        STOP_BITS_1
    };
    data_bits | parity | stop_bits
}

#[cfg(not(test))]
mod ko {
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, Ordering};

    use hk_mod::chardev::major;
    use hk_mod::dev::DeviceRef;
    use hk_mod::drv_abi::HkTtyTermios;
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ENXIO, ModResult};
    use hk_mod::sync::{IrqSpinlock, ModuleOwner, SleepMutex, with_gfp_atomic};
    use hk_mod::try_arc;
    use hk_mod::tty::{
        ConsoleHandle, HK_CON_PRINTBUFFER, TtyHandle, TtyOps, WAKEUP_CHARS, console_defer_kick,
    };
    use hk_mod::work::{Work, flush_system_wq};
    use hk_usb_abi::{
        EndpointType, HkUsbIntf, HkUsbIntfInfo, HkUsbUrb, SetupPacket, USB_CTRL_SET_TIMEOUT,
        UsbDeviceId, UsbDriverOps, UsbDriverReg, UsbError, hk_usb_control_msg,
        hk_usb_intf_from_device, hk_usb_intf_get, hk_usb_intf_info, hk_usb_intf_put,
        hk_usb_urb_fill, hk_usb_urb_get, hk_usb_urb_new, hk_usb_urb_poison, hk_usb_urb_put,
        hk_usb_urb_status, hk_usb_urb_submit,
    };

    use super::{
        CS5, CS6, CS8, CSIZE, FTDI_MAX_BAUD, FTDI_MIN_BAUD, FTDI_REQ_TYPE_OUT,
        FTDI_SIO_SET_BAUDRATE_REQUEST, FTDI_SIO_SET_DATA_REQUEST, Kfifo, console_push,
        ftdi_baud_divisor, ftdi_data_bits_val,
    };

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

    /// Owned handle to a bound USB interface exported by `usbcore.ko`.
    struct IntfHandle {
        raw: *mut HkUsbIntf,
    }

    // SAFETY: `HkUsbIntf` is an `Arc<UsbIntfHandle>` (`Send + Sync`) inside `usbcore.ko`.
    unsafe impl Send for IntfHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for IntfHandle {}

    impl Clone for IntfHandle {
        fn clone(&self) -> Self {
            // SAFETY: `self.raw` is a live owned handle (`hk_usb_intf_get` is atomic refcount bump).
            let raw = unsafe { hk_usb_intf_get(self.raw) };
            Self { raw }
        }
    }

    impl Drop for IntfHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: releases one owned reference.
                unsafe { hk_usb_intf_put(self.raw) };
            }
        }
    }

    struct PortState {
        out: Option<(u8, u8)>,
        intf: Option<IntfHandle>,
        fifo: Kfifo<WRITE_FIFO_SIZE>,
        urb: Option<UrbHandle>,
        tty: Option<Arc<TtyHandle>>,
        busy: bool,
        stopped: bool,
        x_char: u8,
    }

    struct FtdiCore {
        port: IrqSpinlock<PortState>,
        err_once: AtomicBool,
        owner: ModuleOwner,
    }

    struct FtdiShared {
        core: Arc<FtdiCore>,
        write_work: Arc<Work>,
    }

    fn write_error(core: &FtdiCore, e: UsbError) {
        if !core.err_once.swap(true, Ordering::Relaxed) {
            hk_mod::printkln!(
                "ftdi_sio: write_bulk_callback - nonzero urb status: {:?}",
                e
            );
        }
    }

    fn write_start(core: &FtdiCore) {
        let mut chunk = [0u8; BULK_OUT_SIZE];
        let (urb, tty, n, wake) = {
            let mut p = core.port.lock();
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
            // handle is ever dropped while holding `core.port` (`IrqSpinlock`).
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
            core.port.lock().busy = false;
            if let Some(ref t) = tty {
                t.write_wakeup();
            }
            if e != UsbError::Rejected {
                write_error(core, e);
            }
        }
    }

    /// # Safety
    /// Invoked from `usbcore`'s `usb_bh` bottom half (non-sleeping) with `ctx` = `Arc<FtdiCore>`.
    unsafe extern "C" fn write_bulk_callback(ctx: *mut c_void, urb: *const HkUsbUrb) {
        if ctx.is_null() {
            return;
        }
        // SAFETY: `ctx` is a live `Arc<FtdiCore>` owned by the URB callback.
        let core = unsafe { &*ctx.cast::<FtdiCore>() };
        core.port.lock().busy = false;
        // SAFETY: `urb` is live for this callback.
        let st = UsbError::from_code(unsafe { hk_usb_urb_status(urb) });
        match st {
            Err(UsbError::Killed | UsbError::Shutdown) => return,
            Err(e) => write_error(core, e),
            Ok(()) => {}
        }
        with_gfp_atomic(|| write_start(core));
    }

    /// # Safety
    /// Invoked once when `usbcore` drops the write URB's completion callback.
    unsafe extern "C" fn drop_urb_core(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: matches `Arc::into_raw` in `FtdiDriver::probe`.
            unsafe { drop(Arc::from_raw(ctx.cast::<FtdiCore>())) };
        }
    }

    // ========================================================================
    // Dynamic TTY & console callbacks (`TtyOps`)
    // ========================================================================

    struct FtdiTtyOps {
        shared: Arc<FtdiShared>,
    }

    impl TtyOps for FtdiTtyOps {
        const HAS_SET_TERMIOS: bool = true;

        fn write(&self, slice: &[u8]) -> ModResult<usize> {
            let (n, start) = {
                let mut p = self.shared.core.port.lock();
                if p.out.is_none() {
                    return Err(EIO);
                }
                let n = p.fifo.push(slice);
                (n, n > 0 && !p.busy && !p.stopped)
            };
            if start {
                self.shared.write_work.queue_system();
            }
            Ok(n)
        }

        fn stop(&self) {
            self.shared.core.port.lock().stopped = true;
        }

        fn start(&self) {
            let start = {
                let mut p = self.shared.core.port.lock();
                p.stopped = false;
                !p.busy && (p.x_char != 0 || !p.fifo.is_empty())
            };
            if start {
                self.shared.write_work.queue_system();
            }
        }

        fn send_xchar(&self, ch: u8) {
            let start = {
                let mut p = self.shared.core.port.lock();
                if p.out.is_none() {
                    return;
                }
                p.x_char = ch;
                ch != 0 && !p.busy
            };
            if start {
                self.shared.write_work.queue_system();
            }
        }

        fn write_room(&self) -> usize {
            let p = self.shared.core.port.lock();
            if p.out.is_some() {
                WRITE_FIFO_SIZE - p.fifo.len()
            } else {
                0
            }
        }

        fn chars_in_buffer(&self) -> usize {
            self.shared.core.port.lock().fifo.len()
        }

        fn flush_buffer(&self) {
            self.shared.core.port.lock().fifo.reset();
        }

        fn shutdown(&self, _down: bool, _drop_dtr: bool) {
            self.shared.core.port.lock().stopped = false;
        }

        fn activate(&self, _admin: bool) -> ModResult<bool> {
            if self.shared.core.port.lock().out.is_none() {
                return Err(ENXIO);
            }
            Ok(true)
        }

        fn set_termios(&self, t: &mut HkTtyTermios, _old: &HkTtyTermios) {
            // FT232 only supports 7 or 8 data bits; promote CS5/CS6 to CS8.
            if matches!(t.c_cflag & CSIZE, CS5 | CS6) {
                t.c_cflag = (t.c_cflag & !CSIZE) | CS8;
            }
            let data_val = ftdi_data_bits_val(t.c_cflag);
            let baud = (t.c_ospeed != 0).then(|| {
                let clamped = t.c_ospeed.clamp(FTDI_MIN_BAUD, FTDI_MAX_BAUD);
                t.c_ospeed = clamped;
                t.c_ispeed = clamped;
                clamped
            });

            // Clone `IntfHandle` under `core.port` (`IrqSpinlock`) and release before sleeping USB I/O.
            let intf = {
                let p = self.shared.core.port.lock();
                p.intf.clone()
            };
            let Some(intf) = intf else {
                return;
            };

            let set_data = SetupPacket {
                request_type: FTDI_REQ_TYPE_OUT,
                request: FTDI_SIO_SET_DATA_REQUEST,
                value: data_val,
                index: 0,
                length: 0,
            };
            // SAFETY: `intf.raw` is live; zero-length OUT control transfer in thread context.
            let _ = unsafe {
                hk_usb_control_msg(
                    intf.raw,
                    &raw const set_data,
                    core::ptr::null_mut(),
                    0,
                    USB_CTRL_SET_TIMEOUT,
                    core::ptr::null_mut(),
                )
            };

            if let Some(b) = baud {
                let (w_value, w_index) = ftdi_baud_divisor(b);
                let set_baud = SetupPacket {
                    request_type: FTDI_REQ_TYPE_OUT,
                    request: FTDI_SIO_SET_BAUDRATE_REQUEST,
                    value: w_value,
                    index: w_index,
                    length: 0,
                };
                // SAFETY: `intf.raw` is live; zero-length OUT control transfer in thread context.
                let _ = unsafe {
                    hk_usb_control_msg(
                        intf.raw,
                        &raw const set_baud,
                        core::ptr::null_mut(),
                        0,
                        USB_CTRL_SET_TIMEOUT,
                        core::ptr::null_mut(),
                    )
                };
            }
        }

        fn console_write(&self, slice: &[u8]) {
            let mut p = self.shared.core.port.lock();
            if p.out.is_none() {
                return;
            }
            console_push(&mut p.fifo, slice);
            drop(p);
            console_defer_kick();
        }

        fn console_kick(&self) {
            let start = {
                let p = self.shared.core.port.lock();
                !p.busy && (p.x_char != 0 || (!p.stopped && !p.fifo.is_empty()))
            };
            if start {
                self.shared.write_work.queue_system();
            }
        }
    }

    // ========================================================================
    // USB driver probe / remove
    // ========================================================================

    struct BoundPortHandles {
        console: Option<ConsoleHandle>,
        tty: Option<Arc<TtyHandle>>,
    }

    struct BoundFtdi {
        slot_id: u8,
        bulk_out_ep: u8,
        handles: SleepMutex<BoundPortHandles>,
    }

    struct FtdiDriver {
        shared: Arc<FtdiShared>,
    }

    impl UsbDriverOps for FtdiDriver {
        type Bound = BoundFtdi;

        #[inline(never)]
        fn probe(&self, dev: &DeviceRef) -> ModResult<BoundFtdi> {
            let g = &self.shared;
            // SAFETY: `dev` is live during `probe`.
            let intf_raw = unsafe { hk_usb_intf_from_device(dev.as_ptr()) };
            if intf_raw.is_null() {
                return Err(ENODEV);
            }
            let intf = IntfHandle { raw: intf_raw };
            let mut info = HkUsbIntfInfo::default();
            // SAFETY: `intf.raw` and `info` are valid.
            if !unsafe { hk_usb_intf_info(intf.raw, &raw mut info) } {
                return Err(ENODEV);
            }
            let dname = dev.name();
            if !info.has_bulk_eps {
                hk_mod::printkln!("ftdi_sio {}: no bulk endpoints", dname);
                return Err(ENODEV);
            }
            let handles_lock = SleepMutex::try_new(
                BoundPortHandles {
                    console: None,
                    tty: None,
                },
                0,
            )?;
            let cb_ctx = Arc::into_raw(Arc::clone(&g.core))
                .cast_mut()
                .cast::<c_void>();
            // SAFETY: `intf.raw` is live; `hk_usb_urb_new` takes ownership of `cb_ctx`
            // and drops it via `drop_urb_core` on failure or URB teardown.
            let urb_raw = unsafe {
                hk_usb_urb_new(
                    intf.raw,
                    EndpointType::Bulk,
                    info.bulk_out_ep & 0x0f,
                    core::ptr::null(),
                    BULK_OUT_SIZE,
                    write_bulk_callback,
                    cb_ctx,
                    Some(drop_urb_core),
                )
            };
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

            // Claim port 0 if available; keep unclaimed `intf`/`urb` to drop outside lock.
            let unclaimed = {
                let mut p = g.core.port.lock();
                if p.out.is_some() {
                    Some((intf, urb))
                } else {
                    p.out = Some((info.slot_id, info.bulk_out_ep));
                    p.intf = Some(intf);
                    p.fifo.reset();
                    p.urb = Some(urb);
                    p.busy = false;
                    p.stopped = false;
                    p.x_char = 0;
                    None
                }
            };
            let claimed = unclaimed.is_none();
            drop(unclaimed);

            let (tty, console) = if claimed {
                let tty_res = TtyHandle::register(
                    "ttyUSB0",
                    major::TTYUSB,
                    0,
                    Some(dev),
                    Some(&g.core.owner),
                    true,
                    FtdiTtyOps {
                        shared: Arc::clone(g),
                    },
                );
                match tty_res.and_then(try_arc) {
                    Ok(t) => {
                        g.core.port.lock().tty = Some(t.clone());
                        let con = t.register_console(HK_CON_PRINTBUFFER).ok();
                        (Some(t), con)
                    }
                    Err(e) => {
                        hk_mod::printkln!("ftdi_sio {}: ttyUSB0 create failed: {e}", dname);
                        let mut p = g.core.port.lock();
                        p.out = None;
                        let old_intf = p.intf.take();
                        let old_urb = p.urb.take();
                        drop(p);
                        drop(old_urb);
                        drop(old_intf);
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };

            {
                let mut h = handles_lock.lock();
                h.console = console;
                h.tty = tty;
            }
            Ok(BoundFtdi {
                slot_id: info.slot_id,
                bulk_out_ep: info.bulk_out_ep,
                handles: handles_lock,
            })
        }

        fn remove(&self, b: &BoundFtdi) {
            let g = &self.shared;
            if g.core.port.lock().out != Some((b.slot_id, b.bulk_out_ep)) {
                return;
            }
            let (console, tty) = {
                let mut h = b.handles.lock();
                (h.console.take(), h.tty.take())
            };
            // 1. Unregister console FIRST (drains any concurrent `console_write`/`console_kick`).
            drop(console);
            // 2. Hang up open tty sessions.
            if let Some(ref t) = tty {
                t.hangup();
            }
            // 3. Detach port state and take the interface + write URB.
            let (intf, urb, tty_in_port) = {
                let mut p = g.core.port.lock();
                p.out = None;
                p.fifo.reset();
                p.stopped = false;
                p.x_char = 0;
                (p.intf.take(), p.urb.take(), p.tty.take())
            };
            if let Some(ref t) = tty {
                t.write_wakeup();
            }
            // 4. Poison write URB and wait for giveback completion.
            if let Some(u) = urb {
                // SAFETY: sleepable thread context; `u.raw` is live.
                unsafe { hk_usb_urb_poison(u.raw) };
                drop(u);
            }
            drop(intf);
            // 5. Flush deferred write work and TTY flip buffer before destroying TTY.
            g.write_work.flush();
            if let Some(ref t) = tty {
                t.flush_flip();
            }
            drop(tty_in_port);
            drop(tty);
        }
    }

    static FTDI_IDS: [UsbDeviceId; 1] = [UsbDeviceId::device(FTDI_VID, FTDI_8U232AM_PID)];

    struct FtdiMod {
        drv: Option<UsbDriverReg>,
        _shared: Arc<FtdiShared>,
    }

    impl Drop for FtdiMod {
        fn drop(&mut self) {
            drop(self.drv.take());
            flush_system_wq();
            hk_mod::printkln!("ftdi_sio: unloaded");
        }
    }

    fn ftdi_init() -> ModResult<FtdiMod> {
        let owner = ModuleOwner::capture()?;
        let port = IrqSpinlock::try_new(
            PortState {
                out: None,
                intf: None,
                fifo: Kfifo::try_new()?,
                urb: None,
                tty: None,
                busy: false,
                stopped: false,
                x_char: 0,
            },
            3,
        )?;
        let core = try_arc(FtdiCore {
            port,
            err_once: AtomicBool::new(false),
            owner,
        })?;
        let core_for_work = Arc::clone(&core);
        let write_work = try_arc(Work::try_new(move || write_start(&core_for_work))?)?;
        let shared = try_arc(FtdiShared { core, write_work })?;
        let drv = UsbDriverReg::register(
            "ftdi_sio",
            Some("ftdi_sio"),
            &FTDI_IDS,
            Some(&shared.core.owner),
            FtdiDriver {
                shared: Arc::clone(&shared),
            },
        )?;
        Ok(FtdiMod {
            drv: Some(drv),
            _shared: shared,
        })
    }

    hk_mod::define_module! {
        name: "ftdi_sio",
        license: "MIT",
        description: "FTDI USB Serial converter (ttyUSB0) driver",
        alias: "usb:v0403p6001d*dc*dsc*dp*ic*isc*ip*",
        state: FtdiMod,
        init: ftdi_init,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CMSPAR, CS5, CS6, CS7, CS8, CSTOPB, Kfifo, PARENB, PARODD, console_push, ftdi_baud_divisor,
        ftdi_data_bits_val,
    };

    #[test]
    fn console_cr_after_lf() {
        let mut f = Kfifo::<64>::try_new().unwrap();
        console_push(&mut f, b"a\nb\n\nc");
        let mut b = [0u8; 64];
        let n = f.pop(&mut b);
        assert_eq!(&b[..n], b"a\n\rb\n\r\n\rc");
    }

    #[test]
    fn baud_divisor_standard_and_clamp() {
        // 9600: 24_000_000 / 9600 = 2500 -> int=312 (0x138), frac=4 (divfrac[4]=1 -> 0x4000)
        assert_eq!(ftdi_baud_divisor(9600), (0x4138, 0));
        // 115200: round(24_000_000 / 115200) = 208 -> int=26 (0x1A), frac=0
        assert_eq!(ftdi_baud_divisor(115200), (0x001A, 0));
        // 38400: 24_000_000 / 38400 = 625 -> int=78 (0x4E), frac=1 (divfrac[1]=3 -> 0xC000)
        assert_eq!(ftdi_baud_divisor(38400), (0xC04E, 0));
        // 0 defaults to 9600 without dividing by zero
        assert_eq!(ftdi_baud_divisor(0), ftdi_baud_divisor(9600));
        // High special cases and clamping
        assert_eq!(ftdi_baud_divisor(3_000_000), (0, 0));
        assert_eq!(ftdi_baud_divisor(10_000_000), (0, 0));
        assert_eq!(ftdi_baud_divisor(2_000_000), (1, 0));
        // Low clamping stays within 14-bit integer divisor without overflow
        assert_eq!(ftdi_baud_divisor(50), ftdi_baud_divisor(184));
        // Fractional sub-divisor using bit 16 in wIndex (e.g. divfrac[3] = 4 -> wIndex = 1)
        let (_, idx) = ftdi_baud_divisor(24_000_000 / ((100 << 3) | 3));
        assert_eq!(idx, 1);
    }

    #[test]
    fn data_bits_encoding() {
        // 8N1
        assert_eq!(ftdi_data_bits_val(CS8), 0x0008);
        // 7E1
        assert_eq!(ftdi_data_bits_val(CS7 | PARENB), 0x0207);
        // 8O2
        assert_eq!(ftdi_data_bits_val(CS8 | PARENB | PARODD | CSTOPB), 0x1108);
        // CS5/CS6 promote to 8 data bits
        assert_eq!(ftdi_data_bits_val(CS5), 0x0008);
        assert_eq!(ftdi_data_bits_val(CS6), 0x0008);
        // Mark & Space parity (CMSPAR)
        assert_eq!(ftdi_data_bits_val(CS8 | PARENB | CMSPAR | PARODD), 0x0308);
        assert_eq!(ftdi_data_bits_val(CS8 | PARENB | CMSPAR), 0x0408);
    }
}
