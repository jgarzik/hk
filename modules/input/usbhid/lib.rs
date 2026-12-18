//! Loadable USB HID Boot Keyboard Driver (`usbhid.ko`, Linux `drivers/hid/usbhid/usbkbd.c`).
//!
//! Binds USB HID Boot Interface Keyboard interfaces (`class=0x03, subclass=0x01,
//! protocol=0x01`), issues `SET_PROTOCOL(0)` + `SET_IDLE(0)`, registers a kernel
//! `InputDev`, polls the interrupt-IN endpoint with an async URB, translates 8-byte
//! boot keyboard reports into `EV_KEY` + `SYN_REPORT`, and writes keyboard LEDs via
//! deferred `SET_REPORT` control transfers on `SYSTEM_WQ`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

/// Linux `usb_kbd_keycode[256]` (HID Usage Page 0x07 -> Linux `KEY_*`).
#[rustfmt::skip]
pub const USB_KBD_KEYCODE: [u16; 256] = [
      0,  0,  0,  0, 30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38,
     50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44,  2,  3,
      4,  5,  6,  7,  8,  9, 10, 11, 28,  1, 14, 15, 57, 12, 13, 26,
     27, 43, 43, 39, 40, 41, 51, 52, 53, 58, 59, 60, 61, 62, 63, 64,
     65, 66, 67, 68, 87, 88, 99, 70,119,110,102,104,111,107,109,106,
    105,108,103, 69, 98, 55, 74, 78, 96, 79, 80, 81, 75, 76, 77, 71,
     72, 73, 82, 83, 86,127,116,117,183,184,185,186,187,188,189,190,
    191,192,193,194,134,138,130,132,128,129,131,137,133,135,136,113,
    115,114,  0,  0,  0,121,  0, 89, 93,124, 92, 94, 95,  0,  0,  0,
    122,123, 90, 91, 85,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
      0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
     29, 42, 56,125, 97, 54,100,126,164,166,165,163,161,115,114,113,
    150,158,159,128,136,177,178,176,142,152,173,140,  0,  0,  0,  0,
];

/// Compute `(keycode, pressed)` transitions between `old` and `new` 8-byte HID
/// boot keyboard reports, returning the number of events written to `out`.
///
/// Matches Linux `usb_kbd_irq` semantics: modifier bits 0..8 map to indices
/// `224..232`, and rollover/error codes `<= 3` in bytes `2..8` are ignored.
pub fn diff_boot_report(old: &[u8; 8], new: &[u8; 8], out: &mut [(u16, i32); 20]) -> usize {
    // ErrorRollOver (0x01) in any key slot: ignore key array (keep old key state).
    let rollover = new[2..8].contains(&0x01);
    let mut n = 0usize;

    for i in 0..8usize {
        let prev = (old[0] >> i) & 1;
        let cur = (new[0] >> i) & 1;
        if prev != cur {
            let code = USB_KBD_KEYCODE[224 + i];
            if code != 0 && n < out.len() {
                out[n] = (code, i32::from(cur));
                n += 1;
            }
        }
    }

    if !rollover {
        for &ok in &old[2..8] {
            if ok > 3 && !new[2..8].contains(&ok) {
                let code = USB_KBD_KEYCODE[usize::from(ok)];
                if code != 0 && n < out.len() {
                    out[n] = (code, 0);
                    n += 1;
                }
            }
        }
        for &nk in &new[2..8] {
            if nk > 3 && !old[2..8].contains(&nk) {
                let code = USB_KBD_KEYCODE[usize::from(nk)];
                if code != 0 && n < out.len() {
                    out[n] = (code, 1);
                    n += 1;
                }
            }
        }
    }
    n
}

#[cfg(not(test))]
mod ko {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::sync::{Arc, Weak};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering};

    use hk_mod::drv_abi::{HkDevice, HkDriver, HkDriverOps, HkInputId};
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ModResult};
    use hk_mod::input::codes::{
        BUS_USB, EV_KEY, EV_LED, EV_REP, LED_CAPSL, LED_COMPOSE, LED_KANA, LED_NUML, LED_SCROLLL,
    };
    use hk_mod::input::{InputDev, InputDevBuilder, InputDevOps};
    use hk_mod::sync::IrqSpinlock;
    use hk_mod::work::Work;
    use hk_mod::{printkln, try_arc, try_box};
    use hk_usb_abi::{
        EndpointType, HkUsbIntf, HkUsbIntfInfo, HkUsbUrb, SetupPacket, UsbDeviceId, UsbError,
        class, hk_usb_control_msg, hk_usb_driver_register, hk_usb_driver_unregister,
        hk_usb_intf_from_device, hk_usb_intf_info, hk_usb_intf_put, hk_usb_urb_actual_length,
        hk_usb_urb_copy_out, hk_usb_urb_fill, hk_usb_urb_new, hk_usb_urb_poison, hk_usb_urb_put,
        hk_usb_urb_status, hk_usb_urb_submit,
    };

    use super::{USB_KBD_KEYCODE, diff_boot_report};

    const HID_SUBCLASS_BOOT: u8 = 0x01;
    const HID_PROTOCOL_KEYBOARD: u8 = 0x01;
    const HID_REQ_SET_REPORT: u8 = 0x09;
    const HID_REQ_SET_IDLE: u8 = 0x0A;
    const HID_REQ_SET_PROTOCOL: u8 = 0x0B;

    const HID_CTRL_TIMEOUT_MS: u64 = 1000;

    static USBHID_DRV: AtomicPtr<HkDriver> = AtomicPtr::new(core::ptr::null_mut());

    struct IntfHandle(*mut HkUsbIntf);
    // SAFETY: `HkUsbIntf` wraps `Arc<UsbIntfHandle>` (`Send + Sync`) inside `usbcore.ko`.
    unsafe impl Send for IntfHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for IntfHandle {}

    impl Drop for IntfHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: releases owned reference from `hk_usb_intf_from_device`.
                unsafe { hk_usb_intf_put(self.0) };
            }
        }
    }

    struct UrbHandle(*mut HkUsbUrb);
    // SAFETY: `HkUsbUrb` wraps `Arc<Urb>` (`Send + Sync`) inside `usbcore.ko`.
    unsafe impl Send for UrbHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for UrbHandle {}

    impl Drop for UrbHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: releases owned reference from `hk_usb_urb_new`.
                unsafe { hk_usb_urb_put(self.0) };
            }
        }
    }

    struct LedShared {
        intf: IntfHandle,
        ifnum: u8,
        disconnected: AtomicBool,
        led_bits: AtomicU8,
        sent_leds: AtomicU8,
    }

    struct LedOps {
        shared: Arc<LedShared>,
        work: Arc<Work>,
    }

    impl InputDevOps for LedOps {
        fn event(&self, type_: u16, code: u16, value: i32) -> i32 {
            if type_ != EV_LED {
                return 0;
            }
            let bit: u8 = match code {
                LED_NUML => 1 << 0,
                LED_CAPSL => 1 << 1,
                LED_SCROLLL => 1 << 2,
                LED_COMPOSE => 1 << 3,
                LED_KANA => 1 << 4,
                _ => return 0,
            };
            if value != 0 {
                self.shared.led_bits.fetch_or(bit, Ordering::AcqRel);
            } else {
                self.shared.led_bits.fetch_and(!bit, Ordering::AcqRel);
            }
            if !self.shared.disconnected.load(Ordering::Acquire) {
                let _ = self.work.queue_system();
            }
            0
        }
    }

    struct UsbHidKbd {
        shared: Arc<LedShared>,
        input: InputDev,
        old_report: IrqSpinlock<[u8; 8]>,
        report_len: usize,
        led_work: Arc<Work>,
    }

    struct UsbHidBound {
        kbd: Arc<UsbHidKbd>,
        irq_urb: UrbHandle,
    }

    fn send_leds(shared: &LedShared) {
        if shared.disconnected.load(Ordering::Acquire) {
            return;
        }
        let target = shared.led_bits.load(Ordering::Acquire);
        if shared.sent_leds.swap(target, Ordering::AcqRel) == target {
            return;
        }
        let mut data = [target];
        let setup = SetupPacket {
            request_type: 0x21,
            request: HID_REQ_SET_REPORT,
            value: 0x0200, // Output report, ID 0
            index: u16::from(shared.ifnum),
            length: 1,
        };
        let mut actual = 0usize;
        // SAFETY: `shared.intf.0`, `setup`, and `data` are valid in sleepable workqueue context.
        let _ = unsafe {
            hk_usb_control_msg(
                shared.intf.0,
                &raw const setup,
                data.as_mut_ptr(),
                data.len(),
                HID_CTRL_TIMEOUT_MS,
                &raw mut actual,
            )
        };
    }

    /// # Safety
    /// Invoked from `usbcore`'s `usb_bh` workqueue with `ctx = Box<Weak<UsbHidKbd>>`.
    unsafe extern "C" fn intr_complete(ctx: *mut c_void, urb: *const HkUsbUrb) {
        if ctx.is_null() || urb.is_null() {
            return;
        }
        // SAFETY: `ctx` points to live `Weak<UsbHidKbd>` owned by URB callback.
        let Some(kbd) = (unsafe { &*ctx.cast::<Weak<UsbHidKbd>>() }).upgrade() else {
            return;
        };
        if kbd.shared.disconnected.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: `urb` is live for this callback.
        let st = UsbError::from_code(unsafe { hk_usb_urb_status(urb) });
        match st {
            Ok(()) => {
                // SAFETY: `urb` is live for this callback.
                let actual = unsafe { hk_usb_urb_actual_length(urb) };
                if actual >= 8 {
                    let mut buf = [0u8; 8];
                    let mut copied = 0usize;
                    // SAFETY: `urb` and `buf` are valid.
                    let rc = unsafe {
                        hk_usb_urb_copy_out(urb, buf.as_mut_ptr(), buf.len(), &raw mut copied)
                    };
                    if rc == 0 && copied >= 8 {
                        let mut events = [(0u16, 0i32); 20];
                        let n = {
                            let mut old = kbd.old_report.lock();
                            let n = diff_boot_report(&old, &buf, &mut events);
                            if !buf[2..8].contains(&0x01) {
                                *old = buf;
                            } else {
                                old[0] = buf[0];
                            }
                            n
                        };
                        if n > 0 {
                            for &(code, val) in &events[..n] {
                                kbd.input.event(EV_KEY, code, val);
                            }
                            kbd.input.sync();
                        }
                    }
                }
            }
            Err(
                UsbError::Killed | UsbError::Unlinked | UsbError::Shutdown | UsbError::NoDevice,
            ) => {
                return;
            }
            Err(_) => {}
        }

        if kbd.shared.disconnected.load(Ordering::Acquire) {
            return;
        }
        let mut filled = 0usize;
        // SAFETY: `urb` is live; null data pointer prepares an IN transfer.
        let fill_rc =
            unsafe { hk_usb_urb_fill(urb, core::ptr::null(), kbd.report_len, &raw mut filled) };
        if fill_rc == 0 {
            // SAFETY: `urb` is live.
            let _ = unsafe { hk_usb_urb_submit(urb) };
        }
    }

    /// # Safety
    /// Invoked once when `usbcore` drops the URB's completion callback.
    unsafe extern "C" fn drop_urb_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Box::into_raw(Weak<UsbHidKbd>)`.
            drop(unsafe { Box::from_raw(ctx.cast::<Weak<UsbHidKbd>>()) });
        }
    }

    fn probe_inner(dev: *const HkDevice) -> ModResult<Box<UsbHidBound>> {
        // SAFETY: `dev` is a live USB interface `HkDevice`.
        let intf_raw = unsafe { hk_usb_intf_from_device(dev) };
        if intf_raw.is_null() {
            return Err(ENODEV);
        }
        let intf = IntfHandle(intf_raw);
        let mut info = HkUsbIntfInfo::default();
        // SAFETY: `intf.0` and `info` are valid.
        if !unsafe { hk_usb_intf_info(intf.0, &raw mut info) } || !info.has_intr_in_ep {
            return Err(ENODEV);
        }

        // Switch to Boot Protocol (0) and set idle rate to 0 (report on change only).
        let set_proto = SetupPacket {
            request_type: 0x21,
            request: HID_REQ_SET_PROTOCOL,
            value: 0,
            index: u16::from(info.ifnum),
            length: 0,
        };
        let mut actual = 0usize;
        // SAFETY: `intf.0` and `set_proto` are valid in sleepable probe context.
        let _ = unsafe {
            hk_usb_control_msg(
                intf.0,
                &raw const set_proto,
                core::ptr::null_mut(),
                0,
                HID_CTRL_TIMEOUT_MS,
                &raw mut actual,
            )
        };
        let set_idle = SetupPacket {
            request_type: 0x21,
            request: HID_REQ_SET_IDLE,
            value: 0,
            index: u16::from(info.ifnum),
            length: 0,
        };
        // SAFETY: `intf.0` and `set_idle` are valid in sleepable probe context.
        let _ = unsafe {
            hk_usb_control_msg(
                intf.0,
                &raw const set_idle,
                core::ptr::null_mut(),
                0,
                HID_CTRL_TIMEOUT_MS,
                &raw mut actual,
            )
        };

        let shared = try_arc(LedShared {
            intf,
            ifnum: info.ifnum,
            disconnected: AtomicBool::new(false),
            led_bits: AtomicU8::new(0),
            sent_leds: AtomicU8::new(0),
        })?;
        let shared_for_work = Arc::clone(&shared);
        let led_work = try_arc(Work::try_new(move || send_leds(&shared_for_work))?)?;

        let name = format!(
            "USB HID Keyboard ({:04x}:{:04x})",
            info.vendor_id, info.product_id
        );
        let phys = format!("usb-{}-{}/input{}", info.busnum, info.devnum, info.ifnum);
        let id = HkInputId {
            bustype: BUS_USB,
            vendor: info.vendor_id,
            product: info.product_id,
            version: info.bcd_device,
        };
        let mut builder = InputDevBuilder::try_new(&name, &phys, "", id)?;
        builder.set_evbit(EV_KEY);
        builder.set_evbit(EV_LED);
        builder.set_evbit(EV_REP);
        for &code in &USB_KBD_KEYCODE {
            if code != 0 {
                builder.set_keybit(code);
            }
        }
        builder.set_keymap(&USB_KBD_KEYCODE)?;
        builder.set_ledbit(LED_NUML);
        builder.set_ledbit(LED_CAPSL);
        builder.set_ledbit(LED_SCROLLL);
        builder.set_ledbit(LED_COMPOSE);
        builder.set_ledbit(LED_KANA);
        builder.set_ops(LedOps {
            shared: Arc::clone(&shared),
            work: Arc::clone(&led_work),
        })?;
        let report_len = usize::from(info.intr_in_mps).clamp(8, 64);
        let old_report = IrqSpinlock::try_new([0u8; 8], 1)?;
        let input = builder.register()?;

        let shared_cleanup = Arc::clone(&shared);
        let led_work_cleanup = Arc::clone(&led_work);
        let kbd = match try_arc(UsbHidKbd {
            shared,
            input,
            old_report,
            report_len,
            led_work,
        }) {
            Ok(k) => k,
            Err(e) => {
                shared_cleanup.disconnected.store(true, Ordering::Release);
                led_work_cleanup.flush();
                return Err(e);
            }
        };

        let weak_ctx = match try_box(Arc::downgrade(&kbd)) {
            Ok(w) => w,
            Err(e) => {
                kbd.shared.disconnected.store(true, Ordering::Release);
                kbd.input.unregister();
                kbd.led_work.flush();
                return Err(e);
            }
        };
        // SAFETY: `kbd.shared.intf.0` is live; `hk_usb_urb_new` takes ownership of `weak_ctx`.
        let urb_raw = unsafe {
            hk_usb_urb_new(
                kbd.shared.intf.0,
                EndpointType::Interrupt,
                info.intr_in_ep,
                core::ptr::null(),
                report_len,
                intr_complete,
                Box::into_raw(weak_ctx).cast::<c_void>(),
                Some(drop_urb_ctx),
            )
        };
        if urb_raw.is_null() {
            kbd.shared.disconnected.store(true, Ordering::Release);
            kbd.input.unregister();
            kbd.led_work.flush();
            return Err(ENOMEM);
        }
        let irq_urb = UrbHandle(urb_raw);

        let bound = match try_box(UsbHidBound {
            kbd: Arc::clone(&kbd),
            irq_urb,
        }) {
            Ok(b) => b,
            Err(e) => {
                kbd.shared.disconnected.store(true, Ordering::Release);
                kbd.input.unregister();
                kbd.led_work.flush();
                return Err(e);
            }
        };

        let mut filled = 0usize;
        // SAFETY: `bound.irq_urb.0` is live; null data pointer prepares an IN transfer.
        let fill_rc = unsafe {
            hk_usb_urb_fill(
                bound.irq_urb.0,
                core::ptr::null(),
                report_len,
                &raw mut filled,
            )
        };
        let sub_rc = if fill_rc == 0 {
            // SAFETY: `bound.irq_urb.0` is live.
            unsafe { hk_usb_urb_submit(bound.irq_urb.0) }
        } else {
            fill_rc
        };
        if sub_rc != 0 {
            bound.kbd.shared.disconnected.store(true, Ordering::Release);
            // SAFETY: ensure URB is poisoned before drop.
            unsafe { hk_usb_urb_poison(bound.irq_urb.0) };
            bound.kbd.input.unregister();
            bound.kbd.led_work.flush();
            return Err(EIO);
        }

        printkln!(
            "usbhid: bound USB HID keyboard {} ({:04x}:{:04x}, ep={:#04x})",
            phys,
            info.vendor_id,
            info.product_id,
            info.intr_in_ep
        );
        Ok(bound)
    }

    /// # Safety
    /// Invoked by `usbcore` when a matching HID boot keyboard interface probes.
    unsafe extern "C" fn usbhid_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match probe_inner(dev) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked by `usbcore` on interface disconnect or module unload.
    unsafe extern "C" fn usbhid_remove(bound: *mut c_void) {
        if bound.is_null() {
            return;
        }
        // SAFETY: `bound` points to live `UsbHidBound`.
        let b = unsafe { &*bound.cast::<UsbHidBound>() };
        b.kbd.shared.disconnected.store(true, Ordering::Release);
        // SAFETY: poison waits synchronously for any in-flight URB giveback.
        unsafe { hk_usb_urb_poison(b.irq_urb.0) };
        b.kbd.input.unregister();
        b.kbd.led_work.flush();
    }

    /// # Safety
    /// Invoked once when `UsbHidBound` drops.
    unsafe extern "C" fn usbhid_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            drop(unsafe { Box::from_raw(bound.cast::<UsbHidBound>()) });
        }
    }

    static IDS: [UsbDeviceId; 1] = [UsbDeviceId::interface_info(
        class::HID,
        HID_SUBCLASS_BOOT,
        HID_PROTOCOL_KEYBOARD,
    )];

    extern "C" fn usbhid_init() -> i32 {
        let ops = HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: usbhid_probe,
            remove: Some(usbhid_remove),
            shutdown: None,
            drop_bound: Some(usbhid_drop_bound),
            drop_ctx: None,
        };
        let name = b"usbhid";
        // SAFETY: static strings, `IDS`, and `ops` are valid until `usbhid_exit`.
        let drv = unsafe {
            hk_usb_driver_register(
                name.as_ptr(),
                name.len(),
                name.as_ptr(),
                name.len(),
                IDS.as_ptr(),
                IDS.len(),
                &raw const ops,
            )
        };
        if drv.is_null() {
            return ENODEV;
        }
        USBHID_DRV.store(drv, Ordering::Release);
        0
    }

    extern "C" fn usbhid_exit() {
        let drv = USBHID_DRV.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !drv.is_null() {
            // SAFETY: `drv` came from `hk_usb_driver_register`.
            unsafe { hk_usb_driver_unregister(drv) };
        }
    }

    hk_mod::define_module! {
        name: "usbhid",
        license: "MIT",
        description: "USB HID Boot Protocol keyboard driver",
        alias: "usb:v*p*d*dc*dsc*dp*ic03isc01ip01in*",
        init: usbhid_init,
        exit: Some(usbhid_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_report_diff_press_release_and_rollover() {
        let mut out = [(0u16, 0i32); 20];
        let empty = [0u8; 8];
        // Left Shift (bit 1) + 'a' (HID usage 0x04 -> KEY_A = 30)
        let r1 = [0x02, 0, 0x04, 0, 0, 0, 0, 0];
        let n = diff_boot_report(&empty, &r1, &mut out);
        assert_eq!(&out[..n], &[(42, 1), (30, 1)]);

        // Rollover error (0x01 in all 6 slots) preserves held keys
        let rollover = [0x02, 0, 1, 1, 1, 1, 1, 1];
        assert_eq!(diff_boot_report(&r1, &rollover, &mut out), 0);

        // Release 'a' and press Enter (0x28 -> KEY_ENTER = 28)
        let r2 = [0x00, 0, 0x28, 0, 0, 0, 0, 0];
        let n = diff_boot_report(&r1, &r2, &mut out);
        assert_eq!(&out[..n], &[(42, 0), (30, 0), (28, 1)]);
    }
}
