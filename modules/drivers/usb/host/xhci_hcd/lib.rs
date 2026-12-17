//! Loadable xHCI USB 3.0 Host Controller Driver (`xhci_hcd.ko`).
//!
//! Binds PCI class `0C:03:30` (`pci:v*d*sv*sd*bc0Csc03i30*`), registers the
//! `"xhci-hcd"` tracepoint system (6 events), allocates an `HkUsbHcd` via
//! `usbcore.ko`, and registers USB 2.0 primary and USB 3.0 shared root hubs.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod context;
pub mod ext_caps;
pub mod transfer;
pub mod xhci;
pub mod xhci_ring;

#[cfg(not(test))]
pub mod ko {
    use alloc::boxed::Box;
    use core::fmt;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_mod::err::ModResult;
    use hk_mod::pci::{PciDriver, PciId};
    use hk_mod::trace::TraceSystemHandle;
    use hk_mod::try_box;
    use hk_mod::work::flush_system_wq;

    use crate::xhci::imp::xhci_driver_ops;

    const TRACE_NAMES: [&str; 6] = [
        "xhci_handle_event",
        "xhci_handle_transfer",
        "xhci_urb_enqueue",
        "xhci_queue_trb",
        "xhci_urb_giveback",
        "xhci_dbg_cancel_urb",
    ];

    static PCI_DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());
    static TRACE_SYS: AtomicPtr<TraceSystemHandle> = AtomicPtr::new(core::ptr::null_mut());

    pub fn emit_trace(idx: usize, args: fmt::Arguments<'_>) {
        let p = TRACE_SYS.load(Ordering::Acquire);
        if !p.is_null() {
            // SAFETY: `TRACE_SYS` remains valid until after `PCI_DRIVER` unbinds all controllers.
            unsafe { &*p }.event(idx).emit(args);
        }
    }

    static XHCI_IDS: [PciId; 1] = [PciId::class(0x0c0330, 0xffffff)];

    extern "C" fn xhci_hcd_init() -> i32 {
        let init = || -> ModResult<()> {
            let trace = try_box(TraceSystemHandle::register("xhci-hcd", &TRACE_NAMES)?)?;
            let trace_raw = Box::into_raw(trace);
            TRACE_SYS.store(trace_raw, Ordering::Release);

            // SAFETY: `XHCI_IDS` is static; callbacks remain valid until `xhci_hcd_exit`.
            let drv = match unsafe {
                PciDriver::register_raw("xhci_hcd", Some("xhci_hcd"), &XHCI_IDS, xhci_driver_ops())
            } {
                Ok(d) => d,
                Err(e) => {
                    let t = TRACE_SYS.swap(core::ptr::null_mut(), Ordering::AcqRel);
                    if !t.is_null() {
                        // SAFETY: reclaim `trace_raw` on failure.
                        unsafe { drop(Box::from_raw(t)) };
                    }
                    return Err(e);
                }
            };
            let drv_box = match try_box(drv) {
                Ok(b) => b,
                Err(e) => {
                    // `drv` already dropped here (unregistered); clean up `TRACE_SYS`.
                    let t = TRACE_SYS.swap(core::ptr::null_mut(), Ordering::AcqRel);
                    if !t.is_null() {
                        // SAFETY: reclaim `trace_raw` on failure.
                        unsafe { drop(Box::from_raw(t)) };
                    }
                    return Err(e);
                }
            };
            PCI_DRIVER.store(Box::into_raw(drv_box), Ordering::Release);
            Ok(())
        };
        match init() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    extern "C" fn xhci_hcd_exit() {
        // 1. Unregister PCI driver (unbinds all xHCI controllers, stops IRQs & root hubs).
        let d = PCI_DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !d.is_null() {
            // SAFETY: `d` came from `Box::into_raw` in `xhci_hcd_init`.
            unsafe { drop(Box::from_raw(d)) };
        }
        // 2. Drain any in-flight command-timeout delayed work on `SYSTEM_WQ`.
        flush_system_wq();
        // 3. Unregister `xhci-hcd` tracepoints after all controllers & workers are idle.
        let t = TRACE_SYS.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !t.is_null() {
            // SAFETY: `t` came from `Box::into_raw` in `xhci_hcd_init`.
            unsafe { drop(Box::from_raw(t)) };
        }
        hk_mod::printkln!("xhci_hcd: unloaded");
    }

    hk_mod::define_module! {
        name: "xhci_hcd",
        license: "MIT",
        description: "xHCI USB 3.0 Host Controller driver",
        alias: "pci:v*d*sv*sd*bc0Csc03i30*",
        init: xhci_hcd_init,
        exit: Some(xhci_hcd_exit),
    }
}
