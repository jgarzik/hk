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

    use crate::xhci::imp::XhciDriver;

    const TRACE_NAMES: [&str; 6] = [
        "xhci_handle_event",
        "xhci_handle_transfer",
        "xhci_urb_enqueue",
        "xhci_queue_trb",
        "xhci_urb_giveback",
        "xhci_dbg_cancel_urb",
    ];

    static TRACE_SYS: AtomicPtr<TraceSystemHandle> = AtomicPtr::new(core::ptr::null_mut());

    pub fn emit_trace(idx: usize, args: fmt::Arguments<'_>) {
        let p = TRACE_SYS.load(Ordering::Acquire);
        if !p.is_null() {
            // SAFETY: `TRACE_SYS` remains valid until after `PciDriver` unbinds all
            // controllers and `flush_system_wq()` completes.
            unsafe { &*p }.event(idx).emit(args);
        }
    }

    struct TraceGuard;

    impl Drop for TraceGuard {
        fn drop(&mut self) {
            let t = TRACE_SYS.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !t.is_null() {
                // SAFETY: `t` came from `Box::into_raw` in `xhci_hcd_init`.
                unsafe { drop(Box::from_raw(t)) };
            }
        }
    }

    struct XhciMod {
        drv: Option<PciDriver>,
        trace: Option<TraceGuard>,
    }

    impl Drop for XhciMod {
        fn drop(&mut self) {
            // 1. Unregister PCI driver (unbinds all xHCI controllers, stops IRQs & root hubs).
            drop(self.drv.take());
            // 2. Drain any in-flight command-timeout delayed work on `SYSTEM_WQ`.
            flush_system_wq();
            // 3. Unregister `xhci-hcd` tracepoints after all controllers & workers are idle.
            drop(self.trace.take());
            hk_mod::printkln!("xhci_hcd: unloaded");
        }
    }

    static XHCI_IDS: [PciId; 1] = [PciId::class(0x0c0330, 0xffffff)];

    fn xhci_hcd_init() -> ModResult<XhciMod> {
        let trace = try_box(TraceSystemHandle::register("xhci-hcd", &TRACE_NAMES)?)?;
        TRACE_SYS.store(Box::into_raw(trace), Ordering::Release);
        let trace_guard = TraceGuard;

        let owner = hk_mod::sync::ModuleOwner::capture()?;
        let drv = PciDriver::register(
            "xhci_hcd",
            Some("xhci_hcd"),
            &XHCI_IDS,
            Some(&owner),
            XhciDriver,
        )?;
        Ok(XhciMod {
            drv: Some(drv),
            trace: Some(trace_guard),
        })
    }

    hk_mod::define_module! {
        name: "xhci_hcd",
        license: "MIT",
        description: "xHCI USB 3.0 Host Controller driver",
        alias: "pci:v*d*sv*sd*bc0Csc03i30*",
        state: XhciMod,
        init: xhci_hcd_init,
    }
}
