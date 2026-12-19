//! Loadable PCI AHCI 1.x SATA Driver (`ahci.ko`, Linux `drivers/ata/ahci.c`).
//!
//! Matches PCI class `01:06:01` (`PCI_CLASS_STORAGE_SATA_AHCI`, covering QEMU
//! ICH9 `8086:2922`, Intel Lynx Point `8086:8c02`, and generic AHCI 1.x HBAs),
//! enables PCI memory space + bus-mastering, applies Intel PCS port-enable
//! quirk when needed, wires an MSI, MSI-X or INTx IRQ, and delegates HBA & SCSI/SAT
//! management to `libahci.ko` + `libata.ko`.

#![cfg_attr(not(test), no_std)]

use hk_ata_abi::ahci::hflags;

pub const PCI_VENDOR_INTEL: u16 = 0x8086;
pub const PCI_CLASS_STORAGE_SATA_AHCI: u32 = 0x010601;
pub const AHCI_PCI_BAR_STANDARD: u32 = 5;
/// Intel ICH/PCH Port Control and Status (PCS) 6-port PCI config offset.
pub const INTEL_PCS_6_REG: u8 = 0x92;

/// Determine controller quirk flags from PCI `(vendor, device)` IDs
/// (matching Linux `drivers/ata/ahci.c` `ahci_pci_tbl`).
pub const fn pci_quirk_flags(vendor: u16, device: u16) -> u32 {
    if vendor == PCI_VENDOR_INTEL {
        match device {
            // Intel Lynx Point (8c02/8c03, Dell OptiPlex 3020) & PCH 8/9/100/200 series
            0x8c02 | 0x8c03 | 0x8c82 | 0x8c83 | 0x9c02 | 0x9c03 | 0x9c82 | 0x9c83 | 0xa102
            | 0xa103 | 0xa182 | 0xa202 | 0xa282 => hflags::INTEL_PCS_QUIRK,
            _ => hflags::NONE,
        }
    } else if vendor == 0x197b {
        // JMicron 36x controllers report spurious IF_ERR on device errors
        hflags::IGN_IRQ_IF_ERR
    } else if vendor == 0x144d && matches!(device, 0x1600 | 0xa800) {
        // Samsung SSDs in MacBooks: NCQ times out with MSI
        hflags::NO_MSI
    } else {
        hflags::NONE
    }
}

#[cfg(not(test))]
mod ko {
    extern crate alloc;

    use alloc::boxed::Box;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicPtr, Ordering};

    use hk_ata_abi::ahci::hflags;
    use hk_ata_abi::{
        HkAhciCtrl, hk_ahci_free_controller, hk_ahci_handle_irq, hk_ahci_init_controller,
        hk_ahci_port_map, hk_ahci_quiesce_controller, hk_ahci_start_host,
    };
    use hk_mod::dev::DeviceRef;
    use hk_mod::drv_abi::{HkDevice, HkDriverOps};
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult};
    use hk_mod::irq::IrqReturn;
    use hk_mod::pci::{
        PCI_IRQ_LEGACY, PCI_IRQ_MSI, PCI_IRQ_MSIX, PciDev, PciDriver, PciId, PciIrq,
    };
    use hk_mod::try_box;

    use crate::{
        AHCI_PCI_BAR_STANDARD, INTEL_PCS_6_REG, PCI_CLASS_STORAGE_SATA_AHCI, pci_quirk_flags,
    };

    /// Driver-private bound state for one AHCI PCI function.
    ///
    /// # Invariants
    /// - `_dev_ref` keeps the underlying PCI `HkDevice` alive for the lifetime of
    ///   `pci_dev` (including `pci_dev.disable_device()` after `ctrl` is freed).
    /// - `teardown()` always runs in strict order: `hk_ahci_quiesce_controller` ->
    ///   drop `irq` -> `hk_ahci_free_controller` -> `pci_dev.disable_device()`.
    /// - `ctrl` is atomically replaced with null on first teardown so `remove`,
    ///   `shutdown`, and `Drop` are idempotent.
    struct BoundAhci {
        pci_dev: PciDev,
        _dev_ref: DeviceRef,
        ctrl: *mut HkAhciCtrl,
        irq: Option<PciIrq>,
    }

    // SAFETY: `ctrl` is exclusively owned by `BoundAhci` and freed after `irq` drops.
    unsafe impl Send for BoundAhci {}
    // SAFETY: driver core serializes `remove`/`shutdown`.
    unsafe impl Sync for BoundAhci {}

    /// Wrapper to pass raw `*const HkAhciCtrl` into the `'static + Send + Sync` IRQ closure.
    #[derive(Clone, Copy)]
    struct IrqCtrlPtr(*const HkAhciCtrl);

    impl IrqCtrlPtr {
        #[inline]
        fn as_ptr(self) -> *const HkAhciCtrl {
            self.0
        }
    }

    // SAFETY: `BoundAhci` drops its `PciIrq` synchronously BEFORE calling `hk_ahci_free_controller`.
    unsafe impl Send for IrqCtrlPtr {}
    // SAFETY: `hk_ahci_handle_irq` synchronizes internally via `AhciPort.irq_lock`.
    unsafe impl Sync for IrqCtrlPtr {}

    fn apply_intel_pcs_quirk(pci_dev: &PciDev, ctrl: *const HkAhciCtrl, flags: u32) {
        if (flags & hflags::INTEL_PCS_QUIRK) == 0 {
            return;
        }
        // SAFETY: `ctrl` is live.
        let port_map = unsafe { hk_ahci_port_map(ctrl) } as u16;
        let tmp = pci_dev.cfg_read16(INTEL_PCS_6_REG);
        if (tmp & port_map) != port_map {
            pci_dev.cfg_write16(INTEL_PCS_6_REG, tmp | port_map);
        }
    }

    /// The controller's interrupt (Linux ahci_init_irq without a vector
    /// per port): MSI, then MSI-X, then INTx
    #[inline(never)]
    fn wire_irq(pci_dev: &PciDev, ctrl: *const HkAhciCtrl, flags: u32) -> ModResult<PciIrq> {
        let ptr = IrqCtrlPtr(ctrl);
        let tries: &[u32] = if flags & hflags::NO_MSI != 0 {
            &[PCI_IRQ_LEGACY]
        } else {
            &[PCI_IRQ_MSI, PCI_IRQ_MSIX | PCI_IRQ_LEGACY]
        };
        let irq = pci_dev.request_one_irq(tries, move |_irq| {
            // SAFETY: `ptr` remains live until the `PciIrq` drops.
            IrqReturn::from(unsafe { hk_ahci_handle_irq(ptr.as_ptr()) })
        })?;
        hk_mod::printkln!(
            "ahci {}: IRQ {} ({:?})",
            pci_dev.bus_id(),
            irq.irq().unwrap_or(0),
            irq.mode()
        );
        Ok(irq)
    }

    #[inline(never)]
    fn ahci_probe_inner(dev: *const HkDevice) -> ModResult<Box<BoundAhci>> {
        // SAFETY: `dev` is a live PCI `HkDevice` for the duration of `probe`.
        let dev_ref = unsafe { DeviceRef::from_borrowed_raw(dev) }.ok_or(ENODEV)?;
        // SAFETY: `dev_ref` keeps `dev` alive for the lifetime of `BoundAhci`.
        let pci_dev = unsafe { PciDev::from_raw(dev_ref.as_ptr()) };
        let vendor = pci_dev.vendor_id();
        let device = pci_dev.device_id();
        let bus_id = pci_dev.bus_id();

        if !pci_dev.bar_is_mmio(AHCI_PCI_BAR_STANDARD) {
            hk_mod::printkln!("ahci {}: BAR5 is not MMIO", bus_id);
            return Err(ENODEV);
        }
        let bar_addr = pci_dev.bar_addr(AHCI_PCI_BAR_STANDARD).ok_or(ENODEV)?;
        let bar_size = pci_dev.bar_size(AHCI_PCI_BAR_STANDARD) as usize;
        if bar_addr == 0 || bar_size < 0x180 {
            hk_mod::printkln!(
                "ahci {}: invalid BAR5 ({:#x}, len {:#x})",
                bus_id,
                bar_addr,
                bar_size
            );
            return Err(ENODEV);
        }

        pci_dev.enable_memory_space();
        pci_dev.enable_bus_master();

        let flags = pci_quirk_flags(vendor, device);
        hk_mod::printkln!(
            "ahci {}: probing {:04x}:{:04x} BAR5={:#x} ({:#x} B)",
            bus_id,
            vendor,
            device,
            bar_addr,
            bar_size
        );

        let mut err = ENOMEM;
        let name = b"ahci";
        // SAFETY: `bar_addr`/`bar_size` validated above; `dev` is live.
        let ctrl = unsafe {
            hk_ahci_init_controller(
                dev,
                bar_addr,
                bar_size,
                flags,
                name.as_ptr(),
                name.len(),
                &raw mut err,
            )
        };
        if ctrl.is_null() {
            pci_dev.disable_device();
            return Err(err);
        }

        apply_intel_pcs_quirk(&pci_dev, ctrl.cast_const(), flags);

        let irq = match wire_irq(&pci_dev, ctrl.cast_const(), flags) {
            Ok(i) => i,
            Err(e) => {
                // SAFETY: quiesce HBA before freeing controller.
                unsafe {
                    hk_ahci_quiesce_controller(ctrl);
                    hk_ahci_free_controller(ctrl);
                }
                pci_dev.disable_device();
                return Err(e);
            }
        };

        // SAFETY: IRQ handler is active; start HBA IRQs and register with `libata`.
        let rc = unsafe { hk_ahci_start_host(ctrl) };
        if rc != 0 {
            // SAFETY: quiesce before dropping IRQ, then free controller.
            unsafe { hk_ahci_quiesce_controller(ctrl) };
            drop(irq);
            // SAFETY: IRQ is unregistered.
            unsafe { hk_ahci_free_controller(ctrl) };
            pci_dev.disable_device();
            return Err(rc);
        }

        // If `try_box` returns `ENOMEM`, `BoundAhci::drop` runs `teardown()` cleanly.
        try_box(BoundAhci {
            pci_dev,
            _dev_ref: dev_ref,
            ctrl,
            irq: Some(irq),
        })
    }

    impl BoundAhci {
        fn teardown(&mut self) {
            let ctrl = core::mem::replace(&mut self.ctrl, core::ptr::null_mut());
            if !ctrl.is_null() {
                // 1. Unregister from `libata`, mask IRQs, stop DMA & FIS-RX engines.
                // SAFETY: `ctrl` is live.
                unsafe { hk_ahci_quiesce_controller(ctrl) };
                // 2. Synchronously free PCI IRQ registration so `hk_ahci_handle_irq` cannot run.
                drop(self.irq.take());
                // 3. Free DMA boxes and unmap BAR5 MMIO.
                // SAFETY: IRQ is freed and HBA is halted.
                unsafe { hk_ahci_free_controller(ctrl) };
                self.pci_dev.disable_device();
            } else {
                drop(self.irq.take());
            }
        }
    }

    impl Drop for BoundAhci {
        fn drop(&mut self) {
            self.teardown();
        }
    }

    /// # Safety
    /// - Invoked by the PCI bus core during device bind.
    /// - `dev` must be a live PCI `HkDevice` pointer for the duration of the call.
    /// - `bound_out` must be a valid writable pointer.
    unsafe extern "C" fn ahci_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        if dev.is_null() || bound_out.is_null() {
            return EINVAL;
        }
        match ahci_probe_inner(dev) {
            Ok(b) => {
                // SAFETY: `bound_out` is non-null and writable per caller contract.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// - Invoked by the PCI bus core on unbind / `rmmod ahci`.
    /// - `bound` must be null or a pointer previously stored via `ahci_probe` and not yet dropped.
    unsafe extern "C" fn ahci_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `BoundAhci` exclusively unbinding.
            unsafe { &mut *bound.cast::<BoundAhci>() }.teardown();
        }
    }

    /// # Safety
    /// - Invoked by the PCI bus core on system shutdown.
    /// - `bound` must be null or a pointer previously stored via `ahci_probe` and not yet dropped.
    unsafe extern "C" fn ahci_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `BoundAhci`.
            unsafe { &mut *bound.cast::<BoundAhci>() }.teardown();
        }
    }

    /// # Safety
    /// - Invoked at most once when the driver core drops `bound`.
    /// - `bound` must be null or a pointer previously stored via `ahci_probe`.
    unsafe extern "C" fn ahci_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(bound.cast::<BoundAhci>())) };
        }
    }

    static AHCI_IDS: [PciId; 1] = [PciId::class(PCI_CLASS_STORAGE_SATA_AHCI, 0xFF_FFFF)];
    static PCI_DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

    extern "C" fn ahci_init() -> i32 {
        let ops = HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: ahci_probe,
            remove: Some(ahci_remove),
            shutdown: Some(ahci_shutdown),
            drop_bound: Some(ahci_drop_bound),
            drop_ctx: None,
        };
        // SAFETY: `AHCI_IDS` is static; callbacks remain valid until `ahci_exit`.
        let drv = match unsafe { PciDriver::register_raw("ahci", Some("ahci"), &AHCI_IDS, ops) } {
            Ok(d) => d,
            Err(e) => return e,
        };
        let boxed = match try_box(drv) {
            Ok(b) => b,
            Err(e) => return e,
        };
        PCI_DRIVER.store(Box::into_raw(boxed), Ordering::Release);
        0
    }

    extern "C" fn ahci_exit() {
        let p = PCI_DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `ahci_init`.
            unsafe { drop(Box::from_raw(p)) };
        }
        hk_mod::printkln!("ahci: unloaded");
    }

    hk_mod::define_module! {
        name: "ahci",
        license: "MIT",
        description: "AHCI SATA PCI Host Bus Adapter driver",
        alias: "pci:v*d*sv*sd*bc01sc06i01*",
        init: ahci_init,
        exit: Some(ahci_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_quirks() {
        // QEMU ICH9 AHCI
        assert_eq!(pci_quirk_flags(PCI_VENDOR_INTEL, 0x2922), hflags::NONE);
        // Intel Lynx Point (Dell OptiPlex 3020)
        assert_eq!(
            pci_quirk_flags(PCI_VENDOR_INTEL, 0x8c02),
            hflags::INTEL_PCS_QUIRK
        );
        // Samsung in MacBooks
        assert_eq!(pci_quirk_flags(0x144d, 0xa800), hflags::NO_MSI);
        // JMicron
        assert_eq!(pci_quirk_flags(0x197b, 0x2363), hflags::IGN_IRQ_IF_ERR);
    }
}
