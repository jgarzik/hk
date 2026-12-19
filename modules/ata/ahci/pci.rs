//! The PCI driver (Linux `drivers/ata/ahci.c`)

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::drv_abi::{HkDevice, HkDriverOps};
use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ENOSPC, ModResult};
use hk_mod::irq::IrqReturn;
use hk_mod::pci::{
    PCI_IRQ_LEGACY, PCI_IRQ_MSI, PCI_IRQ_MSIX, PciDev, PciDriver, PciId, PciIrq, PciIrqHandler,
    PciIrqVectors,
};
use hk_mod::sync::ModuleOwner;
use hk_mod::try_box;

use crate::ctrl::AhciController;
use crate::regs::hflags;
use crate::{
    AHCI_PCI_BAR_STANDARD, INTEL_PCS_6_REG, PCI_CLASS_STORAGE_SATA_AHCI, pci_quirk_flags,
    wants_port_irqs,
};

/// A bound AHCI function. `teardown` runs once: at remove, shutdown or drop
struct BoundAhci {
    ctrl: Option<Arc<AhciController>>,
    irq: Option<AhciIrq>,
    pci_dev: PciDev,
    /// Keeps the device `pci_dev` points to
    _dev_ref: DeviceRef,
}

fn apply_intel_pcs_quirk(pci_dev: &PciDev, ctrl: &AhciController) {
    if (ctrl.hflags & hflags::INTEL_PCS_QUIRK) == 0 {
        return;
    }
    let port_map = ctrl.port_map as u16;
    let tmp = pci_dev.cfg_read16(INTEL_PCS_6_REG);
    if (tmp & port_map) != port_map {
        pci_dev.cfg_write16(INTEL_PCS_6_REG, tmp | port_map);
    }
}

/// The controller's interrupts. Dropping them waits out the handlers, then
/// releases the vectors (the fields' order)
enum AhciIrq {
    One(PciIrq),
    PerPort {
        _handlers: Vec<PciIrqHandler>,
        vecs: PciIrqVectors,
    },
}

/// A vector per port, unless the controller reports that it will send all
/// its interrupts as one
fn wire_port_irqs(pci_dev: &PciDev, ctrl: &Arc<AhciController>) -> ModResult<AhciIrq> {
    let n = ctrl.nr_ports;
    let vecs = pci_dev.alloc_irq_vectors(n as u32, u32::MAX, PCI_IRQ_MSIX | PCI_IRQ_MSI)?;
    if ctrl.mrsm() {
        hk_mod::printkln!("ahci: MRSM is on, fallback to single MSI");
        return Err(ENOSPC);
    }
    let mut handlers = Vec::new();
    handlers.try_reserve_exact(n).map_err(|_| ENOMEM)?;
    // A port that is not there keeps its vector masked
    for p in (0..n).filter(|p| ctrl.port_map & (1 << p) != 0) {
        let c = ctrl.clone();
        handlers.push(vecs.request(p, move |_irq| {
            c.handle_port_irq(p);
            IrqReturn::Handled
        })?);
    }
    Ok(AhciIrq::PerPort {
        _handlers: handlers,
        vecs,
    })
}

/// The controller's interrupts (Linux ahci_init_irq): a vector per port,
/// else one for all: MSI, then MSI-X, then INTx
#[inline(never)]
fn wire_irq(pci_dev: &PciDev, ctrl: &Arc<AhciController>) -> ModResult<AhciIrq> {
    if wants_port_irqs(ctrl.nr_ports, ctrl.hflags)
        && let Ok(irq) = wire_port_irqs(pci_dev, ctrl)
    {
        return Ok(irq);
    }
    let tries: &[u32] = if ctrl.hflags & hflags::NO_MSI != 0 {
        &[PCI_IRQ_LEGACY]
    } else {
        &[PCI_IRQ_MSI, PCI_IRQ_MSIX | PCI_IRQ_LEGACY]
    };
    let c = ctrl.clone();
    let irq = pci_dev.request_one_irq(tries, move |_irq| IrqReturn::from(c.handle_irq()))?;
    Ok(AhciIrq::One(irq))
}

impl AhciIrq {
    fn announce(&self, bus_id: &str) {
        let (irq, mode, what) = match self {
            Self::One(i) => (i.irq(), i.mode(), "all ports"),
            Self::PerPort { vecs, .. } => (vecs.irq_vector(0), vecs.mode(), "one per port from"),
        };
        hk_mod::printkln!(
            "ahci {}: IRQ {} ({:?}, {})",
            bus_id,
            irq.unwrap_or(0),
            mode,
            what
        );
    }
}

#[inline(never)]
fn ahci_probe_inner(owner: &ModuleOwner, dev: *const HkDevice) -> ModResult<Box<BoundAhci>> {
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

    // SAFETY: the device's BAR 5, checked above, is AHCI's registers (its
    // class); `BoundAhci` frees the controller before the device goes.
    let ctrl = unsafe { AhciController::new(dev_ref.clone(), bar_addr, bar_size, flags) }
        .inspect_err(|_| pci_dev.disable_device())?;
    // From here on its drop undoes everything
    let mut bound = BoundAhci {
        ctrl: Some(ctrl),
        irq: None,
        pci_dev,
        _dev_ref: dev_ref,
    };
    bound.start(owner)?;
    try_box(bound)
}

impl BoundAhci {
    fn start(&mut self, owner: &ModuleOwner) -> ModResult<()> {
        let ctrl = self.ctrl.as_ref().ok_or(ENODEV)?;
        apply_intel_pcs_quirk(&self.pci_dev, ctrl);
        let irq = wire_irq(&self.pci_dev, ctrl)?;
        irq.announce(&self.pci_dev.bus_id());
        self.irq = Some(irq);
        ctrl.start(owner)
    }

    /// Detach from `ata.ko` and halt the HBA, wait out the interrupt
    /// handler, end the function's bus mastering, free the controller: in
    /// this order, so that no DMA goes to freed memory
    fn teardown(&mut self) {
        let Some(ctrl) = self.ctrl.take() else {
            return;
        };
        ctrl.quiesce();
        drop(self.irq.take());
        self.pci_dev.disable_device();
        drop(ctrl);
    }
}

impl Drop for BoundAhci {
    fn drop(&mut self) {
        self.teardown();
    }
}

/// # Safety
/// - Invoked by the PCI bus core during device bind.
/// - `ctx` is the driver's `ModuleOwner`.
/// - `dev` must be a live PCI `HkDevice` pointer for the duration of the call.
/// - `bound_out` must be a valid writable pointer.
unsafe extern "C" fn ahci_probe(
    ctx: *mut c_void,
    dev: *const HkDevice,
    bound_out: *mut *mut c_void,
) -> i32 {
    if dev.is_null() || bound_out.is_null() {
        return EINVAL;
    }
    // SAFETY: `ctx` is the live `ModuleOwner` the driver was registered with.
    let owner = unsafe { &*ctx.cast::<ModuleOwner>() };
    match ahci_probe_inner(owner, dev) {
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

/// # Safety
/// Invoked once, when the driver is unregistered, with its `ModuleOwner`.
unsafe extern "C" fn ahci_drop_ctx(ctx: *mut c_void) {
    // SAFETY: `ctx` came from `Box::into_raw` in `ahci_init`.
    unsafe { drop(Box::from_raw(ctx.cast::<ModuleOwner>())) };
}

static AHCI_IDS: [PciId; 1] = [PciId::class(PCI_CLASS_STORAGE_SATA_AHCI, 0xFF_FFFF)];
static PCI_DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

extern "C" fn ahci_init() -> i32 {
    let owner = match try_box(ModuleOwner::capture()) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let ops = HkDriverOps {
        ctx: Box::into_raw(owner).cast::<c_void>(),
        probe: ahci_probe,
        remove: Some(ahci_remove),
        shutdown: Some(ahci_shutdown),
        drop_bound: Some(ahci_drop_bound),
        drop_ctx: Some(ahci_drop_ctx),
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
