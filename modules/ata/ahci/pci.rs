//! The PCI driver (Linux `drivers/ata/ahci.c`)

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;

use hk_mod::err::{ENODEV, ENOMEM, ENOSPC, ModResult};
use hk_mod::irq::IrqReturn;
use hk_mod::pci::{
    PCI_IRQ_LEGACY, PCI_IRQ_MSI, PCI_IRQ_MSIX, PciDev, PciDriver, PciDriverOps, PciId, PciIrq,
    PciIrqHandler, PciIrqVectors,
};
use hk_mod::sync::{ModuleOwner, SleepMutex};
use hk_mod::try_arc;

use crate::ctrl::AhciController;
use crate::regs::hflags;
use crate::{
    AHCI_PCI_BAR_STANDARD, INTEL_PCS_6_REG, PCI_CLASS_STORAGE_SATA_AHCI, pci_quirk_flags,
    wants_port_irqs,
};

/// Active AHCI function state. Dropping detaches from `ata.ko`, halts the HBA,
/// waits out interrupt handlers, disables bus mastering, and frees the controller.
struct AhciActive {
    ctrl: Option<Arc<AhciController>>,
    irq: Option<AhciIrq>,
    pci_dev: PciDev,
}

/// Bound AHCI function; `teardown` runs at most once across remove, shutdown, or drop.
struct BoundAhci(SleepMutex<Option<AhciActive>>);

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
fn ahci_probe_inner(owner: &ModuleOwner, pci_dev: &PciDev) -> ModResult<BoundAhci> {
    let slot = SleepMutex::try_new(None, 0)?;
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
    // class); `AhciActive` frees the controller before the device goes.
    let ctrl =
        unsafe { AhciController::new(pci_dev.as_device().clone(), bar_addr, bar_size, flags) }
            .inspect_err(|_| pci_dev.disable_device())?;
    // From here on its drop undoes everything
    let mut active = AhciActive {
        ctrl: Some(ctrl),
        irq: None,
        pci_dev: pci_dev.clone(),
    };
    active.start(owner)?;
    *slot.lock() = Some(active);
    Ok(BoundAhci(slot))
}

impl AhciActive {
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

impl Drop for AhciActive {
    fn drop(&mut self) {
        self.teardown();
    }
}

impl BoundAhci {
    fn teardown(&self) {
        let active = self.0.lock().take();
        drop(active);
    }
}

impl Drop for BoundAhci {
    fn drop(&mut self) {
        self.teardown();
    }
}

struct AhciDriver {
    owner: Arc<ModuleOwner>,
}

impl PciDriverOps for AhciDriver {
    type Bound = BoundAhci;

    fn probe(&self, dev: &PciDev) -> ModResult<BoundAhci> {
        ahci_probe_inner(&self.owner, dev)
    }

    fn remove(&self, bound: &BoundAhci) {
        bound.teardown();
    }

    fn shutdown(&self, bound: &BoundAhci) {
        bound.teardown();
    }
}

struct AhciMod {
    drv: Option<PciDriver>,
}

impl Drop for AhciMod {
    fn drop(&mut self) {
        drop(self.drv.take());
        hk_mod::printkln!("ahci: unloaded");
    }
}

static AHCI_IDS: [PciId; 1] = [PciId::class(PCI_CLASS_STORAGE_SATA_AHCI, 0xFF_FFFF)];

fn ahci_init() -> ModResult<AhciMod> {
    let owner = try_arc(ModuleOwner::capture()?)?;
    let drv = PciDriver::register(
        "ahci",
        Some("ahci"),
        &AHCI_IDS,
        Some(&owner),
        AhciDriver {
            owner: Arc::clone(&owner),
        },
    )?;
    Ok(AhciMod { drv: Some(drv) })
}

hk_mod::define_module! {
    name: "ahci",
    license: "MIT",
    description: "AHCI SATA PCI Host Bus Adapter driver",
    alias: "pci:v*d*sv*sd*bc01sc06i01*",
    state: AhciMod,
    init: ahci_init,
}
