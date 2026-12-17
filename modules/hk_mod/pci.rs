//! Safe PCI driver registration and PCI device accessor wrappers for `.ko` modules.

use alloc::string::String;

use crate::drv_abi::{
    HK_PCI_ANY_ID, HkDevice, HkDriver, HkDriverOps, HkPciId, hk_pci_bar_addr, hk_pci_bar_is_mmio,
    hk_pci_bar_size, hk_pci_bus_id, hk_pci_cfg_read32, hk_pci_cfg_write32, hk_pci_device_id,
    hk_pci_disable_device, hk_pci_disable_intel_ports, hk_pci_driver_register,
    hk_pci_driver_unregister, hk_pci_enable_bus_master, hk_pci_enable_mem, hk_pci_set_power_d3hot,
    hk_pci_vendor_id,
};
use crate::err::{ENOMEM, ModResult};
use crate::irq::{IrqRegistration, IrqReturn};

/// PCI device match ID (matches Linux `struct pci_device_id`).
pub type PciId = HkPciId;

impl HkPciId {
    pub const fn class(class: u32, class_mask: u32) -> Self {
        Self {
            vendor: HK_PCI_ANY_ID,
            device: HK_PCI_ANY_ID,
            subvendor: HK_PCI_ANY_ID,
            subdevice: HK_PCI_ANY_ID,
            class,
            class_mask,
        }
    }

    pub const fn device(vendor: u16, device: u16) -> Self {
        Self {
            vendor: vendor as u32,
            device: device as u32,
            subvendor: HK_PCI_ANY_ID,
            subdevice: HK_PCI_ANY_ID,
            class: 0,
            class_mask: 0,
        }
    }
}

/// Registered dynamic PCI driver; unregisters and unbinds all devices on `Drop`.
pub struct PciDriver {
    raw: *mut HkDriver,
}

// SAFETY: `HkDriver` points to a kernel-managed `Driver`.
unsafe impl Send for PciDriver {}
// SAFETY: same as Send.
unsafe impl Sync for PciDriver {}

impl PciDriver {
    /// Register a dynamic PCI driver on `PCI_BUS`.
    ///
    /// # Safety
    /// All callbacks in `ops` must be sound for the driver's lifetime.
    pub unsafe fn register_raw(
        name: &str,
        mod_name: Option<&str>,
        ids: &[PciId],
        ops: HkDriverOps,
    ) -> ModResult<Self> {
        let (mptr, mlen) = match mod_name {
            Some(m) => (m.as_ptr(), m.len()),
            None => (core::ptr::null(), 0),
        };
        // SAFETY: caller contract.
        let raw = unsafe {
            hk_pci_driver_register(
                name.as_ptr(),
                name.len(),
                mptr,
                mlen,
                ids.as_ptr(),
                ids.len(),
                &raw const ops,
            )
        };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }
}

impl Drop for PciDriver {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_pci_driver_register`.
            unsafe { hk_pci_driver_unregister(self.raw) };
        }
    }
}

/// Borrowed view over a PCI `*const HkDevice` (e.g. inside `probe` or held via `DeviceRef`).
#[derive(Clone, Copy)]
pub struct PciDev {
    raw: *const HkDevice,
}

// SAFETY: PCI config/BAR accessors synchronize internally inside the kernel.
unsafe impl Send for PciDev {}
// SAFETY: same as Send.
unsafe impl Sync for PciDev {}

impl PciDev {
    /// Wrap a PCI `*const HkDevice`.
    ///
    /// # Safety
    /// `raw` must remain alive while this `PciDev` is used.
    pub const unsafe fn from_raw(raw: *const HkDevice) -> Self {
        Self { raw }
    }

    pub fn bar_addr(&self, bar: u32) -> Option<u64> {
        let mut addr = 0u64;
        // SAFETY: `self.raw` is live; `addr` is writable.
        let ok = unsafe { hk_pci_bar_addr(self.raw, bar, &raw mut addr) };
        ok.then_some(addr)
    }

    pub fn bar_size(&self, bar: u32) -> u64 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_bar_size(self.raw, bar) }
    }

    pub fn bar_is_mmio(&self, bar: u32) -> bool {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_bar_is_mmio(self.raw, bar) }
    }

    pub fn enable_memory_space(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_enable_mem(self.raw) };
    }

    pub fn enable_bus_master(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_enable_bus_master(self.raw) };
    }

    pub fn disable_device(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_disable_device(self.raw) };
    }

    pub fn set_power_d3hot(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_set_power_d3hot(self.raw) };
    }

    pub fn disable_intel_ports(&self) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_disable_intel_ports(self.raw) };
    }

    pub fn vendor_id(&self) -> u16 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_vendor_id(self.raw) }
    }

    pub fn device_id(&self) -> u16 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_device_id(self.raw) }
    }

    pub fn bus_id(&self) -> String {
        let mut buf = [0u8; 32];
        // SAFETY: `self.raw` is live; `buf` is writable.
        let len = unsafe { hk_pci_bus_id(self.raw, buf.as_mut_ptr(), buf.len()) };
        let n = len.min(buf.len());
        String::from(core::str::from_utf8(&buf[..n]).unwrap_or(""))
    }

    pub fn cfg_read32(&self, off: u8) -> u32 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_read32(self.raw, off) }
    }

    pub fn cfg_write32(&self, off: u8, val: u32) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_write32(self.raw, off, val) };
    }

    pub fn request_irq<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
        &self,
        handler: F,
    ) -> ModResult<IrqRegistration> {
        // SAFETY: `self.raw` is a live PCI `HkDevice`.
        unsafe { IrqRegistration::request_pci(self.raw, handler) }
    }
}
