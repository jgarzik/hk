//! Safe PCI driver registration and PCI device accessor wrappers for `.ko` modules.

use alloc::boxed::Box;
use alloc::string::String;
use core::ffi::c_void;

use crate::drv_abi::{
    HK_IRQ_HANDLED, HK_IRQ_NONE, HK_PCI_ANY_ID, HK_PCI_IRQ_ALL_TYPES, HK_PCI_IRQ_LEGACY,
    HK_PCI_IRQ_MODE_MSI, HK_PCI_IRQ_MODE_MSIX, HK_PCI_IRQ_MSI, HK_PCI_IRQ_MSIX, HkDevice, HkDriver,
    HkDriverOps, HkMsixHandler, HkMsixVectors, HkPciId, HkPciIrqHandler, HkPciIrqVectors,
    hk_pci_alloc_irq_vectors, hk_pci_bar_addr, hk_pci_bar_is_mmio, hk_pci_bar_size, hk_pci_bus_id,
    hk_pci_cap_next, hk_pci_cfg_read8, hk_pci_cfg_read16, hk_pci_cfg_read32, hk_pci_cfg_write16,
    hk_pci_cfg_write32, hk_pci_device_id, hk_pci_disable_device, hk_pci_disable_intel_ports,
    hk_pci_driver_register, hk_pci_driver_unregister, hk_pci_enable_bus_master, hk_pci_enable_mem,
    hk_pci_free_irq_vectors, hk_pci_irq_vector, hk_pci_irq_vectors_free_handler,
    hk_pci_irq_vectors_len, hk_pci_irq_vectors_mode, hk_pci_irq_vectors_request,
    hk_pci_msix_enable, hk_pci_msix_free_handler, hk_pci_msix_free_vectors, hk_pci_msix_len,
    hk_pci_msix_request, hk_pci_set_power_d3hot, hk_pci_vendor_id,
};
use crate::err::{ENODEV, ENOMEM, ModResult};
use crate::irq::{IrqRegistration, IrqReturn};
use crate::try_box;

/// Flags for [`PciDev::alloc_irq_vectors`] (matching Linux `PCI_IRQ_*`).
pub const PCI_IRQ_LEGACY: u32 = HK_PCI_IRQ_LEGACY;
pub const PCI_IRQ_MSI: u32 = HK_PCI_IRQ_MSI;
pub const PCI_IRQ_MSIX: u32 = HK_PCI_IRQ_MSIX;
pub const PCI_IRQ_ALL_TYPES: u32 = HK_PCI_IRQ_ALL_TYPES;

/// Active interrupt delivery mode selected by [`PciDev::alloc_irq_vectors`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciIrqMode {
    Legacy,
    Msi,
    Msix,
}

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

    pub const fn vendor(vendor: u16) -> Self {
        Self {
            vendor: vendor as u32,
            device: HK_PCI_ANY_ID,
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

    pub fn cfg_read8(&self, off: u8) -> u8 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_read8(self.raw, off) }
    }

    pub fn cfg_read16(&self, off: u8) -> u16 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_read16(self.raw, off) }
    }

    pub fn cfg_write16(&self, off: u8, val: u16) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_write16(self.raw, off, val) };
    }

    pub fn cfg_read32(&self, off: u8) -> u32 {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_read32(self.raw, off) }
    }

    pub fn cfg_write32(&self, off: u8, val: u32) {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_cfg_write32(self.raw, off, val) };
    }

    /// Iterate `(offset, cap_id)` pairs across this PCI function's capability list.
    pub fn caps(&self) -> PciCapIter {
        PciCapIter {
            raw: self.raw,
            prev_pos: 0,
            done: false,
        }
    }

    /// Enable MSI-X with one vector per CPU in `cpus`.
    pub fn enable_msix(&self, cpus: &[u32]) -> ModResult<MsixVectors> {
        let mut err = ENOMEM;
        // SAFETY: `self.raw` is live; `cpus` is readable.
        let raw = unsafe { hk_pci_msix_enable(self.raw, cpus.as_ptr(), cpus.len(), &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        Ok(MsixVectors { raw })
    }

    /// Allocate `min_vecs..=max_vecs` interrupt vectors with automatic MSI-X ->
    /// MSI -> INTx fallback (Linux `pci_alloc_irq_vectors`).
    pub fn alloc_irq_vectors(
        &self,
        min_vecs: u32,
        max_vecs: u32,
        flags: u32,
    ) -> ModResult<PciIrqVectors> {
        let mut err = ENOMEM;
        // SAFETY: `self.raw` is live; `err` is writable.
        let raw =
            unsafe { hk_pci_alloc_irq_vectors(self.raw, min_vecs, max_vecs, flags, &raw mut err) };
        if raw.is_null() {
            return Err(err);
        }
        Ok(PciIrqVectors { raw })
    }

    /// One interrupt for the whole function: the first entry of `tries`
    /// (each a set of `PCI_IRQ_*` types, tried in the order MSI-X, MSI,
    /// INTx) that gives a vector `handler` can be registered on
    pub fn request_one_irq<F: Fn(u32) -> IrqReturn + Clone + Send + Sync + 'static>(
        &self,
        tries: &[u32],
        handler: F,
    ) -> ModResult<PciIrq> {
        let mut err = ENODEV;
        for &types in tries {
            let got = self.alloc_irq_vectors(1, 1, types).and_then(|vecs| {
                let handler = vecs.request(0, handler.clone())?;
                Ok(PciIrq {
                    _handler: handler,
                    vecs,
                })
            });
            match got {
                Ok(irq) => return Ok(irq),
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    pub fn request_irq<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
        &self,
        handler: F,
    ) -> ModResult<IrqRegistration> {
        // SAFETY: `self.raw` is a live PCI `HkDevice`.
        unsafe { IrqRegistration::request_pci(self.raw, handler) }
    }
}

/// Iterator over a PCI device's capability list.
pub struct PciCapIter {
    raw: *const HkDevice,
    prev_pos: u8,
    done: bool,
}

impl Iterator for PciCapIter {
    type Item = (u8, u8);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let mut id = 0u8;
        // SAFETY: `self.raw` is a live PCI `HkDevice`; `id` is writable.
        let pos = unsafe { hk_pci_cap_next(self.raw, self.prev_pos, &raw mut id) };
        if pos == 0 {
            self.done = true;
            None
        } else {
            self.prev_pos = pos;
            Some((pos, id))
        }
    }
}

/// Enabled MSI-X vector set; dropping releases the vector table once all handlers drop.
pub struct MsixVectors {
    raw: *mut HkMsixVectors,
}

// SAFETY: `HkMsixVectors` wraps an `Arc<MsixVectors>` in the kernel.
unsafe impl Send for MsixVectors {}
// SAFETY: same as Send.
unsafe impl Sync for MsixVectors {}

impl MsixVectors {
    pub fn len(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_msix_len(self.raw) }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Register `handler` on MSI-X vector `index` and unmask it.
    pub fn request<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
        &self,
        index: usize,
        handler: F,
    ) -> ModResult<MsixHandler> {
        /// # Safety
        /// Invoked in IRQ context with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn tramp<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            irq: u32,
            ctx: *mut c_void,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Box<F>` owned by the kernel MSI-X action.
            match unsafe { (&*ctx.cast::<F>())(irq) } {
                IrqReturn::Handled => HK_IRQ_HANDLED,
                IrqReturn::None => HK_IRQ_NONE,
            }
        }
        /// # Safety
        /// Invoked once on handler teardown with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            ctx: *mut c_void,
        ) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(handler)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        let mut err = ENOMEM;
        // SAFETY: `self.raw` is live; `tramp` and `drop_fn` match `ctx`.
        let raw = unsafe {
            hk_pci_msix_request(
                self.raw,
                index,
                tramp::<F>,
                ctx,
                Some(drop_fn::<F>),
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(MsixHandler { raw })
    }
}

impl Drop for MsixVectors {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_pci_msix_enable`.
            unsafe { hk_pci_msix_free_vectors(self.raw) };
        }
    }
}

/// Active MSI-X vector handler; dropping masks the entry and frees the IRQ.
pub struct MsixHandler {
    raw: *mut HkMsixHandler,
}

// SAFETY: `HkMsixHandler` owns a kernel `MsixHandler`.
unsafe impl Send for MsixHandler {}
// SAFETY: same as Send.
unsafe impl Sync for MsixHandler {}

impl Drop for MsixHandler {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_pci_msix_request`.
            unsafe { hk_pci_msix_free_handler(self.raw) };
        }
    }
}

/// Allocated PCI interrupt vectors (MSI-X, classic MSI, or legacy INTx);
/// dropping releases the vectors once all handlers drop.
pub struct PciIrqVectors {
    raw: *mut HkPciIrqVectors,
}

// SAFETY: `HkPciIrqVectors` wraps an `Arc<PciIrqVectors>` in the kernel.
unsafe impl Send for PciIrqVectors {}
// SAFETY: same as Send.
unsafe impl Sync for PciIrqVectors {}

impl PciIrqVectors {
    pub fn len(&self) -> usize {
        // SAFETY: `self.raw` is live.
        unsafe { hk_pci_irq_vectors_len(self.raw) }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Selected delivery mode (`Msix`, `Msi`, or `Legacy`).
    pub fn mode(&self) -> PciIrqMode {
        // SAFETY: `self.raw` is live.
        match unsafe { hk_pci_irq_vectors_mode(self.raw) } {
            HK_PCI_IRQ_MODE_MSIX => PciIrqMode::Msix,
            HK_PCI_IRQ_MODE_MSI => PciIrqMode::Msi,
            _ => PciIrqMode::Legacy,
        }
    }

    /// OS IRQ number of vector `index` (Linux `pci_irq_vector`).
    pub fn irq_vector(&self, index: usize) -> Option<u32> {
        // SAFETY: `self.raw` is live.
        let v = unsafe { hk_pci_irq_vector(self.raw, index) };
        (v >= 0).then_some(v as u32)
    }

    /// Register `handler` on vector `index` and unmask it.
    pub fn request<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
        &self,
        index: usize,
        handler: F,
    ) -> ModResult<PciIrqHandler> {
        /// # Safety
        /// Invoked in IRQ context with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn tramp<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            irq: u32,
            ctx: *mut c_void,
        ) -> i32 {
            // SAFETY: `ctx` points to live `Box<F>` owned by the kernel IRQ action.
            match unsafe { (&*ctx.cast::<F>())(irq) } {
                IrqReturn::Handled => HK_IRQ_HANDLED,
                IrqReturn::None => HK_IRQ_NONE,
            }
        }
        /// # Safety
        /// Invoked once on handler teardown with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn drop_fn<F: Fn(u32) -> IrqReturn + Send + Sync + 'static>(
            ctx: *mut c_void,
        ) {
            // SAFETY: `ctx` came from `Box::into_raw` below.
            unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
        }
        let boxed = try_box(handler)?;
        let ctx = Box::into_raw(boxed).cast::<c_void>();
        let mut err = ENOMEM;
        // SAFETY: `self.raw` is live; `tramp` and `drop_fn` match `ctx`.
        let raw = unsafe {
            hk_pci_irq_vectors_request(
                self.raw,
                index,
                tramp::<F>,
                ctx,
                Some(drop_fn::<F>),
                &raw mut err,
            )
        };
        if raw.is_null() {
            return Err(err);
        }
        Ok(PciIrqHandler { raw })
    }
}

impl Drop for PciIrqVectors {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_pci_alloc_irq_vectors`.
            unsafe { hk_pci_free_irq_vectors(self.raw) };
        }
    }
}

/// A function's only interrupt, from [`PciDev::request_one_irq`].
/// Dropping it waits out a running handler, then releases the vector
/// (the fields' order).
pub struct PciIrq {
    _handler: PciIrqHandler,
    vecs: PciIrqVectors,
}

impl PciIrq {
    /// How the interrupt is delivered
    pub fn mode(&self) -> PciIrqMode {
        self.vecs.mode()
    }

    /// Its OS IRQ number
    pub fn irq(&self) -> Option<u32> {
        self.vecs.irq_vector(0)
    }
}

/// Active handler on one vector from [`PciIrqVectors`]; dropping masks and
/// frees the IRQ handler synchronously.
pub struct PciIrqHandler {
    raw: *mut HkPciIrqHandler,
}

// SAFETY: `HkPciIrqHandler` owns a kernel `PciIrqHandler`.
unsafe impl Send for PciIrqHandler {}
// SAFETY: same as Send.
unsafe impl Sync for PciIrqHandler {}

impl Drop for PciIrqHandler {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_pci_irq_vectors_request`.
            unsafe { hk_pci_irq_vectors_free_handler(self.raw) };
        }
    }
}
