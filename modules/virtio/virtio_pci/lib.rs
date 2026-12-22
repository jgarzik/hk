//! Loadable Modern Virtio-PCI Transport (`virtio_pci.ko`, Linux
//! `drivers/virtio/virtio_pci_modern{,_dev}.c`).
//!
//! Binds modern virtio PCI functions (`0x1AF4:0x1040..=0x107F`), maps vendor
//! capabilities (`COMMON`, `NOTIFY`, `ISR`, `DEVICE`), provides MSI-X and
//! INTx interrupts, and registers `virtio<N>` devices on `virtio.ko`'s bus.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use hk_mod::dev::DeviceRef;
use hk_mod::dma::{DmaBox, IoRemap};
use hk_mod::drv_abi::{HkDevice, HkDriverOps};
use hk_mod::err::{EBUSY, EIO, ENODEV, ENOMEM, ModResult};
use hk_mod::irq::{IrqRegistration, IrqReturn};
use hk_mod::pci::{PCI_IRQ_MSIX, PciDev, PciDriver, PciId, PciIrqHandler, PciIrqVectors};
use hk_mod::sync::SpinLock;
use hk_mod::{printkln, try_arc, try_box};
use hk_virtio_abi::{
    HkVirtioDev, HkVirtioIrqOps, HkVirtioTransportOps, HkVirtqueueInfo, HkVqMem, Layout, feature,
    ring, status,
};
#[cfg(not(test))]
use hk_virtio_abi::{hk_virtio_register_device, hk_virtio_unregister_device};

const VENDOR_VIRTIO: u16 = 0x1AF4;
const MODERN_BASE: u16 = 0x1040;
const MODERN_LAST: u16 = 0x107F;
const PCI_CAP_ID_VNDR: u8 = 0x09;
const PCI_SUBSYSTEM_VENDOR_ID_OFF: u8 = 0x2C;
const DMA_MASK_64: u64 = u64::MAX;

mod cfg_type {
    pub const COMMON: u8 = 1;
    pub const NOTIFY: u8 = 2;
    pub const ISR: u8 = 3;
    pub const DEVICE: u8 = 4;
}

mod common {
    pub const DFSELECT: usize = 0x00;
    pub const DF: usize = 0x04;
    pub const GFSELECT: usize = 0x08;
    pub const GF: usize = 0x0C;
    pub const MSIX_CONFIG: usize = 0x10;
    pub const NUM_QUEUES: usize = 0x12;
    pub const STATUS: usize = 0x14;
    pub const CFG_GENERATION: usize = 0x15;
    pub const Q_SELECT: usize = 0x16;
    pub const Q_SIZE: usize = 0x18;
    pub const Q_MSIX_VECTOR: usize = 0x1A;
    pub const Q_ENABLE: usize = 0x1C;
    pub const Q_NOFF: usize = 0x1E;
    pub const Q_DESC: usize = 0x20;
    pub const Q_AVAIL: usize = 0x28;
    pub const Q_USED: usize = 0x30;
    pub const LEN: u32 = 0x38;
}

const NO_VECTOR: u16 = 0xFFFF;

mod isr {
    pub const QUEUE: u8 = 1;
    pub const CONFIG: u8 = 2;
}

#[derive(Clone, Copy)]
struct Cap {
    bar: u8,
    off: u32,
    len: u32,
}

#[derive(Default)]
struct Caps {
    common: Option<Cap>,
    notify: Option<Cap>,
    isr: Option<Cap>,
    device: Option<Cap>,
    notify_mul: u32,
}

fn find_caps(pci: PciDev) -> Caps {
    let mut c = Caps::default();
    for (pos, id) in pci.caps() {
        if id != PCI_CAP_ID_VNDR || pci.cfg_read8(pos.wrapping_add(2)) < 16 {
            continue;
        }
        let bar = pci.cfg_read8(pos.wrapping_add(4));
        if bar > 5 {
            continue;
        }
        let cap = Cap {
            bar,
            off: pci.cfg_read32(pos.wrapping_add(8)),
            len: pci.cfg_read32(pos.wrapping_add(12)),
        };
        let slot = match pci.cfg_read8(pos.wrapping_add(3)) {
            cfg_type::COMMON => &mut c.common,
            cfg_type::NOTIFY if pci.cfg_read8(pos.wrapping_add(2)) >= 20 => {
                if c.notify.is_none() {
                    c.notify_mul = pci.cfg_read32(pos.wrapping_add(16));
                }
                &mut c.notify
            }
            cfg_type::ISR => &mut c.isr,
            cfg_type::DEVICE => &mut c.device,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(cap);
        }
    }
    c
}

fn map_cap(pci: PciDev, cap: Cap, max: u32) -> ModResult<IoRemap> {
    let len = cap.len.min(max);
    let bar = u32::from(cap.bar);
    let base = match pci.bar_addr(bar) {
        Some(b) if pci.bar_is_mmio(bar) && len > 0 => b,
        _ => return Err(ENODEV),
    };
    // SAFETY: capability-located device MMIO range within a PCI memory BAR.
    unsafe { IoRemap::new(base + u64::from(cap.off), len as usize) }.ok_or(ENODEV)
}

/// Owned IRQ callback table supplied by a bound virtio driver.
struct IrqCb {
    ops: HkVirtioIrqOps,
}

// SAFETY: driver module warrants IRQ callbacks are lock-free and Send + Sync.
unsafe impl Send for IrqCb {}
// SAFETY: same as Send.
unsafe impl Sync for IrqCb {}

impl Drop for IrqCb {
    fn drop(&mut self) {
        if let Some(f) = self.ops.drop_ctx {
            // SAFETY: driver drop callback matches `ops.ctx`.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl IrqCb {
    fn vq_interrupt(&self, vq: Option<u16>) {
        // SAFETY: driver IRQ callback contract.
        unsafe { (self.ops.vq_interrupt)(self.ops.ctx, vq.is_some(), vq.unwrap_or(0)) };
    }

    fn config_changed(&self) {
        // SAFETY: driver IRQ callback contract.
        unsafe { (self.ops.config_changed)(self.ops.ctx) };
    }
}

enum IrqSlot {
    Free,
    Vectors { v: Arc<PciIrqVectors>, shared: bool },
    Claimed,
    Intx(IrqRegistration),
    Msix { _handlers: Vec<PciIrqHandler> },
}

impl IrqSlot {
    fn take(&mut self) -> Option<Self> {
        if matches!(self, Self::Free | Self::Claimed) {
            return None;
        }
        Some(core::mem::replace(self, Self::Free))
    }

    fn vectors(&self) -> Option<(&Arc<PciIrqVectors>, bool)> {
        match self {
            Self::Vectors { v, shared } => Some((v, *shared)),
            _ => None,
        }
    }
}

struct VpDevice {
    pdev: DeviceRef,
    common: IoRemap,
    isr: IoRemap,
    device: Option<IoRemap>,
    notify: IoRemap,
    notify_mul: u32,
    irq: SpinLock<IrqSlot>,
    irqs: AtomicU64,
}

impl VpDevice {
    fn pci(&self) -> PciDev {
        // SAFETY: `self.pdev` owns a live PCI `DeviceRef`.
        unsafe { PciDev::from_raw(self.pdev.as_ptr()) }
    }

    fn map(pdev: DeviceRef) -> ModResult<Self> {
        // SAFETY: `pdev` is a live PCI device.
        let pci = unsafe { PciDev::from_raw(pdev.as_ptr()) };
        let caps = find_caps(pci);
        let (Some(c), Some(n), Some(i)) = (caps.common, caps.notify, caps.isr) else {
            printkln!("virtio-pci: {} lacks a required capability", pci.bus_id());
            return Err(ENODEV);
        };
        let common = map_cap(pci, c, common::LEN)?;
        if common.len() < common::LEN as usize {
            return Err(ENODEV);
        }
        let notify = map_cap(pci, n, u32::MAX)?;
        let isr = map_cap(pci, i, 1)?;
        let device = match caps.device {
            Some(d) => Some(map_cap(pci, d, 0x1000)?),
            None => None,
        };
        Ok(Self {
            pdev,
            common,
            isr,
            device,
            notify,
            notify_mul: caps.notify_mul,
            irq: SpinLock::try_new(IrqSlot::Free, 0)?,
            irqs: AtomicU64::new(0),
        })
    }

    fn r8(&self, off: usize) -> u8 {
        self.common.read8(off)
    }
    fn w8(&self, off: usize, v: u8) {
        self.common.write8(off, v);
    }
    fn r16(&self, off: usize) -> u16 {
        u16::from_le(self.common.read16(off))
    }
    fn w16(&self, off: usize, v: u16) {
        self.common.write16(off, v.to_le());
    }
    fn r32(&self, off: usize) -> u32 {
        u32::from_le(self.common.read32(off))
    }
    fn w32(&self, off: usize, v: u32) {
        self.common.write32(off, v.to_le());
    }
    fn w64(&self, off: usize, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }

    fn status(&self) -> u8 {
        self.r8(common::STATUS)
    }

    fn set_status(&self, s: u8) {
        self.w8(common::STATUS, s);
    }

    fn reset(&self) -> ModResult<()> {
        self.w8(common::STATUS, 0);
        for _ in 0..1_000_000 {
            if self.status() == 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(EIO)
    }

    fn device_features(&self) -> u64 {
        self.w32(common::DFSELECT, 0);
        let lo = u64::from(self.r32(common::DF));
        self.w32(common::DFSELECT, 1);
        let hi = u64::from(self.r32(common::DF));
        (hi << 32) | lo
    }

    fn finalize_features(&self, f: u64) -> ModResult<()> {
        self.w32(common::GFSELECT, 0);
        self.w32(common::GF, f as u32);
        self.w32(common::GFSELECT, 1);
        self.w32(common::GF, (f >> 32) as u32);
        self.set_status(self.status() | status::FEATURES_OK);
        if self.status() & status::FEATURES_OK == 0 {
            return Err(ENODEV);
        }
        Ok(())
    }

    fn num_queues(&self) -> u16 {
        self.r16(common::NUM_QUEUES)
    }

    fn config_generation(&self) -> u8 {
        self.r8(common::CFG_GENERATION)
    }

    fn cfg_read(&self, off: u32, dst: &mut [u8]) {
        let Some(dev) = self.device.as_ref() else {
            dst.fill(0);
            return;
        };
        let off = off as usize;
        match dst.len() {
            1 => dst[0] = dev.try_read8(off).unwrap_or(0),
            2 => dst.copy_from_slice(&dev.try_read16(off).unwrap_or(0).to_ne_bytes()),
            4 => dst.copy_from_slice(&dev.try_read32(off).unwrap_or(0).to_ne_bytes()),
            _ => {
                for (i, b) in dst.iter_mut().enumerate() {
                    *b = dev.try_read8(off + i).unwrap_or(0);
                }
            }
        }
    }

    fn cfg_write(&self, off: u32, src: &[u8]) {
        let Some(dev) = self.device.as_ref() else {
            return;
        };
        let off = off as usize;
        match src.len() {
            1 => {
                let _ = dev.try_write8(off, src[0]);
            }
            2 => {
                let v = u16::from_ne_bytes([src[0], src[1]]);
                if !dev.try_write16(off, v) {
                    let _ = dev.try_write8(off, src[0]);
                    let _ = dev.try_write8(off + 1, src[1]);
                }
            }
            4 => {
                let v = u32::from_ne_bytes([src[0], src[1], src[2], src[3]]);
                if !dev.try_write32(off, v) {
                    for (i, &b) in src.iter().enumerate() {
                        let _ = dev.try_write8(off + i, b);
                    }
                }
            }
            _ => {
                for (i, &b) in src.iter().enumerate() {
                    let _ = dev.try_write8(off + i, b);
                }
            }
        }
    }

    fn alloc_vectors(&self, cpus: &[u32]) -> ModResult<bool> {
        if !matches!(*self.irq.lock(), IrqSlot::Free) {
            return Err(EBUSY);
        }
        let mut want = Vec::new();
        want.try_reserve_exact(cpus.len() + 1).map_err(|_| ENOMEM)?;
        want.push(0);
        want.extend_from_slice(cpus);

        let pci = self.pci();
        let n = want.len() as u32;
        let (v, shared) = match pci.alloc_irq_vectors_affinity(n, n, PCI_IRQ_MSIX, &want) {
            Ok(v) => (v, false),
            Err(_) if cpus.len() > 1 => {
                match pci.alloc_irq_vectors_affinity(2, 2, PCI_IRQ_MSIX, &[0, 0]) {
                    Ok(v) => (v, true),
                    Err(_) => return Ok(false),
                }
            }
            Err(_) => return Ok(false),
        };
        let v = try_arc(v)?;
        self.w16(common::MSIX_CONFIG, 0);
        if self.r16(common::MSIX_CONFIG) != 0 {
            self.w16(common::MSIX_CONFIG, NO_VECTOR);
            return Ok(false);
        }
        let mut s = self.irq.lock();
        if !matches!(*s, IrqSlot::Free) {
            drop(s);
            self.w16(common::MSIX_CONFIG, NO_VECTOR);
            return Err(EBUSY);
        }
        *s = IrqSlot::Vectors { v, shared };
        Ok(true)
    }

    fn msix_enabled(&self) -> bool {
        matches!(
            *self.irq.lock(),
            IrqSlot::Vectors { .. } | IrqSlot::Msix { .. }
        )
    }

    fn queue_vector(&self, index: u16) {
        let mut s = self.irq.lock();
        let Some((_, shared)) = s.vectors() else {
            return;
        };
        let v = if shared { 1 } else { index.saturating_add(1) };
        self.w16(common::Q_MSIX_VECTOR, v);
        if self.r16(common::Q_MSIX_VECTOR) == v {
            return;
        }
        self.w16(common::MSIX_CONFIG, NO_VECTOR);
        for q in 0..=index {
            self.w16(common::Q_SELECT, q);
            self.w16(common::Q_MSIX_VECTOR, NO_VECTOR);
        }
        self.w16(common::Q_SELECT, index);
        let old = s.take();
        drop(s);
        drop(old);
    }

    fn setup_vq(&self, index: u16, cb: bool, features: u64) -> ModResult<HkVirtqueueInfo> {
        if index >= self.num_queues() {
            return Err(ENODEV);
        }
        self.w16(common::Q_SELECT, index);
        if self.r16(common::Q_ENABLE) != 0 {
            return Err(EIO);
        }
        let num = ring::pick_size(self.r16(common::Q_SIZE)).ok_or(ENODEV)?;
        if cb {
            self.queue_vector(index);
        } else {
            self.w16(common::Q_MSIX_VECTOR, NO_VECTOR);
        }
        let off = self.r16(common::Q_NOFF) as usize * self.notify_mul as usize;
        let notify = self.notify.sub(off, 2).ok_or(ENODEV)?;
        let lay = Layout::new(num);
        let mem = DmaBox::alloc(DMA_MASK_64, lay.size, false).ok_or(ENODEV)?;
        let base = mem.dma_addr();
        let (Some(avail), Some(used)) = (base.offset(lay.avail), base.offset(lay.used)) else {
            return Err(ENODEV);
        };
        self.w16(common::Q_SIZE, num);
        self.w64(common::Q_DESC, base.raw());
        self.w64(common::Q_AVAIL, avail.raw());
        self.w64(common::Q_USED, used.raw());
        self.w16(common::Q_ENABLE, 1);

        let (cpu_addr, base, size) = mem.into_raw();
        Ok(HkVirtqueueInfo {
            mem: HkVqMem {
                cpu_addr,
                dma_addr: base.raw(),
                size,
                owner: core::ptr::from_ref::<Self>(self) as usize,
            },
            notify_mmio: notify.addr() as *mut u8,
            num,
            index,
            indirect: features & (1u64 << feature::RING_INDIRECT_DESC) != 0,
            event_idx: features & (1u64 << feature::RING_EVENT_IDX) != 0,
            disable_cb: !cb,
            _pad: 0,
        })
    }

    fn del_vqs(&self, mems: &[HkVqMem]) -> ModResult<()> {
        let r = self.reset();
        let owner = core::ptr::from_ref::<Self>(self) as usize;
        for m in mems {
            if r.is_ok() && m.owner == owner && !m.cpu_addr.is_null() {
                // SAFETY: device is reset; ring memory came from `DmaBox::into_raw`.
                let _ = unsafe { DmaBox::from_raw(m.cpu_addr, m.dma_addr, m.size) };
            }
        }
        r
    }

    fn request_irq(self: &Arc<Self>, cb: Arc<IrqCb>) -> ModResult<u32> {
        let vecs = {
            let mut s = self.irq.lock();
            let v = match &*s {
                IrqSlot::Free => None,
                IrqSlot::Vectors { v, shared } => Some((Arc::clone(v), *shared)),
                _ => return Err(EBUSY),
            };
            *s = IrqSlot::Claimed;
            v
        };
        let r = match vecs {
            Some((v, shared)) => self
                .request_msix(&v, shared, cb)
                .map(|h| IrqSlot::Msix { _handlers: h }),
            None => self.request_intx(cb).map(IrqSlot::Intx),
        };
        let mut s = self.irq.lock();
        match r {
            Ok(slot) => {
                let irq = match &slot {
                    IrqSlot::Intx(reg) => reg.irq(),
                    _ => 0,
                };
                *s = slot;
                Ok(irq)
            }
            Err(e) => {
                *s = IrqSlot::Free;
                Err(e)
            }
        }
    }

    fn request_intx(self: &Arc<Self>, cb: Arc<IrqCb>) -> ModResult<IrqRegistration> {
        let vp = Arc::clone(self);
        self.pci().request_irq(move |_irq| {
            let isr = vp.isr.read8(0);
            if isr == 0 {
                return IrqReturn::None;
            }
            vp.irqs.fetch_add(1, Ordering::Relaxed);
            if isr & isr::CONFIG != 0 {
                cb.config_changed();
            }
            if isr & isr::QUEUE != 0 {
                cb.vq_interrupt(None);
            }
            IrqReturn::Handled
        })
    }

    fn request_msix(
        self: &Arc<Self>,
        v: &Arc<PciIrqVectors>,
        shared: bool,
        cb: Arc<IrqCb>,
    ) -> ModResult<Vec<PciIrqHandler>> {
        let n = v.len();
        let mut hs = Vec::new();
        hs.try_reserve_exact(n).map_err(|_| ENOMEM)?;
        for i in 0..n {
            let vp = Arc::clone(self);
            let cb_i = Arc::clone(&cb);
            let h = v.request(i, move |_irq| {
                vp.irqs.fetch_add(1, Ordering::Relaxed);
                if i == 0 {
                    cb_i.config_changed();
                } else if shared {
                    cb_i.vq_interrupt(None);
                } else {
                    cb_i.vq_interrupt(Some((i - 1) as u16));
                }
                IrqReturn::Handled
            })?;
            hs.push(h);
        }
        Ok(hs)
    }

    fn free_irq(&self) {
        let held = self.irq.lock().take();
        drop(held);
    }
}

// ============================================================================
// HkVirtioTransportOps trampolines
// ============================================================================

/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_status(ctx: *mut c_void) -> u8 {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.status()
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_set_status(ctx: *mut c_void, s: u8) {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.set_status(s);
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_reset(ctx: *mut c_void) -> i32 {
    // SAFETY: caller contract.
    match unsafe { &*ctx.cast::<VpDevice>() }.reset() {
        Ok(()) => 0,
        Err(e) => e,
    }
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_device_features(ctx: *mut c_void) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.device_features()
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_finalize_features(ctx: *mut c_void, f: u64) -> i32 {
    // SAFETY: caller contract.
    match unsafe { &*ctx.cast::<VpDevice>() }.finalize_features(f) {
        Ok(()) => 0,
        Err(e) => e,
    }
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_num_queues(ctx: *mut c_void) -> u16 {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.num_queues()
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_config_generation(ctx: *mut c_void) -> u8 {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.config_generation()
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `buf[..len]` writable.
unsafe extern "C" fn vp_cfg_read(ctx: *mut c_void, off: u32, buf: *mut u8, len: usize) {
    // SAFETY: caller contract.
    let vp = unsafe { &*ctx.cast::<VpDevice>() };
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    vp.cfg_read(off, slice);
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `buf[..len]` readable.
unsafe extern "C" fn vp_cfg_write(ctx: *mut c_void, off: u32, buf: *const u8, len: usize) {
    // SAFETY: caller contract.
    let vp = unsafe { &*ctx.cast::<VpDevice>() };
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(buf, len) };
    vp.cfg_write(off, slice);
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `cpus[..nr_cpus]` readable; `msix_out` writable.
unsafe extern "C" fn vp_alloc_vectors(
    ctx: *mut c_void,
    cpus: *const u32,
    nr_cpus: usize,
    msix_out: *mut bool,
) -> i32 {
    // SAFETY: caller contract.
    let vp = unsafe { &*ctx.cast::<VpDevice>() };
    let slice = if nr_cpus > 0 && !cpus.is_null() {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(cpus, nr_cpus) }
    } else {
        &[]
    };
    match vp.alloc_vectors(slice) {
        Ok(m) => {
            if !msix_out.is_null() {
                // SAFETY: caller contract.
                unsafe { *msix_out = m };
            }
            0
        }
        Err(e) => e,
    }
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_msix_enabled(ctx: *mut c_void) -> bool {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.msix_enabled()
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `out` writable.
unsafe extern "C" fn vp_setup_vq(
    ctx: *mut c_void,
    index: u16,
    cb: bool,
    features: u64,
    out: *mut HkVirtqueueInfo,
) -> i32 {
    // SAFETY: caller contract.
    let vp = unsafe { &*ctx.cast::<VpDevice>() };
    match vp.setup_vq(index, cb, features) {
        Ok(info) => {
            // SAFETY: caller contract.
            unsafe { *out = info };
            0
        }
        Err(e) => e,
    }
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `mems[..count]` readable when `count > 0`.
unsafe extern "C" fn vp_del_vqs(ctx: *mut c_void, mems: *const HkVqMem, count: usize) -> i32 {
    // SAFETY: caller contract.
    let vp = unsafe { &*ctx.cast::<VpDevice>() };
    let slice = if count > 0 && !mems.is_null() {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts(mems, count) }
    } else {
        &[]
    };
    match vp.del_vqs(slice) {
        Ok(()) => 0,
        Err(e) => e,
    }
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `ops` valid.
unsafe extern "C" fn vp_request_irq(
    ctx: *mut c_void,
    ops: *const HkVirtioIrqOps,
    irq_out: *mut u32,
) -> i32 {
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    let cb = match try_arc(IrqCb { ops: ops_val }) {
        Ok(a) => a,
        Err(e) => return e,
    };
    // SAFETY: `ctx` is an `Arc<VpDevice>` pointer; borrow without altering refcount.
    let vp_borrow = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<VpDevice>()) });
    match vp_borrow.request_irq(cb) {
        Ok(irq) => {
            if !irq_out.is_null() {
                // SAFETY: caller contract.
                unsafe { *irq_out = irq };
            }
            0
        }
        Err(e) => e,
    }
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_free_irq(ctx: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }.free_irq();
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_irqs(ctx: *mut c_void) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<VpDevice>() }
        .irqs
        .load(Ordering::Relaxed)
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`; `buf[..cap]` writable.
unsafe extern "C" fn vp_bus_id(ctx: *mut c_void, buf: *mut u8, cap: usize) -> usize {
    // SAFETY: caller contract.
    let s = unsafe { &*ctx.cast::<VpDevice>() }.pci().bus_id();
    let bytes = s.as_bytes();
    if !buf.is_null() && cap > 0 {
        let n = bytes.len().min(cap);
        // SAFETY: caller contract.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n) };
    }
    bytes.len()
}
/// # Safety
/// `ctx` points to live `Arc<VpDevice>`.
unsafe extern "C" fn vp_dma_mask(_ctx: *mut c_void) -> u64 {
    DMA_MASK_64
}
/// # Safety
/// `ctx` came from `Arc::into_raw(VpDevice)`.
unsafe extern "C" fn vp_drop_ctx(ctx: *mut c_void) {
    if !ctx.is_null() {
        // SAFETY: transfers ownership back to drop `Arc<VpDevice>`.
        unsafe { drop(Arc::from_raw(ctx.cast::<VpDevice>())) };
    }
}

struct VirtioPciBound {
    vp: Arc<VpDevice>,
    vdev: SpinLock<Option<*mut HkVirtioDev>>,
}

// SAFETY: `vdev` is accessed only during `remove` under device lock.
unsafe impl Send for VirtioPciBound {}
// SAFETY: same as Send.
unsafe impl Sync for VirtioPciBound {}

impl VirtioPciBound {
    #[cfg(not(test))]
    fn remove(&self) {
        let vdev = self.vdev.lock().take();
        if let Some(ptr) = vdev {
            // SAFETY: `ptr` came from `hk_virtio_register_device`.
            unsafe { hk_virtio_unregister_device(ptr) };
        }
        let _ = self.vp.reset();
        self.vp.free_irq();
        self.vp.pci().disable_device();
    }

    #[cfg(test)]
    fn remove(&self) {}
}

#[cfg(not(test))]
/// # Safety
/// Kernel PCI bus invokes `virtio_pci_probe` on a matching `dev`.
unsafe extern "C" fn virtio_pci_probe(
    _ctx: *mut c_void,
    dev: *const HkDevice,
    bound_out: *mut *mut c_void,
) -> i32 {
    // SAFETY: `dev` is a live PCI `HkDevice`.
    let pci = unsafe { PciDev::from_raw(dev) };
    let vid = pci.vendor_id();
    let did = pci.device_id();
    if vid != VENDOR_VIRTIO || !(MODERN_BASE..=MODERN_LAST).contains(&did) {
        return ENODEV;
    }
    let virtio_id = u32::from(did - MODERN_BASE);
    let subvendor = u32::from(pci.cfg_read16(PCI_SUBSYSTEM_VENDOR_ID_OFF));

    let slot = match try_box(MaybeUninit::<VirtioPciBound>::uninit()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let vdev_slot = match SpinLock::try_new(None, 1) {
        Ok(l) => l,
        Err(e) => return e,
    };
    // SAFETY: `dev` is a live `Arc<Device>`.
    let Some(pdev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
        return ENODEV;
    };

    pci.enable_memory_space();
    pci.enable_bus_master();
    let vp = match VpDevice::map(pdev_ref).and_then(try_arc) {
        Ok(v) => v,
        Err(e) => {
            pci.disable_device();
            return e;
        }
    };
    if let Err(e) = vp.reset() {
        pci.disable_device();
        return e;
    }
    vp.set_status(status::ACKNOWLEDGE);

    let tops = HkVirtioTransportOps {
        ctx: Arc::into_raw(Arc::clone(&vp)).cast_mut().cast::<c_void>(),
        status: vp_status,
        set_status: vp_set_status,
        reset: vp_reset,
        device_features: vp_device_features,
        finalize_features: vp_finalize_features,
        num_queues: vp_num_queues,
        config_generation: vp_config_generation,
        cfg_read: vp_cfg_read,
        cfg_write: vp_cfg_write,
        alloc_vectors: vp_alloc_vectors,
        msix_enabled: vp_msix_enabled,
        setup_vq: vp_setup_vq,
        del_vqs: vp_del_vqs,
        request_irq: vp_request_irq,
        free_irq: vp_free_irq,
        irqs: vp_irqs,
        bus_id: vp_bus_id,
        dma_mask: vp_dma_mask,
        drop_ctx: Some(vp_drop_ctx),
    };
    let mut err = ENOMEM;
    // SAFETY: `dev` is live; `tops` callbacks match `VpDevice` (dropped on error).
    let vdev = unsafe {
        hk_virtio_register_device(dev, virtio_id, subvendor, &raw const tops, &raw mut err)
    };
    if vdev.is_null() {
        let _ = vp.reset();
        vp.free_irq();
        pci.disable_device();
        return err;
    }
    *vdev_slot.lock() = Some(vdev);
    let boxed = Box::write(
        slot,
        VirtioPciBound {
            vp,
            vdev: vdev_slot,
        },
    );
    // SAFETY: `bound_out` is a valid writable output pointer.
    unsafe { *bound_out = Box::into_raw(boxed).cast::<c_void>() };
    0
}

#[cfg(not(test))]
/// # Safety
/// `bound` came from `virtio_pci_probe`.
unsafe extern "C" fn virtio_pci_remove(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: `bound` points to live `VirtioPciBound`.
        unsafe { &*bound.cast::<VirtioPciBound>() }.remove();
    }
}

#[cfg(not(test))]
/// # Safety
/// `bound` came from `Box::into_raw(VirtioPciBound)`.
unsafe extern "C" fn virtio_pci_drop_bound(bound: *mut c_void) {
    if !bound.is_null() {
        // SAFETY: transfers ownership back to drop `VirtioPciBound`.
        unsafe { drop(Box::from_raw(bound.cast::<VirtioPciBound>())) };
    }
}

#[cfg(not(test))]
static DRIVER: AtomicPtr<PciDriver> = AtomicPtr::new(core::ptr::null_mut());

#[cfg(not(test))]
extern "C" fn virtio_pci_init() -> i32 {
    static IDS: [PciId; 1] = [PciId::vendor(VENDOR_VIRTIO)];
    let ops = HkDriverOps {
        ctx: core::ptr::null_mut(),
        probe: virtio_pci_probe,
        remove: Some(virtio_pci_remove),
        shutdown: None,
        drop_bound: Some(virtio_pci_drop_bound),
        drop_ctx: None,
    };
    // SAFETY: callbacks match `VirtioPciBound`.
    let drv = match unsafe { PciDriver::register_raw("virtio-pci", Some("virtio_pci"), &IDS, ops) }
    {
        Ok(d) => d,
        Err(e) => return e,
    };
    let boxed = match try_box(drv) {
        Ok(b) => b,
        Err(e) => return e,
    };
    DRIVER.store(Box::into_raw(boxed), Ordering::Release);
    0
}

#[cfg(not(test))]
extern "C" fn virtio_pci_exit() {
    let p = DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !p.is_null() {
        // SAFETY: `p` came from `Box::into_raw` in `virtio_pci_init`.
        unsafe { drop(Box::from_raw(p)) };
    }
}

#[cfg(not(test))]
hk_mod::define_module! {
    name: "virtio_pci",
    license: "MIT",
    description: "Virtio modern PCI transport",
    alias: "pci:v00001AF4d*sv*sd*bc*sc*i*",
    init: virtio_pci_init,
    exit: Some(virtio_pci_exit),
}
