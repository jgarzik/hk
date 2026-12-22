//! Classic PCI MSI (`cap_id = 0x05`, PCI Local Bus 3.0 Section 6.8.1) and
//! unified `pci_alloc_irq_vectors` / `pci_free_irq_vectors` helper (MSI-X ->
//! MSI -> INTx fallback, matching Linux `drivers/pci/msi/api.c`).
//!
//! ## Locking
//!
//! `MsiVectors.mask_lock` (`sync::Spinlock<()>`, thread context only, leaf)
//! serializes read-modify-write updates to the PCI MSI per-vector mask register
//! when handlers are registered or dropped concurrently.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::msix::{MsixHandler, MsixVectors};
use super::{PciDevice, cap_id, command};
use crate::irq::{IrqHandler, IrqRegistration, MsiIrq, MsiMsg, msi_alloc_contiguous, request_irq};
use crate::sync::Spinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use crate::util::kmem::KVec;

/// PCI command register offset.
const PCI_COMMAND: u8 = 0x04;

/// MSI capability register offsets (from capability start).
const MSI_CTRL: u8 = 0x02;
const MSI_ADDR_LO: u8 = 0x04;
const MSI_ADDR_HI: u8 = 0x08;
const MSI_DATA_32: u8 = 0x08;
const MSI_DATA_64: u8 = 0x0c;
const MSI_MASK_32: u8 = 0x0c;
const MSI_MASK_64: u8 = 0x10;

/// MSI Message Control register bit definitions.
const CTRL_ENABLE: u16 = 1 << 0;
const CTRL_MMC_SHIFT: u16 = 1;
const CTRL_MMC_MASK: u16 = 0x000e;
const CTRL_MME_SHIFT: u16 = 4;
const CTRL_MME_MASK: u16 = 0x0070;
const CTRL_64BIT: u16 = 1 << 7;
const CTRL_PVM: u16 = 1 << 8;

/// Flags for [`PciIrqVectors::alloc`] (matching Linux `PCI_IRQ_*` and `hk-abi`).
pub const PCI_IRQ_LEGACY: u32 = hk_abi::drv::HK_PCI_IRQ_LEGACY;
pub const PCI_IRQ_MSI: u32 = hk_abi::drv::HK_PCI_IRQ_MSI;
pub const PCI_IRQ_MSIX: u32 = hk_abi::drv::HK_PCI_IRQ_MSIX;
pub const PCI_IRQ_ALL_TYPES: u32 = hk_abi::drv::HK_PCI_IRQ_ALL_TYPES;

/// Parsed MSI capability layout decoded from Message Control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiCapInfo {
    /// Capability offset in PCI config space.
    pub cap: u8,
    /// Maximum number of vectors supported by hardware (power of 2, 1..=32).
    pub max_vectors: usize,
    /// Supports 64-bit Message Address.
    pub is_64bit: bool,
    /// Supports Per-Vector Masking (Mask & Pending registers present).
    pub has_pvm: bool,
    /// Config-space offset of Message Data (`u16`).
    pub data_off: u8,
    /// Config-space offset of Mask Bits (`u32`), if `has_pvm`.
    pub mask_off: Option<u8>,
}

impl MsiCapInfo {
    /// Decode MSI capability geometry from capability offset `cap` and raw
    /// Message Control word `ctrl`. Returns `None` if the capability extends
    /// past the 256-byte legacy PCI configuration header.
    pub const fn decode(cap: u8, ctrl: u16) -> Option<Self> {
        let mmc = ((ctrl & CTRL_MMC_MASK) >> CTRL_MMC_SHIFT) as u32;
        // Values 6 and 7 are reserved per PCI 3.0 spec; cap at 5 (32 vectors).
        let shift = if mmc > 5 { 5 } else { mmc };
        let max_vectors = 1usize << shift;
        let is_64bit = ctrl & CTRL_64BIT != 0;
        let has_pvm = ctrl & CTRL_PVM != 0;
        let needed: u16 = match (is_64bit, has_pvm) {
            (false, false) => 10, // up to data (u16 at +8)
            (true, false) => 14,  // up to data (u16 at +12)
            (false, true) => 20,  // up to pending (u32 at +16)
            (true, true) => 24,   // up to pending (u32 at +20)
        };
        if (cap as u16) + needed > 0x100 {
            return None;
        }
        let data_off = cap + if is_64bit { MSI_DATA_64 } else { MSI_DATA_32 };
        let mask_off = if has_pvm {
            Some(cap + if is_64bit { MSI_MASK_64 } else { MSI_MASK_32 })
        } else {
            None
        };
        Some(Self {
            cap,
            max_vectors,
            is_64bit,
            has_pvm,
            data_off,
            mask_off,
        })
    }
}

/// Choose the largest power-of-two vector count in `[min_vecs, min(max_vecs, cap_max)]`.
pub const fn select_msi_count(min_vecs: usize, max_vecs: usize, cap_max: usize) -> Option<usize> {
    if min_vecs == 0 || max_vecs < min_vecs || cap_max == 0 {
        return None;
    }
    let upper = if max_vecs < cap_max {
        max_vecs
    } else {
        cap_max
    };
    let capped = if upper > 32 { 32 } else { upper };
    // Largest power of two <= capped.
    let mut n = 1usize;
    while n * 2 <= capped {
        n *= 2;
    }
    if n < min_vecs { None } else { Some(n) }
}

/// Encode updated MSI Message Control word enabling `count` vectors (power of 2).
pub const fn encode_msi_ctrl(orig_ctrl: u16, count: usize) -> u16 {
    let mme = count.trailing_zeros() as u16;
    (orig_ctrl & !CTRL_MME_MASK) | ((mme << CTRL_MME_SHIFT) & CTRL_MME_MASK) | CTRL_ENABLE
}

/// Classic PCI MSI vector set, enabled (Linux `pdev->msi_enabled`).
pub struct MsiVectors {
    pci: PciDevice,
    info: MsiCapInfo,
    mask_lock: Spinlock<()>,
    irqs: Vec<MsiIrq>,
}

/// Active handler on one classic MSI vector.
#[must_use]
pub struct MsiHandler<T: IrqHandler + 'static> {
    vecs: Arc<MsiVectors>,
    index: usize,
    reg: Option<IrqRegistration<T>>,
}

impl<T: IrqHandler + 'static> Drop for MsiHandler<T> {
    fn drop(&mut self) {
        self.vecs.set_masked(self.index, true);
        drop(self.reg.take());
    }
}

impl MsiVectors {
    /// Inspect a PCI device's classic MSI capability, if present.
    pub fn probe(pci: &PciDevice) -> Option<MsiCapInfo> {
        let cap = pci
            .caps()
            .find(|&(_, id)| id == cap_id::MSI)
            .map(|(pos, _)| pos)?;
        let ctrl_off = cap.checked_add(MSI_CTRL)?;
        if u16::from(ctrl_off) + 2 > 0x100 {
            return None;
        }
        let ctrl = pci.cfg_read16(ctrl_off);
        MsiCapInfo::decode(cap, ctrl)
    }

    /// Enable classic PCI MSI with `min_vecs..=max_vecs` contiguous vectors
    /// aimed at `cpu` (Linux `msi_capability_init`).
    pub fn enable(
        pci: &PciDevice,
        min_vecs: usize,
        max_vecs: usize,
        cpu: u32,
    ) -> Result<Self, KernelError> {
        let info = Self::probe(pci).ok_or(KernelError::NoDevice)?;
        let mut want =
            select_msi_count(min_vecs, max_vecs, info.max_vectors).ok_or(KernelError::NoDevice)?;

        // Try allocating `want` contiguous aligned vectors; halve down to `min_vecs`
        // if the interrupt controller lacks a large enough contiguous run.
        let dev_id = pci.requester_id();
        let (msg, irqs) = loop {
            if let Some((m, v)) = msi_alloc_contiguous(dev_id, cpu, want) {
                if !info.is_64bit && m.addr > u64::from(u32::MAX) {
                    // 32-bit-only MSI device cannot target an address above 4 GiB.
                    return Err(KernelError::NoDevice);
                }
                break (m, v);
            }
            if want / 2 >= min_vecs {
                want /= 2;
            } else {
                return Err(KernelError::NoSpace);
            }
        };

        let v = Self {
            pci: pci.clone(),
            info,
            mask_lock: Spinlock::new(()),
            irqs,
        };
        v.program(msg);
        Ok(v)
    }

    /// Program MSI address/data registers, mask all vectors if PVM is present,
    /// disable INTx, and enable MSI.
    fn program(&self, msg: MsiMsg) {
        let ctrl = self.pci.cfg_read16(self.info.cap + MSI_CTRL);
        // Disable MSI while writing address/data so no partial message fires.
        self.pci
            .cfg_write16(self.info.cap + MSI_CTRL, ctrl & !CTRL_ENABLE);
        if let Some(mask_off) = self.info.mask_off {
            self.pci.cfg_write32(mask_off, u32::MAX);
        }
        self.pci
            .cfg_write32(self.info.cap + MSI_ADDR_LO, msg.addr as u32);
        if self.info.is_64bit {
            self.pci
                .cfg_write32(self.info.cap + MSI_ADDR_HI, (msg.addr >> 32) as u32);
        }
        self.pci.cfg_write16(self.info.data_off, msg.data as u16);

        let cmd = self.pci.cfg_read16(PCI_COMMAND);
        self.pci
            .cfg_write16(PCI_COMMAND, cmd | command::INTERRUPT_DISABLE);

        let new_ctrl = encode_msi_ctrl(ctrl, self.irqs.len());
        self.pci.cfg_write16(self.info.cap + MSI_CTRL, new_ctrl);
    }

    fn set_masked(&self, index: usize, masked: bool) {
        let Some(mask_off) = self.info.mask_off else {
            return;
        };
        if index >= 32 {
            return;
        }
        let _g = self.mask_lock.lock();
        let cur = self.pci.cfg_read32(mask_off);
        let next = if masked {
            cur | (1u32 << index)
        } else {
            cur & !(1u32 << index)
        };
        self.pci.cfg_write32(mask_off, next);
        let _ = self.pci.cfg_read32(mask_off);
    }

    /// Number of allocated MSI vectors.
    pub fn len(&self) -> usize {
        self.irqs.len()
    }

    /// True if empty (never for an active `MsiVectors`).
    #[expect(dead_code, reason = "paired with len()")]
    pub fn is_empty(&self) -> bool {
        self.irqs.is_empty()
    }

    /// OS IRQ number of vector `i`, or `None` if out of range.
    pub fn irq_of(&self, i: usize) -> Option<u32> {
        self.irqs.get(i).map(MsiIrq::irq)
    }

    /// Register `handler` on MSI vector `i` and unmask it (if PVM supported).
    pub fn request<T: IrqHandler + 'static>(
        self: &Arc<Self>,
        i: usize,
        handler: Arc<T>,
    ) -> Result<MsiHandler<T>, KernelError> {
        let irq = self.irqs.get(i).ok_or(KernelError::InvalidArgument)?;
        let reg = request_irq(irq.irq(), &self.pci.irq_name(), handler)?;
        self.set_masked(i, false);
        Ok(MsiHandler {
            vecs: self.clone(),
            index: i,
            reg: Some(reg),
        })
    }
}

impl Drop for MsiVectors {
    fn drop(&mut self) {
        if let Some(mask_off) = self.info.mask_off {
            self.pci.cfg_write32(mask_off, u32::MAX);
            let _ = self.pci.cfg_read32(mask_off);
        }
        let ctrl = self.pci.cfg_read16(self.info.cap + MSI_CTRL);
        self.pci
            .cfg_write16(self.info.cap + MSI_CTRL, ctrl & !CTRL_ENABLE);
        let cmd = self.pci.cfg_read16(PCI_COMMAND);
        self.pci
            .cfg_write16(PCI_COMMAND, cmd & !command::INTERRUPT_DISABLE);
    }
}

/// Active interrupt mode selected by [`PciIrqVectors::alloc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciIrqMode {
    Legacy,
    Msi,
    Msix,
}

enum VectorsInner {
    Msix(Arc<MsixVectors>),
    Msi(Arc<MsiVectors>),
    Legacy {
        irq: u32,
        name: alloc::string::String,
    },
}

/// Unified PCI interrupt vector allocation (Linux `pci_alloc_irq_vectors` /
/// `pci_free_irq_vectors`): tries MSI-X, then classic MSI, then legacy INTx
/// according to caller flags.
pub struct PciIrqVectors {
    inner: VectorsInner,
}

/// Active per-vector IRQ handler acquired from [`PciIrqVectors::request`].
#[must_use]
#[expect(dead_code, reason = "RAII guard variants held for Drop")]
pub enum PciIrqHandler<T: IrqHandler + 'static> {
    Msix(MsixHandler<T>),
    Msi(MsiHandler<T>),
    Legacy(IrqRegistration<T>),
}

impl PciIrqVectors {
    /// Allocate between `min_vecs` and `max_vecs` interrupt vectors on `pci`
    /// using allowed modes in `flags` (`PCI_IRQ_MSIX | PCI_IRQ_MSI | PCI_IRQ_LEGACY`).
    ///
    /// When `cpus` is `Some` and non-empty, MSI-X vector `i` targets
    /// `cpus[i % cpus.len()]` and classic MSI targets `cpus[0]`. When `None`
    /// or empty, MSI-X vectors round-robin across possible CPUs and classic
    /// MSI targets CPU 0.
    pub fn alloc(
        pci: &PciDevice,
        min_vecs: usize,
        max_vecs: usize,
        flags: u32,
        cpus: Option<&[u32]>,
    ) -> Result<Arc<Self>, KernelError> {
        if min_vecs == 0 || max_vecs < min_vecs || (flags & PCI_IRQ_ALL_TYPES) == 0 {
            return Err(KernelError::InvalidArgument);
        }

        let affinity = cpus.filter(|c| !c.is_empty());
        let mut last_err = KernelError::NoDevice;

        if flags & PCI_IRQ_MSIX != 0
            && let Some(cap_max) = MsixVectors::table_size(pci)
            && cap_max >= min_vecs
        {
            let mut n = max_vecs.min(cap_max);
            let nr_cpus = crate::cpu::nr_cpu_ids().max(1);
            loop {
                let res = if let Some(aff) = affinity
                    && n <= aff.len()
                {
                    MsixVectors::enable(pci, &aff[..n])
                } else {
                    let mut target_cpus = KVec::try_with_capacity(n)?;
                    for i in 0..n {
                        let cpu = match affinity {
                            Some(aff) => aff[i % aff.len()],
                            None => (i as u32) % nr_cpus,
                        };
                        target_cpus.try_push(cpu)?;
                    }
                    MsixVectors::enable(pci, &target_cpus)
                };
                match res {
                    Ok(v) => {
                        let v_arc = try_arc(v)?;
                        return try_arc(Self {
                            inner: VectorsInner::Msix(v_arc),
                        });
                    }
                    Err(KernelError::NoSpace) if n > min_vecs => {
                        n = (n / 2).max(min_vecs);
                    }
                    Err(e) => {
                        last_err = e;
                        break;
                    }
                }
            }
        }

        if flags & PCI_IRQ_MSI != 0 {
            let target_cpu = affinity.map_or(0, |a| a[0]);
            match MsiVectors::enable(pci, min_vecs, max_vecs, target_cpu) {
                Ok(v) => {
                    let v_arc = try_arc(v)?;
                    return try_arc(Self {
                        inner: VectorsInner::Msi(v_arc),
                    });
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        if flags & PCI_IRQ_LEGACY != 0 && min_vecs <= 1 {
            if let Some(irq) = crate::irq::pci_intx_irq(
                pci.bus,
                pci.device,
                pci.function,
                pci.header.interrupt_pin,
                pci.header.interrupt_line,
            ) {
                let cmd = pci.cfg_read16(PCI_COMMAND);
                if cmd & command::INTERRUPT_DISABLE != 0 {
                    pci.cfg_write16(PCI_COMMAND, cmd & !command::INTERRUPT_DISABLE);
                }
                return try_arc(Self {
                    inner: VectorsInner::Legacy {
                        irq,
                        name: pci.irq_name(),
                    },
                });
            }
            last_err = KernelError::NoDevice;
        }

        Err(last_err)
    }

    /// Number of allocated interrupt vectors (`1` for legacy INTx).
    pub fn len(&self) -> usize {
        match &self.inner {
            VectorsInner::Msix(v) => v.len(),
            VectorsInner::Msi(v) => v.len(),
            VectorsInner::Legacy { .. } => 1,
        }
    }

    /// Never true for a live allocation.
    #[expect(dead_code, reason = "paired with len()")]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Interrupt delivery mode selected (`Msix`, `Msi`, or `Legacy`).
    pub fn mode(&self) -> PciIrqMode {
        match &self.inner {
            VectorsInner::Msix(_) => PciIrqMode::Msix,
            VectorsInner::Msi(_) => PciIrqMode::Msi,
            VectorsInner::Legacy { .. } => PciIrqMode::Legacy,
        }
    }

    /// OS IRQ number for vector `index` (Linux `pci_irq_vector`).
    pub fn irq_vector(&self, index: usize) -> Option<u32> {
        match &self.inner {
            VectorsInner::Msix(v) => v.irq_of(index),
            VectorsInner::Msi(v) => v.irq_of(index),
            VectorsInner::Legacy { irq, .. } => (index == 0).then_some(*irq),
        }
    }

    /// Register `handler` on vector `index` and unmask it.
    pub fn request<T: IrqHandler + 'static>(
        &self,
        index: usize,
        handler: Arc<T>,
    ) -> Result<PciIrqHandler<T>, KernelError> {
        match &self.inner {
            VectorsInner::Msix(v) => Ok(PciIrqHandler::Msix(v.request(index, handler)?)),
            VectorsInner::Msi(v) => Ok(PciIrqHandler::Msi(v.request(index, handler)?)),
            VectorsInner::Legacy { irq, name } => {
                if index != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                Ok(PciIrqHandler::Legacy(request_irq(*irq, name, handler)?))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_32bit_and_64bit_msi_caps() {
        // 32-bit, 1 vector, no PVM
        let c32 = MsiCapInfo::decode(0x50, 0x0000).unwrap();
        assert_eq!(c32.max_vectors, 1);
        assert!(!c32.is_64bit);
        assert!(!c32.has_pvm);
        assert_eq!(c32.data_off, 0x58);
        assert_eq!(c32.mask_off, None);

        // 64-bit, 8 vectors (MMC=3), with PVM (Intel e1000e / AHCI / RTL8168g style)
        let ctrl = (3 << CTRL_MMC_SHIFT) | CTRL_64BIT | CTRL_PVM;
        let c64 = MsiCapInfo::decode(0x80, ctrl).unwrap();
        assert_eq!(c64.max_vectors, 8);
        assert!(c64.is_64bit);
        assert!(c64.has_pvm);
        assert_eq!(c64.data_off, 0x8c);
        assert_eq!(c64.mask_off, Some(0x90));

        // Reserved MMC=7 clamped to 32 vectors
        let c_max = MsiCapInfo::decode(0x40, 7 << CTRL_MMC_SHIFT).unwrap();
        assert_eq!(c_max.max_vectors, 32);

        // Near-end capability offset overflowing 256-byte config space rejected
        assert!(MsiCapInfo::decode(0xf0, CTRL_64BIT | CTRL_PVM).is_none());
        assert!(MsiCapInfo::decode(0xf8, 0).is_none());
    }

    #[test]
    fn selects_power_of_two_vector_counts() {
        assert_eq!(select_msi_count(1, 1, 1), Some(1));
        assert_eq!(select_msi_count(1, 6, 8), Some(4));
        assert_eq!(select_msi_count(1, 32, 16), Some(16));
        assert_eq!(select_msi_count(1, 64, 32), Some(32));
        // Asking for min=5 when max=7 rounds down to 4 < 5 -> None
        assert_eq!(select_msi_count(5, 7, 16), None);
        assert_eq!(select_msi_count(0, 4, 4), None);
        assert_eq!(select_msi_count(4, 2, 8), None);
    }

    #[test]
    fn encodes_msi_control_mme() {
        let base = (5 << CTRL_MMC_SHIFT) | CTRL_64BIT | CTRL_PVM;
        let c1 = encode_msi_ctrl(base, 1);
        assert_eq!(c1 & CTRL_ENABLE, CTRL_ENABLE);
        assert_eq!((c1 & CTRL_MME_MASK) >> CTRL_MME_SHIFT, 0);

        let c8 = encode_msi_ctrl(base, 8);
        assert_eq!((c8 & CTRL_MME_MASK) >> CTRL_MME_SHIFT, 3);
        assert_eq!(c8 & (CTRL_64BIT | CTRL_PVM), CTRL_64BIT | CTRL_PVM);

        let c32 = encode_msi_ctrl(base, 32);
        assert_eq!((c32 & CTRL_MME_MASK) >> CTRL_MME_SHIFT, 5);
    }
}
