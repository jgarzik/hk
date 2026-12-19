//! Hardware state machine for Intel e1000e controllers (82571/82572/82573/82574L
//! and ICH/PCH I217/I218/I219) over `RegIo`.

use crate::regs::{
    ChipInfo, LinkInfo, RegIo, ctrl, ctrl_ext, decode_status_link, eecd, eiac_for_msix,
    encode_ivar_82574, gcr, icr, rah, rctl, read_mac_from_eerd, read_mac_from_rar0, reg, rfctl,
    rxdctl, status, tctl, tipg, txdctl,
};

/// Interrupt delivery mode configured for the adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqMode {
    Legacy,
    Msi,
    Msix,
}

/// Active interrupt mode and 82574L MSI-X auto-clear mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqConfig {
    pub mode: IrqMode,
    pub num_vectors: usize,
    pub eiac_mask: u32,
}

impl IrqConfig {
    pub const fn new(chip: ChipInfo, mode: IrqMode, num_vectors: usize) -> Self {
        let eiac_mask = if matches!(mode, IrqMode::Msix) && chip.has_msix {
            eiac_for_msix(num_vectors)
        } else {
            0
        };
        Self {
            mode,
            num_vectors,
            eiac_mask,
        }
    }

    #[inline]
    pub const fn use_msix_regs(self, chip: ChipInfo) -> bool {
        matches!(self.mode, IrqMode::Msix) && chip.has_msix
    }
}

/// Thread-context hardware configuration state (serialized by `SleepMutex` in `lib.rs`).
pub struct HwState {
    pub chip: ChipInfo,
    pub mac: [u8; 6],
    pub promisc: bool,
    pub irq: IrqConfig,
}

impl HwState {
    pub const fn new(chip: ChipInfo) -> Self {
        Self {
            chip,
            mac: [0; 6],
            promisc: false,
            irq: IrqConfig::new(chip, IrqMode::Legacy, 1),
        }
    }

    /// Block new PCIe bus-master transactions and wait for pending requests to drain
    /// (Linux `e1000e_disable_pcie_master`).
    pub fn disable_pcie_master(&self, io: &impl RegIo) -> bool {
        let c = io.read32(reg::CTRL);
        io.write32(reg::CTRL, c | ctrl::GIO_MASTER_DISABLE);
        for _ in 0..100 {
            if io.read32(reg::STATUS) & status::GIO_MASTER_ENABLE == 0 {
                return true;
            }
            io.udelay(100);
        }
        false
    }

    /// Mask interrupts, stop RX/TX, drain PCIe master requests, and issue `CTRL.RST`.
    pub fn hw_reset(&self, io: &impl RegIo) -> bool {
        self.disable_irqs(io);
        io.write32(reg::RCTL, 0);
        io.write32(reg::TCTL, tctl::PSP);
        io.flush();

        let _ = self.disable_pcie_master(io);

        let c = io.read32(reg::CTRL);
        io.write32(reg::CTRL, c | ctrl::RST);
        // Delay before reading back registers (ICH/PCH hangs on an immediate flush).
        io.udelay(1_000);

        let mut cleared = false;
        for _ in 0..500 {
            if io.read32(reg::CTRL) & ctrl::RST == 0 {
                cleared = true;
                break;
            }
            io.udelay(100);
        }

        if !self.chip.is_pch {
            for _ in 0..200 {
                if io.read32(reg::EECD) & eecd::AUTO_RD != 0 {
                    break;
                }
                io.udelay(50);
            }
        }

        self.disable_irqs(io);
        let _ = io.read32(reg::ICR);
        cleared
    }

    /// Read the permanent MAC address from `RAL0`/`RAH0`, falling back to `EERD`
    /// on discrete controllers with an EEPROM interface.
    pub fn read_mac(&self, io: &impl RegIo) -> Option<[u8; 6]> {
        if let Some(mac) = read_mac_from_rar0(io) {
            return Some(mac);
        }
        if self.chip.has_eerd {
            return read_mac_from_eerd(io);
        }
        None
    }

    /// Program `RAL0`/`RAH0` with `self.mac`, clear secondary RARs, `MTA`, and `VFTA`.
    pub fn program_rx_filters(&self, io: &impl RegIo) {
        let m = self.mac;
        let ral = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
        let rah = u32::from(m[4]) | (u32::from(m[5]) << 8) | rah::AV;
        io.write32(reg::RAL0, ral);
        io.write32(reg::RAH0, rah);

        for i in 1..reg::RAR_COUNT {
            io.write32(reg::ral(i), 0);
            io.write32(reg::rah(i), 0);
        }
        for i in 0..reg::MTA_COUNT {
            io.write32(reg::mta(i), 0);
        }
        for i in 0..reg::VFTA_COUNT {
            io.write32(reg::vfta(i), 0);
        }
    }

    /// Apply current promiscuous mode (`UPE | MPE`) to `RCTL`.
    pub fn apply_rx_mode(&self, io: &impl RegIo) {
        let mut rctl_val = io.read32(reg::RCTL);
        rctl_val &= !(rctl::UPE | rctl::MPE);
        if self.promisc {
            rctl_val |= rctl::UPE | rctl::MPE;
        }
        io.write32(reg::RCTL, rctl_val);
        io.flush();
    }

    /// Program `IVAR`/`EITR`/`CTRL_EXT`/`IAM`/`ITR` for the active interrupt mode
    /// (matching Linux `e1000_configure_msix` and `e1000_configure_rx`).
    pub fn configure_irqs(&self, io: &impl RegIo) {
        if self.irq.use_msix_regs(self.chip) {
            // 82574L MSI-X spurious-interrupt workaround (`RFCTL.ACK_DIS`).
            let rfctl_val = (io.read32(reg::RFCTL) & !rfctl::EXTEN) | rfctl::ACK_DIS;
            io.write32(reg::RFCTL, rfctl_val);

            let n = self.irq.num_vectors.clamp(1, 3);
            let rx_vec: u8 = 0;
            let tx_vec: u8 = if n >= 2 { 1 } else { 0 };
            let other_vec: u8 = if n >= 3 {
                2
            } else if n == 2 {
                1
            } else {
                0
            };

            for v in 0..n {
                io.write32(reg::eitr(v), 1);
            }
            io.write32(
                reg::IVAR,
                encode_ivar_82574(rx_vec, tx_vec, other_vec, true),
            );

            let mut cext = io.read32(reg::CTRL_EXT);
            if n >= 2 {
                cext &= !ctrl_ext::IAME;
                cext |= ctrl_ext::PBA_CLR | ctrl_ext::EIAME;
            } else {
                cext &= !ctrl_ext::EIAME;
                cext |= ctrl_ext::PBA_CLR | ctrl_ext::IAME;
                io.write32(reg::IAM, 0xFFFF_FFFF);
            }
            io.write32(reg::CTRL_EXT, cext);
            io.flush();
        } else {
            io.write32(reg::ITR, 0);
            let cext = (io.read32(reg::CTRL_EXT) & !ctrl_ext::EIAME) | ctrl_ext::IAME;
            io.write32(reg::IAM, 0xFFFF_FFFF);
            io.write32(reg::CTRL_EXT, cext);
            io.flush();
        }
    }

    /// Mask all interrupt causes and clear 82574L `EIAC`.
    pub fn disable_irqs(&self, io: &impl RegIo) {
        disable_irqs_raw(io, self.chip.has_msix);
    }

    /// Enable interrupts for the active mode.
    pub fn enable_irqs(&self, io: &impl RegIo) {
        enable_irqs_raw(io, self.chip, self.irq);
    }

    /// Reset and bring up the MAC, DMA rings, filters, and interrupt routing
    /// (leaves interrupts masked until the caller enables NAPI and calls `enable_irqs`).
    pub fn hw_start(
        &self,
        io: &impl RegIo,
        rx_dma: u64,
        rx_byte_len: usize,
        rx_slots: usize,
        tx_dma: u64,
        tx_byte_len: usize,
    ) {
        let _ = self.hw_reset(io);

        // Disable IEEE 802.3x flow control.
        io.write32(reg::FCAL, 0);
        io.write32(reg::FCAH, 0);
        io.write32(reg::FCT, 0);
        io.write32(reg::FCTTV, 0);
        io.write32(reg::FCRTL, 0);
        io.write32(reg::FCRTH, 0);

        // Force link up + auto-speed detection; clear flow control and forced speed/duplex.
        let mut c = io.read32(reg::CTRL);
        c &= !(ctrl::RFCE
            | ctrl::TFCE
            | ctrl::LRST
            | ctrl::FRCSPD
            | ctrl::FRCDPX
            | ctrl::GIO_MASTER_DISABLE);
        c |= ctrl::SLU | ctrl::ASDE;
        io.write32(reg::CTRL, c);

        let cext = io.read32(reg::CTRL_EXT) | ctrl_ext::DRV_LOAD;
        io.write32(reg::CTRL_EXT, cext);

        if matches!(
            self.chip.family,
            crate::regs::MacFamily::Mac82573 | crate::regs::MacFamily::Mac82574
        ) {
            let g = io.read32(reg::GCR) | gcr::L1_ACT_WITHOUT_L0S_RX;
            io.write32(reg::GCR, g);
        }

        self.program_rx_filters(io);

        // Legacy 16-byte RX descriptors (`RFCTL.EXTEN = 0`) and software checksumming.
        let rfctl_val = io.read32(reg::RFCTL) & !rfctl::EXTEN;
        io.write32(reg::RFCTL, rfctl_val);
        io.write32(reg::RXCSUM, 0);

        // Configure RX ring 0.
        io.write32(reg::RDBAL, rx_dma as u32);
        io.write32(reg::RDBAH, (rx_dma >> 32) as u32);
        io.write32(reg::RDLEN, rx_byte_len as u32);
        io.write32(reg::RDH, 0);
        io.write32(reg::RDT, (rx_slots.saturating_sub(1)) as u32);
        io.write32(reg::RDTR, 0);
        io.write32(reg::RADV, 0);
        io.write32(reg::RXDCTL, rxdctl::DEFAULT);

        let mut rctl_val = rctl::EN | rctl::BAM | rctl::BSIZE_2048 | rctl::SECRC;
        if self.promisc {
            rctl_val |= rctl::UPE | rctl::MPE;
        }
        io.write32(reg::RCTL, rctl_val);

        // Configure TX ring 0.
        io.write32(reg::TDBAL, tx_dma as u32);
        io.write32(reg::TDBAH, (tx_dma >> 32) as u32);
        io.write32(reg::TDLEN, tx_byte_len as u32);
        io.write32(reg::TDH, 0);
        io.write32(reg::TDT, 0);
        io.write32(reg::TIDV, 0);
        io.write32(reg::TADV, 0);
        io.write32(reg::TXDCTL, txdctl::DMA_BURST_ENABLE);
        // Erratum workaround (`e1000_configure_tx`): mirror TXDCTL to queue 1.
        io.write32(reg::TXDCTL1, txdctl::DMA_BURST_ENABLE);
        io.write32(reg::TIPG, tipg::DEFAULT_COPPER);
        io.write32(reg::TCTL, tctl::ENABLE_DEFAULT);

        self.configure_irqs(io);
    }

    /// Mask interrupts, stop RX/TX engines, and reset the controller.
    pub fn hw_quiesce(&self, io: &impl RegIo) {
        let _ = self.hw_reset(io);
    }

    /// Read current link status, speed, and duplex from `STATUS`.
    #[inline]
    pub fn read_link(&self, io: &impl RegIo) -> LinkInfo {
        decode_status_link(io.read32(reg::STATUS))
    }
}

/// Lock-free IRQ mask helper usable from NAPI `rearm` without taking `HwState` mutex.
#[inline]
pub fn disable_irqs_raw(io: &impl RegIo, has_msix: bool) {
    io.write32(reg::IMC, 0xFFFF_FFFF);
    if has_msix {
        io.write32(reg::EIAC, 0);
    }
    io.flush();
}

/// Lock-free IRQ unmask helper usable from NAPI `rearm` without taking `HwState` mutex.
#[inline]
pub fn enable_irqs_raw(io: &impl RegIo, chip: ChipInfo, irq: IrqConfig) {
    if irq.use_msix_regs(chip) {
        io.write32(reg::EIAC, irq.eiac_mask & icr::EIAC_MASK_82574);
        io.write32(reg::IMS, icr::IMS_MSIX_ENABLE);
    } else {
        io.write32(reg::IMS, icr::IMS_LEGACY_ENABLE);
    }
    io.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regs::{dev_id, identify_device};
    use alloc::collections::BTreeMap;
    use core::cell::RefCell;

    struct MockNic {
        regs: RefCell<BTreeMap<usize, u32>>,
        eerd_words: [u16; 8],
    }

    impl MockNic {
        fn new() -> Self {
            let mut m = BTreeMap::new();
            m.insert(
                reg::STATUS,
                status::LU | status::FD | status::SPEED_1000 | status::GIO_MASTER_ENABLE,
            );
            m.insert(reg::EECD, eecd::PRES | eecd::AUTO_RD);
            Self {
                regs: RefCell::new(m),
                eerd_words: [0x5452, 0x1200, 0x5634, 0, 0, 0, 0, 0],
            }
        }

        fn reg(&self, off: usize) -> u32 {
            self.regs.borrow().get(&off).copied().unwrap_or(0)
        }
    }

    impl RegIo for MockNic {
        fn read32(&self, off: usize) -> u32 {
            let val = self.reg(off);
            if off == reg::ICR {
                self.regs.borrow_mut().insert(reg::ICR, 0);
            }
            val
        }

        fn write32(&self, off: usize, val: u32) {
            let mut regs = self.regs.borrow_mut();
            match off {
                reg::CTRL => {
                    // Self-clearing RST and immediate GIO master disable response.
                    let cleaned = val & !ctrl::RST;
                    regs.insert(reg::CTRL, cleaned);
                    if val & ctrl::GIO_MASTER_DISABLE != 0 {
                        let st = regs.get(&reg::STATUS).copied().unwrap_or(0);
                        regs.insert(reg::STATUS, st & !status::GIO_MASTER_ENABLE);
                    }
                }
                reg::IMC => {
                    let ims = regs.get(&reg::IMS).copied().unwrap_or(0);
                    regs.insert(reg::IMS, ims & !val);
                }
                reg::IMS => {
                    let ims = regs.get(&reg::IMS).copied().unwrap_or(0);
                    regs.insert(reg::IMS, ims | val);
                }
                reg::EERD => {
                    let addr = ((val >> crate::regs::eerd::ADDR_SHIFT) & 0x3FFF) as usize;
                    let word = self.eerd_words.get(addr).copied().unwrap_or(0xFFFF);
                    regs.insert(
                        reg::EERD,
                        (u32::from(word) << crate::regs::eerd::DATA_SHIFT)
                            | crate::regs::eerd::DONE,
                    );
                }
                _ => {
                    regs.insert(off, val);
                }
            }
        }

        fn udelay(&self, _us: u64) {}
    }

    #[test]
    fn hw_start_82574_msix_3vec_and_fallback() {
        let nic = MockNic::new();
        let chip = identify_device(dev_id::I82574L).unwrap();
        let mut hw = HwState::new(chip);
        // RAR0 empty -> falls back to EERD words 0..=2.
        let mac = hw.read_mac(&nic).expect("MAC via EERD");
        assert_eq!(mac, [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        hw.mac = mac;
        hw.irq = IrqConfig::new(chip, IrqMode::Msix, 3);

        hw.hw_start(&nic, 0x1_0000_1000, 256 * 16, 256, 0x1_0000_2000, 256 * 16);

        assert_eq!(nic.reg(reg::RDBAL), 0x0000_1000);
        assert_eq!(nic.reg(reg::RDBAH), 0x0000_0001);
        assert_eq!(nic.reg(reg::RDLEN), 256 * 16);
        assert_eq!(nic.reg(reg::RDT), 255);
        assert_eq!(nic.reg(reg::TDBAL), 0x0000_2000);
        assert_eq!(nic.reg(reg::TDBAH), 0x0000_0001);
        assert_eq!(nic.reg(reg::TDLEN), 256 * 16);
        assert_eq!(nic.reg(reg::TDT), 0);
        assert_eq!(nic.reg(reg::IVAR), encode_ivar_82574(0, 1, 2, true));
        assert_ne!(nic.reg(reg::CTRL_EXT) & ctrl_ext::EIAME, 0);
        assert_ne!(nic.reg(reg::CTRL_EXT) & ctrl_ext::PBA_CLR, 0);
        assert_eq!(nic.reg(reg::CTRL_EXT) & ctrl_ext::IAME, 0);
        assert_ne!(nic.reg(reg::RFCTL) & rfctl::ACK_DIS, 0);
        assert_eq!(nic.reg(reg::RFCTL) & rfctl::EXTEN, 0);

        hw.enable_irqs(&nic);
        assert_eq!(nic.reg(reg::EIAC), icr::RXQ0 | icr::TXQ0);
        assert_eq!(nic.reg(reg::IMS), icr::IMS_MSIX_ENABLE);

        hw.promisc = true;
        hw.apply_rx_mode(&nic);
        assert_eq!(
            nic.reg(reg::RCTL) & (rctl::UPE | rctl::MPE),
            rctl::UPE | rctl::MPE
        );

        hw.hw_quiesce(&nic);
        assert_eq!(nic.reg(reg::IMS), 0);
        assert_eq!(nic.reg(reg::EIAC), 0);
        assert_eq!(nic.reg(reg::RCTL), 0);
    }

    #[test]
    fn pch_i219_never_touches_ivar_or_eerd() {
        let nic = MockNic::new();
        nic.regs
            .borrow_mut()
            .insert(reg::RAL0, u32::from_le_bytes([0x00, 0x11, 0x22, 0x33]));
        nic.regs
            .borrow_mut()
            .insert(reg::RAH0, u32::from_le_bytes([0x44, 0x55, 0x00, 0x80]));
        // Sentinel values for FEXTNVM5 (0x14) and FEXTNVM7 (0xE4).
        nic.regs.borrow_mut().insert(reg::EERD, 0xCAFE_BABE);
        nic.regs.borrow_mut().insert(reg::IVAR, 0xDEAD_BEEF);

        let chip = identify_device(dev_id::PCH_SPT_I219_LM2).unwrap();
        let mut hw = HwState::new(chip);
        hw.mac = hw.read_mac(&nic).expect("MAC from RAR0");
        hw.irq = IrqConfig::new(chip, IrqMode::Msi, 1);
        hw.hw_start(&nic, 0x8000_0000, 256 * 16, 256, 0x8000_4000, 256 * 16);
        hw.enable_irqs(&nic);

        assert_eq!(nic.reg(reg::EERD), 0xCAFE_BABE);
        assert_eq!(nic.reg(reg::IVAR), 0xDEAD_BEEF);
        assert_ne!(nic.reg(reg::CTRL_EXT) & ctrl_ext::IAME, 0);
        assert_eq!(nic.reg(reg::IMS), icr::IMS_LEGACY_ENABLE);
    }
}
