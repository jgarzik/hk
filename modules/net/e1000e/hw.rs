//! Hardware state machine for Intel e1000e controllers (82571/82572/82573/82574L
//! and ICH/PCH I217/I218/I219) over `RegIo`.

use hk_mod::net::intel_mta;

use crate::regs::{
    ChipInfo, LinkInfo, MacFamily, RegIo, ctrl, ctrl_ext, decode_status_link, eecd, eiac_for_msix,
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
    pub allmulti: bool,
    pub irq: IrqConfig,
}

impl HwState {
    pub const fn new(chip: ChipInfo) -> Self {
        Self {
            chip,
            mac: [0; 6],
            promisc: false,
            allmulti: false,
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

        if !self.disable_pcie_master(io) {
            return false;
        }
        let ready = if self.chip.is_pch {
            crate::pch::reset(io, self.chip.family)
        } else {
            self.reset_discrete(io)
        };
        self.disable_irqs(io);
        let _ = io.read32(reg::ICR);
        ready
    }

    fn reset_discrete(&self, io: &impl RegIo) -> bool {
        const MDIO_OWN: u32 = 1 << 5;
        let managed = matches!(self.chip.family, MacFamily::Mac82573 | MacFamily::Mac82574);
        io.udelay(10_000);
        if managed {
            // 82573/4 share MDIO with firmware. Request ownership before reset.
            let mut owned = false;
            for _ in 0..10 {
                let old = io.read32(reg::EXTCNF_CTRL);
                io.write32(reg::EXTCNF_CTRL, old | MDIO_OWN);
                let v = io.read32(reg::EXTCNF_CTRL);
                if v != u32::MAX && v & MDIO_OWN != 0 {
                    owned = true;
                    break;
                }
                io.udelay(2_000);
            }
            if !owned {
                return false;
            }
        }
        let eeprom = io.read32(reg::EECD);
        let flash = managed && (eeprom >> 15) & 3 == 3;
        if flash {
            io.write32(reg::EECD, eeprom & !(1 << 20));
        }
        io.write32(
            reg::CTRL,
            (io.read32(reg::CTRL) & !ctrl::PHY_RST) | ctrl::RST,
        );
        if managed {
            io.write32(reg::EXTCNF_CTRL, io.read32(reg::EXTCNF_CTRL) & !MDIO_OWN);
        }
        if flash {
            io.udelay(20);
            io.write32(reg::CTRL_EXT, io.read32(reg::CTRL_EXT) | ctrl_ext::EE_RST);
            io.flush();
        }
        for _ in 0..500 {
            io.udelay(100);
            let eecd = io.read32(reg::EECD);
            if io.read32(reg::CTRL) & ctrl::RST == 0
                && eecd != u32::MAX
                && eecd & eecd::AUTO_RD != 0
            {
                if managed {
                    // AUTO_RD only starts the PHY configuration on these parts.
                    io.udelay(25_000);
                } else {
                    io.write32(reg::EECD, eecd & !(eecd::REQ | eecd::GNT));
                    // 82571/2 report the management PHY configuration cycle
                    // separately from the EEPROM auto-read (82571.c).
                    for _ in 0..100 {
                        let cfg = io.read32(0x1010);
                        if cfg != u32::MAX && cfg & 0x40000 != 0 {
                            return true;
                        }
                        io.udelay(1000);
                    }
                    return false;
                }
                return true;
            }
        }
        false
    }

    fn driver_loaded(&self, io: &impl RegIo, loaded: bool) {
        let (off, mask) = if self.chip.family == MacFamily::Mac82573 {
            (reg::SWSM, 8)
        } else {
            (reg::CTRL_EXT, ctrl_ext::DRV_LOAD)
        };
        let old = io.read32(off);
        io.write32(off, if loaded { old | mask } else { old & !mask });
        io.flush();
    }

    /// Finish all fallible hardware setup while PCI bus mastering is off.
    pub fn prepare(&self, io: &impl RegIo) -> bool {
        self.hw_reset(io) && self.program_rx_filters(io)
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

    /// Install the station address and clear only host-owned filters.
    fn program_rx_filters(&self, io: &impl RegIo) -> bool {
        let m = self.mac;
        let ral = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
        let rah = u32::from(m[4]) | (u32::from(m[5]) << 8) | rah::AV;
        io.write32(reg::RAL0, ral);
        io.write32(reg::RAH0, rah);

        if self.chip.is_pch {
            if !crate::pch::clear_shared_addrs(io) {
                return false;
            }
        } else {
            // A reset on the other 82571 port may overwrite RAR0.
            for i in 1..reg::RAR_COUNT {
                let backup = self.chip.family == MacFamily::Mac82571 && i == reg::RAR_COUNT - 1;
                io.write32(reg::ral(i), if backup { ral } else { 0 });
                io.write32(reg::rah(i), if backup { rah } else { 0 });
            }
        }
        let count = if self.chip.is_pch { 32 } else { reg::MTA_COUNT };
        for i in 0..count {
            io.write32(reg::mta(i), 0);
        }
        // RCTL.VFE stays clear. Preserve VLAN filters used by management.
        true
    }

    /// `RCTL`'s bits for the mode
    fn rx_mode_bits(&self) -> u32 {
        match (self.promisc, self.allmulti) {
            (true, _) => rctl::UPE | rctl::MPE,
            (false, true) => rctl::MPE,
            (false, false) => 0,
        }
    }

    /// Take frames to the groups `mc` (Linux
    /// e1000e_update_mc_addr_list_generic)
    pub fn set_mc_list(&self, io: &impl RegIo, mc: &[[u8; 6]]) {
        let put = |mta: &[u32]| {
            for (i, v) in mta.iter().enumerate() {
                io.write32(reg::mta(i), *v);
            }
        };
        if self.chip.is_pch {
            put(&intel_mta::<32>(mc));
        } else {
            put(&intel_mta::<{ reg::MTA_COUNT }>(mc));
        }
    }

    /// Apply the mode (`UPE`, `MPE`) to `RCTL`.
    pub fn apply_rx_mode(&self, io: &impl RegIo) {
        let mut rctl_val = io.read32(reg::RCTL);
        rctl_val = (rctl_val & !(rctl::UPE | rctl::MPE)) | self.rx_mode_bits();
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

    /// After prepare(), bring up the MAC, DMA rings and interrupt routing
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

        self.driver_loaded(io, true);

        if matches!(
            self.chip.family,
            crate::regs::MacFamily::Mac82573 | crate::regs::MacFamily::Mac82574
        ) {
            let g = io.read32(reg::GCR) | gcr::L1_ACT_WITHOUT_L0S_RX;
            io.write32(reg::GCR, g);
        }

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

        let rctl_val = rctl::EN | rctl::BAM | rctl::BSIZE_2048 | rctl::SECRC | self.rx_mode_bits();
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
        if self.chip.tx_offload() {
            // Linux e1000_initialize_hw_bits_82571: bits 30:27 clear, and
            // bit 26 set on the 82574
            let is_82574 = self.chip.family == crate::regs::MacFamily::Mac82574;
            let t = io.read32(reg::TARC0) & !(0xF << 27);
            io.write32(reg::TARC0, t | (u32::from(is_82574) << 26));
        }
        io.write32(reg::TIPG, tipg::DEFAULT_COPPER);
        io.write32(reg::TCTL, tctl::ENABLE_DEFAULT);

        self.configure_irqs(io);
    }

    /// The most bytes a transmit descriptor may have: the packet buffer's
    /// transmit part less 96, at most 24 KiB (Linux tx_fifo_limit)
    pub fn tx_fifo_limit(io: &impl RegIo) -> u32 {
        let tx_kib = io.read32(reg::PBA) >> 16;
        // Not below a frame, should the register read as nothing
        ((tx_kib << 10).saturating_sub(96)).clamp(2048, 24 << 10)
    }

    /// Mask interrupts, stop RX/TX engines, and reset the controller.
    pub fn hw_quiesce(&self, io: &impl RegIo) {
        let _ = self.hw_reset(io);
        self.driver_loaded(io, false);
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
        deny_mdio: bool,
        flash: BTreeMap<u32, u32>,
        mdio_commands: RefCell<alloc::vec::Vec<u32>>,
        delays: RefCell<alloc::vec::Vec<u64>>,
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
                deny_mdio: false,
                flash: BTreeMap::new(),
                mdio_commands: RefCell::default(),
                delays: RefCell::default(),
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
                    if val & ctrl::RST != 0 {
                        regs.insert(reg::EXTCNF_CTRL, 0);
                    }
                    let cleaned = val & !(ctrl::RST | ctrl::PHY_RST);
                    regs.insert(reg::CTRL, cleaned);
                    if val & ctrl::GIO_MASTER_DISABLE != 0 {
                        let st = regs.get(&reg::STATUS).copied().unwrap_or(0);
                        regs.insert(reg::STATUS, st & !status::GIO_MASTER_ENABLE);
                    }
                }
                reg::EXTCNF_CTRL if self.deny_mdio => {}
                0xe004 if !self.flash.is_empty() => match val {
                    7 => {
                        regs.insert(off, 1 << 14);
                    }
                    0x0301_0000 => {
                        let data = self.flash[&regs[&0xe008]];
                        regs.insert(0xe010, data);
                        regs.insert(off, (1 << 14) | 1);
                    }
                    _ => panic!("unexpected flash operation {val:#x}"),
                },
                reg::MDIC => {
                    self.mdio_commands.borrow_mut().push(val);
                    regs.insert(off, val | crate::regs::mdic::READY);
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

        fn udelay(&self, us: u64) {
            self.delays.borrow_mut().push(us);
        }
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

        assert!(hw.prepare(&nic));
        hw.hw_start(&nic, 0x1_0000_1000, 256 * 16, 256, 0x1_0000_2000, 256 * 16);

        assert_eq!(nic.reg(reg::RDBAL), 0x0000_1000);
        assert_eq!(nic.reg(reg::RDBAH), 0x0000_0001);
        assert_eq!(nic.reg(reg::RDLEN), 256 * 16);
        assert_eq!(nic.reg(reg::RDT), 255);
        assert_eq!(nic.reg(reg::TDBAL), 0x0000_2000);
        assert_eq!(nic.reg(reg::TDBAH), 0x0000_0001);
        assert_eq!(nic.reg(reg::TDLEN), 256 * 16);
        assert_eq!(nic.reg(reg::TDT), 0);
        assert_eq!(nic.reg(reg::TARC0), 1 << 26);
        for (pba, limit) in [(0x0014_0014, 20_384), (0x0020_0010, 24_576), (0, 2048)] {
            nic.regs.borrow_mut().insert(reg::PBA, pba);
            assert_eq!(HwState::tx_fifo_limit(&nic), limit);
        }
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
        assert!(hw.prepare(&nic));
        hw.hw_start(&nic, 0x8000_0000, 256 * 16, 256, 0x8000_4000, 256 * 16);
        hw.enable_irqs(&nic);

        assert_eq!(nic.reg(reg::EERD), 0xCAFE_BABE);
        assert_eq!(nic.reg(reg::IVAR), 0xDEAD_BEEF);
        assert_ne!(nic.reg(reg::CTRL_EXT) & ctrl_ext::IAME, 0);
        assert_eq!(nic.reg(reg::IMS), icr::IMS_LEGACY_ENABLE);
    }

    #[test]
    fn pch_shared_filters_obey_firmware_lock() {
        let hw = HwState::new(identify_device(dev_id::PCH_SPT_I219_LM2).unwrap());
        for (lock, last) in [(0, 11), (1, 0), (3, 3), (7, 7)] {
            let nic = MockNic::new();
            nic.write32(0x5b54, lock << 7);
            for i in 1..16 {
                nic.write32(reg::ral(i), 42);
                nic.write32(reg::rah(i), 43);
            }
            nic.write32(reg::mta(31), 42);
            nic.write32(reg::mta(32), 42);
            nic.write32(reg::VFTA, 42);
            assert!(hw.prepare(&nic));
            for i in 1..16 {
                assert_eq!(nic.reg(reg::ral(i)), if i <= last { 0 } else { 42 });
                assert_eq!(nic.reg(reg::rah(i)), if i <= last { 0 } else { 43 });
            }
            assert_eq!(nic.reg(reg::mta(31)), 0);
            assert_eq!(nic.reg(reg::mta(32)), 42);
            assert_eq!(nic.reg(reg::VFTA), 42);
            assert_eq!(nic.reg(reg::EXTCNF_CTRL), 0);
            assert_eq!(nic.reg(reg::MDIC), 0);
        }
    }

    #[test]
    fn pch_requires_ownership_and_phy_completion() {
        let hw = HwState::new(identify_device(dev_id::PCH_SPT_I219_LM2).unwrap());
        let nic = MockNic::new();
        nic.write32(reg::EXTCNF_CTRL, 32);
        assert!(!hw.prepare(&nic));
        assert_eq!(nic.reg(reg::EXTCNF_CTRL), 32);
        nic.write32(reg::EXTCNF_CTRL, 0);
        nic.write32(0x5b54, 64);
        assert!(!hw.prepare(&nic));
        nic.write32(reg::STATUS, 512);
        nic.write32(0x28, 1 << 27);
        nic.write32(0xf10, 0x42);
        assert!(hw.prepare(&nic));
        assert_eq!(nic.reg(reg::MDIC) & 0xffff, 0x444);
        nic.write32(reg::STATUS, 512);
        nic.write32(0xf08, 1 << 16);
        // Invalid flash descriptor must abort configuration and release SWFLAG.
        assert!(!hw.prepare(&nic));
        assert_eq!(nic.reg(reg::EXTCNF_CTRL), 0);
    }

    #[test]
    fn discrete_requires_configuration_and_preserves_management_vlan() {
        let nic = MockNic::new();
        let mut hw = HwState::new(identify_device(dev_id::I82571EB_COPPER).unwrap());
        hw.mac = [2, 1, 2, 3, 4, 5];
        assert!(!hw.prepare(&nic));
        nic.write32(0x1010, 0x40000);
        assert!(hw.prepare(&nic));
        assert_eq!(nic.reg(reg::ral(14)), nic.reg(reg::RAL0));
        let hw = HwState::new(identify_device(dev_id::I82574L).unwrap());
        nic.write32(reg::EECD, 0);
        assert!(!hw.prepare(&nic));
        nic.write32(reg::EECD, eecd::AUTO_RD);
        nic.write32(reg::VFTA, 42);
        assert!(hw.prepare(&nic));
        assert_eq!(nic.reg(reg::VFTA), 42);
    }

    #[test]
    fn spt_reads_phy_script_from_valid_second_bank() {
        use crate::regs::mdic;
        let mut nic = MockNic::new();
        // STRAP zero gives two 2 KiB banks. Only bank one is valid.
        nic.flash.insert(0x26, 0);
        nic.flash.insert(2048 + 0x26, 0x8000);
        nic.flash.insert(2048, (31 << 16) | (769 << 5));
        nic.flash.insert(2052, (18 << 16) | 0xcafe);
        nic.regs.borrow_mut().insert(0xe004, 1 << 14);
        nic.write32(0x5b54, 64);
        nic.write32(reg::STATUS, 512);
        nic.write32(0x28, 1 << 27);
        nic.write32(0xf08, 2 << 16);
        let hw = HwState::new(identify_device(dev_id::PCH_SPT_I219_LM2).unwrap());
        assert!(hw.prepare(&nic));
        let write = mdic::OP_WRITE | (1 << mdic::PHY_SHIFT);
        let commands = [
            write | (31 << mdic::REG_SHIFT) | (769 << 5),
            write | (18 << mdic::REG_SHIFT) | 0xcafe,
        ];
        assert!(
            nic.mdio_commands
                .borrow()
                .windows(2)
                .any(|pair| pair == commands)
        );
        assert_eq!(nic.reg(reg::EXTCNF_CTRL), 0);
    }

    #[test]
    fn discrete_82574_requires_mdio_grant_and_post_autoread_delay() {
        let mut nic = MockNic::new();
        let hw = HwState::new(identify_device(dev_id::I82574L).unwrap());
        nic.deny_mdio = true;
        assert!(!hw.prepare(&nic));
        assert_eq!(nic.reg(reg::RAH0), 0);
        nic.deny_mdio = false;
        assert!(hw.prepare(&nic));
        assert_eq!(nic.delays.borrow().last(), Some(&25_000));
        assert_eq!(nic.reg(reg::EXTCNF_CTRL), 0);
    }
}
