//! Realtek RTL8169/8168/8111 PHY/OCP/ERI/EPHY indirect register access,
//! hardware reset/init/start/quiesce sequences, MAC & multicast filtering,
//! firmware application, and link status decoding.
//!
//! All functions operate over [`RegIo`] so both real MMIO hardware (`IoMem`)
//! and host-side mock register models run the exact same code.

use crate::desc::BUF_SIZE;
use crate::fw::{FwError, FwIo, ParsedFirmware};
use crate::regs::{
    MacVersion, OCP_STD_PHY_BASE, RegIo, cfg9346, config, cplus, cr, ephyar, eriar, intr, mcu, mii,
    misc, mtps, ocp, phyar, phystat, rcr, reg, tcr,
};

/// Every multicast frame
pub const MC_ALL: [u32; 2] = [0xFFFF_FFFF, 0xFFFF_FFFF];

/// The hash filter for the groups `mc` (Linux rtl_set_rx_mode): the top
/// six bits of the address's CRC choose the bit (ether_crc)
pub fn mc_filter(mc: &[[u8; 6]]) -> [u32; 2] {
    let mut f = [0u32; 2];
    for a in mc {
        let mut crc = u32::MAX;
        for bit in a
            .iter()
            .flat_map(|b| (0..8).map(move |i| u32::from(b >> i) & 1))
        {
            let x = (crc >> 31) ^ bit;
            crc = (crc << 1) ^ (x * 0x04C1_1DB7);
        }
        let n = crc >> 26;
        f[(n >> 5) as usize] |= 1 << (n & 31);
    }
    f
}

/// Link state decoded from `PHYstatus` (`0x6C`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub up: bool,
    pub speed: Option<u32>,
    pub full_duplex: bool,
}

/// Hardware configuration state serialized by `R8169.hw` (`SleepMutex`).
pub struct HwState {
    pub mac_version: MacVersion,
    pub supports_gmii: bool,
    pub ocp_base: u32,
    pub cp_cmd: u16,
    pub irq_mask: u16,
    pub promisc: bool,
    /// The multicast hash filter, as Linux counts its bits
    pub mc_filter: [u32; 2],
    // Firmware callbacks cannot return errors. Latch MDIO failures until
    // initialization finishes so a later successful read cannot hide one.
    phy_failed: bool,
}

impl HwState {
    /// Construct initial hardware state for a probed Realtek controller.
    pub fn new(mac_version: MacVersion, supports_gmii: bool, initial_cp_cmd: u16) -> Self {
        // Keep RxChkSum enabled and RxVlan off (unstripped Ethernet frames).
        let mut cp_cmd = (initial_cp_cmd & cplus::MASK) | cplus::RX_CHKSUM;
        cp_cmd &= !cplus::RX_VLAN;
        if mac_version.is_8169() {
            cp_cmd |= cplus::PCI_MUL_RW;
            if matches!(mac_version, MacVersion::Ver02 | MacVersion::Ver03) {
                cp_cmd |= cplus::EN_ANA_PLL;
            }
        }
        Self {
            mac_version,
            supports_gmii,
            ocp_base: OCP_STD_PHY_BASE,
            cp_cmd,
            irq_mask: default_irq_mask(mac_version),
            promisc: false,
            mc_filter: MC_ALL,
            phy_failed: false,
        }
    }

    /// Unlock `Config0..5` / `MAC0..5` / `CPlusCmd` registers via `Cfg9346`.
    #[inline]
    pub fn unlock_config(&self, io: &impl RegIo) {
        io.write8(reg::CFG9346, cfg9346::UNLOCK);
    }

    /// Re-lock config registers via `Cfg9346`.
    #[inline]
    pub fn lock_config(&self, io: &impl RegIo) {
        io.write8(reg::CFG9346, cfg9346::LOCK);
    }

    /// Issue a posted-write PCI commit read (Linux `rtl_pci_commit`).
    #[inline]
    pub fn pci_commit(&self, io: &impl RegIo) {
        let _ = io.read8(reg::CFG9346);
    }

    /// Mask all interrupts and acknowledge any pending status bits.
    pub fn irq_mask_and_ack(&self, io: &impl RegIo) {
        io.write16(reg::IMR, 0);
        io.write16(reg::ISR, intr::ALL);
        self.pci_commit(io);
    }

    /// Write an ExGMAC ERI indirect register (`ERIDR`/`ERIAR`).
    pub fn eri_write(&self, io: &impl RegIo, addr: u32, byte_mask: u32, val: u32) -> bool {
        let cmd = eriar::WRITE_CMD | eriar::EXGMAC | byte_mask | (addr & 0x0FFF);
        io.write32(reg::ERIDR, val);
        io.write32(reg::ERIAR, cmd);
        poll_reg(io, 100, 100, || io.read32(reg::ERIAR) & eriar::FLAG == 0)
    }

    /// Read an ExGMAC ERI indirect register (`ERIDR`/`ERIAR`).
    pub fn eri_read(&self, io: &impl RegIo, addr: u32) -> Option<u32> {
        let cmd = eriar::READ_CMD | eriar::EXGMAC | eriar::MASK_1111 | (addr & 0x0FFF);
        io.write32(reg::ERIAR, cmd);
        poll_reg(io, 100, 100, || io.read32(reg::ERIAR) & eriar::FLAG != 0)
            .then(|| io.read32(reg::ERIDR))
    }

    /// Modify bits in an ERI register: `(val & !clear) | set`.
    pub fn eri_modify(&self, io: &impl RegIo, addr: u32, set: u32, clear: u32) {
        let val = self.eri_read(io, addr).unwrap_or(u32::MAX);
        self.eri_write(io, addr, eriar::MASK_1111, (val & !clear) | set);
    }

    /// Write a PCIe EPHY register via `EPHYAR` (`0x80`).
    pub fn ephy_write(&self, io: &impl RegIo, reg_addr: u16, val: u16) -> bool {
        let cmd = ephyar::WRITE_CMD
            | ((u32::from(reg_addr) & ephyar::REG_MASK) << ephyar::REG_SHIFT)
            | (u32::from(val) & ephyar::DATA_MASK);
        io.write32(reg::EPHYAR, cmd);
        let ok = poll_reg(io, 10, 100, || io.read32(reg::EPHYAR) & ephyar::FLAG == 0);
        io.delay_us(10);
        ok
    }

    /// Read a PCIe EPHY register via `EPHYAR` (`0x80`).
    pub fn ephy_read(&self, io: &impl RegIo, reg_addr: u16) -> Option<u16> {
        let cmd = (u32::from(reg_addr) & ephyar::REG_MASK) << ephyar::REG_SHIFT;
        io.write32(reg::EPHYAR, cmd);
        poll_reg(io, 10, 100, || io.read32(reg::EPHYAR) & ephyar::FLAG != 0)
            .then(|| (io.read32(reg::EPHYAR) & ephyar::DATA_MASK) as u16)
    }

    /// Apply a table of `(offset, clear_mask, set_bits)` PCIe EPHY tweaks.
    pub fn ephy_init(&self, io: &impl RegIo, entries: &[(u16, u16, u16)]) -> bool {
        for &(off, mask, bits) in entries {
            let Some(cur) = self.ephy_read(io, off) else {
                return false;
            };
            if !self.ephy_write(io, off, (cur & !mask) | bits) {
                return false;
            }
        }
        true
    }

    /// Write a GPHY OCP register via `GPHY_OCP` (`0xB8`).
    ///
    /// OCP addresses must be even 16-bit offsets (`reg & 0xFFFF_0001 == 0`).
    pub fn phy_ocp_write(&self, io: &impl RegIo, ocp_reg: u32, val: u16) -> bool {
        if ocp_reg & 0xFFFF_0001 != 0 {
            return false;
        }
        io.write32(
            reg::GPHY_OCP,
            ocp::FLAG | (ocp_reg << ocp::REG_SHIFT) | u32::from(val),
        );
        poll_reg(io, 25, 10, || io.read32(reg::GPHY_OCP) & ocp::FLAG == 0)
    }

    /// Read a GPHY OCP register via `GPHY_OCP` (`0xB8`).
    pub fn phy_ocp_read(&self, io: &impl RegIo, ocp_reg: u32) -> Option<u16> {
        if ocp_reg & 0xFFFF_0001 != 0 {
            return None;
        }
        io.write32(reg::GPHY_OCP, ocp_reg << ocp::REG_SHIFT);
        poll_reg(io, 25, 10, || io.read32(reg::GPHY_OCP) & ocp::FLAG != 0)
            .then(|| (io.read32(reg::GPHY_OCP) & ocp::DATA_MASK) as u16)
    }

    /// Write a MAC OCP register via `OCPDR` (`0xB0`).
    pub fn mac_ocp_write(&self, io: &impl RegIo, ocp_reg: u32, val: u16) {
        if ocp_reg & 0xFFFF_0001 != 0 {
            return;
        }
        io.write32(
            reg::OCPDR,
            ocp::FLAG | (ocp_reg << ocp::REG_SHIFT) | u32::from(val),
        );
    }

    /// Read a MAC OCP register via `OCPDR` (`0xB0`).
    pub fn mac_ocp_read(&self, io: &impl RegIo, ocp_reg: u32) -> u16 {
        if ocp_reg & 0xFFFF_0001 != 0 {
            return 0;
        }
        io.write32(reg::OCPDR, ocp_reg << ocp::REG_SHIFT);
        (io.read32(reg::OCPDR) & ocp::DATA_MASK) as u16
    }

    /// Read-modify-write a MAC OCP register: `(val & !clear) | set`.
    pub fn mac_ocp_modify(&self, io: &impl RegIo, ocp_reg: u32, clear: u16, set: u16) {
        let data = self.mac_ocp_read(io, ocp_reg);
        self.mac_ocp_write(io, ocp_reg, (data & !clear) | set);
    }

    /// Legacy MDIO write via `PHYAR` (`0x60`) for pre-RTL8168g chips.
    fn mdio_write_phyar(&self, io: &impl RegIo, reg_idx: u16, val: u16) -> bool {
        let cmd = phyar::WRITE
            | ((u32::from(reg_idx) & phyar::REG_MASK) << phyar::REG_SHIFT)
            | (u32::from(val) & phyar::DATA_MASK);
        io.write32(reg::PHYAR, cmd);
        let ok = poll_reg(io, 25, 20, || io.read32(reg::PHYAR) & phyar::FLAG == 0);
        io.delay_us(20);
        ok
    }

    /// Legacy MDIO read via `PHYAR` (`0x60`) for pre-RTL8168g chips.
    fn mdio_read_phyar(&self, io: &impl RegIo, reg_idx: u16) -> Option<u16> {
        let cmd = (u32::from(reg_idx) & phyar::REG_MASK) << phyar::REG_SHIFT;
        io.write32(reg::PHYAR, cmd);
        let res = poll_reg(io, 25, 20, || io.read32(reg::PHYAR) & phyar::FLAG != 0)
            .then(|| (io.read32(reg::PHYAR) & phyar::DATA_MASK) as u16);
        io.delay_us(20);
        res
    }

    /// RTL8168g hardware quirk: gate PHY MCU interrupts around PHY power-down.
    fn rtl8168g_phy_suspend_quirk(&self, io: &impl RegIo, bmcr_val: u16) {
        if self.mac_version == MacVersion::Ver40 {
            if bmcr_val & mii::BMCR_RESET != 0 || bmcr_val & mii::BMCR_PDOWN == 0 {
                self.eri_modify(io, 0x1A8, 0xFC00_0000, 0);
            } else {
                self.eri_modify(io, 0x1A8, 0, 0xFC00_0000);
            }
        }
    }

    /// Write a PHY register using GPHY OCP (RTL8168g+) or `PHYAR` (older).
    pub fn phy_write(&mut self, io: &impl RegIo, reg_idx: u16, val: u16) {
        if self.mac_version.is_8168g_up() {
            if reg_idx == mii::PAGE_SELECT {
                self.ocp_base = if val != 0 {
                    u32::from(val) << 4
                } else {
                    OCP_STD_PHY_BASE
                };
                return;
            }
            let off = if self.ocp_base != OCP_STD_PHY_BASE {
                let Some(adj) = reg_idx.checked_sub(0x10) else {
                    return;
                };
                adj
            } else {
                if reg_idx == mii::BMCR {
                    self.rtl8168g_phy_suspend_quirk(io, val);
                }
                reg_idx
            };
            self.phy_failed |= !self.phy_ocp_write(io, self.ocp_base + u32::from(off) * 2, val);
        } else {
            self.phy_failed |= !self.mdio_write_phyar(io, reg_idx, val);
        }
    }

    /// Read a PHY register using GPHY OCP (RTL8168g+) or `PHYAR` (older).
    pub fn phy_read(&mut self, io: &impl RegIo, reg_idx: u16) -> Option<u16> {
        let result = self.read_phy_reg(io, reg_idx);
        self.phy_failed |= result.is_none();
        result
    }

    fn read_phy_reg(&self, io: &impl RegIo, reg_idx: u16) -> Option<u16> {
        if self.mac_version.is_8168g_up() {
            if reg_idx == mii::PAGE_SELECT {
                return Some(if self.ocp_base == OCP_STD_PHY_BASE {
                    0
                } else {
                    (self.ocp_base >> 4) as u16
                });
            }
            let off = if self.ocp_base != OCP_STD_PHY_BASE {
                reg_idx.checked_sub(0x10)?
            } else {
                reg_idx
            };
            self.phy_ocp_read(io, self.ocp_base + u32::from(off) * 2)
        } else {
            self.mdio_read_phyar(io, reg_idx)
        }
    }

    /// Read-modify-write a paged PHY register and restore page 0 afterwards.
    pub fn phy_modify_paged(
        &mut self,
        io: &impl RegIo,
        page: u16,
        reg_idx: u16,
        clear: u16,
        set: u16,
    ) {
        self.phy_write(io, mii::PAGE_SELECT, page);
        if let Some(cur) = self.phy_read(io, reg_idx) {
            self.phy_write(io, reg_idx, (cur & !clear) | set);
        }
        self.phy_write(io, mii::PAGE_SELECT, 0);
    }

    /// MAC MCU paged write used by `rtl_fw` when `PHY_MDIO_CHG(1)` is active.
    pub fn mac_mcu_write(&mut self, io: &impl RegIo, reg_idx: u16, val: u16) {
        if reg_idx == mii::PAGE_SELECT {
            self.ocp_base = u32::from(val) << 4;
            return;
        }
        self.mac_ocp_write(io, self.ocp_base + u32::from(reg_idx), val);
    }

    /// MAC MCU paged read used by `rtl_fw` when `PHY_MDIO_CHG(1)` is active.
    pub fn mac_mcu_read(&self, io: &impl RegIo, reg_idx: u16) -> u16 {
        self.mac_ocp_read(io, self.ocp_base + u32::from(reg_idx))
    }

    /// Apply a parsed Realtek firmware image to the PHY/MAC MCU and wait for
    /// any firmware-triggered PHY soft reset to clear.
    pub fn apply_firmware(
        &mut self,
        io: &impl RegIo,
        fw: &ParsedFirmware,
    ) -> Result<usize, FwError> {
        struct Bridge<'a, I: RegIo> {
            hw: &'a mut HwState,
            io: &'a I,
        }
        impl<I: RegIo> FwIo for Bridge<'_, I> {
            fn phy_read(&mut self, r: u16) -> u16 {
                self.hw.phy_read(self.io, r).unwrap_or(0)
            }
            fn phy_write(&mut self, r: u16, v: u16) {
                self.hw.phy_write(self.io, r, v);
            }
            fn mac_mcu_read(&mut self, r: u16) -> u16 {
                self.hw.mac_mcu_read(self.io, r)
            }
            fn mac_mcu_write(&mut self, r: u16, v: u16) {
                self.hw.mac_mcu_write(self.io, r, v);
            }
            fn delay_ms(&mut self, ms: u64) {
                self.io.delay_ms(ms);
            }
        }

        let res = {
            let mut bridge = Bridge { hw: self, io };
            fw.apply(&mut bridge)
        };
        // Always restore standard PHY OCP base even if firmware didn't reset page 0.
        self.ocp_base = OCP_STD_PHY_BASE;
        let actions = res?;
        self.wait_phy_ready(io)?;
        Ok(actions)
    }

    fn wait_phy_ready(&mut self, io: &impl RegIo) -> Result<u16, FwError> {
        for attempt in 0..=12 {
            let bmcr = self.phy_read(io, mii::BMCR).ok_or(FwError::PhyTimeout)?;
            if self.phy_failed {
                return Err(FwError::PhyTimeout);
            }
            if bmcr & mii::BMCR_RESET == 0 {
                return Ok(bmcr);
            }
            if attempt < 12 {
                io.delay_ms(50);
            }
        }
        Err(FwError::PhyTimeout)
    }

    fn phy_param(&mut self, io: &impl RegIo, index: u16, clear: u16, set: u16) {
        self.phy_write(io, mii::PAGE_SELECT, 0x0a43);
        self.phy_write(io, 0x13, index);
        if let Some(old) = self.phy_read(io, 0x14) {
            self.phy_write(io, 0x14, (old & !clear) | set);
        }
        self.phy_write(io, mii::PAGE_SELECT, 0);
    }

    // RTL8168g-1 calibration depends on two analog strap bits. A failed
    // read cannot select a calibration value for the corresponding field.
    fn tune_8168g_1(&mut self, io: &impl RegIo) {
        if let Some(v) = self.phy_ocp_read(io, 0xa460) {
            let bias = if v & 0x100 == 0 { 0x8000 } else { 0 };
            self.phy_modify_paged(io, 0xbcc, 0x12, 0x8000, bias);
        } else {
            self.phy_failed = true;
        }
        if let Some(v) = self.phy_ocp_read(io, 0xa466) {
            self.phy_modify_paged(io, 0xc41, 0x15, 2, (v >> 7) & 2);
        } else {
            self.phy_failed = true;
        }

        // Auto speed down and 10 Mb/s low-power tuning.
        self.phy_modify_paged(io, 0xa44, 0x11, 0, 0x0c);
        self.phy_modify_paged(io, 0xbcc, 0x14, 0x100, 0);
        self.phy_modify_paged(io, 0xa44, 0x11, 0, 0xc0);
        self.phy_param(io, 0x8084, 0x6000, 0);
        self.phy_modify_paged(io, 0xa43, 0x10, 0, 0x1003);

        // EEE fallback and microcontroller low-pass filter.
        self.phy_modify_paged(io, 0xa4b, 0x11, 0, 4);
        self.phy_param(io, 0x8012, 0, 0x8000);
        self.phy_modify_paged(io, 0xc42, 0x11, 0x2000, 0x4000);

        // The switching regulator latches each edge, including repeated values.
        self.phy_write(io, mii::PAGE_SELECT, 0xbcd);
        self.phy_write(io, 0x14, 0x5065);
        self.phy_write(io, 0x14, 0xd065);
        self.phy_write(io, mii::PAGE_SELECT, 0xbc8);
        self.phy_write(io, 0x11, 0x5655);
        self.phy_write(io, mii::PAGE_SELECT, 0xbcd);
        for value in [0x1065, 0x9065, 0x1065] {
            self.phy_write(io, 0x14, value);
        }
        self.phy_write(io, mii::PAGE_SELECT, 0);
        self.phy_modify_paged(io, 0xa43, 0x10, 4, 0);
    }

    /// Initialize PHY microcode, RTL8168g tuning, and Gigabit auto-negotiation.
    pub fn init_phy(
        &mut self,
        io: &impl RegIo,
        fw: Option<&ParsedFirmware>,
    ) -> Result<(), FwError> {
        self.phy_failed = false;
        // Ensure page selector starts at standard MII page 0 (some BIOSes leave it dirty).
        self.phy_write(io, mii::PAGE_SELECT, 0);

        // Wake the PHY before applying firmware or paged config (Linux rtl8169_init_phy:
        // phy_resume clears BMCR_PDOWN before r8169_hw_phy_config / rtl_apply_firmware,
        // which also runs the RTL8168g ERI 0x1A8 suspend quirk).
        let bmcr = self.wait_phy_ready(io)?;
        if bmcr & mii::BMCR_PDOWN != 0 {
            self.phy_write(io, mii::BMCR, bmcr & !mii::BMCR_PDOWN);
            io.delay_ms(1);
        }

        if let Some(fw) = fw {
            self.apply_firmware(io, fw)?;
        }

        if self.mac_version == MacVersion::Ver40 {
            self.tune_8168g_1(io);
        }
        if matches!(
            self.mac_version,
            MacVersion::Ver40 | MacVersion::Ver42 | MacVersion::Ver43 | MacVersion::Ver44
        ) {
            self.phy_modify_paged(io, 0xa43, 0x11, 0, 1 << 4);
        }

        // Advertise 10/100 (and 1000-Full on GMII parts) and kick auto-negotiation.
        self.phy_write(io, mii::ADVERTISE, mii::ADVERTISE_ALL);
        if self.supports_gmii {
            self.phy_write(io, mii::CTRL1000, mii::ADVERTISE_1000FULL);
        }
        let bmcr = self.wait_phy_ready(io)?;
        let new_bmcr = (bmcr & !mii::BMCR_PDOWN) | mii::BMCR_ANENABLE | mii::BMCR_ANRESTART;
        self.phy_write(io, mii::BMCR, new_bmcr);
        self.wait_phy_ready(io)?;
        Ok(())
    }

    /// Wait for TX and RX internal FIFOs to drain (RTL8168g+).
    fn wait_txrx_fifo_empty(&self, io: &impl RegIo) {
        if self.mac_version.is_8168g_up() {
            let _ = poll_reg(io, 100, 42, || io.read32(reg::TCR) & tcr::EMPTY != 0);
            let _ = poll_reg(io, 100, 42, || {
                (io.read8(reg::MCU) & mcu::RXTX_EMPTY) == mcu::RXTX_EMPTY
            });
        }
    }

    fn enable_rxdvgate(&self, io: &impl RegIo) {
        let v = io.read32(reg::MISC);
        io.write32(reg::MISC, v | misc::RXDV_GATED_EN);
        io.delay_ms(2);
        self.wait_txrx_fifo_empty(io);
    }

    fn disable_rxdvgate(&self, io: &impl RegIo) {
        let v = io.read32(reg::MISC);
        io.write32(reg::MISC, v & !misc::RXDV_GATED_EN);
    }

    fn wait_ll_share_fifo_ready(&self, io: &impl RegIo) {
        let _ = poll_reg(io, 100, 42, || io.read8(reg::MCU) & mcu::LINK_LIST_RDY != 0);
    }

    /// Early probe-time chip handoff (Linux `rtl_hw_initialize` / `rtl_hw_init_8168g`).
    ///
    /// Clears UEFI/BIOS OOB ownership (`NOW_IS_OOB`) and initializes the shared
    /// link-list FIFO on RTL8168g+ silicon.
    pub fn hw_init(&self, io: &impl RegIo) {
        if !self.mac_version.is_8168g_up() {
            return;
        }
        self.enable_rxdvgate(io);
        let cmd = io.read8(reg::CR);
        io.write8(reg::CR, cmd & !(cr::TX_ENB | cr::RX_ENB));
        io.delay_ms(1);
        let m = io.read8(reg::MCU);
        io.write8(reg::MCU, m & !mcu::NOW_IS_OOB);

        self.mac_ocp_modify(io, 0xE8DE, 1 << 14, 0);
        self.wait_ll_share_fifo_ready(io);

        self.mac_ocp_modify(io, 0xE8DE, 0, 1 << 15);
        self.wait_ll_share_fifo_ready(io);
    }

    /// Issue a MAC software reset (`CmdReset`) and poll until clear (<= 10 ms).
    pub fn hw_reset(&self, io: &impl RegIo) -> bool {
        io.write8(reg::CR, cr::RESET);
        poll_reg(io, 100, 100, || io.read8(reg::CR) & cr::RESET == 0)
    }

    /// Read permanent MAC address from ERI `0xE0`/`0xE4` (RTL8168f/g+) or `MAC0..5`.
    pub fn read_mac(&self, io: &impl RegIo) -> Option<[u8; 6]> {
        if self.mac_version.is_8168evl_up()
            && self.mac_version != MacVersion::Ver34
            && let (Some(lo), Some(hi)) = (self.eri_read(io, 0xE0), self.eri_read(io, 0xE4))
        {
            let lo_b = lo.to_le_bytes();
            let hi_b = (hi as u16).to_le_bytes();
            let mac = [lo_b[0], lo_b[1], lo_b[2], lo_b[3], hi_b[0], hi_b[1]];
            if is_valid_mac(mac) {
                return Some(mac);
            }
        }
        let mac: [u8; 6] = core::array::from_fn(|i| io.read8(reg::MAC0 + i));
        is_valid_mac(mac).then_some(mac)
    }

    /// Program the station MAC address into `MAC0..5` under `Cfg9346` unlock.
    pub fn write_mac(&self, io: &impl RegIo, mac: [u8; 6]) {
        self.unlock_config(io);
        let hi = u32::from(u16::from_le_bytes([mac[4], mac[5]]));
        let lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        io.write32(reg::MAC4, hi);
        self.pci_commit(io);
        io.write32(reg::MAC0, lo);
        self.pci_commit(io);
        self.lock_config(io);
    }

    /// Program `RCR` base flags appropriate for the detected silicon revision.
    fn init_rxcfg(&self, io: &impl RegIo) {
        let val = match self.mac_version {
            MacVersion::Ver02
            | MacVersion::Ver03
            | MacVersion::Ver04
            | MacVersion::Ver05
            | MacVersion::Ver06
            | MacVersion::Ver10
            | MacVersion::Ver14
            | MacVersion::Ver17 => rcr::FIFO_THRESH_NONE | rcr::DMA_BURST_UNLIMITED,
            MacVersion::Ver18
            | MacVersion::Ver19
            | MacVersion::Ver20
            | MacVersion::Ver21
            | MacVersion::Ver22
            | MacVersion::Ver23
            | MacVersion::Ver24
            | MacVersion::Ver34
            | MacVersion::Ver35
            | MacVersion::Ver36
            | MacVersion::Ver38 => rcr::RX128_INT_EN | rcr::RX_MULTI_EN | rcr::DMA_BURST_UNLIMITED,
            v if v.is_8168g_up() => {
                rcr::RX128_INT_EN | rcr::RX_MULTI_EN | rcr::DMA_BURST_UNLIMITED | rcr::RX_EARLY_OFF
            }
            _ => rcr::RX128_INT_EN | rcr::DMA_BURST_UNLIMITED,
        };
        io.write32(reg::RCR, val);
    }

    /// RTL8168g/gu/h+ specific MAC/ERI/EPHY startup sequence
    /// (Linux `rtl_hw_start_8168g` / `rtl_hw_start_8168g_1`).
    fn hw_start_8168g(&self, io: &impl RegIo) -> bool {
        // Static/dynamic RX and TX FIFO sizes (Linux rtl_set_fifo_size).
        self.eri_write(io, 0xC8, eriar::MASK_1111, (0x08 << 16) | 0x02);
        self.eri_write(io, 0xE8, eriar::MASK_1111, (0x10 << 16) | 0x06);
        // Pause flow control thresholds.
        self.eri_write(io, 0xCC, eriar::MASK_0001, 0x38);
        self.eri_write(io, 0xD0, eriar::MASK_0001, 0x48);
        // Reset internal packet filter.
        self.eri_modify(io, 0xDC, 0, 1);
        self.eri_modify(io, 0xDC, 1, 0);
        self.eri_write(io, 0x2F8, eriar::MASK_0011, 0x1D8F);
        // Un-gate RXDV so received frames reach the RX DMA engine.
        self.disable_rxdvgate(io);
        self.eri_write(io, 0xC0, eriar::MASK_0011, 0x0000);
        self.eri_write(io, 0xB8, eriar::MASK_0011, 0x0000);
        self.eri_modify(io, 0x2FC, 0x01, 0x06);
        self.eri_modify(io, 0x1B0, 0, 1 << 12);
        // Disable PCIe L2/L3 state workaround.
        let cfg3 = io.read8(reg::CONFIG3);
        io.write8(reg::CONFIG3, cfg3 & !config::CFG3_RDY_TO_L23);

        if self.mac_version == MacVersion::Ver40 {
            const E_INFO_8168G_1: &[(u16, u16, u16)] = &[
                (0x00, 0x0008, 0x0000),
                (0x0C, 0x3FF0, 0x0820),
                (0x1E, 0x0000, 0x0001),
                (0x19, 0x8000, 0x0000),
            ];
            self.ephy_init(io, E_INFO_8168G_1)
        } else if matches!(self.mac_version, MacVersion::Ver42 | MacVersion::Ver43) {
            self.ephy_init(
                io,
                &[
                    (0x00, 0x0008, 0),
                    (0x0c, 0x3ff0, 0x0820),
                    (0x19, 0xffff, 0x7c00),
                    (0x1e, 0xffff, 0x20eb),
                    (0x0d, 0xffff, 0x1666),
                    (0x00, 0xffff, 0x10a3),
                    (0x06, 0xffff, 0xf050),
                    (0x04, 0, 0x0010),
                    (0x1d, 0x4000, 0),
                ],
            )
        } else {
            true
        }
    }

    /// Configure the MAC and PCIe PHY while bus mastering remains disabled.
    pub fn prepare_mac(&self, io: &impl RegIo, rx_dma: u64, tx_dma: u64) -> bool {
        self.unlock_config(io);
        io.write16(reg::CPLUS_CMD, self.cp_cmd);

        if self.mac_version.is_8169() {
            io.write8(reg::MTPS, mtps::NO_EARLY_TX);
        } else if self.mac_version.is_8168evl_up() {
            io.write8(reg::MTPS, mtps::EARLY_SIZE);
        } else {
            io.write8(reg::MTPS, mtps::TX_PACKET_MAX);
        }

        if (self.mac_version as u32) >= (MacVersion::Ver32 as u32) {
            // Disable PCIe ClkReq and ASPM before EPHY / PHY configuration
            // (Linux rtl_hw_start / rtl_hw_start_8168g_1).
            let cfg2 = io.read8(reg::CONFIG2);
            io.write8(reg::CONFIG2, cfg2 & !config::CFG2_CLK_REQ_EN);
            let cfg5 = io.read8(reg::CONFIG5);
            io.write8(reg::CONFIG5, cfg5 & !config::CFG5_ASPM_EN);
        }

        if self.mac_version.is_8168g_up() {
            if !self.hw_start_8168g(io) {
                self.lock_config(io);
                return false;
            }
        } else if self.mac_version == MacVersion::Ver17 {
            let cfg3 = io.read8(reg::CONFIG3);
            io.write8(reg::CONFIG3, cfg3 & !config::CFG3_BEACON_EN);
        }

        // Disable hardware interrupt mitigation for low-latency NAPI delivery.
        io.write16(reg::INTR_MITIGATE, 0x0000);

        // Cap hardware RX frame size to our coherent bounce buffer capacity.
        io.write16(reg::RMS, BUF_SIZE as u16);

        // Program HIGH before LOW (matches Linux iop3xx/ARM ordering requirement).
        io.write32(reg::TNPDS_HIGH, (tx_dma >> 32) as u32);
        io.write32(reg::TNPDS_LOW, tx_dma as u32);
        io.write32(reg::THPDS_HIGH, 0);
        io.write32(reg::THPDS_LOW, 0);
        io.write32(reg::RDSAR_HIGH, (rx_dma >> 32) as u32);
        io.write32(reg::RDSAR_LOW, rx_dma as u32);

        self.lock_config(io);
        self.pci_commit(io);
        true
    }

    /// Start RX/TX after PCI bus mastering is enabled. Leave interrupts masked.
    pub fn hw_start(&self, io: &impl RegIo) {
        io.write8(reg::CR, cr::TX_ENB | cr::RX_ENB);
        self.init_rxcfg(io);

        let mut tcr_val = tcr::DMA_BURST_UNLIMITED | tcr::IFG_STD;
        if self.mac_version.is_8168evl_up() {
            tcr_val |= tcr::AUTO_FIFO;
        }
        io.write32(reg::TCR, tcr_val);

        self.apply_rx_mode(io, self.mc_filter);
    }

    /// Program multicast filter `MAR0..7` and `RCR` packet-acceptance bits.
    pub fn apply_rx_mode(&self, io: &impl RegIo, mc_filter: [u32; 2]) {
        let (mar0, mar4) = if self.mac_version.swaps_mar() {
            (mc_filter[1].swap_bytes(), mc_filter[0].swap_bytes())
        } else {
            (mc_filter[0], mc_filter[1])
        };
        io.write32(reg::MAR4, mar4);
        io.write32(reg::MAR0, mar0);

        let mut rx_mode = rcr::ACCEPT_BROADCAST | rcr::ACCEPT_MY_PHYS;
        if mc_filter != [0, 0] {
            rx_mode |= rcr::ACCEPT_MULTICAST;
        }
        if self.promisc {
            rx_mode |= rcr::ACCEPT_ALL_PHYS;
        }
        let cur = io.read32(reg::RCR);
        io.write32(reg::RCR, (cur & !rcr::ACCEPT_OK_MASK) | rx_mode);
    }

    /// Mask interrupts, stop RX/TX engines, wait for FIFOs to drain, and reset.
    pub fn hw_quiesce(&self, io: &impl RegIo) {
        self.irq_mask_and_ack(io);
        // Close RX filter so no new frames enter the FIFO.
        let rcr_val = io.read32(reg::RCR);
        io.write32(reg::RCR, rcr_val & !rcr::ACCEPT_MASK);

        if self.mac_version.is_8168g_up() {
            self.enable_rxdvgate(io);
            io.delay_ms(2);
        } else {
            let cmd = io.read8(reg::CR);
            io.write8(reg::CR, cmd | cr::STOP_REQ);
            io.delay_us(100);
        }

        io.write8(reg::CR, 0);
        let _ = self.hw_reset(io);
    }
}

/// Default `IMR` interrupt enable mask for `mac_version`.
pub const fn default_irq_mask(mac_version: MacVersion) -> u16 {
    let base = intr::RX_OK
        | intr::RX_ERR
        | intr::TX_OK
        | intr::TX_ERR
        | intr::LINK_CHG
        | intr::RX_OVERFLOW;
    if mac_version.is_8169() {
        base | intr::SYS_ERR | intr::RX_FIFO_OVER
    } else {
        base
    }
}

/// Validate that `mac` is a non-zero, non-broadcast unicast Ethernet address.
#[inline]
pub const fn is_valid_mac(mac: [u8; 6]) -> bool {
    let all_zero = (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
    let is_multicast = (mac[0] & 0x01) != 0;
    !all_zero && !is_multicast
}

/// Decode current link state, speed (Mbps), and duplex from `PHYstatus` (`0x6C`).
pub fn read_link_info(io: &impl RegIo) -> LinkInfo {
    let st = io.read8(reg::PHYSTATUS);
    let up = st & phystat::LINK_STATUS != 0;
    if !up {
        return LinkInfo {
            up: false,
            speed: None,
            full_duplex: false,
        };
    }
    let speed = if st & phystat::SPEED_1000F != 0 {
        Some(1000)
    } else if st & phystat::SPEED_100 != 0 {
        Some(100)
    } else if st & phystat::SPEED_10 != 0 {
        Some(10)
    } else {
        None
    };
    let full_duplex = (st & phystat::SPEED_1000F != 0) || (st & phystat::FULL_DUP != 0);
    LinkInfo {
        up: true,
        speed,
        full_duplex,
    }
}

fn poll_reg(
    io: &impl RegIo,
    step_us: u64,
    max_iters: usize,
    mut done: impl FnMut() -> bool,
) -> bool {
    for _ in 0..max_iters {
        if done() {
            return true;
        }
        io.delay_us(step_us);
    }
    done()
}
