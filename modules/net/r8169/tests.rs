//! Comprehensive host unit tests exercising Realtek RTL8168g / RTL8169
//! MMIO registers, GPHY OCP, MAC OCP, legacy PHYAR MDIO, ERI/EPHY indirect
//! access, `rtl_fw` microcode application, and coherent RX/TX descriptor rings
//! against an in-memory mock NIC model.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::mem::offset_of;

use crate::desc::test_mem::{host_rx_ring, host_tx_ring};
use crate::desc::{
    BUF_SIZE, DescBuf, DescRing, ETH_FCS_LEN, ETH_MIN_FRAME, RxDesc, RxOutcome, TxDesc, desc_bit,
    rx_bit,
};
use crate::fw::{FwOpcode, ParsedFirmware, RTL_VER_SIZE, encode_action};
use crate::phy::{HwState, is_valid_mac, read_link_info};
use crate::regs::{
    MacVersion, OCP_STD_PHY_BASE, RegIo, cfg9346, cplus, cr, ephyar, eriar, intr, mcu, mii, misc,
    mtps, ocp, phyar, phystat, rcr, reg, tcr,
};
use hk_mod::err::ENOBUFS;

struct MockState {
    regs: [u8; 256],
    eri: BTreeMap<u32, u32>,
    ephy: BTreeMap<u16, u16>,
    gphy_ocp: BTreeMap<u32, u16>,
    mac_ocp: BTreeMap<u32, u16>,
    phyar_regs: BTreeMap<u16, u16>,
    reset_polls_left: usize,
    gphy_busy_polls: usize,
    gphy_timeout: bool,
    ephy_timeout: bool,
    phy_writes: Vec<(u32, u16)>,
    phyar_busy_polls: usize,
    bmcr_reset_polls_left: usize,
    delays_us: Vec<u64>,
    delays_ms: Vec<u64>,
    mac_write_attempts_locked: usize,
}

impl MockState {
    fn new_rtl8168g() -> Self {
        let mut s = Self {
            regs: [0u8; 256],
            eri: BTreeMap::new(),
            ephy: BTreeMap::new(),
            gphy_ocp: BTreeMap::new(),
            mac_ocp: BTreeMap::new(),
            phyar_regs: BTreeMap::new(),
            reset_polls_left: 2,
            gphy_busy_polls: 1,
            gphy_timeout: false,
            ephy_timeout: false,
            phy_writes: Vec::new(),
            phyar_busy_polls: 1,
            bmcr_reset_polls_left: 0,
            delays_us: Vec::new(),
            delays_ms: Vec::new(),
            mac_write_attempts_locked: 0,
        };
        // XID 0x4c0 (RTL8168g) + TXCFG_EMPTY set so quiesce FIFO poll succeeds.
        s.write_raw32(reg::TCR, (0x4C0u32 << 20) | tcr::EMPTY);
        // Simulate BIOS/UEFI leaving OOB active and FIFOs empty + link list ready.
        s.regs[reg::MCU] = mcu::NOW_IS_OOB | mcu::RXTX_EMPTY | mcu::LINK_LIST_RDY;
        s.mac_ocp.insert(0xE8DE, 1 << 14);
        // Seed permanent MAC in ERI 0xE0 / 0xE4 (00:1b:21:ab:cd:ef).
        s.eri
            .insert(0xE0, u32::from_le_bytes([0x00, 0x1B, 0x21, 0xAB]));
        s.eri
            .insert(0xE4, u32::from(u16::from_le_bytes([0xCD, 0xEF])));
        // Seed initial PHY BMCR (powered down until init_phy wakes it).
        s.gphy_ocp.insert(OCP_STD_PHY_BASE, mii::BMCR_PDOWN);
        s
    }

    fn read_raw32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.regs[off],
            self.regs[off + 1],
            self.regs[off + 2],
            self.regs[off + 3],
        ])
    }

    fn write_raw32(&mut self, off: usize, val: u32) {
        self.regs[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn read_raw16(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.regs[off], self.regs[off + 1]])
    }

    fn write_raw16(&mut self, off: usize, val: u16) {
        self.regs[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn config_unlocked(&self) -> bool {
        self.regs[reg::CFG9346] == cfg9346::UNLOCK
    }
}

struct MockNic {
    st: RefCell<MockState>,
}

impl MockNic {
    fn new_rtl8168g() -> Self {
        Self {
            st: RefCell::new(MockState::new_rtl8168g()),
        }
    }
}

impl RegIo for MockNic {
    fn read8(&self, off: usize) -> u8 {
        let mut st = self.st.borrow_mut();
        if off == reg::CR && st.regs[reg::CR] & cr::RESET != 0 {
            if st.reset_polls_left == 0 {
                st.regs[reg::CR] &= !cr::RESET;
            } else {
                st.reset_polls_left -= 1;
            }
        }
        st.regs[off]
    }

    fn write8(&self, off: usize, val: u8) {
        let mut st = self.st.borrow_mut();
        if (reg::CONFIG0..=reg::CONFIG5).contains(&off) && !st.config_unlocked() {
            return;
        }
        if off == reg::CR && val & cr::RESET != 0 {
            st.reset_polls_left = 2;
        }
        st.regs[off] = val;
    }

    fn read16(&self, off: usize) -> u16 {
        self.st.borrow().read_raw16(off)
    }

    fn write16(&self, off: usize, val: u16) {
        let mut st = self.st.borrow_mut();
        if off == reg::ISR {
            // Write-1-to-clear semantics on IntrStatus.
            let cur = st.read_raw16(reg::ISR);
            st.write_raw16(reg::ISR, cur & !val);
            return;
        }
        st.write_raw16(off, val);
    }

    fn read32(&self, off: usize) -> u32 {
        let mut st = self.st.borrow_mut();
        if off == reg::GPHY_OCP {
            if st.gphy_timeout {
                return st.read_raw32(off);
            }
            if st.gphy_busy_polls > 0 {
                st.gphy_busy_polls -= 1;
                return st.read_raw32(off);
            }
            let cur = st.read_raw32(off);
            // Toggle busy flag to indicate completion: write clears FLAG, read sets FLAG.
            let ocp_reg = (cur >> ocp::REG_SHIFT) & 0xFFFE;
            if cur & ocp::FLAG != 0 {
                // Pending write finished -> clear FLAG.
                st.write_raw32(off, cur & !ocp::FLAG);
            } else {
                // Pending read finished -> return data with FLAG set.
                let mut val = *st.gphy_ocp.get(&ocp_reg).unwrap_or(&0);
                if ocp_reg == OCP_STD_PHY_BASE && val & mii::BMCR_RESET != 0 {
                    if st.bmcr_reset_polls_left == 0 {
                        val &= !mii::BMCR_RESET;
                        st.gphy_ocp.insert(ocp_reg, val);
                    } else {
                        st.bmcr_reset_polls_left -= 1;
                    }
                }
                st.write_raw32(
                    off,
                    ocp::FLAG | (ocp_reg << ocp::REG_SHIFT) | u32::from(val),
                );
            }
            return st.read_raw32(off);
        }
        if off == reg::PHYAR {
            if st.phyar_busy_polls > 0 {
                st.phyar_busy_polls -= 1;
                return st.read_raw32(off);
            }
            let cur = st.read_raw32(off);
            let r = ((cur >> phyar::REG_SHIFT) & phyar::REG_MASK) as u16;
            if cur & phyar::FLAG != 0 {
                st.write_raw32(off, cur & !phyar::FLAG);
            } else {
                let val = *st.phyar_regs.get(&r).unwrap_or(&0);
                st.write_raw32(
                    off,
                    phyar::FLAG | (u32::from(r) << phyar::REG_SHIFT) | u32::from(val),
                );
            }
            return st.read_raw32(off);
        }
        st.read_raw32(off)
    }

    fn write32(&self, off: usize, val: u32) {
        let mut st = self.st.borrow_mut();
        match off {
            reg::MAC0 | reg::MAC4 => {
                if !st.config_unlocked() {
                    st.mac_write_attempts_locked += 1;
                    return;
                }
                st.write_raw32(off, val);
            }
            reg::TCR => {
                // Preserve read-only TXCFG_EMPTY bit so quiesce polling works.
                let empty = st.read_raw32(reg::TCR) & tcr::EMPTY;
                st.write_raw32(reg::TCR, val | empty);
            }
            reg::ERIAR => {
                let addr = val & 0x0FFF;
                let mask_nib = (val >> eriar::MASK_SHIFT) & 0xF;
                if val & eriar::WRITE_CMD != 0 {
                    let new_data = st.read_raw32(reg::ERIDR);
                    let mut cur = *st.eri.get(&addr).unwrap_or(&0);
                    for byte in 0..4u32 {
                        if mask_nib & (1 << byte) != 0 {
                            let shift = byte * 8;
                            cur = (cur & !(0xFF << shift)) | (new_data & (0xFF << shift));
                        }
                    }
                    st.eri.insert(addr, cur);
                    st.write_raw32(reg::ERIAR, val & !eriar::FLAG);
                } else {
                    let cur = *st.eri.get(&addr).unwrap_or(&0);
                    st.write_raw32(reg::ERIDR, cur);
                    st.write_raw32(reg::ERIAR, val | eriar::FLAG);
                }
            }
            reg::EPHYAR if st.ephy_timeout => st.write_raw32(off, val),
            reg::EPHYAR => {
                let r = ((val >> ephyar::REG_SHIFT) & ephyar::REG_MASK) as u16;
                if val & ephyar::WRITE_CMD != 0 {
                    st.ephy.insert(r, (val & ephyar::DATA_MASK) as u16);
                    st.write_raw32(reg::EPHYAR, val & !ephyar::FLAG);
                } else {
                    let cur = *st.ephy.get(&r).unwrap_or(&0);
                    st.write_raw32(
                        reg::EPHYAR,
                        ephyar::FLAG | (u32::from(r) << ephyar::REG_SHIFT) | u32::from(cur),
                    );
                }
            }
            reg::GPHY_OCP => {
                let ocp_reg = (val >> ocp::REG_SHIFT) & 0xFFFE;
                if val & ocp::FLAG != 0 {
                    let data = (val & ocp::DATA_MASK) as u16;
                    st.phy_writes.push((ocp_reg, data));
                    st.gphy_ocp.insert(ocp_reg, data);
                    if ocp_reg == OCP_STD_PHY_BASE && data & mii::BMCR_RESET != 0 {
                        st.bmcr_reset_polls_left = 2;
                    }
                }
                st.gphy_busy_polls = 1;
                st.write_raw32(reg::GPHY_OCP, val);
            }
            reg::OCPDR => {
                let ocp_reg = (val >> ocp::REG_SHIFT) & 0xFFFE;
                if val & ocp::FLAG != 0 {
                    st.mac_ocp.insert(ocp_reg, (val & ocp::DATA_MASK) as u16);
                    st.write_raw32(reg::OCPDR, val & !ocp::FLAG);
                } else {
                    let cur = *st.mac_ocp.get(&ocp_reg).unwrap_or(&0);
                    st.write_raw32(reg::OCPDR, u32::from(cur));
                }
            }
            reg::PHYAR => {
                let r = ((val >> phyar::REG_SHIFT) & phyar::REG_MASK) as u16;
                if val & phyar::WRITE != 0 {
                    st.phyar_regs.insert(r, (val & phyar::DATA_MASK) as u16);
                }
                st.phyar_busy_polls = 1;
                st.write_raw32(reg::PHYAR, val);
            }
            _ => st.write_raw32(off, val),
        }
    }

    fn delay_us(&self, us: u64) {
        self.st.borrow_mut().delays_us.push(us);
    }

    fn delay_ms(&self, ms: u64) {
        self.st.borrow_mut().delays_ms.push(ms);
    }
}

fn build_headered_fw(version: &str, actions: &[u32]) -> Vec<u8> {
    let start: u32 = 64;
    let mut buf = alloc::vec![0u8; start as usize + actions.len() * 4];
    let vb = version.as_bytes();
    let vn = vb.len().min(RTL_VER_SIZE);
    buf[4..4 + vn].copy_from_slice(&vb[..vn]);
    buf[36..40].copy_from_slice(&start.to_le_bytes());
    buf[40..44].copy_from_slice(&(actions.len() as u32).to_le_bytes());
    for (i, &a) in actions.iter().enumerate() {
        let off = start as usize + i * 4;
        buf[off..off + 4].copy_from_slice(&a.to_le_bytes());
    }
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[44] = 0u8.wrapping_sub(sum);
    buf
}

#[test]
fn rtl8168g_gphy_ocp_and_paged_mdio() {
    let nic = MockNic::new_rtl8168g();
    let mut hw = HwState::new(MacVersion::Ver40, true, 0);

    // Odd OCP addresses are rejected without touching MMIO.
    assert!(!hw.phy_ocp_write(&nic, 0xA401, 0x1234));
    assert_eq!(hw.phy_ocp_read(&nic, 0xA401), None);

    // Standard page 0: reg 0x04 -> OCP 0xA408.
    hw.phy_write(&nic, mii::ADVERTISE, 0x0DE1);
    assert_eq!(nic.st.borrow().gphy_ocp.get(&0xA408), Some(&0x0DE1));
    assert_eq!(hw.phy_read(&nic, mii::ADVERTISE), Some(0x0DE1));
    assert_eq!(hw.phy_read(&nic, mii::PAGE_SELECT), Some(0));

    // Paged access: page 0x0A43, reg 0x10 -> OCP 0xA430 + (0x10 - 0x10)*2 = 0xA430.
    hw.phy_write(&nic, mii::PAGE_SELECT, 0x0A43);
    assert_eq!(hw.phy_read(&nic, mii::PAGE_SELECT), Some(0x0A43));
    hw.phy_write(&nic, 0x12, 0xCAFE);
    assert_eq!(nic.st.borrow().gphy_ocp.get(&0xA434), Some(&0xCAFE));
    assert_eq!(hw.phy_read(&nic, 0x12), Some(0xCAFE));

    // Return to page 0.
    hw.phy_write(&nic, mii::PAGE_SELECT, 0);
    assert_eq!(hw.ocp_base, OCP_STD_PHY_BASE);

    // RTL8168g suspend quirk on MII_BMCR:
    // Clearing BMCR_PDOWN sets bits 31..26 of ERI 0x1A8; setting BMCR_PDOWN clears them.
    hw.phy_write(&nic, mii::BMCR, mii::BMCR_ANENABLE);
    assert_eq!(nic.st.borrow().eri.get(&0x1A8), Some(&0xFC00_0000));
    hw.phy_write(&nic, mii::BMCR, mii::BMCR_PDOWN);
    assert_eq!(nic.st.borrow().eri.get(&0x1A8), Some(&0x0000_0000));

    // Timeout handling returns None cleanly.
    nic.st.borrow_mut().gphy_timeout = true;
    assert_eq!(hw.phy_read(&nic, mii::BMSR), None);
}

#[test]
fn legacy_phyar_mdio_read_write() {
    let nic = MockNic::new_rtl8168g();
    let mut hw = HwState::new(MacVersion::Ver02, true, 0);

    hw.phy_write(&nic, mii::ADVERTISE, 0x01E1);
    assert_eq!(
        nic.st.borrow().phyar_regs.get(&mii::ADVERTISE),
        Some(&0x01E1)
    );
    assert_eq!(hw.phy_read(&nic, mii::ADVERTISE), Some(0x01E1));
    // Verify the 20 us post-command settle delay required by PHYAR hardware.
    assert!(nic.st.borrow().delays_us.contains(&20));
}

#[test]
fn eri_byte_masks_and_ephy_init() {
    let nic = MockNic::new_rtl8168g();
    let hw = HwState::new(MacVersion::Ver40, true, 0);

    assert!(hw.eri_write(&nic, 0x100, eriar::MASK_1111, 0x1122_3344));
    assert_eq!(hw.eri_read(&nic, 0x100), Some(0x1122_3344));

    // Low-byte-only write preserves upper 3 bytes.
    assert!(hw.eri_write(&nic, 0x100, eriar::MASK_0001, 0x0000_00AA));
    assert_eq!(hw.eri_read(&nic, 0x100), Some(0x1122_33AA));

    // Low-halfword write preserves upper 2 bytes.
    assert!(hw.eri_write(&nic, 0x100, eriar::MASK_0011, 0x0000_BEEF));
    assert_eq!(hw.eri_read(&nic, 0x100), Some(0x1122_BEEF));

    // EPHY table read-modify-write.
    nic.st.borrow_mut().ephy.insert(0x0C, 0xFFFF);
    hw.ephy_init(&nic, &[(0x0C, 0x3FF0, 0x0820)]);
    assert_eq!(hw.ephy_read(&nic, 0x0C), Some(!0x3FF0u16 | 0x0820));
}

#[test]
fn rtl8168g_full_init_start_quiesce_lifecycle() {
    let nic = MockNic::new_rtl8168g();
    let mut hw = HwState::new(MacVersion::Ver40, true, 0);

    // 1. Early OOB handoff (`hw_init`): clears NOW_IS_OOB, toggles MAC OCP 0xE8DE.
    hw.hw_init(&nic);
    assert_eq!(nic.read8(reg::MCU) & mcu::NOW_IS_OOB, 0);
    assert_eq!(hw.mac_ocp_read(&nic, 0xE8DE) & (1 << 14), 0);
    assert_ne!(hw.mac_ocp_read(&nic, 0xE8DE) & (1 << 15), 0);
    assert_ne!(nic.read32(reg::MISC) & misc::RXDV_GATED_EN, 0);

    // 2. MAC reset clears CmdReset.
    assert!(hw.hw_reset(&nic));
    assert_eq!(nic.read8(reg::CR) & cr::RESET, 0);

    // 3. Permanent MAC read from ERI 0xE0/0xE4 and written back under Cfg9346 unlock.
    let mac = hw.read_mac(&nic).unwrap();
    assert_eq!(mac, [0x00, 0x1B, 0x21, 0xAB, 0xCD, 0xEF]);
    assert!(is_valid_mac(mac));
    assert!(!is_valid_mac([0; 6]));
    assert!(!is_valid_mac([0x01, 0x00, 0x5E, 0x00, 0x00, 0x01]));
    hw.write_mac(&nic, mac);
    assert_eq!(nic.st.borrow().mac_write_attempts_locked, 0);
    let stored: [u8; 6] = core::array::from_fn(|i| nic.read8(reg::MAC0 + i));
    assert_eq!(stored, mac);

    // 4. Start MAC with 64-bit DMA ring addresses above 4 GiB.
    let rx_dma = 0x0000_0002_DEAD_0000u64;
    let tx_dma = 0x0000_0003_BEEF_0000u64;
    assert!(hw.prepare_mac(&nic, rx_dma, tx_dma));
    hw.hw_start(&nic);

    assert_eq!(nic.read8(reg::CFG9346), cfg9346::LOCK);
    assert_eq!(
        nic.read16(reg::CPLUS_CMD) & cplus::RX_CHKSUM,
        cplus::RX_CHKSUM
    );
    assert_eq!(nic.read16(reg::CPLUS_CMD) & cplus::RX_VLAN, 0);
    assert_eq!(nic.read8(reg::MTPS), mtps::EARLY_SIZE);
    assert_eq!(nic.read16(reg::RMS), BUF_SIZE as u16);
    assert_eq!(nic.read16(reg::INTR_MITIGATE), 0);
    assert_eq!(nic.read32(reg::RDSAR_HIGH), (rx_dma >> 32) as u32);
    assert_eq!(nic.read32(reg::RDSAR_LOW), rx_dma as u32);
    assert_eq!(nic.read32(reg::TNPDS_HIGH), (tx_dma >> 32) as u32);
    assert_eq!(nic.read32(reg::TNPDS_LOW), tx_dma as u32);
    // RXDV gate MUST be cleared so packets reach RX DMA.
    assert_eq!(nic.read32(reg::MISC) & misc::RXDV_GATED_EN, 0);
    assert_eq!(nic.read8(reg::CR), cr::TX_ENB | cr::RX_ENB);
    assert_ne!(nic.read32(reg::TCR) & tcr::AUTO_FIFO, 0);
    let rcr_val = nic.read32(reg::RCR);
    assert_ne!(rcr_val & rcr::RX_EARLY_OFF, 0);
    assert_ne!(rcr_val & rcr::ACCEPT_BROADCAST, 0);
    assert_ne!(rcr_val & rcr::ACCEPT_MY_PHYS, 0);
    assert_eq!(rcr_val & rcr::ACCEPT_ALL_PHYS, 0);

    // 5. Toggle promiscuous mode on and off.
    hw.promisc = true;
    hw.apply_rx_mode(&nic, [0xFFFF_FFFF, 0xFFFF_FFFF]);
    assert_ne!(nic.read32(reg::RCR) & rcr::ACCEPT_ALL_PHYS, 0);
    hw.promisc = false;
    hw.apply_rx_mode(&nic, [0xFFFF_FFFF, 0xFFFF_FFFF]);
    assert_eq!(nic.read32(reg::RCR) & rcr::ACCEPT_ALL_PHYS, 0);

    // 6. Quiesce masks IMR, clears accept bits, re-gates RXDV, and resets MAC.
    nic.write16(reg::IMR, hw.irq_mask);
    nic.st
        .borrow_mut()
        .write_raw16(reg::ISR, intr::RX_OK | intr::TX_OK);
    hw.hw_quiesce(&nic);
    assert_eq!(nic.read16(reg::IMR), 0);
    assert_eq!(nic.read16(reg::ISR), 0);
    assert_eq!(nic.read32(reg::RCR) & rcr::ACCEPT_MASK, 0);
    assert_ne!(nic.read32(reg::MISC) & misc::RXDV_GATED_EN, 0);
    assert_eq!(nic.read8(reg::CR), 0);
}

#[test]
fn mar_multicast_byte_order_8169_vs_8168() {
    let nic = MockNic::new_rtl8168g();
    let mc = [0x1122_3344u32, 0x5566_7788u32];

    let hw_8169 = HwState::new(MacVersion::Ver02, true, 0);
    hw_8169.apply_rx_mode(&nic, mc);
    assert_eq!(nic.read32(reg::MAR0), 0x1122_3344);
    assert_eq!(nic.read32(reg::MAR4), 0x5566_7788);

    let hw_8168 = HwState::new(MacVersion::Ver40, true, 0);
    hw_8168.apply_rx_mode(&nic, mc);
    assert_eq!(nic.read32(reg::MAR0), 0x5566_7788u32.swap_bytes());
    assert_eq!(nic.read32(reg::MAR4), 0x1122_3344u32.swap_bytes());
}

#[test]
fn link_status_decode_all_speeds() {
    let nic = MockNic::new_rtl8168g();

    nic.st.borrow_mut().regs[reg::PHYSTATUS] = 0;
    let down = read_link_info(&nic);
    assert!(!down.up);
    assert_eq!(down.speed, None);

    nic.st.borrow_mut().regs[reg::PHYSTATUS] = phystat::LINK_STATUS | phystat::SPEED_10;
    let l10h = read_link_info(&nic);
    assert!(l10h.up);
    assert_eq!(l10h.speed, Some(10));
    assert!(!l10h.full_duplex);

    nic.st.borrow_mut().regs[reg::PHYSTATUS] =
        phystat::LINK_STATUS | phystat::SPEED_100 | phystat::FULL_DUP;
    let l100f = read_link_info(&nic);
    assert!(l100f.up);
    assert_eq!(l100f.speed, Some(100));
    assert!(l100f.full_duplex);

    // 1000bpsF implies full duplex even if FULL_DUP bit is unset.
    nic.st.borrow_mut().regs[reg::PHYSTATUS] = phystat::LINK_STATUS | phystat::SPEED_1000F;
    let l1000f = read_link_info(&nic);
    assert!(l1000f.up);
    assert_eq!(l1000f.speed, Some(1000));
    assert!(l1000f.full_duplex);
}

#[test]
fn firmware_executes_against_mock_rtl8168g_hardware() {
    let nic = MockNic::new_rtl8168g();
    let mut hw = HwState::new(MacVersion::Ver40, true, 0);
    // Pre-populate paged PHY reg 0xA432 (page 0x0A43, reg 0x11) and test read-modify-write.
    nic.st.borrow_mut().gphy_ocp.insert(0xA432, 0x00F0);

    // Firmware intentionally leaves page selector at 0x0A43 and triggers BMCR_RESET;
    // `apply_firmware` must restore `ocp_base = OCP_STD_PHY_BASE` and poll BMCR_RESET.
    let actions = [
        encode_action(FwOpcode::PhyWrite, 0x1F, 0x0A43),
        encode_action(FwOpcode::PhyRead, 0x11, 0),
        encode_action(FwOpcode::PhyDataOr, 0, 0x0005),
        encode_action(FwOpcode::PhyDataAnd, 0, 0xFFEF),
        encode_action(FwOpcode::PhyWritePrevious, 0x11, 0),
        encode_action(FwOpcode::PhyMdioChg, 0, 1),
        encode_action(FwOpcode::PhyWrite, 0x1F, 0x0E80),
        encode_action(FwOpcode::PhyWrite, 0x04, 0x4242),
        encode_action(FwOpcode::PhyMdioChg, 0, 0),
        encode_action(FwOpcode::PhyWrite, 0x1F, 0x0000),
        encode_action(
            FwOpcode::PhyWrite,
            mii::BMCR,
            mii::BMCR_RESET | mii::BMCR_ANENABLE,
        ),
        encode_action(FwOpcode::PhyWrite, 0x1F, 0x0BCD),
        encode_action(FwOpcode::PhyDelayMs, 0, 2),
    ];

    let blob = build_headered_fw("rtl8168g-2_test", &actions);
    let parsed = ParsedFirmware::parse(&blob, "rtl8168g-2.fw").unwrap();

    hw.init_phy(&nic, Some(&parsed)).unwrap();

    // `ocp_base` restored to standard page 0 despite firmware leaving 0x0BCD.
    assert_eq!(hw.ocp_base, OCP_STD_PHY_BASE);
    // EEE enables bit 4 again after the firmware cleared it.
    assert_eq!(nic.st.borrow().gphy_ocp.get(&0xA432), Some(&0x00f5));
    // MAC MCU write landed at 0xE800 + 0x04 = 0xE804.
    assert_eq!(nic.st.borrow().mac_ocp.get(&0xE804), Some(&0x4242));
    // BMCR_RESET cleared and auto-neg enabled + restarted.
    let bmcr = hw.phy_read(&nic, mii::BMCR).unwrap();
    assert_eq!(bmcr & mii::BMCR_RESET, 0);
    assert_eq!(bmcr & mii::BMCR_PDOWN, 0);
    assert_ne!(bmcr & mii::BMCR_ANENABLE, 0);
    assert_ne!(bmcr & mii::BMCR_ANRESTART, 0);
    // Gigabit advertisement configured.
    assert_eq!(hw.phy_read(&nic, mii::ADVERTISE), Some(mii::ADVERTISE_ALL));
    assert_eq!(
        hw.phy_read(&nic, mii::CTRL1000),
        Some(mii::ADVERTISE_1000FULL)
    );
    // Delay recorded from firmware PHY_DELAY_MS + BMCR_RESET poll.
    assert!(nic.st.borrow().delays_ms.contains(&2));
}

#[test]
fn rx_ring_multi_packet_drain_errors_and_eor_wrap() {
    let mut rx = host_rx_ring(8, 0x1_0000_0000);
    let mut delivered: Vec<Vec<u8>> = Vec::new();
    let mut errors = 0usize;
    let mut dropped = 0usize;

    // Deliver 12 simulated frames across the 8-slot ring (testing wrap-around twice).
    for seq in 0..12usize {
        let slot = seq % 8;
        let is_last = slot == 7;
        let eor = if is_last { desc_bit::EOR } else { 0 };
        match seq {
            // Slot 2: CRC error
            2 => {
                let st = eor | desc_bit::FS | desc_bit::LS | rx_bit::RES | rx_bit::CRC | 68;
                rx.desc
                    .write_field(slot, offset_of!(RxDesc, opts1), st.to_le());
            }
            // Slot 5: fragmented frame (missing LS)
            5 => {
                let st = eor | desc_bit::FS | 100;
                rx.desc
                    .write_field(slot, offset_of!(RxDesc, opts1), st.to_le());
            }
            // Slot 9 (wrapped to slot 1): truncated < 18 B
            9 => {
                let st = eor | desc_bit::FS | desc_bit::LS | 12;
                rx.desc
                    .write_field(slot, offset_of!(RxDesc, opts1), st.to_le());
            }
            // Valid frames of distinct lengths and patterns
            _ => {
                let flen = 60 + seq * 13;
                let payload: Vec<u8> = (0..flen).map(|i| ((seq * 31 + i) & 0xFF) as u8).collect();
                rx.bufs[slot].copy_from_slice(0, &payload);
                // Append dummy 4-byte FCS in buffer (must be stripped).
                rx.bufs[slot].copy_from_slice(flen, &[0xDE, 0xAD, 0xBE, 0xEF]);
                let raw_len = (flen + ETH_FCS_LEN) as u32;
                let st = eor | desc_bit::FS | desc_bit::LS | rx_bit::PROTO_TCP | raw_len;
                rx.desc
                    .write_field(slot, offset_of!(RxDesc, opts1), st.to_le());
            }
        }

        // Drain immediately as the driver NAPI poll would.
        let idx = rx.next;
        assert_eq!(idx, slot);
        match rx.peek() {
            RxOutcome::Packet {
                frame_len, csum_ok, ..
            } => {
                assert!(csum_ok);
                let mut pkt = alloc::vec![0u8; frame_len];
                rx.bufs[idx].copy_to_slice(0, &mut pkt);
                let expected: Vec<u8> = (0..frame_len)
                    .map(|i| ((seq * 31 + i) & 0xFF) as u8)
                    .collect();
                assert_eq!(pkt, expected);
                delivered.push(pkt);
            }
            RxOutcome::Error { .. } => errors += 1,
            RxOutcome::Dropped { .. } => dropped += 1,
            RxOutcome::Pending => panic!("expected completed RX slot {slot}"),
        }
        rx.advance_and_repost();

        // Reposted slot must be owned by NIC, capacity BUF_SIZE, and preserve EOR iff slot == 7.
        let reposted = rx.desc.read(slot);
        let st = reposted.status();
        assert_ne!(st & desc_bit::OWN, 0);
        assert_eq!(st & desc_bit::LEN_MASK, BUF_SIZE as u32);
        assert_eq!(st & desc_bit::EOR != 0, is_last);
        assert_eq!(reposted.vlan_opts(), 0);
    }

    assert_eq!(delivered.len(), 9);
    assert_eq!(errors, 1);
    assert_eq!(dropped, 2);
    assert_eq!(rx.peek(), RxOutcome::Pending);
}

#[test]
fn tx_ring_roundtrip_with_wrap_and_reclaim() {
    let mut tx = host_tx_ring(8, 0x2_0000_0000);
    let mut sent = 0usize;
    let (mut lens, mut done) = (Vec::new(), 0);

    for seq in 0..20usize {
        let len = if seq % 3 == 0 {
            14 + seq
        } else {
            64 + seq * 37
        };
        let frame: Vec<u8> = (0..len).map(|i| ((seq * 17 + i) & 0xFF) as u8).collect();

        // If full, simulate hardware completing 4 descriptors.
        if tx.available() == 0 {
            assert_eq!(tx.submit(&frame), Err(ENOBUFS));
            for k in 0..4 {
                let slot = (tx.dirty + k) % tx.len();
                let st = u32::from_le(tx.desc.read_field::<u32>(slot, offset_of!(TxDesc, opts1)));
                assert_ne!(st & desc_bit::OWN, 0);
                tx.desc.write_field(
                    slot,
                    offset_of!(TxDesc, opts1),
                    (st & !desc_bit::OWN).to_le(),
                );
            }
            assert_eq!(tx.reclaim(), 4);
            // Counted by the length given, not as padded for the wire
            let s = tx.take_sent();
            assert_eq!((s.packets, s.bytes), (4, lens[done..done + 4].iter().sum()));
            assert_eq!(tx.take_sent().packets, 0);
            done += 4;
        }

        let idx = tx.submit(&frame).unwrap();
        lens.push(len as u64);
        let d = tx.desc.read(idx);
        let st = u32::from_le(d.opts1);
        let expected_wire_len = len.max(ETH_MIN_FRAME);
        assert_ne!(st & desc_bit::OWN, 0);
        assert_ne!(st & desc_bit::FS, 0);
        assert_ne!(st & desc_bit::LS, 0);
        assert_eq!(st & desc_bit::EOR != 0, idx == 7);
        assert_eq!((st & desc_bit::LEN_MASK) as usize, expected_wire_len);
        assert_eq!(u64::from_le(d.addr), tx.bufs[idx].dma_addr_raw());

        let mut wire = alloc::vec![0u8; expected_wire_len];
        tx.bufs[idx].copy_to_slice(0, &mut wire);
        assert_eq!(&wire[..len], &frame[..]);
        assert!(wire[len..].iter().all(|&b| b == 0));
        sent += 1;
    }

    assert_eq!(sent, 20);
}

#[test]
fn rtl8168g_calibration_tracks_straps_and_regulator_order() {
    for strap in [0, 0x100] {
        let nic = MockNic::new_rtl8168g();
        let mut hw = HwState::new(MacVersion::Ver40, true, 0);
        nic.st.borrow_mut().gphy_ocp.extend([
            (0xa460, strap),
            (0xa466, strap),
            (0xbcc4, 0x8001),
            (0xc41a, 3),
            (0xc422, 0x2001),
        ]);
        hw.init_phy(&nic, None).unwrap();
        let st = nic.st.borrow();
        assert_eq!(st.gphy_ocp[&0xbcc4], if strap == 0 { 0x8001 } else { 1 });
        assert_eq!(st.gphy_ocp[&0xc41a], if strap == 0 { 1 } else { 3 });
        assert_eq!(st.gphy_ocp[&0xc422], 0x4001);
        assert_eq!(st.gphy_ocp[&0xa442] & 0xcc, 0xcc);
        assert_eq!(st.gphy_ocp[&0xa432] & 0x10, 0x10);
        assert!(st.phy_writes.windows(6).any(|w| w
            == [
                (0xbcd8, 0x5065),
                (0xbcd8, 0xd065),
                (0xbc82, 0x5655),
                (0xbcd8, 0x1065),
                (0xbcd8, 0x9065),
                (0xbcd8, 0x1065)
            ]));
        assert_eq!(hw.ocp_base, OCP_STD_PHY_BASE);
    }
}

#[test]
fn rtl8168gu_and_fast_ethernet_use_second_ephy_sequence() {
    for rev in [MacVersion::Ver42, MacVersion::Ver43] {
        let nic = MockNic::new_rtl8168g();
        let mut hw = HwState::new(rev, rev == MacVersion::Ver42, 0);
        nic.st.borrow_mut().ephy.extend([(4, 1), (0x1d, 0xffff)]);
        hw.init_phy(&nic, None).unwrap();
        assert!(hw.prepare_mac(&nic, 0x1000, 0x2000));
        hw.hw_start(&nic);
        let st = nic.st.borrow();
        assert_eq!(st.gphy_ocp[&0xa432] & 0x10, 0x10);
        assert!(!st.gphy_ocp.contains_key(&0xbcd8));
        assert_eq!(st.ephy[&0], 0x10a3);
        assert_eq!(st.ephy[&4], 0x11);
        assert_eq!(st.ephy[&0x1d], 0xbfff);
        assert_eq!(st.ephy[&0x1e], 0x20eb);
    }
}

#[test]
fn phy_timeout_or_stuck_reset_prevents_start() {
    let nic = MockNic::new_rtl8168g();
    let mut hw = HwState::new(MacVersion::Ver40, true, 0);
    nic.st.borrow_mut().gphy_timeout = true;
    assert_eq!(hw.init_phy(&nic, None), Err(crate::fw::FwError::PhyTimeout));
    {
        let mut st = nic.st.borrow_mut();
        st.gphy_timeout = false;
        st.gphy_ocp.insert(OCP_STD_PHY_BASE, mii::BMCR_RESET);
        st.bmcr_reset_polls_left = 50;
    }
    assert_eq!(hw.init_phy(&nic, None), Err(crate::fw::FwError::PhyTimeout));
    nic.st.borrow_mut().bmcr_reset_polls_left = 0;
    hw.init_phy(&nic, None).unwrap();
}

#[test]
fn ephy_timeout_relocks_config_before_ring_programming() {
    let nic = MockNic::new_rtl8168g();
    let hw = HwState::new(MacVersion::Ver40, true, 0);
    nic.st.borrow_mut().ephy_timeout = true;
    assert!(!hw.prepare_mac(&nic, 0x1000, 0x2000));
    assert_eq!(nic.read8(reg::CFG9346), cfg9346::LOCK);
    assert_eq!(nic.read32(reg::RDSAR_LOW), 0);
    assert_eq!(nic.read8(reg::CR) & (cr::RX_ENB | cr::TX_ENB), 0);
}
