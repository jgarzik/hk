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
                    (u32::from(word) << crate::regs::eerd::DATA_SHIFT) | crate::regs::eerd::DONE,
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
