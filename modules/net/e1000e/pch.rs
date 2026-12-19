//! I217/I218/I219 shared MAC and PHY resources. The driver serializes
//! callers with the hardware mutex. SWFLAG arbitrates with the ME.

use crate::regs::{MacFamily, RegIo, ctrl, mdic, reg};

const FWSM: usize = 0x5b54;
const RESET_ALLOWED: u32 = 1 << 6;
const SWFLAG: u32 = 1 << 5;
const EXTCNF_SIZE: usize = 0xf08;
const PHY_CTRL: usize = 0xf10;
const FEXTNVM: usize = 0x28;
const SW_CONFIG: u32 = 1 << 27;
const LAN_INIT_DONE: u32 = 1 << 9;
const PHY_RESET_ASSERTED: u32 = 1 << 10;
const KABGTXD: usize = 0x3004;
const STRAP: usize = 0xc;
const LEDCTL: usize = 0xe00;

fn wait(io: &impl RegIo, off: usize, mask: u32, set: bool, tries: usize, us: u64) -> bool {
    for _ in 0..tries {
        let v = io.read32(off);
        if v == u32::MAX {
            return false;
        }
        if (v & mask != 0) == set {
            return true;
        }
        io.udelay(us);
    }
    false
}

fn claim(io: &impl RegIo) -> bool {
    if !wait(io, reg::EXTCNF_CTRL, SWFLAG, false, 100, 1000) {
        return false;
    }
    io.write32(reg::EXTCNF_CTRL, io.read32(reg::EXTCNF_CTRL) | SWFLAG);
    if !wait(io, reg::EXTCNF_CTRL, SWFLAG, true, 1000, 1000) {
        release(io);
        return false;
    }
    true
}

fn release(io: &impl RegIo) {
    io.write32(reg::EXTCNF_CTRL, io.read32(reg::EXTCNF_CTRL) & !SWFLAG);
    io.flush();
}

/// RAR0 belongs to the host. SHRA0..10 may belong to the ME. Firmware
/// encodes all writable as zero and all locked as one.
pub(crate) fn clear_shared_addrs(io: &impl RegIo) -> bool {
    if !claim(io) {
        return false;
    }
    for i in 1..12 {
        let fw = io.read32(FWSM);
        let limit = ((fw >> 7) & 7) as usize;
        if fw == u32::MAX || limit == 1 || (limit != 0 && i > limit) {
            break;
        }
        io.write32(reg::ral(i), 0);
        io.flush();
        io.write32(reg::rah(i), 0);
        io.flush();
    }
    release(io);
    true
}

pub(crate) fn reset(io: &impl RegIo, family: MacFamily) -> bool {
    let phy = wait(io, FWSM, RESET_ALLOWED, true, 31, 10_000);
    if !claim(io) {
        return false;
    }
    let mut cmd = (io.read32(reg::CTRL) & !ctrl::PHY_RST) | ctrl::RST;
    if phy && io.read32(FWSM) & RESET_ALLOWED != 0 {
        cmd |= ctrl::PHY_RST;
    }
    // Global reset clears SWFLAG. An immediate read to flush the write
    // can hang the device. Wait before accessing even the status register.
    io.write32(reg::CTRL, cmd);
    io.udelay(20_000);
    if !wait(io, reg::CTRL, ctrl::RST, false, 500, 100) {
        return false;
    }
    if cmd & ctrl::PHY_RST != 0 {
        if !wait(io, reg::STATUS, LAN_INIT_DONE, true, 1500, 100) {
            return false;
        }
        io.write32(
            reg::STATUS,
            io.read32(reg::STATUS) & !(LAN_INIT_DONE | PHY_RESET_ASSERTED),
        );
        io.udelay(10_000);
        if io.read32(FWSM) & RESET_ALLOWED != 0 {
            if !claim(io) {
                return false;
            }
            let result = post_reset(io, family);
            release(io);
            if result.is_none() {
                return false;
            }
        }
    }
    io.write32(KABGTXD, io.read32(KABGTXD) | 0x50000);
    true
}

fn mdio(io: &impl RegIo, addr: u32, index: u16, data: Option<u16>) -> Option<u16> {
    let op = data.map_or(mdic::OP_READ, |v| mdic::OP_WRITE | u32::from(v));
    let cmd = (addr << mdic::PHY_SHIFT) | (u32::from(index) << mdic::REG_SHIFT) | op;
    io.write32(reg::MDIC, cmd);
    for _ in 0..1920 {
        io.udelay(50);
        let result = io.read32(reg::MDIC);
        if result & mdic::READY != 0 {
            return (result & mdic::ERROR == 0 && (result ^ cmd) & (31 << mdic::REG_SHIFT) == 0)
                .then_some(result as u16);
        }
    }
    None
}

fn phy_reg(io: &impl RegIo, page: u16, index: u16, data: Option<u16>) -> Option<u16> {
    // Page 768 uses the port control PHY at address 1 with selector zero.
    // Debug and wakeup pages need different protocols.
    if (1..768).contains(&page) || page == 800 {
        return None;
    }
    if index > 15 {
        let select = if page == 768 { 0 } else { page << 5 };
        mdio(io, 1, 31, Some(select))?;
    }
    mdio(io, if page >= 768 { 1 } else { 2 }, index, data)
}

fn post_reset(io: &impl RegIo, family: MacFamily) -> Option<()> {
    let port = phy_reg(io, 769, 17, None)?;
    phy_reg(io, 769, 17, Some(port & !0x10))?;
    if io.read32(FEXTNVM) & SW_CONFIG == 0 {
        return Some(());
    }
    let count = (io.read32(EXTCNF_SIZE) >> 16) & 0xff;
    if count != 0 {
        let start = (io.read32(reg::EXTCNF_CTRL) >> 16) & 0xfff;
        load_phy_config(io, family, start, count)?;
    }
    let policy = io.read32(PHY_CTRL);
    let mut oem = phy_reg(io, 768, 25, None)? & !0x44;
    oem |= (policy & 0x40) as u16 | ((policy & 2) << 1) as u16;
    if io.read32(FWSM) & RESET_ALLOWED != 0 {
        oem |= 0x400;
    }
    phy_reg(io, 768, 25, Some(oem))?;
    Some(())
}

// The flash sequencer is in a separate BAR on Lynx Point. Sunrise Point
// exposes it inside BAR0 and requires combined 32-bit status/control writes.
// Only issue hardware READ cycles, never program or erase a flash bank.
fn flash_read(io: &impl RegIo, spt: bool, addr: u32) -> Option<u32> {
    const BASE: usize = 0xe000;
    const DONE: u16 = 1;
    const ERRORS: u16 = 6;
    const BUSY: u16 = 1 << 5;
    const VALID: u16 = 1 << 14;
    let bar = io.flash_bar();
    let status = || {
        if spt {
            Some(io.read32(BASE + 4) as u16)
        } else {
            Some(bar?.read16(4))
        }
    };
    if addr > 0xff_ffff || status()? & VALID == 0 {
        return None;
    }
    for _ in 0..10000 {
        if status()? & BUSY == 0 {
            break;
        }
        io.udelay(1);
    }
    if status()? & BUSY != 0 {
        return None;
    }
    if spt {
        io.write32(BASE + 4, u32::from(DONE | ERRORS));
        io.write32(BASE + 8, addr);
        io.write32(BASE + 4, 0x0301 << 16); // four bytes, read, go
    } else {
        let bar = bar?;
        bar.write16(4, DONE | ERRORS);
        bar.write32(8, addr);
        bar.write16(6, 0x0101); // two bytes, read, go
    }
    for _ in 0..10000 {
        let st = status()?;
        if st & ERRORS != 0 {
            return None;
        }
        if st & DONE != 0 {
            return if spt {
                Some(io.read32(BASE + 0x10))
            } else {
                Some(bar?.read32(0x10) & 0xffff)
            };
        }
        io.udelay(1);
    }
    None
}

fn load_phy_config(io: &impl RegIo, family: MacFamily, start: u32, count: u32) -> Option<()> {
    let spt = family == MacFamily::PchSpt;
    let strap = io.read32(STRAP);
    let (base, bank_size) = if spt {
        (0, (((strap >> 1) & 31) + 1) * 2048)
    } else {
        let region = io.flash_bar()?.read32(0);
        let first = region & 0x1fff;
        let end = ((region >> 16) & 0x1fff) + 1;
        (first << 12, end.checked_sub(first)? << 11)
    };
    if (start + count) * 4 > bank_size || base + bank_size * 2 > 0x100_0000 {
        return None;
    }
    let mut bank = base;
    if flash_read(io, spt, bank + 0x26)? & 0xc000 != 0x8000 {
        bank += bank_size;
        if flash_read(io, spt, bank + 0x26)? & 0xc000 != 0x8000 {
            return None;
        }
    }

    let mut smb = phy_reg(io, 768, 26, None)? & !0x7f;
    smb |= ((strap >> 17) & 0x7f) as u16 | 0x280;
    if let Some(freq) = ((strap as u16 >> 12) & 3).checked_sub(1) {
        smb = (smb & !0x1100) | ((freq & 1) << 8) | ((freq & 2) << 11);
    }
    phy_reg(io, 768, 26, Some(smb))?;
    phy_reg(io, 768, 30, Some(io.read32(LEDCTL) as u16))?;
    let mut page = 0;
    for i in start..start + count {
        let offset = bank + 4 * i;
        let entry = flash_read(io, spt, offset)?;
        let reg = if spt {
            entry >> 16
        } else {
            flash_read(io, false, offset + 2)?
        };
        if reg == 31 {
            page = entry as u16 >> 5;
        } else {
            phy_reg(io, page, (reg & 31) as u16, Some(entry as u16))?;
        }
    }
    Some(())
}
