//! xHCI extended capabilities (Linux `drivers/usb/host/xhci-ext-caps.h`).

use alloc::vec::Vec;

#[expect(clippy::len_without_is_empty)]
pub trait Mmio {
    fn read32(&self, off: u32) -> u32;
    fn write32(&self, off: u32, val: u32);
    fn len(&self) -> u32;
}

pub const HCC_PARAMS1: u32 = 0x10;
#[cfg(test)]
pub const CAP_LEGACY: u8 = 1;
pub const CAP_PROTOCOL: u8 = 2;

const MAX_EXT_CAPS: u32 = 50;

pub fn find_ext_cap(regs: &impl Mmio, start: u32, id: u8) -> u32 {
    let mut off = start;
    if start == 0 || start == HCC_PARAMS1 {
        let params = regs.read32(HCC_PARAMS1);
        if params == !0 {
            return 0;
        }
        off = (params >> 16) << 2;
        if off == 0 {
            return 0;
        }
    }
    for _ in 0..MAX_EXT_CAPS {
        if off.saturating_add(4) > regs.len() {
            return 0;
        }
        let val = regs.read32(off);
        if val == !0 {
            return 0;
        }
        if off != start && (id == 0 || val as u8 == id) {
            return off;
        }
        let next = (val >> 8) & 0xff;
        if next == 0 {
            return 0;
        }
        off += next << 2;
    }
    0
}

pub fn parse_supported_protocols(regs: &impl Mmio, max_ports: u8) -> (Vec<u8>, Vec<u8>) {
    let mut usb2 = Vec::new();
    let mut usb3 = Vec::new();
    let mut seen = alloc::vec![false; usize::from(max_ports) + 1];
    let mut off = find_ext_cap(regs, 0, CAP_PROTOCOL);
    while off != 0 {
        if off.saturating_add(12) <= regs.len() {
            let dw0 = regs.read32(off);
            let dw1 = regs.read32(off + 4);
            let dw2 = regs.read32(off + 8);
            if dw1 == 0x2042_5355 {
                let major = ((dw0 >> 24) & 0xff) as u8;
                let port_offset = (dw2 & 0xff) as u8;
                let port_count = ((dw2 >> 8) & 0xff) as u8;
                let dst = if major >= 3 {
                    Some(&mut usb3)
                } else if major == 2 {
                    Some(&mut usb2)
                } else {
                    None
                };
                if let Some(dst) = dst
                    && port_offset >= 1
                {
                    for i in 0..port_count {
                        let Some(p) = port_offset.checked_add(i) else {
                            break;
                        };
                        if p > max_ports {
                            break;
                        }
                        if !seen[usize::from(p)] {
                            seen[usize::from(p)] = true;
                            dst.push(p);
                        }
                    }
                }
            }
        }
        off = find_ext_cap(regs, off, CAP_PROTOCOL);
    }
    if usb2.is_empty() && usb3.is_empty() {
        for p in 1..=max_ports {
            usb2.push(p);
        }
    }
    (usb2, usb3)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct FakeRegs(RefCell<Vec<u32>>);

    impl FakeRegs {
        fn new(bytes: u32) -> Self {
            Self(RefCell::new(alloc::vec![0; bytes as usize / 4]))
        }
        fn set(&self, off: u32, val: u32) {
            self.0.borrow_mut()[off as usize / 4] = val;
        }
    }

    impl Mmio for FakeRegs {
        fn read32(&self, off: u32) -> u32 {
            self.0.borrow()[off as usize / 4]
        }
        fn write32(&self, off: u32, val: u32) {
            self.set(off, val);
        }
        fn len(&self) -> u32 {
            self.0.borrow().len() as u32 * 4
        }
    }

    #[test]
    fn ext_caps_and_protocols() {
        let r = FakeRegs::new(0x1000);
        r.set(HCC_PARAMS1, (0x500 / 4) << 16);
        r.set(0x500, (2 << 24) | (0x08 << 8) | u32::from(CAP_PROTOCOL));
        r.set(0x504, 0x2042_5355);
        r.set(0x508, (4 << 8) | 1);
        r.set(0x520, (3 << 24) | u32::from(CAP_PROTOCOL));
        r.set(0x524, 0x2042_5355);
        r.set(0x528, (4 << 8) | 5);
        assert_eq!(find_ext_cap(&r, 0, CAP_LEGACY), 0);
        let (u2, u3) = parse_supported_protocols(&r, 8);
        assert_eq!(u2, alloc::vec![1, 2, 3, 4]);
        assert_eq!(u3, alloc::vec![5, 6, 7, 8]);
    }
}
