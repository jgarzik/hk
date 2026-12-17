//! xHCI extended capabilities (Linux drivers/usb/host/xhci-ext-caps.h)
//!
//! HCCPARAMS1 bits 31:16 give the first capability's offset in dwords
//! from the start of the MMIO space; each capability's first dword holds
//! its ID (bits 7:0) and the dword offset of the next (bits 15:8, 0 =
//! last).
//!
//! Locking: none (reads the caller's MMIO mapping).

/// 32-bit MMIO register access at byte offsets into one mapping (a real
/// BAR, or a host-test double)
#[expect(clippy::len_without_is_empty)]
pub trait Mmio {
    fn read32(&self, off: u32) -> u32;
    fn write32(&self, off: u32, val: u32);
    /// Size of the mapping in bytes
    fn len(&self) -> u32;
}

/// HCCPARAMS1 (capability register offset)
pub const HCC_PARAMS1: u32 = 0x10;

/// USB Legacy Support capability (BIOS/OS ownership, SMI control)
pub const CAP_LEGACY: u8 = 1;

/// Supported Protocol capability
pub const CAP_PROTOCOL: u8 = 2;

/// Capabilities walked at most (Linux XHCI_MAX_EXT_CAPS): bounds a list
/// that loops
const MAX_EXT_CAPS: u32 = 50;

/// Offset of the first capability with ID `id` after `start` (0: from
/// the list head), or 0 if there is none (Linux xhci_find_next_ext_cap).
/// All-ones reads (a controller that stopped responding) and offsets
/// past the mapping end the walk.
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

/// Parsed xHCI Supported Protocol Extended Capability (xHCI 1.2 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportedProtocol {
    /// USB major revision (2 = USB 2.0, 3 = USB 3.x)
    pub major: u8,
    /// USB minor revision
    pub minor: u8,
    /// 1-based starting hardware port index
    pub port_offset: u8,
    /// Number of consecutive ports covered by this capability
    pub port_count: u8,
}

/// Walk all `CAP_PROTOCOL` extended capabilities and partition hardware ports
/// (1..=`max_ports`) into `(usb2_ports, usb3_ports)` (Linux
/// `xhci_setup_port_arrays`). Falls back to placing all ports on USB 2.0 if no
/// valid protocol capabilities are present.
pub fn parse_supported_protocols(
    regs: &impl Mmio,
    max_ports: u8,
) -> (alloc::vec::Vec<u8>, alloc::vec::Vec<u8>) {
    let mut usb2 = alloc::vec::Vec::new();
    let mut usb3 = alloc::vec::Vec::new();
    let mut seen = alloc::vec![false; usize::from(max_ports) + 1];
    let mut off = find_ext_cap(regs, 0, CAP_PROTOCOL);
    while off != 0 {
        if off.saturating_add(12) <= regs.len() {
            let dw0 = regs.read32(off);
            let dw1 = regs.read32(off + 4);
            let dw2 = regs.read32(off + 8);
            // Name string "USB " (0x20425355)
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
pub mod tests {
    use super::*;
    use core::cell::RefCell;

    /// A register file: dword array, optional hook on writes
    pub struct FakeRegs {
        pub mem: RefCell<alloc::vec::Vec<u32>>,
    }

    impl FakeRegs {
        pub fn new(bytes: u32) -> Self {
            Self {
                mem: RefCell::new(alloc::vec![0; bytes as usize / 4]),
            }
        }
        pub fn set(&self, off: u32, val: u32) {
            self.mem.borrow_mut()[off as usize / 4] = val;
        }
        pub fn get(&self, off: u32) -> u32 {
            self.mem.borrow()[off as usize / 4]
        }
    }

    impl Mmio for FakeRegs {
        fn read32(&self, off: u32) -> u32 {
            self.get(off)
        }
        fn write32(&self, off: u32, val: u32) {
            self.set(off, val)
        }
        fn len(&self) -> u32 {
            self.mem.borrow().len() as u32 * 4
        }
    }

    /// Protocol at 0x500 -> legacy at 0x540 -> protocol at 0x560
    fn chain() -> FakeRegs {
        let r = FakeRegs::new(0x1000);
        r.set(HCC_PARAMS1, (0x500 / 4) << 16);
        r.set(0x500, (0x10 << 8) | CAP_PROTOCOL as u32);
        r.set(0x540, (0x08 << 8) | CAP_LEGACY as u32);
        r.set(0x560, CAP_PROTOCOL as u32);
        r
    }

    #[test]
    fn finds_by_id() {
        let r = chain();
        assert_eq!(find_ext_cap(&r, 0, CAP_LEGACY), 0x540);
        assert_eq!(find_ext_cap(&r, 0, CAP_PROTOCOL), 0x500);
        assert_eq!(find_ext_cap(&r, 0x500, CAP_PROTOCOL), 0x560);
        assert_eq!(find_ext_cap(&r, 0, 0), 0x500);
        assert_eq!(find_ext_cap(&r, 0, 9), 0);
    }

    #[test]
    fn no_caps() {
        let r = FakeRegs::new(0x1000);
        assert_eq!(find_ext_cap(&r, 0, CAP_LEGACY), 0);
    }

    #[test]
    fn dead_controller() {
        let r = FakeRegs::new(0x1000);
        r.set(HCC_PARAMS1, !0);
        assert_eq!(find_ext_cap(&r, 0, CAP_LEGACY), 0);
        let r = chain();
        r.set(0x500, !0);
        assert_eq!(find_ext_cap(&r, 0, CAP_LEGACY), 0);
    }

    /// A next pointer past the mapping or a loop ends the walk
    #[test]
    fn garbage_list() {
        let r = chain();
        r.set(0x500, (0xff << 8) | CAP_PROTOCOL as u32); // 0x500 + 0x3fc
        r.set(0x8fc, (0xff << 8) | 7); // -> 0xcf8, then past 0x1000
        r.set(0xcf8, (0xff << 8) | 7);
        assert_eq!(find_ext_cap(&r, 0, CAP_LEGACY), 0);
        let r = chain();
        r.set(0x540, 7); // ends the list before 0x560
        assert_eq!(find_ext_cap(&r, 0x500, CAP_PROTOCOL), 0);
    }

    #[test]
    fn supported_protocol_port_split() {
        let r = FakeRegs::new(0x1000);
        r.set(HCC_PARAMS1, (0x500 / 4) << 16);
        // USB 2.0: ports 1..=4
        r.set(0x500, (2 << 24) | (0x08 << 8) | u32::from(CAP_PROTOCOL));
        r.set(0x504, 0x2042_5355); // "USB "
        r.set(0x508, (4 << 8) | 1);
        // USB 3.0: ports 5..=8
        r.set(0x520, (3 << 24) | u32::from(CAP_PROTOCOL));
        r.set(0x524, 0x2042_5355);
        r.set(0x528, (4 << 8) | 5);
        let (u2, u3) = parse_supported_protocols(&r, 8);
        assert_eq!(u2, alloc::vec![1, 2, 3, 4]);
        assert_eq!(u3, alloc::vec![5, 6, 7, 8]);

        // Fallback when no caps exist
        let empty = FakeRegs::new(0x1000);
        let (u2, u3) = parse_supported_protocols(&empty, 4);
        assert_eq!(u2, alloc::vec![1, 2, 3, 4]);
        assert!(u3.is_empty());
    }
}
