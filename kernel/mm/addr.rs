//! The page size and its arithmetic (Linux include/vdso/page.h,
//! include/linux/pfn.h, PAGE_ALIGN and offset_in_page of
//! include/linux/mm.h), and typed physical addresses ([`PhysAddr`]) and
//! page frame numbers ([`Pfn`]).
//!
//! The types prevent mixing physical addresses, PFNs, byte offsets, and
//! lengths at compile time across `mm/`, `fs/pageio/`, and `block/`.

use core::fmt;

/// The page size is 1 << this (Linux PAGE_SHIFT): the arch's base page
pub const PAGE_SHIFT: u32 = crate::arch::paging::PAGE_SHIFT;

/// Bytes in a page (Linux PAGE_SIZE), in the type of addresses and file
/// positions; a buffer length is `PAGE_SIZE as usize`
pub const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;

/// The page-number bits of an address (Linux PAGE_MASK)
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);

// The page size loadable modules are built with
const _: () = assert!(PAGE_SIZE == hk_abi::fs::PAGE_SIZE as u64);

/// `x` up to a page boundary (Linux PAGE_ALIGN): wraps to 0 in the last
/// page, as Linux does; a caller for which `x` may be that large checks
/// the result
#[inline]
pub const fn page_align(x: u64) -> u64 {
    x.wrapping_add(PAGE_SIZE - 1) & PAGE_MASK
}

/// `x` down to a page boundary (Linux PAGE_ALIGN_DOWN)
#[inline]
pub const fn page_align_down(x: u64) -> u64 {
    x & PAGE_MASK
}

/// The offset of address or file position `x` in its page (Linux
/// offset_in_page), as an index into the page's bytes
#[inline]
pub const fn offset_in_page(x: u64) -> usize {
    (x & !PAGE_MASK) as usize
}

/// A physical memory address (RAM frame, DMA buffer, or MMIO address).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PhysAddr(u64);

/// A physical page frame number (`PhysAddr >> PAGE_SHIFT`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pfn(u64);

impl PhysAddr {
    /// Wrap a raw physical address.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Return the raw physical address as `u64`.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Page frame number containing this address (Linux PHYS_PFN).
    #[inline]
    pub const fn pfn(self) -> Pfn {
        Pfn::new(self.0 >> PAGE_SHIFT)
    }

    /// Base physical address of page frame `pfn` (`pfn << PAGE_SHIFT`).
    #[inline]
    pub const fn from_pfn(pfn: Pfn) -> Self {
        Self(pfn.0 << PAGE_SHIFT)
    }
}

impl Pfn {
    /// Wrap a raw page frame number.
    #[inline]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Return the raw page frame number as `u64`.
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Base physical address of this frame (Linux PFN_PHYS).
    #[inline]
    pub const fn phys(self) -> PhysAddr {
        PhysAddr::from_pfn(self)
    }
}

impl fmt::Debug for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PhysAddr({:#x})", self.0)
    }
}

impl fmt::Display for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl fmt::LowerHex for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::UpperHex for PhysAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.0, f)
    }
}

impl fmt::Debug for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pfn({:#x})", self.0)
    }
}

impl fmt::Display for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl fmt::LowerHex for Pfn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_consts() {
        assert_eq!(PAGE_SIZE, 4096);
        assert_eq!(PAGE_MASK, 0xffff_ffff_ffff_f000);
        assert_eq!(PAGE_SIZE, 1 << PAGE_SHIFT);
    }

    #[test]
    fn page_align_rounds_up_and_wraps() {
        assert_eq!(page_align(0), 0);
        assert_eq!(page_align(1), PAGE_SIZE);
        assert_eq!(page_align(PAGE_SIZE - 1), PAGE_SIZE);
        assert_eq!(page_align(PAGE_SIZE), PAGE_SIZE);
        assert_eq!(page_align(PAGE_SIZE + 1), 2 * PAGE_SIZE);
        // The last page has no boundary above it: 0, as Linux PAGE_ALIGN
        assert_eq!(page_align(u64::MAX), 0);
        assert_eq!(page_align(PAGE_MASK), PAGE_MASK);
        assert_eq!(page_align(PAGE_MASK + 1), 0);
    }

    #[test]
    fn page_align_down_and_offset() {
        assert_eq!(page_align_down(0), 0);
        assert_eq!(page_align_down(PAGE_SIZE - 1), 0);
        assert_eq!(page_align_down(PAGE_SIZE), PAGE_SIZE);
        assert_eq!(page_align_down(u64::MAX), PAGE_MASK);
        assert_eq!(offset_in_page(0), 0);
        assert_eq!(offset_in_page(PAGE_SIZE - 1), 4095);
        assert_eq!(offset_in_page(PAGE_SIZE), 0);
        assert_eq!(offset_in_page(0x1234_5678), 0x678);
        for x in [0, 1, 4095, 4096, 0xdead_beef, u64::MAX] {
            assert_eq!(page_align_down(x) + offset_in_page(x) as u64, x);
        }
    }

    #[test]
    fn phys_and_pfn_roundtrip() {
        let pa = PhysAddr::new(0x1234_5678);
        let pfn = pa.pfn();
        assert_eq!(pfn, Pfn::new(0x12345));
        assert_eq!(pfn.phys(), PhysAddr::new(0x1234_5000));
        assert_eq!(
            PhysAddr::from_pfn(Pfn::new(0x12347)),
            PhysAddr::new(0x1234_7000)
        );
        assert_eq!(pfn.as_u64(), 0x12345);
        assert_eq!(pa.as_u64(), 0x1234_5678);
    }
}
