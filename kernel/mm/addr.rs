//! Typed physical addresses ([`PhysAddr`]) and page frame numbers ([`Pfn`]).
//!
//! Prevents mixing physical addresses, PFNs, byte offsets, and lengths at
//! compile time across `mm/`, `fs/pageio/`, and `block/`.

use core::fmt;

use super::page::PAGE_SHIFT;

/// Page size in bytes (`1 << PAGE_SHIFT`).
const PAGE_SIZE_U64: u64 = 1 << PAGE_SHIFT;
const PAGE_MASK: u64 = PAGE_SIZE_U64 - 1;

/// A physical memory address (RAM frame, DMA buffer, or MMIO address).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PhysAddr(u64);

/// A physical page frame number (`PhysAddr >> PAGE_SHIFT`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Pfn(u64);

impl PhysAddr {
    /// Null / zero physical address.
    pub const ZERO: Self = Self(0);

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

    /// True if this address is zero.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Page frame number containing this address (`self >> PAGE_SHIFT`).
    #[inline]
    pub const fn pfn(self) -> Pfn {
        Pfn::new(self.0 >> PAGE_SHIFT)
    }

    /// Base physical address of page frame `pfn` (`pfn << PAGE_SHIFT`).
    #[inline]
    pub const fn from_pfn(pfn: Pfn) -> Self {
        Self(pfn.0 << PAGE_SHIFT)
    }

    /// Align down to the containing 4 KiB page boundary.
    #[inline]
    pub const fn page_align_down(self) -> Self {
        Self(self.0 & !PAGE_MASK)
    }

    /// Byte offset within the containing 4 KiB page (`0..4096`).
    #[inline]
    pub const fn page_offset(self) -> usize {
        (self.0 & PAGE_MASK) as usize
    }

    /// True when aligned to a 4 KiB page boundary.
    #[inline]
    pub const fn is_page_aligned(self) -> bool {
        self.0 & PAGE_MASK == 0
    }

    /// Add a byte offset (wrapping, matching pointer/address arithmetic).
    #[inline]
    pub const fn add(self, bytes: u64) -> Self {
        Self(self.0.wrapping_add(bytes))
    }

    /// Add a byte offset, returning `None` on overflow.
    #[inline]
    pub const fn checked_add(self, bytes: u64) -> Option<Self> {
        match self.0.checked_add(bytes) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl Pfn {
    /// Page frame number 0.
    pub const ZERO: Self = Self(0);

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

    /// Base physical address of this frame (`self << PAGE_SHIFT`).
    #[inline]
    pub const fn phys(self) -> PhysAddr {
        PhysAddr::from_pfn(self)
    }

    /// Advance by `pages` frames (wrapping).
    #[inline]
    pub const fn add(self, pages: u64) -> Self {
        Self(self.0.wrapping_add(pages))
    }

    /// Subtract `pages` frames (wrapping).
    #[inline]
    pub const fn sub(self, pages: u64) -> Self {
        Self(self.0.wrapping_sub(pages))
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
    fn phys_and_pfn_roundtrip_and_alignment() {
        let pa = PhysAddr::new(0x1234_5678);
        assert!(!pa.is_zero());
        assert!(!pa.is_page_aligned());
        assert_eq!(pa.page_offset(), 0x678);
        assert_eq!(pa.page_align_down(), PhysAddr::new(0x1234_5000));
        assert!(pa.page_align_down().is_page_aligned());

        let pfn = pa.pfn();
        assert_eq!(pfn, Pfn::new(0x12345));
        assert_eq!(pfn.phys(), PhysAddr::new(0x1234_5000));
        assert_eq!(PhysAddr::from_pfn(pfn.add(2)), PhysAddr::new(0x1234_7000));
        assert_eq!(pfn.add(2).sub(2), pfn);
        assert_eq!(pa.checked_add(0x1000), Some(PhysAddr::new(0x1234_6678)));
        assert_eq!(PhysAddr::new(u64::MAX).checked_add(1), None);
        assert!(PhysAddr::ZERO.is_zero());
    }
}
