//! Memory-mapped device registers (doc/UNSAFE.md rules 2 and 8; Linux
//! readl/writel, Rust-for-Linux `kernel::io::Io`)
//!
//! An [`IoMem`] is a window of device memory: the base and length of an
//! ioremapped region. Every access is volatile, through a raw pointer
//! (never a Rust reference: the device changes the memory and reads may
//! have side effects), at an offset checked against the window and the
//! access width. Making one is the only unsafe step: the caller vouches
//! that the range is the device's registers, mapped as long as the
//! window exists. An [`IoRemap`] owns its mapping and unmaps it when
//! dropped (Linux pci_iounmap at a driver's remove or failed probe).

use core::ptr::{NonNull, read_volatile, write_volatile};

use crate::arch::barrier::{dma_rmb, dma_wmb};
use crate::mm::ioremap::{ioremap, ioremap_wc, iounmap};

/// A mapped register window
///
/// # Invariants
/// `len` bytes at `base` are device memory, mapped while this window or
/// a copy of it exists (one from [`IoMem::ioremap`] for the kernel's
/// life; the one inside an [`IoRemap`] is never copied out).
#[derive(Clone, Copy)]
pub struct IoMem {
    base: NonNull<u8>,
    len: usize,
}

// SAFETY: device memory reached only by volatile accesses at checked
// offsets; ordering between CPUs is the driver's lock's (as in Linux)
unsafe impl Send for IoMem {}
// SAFETY: as above
unsafe impl Sync for IoMem {}

impl IoMem {
    /// The window of `len` bytes at the mapped address `base`
    ///
    /// # Safety
    /// `len` bytes at `base` are device registers, mapped and never
    /// unmapped while this window or a copy of it exists.
    pub const unsafe fn new(base: NonNull<u8>, len: usize) -> Self {
        // INVARIANT: the caller's promise
        Self { base, len }
    }

    /// ioremap `len` bytes of device memory at physical `phys`
    ///
    /// # Safety
    /// [phys, phys + len) is a device's MMIO (a BAR, a firmware-described
    /// register block), not RAM: writes through the window must not
    /// change memory the kernel uses.
    pub unsafe fn ioremap(phys: u64, len: usize) -> Option<Self> {
        // SAFETY: the caller's MMIO range (this fn's contract)
        let p = unsafe { ioremap(phys, len as u64) }.ok()?;
        // SAFETY: ioremap mapped `len` bytes of the caller's MMIO range,
        // and nothing unmaps it
        Some(unsafe { Self::new(NonNull::new(p)?, len) })
    }

    /// Write-combining ioremap of `len` bytes (framebuffers, graphics BARs) at
    /// physical `phys` (Linux `ioremap_wc`).
    ///
    /// # Safety
    /// As [`IoMem::ioremap`]; the target range must support write-combining.
    pub unsafe fn ioremap_wc(phys: u64, len: usize) -> Option<Self> {
        // SAFETY: the caller's MMIO/framebuffer range (this fn's contract)
        let p = unsafe { ioremap_wc(phys, len as u64) }.ok()?;
        // SAFETY: ioremap_wc mapped `len` bytes and nothing unmaps it
        Some(unsafe { Self::new(NonNull::new(p)?, len) })
    }

    /// Bytes in the window
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// The window is empty
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The window's address (for messages and DMA-free identity checks)
    #[inline]
    pub fn addr(&self) -> usize {
        self.base.as_ptr() as usize
    }

    /// The register of type `T` at `off`; panics past the window or if
    /// misaligned (a driver bug: offsets are constants or checked)
    #[inline]
    fn reg<T>(&self, off: usize) -> *mut T {
        let size = core::mem::size_of::<T>();
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        assert!(
            addr.is_multiple_of(core::mem::align_of::<T>())
                && off.is_multiple_of(size)
                && off.checked_add(size).is_some_and(|e| e <= self.len),
            "IoMem: register {off:#x} (addr {addr:#x}, width {size}) outside or misaligned in {:#x}-byte window",
            self.len
        );
        // SAFETY: inside the window and aligned (checked)
        unsafe { self.base.as_ptr().add(off) }.cast::<T>()
    }

    /// The register at `off`, if it is inside the window and aligned
    #[inline]
    fn try_reg<T>(&self, off: usize) -> Option<*mut T> {
        let size = core::mem::size_of::<T>();
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        (addr.is_multiple_of(core::mem::align_of::<T>())
            && off.is_multiple_of(size)
            && off.checked_add(size).is_some_and(|e| e <= self.len))
        .then(|| self.reg::<T>(off))
    }

    /// A sub-window [off, off + len); None if it does not fit
    pub fn sub(&self, off: usize, len: usize) -> Option<Self> {
        if off.checked_add(len)? > self.len {
            return None;
        }
        // SAFETY: inside this window (checked)
        let base = unsafe { NonNull::new_unchecked(self.base.as_ptr().add(off)) };
        // INVARIANT: part of this window, mapped as long as it is
        Some(Self { base, len })
    }

    /// Check that `[off, off + len)` fits inside this window.
    #[inline]
    fn check_range(&self, off: usize, len: usize) {
        assert!(
            off.checked_add(len).is_some_and(|e| e <= self.len),
            "IoMem: range {off:#x}..+{len:#x} outside a {:#x}-byte window",
            self.len
        );
    }

    /// Bulk volatile copy from MMIO `[off, off + dst.len())` into `dst`
    /// (Linux `memcpy_fromio`), using aligned 64-bit transfers where possible.
    pub fn copy_from(&self, off: usize, dst: &mut [u8]) {
        let len = dst.len();
        self.check_range(off, len);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i < len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            dst[i] = unsafe { read_volatile(base.add(off + i)) };
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned MMIO address inside `[off, off + len)`.
            let word = unsafe { read_volatile(base.add(off + i).cast::<u64>()) };
            dst[i..i + 8].copy_from_slice(&word.to_ne_bytes());
            i += 8;
        }
        while i < len {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            dst[i] = unsafe { read_volatile(base.add(off + i)) };
            i += 1;
        }
    }

    /// Bulk volatile copy from `src` into MMIO `[off, off + src.len())`
    /// (Linux `memcpy_toio`), using aligned 64-bit transfers where possible.
    pub fn copy_to(&self, off: usize, src: &[u8]) {
        let len = src.len();
        self.check_range(off, len);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i < len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), src[i]) };
            i += 1;
        }
        while i + 8 <= len {
            let mut b = [0u8; 8];
            b.copy_from_slice(&src[i..i + 8]);
            // SAFETY: 8-byte aligned MMIO address inside `[off, off + len)`.
            unsafe { write_volatile(base.add(off + i).cast::<u64>(), u64::from_ne_bytes(b)) };
            i += 8;
        }
        while i < len {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), src[i]) };
            i += 1;
        }
    }

    /// Bulk volatile byte fill over MMIO `[off, off + len)` (Linux `memset_io`).
    pub fn memset(&self, off: usize, val: u8, len: usize) {
        self.check_range(off, len);
        let word = u64::from_ne_bytes([val; 8]);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i < len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), val) };
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned MMIO address inside `[off, off + len)`.
            unsafe { write_volatile(base.add(off + i).cast::<u64>(), word) };
            i += 8;
        }
        while i < len {
            // SAFETY: `off + i < self.len` verified by `check_range`.
            unsafe { write_volatile(base.add(off + i), val) };
            i += 1;
        }
    }

    /// Bulk volatile 16-bit fill of `count` cells starting at 2-byte aligned `off`
    /// (for VGA text cells and RGB565 scanlines).
    pub fn fill16(&self, off: usize, val: u16, count: usize) {
        let len = count.checked_mul(2).expect("IoMem::fill16 overflow");
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        assert!(
            addr.is_multiple_of(2),
            "IoMem::fill16 misaligned addr {addr:#x} (off {off:#x})"
        );
        self.check_range(off, len);
        let word = u64::from(val)
            | (u64::from(val) << 16)
            | (u64::from(val) << 32)
            | (u64::from(val) << 48);
        let mut i = 0;
        let base = self.base.as_ptr();
        while i + 2 <= len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: 2-byte aligned address inside checked range.
            unsafe { write_volatile(base.add(off + i).cast::<u16>(), val) };
            i += 2;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned address inside checked range.
            unsafe { write_volatile(base.add(off + i).cast::<u64>(), word) };
            i += 8;
        }
        while i + 2 <= len {
            // SAFETY: 2-byte aligned address inside checked range.
            unsafe { write_volatile(base.add(off + i).cast::<u16>(), val) };
            i += 2;
        }
    }

    /// Bulk volatile 32-bit fill of `count` pixels starting at 4-byte aligned `off`
    /// (for XRGB8888/XBGR8888 scanlines).
    pub fn fill32(&self, off: usize, val: u32, count: usize) {
        let len = count.checked_mul(4).expect("IoMem::fill32 overflow");
        let addr = self.base.as_ptr().addr().wrapping_add(off);
        assert!(
            addr.is_multiple_of(4),
            "IoMem::fill32 misaligned addr {addr:#x} (off {off:#x})"
        );
        self.check_range(off, len);
        let word = u64::from(val) | (u64::from(val) << 32);
        let mut i = 0;
        let base = self.base.as_ptr();
        if i + 4 <= len && !(base.addr() + off + i).is_multiple_of(8) {
            // SAFETY: 4-byte aligned address inside checked range.
            unsafe { write_volatile(base.add(off + i).cast::<u32>(), val) };
            i += 4;
        }
        while i + 8 <= len {
            // SAFETY: 8-byte aligned address inside checked range.
            unsafe { write_volatile(base.add(off + i).cast::<u64>(), word) };
            i += 8;
        }
        if i + 4 <= len {
            // SAFETY: 4-byte aligned address inside checked range.
            unsafe { write_volatile(base.add(off + i).cast::<u32>(), val) };
        }
    }

    /// Overlap-safe volatile copy of `len` bytes within this MMIO window
    /// (`[src_off..src_off+len)` -> `[dst_off..dst_off+len)`), using aligned
    /// 64-bit transfers when source and destination share 8-byte alignment.
    pub fn copy_within(&self, src_off: usize, dst_off: usize, len: usize) {
        self.check_range(src_off, len);
        self.check_range(dst_off, len);
        if len == 0 || src_off == dst_off {
            return;
        }
        let base = self.base.as_ptr();
        let aligned8 = (base.addr() + src_off) % 8 == (base.addr() + dst_off) % 8;
        if dst_off < src_off {
            let mut i = 0;
            if aligned8 {
                while i < len && !(base.addr() + dst_off + i).is_multiple_of(8) {
                    // SAFETY: both offsets verified within `self.len`.
                    unsafe {
                        let b = read_volatile(base.add(src_off + i));
                        write_volatile(base.add(dst_off + i), b);
                    }
                    i += 1;
                }
                while i + 8 <= len {
                    // SAFETY: both pointers are 8-byte aligned and within `self.len`.
                    unsafe {
                        let w = read_volatile(base.add(src_off + i).cast::<u64>());
                        write_volatile(base.add(dst_off + i).cast::<u64>(), w);
                    }
                    i += 8;
                }
            }
            while i < len {
                // SAFETY: both offsets verified within `self.len`.
                unsafe {
                    let b = read_volatile(base.add(src_off + i));
                    write_volatile(base.add(dst_off + i), b);
                }
                i += 1;
            }
        } else {
            let mut rem = len;
            if aligned8 {
                while rem > 0 && !(base.addr() + dst_off + rem).is_multiple_of(8) {
                    rem -= 1;
                    // SAFETY: both offsets verified within `self.len`.
                    unsafe {
                        let b = read_volatile(base.add(src_off + rem));
                        write_volatile(base.add(dst_off + rem), b);
                    }
                }
                while rem >= 8 {
                    rem -= 8;
                    // SAFETY: both pointers are 8-byte aligned and within `self.len`.
                    unsafe {
                        let w = read_volatile(base.add(src_off + rem).cast::<u64>());
                        write_volatile(base.add(dst_off + rem).cast::<u64>(), w);
                    }
                }
            }
            while rem > 0 {
                rem -= 1;
                // SAFETY: both offsets verified within `self.len`.
                unsafe {
                    let b = read_volatile(base.add(src_off + rem));
                    write_volatile(base.add(dst_off + rem), b);
                }
            }
        }
    }
}

macro_rules! access {
    ($(
        $t:ty:
            $read:ident, $write:ident,
            $try_read:ident, $try_write:ident,
            $read_relaxed:ident, $write_relaxed:ident,
            $try_read_relaxed:ident, $try_write_relaxed:ident
    );* $(;)?) => {
        impl IoMem {$(
            /// Ordered volatile read of the register at `off` (Linux `readb`/`readw`/`readl`/`readq`;
            /// panics outside). Issues a DMA read barrier after the load.
            #[inline]
            pub fn $read(&self, off: usize) -> $t {
                // SAFETY: an aligned register inside the mapped window
                let v = unsafe { read_volatile(self.reg::<$t>(off)) };
                dma_rmb();
                v
            }

            /// Ordered volatile write of the register at `off` (Linux `writeb`/`writew`/`writel`/`writeq`;
            /// panics outside). Issues a DMA write barrier before the store.
            #[inline]
            pub fn $write(&self, off: usize, v: $t) {
                dma_wmb();
                // SAFETY: as above
                unsafe { write_volatile(self.reg::<$t>(off), v) }
            }

            /// Ordered register read at `off`, or `None` outside the window
            #[inline]
            pub fn $try_read(&self, off: usize) -> Option<$t> {
                // SAFETY: as above (checked by try_reg)
                let v = self.try_reg::<$t>(off).map(|p| unsafe { read_volatile(p) })?;
                dma_rmb();
                Some(v)
            }

            /// Ordered register write at `off`; `false` (nothing written) outside the window
            #[inline]
            pub fn $try_write(&self, off: usize, v: $t) -> bool {
                match self.try_reg::<$t>(off) {
                    Some(p) => {
                        dma_wmb();
                        // SAFETY: as above (checked by try_reg)
                        unsafe { write_volatile(p, v) };
                        true
                    }
                    None => false,
                }
            }

            /// Relaxed volatile read of the register at `off` (Linux `read*_relaxed`;
            /// no DMA memory barrier, panics outside)
            #[inline]
            pub fn $read_relaxed(&self, off: usize) -> $t {
                // SAFETY: an aligned register inside the mapped window
                unsafe { read_volatile(self.reg::<$t>(off)) }
            }

            /// Relaxed volatile write of the register at `off` (Linux `write*_relaxed`;
            /// no DMA memory barrier, panics outside)
            #[inline]
            pub fn $write_relaxed(&self, off: usize, v: $t) {
                // SAFETY: as above
                unsafe { write_volatile(self.reg::<$t>(off), v) }
            }

            /// Relaxed register read at `off`, or `None` outside the window
            #[inline]
            pub fn $try_read_relaxed(&self, off: usize) -> Option<$t> {
                // SAFETY: as above (checked by try_reg)
                self.try_reg::<$t>(off).map(|p| unsafe { read_volatile(p) })
            }

            /// Relaxed register write at `off`; `false` (nothing written) outside the window
            #[inline]
            pub fn $try_write_relaxed(&self, off: usize, v: $t) -> bool {
                match self.try_reg::<$t>(off) {
                    Some(p) => {
                        // SAFETY: as above (checked by try_reg)
                        unsafe { write_volatile(p, v) };
                        true
                    }
                    None => false,
                }
            }
        )*}
    };
}

access! {
    u8:  read8,  write8,  try_read8,  try_write8,  read8_relaxed,  write8_relaxed,  try_read8_relaxed,  try_write8_relaxed;
    u16: read16, write16, try_read16, try_write16, read16_relaxed, write16_relaxed, try_read16_relaxed, try_write16_relaxed;
    u32: read32, write32, try_read32, try_write32, read32_relaxed, write32_relaxed, try_read32_relaxed, try_write32_relaxed;
    u64: read64, write64, try_read64, try_write64, read64_relaxed, write64_relaxed, try_read64_relaxed, try_write64_relaxed;
}

/// A register window that owns its ioremap and unmaps it when dropped
/// (Linux pci_ioremap_bar / iounmap; Rust-for-Linux `io::mem::IoMem`,
/// whose drop iounmaps)
///
/// # Invariants
/// `io` is the whole mapping `ioremap` returned, owned by this value
/// alone: it is never copied out, so no window into it outlives `self`.
pub struct IoRemap {
    io: IoMem,
}

impl IoRemap {
    /// ioremap `len` bytes of device memory at physical `phys`
    ///
    /// # Safety
    /// As [`IoMem::ioremap`].
    pub unsafe fn new(phys: u64, len: usize) -> Option<Self> {
        // SAFETY: the caller's MMIO range (this fn's contract)
        let p = unsafe { ioremap(phys, len as u64) }.ok()?;
        // SAFETY: ioremap mapped `len` bytes of the caller's MMIO range;
        // `drop` unmaps it once no window into it is left
        let io = unsafe { IoMem::new(NonNull::new(p)?, len) };
        // INVARIANT: the whole mapping, kept private
        Some(Self { io })
    }

    /// Write-combining ioremap of `len` bytes at physical `phys`, unmapped on drop.
    ///
    /// # Safety
    /// As [`IoMem::ioremap_wc`].
    pub unsafe fn new_wc(phys: u64, len: usize) -> Option<Self> {
        // SAFETY: the caller's MMIO/framebuffer range (this fn's contract)
        let p = unsafe { ioremap_wc(phys, len as u64) }.ok()?;
        // SAFETY: ioremap_wc mapped `len` bytes; `drop` unmaps it
        let io = unsafe { IoMem::new(NonNull::new(p)?, len) };
        // INVARIANT: the whole mapping, kept private
        Some(Self { io })
    }

    /// Bytes in the mapped window
    #[inline]
    pub fn len(&self) -> usize {
        self.io.len()
    }

    /// Whether the mapped window is empty
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.io.is_empty()
    }

    /// Ordered volatile read of the 8-bit register at `off` (panics outside)
    #[inline]
    pub fn read8(&self, off: usize) -> u8 {
        self.io.read8(off)
    }

    /// Ordered volatile write of the 8-bit register at `off` (panics outside)
    #[inline]
    pub fn write8(&self, off: usize, v: u8) {
        self.io.write8(off, v)
    }

    /// Ordered volatile read of the 16-bit register at `off` (panics outside)
    #[inline]
    pub fn read16(&self, off: usize) -> u16 {
        self.io.read16(off)
    }

    /// Ordered volatile write of the 16-bit register at `off` (panics outside)
    #[inline]
    pub fn write16(&self, off: usize, v: u16) {
        self.io.write16(off, v)
    }

    /// Ordered volatile read of the 32-bit register at `off` (panics outside)
    #[inline]
    pub fn read32(&self, off: usize) -> u32 {
        self.io.read32(off)
    }

    /// Ordered volatile write of the 32-bit register at `off` (panics outside)
    #[inline]
    pub fn write32(&self, off: usize, v: u32) {
        self.io.write32(off, v)
    }

    /// Ordered volatile read of the 64-bit register at `off` (panics outside)
    #[inline]
    pub fn read64(&self, off: usize) -> u64 {
        self.io.read64(off)
    }

    /// Ordered volatile write of the 64-bit register at `off` (panics outside)
    #[inline]
    pub fn write64(&self, off: usize, v: u64) {
        self.io.write64(off, v)
    }

    /// Relaxed volatile read of the 32-bit register at `off` (panics outside)
    #[inline]
    pub fn read32_relaxed(&self, off: usize) -> u32 {
        self.io.read32_relaxed(off)
    }

    /// Relaxed volatile write of the 32-bit register at `off` (panics outside)
    #[inline]
    pub fn write32_relaxed(&self, off: usize, v: u32) {
        self.io.write32_relaxed(off, v)
    }
}

impl Drop for IoRemap {
    fn drop(&mut self) {
        // SAFETY: the mapping `ioremap` returned for `len` bytes, owned
        // by this value alone (type invariant): with it dropping, no
        // window into it is left
        unsafe { iounmap(self.io.base.as_ptr(), self.io.len as u64) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bulk_copy_memset_and_fills() {
        let mut backing = [0u8; 64];
        // SAFETY: `backing` lives for the duration of this test.
        let io = unsafe { IoMem::new(NonNull::new(backing.as_mut_ptr()).unwrap(), backing.len()) };

        // Unaligned copy_to + copy_from spanning head, 8-byte body, and tail
        let src: [u8; 23] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
        io.copy_to(3, &src);
        let mut out = [0u8; 23];
        io.copy_from(3, &mut out);
        assert_eq!(out, src);

        // Unaligned memset
        io.memset(5, 0xAB, 19);
        assert_eq!(&backing[5..24], &[0xAB; 19]);
        assert_eq!(backing[4], src[1]);
        assert_eq!(backing[24], src[21]);

        // fill16 (unaligned to 8 bytes)
        io.fill16(2, 0x0720, 11);
        for k in 0..11 {
            assert_eq!(io.read16(2 + k * 2), 0x0720);
        }

        // fill32 (unaligned to 8 bytes)
        io.fill32(4, 0x1122_3344, 7);
        for k in 0..7 {
            assert_eq!(io.read32(4 + k * 4), 0x1122_3344);
        }
    }

    #[test]
    fn copy_within_overlapping_forward_and_backward() {
        let mut backing = [0u8; 64];
        for (i, b) in backing.iter_mut().enumerate() {
            *b = i as u8;
        }
        // SAFETY: `backing` lives for the duration of this test.
        let io = unsafe { IoMem::new(NonNull::new(backing.as_mut_ptr()).unwrap(), backing.len()) };

        // Forward overlapping (scroll up), 8-byte aligned delta
        io.copy_within(16, 8, 32);
        let expected_fwd: [u8; 32] = core::array::from_fn(|i| (16 + i) as u8);
        assert_eq!(&backing[8..40], &expected_fwd);

        // Reset and test backward overlapping (scroll down), unaligned delta
        for (i, b) in backing.iter_mut().enumerate() {
            *b = i as u8;
        }
        io.copy_within(5, 10, 29);
        let expected_bwd: [u8; 29] = core::array::from_fn(|i| (5 + i) as u8);
        assert_eq!(&backing[10..39], &expected_bwd);
    }

    #[test]
    fn ordered_and_relaxed_accessors() {
        let mut backing = [0u64; 4];
        let ptr = backing.as_mut_ptr().cast::<u8>();
        let len = core::mem::size_of_val(&backing);
        // SAFETY: `backing` is 8-byte aligned and lives for the duration of this test.
        let io = unsafe { IoMem::new(NonNull::new(ptr).unwrap(), len) };

        io.write8(1, 0xAB);
        assert_eq!(io.read8(1), 0xAB);
        assert_eq!(io.read8_relaxed(1), 0xAB);
        io.write8_relaxed(2, 0xCD);
        assert_eq!(io.try_read8(2), Some(0xCD));
        assert_eq!(io.try_read8_relaxed(len), None);
        assert!(!io.try_write8_relaxed(len, 1));

        io.write16(4, 0x1234);
        assert_eq!(io.read16(4), 0x1234);
        io.write16_relaxed(6, 0x5678);
        assert_eq!(io.read16_relaxed(6), 0x5678);
        assert_eq!(io.try_read16_relaxed(5), None);

        io.write32(8, 0xDEAD_BEEF);
        assert_eq!(io.read32(8), 0xDEAD_BEEF);
        io.write32_relaxed(12, 0xCAFE_BABE);
        assert_eq!(io.read32_relaxed(12), 0xCAFE_BABE);
        assert!(!io.try_write32(10, 0));

        io.write64(16, 0x0123_4567_89AB_CDEF);
        assert_eq!(io.read64(16), 0x0123_4567_89AB_CDEF);
        io.write64_relaxed(24, 0xFEDC_BA98_7654_3210);
        assert_eq!(io.read64_relaxed(24), 0xFEDC_BA98_7654_3210);
        assert_eq!(io.try_read64(28), None);
    }
}
