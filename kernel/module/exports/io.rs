//! MMIO mapping (`ioremap`), x86 I/O port, and write-barrier exports for
//! loadable `.ko` modules (`mm/pgtable/ioremap.rs`, `arch/`).

use crate::export_symbol;

/// Map `len` bytes of MMIO at physical address `phys` (`ioremap`).
///
/// # Safety
/// `[phys, phys + len)` must be valid device MMIO memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioremap(phys: u64, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { crate::mm::pgtable::ioremap::ioremap(phys, len as u64) } {
        Ok(p) => p,
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_ioremap);

/// Map `len` bytes of write-combining MMIO/framebuffer memory at physical
/// address `phys` (`ioremap_wc`).
///
/// # Safety
/// `[phys, phys + len)` must be valid device/framebuffer memory supporting
/// write-combining.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioremap_wc(phys: u64, len: usize) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { crate::mm::pgtable::ioremap::ioremap_wc(phys, len as u64) } {
        Ok(p) => p,
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_ioremap_wc);

/// Unmap MMIO previously returned by `hk_ioremap`.
///
/// # Safety
/// `(virt, len)` must have been returned by `hk_ioremap` and no longer accessed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_iounmap(virt: *mut u8, len: usize) {
    if !virt.is_null() && len > 0 {
        // SAFETY: caller contract.
        unsafe { crate::mm::pgtable::ioremap::iounmap(virt, len as u64) };
    }
}
export_symbol!(hk_iounmap);

/// Read one byte from x86 I/O port `port` (returns `0xff` on non-x86).
///
/// # Safety
/// `port` is a register of the device the calling driver drives, and
/// reading it there has no effect the rest of the kernel relies on not
/// happening.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioport_inb(port: u16) -> u8 {
    // SAFETY: the caller's contract
    unsafe { crate::arch::ioport_inb(port) }
}
export_symbol!(hk_ioport_inb);

/// Write one byte to x86 I/O port `port` (no-op on non-x86).
///
/// # Safety
/// `port` is a register of the device the calling driver drives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_ioport_outb(port: u16, val: u8) {
    // SAFETY: the caller's contract
    unsafe { crate::arch::ioport_outb(port, val) };
}
export_symbol!(hk_ioport_outb);

/// Write memory barrier (`arch::barrier::wmb`).
#[unsafe(no_mangle)]
pub extern "C" fn hk_wmb() {
    crate::arch::barrier::wmb();
}
export_symbol!(hk_wmb);
