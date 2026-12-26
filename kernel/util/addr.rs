//! Addresses that become pointers (doc/UNSAFE.md rule 7)
//!
//! Some addresses are integers because that is what the machine keeps:
//! a stack top the context switch loads, a fixed address the boot
//! tables map. Each kind is turned into a pointer by its fn here and
//! nowhere else (an arch has its own for the per-CPU base register and
//! for a user address its instructions take, doc/UNSAFE.md rule 7), so
//! every integer-to-pointer conversion outside the direct map, ioremap
//! and the per-CPU areas (`phys_to_virt`, `ioremap`,
//! `cpu::PerCpu::at`) is one of these calls. They only convert: what
//! the pointer may be used for is the dereferencing code's to argue.

/// A pointer to the kernel stack address `addr`: a stack top kept in
/// the `Task` or the per-CPU data for the context switch and the entry
/// code, or a saved stack or frame pointer register
#[inline]
pub fn kstack<T>(addr: u64) -> *mut T {
    core::ptr::with_exposed_provenance_mut(addr as usize)
}

/// A pointer to the fixed kernel virtual address `addr`: a device
/// window of the boot page tables, or the image's alias of a physical
/// address
#[inline]
pub const fn fixed<T>(addr: usize) -> *mut T {
    core::ptr::with_exposed_provenance_mut(addr)
}
