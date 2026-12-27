//! Kernel library: data structures, types and parsers with no
//! subsystem of their own (Linux lib/, include/linux; `lib` itself is a name Rust reserves
//! for crate roots)

pub mod addr;
pub mod bitmap;
pub mod bytes;
pub mod cpumask;
pub mod elf;
pub mod error;
pub mod errseq;
pub mod group_cpus;
pub mod hash;
pub mod hlist_bl;
pub mod hlist_nulls;
pub mod id_batch;
pub mod ida;
pub mod idr;
pub mod jhash;
pub mod kalloc;
pub mod kfifo;
pub mod klist;
pub mod kmem;
pub mod kstrtox;
pub mod list;
pub mod percpu_alloc;
pub mod percpu_counter;
pub mod percpu_ref;
pub mod pod;
pub mod ratelimit;
pub mod rbtree;
pub mod rcuhlist;
pub mod rculist;
pub mod rcuslots;
pub mod refcount;
pub mod scope;
pub mod seg;
pub mod siphash;
pub mod smallvec;
pub mod string;
pub mod win_minmax;
pub mod xarray;

/// Recover a `NonNull<T>` to an enclosing struct from a pointer to one of its
/// embedded fields at byte offset `offset` (Linux `container_of`).
///
/// # Safety
/// `field` must point to the field at byte offset `offset` inside a live,
/// validly aligned allocation of `T`.
#[inline]
pub unsafe fn container_of<T>(field: *const u8, offset: usize) -> core::ptr::NonNull<T> {
    // SAFETY: caller guarantees `field` lies at byte offset `offset` inside a
    // live `T` allocation, so subtracting `offset` yields a valid, non-null `T`
    // pointer.
    unsafe { core::ptr::NonNull::new_unchecked(field.sub(offset).cast::<T>().cast_mut()) }
}

/// Clamp `index` to `0` under speculative execution when `index >= size`
/// (Linux `array_index_nospec`, Spectre v1 mitigation).
///
/// Callers must still bounds-check `index < size` before indexing; this helper
/// ensures that even if the CPU mispredicts the bounds branch, any speculative
/// load uses index `0` instead of an out-of-bounds offset.
#[inline(always)]
pub fn array_index_nospec(index: usize, size: usize) -> usize {
    index & crate::arch::barrier::array_index_mask_nospec(index, size)
}
