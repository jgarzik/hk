//! Memory Management subsystem
//!
//! Handles virtual memory areas (VMAs), mmap/munmap syscalls, and
//! demand paging for user processes.

pub mod addr;
pub mod alloc;
pub mod cache;
#[cfg(feature = "mmcheck")]
pub mod check;
pub mod dma;
pub mod memcontrol;
pub mod mm_types;
pub mod pgtable;
pub mod reclaim;
pub mod vma;

pub use addr::{
    PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, Pfn, PhysAddr, offset_in_page, page_align, page_align_down,
};
pub(in crate::mm) use mm_types::OomReapLink;
pub use mm_types::{
    Mm, MmRef, current_mm, dup_mm, exit_task_mm, get_task_mm, get_task_mm_users, mm_alloc,
    mmget_not_zero, mmlist, prepare_for_swap_entries,
};
pub use reclaim::swap::swap_entry::SwapEntry;
pub use reclaim::swap::swapfile::{sys_swapoff, sys_swapon};
pub use vma::map::{
    MAX_MAP_COUNT, MM_CTLS, MMAP_MIN_ADDR, MmLayout, NewVma, STACK_GUARD_GAP, VmaMap, check_fixed,
    hint_ok, mmap_base,
};
pub use vma::{Prot, VmFlags, Vma};

// User address space layout (doc/MEMORY.md): image at its link address
// (PIE at ELF_ET_DYN_BASE), brk after it, mmap top-down from below the
// stack gap, stack at STACK_TOP

pub use crate::arch::paging::{ELF_ET_DYN_BASE, STACK_TOP, TASK_SIZE};

/// Run `f` with task flag `flag` (PF_MEMALLOC, PF_MEMALLOC_NOIO) set,
/// restoring it after (Linux memalloc_noreclaim_save / memalloc_noio_save)
pub fn memalloc_scope<R>(flag: u32, f: impl FnOnce() -> R) -> R {
    let me = crate::task::current::current();
    let had = me.has_flag(flag);
    me.set_flag(flag);
    let r = f();
    if !had {
        me.clear_flag(flag);
    }
    r
}
