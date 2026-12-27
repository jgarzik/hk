//! Physical and kernel memory allocation
//!
//! Frame allocation, buddy page allocator, NUMA topology, `struct page`,
//! zone/node descriptors, slab/heap allocators, vmalloc, vmapped kernel stacks,
//! page fragments, VM statistics, and allocation fault injection.

pub mod fault_inject;
pub mod folio;
pub(crate) mod frame_alloc;
pub(crate) mod heap;
pub mod memblock;
pub mod numa;
pub mod page;
pub mod page_alloc;
pub mod page_frag;
pub mod pgdat;
pub mod slab;
pub mod sparse;
pub mod vmalloc;
pub mod vmstack;
pub mod vmstat;
