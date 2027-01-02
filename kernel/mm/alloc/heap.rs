//! Kernel heap: the global allocator
//!
//! Before the page allocator exists, allocations come from a small
//! static boot arena (a first-fit linked-list allocator in the kernel
//! image's bss); from then on from the slab allocator (`mm::alloc::slab`
//! kmalloc), falling back as Linux kvmalloc does to `mm::alloc::vmalloc` for
//! what the slab cannot serve: a block larger than its biggest page
//! order, or a multi-page one it found no contiguous pages for. The
//! fallback needs a context that may sleep; an atomic caller gets the
//! slab's failure. An allocation with no error path (all but those of
//! a `util::kalloc::may_fail` scope) is `Gfp::NOFAIL`: where it may
//! sleep it waits for memory, the OOM killer included, instead of
//! returning the null block that panics. Memory is freed to whichever
//! gave it (by address).
//! The arena's lock is an `IrqSpinlock` leaf, like the slab locks, so
//! the heap is IRQ-safe; vmalloc frees from interrupts are deferred.
//! A vmalloc block is not physically contiguous: heap memory handed to
//! a device must come from the DMA API (`mm::dma` asserts), or from
//! [`kzalloc`], which has no fallback (skb heads and fragments).

use crate::mm::PAGE_SIZE;
use crate::mm::alloc::page_alloc::Gfp;
use crate::sync::IrqSpinlock;
use ::core::alloc::{GlobalAlloc, Layout};

/// Minimum allocation block size (must be at least size of usize for back-pointer)
const MIN_BLOCK_SIZE: usize = 16;

/// Heap block header (stored at the start of each free block)
#[repr(C)]
struct Block {
    /// Total size of this block (including header)
    size: usize,
    /// Next free block in the list
    next: Option<*mut Block>,
}

/// Simple linked-list heap allocator
///
/// Uses IrqSpinlock to disable interrupts while holding the lock,
/// preventing deadlock if an interrupt handler needs to allocate.
///
/// Memory layout for allocated blocks:
/// ```text
/// +----------------+--------+-----------------+
/// | Block header   | Align  | User data       |
/// | (size, unused) | gap    | (returned ptr)  |
/// +----------------+--------+-----------------+
/// ^                         ^
/// block_start               aligned_start (returned to user)
/// ```
///
/// We store block_start at (aligned_start - sizeof(usize)) so dealloc can find it.
pub struct HeapAllocator {
    inner: IrqSpinlock<HeapAllocatorInner>,
}

struct HeapAllocatorInner {
    /// Head of free list
    free_list: Option<*mut Block>,
    /// Start of heap
    heap_start: usize,
    /// End of heap
    heap_end: usize,
    /// Bytes in free blocks
    free_bytes: usize,
}

impl HeapAllocator {
    /// Create a new uninitialized heap allocator
    pub const fn new() -> Self {
        Self {
            inner: IrqSpinlock::new(HeapAllocatorInner {
                free_list: None,
                heap_start: 0,
                heap_end: 0,
                free_bytes: 0,
            }),
        }
    }

    /// Initialize the heap with the `size` bytes at `start`
    ///
    /// # Safety
    /// The memory region must be valid and not used elsewhere, and
    /// `start` a pointer to all of it.
    pub unsafe fn init(&self, start: *mut u8, size: usize) {
        let mut inner = self.inner.lock();
        // Up to the grain, the size cut by as much, then down to it
        let pad = start.align_offset(GRAIN).min(size);
        let size = (size - pad) & !(GRAIN - 1);
        inner.heap_start = start.addr() + pad;
        inner.heap_end = inner.heap_start + size;

        // Create initial free block spanning entire heap
        // SAFETY: caller guarantees `[start, start + size)` is valid,
        // writable, and exclusively owned by this allocator; `pad`
        // stays inside it and aligns the block to `GRAIN` (>=
        // align_of::<Block>()).
        let block = unsafe { start.byte_add(pad).cast::<Block>() };
        // SAFETY: as above
        unsafe {
            (*block).size = size;
            (*block).next = None;
        }
        inner.free_list = Some(block);
        inner.free_bytes = size;
    }

    /// Bytes allocated (block headers and alignment included)
    pub fn used_bytes(&self) -> usize {
        let inner = self.inner.lock();
        inner.heap_end - inner.heap_start - inner.free_bytes
    }
}

/// Block granularity: every block starts and ends 16-byte aligned so
/// headers of split remainders are aligned
const GRAIN: usize = 16;
const HDR: usize = core::mem::size_of::<Block>();
/// The back pointer to its block below every allocation
const BACK: usize = core::mem::size_of::<*mut Block>();

/// `n` rounded up to `a`, a power of two, returning `None` on overflow.
const fn checked_round_up(n: usize, a: usize) -> Option<usize> {
    match n.checked_add(a - 1) {
        Some(v) => Some(v & !(a - 1)),
        None => None,
    }
}

// SAFETY: `HeapAllocator` serializes all free-list accesses with an
// `IrqSpinlock`, returns properly aligned non-overlapping blocks from its
// owned arena, and returns null on OOM.
unsafe impl GlobalAlloc for HeapAllocator {
    /// First fit over an address-ordered free list; a block is split
    /// only if the remainder can hold a header and a minimal block,
    /// otherwise the whole block is used (no bytes are ever lost)
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut inner = self.inner.lock();
        let size = layout.size().max(MIN_BLOCK_SIZE);
        let align = layout.align().max(core::mem::align_of::<usize>());
        let mut prev: Option<*mut Block> = None;
        let mut current = inner.free_list;
        while let Some(block) = current {
            // SAFETY: every node on `inner.free_list` is a `GRAIN`-aligned
            // free `Block` inside the owned arena, exclusively accessed
            // under `self.inner`; split remainders and back-pointers stay
            // within `[start, start + bsize)`.
            unsafe {
                let start = block.addr();
                let bsize = (*block).size;
                let Some(aligned) = start
                    .checked_add(HDR + BACK)
                    .and_then(|v| checked_round_up(v, align))
                else {
                    return core::ptr::null_mut();
                };
                let Some(used) = (aligned - start)
                    .checked_add(size)
                    .and_then(|v| checked_round_up(v, GRAIN))
                else {
                    return core::ptr::null_mut();
                };
                if bsize >= used {
                    let next = (*block).next;
                    let link = if bsize - used >= HDR + MIN_BLOCK_SIZE {
                        let rest = block.byte_add(used);
                        (*rest).size = bsize - used;
                        (*rest).next = next;
                        (*block).size = used;
                        Some(rest)
                    } else {
                        next
                    };
                    match prev {
                        Some(p) => (*p).next = link,
                        None => inner.free_list = link,
                    }
                    // The block's own pointer, kept just below what
                    // is handed out: `dealloc` finds the block by it
                    let user = block.cast::<u8>().byte_add(aligned - start);
                    user.cast::<*mut Block>().sub(1).write(block);
                    inner.free_bytes -= (*block).size;
                    return user;
                }
                prev = current;
                current = (*block).next;
            }
        }
        core::ptr::null_mut()
    }

    /// Return a block to the address-ordered free list and merge it with
    /// adjacent free neighbours, so freed memory does not fragment
    /// forever
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let mut inner = self.inner.lock();
        // SAFETY: `ptr` was returned by `Self::alloc`, which stored the
        // `Block`'s pointer immediately before `ptr`; `self.inner`
        // serializes free-list traversal and adjacent-block coalescing.
        unsafe {
            let block = ptr.cast::<*mut Block>().sub(1).read();
            let start = block.addr();
            inner.free_bytes += (*block).size;
            let mut prev: Option<*mut Block> = None;
            let mut cur = inner.free_list;
            while let Some(c) = cur {
                if c.addr() > start {
                    break;
                }
                prev = cur;
                cur = (*c).next;
            }
            (*block).next = cur;
            if let Some(c) = cur
                && start + (*block).size == c.addr()
            {
                (*block).size += (*c).size;
                (*block).next = (*c).next;
            }
            match prev {
                Some(p) if p.addr() + (*p).size == start => {
                    (*p).size += (*block).size;
                    (*p).next = (*block).next;
                }
                Some(p) => (*p).next = Some(block),
                None => inner.free_list = Some(block),
            }
        }
    }
}

// SAFETY: all mutable allocator state is protected by `self.inner`
// (`IrqSpinlock`).
unsafe impl Sync for HeapAllocator {}

/// Boot arena size: what boot allocates before the page allocator is up
/// (cmdline, early device tree and console state), with ample margin
const ARENA_SIZE: usize = 256 * 1024;

#[repr(C, align(4096))]
struct ArenaBuf(core::cell::UnsafeCell<[u8; ARENA_SIZE]>);

// SAFETY: handed to the arena allocator once, which serializes access
unsafe impl Sync for ArenaBuf {}

static ARENA_BUF: ArenaBuf = ArenaBuf(core::cell::UnsafeCell::new([0; ARENA_SIZE]));

/// The block came from the boot arena (its static bounds: no lock)
fn in_arena(p: *mut u8) -> bool {
    let base = ARENA_BUF.0.get().addr();
    (base..base + ARENA_SIZE).contains(&p.addr())
}

/// The global allocator: boot arena, then slab
pub struct KernelAlloc {
    arena: HeapAllocator,
    /// Set once the page allocator is up (Release; read Acquire)
    slab: core::sync::atomic::AtomicBool,
    /// The arena is set up: by the first allocation, and every other
    /// caller waits until it is done (a `Once`, so that no early
    /// caller sees the arena half made)
    init: spin::Once<()>,
}

impl KernelAlloc {
    pub const fn new() -> Self {
        Self {
            arena: HeapAllocator::new(),
            slab: core::sync::atomic::AtomicBool::new(false),
            init: spin::Once::new(),
        }
    }

    fn arena(&self) -> &HeapAllocator {
        self.init.call_once(|| {
            // SAFETY: the buffer is used by this arena only, set up once
            unsafe { self.arena.init(ARENA_BUF.0.get().cast(), ARENA_SIZE) };
        });
        &self.arena
    }

    /// The page allocator is up: new allocations come from slab
    pub fn slab_ready(&self) {
        self.slab.store(true, core::sync::atomic::Ordering::Release);
    }

    /// Bytes still allocated from the boot arena
    pub fn arena_used(&self) -> usize {
        self.arena().used_bytes()
    }
}

/// Largest block the slab serves (its biggest page order)
const SLAB_MAX: usize = (PAGE_SIZE as usize) << crate::mm::alloc::page_alloc::MAX_ORDER;

/// kvmalloc: the slab, else vmalloc for a block it cannot serve (Linux
/// kvmalloc_node). `gfp` is `Gfp::NOFAIL` for an allocation with no
/// error path, else empty. Where vmalloc can step in (more than a
/// page, of no more than page alignment), the contiguous attempt does
/// not insist, whatever `gfp` says: one round of reclaim, no OOM kill,
/// no warning (Linux kmalloc_gfp_adjust: __GFP_NORETRY | __GFP_NOWARN,
/// and no __GFP_NOFAIL); vmalloc's single pages then get `gfp`.
fn kvmalloc(layout: Layout, gfp: Gfp) -> *mut u8 {
    let (size, align) = (layout.size(), layout.align());
    let fallback = size > PAGE_SIZE as usize && align <= PAGE_SIZE as usize;
    if size <= SLAB_MAX {
        let gfp = if fallback {
            Gfp::NORETRY | Gfp::NOWARN
        } else {
            gfp
        };
        let p = crate::mm::alloc::slab::kmalloc(size, align, gfp);
        if !p.is_null() || !fallback {
            return p;
        }
    }
    if !fallback {
        return core::ptr::null_mut();
    }
    crate::mm::alloc::vmalloc::alloc(size, gfp)
}

/// What the global allocator adds to the heap's GFP: `Gfp::NOFAIL`,
/// unless the allocation has an error path (`util::kalloc::may_fail`:
/// the `try_*` forms and `util::kmem`). `Box::new`, a `Vec` or a map
/// growing and all else that reaches the allocator panics on a null
/// block, so in a context that may sleep it does not get one (Linux
/// __GFP_NOFAIL). The block is small (a slab of a few pages at most,
/// or single pages through vmalloc), as Linux asks of NOFAIL.
fn alloc_gfp() -> Gfp {
    if crate::util::kalloc::in_may_fail() {
        Gfp::empty()
    } else {
        Gfp::NOFAIL
    }
}

/// `size` zeroed bytes of physically contiguous memory (Linux kzalloc),
/// which a device may be given: never from vmalloc, so None when the slab
/// has no such block. Under `with_gfp`'s GFP; failslab's, as the heap's
/// other fallible allocations. Not for `size` 0. Give it back to
/// [`kfree`].
pub fn kzalloc(size: usize) -> Option<core::ptr::NonNull<u8>> {
    if size == 0 || size > SLAB_MAX {
        return None;
    }
    crate::util::kmem::inject().ok()?;
    let p = if cfg!(test) {
        // SAFETY: not of size 0
        unsafe { alloc::alloc::alloc(Layout::array::<u8>(size).ok()?) }
    } else {
        crate::sync::lockdep::might_alloc(size, 1);
        crate::mm::alloc::slab::kmalloc(size, 1, Gfp::empty())
    };
    let p = core::ptr::NonNull::new(p)?;
    // SAFETY: `size` bytes, just allocated for us
    unsafe { p.write_bytes(0, size) };
    Some(p)
}

/// Free what [`kzalloc`] returned
///
/// # Safety
/// `p` came from `kzalloc(size)`, is freed once and used no more.
pub unsafe fn kfree(p: core::ptr::NonNull<u8>, size: usize) {
    if cfg!(test) {
        // SAFETY: `kzalloc` took it from here with this layout, which was
        // valid then
        unsafe {
            let l = Layout::from_size_align_unchecked(size, 1);
            alloc::alloc::dealloc(p.as_ptr(), l);
        }
    } else {
        // SAFETY: `kzalloc(size)` took it from `slab::kmalloc(size, 1)`;
        // freed once and used no more (the caller's contract)
        unsafe { crate::mm::alloc::slab::kfree(p.as_ptr(), size, 1) };
    }
}

// SAFETY: `KernelAlloc` delegates to synchronized allocators (boot arena,
// slab, or vmalloc) and routes `dealloc`/`realloc` to the allocator that
// owns `ptr`.
unsafe impl GlobalAlloc for KernelAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // A block `util::kalloc` reserved for this allocation
        if let Some(p) = crate::util::kalloc::take_reserved(layout) {
            return p;
        }
        crate::sync::lockdep::might_alloc(layout.size(), layout.align());
        if self.slab.load(core::sync::atomic::Ordering::Acquire) {
            kvmalloc(layout, alloc_gfp())
        } else {
            // SAFETY: `self.arena()` initializes the boot arena once before
            // delegating to `HeapAllocator::alloc`.
            unsafe { self.arena().alloc(layout) }
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if in_arena(ptr) {
            // SAFETY: `in_arena(ptr)` guarantees `ptr` came from `self.arena`.
            unsafe { self.arena.dealloc(ptr, layout) };
        } else if crate::mm::alloc::vmalloc::contains(ptr as u64) {
            // SAFETY: `ptr` came from `kvmalloc(layout)`, whose vmalloc
            // block it is; freed once (GlobalAlloc::dealloc's contract)
            unsafe { crate::mm::alloc::vmalloc::free(ptr, layout.size()) };
        } else {
            // SAFETY: not the arena's and not vmalloc's, so `alloc`
            // took it from `slab::kmalloc` with this layout; freed once
            // (GlobalAlloc::dealloc's contract)
            unsafe { crate::mm::alloc::slab::kfree(ptr, layout.size(), layout.align()) };
        }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        if crate::mm::alloc::vmalloc::contains(ptr as u64) {
            // Same pages: in place
            if layout.size().div_ceil(PAGE_SIZE as usize) == new.div_ceil(PAGE_SIZE as usize) {
                return ptr;
            }
        } else if !in_arena(ptr) && crate::mm::alloc::slab::fits(layout.size(), new, layout.align())
        {
            return ptr;
        }
        // SAFETY: as GlobalAlloc::realloc requires of the caller
        unsafe {
            let new_layout = Layout::from_size_align_unchecked(new, layout.align());
            let p = self.alloc(new_layout);
            if !p.is_null() {
                core::ptr::copy_nonoverlapping(ptr, p, layout.size().min(new));
                self.dealloc(ptr, layout);
            }
            p
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(16))]
    struct Arena([u8; 64 * 1024]);

    #[test]
    fn frees_coalesce() {
        let mut arena = Box::new(Arena([0; 64 * 1024]));
        let h = HeapAllocator::new();
        // SAFETY: `arena` is 16-byte aligned, writable, and outlives `h`.
        unsafe { h.init(arena.0.as_mut_ptr(), arena.0.len()) };
        let big = Layout::from_size_align(60 * 1024, 8).unwrap();
        let mut ptrs = std::vec::Vec::new();
        for i in 0..200 {
            let l = Layout::from_size_align(16 + (i % 7) * 40, 8 << (i % 3)).unwrap();
            // SAFETY: `h` was initialized above with valid memory.
            let p = unsafe { h.alloc(l) };
            assert!(!p.is_null());
            assert_eq!(p as usize % l.align(), 0);
            ptrs.push((p, l));
        }
        // Free in an interleaved order, then the whole arena is one block
        for (i, (p, l)) in ptrs.iter().enumerate().filter(|(i, _)| i % 2 == 0) {
            let _ = i;
            // SAFETY: `(p, l)` was allocated from `h` above and freed once.
            unsafe { h.dealloc(*p, *l) };
        }
        for (p, l) in ptrs.iter().skip(1).step_by(2) {
            // SAFETY: `(p, l)` was allocated from `h` above and freed once.
            unsafe { h.dealloc(*p, *l) };
        }
        // SAFETY: `h` is initialized and all prior blocks were freed.
        let p = unsafe { h.alloc(big) };
        assert!(!p.is_null());
        // SAFETY: `p` was allocated from `h` with layout `big` above.
        unsafe { h.dealloc(p, big) };
    }
}
