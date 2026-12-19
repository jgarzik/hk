//! Page fragments: pieces of refcounted memory blocks (Linux struct
//! page_frag, skb_frag_t, skb_page_frag_refill)
//!
//! A [`PageFrag`] is the writer's side: it carves pieces off the front
//! of a block, each written once, through the writer's `&mut`, before
//! anyone else can see it. What it hands out is a [`Frag`]: a counted,
//! read-only reference to a piece. Cutting, splitting, joining and
//! cloning frags never touches the bytes.
//!
//! ## Who may write what
//!
//! Only `PageFrag::fill` writes, and only at or past `off`, where no
//! `Frag` reaches. The block starts over at 0 only when nobody else
//! holds it (`Arc::get_mut`, Linux page_ref_count == 1). So the bytes
//! of a `Frag` never change while it exists, and a plain `&[u8]` of
//! them is sound. An skb's head is a [`Block`] too, written through
//! `Arc::get_mut` by its only holder. Memory that another party may write (user pages, a
//! device's buffers) must never become a `Frag`: copy it.
//!
//! ## References
//!
//! One count for each block, an `Arc`'s: it is as wide as a pointer and
//! each reference takes up memory, so it cannot wrap (Linux's page
//! count is 32 bits and must be tested: skb_frag_try_ref).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering};

use super::page_alloc::Gfp;
use crate::util::kalloc::{try_arc_gfp, with_gfp};
use crate::util::kmem::try_vec;

/// Block size tried first, without reclaim (Linux SKB_FRAG_PAGE_ORDER:
/// 32 KiB). An atomic allocation never comes from vmalloc, nor does one
/// of a page: a writer's block is physically contiguous
const BIG: usize = 32 << 10;
/// Block size when that is not to be had
const SMALL: usize = 4096;

/// A block of initialized memory: a fragment writer's, or an skb's head
///
/// # Invariants
/// `p`, `len` and `cap` are the raw parts of a `Vec<u8>` this value
/// owns.
pub struct Block {
    p: NonNull<u8>,
    len: usize,
    cap: usize,
}

// SAFETY: plain memory owned by the value; who may write it when is the
// module's rule, upheld through `&mut Block` and `&mut PageFrag`
unsafe impl Send for Block {}
// SAFETY: as for Send; shared users only read what is no longer written
unsafe impl Sync for Block {}

impl Block {
    /// `v`'s memory, taken over without a copy
    pub fn from_vec(v: Vec<u8>) -> Self {
        let mut v = core::mem::ManuallyDrop::new(v);
        // INVARIANT: the raw parts of `v`, which is not dropped
        Self {
            p: NonNull::new(v.as_mut_ptr()).unwrap_or(NonNull::dangling()),
            len: v.len(),
            cap: v.capacity(),
        }
    }

    /// `len` zeroed bytes, counted
    fn new(len: usize, gfp: Gfp) -> Option<Arc<Self>> {
        let v = with_gfp(gfp, || try_vec(len, 0u8)).ok()?;
        try_arc_gfp(Self::from_vec(v), gfp).ok()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes of memory it takes
    pub fn capacity(&self) -> usize {
        self.cap
    }

    /// All of it. A fragment writer's block is never handed out as a
    /// `Block`, so whoever can call this shares it with readers only
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: type invariant; writers need `&mut self`
        unsafe { core::slice::from_raw_parts(self.p.as_ptr(), self.len) }
    }

    /// All of it, for the one holder (`Arc::get_mut`)
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: type invariant: `len` initialized bytes, ours alone
        unsafe { core::slice::from_raw_parts_mut(self.p.as_ptr(), self.len) }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        // SAFETY: type invariant: a Vec's raw parts, given back once
        drop(unsafe { Vec::from_raw_parts(self.p.as_ptr(), self.len, self.cap) });
    }
}

/// The writer's end of a block (Linux struct page_frag)
///
/// # Invariants
/// `off <= block.len`, and no `Frag` of `block` reaches past `off`.
#[derive(Default)]
pub struct PageFrag {
    block: Option<Arc<Block>>,
    off: usize,
}

impl PageFrag {
    pub const fn new() -> Self {
        Self {
            block: None,
            off: 0,
        }
    }

    /// At least one byte of room, a new block if this one is used up
    /// (Linux skb_page_frag_refill): the room, None without memory
    pub fn refill(&mut self, gfp: Gfp) -> Option<usize> {
        if let Some(b) = &mut self.block {
            if Arc::get_mut(b).is_some() {
                // INVARIANT: no other reference, so no Frag at all
                self.off = 0;
            }
            if self.off < b.len {
                return Some(b.len - self.off);
            }
        }
        // Linux: no direct reclaim for the large block
        let b =
            Block::new(BIG, Gfp::NOWAIT.with(Gfp::NOWARN)).or_else(|| Block::new(SMALL, gfp))?;
        let n = b.len;
        // INVARIANT: a new block has no Frag
        self.block = Some(b);
        self.off = 0;
        Some(n)
    }

    /// Whether the next piece continues `f` (Linux skb_can_coalesce)
    pub fn continues(&self, f: &Frag) -> bool {
        self.block
            .as_ref()
            .is_some_and(|b| Arc::ptr_eq(b, &f.block) && f.off as usize + f.len() == self.off)
    }

    /// Let `f` store up to `n` bytes (no more than the room) and return
    /// them as a frag: `f` says how many it stored. None if it stored
    /// none or there is no block
    pub fn fill<E>(
        &mut self,
        n: usize,
        f: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<Option<Frag>, E> {
        let Some(b) = &self.block else {
            return Ok(None);
        };
        let n = n.min(b.len - self.off);
        // SAFETY: [off, off + n) lies in the block (type invariant),
        // initialized; no Frag covers it and this `&mut self` is the
        // only writer, so the slice is exclusive while `f` runs
        let room = unsafe { core::slice::from_raw_parts_mut(b.p.as_ptr().add(self.off), n) };
        let got = f(room)?.min(n);
        if got == 0 {
            return Ok(None);
        }
        // INVARIANT: the new Frag ends at the new `off`
        let frag = Frag {
            block: Arc::clone(b),
            off: self.off as u32,
            len: got as u32,
        };
        self.off += got;
        Ok(Some(frag))
    }
}

/// A writer's end used from one place at a time (Linux
/// current->task_frag): the task's copies into page fragments share it,
/// so small writes to many sockets fill one block
///
/// Linux forbids its use where a page fault or reclaim could come back
/// to it (sk_use_task_frag). Here a nested user finds it busy and takes
/// a block of its own, so no context can reach it twice.
#[derive(Default)]
pub struct FragCell {
    busy: AtomicBool,
    p: UnsafeCell<PageFrag>,
}

// SAFETY: `p` is reached only by whoever turned `busy` on (`with`), and
// a PageFrag may move between threads
unsafe impl Sync for FragCell {}

impl FragCell {
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            p: UnsafeCell::new(PageFrag::new()),
        }
    }

    /// Run `f` on the writer, or on a fresh one while it is in use
    pub fn with<R>(&self, f: impl FnOnce(&mut PageFrag) -> R) -> R {
        /// Ends the use, also when `f` unwinds
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        if self.busy.swap(true, Ordering::Acquire) {
            return f(&mut PageFrag::new());
        }
        let _busy = Release(&self.busy);
        // SAFETY: `busy` was off and is ours until `_busy` drops: no
        // other reference to `p` exists
        f(unsafe { &mut *self.p.get() })
    }

    /// Let go of its block (Linux do_exit: put_page(task_frag.page))
    pub fn release(&self) {
        let old = self.with(core::mem::take);
        drop(old);
    }
}

/// A counted reference to bytes nobody writes any more (Linux
/// skb_frag_t)
///
/// # Invariants
/// `off + len <= block.len`; the bytes are written by no one while this
/// exists.
#[derive(Clone)]
pub struct Frag {
    block: Arc<Block>,
    off: u32,
    len: u32,
}

impl Frag {
    /// `len` bytes at `off` of `block`, which its holders no longer
    /// write: a received skb's head given to another skb (Linux
    /// skb_head_frag). None out of bounds, or if someone else holds the
    /// block and could count on being its last holder
    pub fn of_block(mut block: Arc<Block>, off: usize, len: usize) -> Option<Self> {
        Arc::get_mut(&mut block)?;
        if off.checked_add(len)? > block.len {
            return None;
        }
        // INVARIANT: in bounds; ours was the only reference, and it is
        // now read only
        Some(Self {
            block,
            off: u32::try_from(off).ok()?,
            len: u32::try_from(len).ok()?,
        })
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn data(&self) -> &[u8] {
        // SAFETY: type invariant: in the block, initialized, not
        // written while `self` holds the block
        unsafe {
            core::slice::from_raw_parts(self.block.p.as_ptr().add(self.off as usize), self.len())
        }
    }

    /// Forget the first `n` bytes (at most all; Linux skb_frag_off_add
    /// with skb_frag_size_sub)
    pub fn advance(&mut self, n: usize) {
        let n = n.min(self.len()) as u32;
        self.off += n;
        self.len -= n;
    }

    /// Keep only the first `n` bytes (Linux skb_frag_size_set)
    pub fn truncate(&mut self, n: usize) {
        self.len = n.min(self.len()) as u32;
    }

    /// Whether `next` starts where this ends (Linux skb_can_coalesce)
    pub fn can_join(&self, next: &Frag) -> bool {
        Arc::ptr_eq(&self.block, &next.block) && self.off + self.len == next.off
    }

    /// Take `next` in if it starts where this ends, else hand it back
    pub fn join(&mut self, next: Frag) -> Result<(), Frag> {
        if !self.can_join(&next) {
            return Err(next);
        }
        // INVARIANT: both pieces lie in the block and neither is written
        self.len += next.len;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(p: &mut PageFrag, b: &[u8]) -> Frag {
        assert!(p.refill(Gfp::KERNEL).unwrap() >= b.len());
        let r: Result<_, ()> = p.fill(b.len(), |d| {
            d.copy_from_slice(b);
            Ok(b.len())
        });
        r.unwrap().unwrap()
    }

    #[test]
    fn pieces_join_and_cut() {
        let mut p = PageFrag::new();
        let mut a = put(&mut p, b"abcd");
        let b = put(&mut p, b"efgh");
        let c = put(&mut p, b"ij");
        // Not adjacent: handed back
        let c = a.join(c).unwrap_err();
        assert!(a.join(b).is_ok());
        assert!(a.join(c).is_ok());
        assert_eq!(a.data(), b"abcdefghij");
        a.advance(3);
        a.truncate(4);
        assert_eq!(a.data(), b"defg");
        a.advance(100);
        assert!(a.is_empty() && a.data().is_empty());
    }

    /// The block starts over only once no frag is left, so a frag's
    /// bytes never change
    #[test]
    fn reuse_only_when_unshared() {
        let mut p = PageFrag::new();
        let a = put(&mut p, b"keep");
        let b = put(&mut p, b"next");
        assert_eq!(a.data(), b"keep");
        assert_eq!(p.off, 8);
        let a2 = a.clone();
        drop((a, b));
        p.refill(Gfp::KERNEL).unwrap();
        assert_eq!(p.off, 8);
        drop(a2);
        p.refill(Gfp::KERNEL).unwrap();
        assert_eq!(p.off, 0);
    }

    /// A nested user of a cell gets a block of its own; the cell keeps
    /// its block between uses until released
    #[test]
    fn cell_nests() {
        let c = FragCell::new();
        let (a, b) = c.with(|p| (put(p, b"outer"), c.with(|q| put(q, b"inner"))));
        assert!(!a.can_join(&b) && (a.data(), b.data()) == (b"outer", b"inner"));
        let n = c.with(|p| {
            assert!(p.continues(&a) && !p.continues(&b));
            put(p, b"next")
        });
        assert!(a.can_join(&n));
        c.release();
        assert!(c.with(|p| !p.continues(&n)));
    }

    /// What `fill` did not store is not handed out; an error leaves the
    /// room as it was
    #[test]
    fn short_and_failed_fill() {
        let mut p = PageFrag::new();
        p.refill(Gfp::KERNEL).unwrap();
        let f: Result<_, ()> = p.fill(10, |d| {
            d[..3].copy_from_slice(b"xyz");
            Ok(3)
        });
        assert_eq!(f.unwrap().unwrap().data(), b"xyz");
        assert_eq!(p.fill(10, |_| Err(5)).err(), Some(5));
        assert_eq!(p.off, 3);
        // More than the room is cut to it
        let all: Result<_, ()> = p.fill(usize::MAX, |d| Ok(d.len() + 7));
        assert_eq!(all.unwrap().unwrap().len(), BIG - 3);
        assert_eq!(p.refill(Gfp::KERNEL), Some(BIG));
    }
}
