//! Small-id allocator on XArray (Linux `lib/idr.c` IDA): allocates the lowest
//! free ID in `[min, max]`.
//!
//! Each XArray slot at index `id / IDA_BITMAP_BITS` holds a 1024-bit
//! (`128`-byte) [`IdaBitmap`] chunk, or — while all allocated bits in that
//! chunk lie in `0..63` — an inline value entry `(bits << 1) | 1` with zero
//! bitmap allocation (Linux `xa_mk_value`). The XArray runs with
//! `XA_FLAGS_TRACK_FREE` (`MARK_FREE`), kept set on every empty or non-full
//! chunk so [`Ida::try_alloc_range`] locates the lowest free chunk in
//! O(height).
//!
//! # Locking
//! One `IrqSpinlock<XArray>` leaf per allocator. Both XArray node preloads
//! and `IdaBitmap` chunks are allocated with the lock dropped (`xas_nomem`
//! retry loop), and emptied chunks / retired XArray nodes are freed after
//! dropping the lock, so nothing allocates or frees memory under the lock and
//! [`Ida::free`] is safe in any context.

use alloc::boxed::Box;

use crate::sync::IrqSpinlock;
use crate::util::bitmap::{clear_bit, find_next_zero_bit, set_bit};
use crate::util::error::KernelError;
use crate::util::kalloc::try_box_with;
use crate::util::xarray::{FreedNodes, MARK_FREE, Preload, XArray};

/// Number of `u64` words per bitmap chunk (`16 * 8 = 128` bytes, Linux
/// `IDA_BITMAP_LONGS` / `IDA_BITMAP_BYTES`).
const IDA_BITMAP_LONGS: usize = 16;

/// Bits per chunk (`1024`, Linux `IDA_BITMAP_BITS`).
const IDA_BITMAP_BITS: usize = IDA_BITMAP_LONGS * 64;

/// Bits stored inline in an XArray value entry (`(bits << 1) | 1`, Linux
/// `BITS_PER_XA_VALUE = 63` on 64-bit).
const INLINE_BITS: usize = 63;

/// Fixed 1024-bit bitmap chunk stored in an XArray slot when any bit `>= 63`
/// is allocated.
struct IdaBitmap {
    bitmap: [u64; IDA_BITMAP_LONGS],
}

impl IdaBitmap {
    fn alloc() -> Result<Box<Self>, KernelError> {
        try_box_with(|| Self {
            bitmap: [0; IDA_BITMAP_LONGS],
        })
        .map_err(|_| KernelError::OutOfMemory)
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.bitmap.iter().all(|&w| w == u64::MAX)
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.bitmap.iter().all(|&w| w == 0)
    }
}

/// Encode a 63-bit mask as an XArray value entry (`bit 0 = 1`).
#[inline]
const fn mk_value(bits: u64) -> u64 {
    debug_assert!(bits != 0 && (bits >> INLINE_BITS) == 0);
    (bits << 1) | 1
}

/// True if an XArray slot holds an inline value entry rather than an
/// `IdaBitmap` pointer.
#[inline]
const fn is_value(entry: u64) -> bool {
    (entry & 1) != 0
}

/// Decode an XArray value entry back into its 63-bit mask.
#[inline]
const fn to_value(entry: u64) -> u64 {
    entry >> 1
}

/// An ID allocator (Linux `struct ida`).
pub struct Ida(IrqSpinlock<XArray>);

impl Ida {
    /// Create an empty IDA.
    pub const fn new() -> Self {
        Self(IrqSpinlock::new(XArray::new_alloc()))
    }

    /// Allocate the lowest free ID (Linux `ida_alloc`); panics on OOM/ENOSPC
    /// (probe/boot paths with a small bounded number of IDs).
    pub fn alloc(&self) -> u32 {
        self.try_alloc().expect("ida: out of memory")
    }

    /// Allocate the lowest free ID, or return `ENOMEM`/`ENOSPC`.
    pub fn try_alloc(&self) -> Result<u32, KernelError> {
        self.try_alloc_range(0, u32::MAX)
    }

    /// Allocate the lowest free ID `>= min` (Linux `ida_alloc_min`); panics on
    /// OOM/ENOSPC.
    pub fn alloc_min(&self, min: u32) -> u32 {
        self.try_alloc_min(min).expect("ida: out of memory")
    }

    /// Allocate the lowest free ID `>= min`, or return `ENOMEM`/`ENOSPC`.
    pub fn try_alloc_min(&self, min: u32) -> Result<u32, KernelError> {
        self.try_alloc_range(min, u32::MAX)
    }

    /// Allocate the lowest free ID in `[min, max]` inclusive (Linux
    /// `ida_alloc_range`).
    ///
    /// Returns `ENOSPC` if `min > max` or every ID in `[min, max]` is in use,
    /// or `ENOMEM` if an XArray node or bitmap chunk allocation fails. All
    /// heap allocations happen with the internal `IrqSpinlock` dropped.
    pub fn try_alloc_range(&self, min: u32, max: u32) -> Result<u32, KernelError> {
        if min > max {
            return Err(KernelError::NoSpace);
        }
        let min_u64 = u64::from(min);
        let max_u64 = u64::from(max);
        let max_index = max_u64 / IDA_BITMAP_BITS as u64;

        let mut pre: Option<Preload> = None;
        let mut spare_bm: Option<Box<IdaBitmap>> = None;

        'retry: loop {
            let mut xa = self.0.lock();
            let mut index = min_u64 / IDA_BITMAP_BITS as u64;
            let mut bit = (min_u64 % IDA_BITMAP_BITS as u64) as usize;

            while let Some(found_idx) = xa.find_free(index, max_index) {
                if found_idx > index {
                    index = found_idx;
                    bit = 0;
                }
                let entry = xa.load(index);
                if entry == 0 {
                    // Empty chunk: the first free bit at `>= bit` is `bit`.
                    let id = index * IDA_BITMAP_BITS as u64 + bit as u64;
                    if id > max_u64 {
                        return Err(KernelError::NoSpace);
                    }
                    if bit < INLINE_BITS {
                        let val = mk_value(1u64 << bit);
                        if xa.store(index, val, pre.as_mut()).is_none() {
                            drop(xa);
                            pre = Some(Preload::new().ok_or(KernelError::OutOfMemory)?);
                            continue 'retry;
                        }
                        return Ok(id as u32);
                    }
                    let Some(mut bm) = spare_bm.take() else {
                        drop(xa);
                        spare_bm = Some(IdaBitmap::alloc()?);
                        continue 'retry;
                    };
                    set_bit(&mut bm.bitmap, bit);
                    let raw = Box::into_raw(bm);
                    if xa.store(index, raw as u64, pre.as_mut()).is_none() {
                        // SAFETY: `store` failed without mutating the tree, so
                        // we still uniquely own `raw`.
                        let mut bm = unsafe { Box::from_raw(raw) };
                        clear_bit(&mut bm.bitmap, bit);
                        spare_bm = Some(bm);
                        drop(xa);
                        pre = Some(Preload::new().ok_or(KernelError::OutOfMemory)?);
                        continue 'retry;
                    }
                    return Ok(id as u32);
                }

                if is_value(entry) {
                    let v = to_value(entry);
                    let free_inline = if bit < INLINE_BITS {
                        let avail = (!v) >> bit;
                        let off = avail.trailing_zeros() as usize;
                        (bit + off < INLINE_BITS).then_some(bit + off)
                    } else {
                        None
                    };
                    if let Some(b) = free_inline {
                        let id = index * IDA_BITMAP_BITS as u64 + b as u64;
                        if id > max_u64 {
                            return Err(KernelError::NoSpace);
                        }
                        let new_val = mk_value(v | (1u64 << b));
                        // Slot is already populated -> store needs zero nodes.
                        let ok = xa.store(index, new_val, None);
                        debug_assert!(ok.is_some());
                        return Ok(id as u32);
                    }
                    // Promote inline value to a full 1024-bit `IdaBitmap`.
                    let b = bit.max(INLINE_BITS);
                    let id = index * IDA_BITMAP_BITS as u64 + b as u64;
                    if id > max_u64 {
                        return Err(KernelError::NoSpace);
                    }
                    let Some(mut bm) = spare_bm.take() else {
                        drop(xa);
                        spare_bm = Some(IdaBitmap::alloc()?);
                        continue 'retry;
                    };
                    bm.bitmap[0] = v;
                    set_bit(&mut bm.bitmap, b);
                    let raw = Box::into_raw(bm);
                    // Slot is already populated -> store needs zero nodes.
                    let ok = xa.store(index, raw as u64, None);
                    debug_assert!(ok.is_some());
                    return Ok(id as u32);
                }

                // Existing heap `IdaBitmap` chunk.
                // SAFETY: non-zero, non-value slot in `self`'s XArray owns a
                // `Box<IdaBitmap>` leaked via `Box::into_raw`, protected by
                // `self.0`.
                let bm = unsafe { &mut *crate::util::addr::word::<IdaBitmap>(entry) };
                let b = find_next_zero_bit(&bm.bitmap, IDA_BITMAP_BITS, bit);
                if b < IDA_BITMAP_BITS {
                    let id = index * IDA_BITMAP_BITS as u64 + b as u64;
                    if id > max_u64 {
                        return Err(KernelError::NoSpace);
                    }
                    set_bit(&mut bm.bitmap, b);
                    if bm.is_full() {
                        xa.clear_mark(index, MARK_FREE);
                    }
                    return Ok(id as u32);
                }

                // Free bits exist only below `bit` in this chunk; advance to
                // the next chunk.
                match index.checked_add(1) {
                    Some(next) if next <= max_index => {
                        index = next;
                        bit = 0;
                    }
                    _ => return Err(KernelError::NoSpace),
                }
            }
            return Err(KernelError::NoSpace);
        }
    }

    /// Release `id` back to the allocator (Linux `ida_free`); safe in any
    /// context. Emptied bitmap chunks and retired XArray nodes are freed only
    /// after dropping the internal `IrqSpinlock`.
    pub fn free(&self, id: u32) {
        let index = u64::from(id) / IDA_BITMAP_BITS as u64;
        let bit = (u64::from(id) % IDA_BITMAP_BITS as u64) as usize;

        let mut freed_bm: Option<Box<IdaBitmap>> = None;
        let mut freed_nodes = FreedNodes::new();

        {
            let mut xa = self.0.lock();
            let entry = xa.load(index);
            if entry == 0 {
                return;
            }
            if is_value(entry) {
                if bit >= INLINE_BITS {
                    return;
                }
                let v = to_value(entry);
                let mask = 1u64 << bit;
                if v & mask == 0 {
                    return;
                }
                let nv = v & !mask;
                if nv == 0 {
                    (_, freed_nodes) = xa.erase_retire(index);
                } else {
                    let ok = xa.store(index, mk_value(nv), None);
                    debug_assert!(ok.is_some());
                }
            } else {
                let ptr = crate::util::addr::word::<IdaBitmap>(entry);
                // SAFETY: non-zero, non-value slot owns a `Box<IdaBitmap>`
                // exclusively under `self.0`.
                let bm = unsafe { &mut *ptr };
                clear_bit(&mut bm.bitmap, bit);
                xa.set_mark(index, MARK_FREE);
                if bm.is_empty() {
                    (_, freed_nodes) = xa.erase_retire(index);
                    // SAFETY: slot was just erased from the XArray, so `ptr`
                    // is uniquely owned and will be dropped after unlocking.
                    freed_bm = Some(unsafe { Box::from_raw(ptr) });
                }
            }
        }

        drop(freed_bm);
        drop(freed_nodes);
    }
}

impl Drop for Ida {
    fn drop(&mut self) {
        self.0.get_mut().destroy(&mut |entry| {
            if !is_value(entry) {
                // SAFETY: every non-value entry in `Ida` is a `Box<IdaBitmap>`
                // leaked via `Box::into_raw`, now owned exclusively by `Drop`.
                drop(unsafe { Box::from_raw(crate::util::addr::word::<IdaBitmap>(entry)) });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn lowest_free() {
        let ida = Ida::new();
        assert_eq!((ida.alloc(), ida.alloc(), ida.alloc()), (0, 1, 2));
        ida.free(1);
        ida.free(0);
        assert_eq!(ida.alloc(), 0);
        assert_eq!(ida.alloc(), 1);
        assert_eq!(ida.alloc(), 3);
        for _ in 4..200 {
            ida.alloc();
        }
        ida.free(130);
        assert_eq!(ida.alloc(), 130);
        assert_eq!(ida.alloc(), 200);
    }

    /// IDs from a minimum, as Linux `mnt_group_ida`'s `ida_alloc_min(1)`.
    #[test]
    fn alloc_min() {
        let ida = Ida::new();
        assert_eq!(ida.alloc_min(1), 1);
        assert_eq!(ida.alloc_min(1), 2);
        assert_eq!(ida.alloc_min(70), 70);
        ida.free(1);
        assert_eq!(ida.alloc_min(1), 1);
        assert_eq!(ida.alloc(), 0);
        assert_eq!(ida.alloc_min(64), 64);
    }

    /// Bounded allocation (`min..=max`) returns `ENOSPC` when full, handles
    /// `min > max`, and handles promotion from inline 63-bit value to 1024-bit
    /// `IdaBitmap` and multi-chunk rollover cleanly.
    #[test]
    fn alloc_range_bounds_and_multi_chunk() {
        let ida = Ida::new();
        assert_eq!(ida.try_alloc_range(5, 4), Err(KernelError::NoSpace));

        // Fill 0..=62 (inline value), then 63 (promotes to IdaBitmap), through 2500
        // (2 full 1024-bit chunks + partial 3rd chunk).
        for want in 0..=2500u32 {
            assert_eq!(ida.try_alloc_range(0, 2500), Ok(want));
        }
        assert_eq!(ida.try_alloc_range(0, 2500), Err(KernelError::NoSpace));
        assert_eq!(ida.try_alloc_range(1024, 2047), Err(KernelError::NoSpace));
        assert_eq!(ida.try_alloc_range(2500, 2500), Err(KernelError::NoSpace));

        // Free one bit in full chunk 1 (index 1024..2047) and verify MARK_FREE
        // is restored and found immediately.
        ida.free(1500);
        assert_eq!(ida.try_alloc_range(1000, 2000), Ok(1500));
        assert_eq!(ida.try_alloc_range(1000, 2000), Err(KernelError::NoSpace));

        // Free every ID in chunk 1 (1024..2048): chunk 1 is erased & freed,
        // then re-allocated cleanly from bit 0 as an inline value again.
        for id in 1024..2048u32 {
            ida.free(id);
        }
        assert_eq!(ida.try_alloc_range(1024, 2047), Ok(1024));

        // Sparse high IDs near u32::MAX without allocating intermediate chunks.
        assert_eq!(
            ida.try_alloc_range(u32::MAX - 1, u32::MAX),
            Ok(u32::MAX - 1)
        );
        assert_eq!(ida.try_alloc_range(u32::MAX - 1, u32::MAX), Ok(u32::MAX));
        assert_eq!(
            ida.try_alloc_range(u32::MAX - 1, u32::MAX),
            Err(KernelError::NoSpace)
        );
        ida.free(u32::MAX);
        ida.free(u32::MAX - 1);
    }

    /// Partial-chunk `min` skip: when `min` lands in a chunk whose only free
    /// bits are `< min`, `try_alloc_range` advances to the next chunk.
    #[test]
    fn alloc_range_skips_chunk_with_free_bits_below_min() {
        let ida = Ida::new();
        // Occupy bits 500..1024 of chunk 0, leaving 0..500 free.
        let mut held = Vec::new();
        for id in 500..1024u32 {
            assert_eq!(ida.try_alloc_range(500, 1023), Ok(id));
            held.push(id);
        }
        // Chunk 0 still has MARK_FREE (0..500 are free), so searching from 500
        // must skip chunk 0 and return 1024 (chunk 1 bit 0).
        assert_eq!(ida.try_alloc_range(500, 2000), Ok(1024));
        assert_eq!(ida.try_alloc_range(500, 1023), Err(KernelError::NoSpace));
        // Freeing all held IDs + 1024 empties the tree completely.
        for id in held {
            ida.free(id);
        }
        ida.free(1024);
        assert!(ida.0.lock().is_empty());
    }

    /// Fault injection on bitmap and XArray node allocation returns `ENOMEM`
    /// without corrupting or leaking state.
    #[test]
    fn alloc_oom_clean() {
        use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
        let ida = Ida::new();
        // Bit 0..63 on chunk 0 needs no node and no bitmap; bit 63 allocates an IdaBitmap.
        set_fail_nth(1);
        assert_eq!(ida.try_alloc_range(63, 100), Err(KernelError::OutOfMemory));
        assert_eq!(fail_nth(), 0);
        // Subsequent allocation succeeds cleanly.
        assert_eq!(ida.try_alloc_range(63, 100), Ok(63));
        ida.free(63);
        assert!(ida.0.lock().is_empty());
    }
}
