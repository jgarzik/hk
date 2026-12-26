//! Software bounce buffers for streaming DMA (Linux kernel/dma/swiotlb.c)
//!
//! A device whose DMA mask does not reach a buffer cannot be given the
//! buffer's address. Its streaming mapping is made in a pool of memory
//! below 4GB instead: `map` copies the buffer there, the device works on
//! the copy, and `unmap` (or a sync) copies back what it wrote.
//!
//! The pool is reserved at boot from memblock, only if there is RAM
//! above 4GB (or `swiotlb=force`, which bounces every streaming mapping,
//! to test this on any machine), before the frame allocator gets the
//! rest; it never counts in MemTotal. `swiotlb=` takes what Linux does:
//! `[<slabs>][,<areas>][,force|noforce]`.
//!
//! The pool is made of 2KB slots, in segments of 128: a mapping takes a
//! run of slots in one segment, so at most `MAX_MAPPING_SIZE` bytes
//! (`dma_max_mapping_size` tells drivers). The slots are split evenly
//! into areas, one per CPU (rounded up to a power of two), each with its
//! lock and its part of the slots; a CPU takes slots from its own area,
//! and from the others when that one is full.
//!
//! A mapping keeps the buffer's offset in its 4KB page: Linux does so
//! for a device that set `min_align_mask` (NVMe, whose PRPs need it);
//! here it is so for every device, since the DMA calls of the driver ABI
//! carry a mask and no device. It costs a mapping at most one slot, and
//! the largest mapping 4KB.
//!
//! A full pool fails the mapping and the block layer tries again. A pool
//! that `swiotlb=` makes smaller than one whole request (1MB for
//! virtio-blk, and its descriptors) never has room for that one, which
//! then waits forever, as on Linux.
//!
//! Locking: an area's lock (`IrqSpinlock`, leaf) guards its slots; map
//! and unmap run in any context, under a block driver's hardware queue
//! lock too. The copies are made with no area lock held: the slots of a
//! mapping are its owner's until `unmap`.

use super::dma::DmaDirection;
use crate::mm::alloc::memblock::MEMBLOCK;
use crate::sync::IrqSpinlock;
use crate::util::error::KernelError;
use crate::util::kmem::KVec;
use crate::util::kstrtox::simple_strtoull;
use crate::util::ratelimit::{DEFAULT_RATELIMIT_BURST, DEFAULT_RATELIMIT_INTERVAL, RatelimitState};
use alloc::vec::Vec;

/// Bytes in a slot (Linux IO_TLB_SIZE)
const SLOT: usize = 1 << 11;

/// Slots in a segment, which no mapping crosses (Linux IO_TLB_SEGSIZE)
const SEGMENT: usize = 128;

/// Pool size without `swiotlb=<slabs>` (Linux IO_TLB_DEFAULT_SIZE)
const DEFAULT_SIZE: usize = 64 << 20;

/// Smallest pool worth having (Linux IO_TLB_MIN_SLABS)
const MIN_SLOTS: usize = (1 << 20) / SLOT;

/// Bits of the buffer's address its mapping keeps (Linux min_align_mask,
/// as NVMe sets it)
const ALIGN_MASK: u64 = 4095;

/// Largest mapping (Linux swiotlb_max_mapping_size): a segment less what
/// the offset may take
pub const MAX_MAPPING_SIZE: usize = SEGMENT * SLOT - (ALIGN_MASK as usize + 1);

/// First address a 32-bit device cannot reach
const DMA32_END: u64 = 1 << 32;

// Pool

/// One slot (Linux struct io_tlb_slot)
#[derive(Clone, Copy)]
struct Slot {
    /// Physical address the slot's first byte stands for; `FREE` while
    /// the slot is in no mapping
    orig: u64,
    /// Bytes of the mapping from the slot's first byte on
    size: u32,
    /// Free slots from this one to the end of the free run in its
    /// segment (0: taken)
    free: u32,
}

/// `Slot.orig` of a slot in no mapping (Linux INVALID_PHYS_ADDR)
const FREE: u64 = u64::MAX;

/// One area's slots (Linux struct io_tlb_area, and its part of `slots`)
struct Area {
    slots: Vec<Slot>,
    /// Where the next search starts
    next: usize,
}

impl Area {
    /// `n` free slots (a multiple of `SEGMENT`)
    fn try_new(n: usize) -> Result<Self, KernelError> {
        let mut slots = KVec::try_with_capacity(n)?;
        for i in 0..n {
            slots.try_push(Slot {
                orig: FREE,
                size: 0,
                free: (SEGMENT - i % SEGMENT) as u32,
            })?;
        }
        Ok(Self {
            slots: slots.into_vec(),
            next: 0,
        })
    }

    /// The slot before `i` in its segment
    fn before(i: usize) -> Option<usize> {
        (!i.is_multiple_of(SEGMENT)).then(|| i - 1)
    }

    /// The free run that ended at `i` is now `count` long from there
    /// on: count it in the free slots before `i`
    fn recount(&mut self, i: usize, mut count: u32) {
        let mut at = Self::before(i);
        while let Some(j) = at.filter(|&j| self.slots[j].free != 0) {
            count += 1;
            self.slots[j].free = count;
            at = Self::before(j);
        }
    }

    /// Take slots for `size` bytes at `orig`: the index of the first,
    /// which starts at the same 2KB of its 4KB page as `orig` does
    /// (Linux swiotlb_search_pool_area)
    fn take(&mut self, orig: u64, size: usize) -> Option<usize> {
        let offset = orig as usize % SLOT;
        let n = (offset + size).div_ceil(SLOT);
        let half = (orig & ALIGN_MASK) as usize / SLOT;
        // Both the areas and `next` start on an even slot
        let total = self.slots.len();
        let start = self.next & !1;
        let first = (0..total)
            .step_by(2)
            .map(|k| (start + k) % total + half)
            .find(|&i| self.slots[i].free as usize >= n)?;
        for k in 0..n {
            self.slots[first + k] = Slot {
                orig: orig - offset as u64 + (k * SLOT) as u64,
                size: (offset + size - k * SLOT) as u32,
                free: 0,
            };
        }
        self.recount(first, 0);
        self.next = (first + n) % total;
        Some(first)
    }

    /// Give back the slots of the mapping whose first slot is `first`
    /// (Linux swiotlb_release_slots)
    fn give_back(&mut self, first: usize) {
        let n = (self.slots[first].size as usize).div_ceil(SLOT);
        let end = first + n;
        let mut count = if end.is_multiple_of(SEGMENT) {
            0
        } else {
            self.slots[end].free
        };
        for s in self.slots[first..end].iter_mut().rev() {
            count += 1;
            *s = Slot {
                orig: FREE,
                size: 0,
                free: count,
            };
        }
        self.recount(first, count);
    }
}

/// The bounce buffers (Linux struct io_tlb_pool)
pub struct Pool {
    /// Physical address of the first slot
    base: u64,
    /// Bytes
    size: usize,
    /// CPU address of a physical one (the direct map; host tests have
    /// their own)
    virt: fn(u64) -> *mut u8,
    /// A power of two of them, each with the same number of slots
    areas: Vec<IrqSpinlock<Area>>,
}

impl Pool {
    /// A pool over [base, base + size) with an area per CPU of `cpus`,
    /// fewer if they would not have a segment each (Linux
    /// swiotlb_adjust_nareas, limit_nareas)
    fn try_new(
        base: u64,
        size: usize,
        cpus: usize,
        virt: fn(u64) -> *mut u8,
    ) -> Result<Self, KernelError> {
        let segments = size / (SLOT * SEGMENT);
        let nr = cpus.next_power_of_two().min(1 << segments.ilog2());
        // Whole segments for every area; a remainder goes unused
        let each = segments / nr * SEGMENT;
        let mut areas = KVec::try_with_capacity(nr)?;
        for _ in 0..nr {
            areas.try_push(IrqSpinlock::new(Area::try_new(each)?))?;
        }
        Ok(Self {
            base,
            size,
            virt,
            areas: areas.into_vec(),
        })
    }

    /// The device address is in the pool (Linux is_swiotlb_buffer)
    #[inline]
    fn contains(&self, addr: u64) -> bool {
        addr.wrapping_sub(self.base) < self.size as u64
    }

    /// Slots in each area
    fn per_area(&self) -> usize {
        self.size / SLOT / SEGMENT / self.areas.len() * SEGMENT
    }

    /// Area and index there of the slot at `addr`, which is in the pool
    fn slot_of(&self, addr: u64) -> Option<(&IrqSpinlock<Area>, usize)> {
        let i = (addr - self.base) as usize / SLOT;
        let per = self.per_area();
        Some((self.areas.get(i / per)?, i % per))
    }

    /// Map `size` bytes at physical `orig`, copied there, for a device
    /// that addresses `mask` (Linux swiotlb_tbl_map_single): the device
    /// address. The copy is made whatever the direction, so what the
    /// device leaves unwritten comes back unchanged. `cpu` is the
    /// calling one.
    ///
    /// # Safety
    /// [orig, orig + size) is RAM that stays allocated until `unmap`,
    /// its use in between as the DMA API says.
    unsafe fn map(&self, orig: u64, size: usize, mask: u64, cpu: usize) -> Option<u64> {
        if size == 0 || size > MAX_MAPPING_SIZE || self.base + self.size as u64 - 1 > mask {
            return None;
        }
        let nr = self.areas.len();
        let (a, i) = (0..nr)
            .map(|k| (cpu + k) % nr)
            .find_map(|a| Some((a, self.areas[a].lock().take(orig, size)?)))?;
        let slot = self.base + ((a * self.per_area() + i) * SLOT) as u64;
        let addr = slot + orig % SLOT as u64;
        // SAFETY: the slots are this mapping's, `orig` the caller's
        unsafe { self.copy(addr, orig, size) };
        Some(addr)
    }

    /// The buffer behind [addr, addr + size), a part of a mapping: its
    /// physical address; None if no mapping covers all of it
    fn orig_of(&self, addr: u64, size: usize) -> Option<u64> {
        let (area, i) = self.slot_of(addr)?;
        let s = area.lock().slots[i];
        let off = addr as usize % SLOT;
        (s.orig != FREE && off + size <= s.size as usize).then(|| s.orig + off as u64)
    }

    /// Copy `size` bytes between physical `from` and `to`
    ///
    /// # Safety
    /// Both ranges are allocated RAM, one of them the caller's slots.
    unsafe fn copy(&self, to: u64, from: u64, size: usize) {
        // SAFETY: the caller's; slots and buffer never overlap (the pool
        // is in nobody else's hands)
        unsafe { core::ptr::copy_nonoverlapping((self.virt)(from), (self.virt)(to), size) };
    }

    /// Copy a part of a mapping to its buffer (Linux
    /// swiotlb_sync_single_for_cpu): what the device wrote; false if
    /// [addr, addr + size) is in no mapping
    ///
    /// # Safety
    /// If `addr` is in a mapping, it is one the caller made with `map`
    /// and has not unmapped: the buffer it recorded is still the
    /// caller's. (A stale address may name slots mapped anew for
    /// someone else's buffer.)
    unsafe fn sync_for_cpu(&self, addr: u64, size: usize, dir: DmaDirection) -> bool {
        let orig = self.orig_of(addr, size);
        if let Some(orig) = orig
            && dir != DmaDirection::ToDevice
        {
            // SAFETY: the caller's mapping, whose buffer `map`'s caller
            // keeps until `unmap`
            unsafe { self.copy(orig, addr, size) };
        }
        orig.is_some()
    }

    /// Copy a part of a mapping from its buffer (Linux
    /// swiotlb_sync_single_for_device): what the CPU wrote; false as
    /// `sync_for_cpu`
    ///
    /// # Safety
    /// As `sync_for_cpu`.
    unsafe fn sync_for_device(&self, addr: u64, size: usize, dir: DmaDirection) -> bool {
        let orig = self.orig_of(addr, size);
        if let Some(orig) = orig
            && dir != DmaDirection::FromDevice
        {
            // SAFETY: as `sync_for_cpu`
            unsafe { self.copy(addr, orig, size) };
        }
        orig.is_some()
    }

    /// End the mapping at `addr`, copying back what the device wrote
    /// (Linux swiotlb_tbl_unmap_single); false as `sync_for_cpu`
    ///
    /// # Safety
    /// As `sync_for_cpu`; the mapping is the caller's to end.
    unsafe fn unmap(&self, addr: u64, size: usize, dir: DmaDirection) -> bool {
        // SAFETY: the caller's
        if !unsafe { self.sync_for_cpu(addr, size, dir) } {
            return false;
        }
        if let Some((area, i)) = self.slot_of(addr) {
            area.lock().give_back(i);
        }
        true
    }
}

// The machine's pool

/// `swiotlb=` (Linux setup_io_tlb_npages)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Params {
    /// Pool size in slots, 0: the default
    slots: usize,
    /// Areas, 0: one per CPU
    areas: usize,
    /// Bounce every streaming mapping
    force: bool,
    /// No pool at all
    noforce: bool,
}

impl Params {
    /// `[<slabs>][,<areas>][,force|noforce]`
    fn parse(arg: &str) -> Self {
        let mut p = Self::default();
        let mut s = arg.as_bytes();
        // Each number as Linux reads it: simple_strtoul, base 0, where
        // a digit starts it; then a comma is passed
        for n in [&mut p.slots, &mut p.areas] {
            if s.first().is_some_and(u8::is_ascii_digit) {
                let (v, rest) = simple_strtoull(s, 0);
                *n = v as usize;
                s = rest;
            }
            s = s.strip_prefix(b",").unwrap_or(s);
        }
        if s.starts_with(b"force") {
            p.force = true;
        } else if s.starts_with(b"noforce") {
            p.noforce = true;
        }
        p
    }

    /// Slots to reserve (Linux swiotlb_adjust_size: whole segments)
    fn nr_slots(&self) -> usize {
        let n = if self.slots == 0 {
            DEFAULT_SIZE / SLOT
        } else {
            self.slots.min(DMA32_END as usize / SLOT)
        };
        n.next_multiple_of(SEGMENT).max(MIN_SLOTS)
    }
}

/// Set from the command line, before `reserve`
static PARAMS: spin::Once<Params> = spin::Once::new();

/// What `reserve` got: base and size
static RESERVED: spin::Once<(u64, usize)> = spin::Once::new();

/// End of RAM: a device whose mask covers it never needs a bounce
static MAX_PHYS: spin::Once<u64> = spin::Once::new();

static POOL: spin::Once<Pool> = spin::Once::new();

/// Reports of mappings that found no room
static FULL: RatelimitState =
    RatelimitState::new(DEFAULT_RATELIMIT_INTERVAL, DEFAULT_RATELIMIT_BURST);

fn params() -> Params {
    PARAMS.get().copied().unwrap_or_default()
}

/// The command line's `swiotlb=arg` (boot, once)
pub fn setup(arg: &str) {
    PARAMS.call_once(|| Params::parse(arg));
}

/// Set the pool's memory aside below 4GB if the machine has RAM above
/// (Linux swiotlb_init, called by x86 and arm64 mem_init), halving its
/// size while that much is not free. Boot, before the frame allocator
/// gets the free RAM.
pub fn reserve() {
    let p = params();
    let (_, end) = MEMBLOCK.lock().span();
    MAX_PHYS.call_once(|| end);
    if p.noforce || (end <= DMA32_END && !p.force) {
        return;
    }
    match take_memory(p.nr_slots()) {
        Some(r) => {
            RESERVED.call_once(|| r);
        }
        None => crate::printkln!("software IO TLB: no memory below 4GB for the pool"),
    }
}

/// Base and size of memory below 4GB for `slots` slots, or for half as
/// many, and so on
fn take_memory(mut slots: usize) -> Option<(u64, usize)> {
    let align = (SLOT * SEGMENT) as u64;
    while slots >= MIN_SLOTS {
        let size = slots * SLOT;
        let base = MEMBLOCK.lock().alloc_below(size as u64, align, DMA32_END);
        if let Some(base) = base {
            return Some((base, size));
        }
        slots = (slots / 2).next_multiple_of(SEGMENT);
    }
    None
}

/// Make the pool of what `reserve` got, once the possible CPUs are known
/// (Linux swiotlb_init_late's half that allocates the slots) and before
/// any driver
pub fn init() {
    let Some(&(base, size)) = RESERVED.get() else {
        return;
    };
    let p = params();
    let cpus = match p.areas {
        0 => crate::cpu::nr_possible() as usize,
        n => n.min(crate::util::cpumask::NR_CPUS),
    };
    match Pool::try_new(base, size, cpus, crate::arch::phys_to_virt) {
        Ok(pool) => {
            crate::printkln!(
                "software IO TLB: mapped [mem {:#x}-{:#x}] ({}MB, {} areas){}",
                base,
                base + size as u64 - 1,
                size >> 20,
                pool.areas.len(),
                if p.force { ", bouncing all DMA" } else { "" }
            );
            POOL.call_once(|| pool);
        }
        Err(e) => crate::printkln!("software IO TLB: no pool ({:?})", e),
    }
}

/// The pool, if `addr` is one of its
#[inline]
fn pool_of(addr: u64) -> Option<&'static Pool> {
    POOL.get().filter(|p| p.contains(addr))
}

/// There is a pool
pub fn active() -> bool {
    POOL.is_completed()
}

/// Every streaming mapping bounces (Linux is_swiotlb_force_bounce)
#[inline]
pub fn force_bounce() -> bool {
    PARAMS.get().is_some_and(|p| p.force) && POOL.is_completed()
}

/// Largest mapping a device that addresses `mask` is sure to get (Linux
/// dma_direct_max_mapping_size)
pub fn max_mapping_size(mask: u64) -> usize {
    let limited = MAX_PHYS.get().is_some_and(|&end| mask < end - 1);
    if POOL.is_completed() && (limited || force_bounce()) {
        MAX_MAPPING_SIZE
    } else {
        usize::MAX
    }
}

/// Map [orig, orig + size) through the pool for a device that addresses
/// `mask`: the device address; None without a pool or room in it. Any
/// context.
///
/// # Safety
/// As `dma_map_single_raw`: the buffer is RAM that stays allocated until
/// `unmap`.
pub unsafe fn map(orig: u64, size: usize, mask: u64) -> Option<u64> {
    let pool = POOL.get()?;
    // SAFETY: the caller's
    let addr = unsafe { pool.map(orig, size, mask, crate::cpu::this_id() as usize) };
    if addr.is_none() && FULL.ratelimit("swiotlb::map") {
        crate::printkln!("software IO TLB: no room for {size} bytes (mask {mask:#x})");
    }
    addr
}

/// The CPU may read the bounced [addr, addr + size)
///
/// # Safety
/// As `dma_sync_single_for_cpu`: if `addr` is in the pool, it is in a
/// mapping the caller made with [`map`] and has not unmapped, whose
/// buffer is still allocated.
pub unsafe fn sync_for_cpu(addr: u64, size: usize, dir: DmaDirection) {
    if let Some(p) = pool_of(addr) {
        // SAFETY: the caller's
        let ok = unsafe { p.sync_for_cpu(addr, size, dir) };
        debug_assert!(ok, "swiotlb: sync of {size} bytes at {addr:#x}: not mapped");
    }
}

/// The device may read the bounced [addr, addr + size)
///
/// # Safety
/// As [`sync_for_cpu`].
pub unsafe fn sync_for_device(addr: u64, size: usize, dir: DmaDirection) {
    if let Some(p) = pool_of(addr) {
        // SAFETY: the caller's
        let ok = unsafe { p.sync_for_device(addr, size, dir) };
        debug_assert!(ok, "swiotlb: sync of {size} bytes at {addr:#x}: not mapped");
    }
}

/// End the bounced mapping at `addr`
///
/// # Safety
/// As `dma_unmap_single_raw`: if `addr` is in the pool, it is a mapping
/// the caller made with [`map`], ended here once, whose buffer is still
/// allocated.
pub unsafe fn unmap(addr: u64, size: usize, dir: DmaDirection) {
    if let Some(p) = pool_of(addr)
        // SAFETY: the caller's
        && !unsafe { p.unmap(addr, size, dir) }
    {
        crate::printkln!("BUG: swiotlb: unmap of {size} bytes at {addr:#x}: not mapped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DmaDirection::{Bidirectional, FromDevice, ToDevice};

    const ALL: u64 = u64::MAX;

    /// A pool in host memory: "physical" addresses are host ones
    struct TestPool {
        p: Pool,
        _mem: Vec<u64>,
    }

    /// Host memory of `size` bytes, 4KB aligned
    fn mem(size: usize) -> (Vec<u64>, u64) {
        let v = vec![0u64; (size + 4096) / 8];
        let base = v.as_ptr().expose_provenance().next_multiple_of(4096);
        (v, base as u64)
    }

    fn pool(segments: usize, cpus: usize) -> TestPool {
        let size = segments * SEGMENT * SLOT;
        let (m, base) = mem(size);
        let virt = |a| core::ptr::with_exposed_provenance_mut(a as usize);
        TestPool {
            p: Pool::try_new(base, size, cpus, virt).unwrap(),
            _mem: m,
        }
    }

    impl TestPool {
        fn map(&self, orig: u64, size: usize, cpu: usize) -> Option<u64> {
            // SAFETY: the tests' buffers outlive their mappings
            unsafe { self.p.map(orig, size, ALL, cpu) }
        }

        fn unmap(&self, addr: u64, size: usize, dir: DmaDirection) -> bool {
            // SAFETY: the tests' buffers outlive their mappings, and a
            // stale address names no slot mapped again
            unsafe { self.p.unmap(addr, size, dir) }
        }

        fn sync_for_cpu(&self, addr: u64, size: usize, dir: DmaDirection) -> bool {
            // SAFETY: as `unmap`
            unsafe { self.p.sync_for_cpu(addr, size, dir) }
        }

        fn sync_for_device(&self, addr: u64, size: usize, dir: DmaDirection) -> bool {
            // SAFETY: as `unmap`
            unsafe { self.p.sync_for_device(addr, size, dir) }
        }

        /// Every slot is free, and counted as at the start
        fn assert_empty(&self) {
            for a in &self.p.areas {
                for (i, s) in a.lock().slots.iter().enumerate() {
                    assert_eq!((s.orig, s.free as usize), (FREE, SEGMENT - i % SEGMENT));
                }
            }
        }
    }

    fn fill(a: u64, n: usize, f: impl Fn(usize) -> u8) {
        for i in 0..n {
            // SAFETY: the test's memory
            unsafe { core::ptr::with_exposed_provenance_mut::<u8>(a as usize + i).write(f(i)) };
        }
    }

    fn all(a: u64, n: usize, f: impl Fn(usize) -> u8) -> bool {
        // SAFETY: as `fill`
        (0..n).all(|i| unsafe {
            core::ptr::with_exposed_provenance::<u8>(a as usize + i).read() == f(i)
        })
    }

    /// The data goes to the device at map, for every direction (what it
    /// does not write must come back unchanged), and back at unmap only
    /// if it may have written
    #[test]
    fn copies_by_direction() {
        let t = pool(4, 1);
        let (_m, buf) = mem(8192);
        let buf = buf + 0x234;
        for dir in [ToDevice, FromDevice, Bidirectional] {
            fill(buf, 5000, |i| i as u8);
            let d = t.map(buf, 5000, 0).unwrap();
            assert!(all(d, 5000, |i| i as u8), "{dir:?}");
            // The device writes the first 1000 bytes
            fill(d, 1000, |_| 0xee);
            assert!(t.unmap(d, 5000, dir));
            let back = if dir == ToDevice { 0 } else { 1000 };
            assert!(
                all(buf, 5000, |i| if i < back { 0xee } else { i as u8 }),
                "{dir:?}"
            );
        }
        t.assert_empty();
    }

    /// Syncs copy a part of a mapping, at any offset, and only the way
    /// the direction says
    #[test]
    fn partial_syncs() {
        let t = pool(4, 1);
        let (_m, buf) = mem(16384);
        let buf = buf + 4096 + 100;
        fill(buf, 9000, |_| 1);
        let d = t.map(buf, 9000, 0).unwrap();
        fill(d, 9000, |_| 2);
        assert!(t.sync_for_cpu(d + 3000, 2500, FromDevice));
        assert!(all(buf, 9000, |i| if (3000..5500).contains(&i) {
            2
        } else {
            1
        }));
        // The wrong way round: nothing moves
        assert!(t.sync_for_cpu(d, 9000, ToDevice));
        assert!(t.sync_for_device(d, 9000, FromDevice));
        assert!(all(buf, 100, |_| 1) && all(d, 100, |_| 2));
        fill(buf, 9000, |_| 3);
        assert!(t.sync_for_device(d + 8999, 1, ToDevice));
        assert!(all(d, 9000, |i| if i == 8999 { 3 } else { 2 }));
        // Past its end, or in no mapping: refused
        assert!(!t.sync_for_cpu(d + 8000, 1001, FromDevice));
        assert!(!t.sync_for_cpu(d + 100_000, 1, FromDevice));
        assert!(t.unmap(d, 9000, ToDevice));
        assert!(!t.unmap(d, 9000, ToDevice), "unmapped twice");
        t.assert_empty();
    }

    /// A mapping keeps the offset in the 4KB page, so a device's page
    /// lists (NVMe PRPs) come out as for the buffer itself
    #[test]
    fn page_offset_is_kept() {
        let t = pool(4, 1);
        let (_m, buf) = mem(4 * 4096);
        for off in [0u64, 1, 2047, 2048, 2049, 4095] {
            for size in [1, 2048, 4096, 5000] {
                let d = t.map(buf + off, size, 0).unwrap();
                assert_eq!(d % 4096, off, "offset {off}, {size} bytes");
                assert!(t.unmap(d, size, ToDevice));
            }
        }
        t.assert_empty();
    }

    /// The largest mapping fits whatever its offset; one byte more, or
    /// none at all, is refused
    #[test]
    fn size_limits() {
        let t = pool(2, 1);
        let (_m, buf) = mem(MAX_MAPPING_SIZE + 8192);
        assert_eq!(MAX_MAPPING_SIZE, 252 << 10);
        for off in [0, 4095] {
            let d = t.map(buf + off, MAX_MAPPING_SIZE, 0).unwrap();
            assert!(t.unmap(d, MAX_MAPPING_SIZE, ToDevice));
        }
        assert_eq!(t.map(buf, MAX_MAPPING_SIZE + 1, 0), None);
        assert_eq!(t.map(buf, 0, 0), None);
        // SAFETY: refused, nothing is mapped
        assert_eq!(unsafe { t.p.map(buf, 512, 0xfff, 0) }, None);
        t.assert_empty();
    }

    /// Mappings never overlap nor cross a segment; a full pool refuses,
    /// and takes mappings again once one ends
    #[test]
    fn full_pool_refuses_then_recovers() {
        let t = pool(4, 1);
        let (_m, buf) = mem(8192);
        let mut got: Vec<u64> = core::iter::from_fn(|| t.map(buf + 2048, 6000, 0)).collect();
        // Three slots each, from an odd one: 4 of 128 are walked per turn
        assert_eq!(got.len(), 4 * SEGMENT / 4);
        got.sort_unstable();
        assert!(got.windows(2).all(|w| w[0] + 6000 <= w[1]));
        let seg = |a: u64| (a - t.p.base) as usize / (SEGMENT * SLOT);
        assert!(got.iter().all(|&a| seg(a) == seg(a + 5999)));
        let d = got.swap_remove(37);
        assert!(t.unmap(d, 6000, FromDevice));
        assert_eq!(t.map(buf + 2048, 6000, 0), Some(d));
        got.push(d);
        // Any order
        for k in (0..got.len()).map(|k| k * 77 % got.len()) {
            assert!(t.unmap(got[k], 6000, FromDevice));
        }
        t.assert_empty();
        assert!(t.map(buf, MAX_MAPPING_SIZE.min(8192), 0).is_some());
    }

    /// Each CPU takes from its own area, and from the others when that
    /// one is full
    #[test]
    fn areas() {
        let t = pool(5, 3);
        // 3 CPUs: 4 areas of a segment, a fifth segment unused
        assert_eq!((t.p.areas.len(), t.p.per_area()), (4, SEGMENT));
        let (_m, buf) = mem(4096);
        let area = |d: u64| (d - t.p.base) as usize / SLOT / SEGMENT;
        assert_eq!(area(t.map(buf, 4096, 2).unwrap()), 2);
        assert_eq!(area(t.map(buf, 4096, 5).unwrap()), 1);
        let n = core::iter::from_fn(|| t.map(buf, 4096, 3))
            .map(area)
            .fold([0; 4], |mut n, a| {
                n[a] += 1;
                n
            });
        assert_eq!(n, [64, 63, 63, 64]);
        // More CPUs than segments: an area each has at least one
        assert_eq!(pool(2, 64).p.areas.len(), 2);
    }

    /// Maps and unmaps from many CPUs at once: no mapping is handed out
    /// twice, and no slot is lost
    #[test]
    fn concurrent_maps() {
        let t = pool(4, 4);
        std::thread::scope(|s| {
            for cpu in 0..4usize {
                let t = &t;
                s.spawn(move || {
                    let (_m, buf) = mem(16384);
                    for r in 0..2000 {
                        let (off, size) = (r * 37 % 4096, 1 + r * 101 % 12000);
                        let v = (r * 4 + cpu) as u8;
                        fill(buf + off as u64, size, |_| v);
                        if let Some(d) = t.map(buf + off as u64, size, cpu) {
                            std::thread::yield_now();
                            assert!(all(d, size, |_| v));
                            assert!(t.unmap(d, size, FromDevice));
                        }
                    }
                });
            }
        });
        t.assert_empty();
    }

    /// `swiotlb=` as Linux's setup_io_tlb_npages reads it
    #[test]
    fn parameters() {
        let p = |slots, areas, force, noforce| Params {
            slots,
            areas,
            force,
            noforce,
        };
        assert_eq!(Params::parse("force"), p(0, 0, true, false));
        assert_eq!(Params::parse("noforce"), p(0, 0, false, true));
        assert_eq!(Params::parse("65536"), p(65536, 0, false, false));
        assert_eq!(Params::parse("1024,2,force"), p(1024, 2, true, false));
        assert_eq!(Params::parse("1024,force"), p(1024, 0, true, false));
        assert_eq!(Params::parse(""), p(0, 0, false, false));
        // Base 0, and a number ends at its last digit
        assert_eq!(Params::parse("0x400,010"), p(1024, 8, false, false));
        assert_eq!(Params::parse(",4,noforce"), p(0, 4, false, true));
        assert_eq!(Params::parse("1024x,force"), p(1024, 0, false, false));
        assert_eq!(p(0, 0, false, false).nr_slots() * SLOT, 64 << 20);
        assert_eq!(p(1, 0, false, false).nr_slots(), MIN_SLOTS);
        assert_eq!(p(1000, 0, false, false).nr_slots(), 1024);
        assert!(p(usize::MAX, 0, false, false).nr_slots() * SLOT <= 4 << 30);
    }
}
