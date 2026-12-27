//! Boot memory map (Linux mm/memblock.c)
//!
//! Before the page allocator exists, the kernel knows physical memory as
//! two sets of ranges: `memory`, every RAM range the firmware reports
//! (multiboot2 memory map, DTB /memory nodes), and `reserved`, what is
//! in use already (kernel image, boot modules, DTB, initrd, early
//! allocations such as the memory map itself). `nomap` marks RAM the
//! kernel must not touch, not even speculatively: it has struct pages,
//! but is neither in the linear map nor ever free. `reserved` and `nomap`
//! are kept to the byte, so regions that meet inside a page do not
//! collide; what is free and what is mapped goes by whole pages, and a
//! page that is only partly no-map is mapped but not free, as Linux has
//! it. The page allocator is
//! built from them: every free range (memory minus reserved) is handed
//! to it once at boot (Linux memblock_free_all), and memblock is not used
//! afterwards.
//!
//! Locking: `MEMBLOCK` is a `Spinlock` leaf, taken only on the boot
//! CPU before SMP (thread context, never in IRQ context).

use crate::mm::{PAGE_MASK, PAGE_SIZE};
use crate::sync::Spinlock;

/// Ranges per set: four times Linux INIT_MEMBLOCK_REGIONS (hk does not
/// grow the arrays later, Linux memblock_double_array); the largest
/// firmware maps have a few hundred entries
pub const MAX_REGIONS: usize = 512;

/// A physical range [base, end)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub base: u64,
    pub end: u64,
}

impl Range {
    pub fn size(&self) -> u64 {
        self.end - self.base
    }

    /// The whole pages inside it (empty if there are none)
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    fn inner(self) -> Self {
        let (base, end) = inner(self.base, self.size());
        Self { base, end }
    }

    /// It widened to whole pages
    fn outer(self) -> Self {
        let (base, end) = outer(self.base, self.size());
        Self { base, end }
    }
}

/// Sorted, non-overlapping, non-adjacent ranges
pub struct RangeSet {
    r: [Range; MAX_REGIONS],
    n: usize,
}

impl RangeSet {
    pub const fn new() -> Self {
        Self {
            r: [Range { base: 0, end: 0 }; MAX_REGIONS],
            n: 0,
        }
    }

    pub fn ranges(&self) -> &[Range] {
        &self.r[..self.n]
    }

    /// Add [base, end), merging with overlapping or adjacent ranges.
    /// False if the set is full (the range is dropped).
    pub fn add(&mut self, mut base: u64, mut end: u64) -> bool {
        if base >= end {
            return true;
        }
        // First range ending at or after `base`
        let lo = self.r[..self.n].partition_point(|x| x.end < base);
        // First range starting after `end`
        let hi = self.r[..self.n].partition_point(|x| x.base <= end);
        if lo < hi {
            base = base.min(self.r[lo].base);
            end = end.max(self.r[hi - 1].end);
        } else if self.n == MAX_REGIONS {
            return false;
        }
        // Replace r[lo..hi] with the merged range
        let tail = self.n - hi;
        self.r.copy_within(hi..self.n, lo + 1);
        self.r[lo] = Range { base, end };
        self.n = lo + 1 + tail;
        true
    }

    /// Remove [base, end) (splitting a range that straddles it), in
    /// place. False if a split found the set full (the set is then
    /// unchanged).
    #[cfg_attr(
        all(not(test), not(target_arch = "x86_64")),
        expect(dead_code, reason = "direct-map limit trim is x86-64 only")
    )]
    pub fn remove(&mut self, base: u64, end: u64) -> bool {
        if base >= end {
            return true;
        }
        let lo = self.r[..self.n].partition_point(|x| x.end <= base);
        let hi = self.r[..self.n].partition_point(|x| x.base < end);
        if lo >= hi {
            return true;
        }
        let first = self.r[lo];
        let last = self.r[hi - 1];
        let left = (first.base < base).then_some(Range {
            base: first.base,
            end: base,
        });
        let right = (last.end > end).then_some(Range {
            base: end,
            end: last.end,
        });
        let keep = usize::from(left.is_some()) + usize::from(right.is_some());
        let n = self.n - (hi - lo) + keep;
        if n > MAX_REGIONS {
            return false;
        }
        self.r.copy_within(hi..self.n, lo + keep);
        for (i, piece) in left.into_iter().chain(right).enumerate() {
            self.r[lo + i] = piece;
        }
        self.n = n;
        true
    }

    /// [base, end) meets one of the ranges
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    pub fn overlaps(&self, base: u64, end: u64) -> bool {
        let i = self.ranges().partition_point(|x| x.end <= base);
        base < end && self.ranges().get(i).is_some_and(|x| x.base < end)
    }

    /// Bytes covered
    pub fn total(&self) -> u64 {
        self.ranges().iter().map(Range::size).sum()
    }
}

/// Highest physical address memblock tracks (52 bits: x86-64 and arm64
/// LPA maximum); firmware values past it are clipped
pub const PHYS_LIMIT: u64 = 1 << 52;

/// [base, base + size) shrunk to whole pages, clipped to PHYS_LIMIT
/// (empty when nothing is left)
fn inner(base: u64, size: u64) -> (u64, u64) {
    let end = base.saturating_add(size).min(PHYS_LIMIT) & PAGE_MASK;
    let base = base.min(PHYS_LIMIT).next_multiple_of(PAGE_SIZE);
    (base, end.max(base))
}

/// [base, base + size) widened to whole pages, clipped to PHYS_LIMIT
fn outer(base: u64, size: u64) -> (u64, u64) {
    let end = base
        .saturating_add(size)
        .min(PHYS_LIMIT)
        .next_multiple_of(PAGE_SIZE);
    (base.min(PHYS_LIMIT) & PAGE_MASK, end)
}

/// [base, base + size) clipped to PHYS_LIMIT
fn clip(base: u64, size: u64) -> (u64, u64) {
    let end = base.saturating_add(size).min(PHYS_LIMIT);
    (base.min(PHYS_LIMIT), end)
}

/// RAM at [b, e) did not fit the memory map (Linux memblock_add's
/// error). Host tests do not print: printk needs the kernel's per-CPU
/// state, which an arm64 host cannot read from user mode.
fn warn_dropped(b: u64, e: u64) {
    if !cfg!(test) {
        crate::printkln!("memblock: memory map full, ignoring RAM {b:#x}-{e:#x}");
    }
}

/// Call `f(base, end)` for what `holes`, each rounded to pages by
/// `round`, leave of `m`, in address order
fn for_each_minus(
    m: Range,
    holes: &[Range],
    round: fn(Range) -> Range,
    f: &mut dyn FnMut(u64, u64),
) {
    let mut cur = m.base;
    let first = holes.partition_point(|&h| round(h).end <= m.base);
    for h in holes[first..].iter().map(|&h| round(h)) {
        if h.base >= m.end {
            break;
        }
        if h.base > cur {
            f(cur, h.base);
        }
        cur = cur.max(h.end);
    }
    if cur < m.end {
        f(cur, m.end);
    }
}

/// Why `mark_nomap` refused a range
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(
    all(not(test), not(target_arch = "aarch64")),
    expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
)]
pub enum NomapError {
    /// RAM in use already
    Busy,
    /// No room for another range: reserved instead
    Full,
}

/// RAM and reserved ranges, plus the highest address early allocations
/// may use (Linux memblock.current_limit)
pub struct Memblock {
    pub memory: RangeSet,
    pub reserved: RangeSet,
    /// Ranges left out of the linear map (Linux MEMBLOCK_NOMAP)
    nomap: RangeSet,
    limit: u64,
}

impl Memblock {
    pub const fn new() -> Self {
        Self {
            memory: RangeSet::new(),
            reserved: RangeSet::new(),
            nomap: RangeSet::new(),
            limit: u64::MAX,
        }
    }

    /// RAM at [base, base + size), trimmed to whole pages; firmware
    /// ranges past the physical address limit or wrapping are clipped
    /// A range that does not fit is dropped with a warning: that RAM goes
    /// unused, the boot goes on (Linux memblock_add failing before
    /// resizing is allowed)
    pub fn add(&mut self, base: u64, size: u64) {
        let (b, e) = inner(base, size);
        if !self.memory.add(b, e) {
            warn_dropped(b, e);
        }
    }

    /// Forget RAM at [base, base + size) (e.g. past the direct map); if
    /// a split finds the set full, that RAM stays unused as well: the
    /// whole range straddling the hole is dropped
    #[cfg_attr(
        all(not(test), not(target_arch = "x86_64")),
        expect(dead_code, reason = "direct-map limit trim is x86-64 only")
    )]
    pub fn remove(&mut self, base: u64, size: u64) {
        let (b, e) = outer(base, size);
        if !self.memory.remove(b, e) {
            self.drop_straddling(b, e);
        }
    }

    /// Remove every memory range meeting [b, e) whole
    #[cfg_attr(
        all(not(test), not(target_arch = "x86_64")),
        expect(dead_code, reason = "direct-map limit trim is x86-64 only")
    )]
    fn drop_straddling(&mut self, b: u64, e: u64) {
        let m = &mut self.memory;
        let mut kept = 0;
        for i in 0..m.n {
            let x = m.r[i];
            if x.end <= b || x.base >= e {
                m.r[kept] = x;
                kept += 1;
            } else {
                warn_dropped(x.base, x.end);
            }
        }
        m.n = kept;
    }

    /// Mark [base, base + size) in use: no page it touches is free
    pub fn reserve(&mut self, base: u64, size: u64) {
        let (b, e) = clip(base, size);
        assert!(
            self.reserved.add(b, e),
            "memblock: too many reserved ranges"
        );
    }

    /// Keep the whole pages of [base, base + size) out of the linear map,
    /// and every page it touches out of use (Linux
    /// early_init_dt_reserve_memory, memblock_mark_nomap). RAM in use
    /// already is refused, as Linux does: the kernel needs it mapped. A
    /// range the table has no room for (Linux's grows) is reserved
    /// instead: mapped, but not used
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    pub fn mark_nomap(&mut self, base: u64, size: u64) -> Result<(), NomapError> {
        let (b, e) = clip(base, size);
        if self.memory.overlaps(b, e) && self.reserved.overlaps(b, e) {
            return Err(NomapError::Busy);
        }
        if !self.nomap.add(b, e) {
            self.reserve(base, size);
            return Err(NomapError::Full);
        }
        Ok(())
    }

    /// Call `f(base, end)` for every RAM range of the linear map (memory
    /// minus nomap), in address order (Linux for_each_mem_range)
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    pub fn for_each_mapped(&self, mut f: impl FnMut(u64, u64)) {
        for &m in self.memory.ranges() {
            for_each_minus(m, self.nomap.ranges(), Range::inner, &mut f);
        }
    }

    /// The first RAM range of the linear map that starts at or after
    /// `from` (for a caller that allocates between two)
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    pub fn next_mapped(&self, from: u64) -> Option<Range> {
        let mut found = None;
        self.for_each_mapped(|base, end| {
            if found.is_none() && base >= from {
                found = Some(Range { base, end });
            }
        });
        found
    }

    /// Early allocations stay below `limit` (what the direct map covers)
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit;
    }

    /// Call `f(base, end)` for every free range (the pages of memory that
    /// neither nomap nor reserved touches), in address order (Linux
    /// for_each_free_mem_range)
    pub fn for_each_free(&self, mut f: impl FnMut(u64, u64)) {
        let res = self.reserved.ranges();
        for &m in self.memory.ranges() {
            for_each_minus(m, self.nomap.ranges(), Range::outer, &mut |base, end| {
                for_each_minus(Range { base, end }, res, Range::outer, &mut f);
            });
        }
    }

    /// Allocate `size` bytes aligned to `align` (a power of two), top
    /// down below the limit, and reserve them (Linux memblock_phys_alloc)
    pub fn alloc(&mut self, size: u64, align: u64) -> Option<u64> {
        self.alloc_below(size, align, u64::MAX)
    }

    /// `alloc` ending at or below `end` too (Linux memblock_alloc_low,
    /// memblock_phys_alloc_range)
    pub fn alloc_below(&mut self, size: u64, align: u64, end: u64) -> Option<u64> {
        // Free ranges come in address order: the last that fits is the
        // highest (no buffer of them on the boot stack)
        let limit = self.limit.min(end);
        let mut found = None;
        self.for_each_free(|base, end| {
            if let Some(top) = end.min(limit).checked_sub(size).map(|t| t & !(align - 1))
                && top >= base
            {
                found = Some(top);
            }
        });
        let found = found?;
        // To the page, so that allocations in a row stay one range
        let (b, e) = outer(found, size);
        self.reserve(b, e - b);
        Some(found)
    }

    /// Lowest and highest RAM addresses
    pub fn span(&self) -> (u64, u64) {
        let m = self.memory.ranges();
        match (m.first(), m.last()) {
            (Some(a), Some(b)) => (a.base, b.end),
            _ => (0, 0),
        }
    }
}

/// The boot memory map
pub static MEMBLOCK: Spinlock<Memblock> = Spinlock::new(Memblock::new());

/// Report RAM at [base, base + size)
pub fn add(base: u64, size: u64) {
    MEMBLOCK.lock().add(base, size);
}

/// Mark [base, base + size) in use
pub fn reserve(base: u64, size: u64) {
    MEMBLOCK.lock().reserve(base, size);
}

/// Allocate and reserve `size` bytes (zeroed by the caller if needed);
/// panics when boot memory is exhausted, like Linux memblock_alloc
/// callers that cannot run without it
pub fn alloc(size: u64, align: u64) -> u64 {
    MEMBLOCK
        .lock()
        .alloc(size, align)
        .unwrap_or_else(|| panic!("memblock: no {size:#x} bytes for boot allocation"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(rs: &[(u64, u64)]) -> RangeSet {
        let mut s = RangeSet::new();
        for &(b, e) in rs {
            assert!(s.add(b, e));
        }
        s
    }

    fn pairs(s: &RangeSet) -> Vec<(u64, u64)> {
        s.ranges().iter().map(|r| (r.base, r.end)).collect()
    }

    #[test]
    fn add_merges_overlap_and_adjacent() {
        let s = set(&[(10, 20), (30, 40), (20, 25), (35, 50), (0, 5)]);
        assert_eq!(pairs(&s), [(0, 5), (10, 25), (30, 50)]);
        let s = set(&[(10, 20), (30, 40), (5, 45)]);
        assert_eq!(pairs(&s), [(5, 45)]);
    }

    #[test]
    fn remove_splits() {
        let mut s = set(&[(0, 100)]);
        assert!(s.remove(40, 60));
        assert_eq!(pairs(&s), [(0, 40), (60, 100)]);
        assert!(s.remove(90, 200));
        assert_eq!(pairs(&s), [(0, 40), (60, 90)]);
        assert_eq!(s.total(), 70);
    }

    #[test]
    fn full_set_refuses() {
        let mut s = RangeSet::new();
        for i in 0..MAX_REGIONS as u64 {
            assert!(s.add(i * 10, i * 10 + 5));
        }
        assert!(!s.add(10_000, 10_005));
        // Merging needs no new slot
        assert!(s.add(5, 10));
        assert!(s.add(10_000, 10_005));
    }

    /// A firmware map with more RAM ranges than fit loses the extra
    /// ranges (Linux memblock_add before resizing is allowed: the add
    /// fails and the range is dropped), never the boot
    #[test]
    fn huge_memory_map_does_not_panic() {
        let mut m = Memblock::new();
        for i in 0..(MAX_REGIONS as u64 + 100) {
            m.add(0x10_0000 + i * 0x2000, 0x1000);
        }
        assert_eq!(m.memory.ranges().len(), MAX_REGIONS);
        assert!(m.alloc(0x1000, 0x1000).is_some());
    }

    #[test]
    fn free_ranges_skip_reserved() {
        let mut m = Memblock::new();
        m.add(0x1000, 0x9000);
        m.add(0x20000, 0x10000);
        m.reserve(0x0, 0x2000);
        m.reserve(0x4000, 0x1000);
        m.reserve(0x9000, 0x18000);
        let mut got = Vec::new();
        m.for_each_free(|b, e| got.push((b, e)));
        assert_eq!(
            got,
            [(0x2000, 0x4000), (0x5000, 0x9000), (0x21000, 0x30000)]
        );
    }

    /// A no-map range is neither mapped nor free, wherever it lies, and
    /// is still RAM with struct pages
    #[test]
    fn nomap_is_not_mapped_or_free() {
        let mut m = Memblock::new();
        m.add(0x10000, 0x10000);
        m.add(0x40000, 0x10000);
        m.reserve(0x18000, 0x1000);
        // A page it only partly covers is mapped, but not free; one range
        // spans the gap between banks
        assert_eq!(m.mark_nomap(0x12800, 0x1c00), Ok(()));
        assert_eq!(m.mark_nomap(0x1f000, 0x22000), Ok(()));
        let mut mapped = Vec::new();
        m.for_each_mapped(|b, e| mapped.push((b, e)));
        assert_eq!(
            mapped,
            [(0x10000, 0x13000), (0x14000, 0x1f000), (0x41000, 0x50000)]
        );
        let mut free = Vec::new();
        m.for_each_free(|b, e| free.push((b, e)));
        assert_eq!(
            free,
            [
                (0x10000, 0x12000),
                (0x15000, 0x18000),
                (0x19000, 0x1f000),
                (0x41000, 0x50000)
            ]
        );
        assert_eq!(m.memory.total(), 0x20000);
        let next = |from| m.next_mapped(from).map(|r| (r.base, r.end));
        assert_eq!(next(0), Some((0x10000, 0x13000)));
        assert_eq!(next(0x12000), Some((0x14000, 0x1f000)));
        assert_eq!(next(0x50000), None);
    }

    /// RAM in use cannot become no-map; a range outside RAM can, over a
    /// reservation or not
    #[test]
    fn nomap_refuses_used_ram() {
        let mut m = Memblock::new();
        m.add(0x10000, 0x10000);
        m.reserve(0x18000, 0x1000);
        m.reserve(0x80000, 0x1000);
        assert_eq!(m.mark_nomap(0x17000, 0x2000), Err(NomapError::Busy));
        assert_eq!(m.mark_nomap(0x80000, 0x1000), Ok(()));
        assert_eq!(m.mark_nomap(0x19000, 0x1000), Ok(()));
        assert!(!m.memory.overlaps(0x20000, 0x30000));
        assert!(!m.memory.overlaps(0x10000, 0x10000));
        // Early allocations stay clear of it
        assert_eq!(m.alloc(0x6000, 0x1000), Some(0x1a000));
        assert_eq!(m.alloc(0x6000, 0x1000), Some(0x12000));
    }

    /// Regions that meet inside a page do not collide (Linux checks
    /// bytes): the page they share stays mapped for the reserved one and
    /// is not free, in whichever order they come
    #[test]
    fn nomap_may_share_a_page_with_a_reservation() {
        for nomap_first in [false, true] {
            let mut m = Memblock::new();
            m.add(0x10000, 0x10000);
            if !nomap_first {
                m.reserve(0x12000, 0x800);
            }
            assert_eq!(m.mark_nomap(0x12800, 0x4000), Ok(()));
            if nomap_first {
                m.reserve(0x12000, 0x800);
            }
            let (mut mapped, mut free) = (Vec::new(), Vec::new());
            m.for_each_mapped(|b, e| mapped.push((b, e)));
            m.for_each_free(|b, e| free.push((b, e)));
            assert_eq!(mapped, [(0x10000, 0x13000), (0x16000, 0x20000)]);
            assert_eq!(free, [(0x10000, 0x12000), (0x17000, 0x20000)]);
        }
    }

    /// A no-map range the table has no room for is kept from the page
    /// allocator all the same, as a reservation
    #[test]
    fn nomap_table_full_reserves() {
        let mut m = Memblock::new();
        m.add(0, 0x1000_0000);
        let mut at = 0x1000;
        while m.mark_nomap(at, 0x1000) == Ok(()) {
            at += 0x2000;
        }
        let mut free = false;
        m.for_each_free(|b, e| free |= b < at + 0x1000 && at < e);
        assert!(!free, "refused no-map range {at:#x} is free RAM");
    }

    #[test]
    fn alloc_top_down_below_limit() {
        let mut m = Memblock::new();
        m.add(0x100000, 0x400000);
        m.set_limit(0x300000);
        let a = m.alloc(0x2000, 0x1000).unwrap();
        assert_eq!(a, 0x2fe000);
        let b = m.alloc(0x1000, 0x10000).unwrap();
        assert_eq!(b, 0x2f0000);
        assert!(m.alloc(0x300000, 0x1000).is_none());
        let c = m.alloc_below(0x1000, 0x1000, 0x180800).unwrap();
        assert_eq!(c, 0x17f000);
        assert!(m.alloc_below(0x1000, 0x1000, 0x100fff).is_none());
        let mut free = 0;
        m.for_each_free(|b, e| free += e - b);
        assert_eq!(free, 0x400000 - 0x4000);
    }

    #[test]
    fn hostile_ranges_are_clipped() {
        let mut m = Memblock::new();
        m.add(u64::MAX - 10, 100);
        m.add(PHYS_LIMIT - 0x1000, u64::MAX);
        m.add(0x5000, 0x10);
        assert_eq!(pairs(&m.memory), [(PHYS_LIMIT - 0x1000, PHYS_LIMIT)]);
        m.reserve(u64::MAX, u64::MAX);
        m.remove(u64::MAX - 1, 5);
        assert_eq!(m.memory.total(), 0x1000);
    }

    #[test]
    fn add_trims_to_pages() {
        let mut m = Memblock::new();
        m.add(0xc01, 0x9f000);
        assert_eq!(pairs(&m.memory), [(0x1000, 0x9f000)]);
        m.reserve(0x1800, 0x10);
        let mut free = Vec::new();
        m.for_each_free(|b, e| free.push((b, e)));
        assert_eq!(free, [(0x2000, 0x9f000)]);
    }
}
