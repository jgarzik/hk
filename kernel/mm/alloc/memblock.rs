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
//! to it once at boot (Linux memblock_free_all). Afterwards memblock no
//! longer changes; a boot self-test (`swapper::selftest`) still reads it.
//!
//! Locking: `MEMBLOCK` is a `Spinlock` leaf, taken in thread context
//! only: on the boot CPU before SMP, and by that self-test.

use crate::mm::{PAGE_MASK, PAGE_SIZE};
use crate::sync::Spinlock;

/// Initial inline capacity per set: four times Linux `INIT_MEMBLOCK_REGIONS`;
/// once the direct map is live (`Memblock::allow_resize`), arrays double on
/// demand (`memblock_double_array`).
const INIT_REGIONS: usize = 512;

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

/// Sorted, non-overlapping, non-adjacent ranges.
///
/// Starts inline with [`INIT_REGIONS`] slots so [`Self::new`] is `const fn`
/// before the direct map exists; once [`Memblock::allow_resize`] is enabled,
/// [`Memblock::double_array`] can move the backing array to dynamically
/// allocated RAM.
///
/// # Invariants
/// - When `dyn_ptr` is null, `cap == INIT_REGIONS` and `inline[..n]` holds the
///   sorted ranges.
/// - When `dyn_ptr` is non-null, it points to a properly aligned writable
///   allocation of `cap` initialized `Range` entries and `n <= cap`.
pub struct RangeSet {
    inline: [Range; INIT_REGIONS],
    dyn_ptr: *mut Range,
    cap: usize,
    dyn_phys: u64,
    dyn_size: u64,
    n: usize,
}

// SAFETY: `RangeSet` exclusively owns its optional dynamic backing buffer and
// is only accessed through `&mut self` or under `MEMBLOCK`.
unsafe impl Send for RangeSet {}

#[cfg(test)]
impl Drop for RangeSet {
    fn drop(&mut self) {
        if !self.dyn_ptr.is_null() {
            let layout =
                core::alloc::Layout::array::<Range>(self.cap).expect("valid RangeSet layout");
            // SAFETY: in `#[cfg(test)]`, `dyn_ptr` was allocated with `alloc::alloc::alloc`
            // using this exact `layout`.
            unsafe { alloc::alloc::dealloc(self.dyn_ptr.cast::<u8>(), layout) };
        }
    }
}

impl RangeSet {
    pub const fn new() -> Self {
        Self {
            inline: [Range { base: 0, end: 0 }; INIT_REGIONS],
            dyn_ptr: core::ptr::null_mut(),
            cap: INIT_REGIONS,
            dyn_phys: 0,
            dyn_size: 0,
            n: 0,
        }
    }

    fn slice(&self) -> &[Range] {
        if self.dyn_ptr.is_null() {
            &self.inline
        } else {
            // SAFETY: type invariant: `dyn_ptr` points to `cap` initialized `Range`s.
            unsafe { core::slice::from_raw_parts(self.dyn_ptr, self.cap) }
        }
    }

    fn slice_mut(&mut self) -> &mut [Range] {
        if self.dyn_ptr.is_null() {
            &mut self.inline
        } else {
            // SAFETY: type invariant: `dyn_ptr` is uniquely owned and holds `cap` `Range`s.
            unsafe { core::slice::from_raw_parts_mut(self.dyn_ptr, self.cap) }
        }
    }

    pub fn ranges(&self) -> &[Range] {
        &self.slice()[..self.n]
    }

    /// Add [base, end), merging with overlapping or adjacent ranges.
    /// False if the set is full (the range is dropped).
    pub fn add(&mut self, mut base: u64, mut end: u64) -> bool {
        if base >= end {
            return true;
        }
        let n = self.n;
        let cap = self.cap;
        let buf = self.slice_mut();
        // First range ending at or after `base`
        let lo = buf[..n].partition_point(|x| x.end < base);
        // First range starting after `end`
        let hi = buf[..n].partition_point(|x| x.base <= end);
        if lo < hi {
            base = base.min(buf[lo].base);
            end = end.max(buf[hi - 1].end);
        } else if n == cap {
            return false;
        }
        // Replace buf[lo..hi] with the merged range
        let tail = n - hi;
        buf.copy_within(hi..n, lo + 1);
        buf[lo] = Range { base, end };
        self.n = lo + 1 + tail;
        true
    }

    /// Remove [base, end) (splitting a range that straddles it), in
    /// place. False if a split found the set full (the set is then
    /// unchanged).
    pub fn remove(&mut self, base: u64, end: u64) -> bool {
        if base >= end {
            return true;
        }
        let old_n = self.n;
        let cap = self.cap;
        let buf = self.slice_mut();
        let lo = buf[..old_n].partition_point(|x| x.end <= base);
        let hi = buf[..old_n].partition_point(|x| x.base < end);
        if lo >= hi {
            return true;
        }
        let first = buf[lo];
        let last = buf[hi - 1];
        let left = (first.base < base).then_some(Range {
            base: first.base,
            end: base,
        });
        let right = (last.end > end).then_some(Range {
            base: end,
            end: last.end,
        });
        let keep = usize::from(left.is_some()) + usize::from(right.is_some());
        let n = old_n - (hi - lo) + keep;
        if n > cap {
            return false;
        }
        buf.copy_within(hi..old_n, lo + keep);
        for (i, piece) in left.into_iter().chain(right).enumerate() {
            buf[lo + i] = piece;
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

/// Which `RangeSet` inside [`Memblock`] is being resized.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetKind {
    Memory,
    Reserved,
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    Nomap,
}

/// RAM and reserved ranges
pub struct Memblock {
    pub memory: RangeSet,
    pub reserved: RangeSet,
    /// Ranges left out of the linear map (Linux MEMBLOCK_NOMAP)
    nomap: RangeSet,
    /// True once the direct map is live and `double_array` may allocate RAM
    /// (Linux `memblock_can_resize`).
    can_resize: bool,
}

impl Memblock {
    pub const fn new() -> Self {
        Self {
            memory: RangeSet::new(),
            reserved: RangeSet::new(),
            nomap: RangeSet::new(),
            can_resize: false,
        }
    }

    /// Allow `memory`, `reserved`, and `nomap` arrays to grow dynamically via
    /// [`Self::double_array`] once the direct map of RAM is live (Linux
    /// `memblock_allow_resize`).
    pub fn allow_resize(&mut self) {
        self.can_resize = true;
    }

    fn set_mut(&mut self, which: SetKind) -> &mut RangeSet {
        match which {
            SetKind::Memory => &mut self.memory,
            SetKind::Reserved => &mut self.reserved,
            SetKind::Nomap => &mut self.nomap,
        }
    }

    /// Find the highest page-aligned free physical range of `bytes` bytes,
    /// excluding any overlap with `avoid` (`[start, end)`), so `double_array`
    /// called from `reserve()` or `mark_nomap()` never places the resized
    /// backing array inside the pending range (Linux `new_area_start`).
    fn find_free_array(&self, bytes: u64, avoid: Option<(u64, u64)>) -> Option<u64> {
        let mut found = None;
        self.for_each_free(|base, end| {
            let mut consider = |seg_b: u64, seg_e: u64| {
                if let Some(top) = seg_e.checked_sub(bytes).map(|t| t & PAGE_MASK)
                    && top >= seg_b
                {
                    found = Some(top);
                }
            };
            match avoid {
                Some((ab, ae)) if ab < end && ae > base => {
                    if base < ab {
                        consider(base, ab);
                    }
                    if ae < end {
                        consider(ae, end);
                    }
                }
                _ => consider(base, end),
            }
        });
        found
    }

    /// Double the backing array of `which` (Linux `memblock_double_array`).
    /// `avoid` excludes a pending `[start, end)` range not yet recorded in
    /// `reserved`/`nomap`. Returns `false` if resizing is not yet permitted
    /// or allocation fails.
    fn double_array(&mut self, which: SetKind, avoid: Option<(u64, u64)>) -> bool {
        if !self.can_resize {
            return false;
        }
        let (old_cap, n, old_size) = {
            let s = self.set_mut(which);
            (s.cap, s.n, s.dyn_size)
        };
        // If growing `memory` or `nomap`, ensure `reserved` has room to record
        // the new allocation (and split a merged range when freeing `old_size`)
        // without overflowing.
        let need_slots = 1 + usize::from(old_size != 0);
        if which != SetKind::Reserved
            && self.reserved.n + need_slots > self.reserved.cap
            && !self.double_array(SetKind::Reserved, avoid)
        {
            return false;
        }
        let Some(new_cap) = old_cap.checked_mul(2) else {
            return false;
        };
        let Some(raw_bytes) = new_cap.checked_mul(core::mem::size_of::<Range>()) else {
            return false;
        };
        let new_bytes = (raw_bytes as u64).next_multiple_of(PAGE_SIZE);

        #[cfg(not(test))]
        let (new_ptr, new_phys) = {
            let Some(pa) = self.find_free_array(new_bytes, avoid) else {
                return false;
            };
            let ptr = crate::arch::phys_to_virt(pa).cast::<Range>();
            (ptr, pa)
        };

        #[cfg(test)]
        let (new_ptr, new_phys) = {
            let Ok(layout) = core::alloc::Layout::array::<Range>(new_cap) else {
                return false;
            };
            // SAFETY: non-zero layout (`new_cap >= 1024`, `size_of::<Range>() == 16`).
            let raw = unsafe { alloc::alloc::alloc(layout) }.cast::<Range>();
            if raw.is_null() {
                return false;
            }
            (raw, 0u64)
        };

        let (old_phys, old_size) = {
            let s = self.set_mut(which);
            // SAFETY: `new_ptr` points to `new_cap` writable, aligned `Range`
            // slots (at least `new_bytes` bytes from `for_each_free` or `alloc`).
            unsafe {
                core::ptr::copy_nonoverlapping(s.ranges().as_ptr(), new_ptr, n);
                core::ptr::write_bytes(new_ptr.add(n), 0, new_cap - n);
            }
            #[cfg(test)]
            if !s.dyn_ptr.is_null() {
                let old_layout = core::alloc::Layout::array::<Range>(s.cap)
                    .expect("valid previous RangeSet layout");
                // SAFETY: matches the `alloc::alloc::alloc` in the previous resize.
                unsafe { alloc::alloc::dealloc(s.dyn_ptr.cast::<u8>(), old_layout) };
            }
            let prev = (s.dyn_phys, s.dyn_size);
            s.dyn_ptr = new_ptr;
            s.cap = new_cap;
            s.dyn_phys = new_phys;
            s.dyn_size = if new_phys != 0 { new_bytes } else { 0 };
            prev
        };

        if new_phys != 0 {
            let _ = self.reserved.add(new_phys, new_phys + new_bytes);
        }
        if old_size != 0 {
            let _ = self.reserved.remove(old_phys, old_phys + old_size);
        }
        true
    }

    /// RAM at [base, base + size), trimmed to whole pages; firmware
    /// ranges past the physical address limit or wrapping are clipped
    /// A range that does not fit is dropped with a warning: that RAM goes
    /// unused, the boot goes on (Linux memblock_add failing before
    /// resizing is allowed)
    pub fn add(&mut self, base: u64, size: u64) {
        let (b, e) = inner(base, size);
        if !self.memory.add(b, e)
            && !(self.double_array(SetKind::Memory, None) && self.memory.add(b, e))
        {
            warn_dropped(b, e);
        }
    }

    /// Forget RAM at [base, base + size) (e.g. past the direct map); if
    /// a split finds the set full, that RAM stays unused as well: the
    /// whole range straddling the hole is dropped
    pub fn remove(&mut self, base: u64, size: u64) {
        let (b, e) = outer(base, size);
        if !self.memory.remove(b, e)
            && !(self.double_array(SetKind::Memory, None) && self.memory.remove(b, e))
        {
            self.drop_straddling(b, e);
        }
    }

    /// Remove every memory range meeting [b, e) whole
    fn drop_straddling(&mut self, b: u64, e: u64) {
        let m = &mut self.memory;
        let n = m.n;
        let buf = m.slice_mut();
        let mut kept = 0;
        for i in 0..n {
            let x = buf[i];
            if x.end <= b || x.base >= e {
                buf[kept] = x;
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
        if !self.reserved.add(b, e) {
            assert!(
                self.double_array(SetKind::Reserved, Some((b, e))) && self.reserved.add(b, e),
                "memblock: too many reserved ranges"
            );
        }
    }

    /// Keep the whole pages of [base, base + size) out of the linear map,
    /// and every page it touches out of use (Linux
    /// early_init_dt_reserve_memory, memblock_mark_nomap). RAM in use
    /// already is refused, as Linux does: the kernel needs it mapped. A
    /// range the table has no room for is reserved instead: mapped, but
    /// not used
    #[cfg_attr(
        all(not(test), not(target_arch = "aarch64")),
        expect(dead_code, reason = "nomap memblock tracking is aarch64-only")
    )]
    pub fn mark_nomap(&mut self, base: u64, size: u64) -> Result<(), NomapError> {
        let (b, e) = clip(base, size);
        if self.memory.overlaps(b, e) && self.reserved.overlaps(b, e) {
            return Err(NomapError::Busy);
        }
        if !self.nomap.add(b, e)
            && !(self.double_array(SetKind::Nomap, Some((b, e))) && self.nomap.add(b, e))
        {
            self.reserve(base, size);
            return Err(NomapError::Full);
        }
        Ok(())
    }

    /// Call `f(base, end)` for every RAM range of the linear map (memory
    /// minus nomap), in address order (Linux for_each_mem_range)
    fn for_each_mapped(&self, mut f: impl FnMut(u64, u64)) {
        for &m in self.memory.ranges() {
            for_each_minus(m, self.nomap.ranges(), Range::inner, &mut f);
        }
    }

    /// The first RAM range of the linear map at or after `from`, cut off
    /// there (for a caller that allocates between two)
    pub fn next_mapped(&self, from: u64) -> Option<Range> {
        let mut found = None;
        self.for_each_mapped(|base, end| {
            if found.is_none() && end > from {
                let base = base.max(from);
                found = Some(Range { base, end });
            }
        });
        found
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
    /// down, and reserve them (Linux memblock_phys_alloc)
    pub fn alloc(&mut self, size: u64, align: u64) -> Option<u64> {
        self.alloc_below(size, align, u64::MAX)
    }

    /// `alloc` ending at or below `below` (Linux memblock_alloc_low,
    /// memblock_phys_alloc_range)
    pub fn alloc_below(&mut self, size: u64, align: u64, below: u64) -> Option<u64> {
        self.alloc_range(size, align, 0, below)
    }

    /// Allocate `size` bytes aligned to `align` inside `[lo, hi)`, top down,
    /// and reserve them.
    pub fn alloc_range(&mut self, size: u64, align: u64, lo: u64, hi: u64) -> Option<u64> {
        // Free ranges come in address order: the last that fits is the
        // highest (no buffer of them on the boot stack)
        let mut found = None;
        self.for_each_free(|base, end| {
            let seg_b = base.max(lo);
            let seg_e = end.min(hi);
            if let Some(top) = seg_e.checked_sub(size).map(|t| t & !(align - 1))
                && top >= seg_b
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

    /// Free page-aligned window of up to `max_bytes` starting at or above
    /// `from` and excluding `[exclude.0, exclude.1)`. Prefers the first free
    /// subrange of at least `max_bytes` (aligned to `max_bytes` when an
    /// aligned window fits inside it), falling back to the largest subrange
    /// seen if none reaches `max_bytes`. Used by 4 KiB direct-map boot
    /// (`swapper::map_ram`) to seed mapped free table pages before walking a
    /// large leading reserved area.
    pub fn first_free_window(
        &self,
        from: u64,
        max_bytes: u64,
        exclude: (u64, u64),
    ) -> Option<Range> {
        let mut full: Option<Range> = None;
        let mut best: Option<Range> = None;
        self.for_each_free(|base, end| {
            if full.is_some() || end <= from {
                return;
            }
            let b = base.max(from);
            let mut consider = |sb: u64, se: u64| {
                if full.is_some() || se <= sb {
                    return;
                }
                let len = se - sb;
                if len >= max_bytes {
                    // Align to `max_bytes` when an aligned window fits so the
                    // seed spans one leaf page table instead of crossing one.
                    let aligned = if max_bytes.is_power_of_two() {
                        (sb.saturating_add(max_bytes - 1)) & !(max_bytes - 1)
                    } else {
                        sb
                    };
                    let start = if aligned.saturating_add(max_bytes) <= se {
                        aligned
                    } else {
                        sb
                    };
                    full = Some(Range {
                        base: start,
                        end: start + max_bytes,
                    });
                } else if best.is_none_or(|r| len > r.end - r.base) {
                    best = Some(Range { base: sb, end: se });
                }
            };
            if exclude.0 < end && exclude.1 > b {
                consider(b, exclude.0);
                consider(exclude.1.max(b), end);
            } else {
                consider(b, end);
            }
        });
        full.or(best)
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
        for i in 0..INIT_REGIONS as u64 {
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
        for i in 0..(INIT_REGIONS as u64 + 100) {
            m.add(0x10_0000 + i * 0x2000, 0x1000);
        }
        assert_eq!(m.memory.ranges().len(), INIT_REGIONS);
        assert!(m.alloc(0x1000, 0x1000).is_some());
    }

    /// Once resizing is enabled, `memory`, `reserved`, and `nomap` double
    /// dynamically past `INIT_REGIONS` without panicking.
    #[test]
    fn resize_past_initial_capacity() {
        let mut m = Memblock::new();
        m.add(0x10_0000, 0x4000_0000);
        m.allow_resize();
        for i in 0..(INIT_REGIONS as u64 + 200) {
            m.reserve(0x20_0000 + i * 0x2000, 0x1000);
        }
        assert_eq!(m.reserved.ranges().len(), INIT_REGIONS + 200);
        for i in 0..(INIT_REGIONS as u64 + 100) {
            m.add(0x8000_0000 + i * 0x2000, 0x1000);
        }
        assert_eq!(m.memory.ranges().len(), 1 + INIT_REGIONS + 100);
        for i in 0..(INIT_REGIONS as u64 + 50) {
            assert!(m.mark_nomap(0x4000_0000 + i * 0x2000, 0x1000).is_ok());
        }
        assert_eq!(m.nomap.ranges().len(), INIT_REGIONS + 50);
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
        // From inside a range, and from its end
        assert_eq!(next(0x12000), Some((0x12000, 0x13000)));
        assert_eq!(next(0x13000), Some((0x14000, 0x1f000)));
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

    /// A reservation inside a no-map range leaves all of it unmapped
    /// (the firmware's framebuffer in its carve-out)
    #[test]
    fn reserve_inside_nomap() {
        let mut m = Memblock::new();
        m.add(0x10000, 0x10000);
        assert_eq!(m.mark_nomap(0x14000, 0x8000), Ok(()));
        m.reserve(0x18000, 0x2000);
        let (mut mapped, mut free) = (Vec::new(), Vec::new());
        m.for_each_mapped(|b, e| mapped.push((b, e)));
        m.for_each_free(|b, e| free.push((b, e)));
        assert_eq!(mapped, [(0x10000, 0x14000), (0x1c000, 0x20000)]);
        assert_eq!(free, mapped);
        assert_eq!(m.alloc(0x5000, 0x1000), None);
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
    fn alloc_top_down() {
        let mut m = Memblock::new();
        m.add(0x100000, 0x200000);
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
        assert_eq!(free, 0x200000 - 0x4000);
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

    #[test]
    fn find_free_array_excludes_pending_reserved_range() {
        // Pending reserved range sits at the top of the highest free region:
        // `find_free_array` must never place the doubled array inside [b, e).
        let mut m = Memblock::new();
        m.add(0x10_0000, 0x20_0000); // [0x10_0000, 0x30_0000)
        let pending = (0x2f_0000, 0x30_0000);
        let pa = m.find_free_array(0x4000, Some(pending)).unwrap();
        assert_eq!(pa, 0x2e_c000);
        assert!(pa + 0x4000 <= pending.0 || pa >= pending.1);

        // When the pending range fills the entire free region, return None.
        assert_eq!(
            m.find_free_array(0x4000, Some((0x10_0000, 0x30_0000))),
            None
        );
    }

    #[test]
    fn first_free_window_skips_leading_reserved_and_image() {
        // A tiny 4 KiB gap precedes a 64 MiB reserved/initrd region and the
        // kernel image: `first_free_window` must skip the tiny gap and pick a
        // full 2 MiB window in the free region past the image.
        let mut m = Memblock::new();
        m.add(0x4000_0000, 0x1000_0000); // 256 MiB RAM
        m.reserve(0x4000_1000, 0x03ff_f000); // leaves 4 KiB gap at [0x4000_0000, 0x4000_1000)
        let image = (0x4400_0000, 0x4420_0000);
        let win = m.first_free_window(0, 2 << 20, image).unwrap();
        assert_eq!(
            win,
            Range {
                base: 0x4420_0000,
                end: 0x4440_0000
            }
        );
        let p = m.alloc_range(0x1000, 0x1000, win.base, win.end).unwrap();
        assert_eq!(p, 0x443f_f000);
    }
}
