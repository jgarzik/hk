//! The kernel's page table (Linux swapper_pg_dir): the kernel image and
//! the direct map of RAM
//!
//! Each arch's `kmap::init` (Linux paging_init) builds it on the boot
//! CPU, before SMP, in two steps:
//!
//! 1. On the boot tables, with tables from a small static pool:
//!    `map_image`, the image at its link address and in the direct map.
//!    Then the CPU switches to this table.
//! 2. `map_ram`: the RAM memblock knows, lowest first, with tables from
//!    the RAM mapped so far (Linux x86 init_mem_mapping), so any amount
//!    of RAM can be mapped.
//!
//! The direct map holds RAM and nothing else, to the page: a large page
//! over a hole or a reserved range would let the CPU read there on its
//! own. The image's text and read-only data are read-only through it
//! too (Linux mark_rodata_ro, mark_linear_text_alias_ro).
//!
//! Later boot code adds kernel pages below top-level entries
//! `kmap::init` created (`map_page`, `map_pmd`: vmemmap).

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::arch::paging::{RawPageTable, phys_to_virt_table};
use crate::arch::{CurrentArch, IoremapOps, KmapOps, phys_to_virt};
use crate::mm::PAGE_SIZE;
use crate::mm::alloc::memblock::MEMBLOCK;
use crate::sync::RacyCell;

/// Pages of the static pool: the image's tables and the direct map's
/// first ones. Both need a few for each section's edges, whatever the
/// size of the image or of RAM.
const POOL_PAGES: usize = 32;

/// Where physical 0 is in the direct map
const PAGE_OFFSET: u64 = <CurrentArch as KmapOps>::PAGE_OFFSET;

const _: () = assert!(size_of::<RawPageTable>() == PAGE_SIZE as usize);

#[repr(C, align(4096))]
struct Pool([RawPageTable; POOL_PAGES]);

static POOL: RacyCell<Pool> = RacyCell::new(Pool([const { RawPageTable::new() }; POOL_PAGES]));
/// Pool pages handed out
static POOL_USED: AtomicUsize = AtomicUsize::new(0);
/// Boot tables come from memblock below this; raised only once nothing
/// is free there, so that they lie together and take few of memblock's
/// reserved ranges
static TABLE_END: AtomicU64 = AtomicU64::new(0);
/// Optional pre-mapped free seed window `[SEED_BASE, SEED_END)` used on
/// 4 KiB direct-map arches (arm64) so large leading reserved areas never
/// exhaust the 32-page static boot table pool.
static SEED_BASE: AtomicU64 = AtomicU64::new(0);
static SEED_END: AtomicU64 = AtomicU64::new(0);

/// The kernel's top-level table (x86 init_top_pgt, arm64 TTBR1 root)
static SWAPPER: RacyCell<RawPageTable> = RacyCell::new(RawPageTable::new());

unsafe extern "C" {
    static __kernel_start: u8;
    static _text: u8;
    static _etext: u8;
    static _sdata: u8;
    static __kernel_end: u8;
}

/// Physical address of a kernel image symbol (Linux: __pa_symbol)
pub fn pa_symbol(va: u64) -> u64 {
    va - CurrentArch::KIMAGE_OFFSET
}

/// The kernel image in physical memory, as [start, end)
pub fn image_range() -> (u64, u64) {
    let start = pa_symbol(&raw const __kernel_start as u64);
    (start, pa_symbol(&raw const __kernel_end as u64))
}

/// The top-level table, for the arch's boot builders
pub fn swapper() -> *mut RawPageTable {
    SWAPPER.get()
}

/// Physical address of the top-level table
pub fn swapper_phys() -> u64 {
    pa_symbol(SWAPPER.get() as u64)
}

/// A zeroed page-table page from the pool, as its physical address
fn pool_page() -> u64 {
    let n = POOL_USED.load(Ordering::Relaxed);
    assert!(n < POOL_PAGES, "kmap: boot page-table pool exhausted");
    // One CPU takes pages (before SMP)
    POOL_USED.store(n + 1, Ordering::Relaxed);
    // SAFETY: page `n` of the pool, in bounds, handed out once (the
    // counter); only its address is taken
    let t = unsafe { &raw mut (*POOL.get()).0[n] };
    pa_symbol(t as u64)
}

/// A zeroed page for a table, as its physical address, while the direct
/// map has all RAM below `mapped`: free RAM from there, else the pool
fn table_page(mapped: u64) -> u64 {
    let Some(pa) = ram_page(mapped) else {
        return pool_page();
    };
    // Its own entry may be as new as this
    CurrentArch::kmap_sync();
    // SAFETY: a page memblock gave for this alone, in the direct map
    unsafe { phys_to_virt(pa).write_bytes(0, PAGE_SIZE as usize) };
    CurrentArch::table_install_barrier();
    pa
}

/// A free page of RAM below `mapped` (or inside the pre-mapped seed window), if any
fn ram_page(mapped: u64) -> Option<u64> {
    let mut mb = MEMBLOCK.lock();
    let mut below = |end| mb.alloc_below(PAGE_SIZE, PAGE_SIZE, end);
    below(TABLE_END.load(Ordering::Relaxed))
        .or_else(|| {
            TABLE_END.store(mapped, Ordering::Relaxed);
            below(mapped)
        })
        .or_else(|| {
            let sb = SEED_BASE.load(Ordering::Relaxed);
            let se = SEED_END.load(Ordering::Relaxed);
            (se > sb)
                .then(|| mb.alloc_range(PAGE_SIZE, PAGE_SIZE, sb, se))
                .flatten()
        })
}

/// Entry `idx` of `table`
///
/// # Safety
/// `table` is a live page table and `idx < 512`.
pub unsafe fn ent(table: *mut RawPageTable, idx: usize) -> *mut u64 {
    // SAFETY: a page table is 512 u64 entries (the size assert; both
    // arches' entries are transparent u64s); in bounds (the caller's
    // guarantee)
    unsafe { table.cast::<u64>().add(idx) }
}

/// The table under the upper entry `e`, a new one from `table` if absent
///
/// # Safety
/// `e` is an entry of a boot or kernel table this CPU alone changes
/// (before SMP); `table` gives zeroed frames.
pub unsafe fn descend(e: *mut u64, table: &mut dyn FnMut() -> u64) -> *mut RawPageTable {
    // SAFETY: the caller's guarantee
    unsafe {
        if !CurrentArch::pte_present(*e) {
            *e = CurrentArch::mk_table(table());
        }
        phys_to_virt_table(CurrentArch::pte_addr(*e))
    }
}

/// Next-level table under `table[idx]`, created from the pool if absent
/// (the arch's own top-level entries)
///
/// # Safety
/// `table` is a boot page table (swapper or pool page), during
/// single-CPU early boot; `idx < 512`.
pub unsafe fn next(table: *mut RawPageTable, idx: usize) -> *mut RawPageTable {
    // SAFETY: `table` is a boot table no other CPU or reference reaches
    // (the caller's guarantee); a missing entry gets a zeroed pool
    // page, itself a boot table, reached through the direct map
    unsafe { descend(ent(table, idx), &mut pool_page) }
}

/// The largest page (as its shift) that maps `p` without passing `end`:
/// 1GB where the CPU has them (`gb`), 2MB or 4KB
fn block_shift(p: u64, end: u64, gb: bool) -> u32 {
    let fits = |shift: u32| p.is_multiple_of(1 << shift) && end - p >= 1 << shift;
    match () {
        () if gb && fits(30) => 30,
        () if fits(21) => 21,
        () => 12,
    }
}

/// Map physical [p, end) at `offset` above it with `prot`, in the
/// largest pages that fit; nothing if it is empty. The direct map has
/// all RAM below `mapped(p)` when `p` is next.
///
/// # Safety
/// Boot CPU, before SMP. The virtual range is unmapped and not in use;
/// `p` and `end` are page aligned, `offset` is a multiple of 1GB.
unsafe fn map_range(offset: u64, p: u64, end: u64, prot: u64, mapped: fn(u64) -> u64) {
    // SAFETY: forwarded from caller.
    unsafe { map_range_gran(offset, p, end, prot, mapped, false) };
}

/// Like [`map_range`], using 4 KiB pages when `page_granular` is true.
///
/// # Safety
/// Same as [`map_range`].
unsafe fn map_range_gran(
    offset: u64,
    mut p: u64,
    end: u64,
    prot: u64,
    mapped: fn(u64) -> u64,
    page_granular: bool,
) {
    let gb = CurrentArch::gb_pages();
    while p < end {
        let va = offset + p;
        let shift = if page_granular {
            12
        } else {
            block_shift(p, end, gb)
        };
        // SAFETY: tables of the swapper, which this CPU alone changes,
        // reached through the direct map; `va`'s entry is unused (the
        // caller's guarantee)
        unsafe {
            let mut t = swapper();
            for upper in [39, 30, 21].into_iter().filter(|&s| s > shift) {
                t = descend(ent(t, idx(va, upper)), &mut || table_page(mapped(p)));
            }
            *ent(t, idx(va, shift)) = if shift == 12 {
                CurrentArch::mk_pte(p, prot)
            } else {
                CurrentArch::mk_block(p, prot)
            };
        }
        p += 1 << shift;
    }
}

/// Map the kernel image, at its link address and in the direct map:
/// text read-only and executable, read-only data and the per-CPU
/// template read-only (the template is only what areas are copied from,
/// after CPU 0's copy is made), data and bss writable. In the direct
/// map nothing is executable, and the x86 boot stub ahead of the text
/// is writable (the AP trampoline's table is in it).
///
/// # Safety
/// Once, on the boot CPU, on the boot tables (which reach the image
/// through the direct map).
pub unsafe fn map_image() {
    let [start, text, etext, sdata, end] = [
        &raw const __kernel_start,
        &raw const _text,
        &raw const _etext,
        &raw const _sdata,
        &raw const __kernel_end,
    ]
    .map(|s| pa_symbol(s as u64));
    let rw = CurrentArch::PROT_KERNEL;
    let ro = CurrentArch::PROT_KERNEL_RO;
    let rox = CurrentArch::PROT_KERNEL_ROX;
    let image = CurrentArch::KIMAGE_OFFSET;
    // No RAM is in the direct map yet
    let none = |_| 0;
    // SAFETY: the two ranges are the image's alone, unused in this table
    // that no CPU is on yet
    unsafe {
        map_range(image, start, text, ro, none);
        map_range(image, text, etext, rox, none);
        map_range(image, etext, sdata, ro, none);
        map_range(image, sdata, end, rw, none);
        map_range(PAGE_OFFSET, start, text, rw, none);
        map_range(PAGE_OFFSET, text, sdata, ro, none);
        map_range(PAGE_OFFSET, sdata, end, rw, none);
    }
}

/// Map `[base, end)` in the direct map, skipping up to two already-mapped
/// subranges (`excl1`, `excl2`).
///
/// # Safety
/// Same as [`map_range_gran`]; `[base, end)` minus `excl1`/`excl2` is unmapped.
unsafe fn map_ram_excluding(
    base: u64,
    end: u64,
    excl1: (u64, u64),
    excl2: Option<(u64, u64)>,
    prot: u64,
    gran: bool,
) {
    let mut segs = [(base, end), (0, 0), (0, 0), (0, 0)];
    let mut count = usize::from(end > base);
    for (eb, ee) in core::iter::once(excl1).chain(excl2) {
        if ee <= eb {
            continue;
        }
        let mut next = [(0u64, 0u64); 4];
        let mut n = 0;
        for &(sb, se) in &segs[..count] {
            if ee <= sb || eb >= se {
                next[n] = (sb, se);
                n += 1;
            } else {
                if sb < eb {
                    next[n] = (sb, eb);
                    n += 1;
                }
                if ee < se {
                    next[n] = (ee, se);
                    n += 1;
                }
            }
        }
        segs = next;
        count = n;
    }
    for &(sb, se) in &segs[..count] {
        // SAFETY: unmapped subrange of direct-mapped RAM; caller guarantees boot CPU.
        unsafe { map_range_gran(PAGE_OFFSET, sb, se, prot, |p| p, gran) };
    }
}

/// Direct map the RAM of memblock, but the image (`map_image`) and what
/// is no-map; and all of the first `DIRECT_LOW` bytes. RAM past the
/// window for the direct map is dropped from memblock.
///
/// # Safety
/// Once, on the boot CPU, on this table, after `map_image`.
pub unsafe fn map_ram() {
    let (image, image_end) = image_range();
    let prot = CurrentArch::PROT_KERNEL;
    MEMBLOCK.lock().remove(CurrentArch::DIRECT_SPAN, u64::MAX);
    let mut from = CurrentArch::DIRECT_LOW;
    let gran = CurrentArch::DIRECT_PAGE_GRANULAR;
    // SAFETY: not mapped yet; no RAM is
    unsafe { map_range_gran(PAGE_OFFSET, 0, from, prot, |_| 0, gran) };

    // On 4 KiB direct-map arches (arm64), map a 2 MiB free seed window first
    // (3 static pool pages when 2 MiB-aligned, at most 5 if unaligned) so large
    // leading reserved/initrd regions pull page-table frames from mapped free
    // RAM instead of exhausting POOL.
    let seed = if gran {
        let win = MEMBLOCK
            .lock()
            .first_free_window(from, 2 << 20, (image, image_end));
        if let Some(s) = win {
            // SAFETY: free unmapped RAM outside the kernel image, boot CPU only.
            unsafe { map_range_gran(PAGE_OFFSET, s.base, s.end, prot, |_| 0, true) };
            CurrentArch::kmap_sync();
            SEED_BASE.store(s.base, Ordering::Relaxed);
            SEED_END.store(s.end, Ordering::Relaxed);
            Some((s.base, s.end))
        } else {
            None
        }
    } else {
        None
    };

    // The lock is dropped for `map_range_gran`, which allocates tables
    let next = |from| MEMBLOCK.lock().next_mapped(from);
    while let Some(r) = next(from) {
        // SAFETY: RAM not mapped yet (excluding already-mapped image and seed
        // window), in the direct map's window.
        unsafe { map_ram_excluding(r.base, r.end, (image, image_end), seed, prot, gran) };
        from = r.end;
    }
    CurrentArch::kmap_sync();
}

/// Index of `va` in its table at the level of `shift`
pub const fn idx(va: u64, shift: u32) -> usize {
    ((va >> shift) & 511) as usize
}

/// Map the kernel page `va` to `pa` (writable, never executable) below
/// a top-level entry `kmap::init` created; missing lower tables come
/// from `table` (the physical address of a zeroed frame)
///
/// # Safety
/// Boot CPU, before SMP; `va` is unmapped and not in use.
pub unsafe fn map_page(va: u64, pa: u64, table: &mut dyn FnMut() -> u64) {
    // SAFETY: `walk`'s contract is this fn's; `va`'s entry, unmapped
    // and unused, in a live swapper table
    unsafe {
        let t = walk(va, &[39, 30, 21], table);
        *ent(t, idx(va, 12)) = CurrentArch::mk_pte(pa, CurrentArch::PROT_KERNEL);
    }
    CurrentArch::kmap_sync();
}

/// `map_page` for a 2MB page: `va` and `pa` 2MB aligned, no page table
/// below that entry yet
///
/// # Safety
/// As for `map_page`.
pub unsafe fn map_pmd(va: u64, pa: u64, table: &mut dyn FnMut() -> u64) {
    // SAFETY: as in `map_page`
    unsafe {
        let t = walk(va, &[39, 30], table);
        *ent(t, idx(va, 21)) = CurrentArch::mk_block(pa, CurrentArch::PROT_KERNEL);
    }
    CurrentArch::kmap_sync();
}

/// The table `shifts` lead to from the top level for `va`, missing ones
/// from `table`
///
/// # Safety
/// As for `map_page`.
unsafe fn walk(va: u64, shifts: &[u32], table: &mut dyn FnMut() -> u64) -> *mut RawPageTable {
    // SAFETY: the swapper and the kernel tables under it are live and,
    // before SMP (the caller's guarantee), changed by this CPU only;
    // `table` gives zeroed frames, reached through the direct map
    unsafe {
        let mut t = SWAPPER.get();
        assert!(
            CurrentArch::pte_present(*ent(t, idx(va, 39))),
            "kmap: no top-level entry"
        );
        for &shift in shifts {
            t = descend(ent(t, idx(va, shift)), table);
        }
        t
    }
}

/// Call `f(phys, size, entry)` for every leaf of the direct map, in
/// address order
fn for_each_direct(f: &mut dyn FnMut(u64, u64, u64)) {
    let first = idx(PAGE_OFFSET, 39);
    for i in 0..(CurrentArch::DIRECT_SPAN >> 39) as usize {
        // SAFETY: an entry of the top-level table, which stays
        let e = unsafe { ent(swapper(), first + i).read_volatile() };
        if CurrentArch::pte_present(e) {
            for_each_leaf(CurrentArch::pte_addr(e), (i as u64) << 39, 30, f);
        }
    }
}

/// The leaves under the kernel table at physical `table`, whose entries
/// map `1 << shift` bytes each, the first at `at` in the direct map
fn for_each_leaf(table: u64, at: u64, shift: u32, f: &mut dyn FnMut(u64, u64, u64)) {
    for i in 0..512 {
        // SAFETY: a table of the direct map, which stays
        let e = unsafe { ent(phys_to_virt_table(table), i).read_volatile() };
        let at = at + ((i as u64) << shift);
        if !CurrentArch::pte_present(e) {
            continue;
        }
        if shift > 12 && CurrentArch::pte_is_table(e) {
            for_each_leaf(CurrentArch::pte_addr(e), at, shift - 9, f);
        } else {
            f(at, 1 << shift, e);
        }
    }
}

/// Boot self-test: the direct map holds the RAM of memblock (on x86 the
/// first MB too) to the page, nothing else; each address maps itself;
/// the image's text and read-only data are read-only in it
pub fn selftest() -> crate::selftest::TestResult {
    let [text, sdata] = [&raw const _text, &raw const _sdata].map(|s| pa_symbol(s as u64));
    let low = CurrentArch::DIRECT_LOW;
    let ram = |at| MEMBLOCK.lock().next_mapped(at);
    let mod_ro = crate::module::loader::direct_ro_frames();
    let (mut bad, mut mapped) = (Ok(()), 0);
    for_each_direct(&mut |pa, size, e| {
        let end = pa + size;
        let in_ram = || ram(pa).is_some_and(|r| r.base == pa && end <= r.end);
        let expected_ro = (text < end && pa < sdata)
            || (size == crate::mm::PAGE_SIZE && mod_ro.binary_search(&pa).is_ok());
        let fault = if CurrentArch::pte_addr(e) != pa {
            "direct_map_addr"
        } else if end > low && !in_ram() {
            "direct_map_hole"
        } else if CurrentArch::pte_kwrite(e) == expected_ro {
            "direct_map_ro"
        } else {
            mapped += size;
            return;
        };
        bad = bad.and(Err((fault, pa)));
    });
    bad?;
    let (mut want, mut at) = (low, low);
    while let Some(r) = ram(at) {
        want += r.size();
        at = r.end;
    }
    if mapped == want {
        Ok(())
    } else {
        Err(("direct_map_size", mapped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SZ_2M: u64 = 2 << 20;
    const SZ_1G: u64 = 1 << 30;

    /// The pages that map [p, end), as runs of (size, count)
    fn runs(mut p: u64, end: u64, gb: bool) -> Vec<(u64, usize)> {
        let mut v: Vec<(u64, usize)> = Vec::new();
        while p < end {
            let size = 1 << block_shift(p, end, gb);
            match v.last_mut() {
                Some((s, n)) if *s == size => *n += 1,
                _ => v.push((size, 1)),
            }
            p += size;
        }
        assert_eq!(p, end);
        v
    }

    /// A range is covered exactly, by the largest pages that fit
    #[test]
    fn pages_of_a_range() {
        assert_eq!(runs(SZ_1G, 3 * SZ_1G, true), [(SZ_1G, 2)]);
        assert_eq!(
            runs(SZ_1G - SZ_2M - 0x1000, 2 * SZ_1G + SZ_2M + 0x2000, true),
            [(0x1000, 1), (SZ_2M, 1), (SZ_1G, 1), (SZ_2M, 1), (0x1000, 2)]
        );
        assert_eq!(runs(SZ_2M - 0x1000, SZ_2M + 0x1000, true), [(0x1000, 2)]);
        assert_eq!(runs(SZ_2M, 2 * SZ_2M - 0x1000, true), [(0x1000, 511)]);
    }

    /// Without 1GB pages, 2MB ones
    #[test]
    fn pages_without_1gb_support() {
        assert_eq!(runs(0, 2 * SZ_1G, false), [(SZ_2M, 1024)]);
    }
}
