//! /proc/<pid>/maps, smaps and smaps_rollup (Linux fs/proc/task_mmu.c)
//!
//! Locking: the mmap_lock is held for reading over the whole file, each
//! page table's PTE lock over the count of its entries
//! (`mm::pagewalk`). The text grows with the number of VMAs, through a
//! fallible buffer (ENOMEM).

use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::paging;
use crate::fs::KernelError;
use crate::mm::filemap::AS_SHMEM;
use crate::mm::huge_page::{HUGE_PAGE_SIZE, can_use_huge_pages};
use crate::mm::page::{Page, phys_to_page};
use crate::mm::pagewalk::{PteWalk, walk_pte_range};
use crate::mm::pgtable::{PgTables, Pmd};
use crate::mm::swap::swapfile::swap_count;
use crate::mm::{self, Mm, MmStruct, PAGE_SIZE, PROT_EXEC, PROT_READ, PROT_WRITE, SwapEntry, Vma};
use crate::util::kmem::KVec;

/// /proc/<pid>/maps: one line per VMA
pub(super) fn gen_maps(m: &Mm) -> Result<Vec<u8>, KernelError> {
    let map = m.mmap_read_killable()?;
    let mut out = KVec::new();
    for v in map.iter() {
        show_map_vma(&mut out, &map, v)?;
    }
    Ok(out.into_vec())
}

/// /proc/<pid>/smaps: each VMA's maps line, then what its pages are
/// (Linux show_smap)
pub(super) fn gen_smaps(m: &Mm) -> Result<Vec<u8>, KernelError> {
    let map = m.mmap_read_killable()?;
    smaps_start();
    let mut out = KVec::new();
    for v in map.iter() {
        let s = gather(m, &map, v);
        show_map_vma(&mut out, &map, v)?;
        show_kb(&mut out, "Size", v.size())?;
        show_kb(&mut out, "KernelPageSize", PAGE_SIZE)?;
        show_kb(&mut out, "MMUPageSize", PAGE_SIZE)?;
        s.show(&mut out, false)?;
        let thp = v.is_thp_eligible() && can_use_huge_pages(v.start, v.end);
        line(
            &mut out,
            format_args!("THPeligible:    {:8}\n", u8::from(thp)),
        )?;
        show_vma_flags(&mut out, v)?;
    }
    Ok(out.into_vec())
}

/// /proc/<pid>/smaps_rollup: the sums over the address space (Linux
/// show_smaps_rollup)
pub(super) fn gen_smaps_rollup(m: &Mm) -> Result<Vec<u8>, KernelError> {
    let map = m.mmap_read_killable()?;
    smaps_start();
    let (mut s, mut start, mut end) = (Stats::default(), None, 0);
    for v in map.iter() {
        start.get_or_insert(v.start);
        end = v.end;
        s.add(&gather(m, &map, v));
    }
    let mut out = KVec::new();
    let head = Header {
        range: (start.unwrap_or(0), end),
        flags: *b"---p",
        offset: 0,
        ino: 0,
    };
    head.show(&mut out, b"[rollup]")?;
    s.show(&mut out, true)?;
    Ok(out.into_vec())
}

/// Append formatted text
fn line(out: &mut KVec<u8>, args: core::fmt::Arguments<'_>) -> Result<(), KernelError> {
    let mut t = alloc::string::String::new();
    let _ = t.write_fmt(args);
    out.try_extend_from_slice(t.as_bytes())?;
    Ok(())
}

// ============================================================================
// The line of /proc/<pid>/maps
// ============================================================================

/// What a maps line says before the name (Linux show_vma_header_prefix)
struct Header {
    range: (u64, u64),
    flags: [u8; 4],
    offset: u64,
    ino: u64,
}

impl Header {
    /// The line, `name` in its column
    fn show(&self, out: &mut KVec<u8>, name: &[u8]) -> Result<(), KernelError> {
        let at = out.len();
        line(
            out,
            format_args!(
                "{:08x}-{:08x} {} {:08x} 00:00 {}",
                self.range.0,
                self.range.1,
                core::str::from_utf8(&self.flags).unwrap_or(""),
                self.offset,
                self.ino
            ),
        )?;
        if !name.is_empty() {
            let pad = 73usize.saturating_sub(out.len() - at).max(1);
            out.try_extend_from_slice(&[b' '; 73][..pad])?;
            out.try_extend_from_slice(name)?;
        }
        out.try_extend_from_slice(b"\n")?;
        Ok(())
    }
}

/// One VMA's maps line (Linux show_map_vma): bounded, a name is at most
/// PATH_MAX
fn show_map_vma(out: &mut KVec<u8>, map: &MmStruct, v: &Vma) -> Result<(), KernelError> {
    let (start_brk, brk) = (map.get_start_brk(), map.get_brk());
    let name = match &v.file {
        Some(f) => {
            // seq_file_path(m, file, "\n"): a newline in a name cannot
            // start a forged line
            let mut p = Vec::new();
            let name = f
                .f_path()
                .and_then(|fp| crate::fs::dentry::d_path_link(&fp).ok());
            crate::fs::name::mangle(&mut p, &name.unwrap_or_default(), b"\n");
            p
        }
        None if v.flags & mm::VM_GROWSDOWN != 0 => b"[stack]".to_vec(),
        None if v.flags & mm::VM_SIGPAGE != 0 => b"[sigpage]".to_vec(),
        None if v.start >= start_brk
            && v.end <= brk.next_multiple_of(PAGE_SIZE)
            && brk > start_brk =>
        {
            b"[heap]".to_vec()
        }
        None => Vec::new(),
    };
    let bit = |b: bool, c: u8| if b { c } else { b'-' };
    Header {
        range: (v.start, v.end),
        flags: [
            bit(v.prot & PROT_READ != 0, b'r'),
            bit(v.prot & PROT_WRITE != 0, b'w'),
            bit(v.prot & PROT_EXEC != 0, b'x'),
            if v.is_shared() { b's' } else { b'p' },
        ],
        offset: if v.file.is_some() { v.offset } else { 0 },
        ino: v
            .file
            .as_ref()
            .and_then(|f| f.get_inode())
            .map_or(0, |i| i.ino),
    }
    .show(out, &name)
}

// ============================================================================
// Page counts
// ============================================================================

/// Fractional bits of the proportional sizes (Linux PSS_SHIFT)
const PSS_SHIFT: u32 = 12;

/// Bytes of a range's pages by kind (Linux struct mem_size_stats); the
/// proportional ones shifted by `PSS_SHIFT`
#[derive(Default)]
struct Stats {
    resident: u64,
    shared_clean: u64,
    shared_dirty: u64,
    private_clean: u64,
    private_dirty: u64,
    referenced: u64,
    anonymous: u64,
    anonymous_thp: u64,
    swap: u64,
    pss: u64,
    pss_anon: u64,
    pss_file: u64,
    pss_shmem: u64,
    pss_dirty: u64,
    pss_locked: u64,
    swap_pss: u64,
    /// The VMA being counted is locked
    locked: bool,
}

/// Before the pages are counted: none is in a CPU's batch on its way to
/// the LRU lists, where it would have one more reference
fn smaps_start() {
    crate::mm::swap::lru::lru_add_drain_all();
}

/// The counts of `v`'s pages (Linux smap_gather_stats)
fn gather(m: &Mm, map: &MmStruct, v: &Vma) -> Stats {
    let mut s = Stats {
        locked: v.is_locked(),
        ..Stats::default()
    };
    let _ = walk_pte_range(PgTables::new(m, map), v.start, v.end, &mut s);
    s
}

/// How many PTEs map `page`, whose reference count is `refs`. Only
/// anonymous pages have a map count; a file page has a reference for
/// each PTE and one for the page cache (`smaps_start` takes back those of
/// the LRU batches), so that one in use elsewhere at this moment counts
/// as shared by one more.
fn mappers(page: &Page, refs: u32) -> u32 {
    if page.is_anon() {
        page.mapcount()
    } else {
        refs.saturating_sub(1)
    }
}

/// The page the entry `e` maps has to be written before its frame can be
/// used for something else: an anonymous or tmpfs page unless it is a
/// clean copy of its swap slot (arm64 keeps no dirty bit in the entry),
/// a file's as the entry or the page says (Linux pte_dirty,
/// folio_test_dirty)
fn is_dirty(page: &Page, e: u64) -> bool {
    page.is_dirty()
        || paging::pte_dirty(e)
        || ((page.is_anon() || page.is_swapbacked()) && !page.is_swapcache())
}

impl Stats {
    /// Count `size` bytes of `page`, which `n` PTEs map, this one young
    /// and dirty as told (Linux smaps_account, smaps_page_accumulate)
    fn account(&mut self, page: &Page, n: u32, size: u64, young: bool, dirty: bool) {
        let pss = (size << PSS_SHIFT) / u64::from(n.max(1));
        self.resident += size;
        if young || page.is_referenced() {
            self.referenced += size;
        }
        self.pss += pss;
        if page.is_anon() {
            self.anonymous += size;
            self.pss_anon += pss;
        } else if page.is_swapbacked() {
            self.pss_shmem += pss;
        } else {
            self.pss_file += pss;
        }
        if self.locked {
            self.pss_locked += pss;
        }
        if dirty {
            self.pss_dirty += pss;
        }
        *match (n < 2, dirty) {
            (true, true) => &mut self.private_dirty,
            (true, false) => &mut self.private_clean,
            (false, true) => &mut self.shared_dirty,
            (false, false) => &mut self.shared_clean,
        } += size;
    }

    /// Add another range's counts
    fn add(&mut self, o: &Stats) {
        for (a, b) in [
            (&mut self.resident, o.resident),
            (&mut self.shared_clean, o.shared_clean),
            (&mut self.shared_dirty, o.shared_dirty),
            (&mut self.private_clean, o.private_clean),
            (&mut self.private_dirty, o.private_dirty),
            (&mut self.referenced, o.referenced),
            (&mut self.anonymous, o.anonymous),
            (&mut self.anonymous_thp, o.anonymous_thp),
            (&mut self.swap, o.swap),
            (&mut self.pss, o.pss),
            (&mut self.pss_anon, o.pss_anon),
            (&mut self.pss_file, o.pss_file),
            (&mut self.pss_shmem, o.pss_shmem),
            (&mut self.pss_dirty, o.pss_dirty),
            (&mut self.pss_locked, o.pss_locked),
            (&mut self.swap_pss, o.swap_pss),
        ] {
            *a += b;
        }
    }

    /// The lines smaps and smaps_rollup share (Linux __show_smap)
    fn show(&self, out: &mut KVec<u8>, rollup: bool) -> Result<(), KernelError> {
        show_kb(out, "Rss", self.resident)?;
        show_kb(out, "Pss", self.pss >> PSS_SHIFT)?;
        show_kb(out, "Pss_Dirty", self.pss_dirty >> PSS_SHIFT)?;
        if rollup {
            show_kb(out, "Pss_Anon", self.pss_anon >> PSS_SHIFT)?;
            show_kb(out, "Pss_File", self.pss_file >> PSS_SHIFT)?;
            show_kb(out, "Pss_Shmem", self.pss_shmem >> PSS_SHIFT)?;
        }
        for (name, v) in [
            ("Shared_Clean", self.shared_clean),
            ("Shared_Dirty", self.shared_dirty),
            ("Private_Clean", self.private_clean),
            ("Private_Dirty", self.private_dirty),
            ("Referenced", self.referenced),
            ("Anonymous", self.anonymous),
            ("KSM", 0),
            ("LazyFree", 0),
            ("AnonHugePages", self.anonymous_thp),
            ("ShmemPmdMapped", 0),
            ("FilePmdMapped", 0),
            ("Shared_Hugetlb", 0),
            ("Private_Hugetlb", 0),
            ("Swap", self.swap),
            ("SwapPss", self.swap_pss >> PSS_SHIFT),
            ("Locked", self.pss_locked >> PSS_SHIFT),
        ] {
            show_kb(out, name, v)?;
        }
        Ok(())
    }
}

/// "name:   <n> kB" with the number right-aligned in its column
fn show_kb(out: &mut KVec<u8>, name: &str, bytes: u64) -> Result<(), KernelError> {
    let pad = 23 - name.len();
    line(out, format_args!("{name}:{:pad$} kB\n", bytes >> 10))
}

impl PteWalk for Stats {
    type Err = core::convert::Infallible;

    /// A 2MB page, anonymous (Linux smaps_pmd_entry)
    fn huge(&mut self, pmd: Pmd<'_>, addr: u64, end: u64) -> Result<bool, Self::Err> {
        let e = pmd.get();
        if !paging::pmd_huge(e) {
            // Split under us
            return Ok(false);
        }
        if let Some(page) = phys_to_page(paging::pte_addr(e) & !(HUGE_PAGE_SIZE - 1)) {
            let size = end - addr;
            self.anonymous_thp += size;
            let (young, dirty) = (paging::pte_young(e), is_dirty(page, e));
            self.account(page, page.mapcount(), size, young, dirty);
        }
        Ok(true)
    }

    /// A 4KB page, or a swap slot (Linux smaps_pte_entry)
    fn pte(&mut self, e: &AtomicU64, _: u64) -> Result<(), Self::Err> {
        let pte = e.load(Ordering::Acquire);
        if paging::pte_present(pte) {
            let phys = paging::pte_addr(pte);
            if let Some(page) = phys_to_page(phys) {
                let n = mappers(page, crate::FRAME_ALLOCATOR.refcount(phys));
                let (young, dirty) = (paging::pte_young(pte), is_dirty(page, pte));
                self.account(page, n, PAGE_SIZE, young, dirty);
            }
        } else if SwapEntry::is_swap_pte(pte) {
            let n = swap_count(SwapEntry::from_pte(pte)).max(1);
            self.swap += PAGE_SIZE;
            self.swap_pss += (PAGE_SIZE << PSS_SHIFT) / u64::from(n);
        }
        Ok(())
    }
}

/// The VmFlags line (Linux show_smap_vma_flags): two letters for each
/// flag, in the order of Linux's bits
fn show_vma_flags(out: &mut KVec<u8>, v: &Vma) -> Result<(), KernelError> {
    let f = |bit: u32| v.flags & bit != 0;
    let shared = v.is_shared();
    // A shared mapping of a file not open for writing never becomes
    // writable (mprotect refuses it)
    let may_write = if shared && v.file.is_some() {
        v.shared_maywrite()
    } else {
        !f(mm::vma::VM_NOMAYWRITE)
    };
    let shmem = v
        .file
        .as_ref()
        .and_then(|x| x.get_inode())
        .is_some_and(|i| i.i_mapping().has_flag(AS_SHMEM));
    let account = (!shared && v.prot & PROT_WRITE != 0) || (shared && shmem);
    out.try_extend_from_slice(b"VmFlags: ")?;
    for (on, name) in [
        (v.prot & PROT_READ != 0, b"rd "),
        (v.prot & PROT_WRITE != 0, b"wr "),
        (v.prot & PROT_EXEC != 0, b"ex "),
        (shared && may_write, b"sh "),
        (true, b"mr "),
        (may_write, b"mw "),
        (!f(mm::vma::VM_NOMAYEXEC), b"me "),
        (shared, b"ms "),
        (f(mm::VM_GROWSDOWN), b"gd "),
        (f(mm::vma::VM_LOCKED), b"lo "),
        (f(mm::vma::VM_SEQ_READ), b"sr "),
        (f(mm::vma::VM_RAND_READ), b"rr "),
        (f(mm::vma::VM_DONTCOPY), b"dc "),
        (f(mm::vma::VM_DONTEXPAND), b"de "),
        (f(mm::vma::VM_LOCKONFAULT), b"lf "),
        (account && !f(mm::vma::VM_NORESERVE), b"ac "),
        (f(mm::vma::VM_NORESERVE), b"nr "),
        (f(mm::vma::VM_WIPEONFORK), b"wf "),
        (f(mm::vma::VM_DONTDUMP), b"dd "),
        (f(mm::vma::VM_MIXEDMAP), b"mm "),
        (f(mm::vma::VM_HUGEPAGE), b"hg "),
        (f(mm::vma::VM_NOHUGEPAGE), b"nh "),
    ] {
        if on {
            out.try_extend_from_slice(name)?;
        }
    }
    out.try_extend_from_slice(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The columns readers of smaps parse
    #[test]
    fn columns() {
        let mut out = KVec::new();
        show_kb(&mut out, "Rss", 4096).unwrap();
        show_kb(&mut out, "Private_Hugetlb", 0).unwrap();
        let t = out.into_vec();
        let want = "Rss:                   4 kB\nPrivate_Hugetlb:       0 kB\n";
        assert_eq!(core::str::from_utf8(&t).unwrap(), want);
    }

    #[test]
    fn header_pads_the_name() {
        let h = Header {
            range: (0x1000, 0x2000),
            flags: *b"rw-p",
            offset: 0,
            ino: 0,
        };
        let mut out = KVec::new();
        h.show(&mut out, b"").unwrap();
        h.show(&mut out, b"[heap]").unwrap();
        let t = out.into_vec();
        let mut l = t.split(|&c| c == b'\n');
        assert_eq!(
            l.next().unwrap(),
            b"00001000-00002000 rw-p 00000000 00:00 0"
        );
        let named = l.next().unwrap();
        assert_eq!((named.len(), &named[73..]), (79, &b"[heap]"[..]));
    }

    /// A page two PTEs map is shared, each having half of it
    #[test]
    fn shared_and_private() {
        let p = Page::new();
        let mut s = Stats::default();
        s.account(&p, 1, PAGE_SIZE, true, true);
        s.account(&p, 2, PAGE_SIZE, false, false);
        assert_eq!((s.private_dirty, s.shared_clean), (PAGE_SIZE, PAGE_SIZE));
        assert_eq!((s.resident, s.referenced), (2 * PAGE_SIZE, PAGE_SIZE));
        assert_eq!(s.pss >> PSS_SHIFT, PAGE_SIZE * 3 / 2);
        assert_eq!(s.pss_dirty >> PSS_SHIFT, PAGE_SIZE);
    }
}
