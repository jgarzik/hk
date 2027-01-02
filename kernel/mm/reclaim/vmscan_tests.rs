//! Unit tests for page reclaim (`kernel/mm/reclaim/vmscan.rs`).

use super::*;
use crate::mm::memcontrol::{ChargeKind, MemoryState};
use alloc::sync::Arc;
use alloc::vec;

#[test]
fn swappiness_clamped() {
    let orig = swappiness();
    set_swappiness(0);
    assert_eq!(swappiness(), 0);
    set_swappiness(500);
    assert_eq!(swappiness(), 200);
    set_swappiness(orig);
}

/// Simulated folio metadata for the in-memory `ReclaimOps` test harness
#[derive(Clone, Copy)]
struct MockFolioMeta {
    kind: MockKind,
    charge_kind: ChargeKind,
    uptodate: bool,
    unevictable_as: bool,
    dma_pinned: bool,
    referenced_ptes: usize,
    vm_locked: bool,
    unmapped: bool,
    writepage_calls: usize,
    swap_writes: usize,
    freed: bool,
    putback_list: Option<Lru>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MockKind {
    Anon,
    File,
    Shmem,
}

impl MockFolioMeta {
    fn new(kind: MockKind) -> Self {
        let charge_kind = match kind {
            MockKind::Anon => ChargeKind::Anon,
            MockKind::File => ChargeKind::File,
            MockKind::Shmem => ChargeKind::Shmem,
        };
        Self {
            kind,
            charge_kind,
            uptodate: true,
            unevictable_as: false,
            dma_pinned: false,
            referenced_ptes: 0,
            vm_locked: false,
            unmapped: false,
            writepage_calls: 0,
            swap_writes: 0,
            freed: false,
            putback_list: None,
        }
    }
}

/// RAII lock guard for `TestReclaimOps` mirroring `FolioLock` (no `unsafe`)
struct TestLock<'a> {
    page: &'a Page,
    armed: bool,
}

impl TestLock<'_> {
    fn unlock_frozen(mut self) {
        self.armed = false;
        self.page.unlock();
    }
}

impl Drop for TestLock<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.page.unlock();
        }
    }
}

/// In-memory `ReclaimOps` exercising the real unified `shrink_folio_list_with`
/// pipeline against real `Page` structs, `rmap::check_references`, refcount
/// freeze `2 -> 0`, and `memcontrol::MemoryState` accounting.
struct TestReclaimOps<'a> {
    pages: &'a [Page],
    meta: Vec<MockFolioMeta>,
    memcg: Arc<MemoryState>,
    next_swap_off: u64,
}

impl<'a> TestReclaimOps<'a> {
    fn new(pages: &'a [Page], meta: Vec<MockFolioMeta>, memcg: Arc<MemoryState>) -> Self {
        assert_eq!(pages.len(), meta.len());
        Self {
            pages,
            meta,
            memcg,
            next_swap_off: 1,
        }
    }

    fn idx(phys: u64) -> usize {
        (phys >> crate::mm::PAGE_SHIFT) as usize
    }

    fn phys(idx: usize) -> u64 {
        (idx as u64) << crate::mm::PAGE_SHIFT
    }
}

impl<'a> ReclaimOps<'a> for TestReclaimOps<'a> {
    type InodePin = usize;
    type UmountPin<'u> = ();
    type Lock = TestLock<'a>;

    fn page(&self, phys: u64) -> Option<&'a Page> {
        self.pages.get(Self::idx(phys))
    }

    fn try_lock(&self, phys: u64) -> Option<Self::Lock> {
        let pg = self.page(phys)?;
        pg.try_lock().then(|| TestLock {
            page: pg,
            armed: true,
        })
    }

    fn maybe_dma_pinned(&self, phys: u64) -> bool {
        self.meta[Self::idx(phys)].dma_pinned
    }

    fn classify_and_grab(
        &mut self,
        phys: u64,
        pg: &'a Page,
        _lock: &Self::Lock,
        inode_pin: &mut Option<Self::InodePin>,
    ) -> Result<FolioKind, ReclaimFate> {
        if pg.is_anon() {
            return Ok(FolioKind::Anon);
        }
        let idx = Self::idx(phys);
        let m = &self.meta[idx];
        if !m.uptodate {
            return Err(ReclaimFate::Keep);
        }
        if m.unevictable_as {
            return Err(ReclaimFate::Unevictable);
        }
        *inode_pin = Some(idx);
        match m.kind {
            MockKind::File => Ok(FolioKind::File { index: idx as u64 }),
            MockKind::Shmem => Ok(FolioKind::Shmem { index: idx as u64 }),
            MockKind::Anon => unreachable!(),
        }
    }

    fn trylock_super<'u>(
        &self,
        _inode_pin: &'u Self::InodePin,
    ) -> Result<Option<Self::UmountPin<'u>>, ReclaimFate> {
        Ok(Some(()))
    }

    fn folio_referenced(&mut self, f: &Victim<'a, '_, Self::InodePin>) -> (usize, bool) {
        let m = &mut self.meta[Self::idx(f.phys)];
        let refs = core::mem::take(&mut m.referenced_ptes);
        (refs, m.vm_locked)
    }

    fn add_to_swap(&mut self, phys: u64, pg: &'a Page, io: bool) -> Result<SwapEntry, ReclaimFate> {
        if !pg.is_swapcache() {
            if !io {
                return Err(ReclaimFate::Keep);
            }
            let e = SwapEntry::new(0, self.next_swap_off);
            self.next_swap_off += 1;
            pg.set_swap_private(e.raw());
            pg.set_flag(PageFlags::SWAPCACHE | PageFlags::DIRTY);
            return Ok(e);
        }
        Ok(SwapEntry::from_raw(pg.swap_private()))
    }

    fn try_to_unmap(
        &mut self,
        f: &Victim<'a, '_, Self::InodePin>,
        _anon_swap: Option<SwapEntry>,
    ) -> UnmapResult {
        let pg = f.pg;
        let m = &mut self.meta[Self::idx(f.phys)];
        if m.vm_locked || m.dma_pinned {
            return UnmapResult::Unevictable;
        }
        if pg.mapcount() > 0 {
            pg.set_mapcount(0);
            m.unmapped = true;
        }
        UnmapResult::Unmapped
    }

    fn pageout(
        &mut self,
        f: &Victim<'a, '_, Self::InodePin>,
        _lock: &Self::Lock,
        anon_swap: Option<SwapEntry>,
        opts: ReclaimOpts,
    ) -> Result<Option<SwapEntry>, ReclaimFate> {
        let pg = f.pg;
        let m = &mut self.meta[Self::idx(f.phys)];
        match f.kind {
            FolioKind::Anon => {
                let e = anon_swap.ok_or(ReclaimFate::Activate)?;
                if pg.is_dirty() {
                    if !opts.io {
                        return Err(ReclaimFate::Keep);
                    }
                    pg.clear_flag(PageFlags::DIRTY);
                    m.swap_writes += 1;
                }
                Ok(Some(e))
            }
            FolioKind::File { .. } => {
                if pg.is_dirty() {
                    if !opts.io || !opts.may_writepage {
                        return Err(ReclaimFate::Activate);
                    }
                    pg.clear_flag(PageFlags::DIRTY);
                    m.writepage_calls += 1;
                }
                Ok(None)
            }
            FolioKind::Shmem { .. } => {
                if pg.refcount() > 2 {
                    return Err(ReclaimFate::Keep);
                }
                let e = SwapEntry::new(0, self.next_swap_off);
                self.next_swap_off += 1;
                m.swap_writes += 1;
                Ok(Some(e))
            }
        }
    }

    fn remove_mapping(
        &mut self,
        f: &Victim<'a, '_, Self::InodePin>,
        swap: Option<SwapEntry>,
    ) -> bool {
        let phys = f.phys;
        let pg = &self.pages[Self::idx(phys)];
        let state_ok = match f.kind {
            FolioKind::Anon => swap.is_some(),
            FolioKind::File { .. } => !pg.is_dirty() && swap.is_none(),
            FolioKind::Shmem { .. } => swap.is_some(),
        };
        if !state_ok {
            return false;
        }
        pg.try_freeze_refcount(2, 0)
    }

    fn unlock_and_free_frozen(&mut self, phys: u64, lock: Self::Lock) {
        let idx = Self::idx(phys);
        lock.unlock_frozen();
        let pg = &self.pages[idx];
        assert_eq!(pg.refcount(), 0);
        self.meta[idx].freed = true;
        self.memcg.uncharge_for_test(1, self.meta[idx].charge_kind);
    }

    fn putback(&mut self, phys: u64, list: Lru) {
        let idx = Self::idx(phys);
        self.meta[idx].putback_list = Some(list);
        // Drop the isolation reference (mirrors `lru::putback` -> `decref`)
        self.pages[idx].dec_refcount_for_test();
    }
}

fn init_page(kind: MockKind, refcount: u32, mapcount: u32, extra_flags: PageFlags) -> Page {
    let p = Page::new();
    let base_flags = match kind {
        MockKind::Anon => PageFlags::ANON | PageFlags::SWAPBACKED,
        MockKind::File => PageFlags::empty(),
        MockKind::Shmem => PageFlags::SWAPBACKED,
    };
    p.store_flags_for_test(base_flags | extra_flags);
    p.set_refcount_for_test(refcount);
    p.set_mapcount(mapcount);
    p
}

/// `MADV_PAGEOUT` and a referenced clean file page:
/// - With `ignore_references = false`, a recently-referenced clean file page
///   is kept (`InactiveFile` on first access) or activated (`ActiveFile`
///   when `PG_REFERENCED` is already set).
/// - With `ignore_references = true` (`MADV_PAGEOUT`), the same referenced
///   clean file page is unmapped and reclaimed (`refcount 2 -> 0`, memcg
///   uncharged, not returned to any LRU list).
/// - A `VM_LOCKED` file page remains unevictable even under
///   `ignore_references = true`.
#[test]
fn madv_pageout_reclaims_referenced_clean_file_page() {
    let memcg = MemoryState::new_for_test(1, None);
    assert!(memcg.charge_for_test(4, ChargeKind::File).is_ok());

    let pages = [
        // 0: clean file page, PG_REFERENCED + accessed PTE (hot -> Activate under normal reclaim)
        init_page(MockKind::File, 2, 1, PageFlags::REFERENCED),
        // 1: clean file page, first PTE access (!PG_REFERENCED -> Keep under normal reclaim)
        init_page(MockKind::File, 2, 1, PageFlags::empty()),
        // 2: clean file page, PG_REFERENCED + accessed PTE (reclaimed under MADV_PAGEOUT)
        init_page(MockKind::File, 2, 1, PageFlags::REFERENCED),
        // 3: clean file page, VM_LOCKED (unevictable even under MADV_PAGEOUT)
        init_page(MockKind::File, 2, 1, PageFlags::REFERENCED),
    ];

    let mut meta = vec![
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
    ];
    meta[0].referenced_ptes = 1;
    meta[1].referenced_ptes = 1;
    meta[2].referenced_ptes = 1;
    meta[3].referenced_ptes = 1;
    meta[3].vm_locked = true;

    let mut ops = TestReclaimOps::new(&pages, meta, memcg.clone());

    // Normal reclaim (`ignore_references = false`) on pages 0 and 1
    let normal_opts = ReclaimOpts {
        io: true,
        ignore_references: false,
        may_writepage: false,
    };
    let freed_normal = shrink_folio_list_with(
        vec![TestReclaimOps::phys(0), TestReclaimOps::phys(1)],
        normal_opts,
        &mut ops,
    );
    assert_eq!(freed_normal, 0);
    // Page 0: activated to ActiveFile, unlocked, isolation ref dropped (2 -> 1)
    assert!(!ops.meta[0].freed);
    assert_eq!(ops.meta[0].putback_list, Some(Lru::ActiveFile));
    assert!(!pages[0].is_locked());
    assert!(pages[0].is_referenced());
    assert_eq!(pages[0].refcount(), 1);
    // Page 1: second-chance keep on InactiveFile with PG_REFERENCED now set
    assert!(!ops.meta[1].freed);
    assert_eq!(ops.meta[1].putback_list, Some(Lru::InactiveFile));
    assert!(!pages[1].is_locked());
    assert!(pages[1].is_referenced());
    assert_eq!(pages[1].refcount(), 1);
    assert_eq!(memcg.kind_bytes(ChargeKind::File), 4 * 4096);

    // MADV_PAGEOUT (`ignore_references = true`) on pages 2 and 3
    let pageout_opts = ReclaimOpts {
        io: true,
        ignore_references: true,
        may_writepage: false,
    };
    let freed_pageout = shrink_folio_list_with(
        vec![TestReclaimOps::phys(2), TestReclaimOps::phys(3)],
        pageout_opts,
        &mut ops,
    );
    assert_eq!(freed_pageout, 1);
    // Page 2: reclaimed despite PG_REFERENCED and accessed PTE!
    assert!(ops.meta[2].freed);
    assert!(ops.meta[2].unmapped);
    assert_eq!(ops.meta[2].putback_list, None);
    assert!(!pages[2].is_locked());
    assert_eq!(pages[2].refcount(), 0);
    assert_eq!(pages[2].mapcount(), 0);
    // Page 3: VM_LOCKED stays unevictable on ActiveFile even with ignore_references
    assert!(!ops.meta[3].freed);
    assert!(!ops.meta[3].unmapped);
    assert_eq!(ops.meta[3].putback_list, Some(Lru::ActiveFile));
    assert!(!pages[3].is_locked());
    assert_eq!(pages[3].refcount(), 1);
    // Exactly 1 page uncharged from memcg
    assert_eq!(memcg.kind_bytes(ChargeKind::File), 3 * 4096);
    assert_eq!(memcg.current(), 3 * 4096);
}

/// Unified `shrink_folio_list` handles anon, clean/dirty file, and shmem
/// folios through the single pipeline with exact refcount, lock, memcg,
/// and LRU state across Reclaimed, Keep, Activate, and Unevictable fates.
#[test]
fn unified_shrink_folio_list_all_kinds_and_fates() {
    let memcg = MemoryState::new_for_test(2, None);
    // 4 anon, 6 file, 4 shmem = 14 pages
    assert!(memcg.charge_for_test(4, ChargeKind::Anon).is_ok());
    assert!(memcg.charge_for_test(6, ChargeKind::File).is_ok());
    assert!(memcg.charge_for_test(4, ChargeKind::Shmem).is_ok());

    let pages = [
        // 0: cold anon (io=true) -> Reclaimed
        init_page(MockKind::Anon, 2, 1, PageFlags::empty()),
        // 1: clean swapcache anon (io=false) -> Reclaimed without I/O
        init_page(MockKind::Anon, 2, 1, PageFlags::SWAPCACHE),
        // 2: non-swapcache anon (io=false) -> Keep (InactiveAnon)
        init_page(MockKind::Anon, 2, 1, PageFlags::empty()),
        // 3: DMA-pinned anon -> Unevictable (ActiveAnon)
        init_page(MockKind::Anon, 2, 1, PageFlags::empty()),
        // 4: cold clean file -> Reclaimed
        init_page(MockKind::File, 2, 1, PageFlags::empty()),
        // 5: dirty file, may_writepage=false -> Activate (ActiveFile)
        init_page(MockKind::File, 2, 0, PageFlags::DIRTY),
        // 6: dirty file, may_writepage=true -> writepage + Reclaimed
        init_page(MockKind::File, 2, 0, PageFlags::DIRTY),
        // 7: AS_UNEVICTABLE file -> Unevictable (ActiveFile)
        init_page(MockKind::File, 2, 0, PageFlags::empty()),
        // 8: clean file with extra ref (refcount=3 -> freeze fails -> Keep)
        init_page(MockKind::File, 3, 0, PageFlags::empty()),
        // 9: cold shmem (io=true) -> Reclaimed
        init_page(MockKind::Shmem, 2, 1, PageFlags::empty()),
        // 10: shmem (io=false) -> Keep (InactiveAnon), not unmapped
        init_page(MockKind::Shmem, 2, 1, PageFlags::empty()),
        // 11: AS_UNEVICTABLE (noswap) shmem -> Unevictable (ActiveAnon)
        init_page(MockKind::Shmem, 2, 1, PageFlags::empty()),
        // 12: already PG_LOCKED shmem -> Keep (InactiveAnon), lock stays held
        init_page(MockKind::Shmem, 2, 1, PageFlags::LOCKED),
        // 13: PG_WRITEBACK file -> Keep (InactiveFile), unlocked cleanly
        init_page(MockKind::File, 2, 0, PageFlags::WRITEBACK),
    ];
    pages[1].set_swap_private(SwapEntry::new(0, 99).raw());

    let mut meta = vec![
        MockFolioMeta::new(MockKind::Anon),
        MockFolioMeta::new(MockKind::Anon),
        MockFolioMeta::new(MockKind::Anon),
        MockFolioMeta::new(MockKind::Anon),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::File),
        MockFolioMeta::new(MockKind::Shmem),
        MockFolioMeta::new(MockKind::Shmem),
        MockFolioMeta::new(MockKind::Shmem),
        MockFolioMeta::new(MockKind::Shmem),
        MockFolioMeta::new(MockKind::File),
    ];
    meta[3].dma_pinned = true;
    meta[7].unevictable_as = true;
    meta[11].unevictable_as = true;

    let mut ops = TestReclaimOps::new(&pages, meta, memcg.clone());

    // Pass 1: direct reclaim (`io=true, may_writepage=false`)
    let freed_direct = shrink_folio_list_with(
        vec![
            TestReclaimOps::phys(0),
            TestReclaimOps::phys(3),
            TestReclaimOps::phys(4),
            TestReclaimOps::phys(5),
            TestReclaimOps::phys(7),
            TestReclaimOps::phys(8),
            TestReclaimOps::phys(9),
            TestReclaimOps::phys(11),
            TestReclaimOps::phys(12),
            TestReclaimOps::phys(13),
        ],
        ReclaimOpts {
            io: true,
            ignore_references: false,
            may_writepage: false,
        },
        &mut ops,
    );
    // Freed: 0 (anon), 4 (clean file), 9 (shmem) = 3
    assert_eq!(freed_direct, 3);

    // Pass 2: NOIO reclaim (`io=false`) on clean swapcache anon (1), non-swapcache anon (2), shmem (10)
    let freed_noio = shrink_folio_list_with(
        vec![
            TestReclaimOps::phys(1),
            TestReclaimOps::phys(2),
            TestReclaimOps::phys(10),
        ],
        ReclaimOpts {
            io: false,
            ignore_references: false,
            may_writepage: false,
        },
        &mut ops,
    );
    // Freed: 1 (clean swapcache anon) = 1
    assert_eq!(freed_noio, 1);

    // Pass 3: kswapd reclaim (`io=true, may_writepage=true`) on dirty file (6)
    let freed_kswapd = shrink_folio_list_with(
        vec![TestReclaimOps::phys(6)],
        ReclaimOpts {
            io: true,
            ignore_references: false,
            may_writepage: true,
        },
        &mut ops,
    );
    assert_eq!(freed_kswapd, 1);

    // Verify per-page outcomes
    assert!(ops.meta[0].freed && ops.meta[0].swap_writes == 1 && ops.meta[0].unmapped);
    assert!(ops.meta[1].freed && ops.meta[1].swap_writes == 0 && ops.meta[1].unmapped);
    assert!(!ops.meta[2].freed && ops.meta[2].putback_list == Some(Lru::InactiveAnon));
    assert!(!ops.meta[3].freed && ops.meta[3].putback_list == Some(Lru::ActiveAnon));

    assert!(ops.meta[4].freed && ops.meta[4].unmapped);
    assert!(
        !ops.meta[5].freed
            && ops.meta[5].putback_list == Some(Lru::ActiveFile)
            && ops.meta[5].writepage_calls == 0
            && pages[5].is_dirty()
    );
    assert!(ops.meta[6].freed && ops.meta[6].writepage_calls == 1 && !pages[6].is_dirty());
    assert!(!ops.meta[7].freed && ops.meta[7].putback_list == Some(Lru::ActiveFile));
    assert!(
        !ops.meta[8].freed
            && ops.meta[8].putback_list == Some(Lru::InactiveFile)
            && pages[8].refcount() == 2
    );

    assert!(ops.meta[9].freed && ops.meta[9].swap_writes == 1 && ops.meta[9].unmapped);
    assert!(
        !ops.meta[10].freed
            && ops.meta[10].putback_list == Some(Lru::InactiveAnon)
            && !ops.meta[10].unmapped
    );
    assert!(!ops.meta[11].freed && ops.meta[11].putback_list == Some(Lru::ActiveAnon));
    assert!(
        !ops.meta[12].freed
            && ops.meta[12].putback_list == Some(Lru::InactiveAnon)
            && pages[12].is_locked()
    );
    assert!(
        !ops.meta[13].freed
            && ops.meta[13].putback_list == Some(Lru::InactiveFile)
            && !pages[13].is_locked()
    );

    // Every page other than the externally-locked page 12 must be unlocked
    for (i, pg) in pages.iter().enumerate() {
        if i != 12 {
            assert!(!pg.is_locked(), "page {i} left locked");
        }
    }

    // Exact memcg accounting after reclaim:
    // Anon: 4 - 2 (pages 0, 1) = 2
    // File: 6 - 2 (pages 4, 6) = 4
    // Shmem: 4 - 1 (page 9) = 3
    assert_eq!(memcg.kind_bytes(ChargeKind::Anon), 2 * 4096);
    assert_eq!(memcg.kind_bytes(ChargeKind::File), 4 * 4096);
    assert_eq!(memcg.kind_bytes(ChargeKind::Shmem), 3 * 4096);
    assert_eq!(memcg.current(), 9 * 4096);
}

/// Unified `do_try_to_free_pages` priority loop drives both global and
/// memcg reclaim: stops early at `nr_to_reclaim`, retries priority 0 on
/// second-chance empty pass, and restricts global cache fallback to global
/// `ZoneType::Normal` reclaim.
#[test]
fn unified_do_try_to_free_pages_priority_loop() {
    // 1. Early exit once `nr_reclaimed >= nr_to_reclaim`
    let mut sc = ScanControl {
        nr_to_reclaim: 10,
        nr_reclaimed: 0,
        io: true,
        may_writepage: false,
        highest: ZoneType::Normal,
        target_memcg: None,
        memcg_pages: None,
        cursors: core::cell::Cell::new([0; 4]),
    };
    let mut seen_prios = Vec::new();
    let mut fallback_calls = 0usize;
    let freed = do_try_to_free_pages_with(
        &mut sc,
        |prio, remaining, _| {
            seen_prios.push((prio, remaining));
            if prio == 10 {
                4
            } else if prio == 9 {
                6
            } else {
                0
            }
        },
        |_| {
            fallback_calls += 1;
            0
        },
    );
    assert_eq!(freed, 10);
    assert_eq!(sc.nr_reclaimed, 10);
    assert_eq!(seen_prios, vec![(12, 10), (11, 10), (10, 10), (9, 6)]);
    assert_eq!(fallback_calls, 0);

    // 2. Global empty pass triggers second-chance priority-0 retry, then
    //    falls back to `shrink_cache` on ZoneType::Normal
    let mut sc_global = ScanControl {
        nr_to_reclaim: 8,
        nr_reclaimed: 0,
        io: true,
        may_writepage: false,
        highest: ZoneType::Normal,
        target_memcg: None,
        memcg_pages: None,
        cursors: core::cell::Cell::new([0; 4]),
    };
    let mut global_prios = Vec::new();
    let mut global_fallback = 0usize;
    let freed_g = do_try_to_free_pages_with(
        &mut sc_global,
        |prio, _, _| {
            global_prios.push(prio);
            0
        },
        |nr| {
            global_fallback += 1;
            nr.min(3)
        },
    );
    assert_eq!(freed_g, 3);
    assert_eq!(global_fallback, 1);
    // DEF_PRIORITY..=0 (13 passes) + 1 second-chance prio-0 pass = 14 passes
    assert_eq!(global_prios.len(), DEF_PRIORITY + 2);
    assert_eq!(global_prios[0], DEF_PRIORITY);
    assert_eq!(global_prios[DEF_PRIORITY], 0);
    assert_eq!(global_prios[DEF_PRIORITY + 1], 0);

    // 3. Memcg empty pass runs the SAME priority loop + second-chance prio-0
    //    retry, but NEVER invokes global `shrink_cache` fallback
    let mask = [1u64 << 1; crate::mm::memcontrol::MEMCG_SLOT_WORDS];
    let mut sc_memcg = ScanControl {
        nr_to_reclaim: 8,
        nr_reclaimed: 0,
        io: true,
        may_writepage: false,
        highest: ZoneType::Normal,
        target_memcg: Some(&mask),
        memcg_pages: Some(64),
        cursors: core::cell::Cell::new([0; 4]),
    };
    let mut memcg_prios = Vec::new();
    let mut memcg_fallback = 0usize;
    let freed_m = do_try_to_free_pages_with(
        &mut sc_memcg,
        |prio, _, s| {
            assert!(!s.is_global());
            memcg_prios.push(prio);
            // Simulate second-chance reclaim succeeding on the extra prio-0 pass
            if memcg_prios.len() == DEF_PRIORITY + 2 {
                5
            } else {
                0
            }
        },
        |_| {
            memcg_fallback += 1;
            99
        },
    );
    assert_eq!(freed_m, 5);
    assert_eq!(memcg_prios.len(), DEF_PRIORITY + 2);
    assert_eq!(memcg_fallback, 0);
}
