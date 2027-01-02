use super::*;
use crate::mm::alloc::pgdat::Pgdat;
use core::sync::atomic::AtomicU64;

/// A zone's own per-CPU lists (host tests: leaked)
pub fn test_pcp() -> &'static crate::cpu::PerCpu<Pcp> {
    alloc::boxed::Box::leak(alloc::boxed::Box::new(crate::cpu::PerCpu::new(
        [const { Pcp::new() }; crate::util::cpumask::NR_CPUS],
    )))
}

/// A node over pfns [start, start + n) backed by a host array
pub struct TestNode {
    pub n: Pgdat,
    start: u64,
    _map: Vec<Page>,
}

impl TestNode {
    /// The zone of the first page
    fn z(&self) -> &Zone {
        self.n.zone(self.start)
    }
}

/// A node of the test's own, on which the calling thread plays CPU 0
/// (its per-CPU lists are this test's alone)
pub fn node(start: u64, n: usize) -> TestNode {
    TEST_CPU.with(|c| c.set(Some(0)));
    let map: Vec<Page> = (0..n).map(|_| Page::new()).collect();
    let base = (map.as_ptr() as usize).wrapping_sub(start as usize * 64);
    let n = Pgdat::new(test_pcp(), test_pcp());
    n.init(base, start, start + map.len() as u64, false);
    TestNode {
        n,
        start,
        _map: map,
    }
}

#[test]
fn free_range_builds_maximal_blocks() {
    let t = node(0, 4096);
    t.n.free_range(3, 4096);
    // 3 | 4..8 | 8..16 | ... | 1024..2048 2048..3072 3072..4096
    let nr = t.z().nr_blocks();
    assert_eq!(nr[0], 1);
    assert_eq!(nr[2], 1);
    assert_eq!(nr[10], 3);
    assert_eq!(t.z().nr_free(), 4093);
    assert_eq!(t.z().managed(), 4093);
    assert!(t.z().page(0).is_reserved());
}

#[test]
fn split_and_merge_back() {
    let t = node(0, 1024);
    t.n.free_range(0, 1024);
    assert_eq!(t.z().nr_blocks()[10], 1);
    let a = t.n.alloc_pages(3, Gfp::KERNEL).unwrap();
    assert_eq!(a % 8, 0);
    assert_eq!(t.z().nr_free(), 1016);
    let b = t.n.alloc_pages(9, Gfp::KERNEL).unwrap();
    assert_eq!(b % 512, 0);
    t.z().free_pages(a, 3);
    t.z().free_pages(b, 9);
    assert_eq!(t.z().nr_blocks()[10], 1);
    assert_eq!(t.z().nr_free(), 1024);
}

#[test]
fn exhaustion_and_reuse() {
    let t = node(512, 512);
    t.n.free_range(512, 1024);
    t.z().setup_pcp();
    let mut got = Vec::new();
    while let Some(p) = t.n.alloc_pages(0, Gfp::KERNEL) {
        assert!((512..1024).contains(&p));
        assert_eq!(t.z().count(p), 1);
        got.push(p);
    }
    assert_eq!(got.len(), 512);
    got.sort();
    got.dedup();
    assert_eq!(got.len(), 512);
    assert_eq!(t.n.alloc_pages(1, Gfp::KERNEL), None);
    for p in got {
        assert!(t.z().put(p));
    }
    assert_eq!(t.z().free_pages_all(), 512);
    // Higher orders come back once the per-CPU pages are merged
    assert!(t.n.alloc_pages(8, Gfp::KERNEL).is_some());
}

#[test]
fn pcp_stays_bounded() {
    let t = node(0, 8192);
    t.n.free_range(0, 8192);
    t.z().setup_pcp();
    let high = t.z().pcp_size.get().unwrap().high;
    let v: Vec<u64> = (0..2000)
        .map(|_| t.n.alloc_pages(0, Gfp::KERNEL).unwrap())
        .collect();
    for p in v {
        t.z().put(p);
    }
    let pcp = t.z().free_pages_all() - t.z().nr_free();
    assert!(pcp <= high, "pcp {pcp} > high {high}");
    assert_eq!(t.z().free_pages_all(), 8192);
}

#[test]
fn compound_counts_on_head() {
    let t = node(0, 2048);
    t.n.free_range(0, 2048);
    let h = t.n.alloc_pages(9, Gfp::KERNEL | Gfp::COMP).unwrap();
    assert!(t.z().page(h).is_head());
    assert_eq!(t.z().page(h + 7).flags_relaxed(), PageFlags::TAIL);
    t.z().get(h);
    assert!(!t.z().put(h));
    assert!(t.z().put(h));
    assert_eq!(t.z().nr_free(), 2048);
    assert_eq!(t.z().page(h + 7).flags_relaxed(), PageFlags::empty());
}

#[test]
fn split_compound_frees_page_by_page() {
    let t = node(0, 1024);
    t.n.free_range(0, 1024);
    t.z().setup_pcp();
    let h = t.n.alloc_pages(9, Gfp::KERNEL | Gfp::COMP).unwrap();
    t.z().get(h);
    t.z().split(h);
    for i in 0..512 {
        assert_eq!(t.z().count(h + i), 2);
        assert!(!t.z().put(h + i));
        assert!(t.z().put(h + i));
    }
    assert_eq!(t.z().free_pages_all(), 1024);
}

#[test]
fn saturated_count_is_sticky() {
    let t = node(0, 16);
    t.n.free_range(0, 16);
    let p = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
    t.z().page(p).set_refcount_for_test(u32::MAX - 1);
    assert!(t.z().get(p) && t.z().get(p));
    assert_eq!(t.z().count(p), u32::MAX);
    assert!(!t.z().put(p));
    assert_eq!(t.z().count(p), u32::MAX);
    // A free page's count is never dropped below zero
    let q = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
    assert!(t.z().put(q));
    assert!(!t.z().put(q));
}

/// A pin's references come and go at once, the last unpin freeing the
/// page (mm::vma::gup); a free page, or one whose count nears saturation,
/// refuses a pin
#[test]
fn pin_refs() {
    let t = node(0, 16);
    t.n.free_range(0, 16);
    let p = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
    assert!(t.z().get_n(p, 1024));
    assert_eq!(t.z().count(p), 1025);
    // The mapping goes first (munmap), the unpin frees
    assert!(!t.z().put(p));
    assert!(t.z().put_n(p, 1024));
    assert_eq!(t.z().count(p), 0);
    assert!(!t.z().get_n(p, 1024));
    assert!(!t.z().put_n(p, 1024));
    assert_eq!(t.z().count(p), 0);
    let q = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
    t.z().page(q).set_refcount_for_test(u32::MAX / 2);
    assert!(!t.z().get_n(q, 1024));
    t.z().page(q).set_refcount_for_test(1);
    assert!(t.z().put(q));
}

/// A reference taken while another CPU drops the last one either
/// lands first (the page lives on) or is refused: a page freed to a
/// free list never comes back with a count (Linux
/// get_page_unless_zero)
#[test]
fn get_never_revives_a_freed_page() {
    use core::sync::atomic::AtomicBool;
    const ROUNDS: u64 = 200_000;
    let t = node(0, 64);
    t.n.free_range(0, 64);
    let (go, done, page) = (AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0));
    let freed = AtomicBool::new(false);
    let mut revived = 0;
    std::thread::scope(|s| {
        s.spawn(|| {
            for r in 1..=ROUNDS {
                while go.load(Ordering::Acquire) != r {
                    core::hint::spin_loop();
                }
                let p = page.load(Ordering::Relaxed);
                freed.store(t.z().put(p), Ordering::Relaxed);
                done.store(r, Ordering::Release);
            }
        });
        for r in 1..=ROUNDS {
            let p = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
            page.store(p, Ordering::Relaxed);
            go.store(r, Ordering::Release);
            let got = t.z().get(p);
            while done.load(Ordering::Acquire) != r {
                core::hint::spin_loop();
            }
            if !freed.load(Ordering::Relaxed) {
                assert!(got && t.z().put(p));
            } else if t.z().count(p) != 0 {
                revived += 1;
                t.z().page(p).set_refcount_for_test(0);
            }
        }
    });
    assert_eq!(revived, 0);
}

/// Pages another CPU freed to its list are not lost to an
/// allocation that finds the buddy lists empty: the lists are
/// drained and it is tried again (Linux drain_all_pages)
#[test]
fn failed_alloc_drains_other_cpus() {
    let t = node(0, 64);
    t.n.free_range(0, 64);
    t.z().size_pcp(8, 32);
    let mut got = Vec::new();
    std::thread::scope(|s| {
        s.spawn(|| {
            TEST_CPU.with(|c| c.set(Some(1)));
            let mut v = Vec::new();
            while let Some(p) = t.n.alloc_pages(0, Gfp::KERNEL) {
                v.push(p);
            }
            assert_eq!(v.len(), 64);
            v.into_iter().for_each(|p| t.z().free_pages(p, 0));
        });
    });
    assert!(t.z().free_pages_all() - t.z().nr_free() > 0);
    while let Some(p) = t.n.alloc_pages(0, Gfp::KERNEL) {
        got.push(p);
    }
    assert_eq!(got.len(), 64);
    // A large block forms again once the pages come back
    got.into_iter().for_each(|p| t.z().free_pages(p, 0));
    t.n.drain_all();
    assert!(t.n.alloc_pages(5, Gfp::KERNEL).is_some());
}

/// User data stops at low (leaving low - min for GFP_KERNEL);
/// kernel allocations stop at min
#[test]
fn user_marks() {
    let w = [
        AtomicUsize::new(10),
        AtomicUsize::new(20),
        AtomicUsize::new(30),
    ];
    assert_eq!(alloc_mark(&w, Gfp::HIGHUSER_MOVABLE), 20);
    assert_eq!(alloc_mark(&w, Gfp::KERNEL), 10);
}

/// Pages a refill moved to this CPU's list still count toward its
/// watermark: the allocations after a refill do not fail
#[test]
fn local_list_counts_toward_watermark() {
    let t = node(0, 64);
    t.n.free_range(0, 64);
    t.z().size_pcp(8, 32);
    t.z()
        .wmark
        .iter()
        .for_each(|w| w.store(50, Ordering::Relaxed));
    // 64 free, mark 50: 14 pages may go, whatever the refills did
    let got = (0..20)
        .filter_map(|_| t.n.alloc_pages(0, Gfp::NOWAIT))
        .count();
    assert_eq!(got, 14);
}

/// Atomic and opportunistic allocations (a huge-page try on every
/// fault) fail without draining other CPUs' lists
#[test]
fn nowait_alloc_does_not_drain() {
    let t = node(0, 64);
    t.n.free_range(0, 64);
    t.z().size_pcp(8, 32);
    std::thread::scope(|s| {
        s.spawn(|| {
            TEST_CPU.with(|c| c.set(Some(1)));
            let v: Vec<_> = (0..64)
                .map_while(|_| t.n.alloc_pages(0, Gfp::KERNEL))
                .collect();
            v.into_iter().for_each(|p| t.z().free_pages(p, 0));
        });
    });
    let parked = t.z().pcp.get(1).count.load(Ordering::Relaxed);
    assert!(parked > 0);
    while t.n.alloc_pages(0, Gfp::NOWAIT).is_some() {}
    assert!(t.n.alloc_pages(0, Gfp::TRANSHUGE_LIGHT).is_none());
    assert_eq!(t.z().pcp.get(1).count.load(Ordering::Relaxed), parked);
    // A thread-context allocation drains it
    assert!(t.n.alloc_pages(0, Gfp::KERNEL).is_some());
    assert_eq!(t.z().pcp.get(1).count.load(Ordering::Relaxed), 0);
}

#[test]
fn double_free_is_refused() {
    let t = node(0, 64);
    t.n.free_range(0, 64);
    t.z().setup_pcp();
    let p = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
    t.z().free_pages(p, 0);
    let free = t.z().free_pages_all();
    t.z().free_pages(p, 0);
    assert!(!t.z().put(p));
    assert!(!t.z().get(p));
    assert_eq!(t.z().nr_bad(), 1);
    assert_eq!(t.z().free_pages_all(), free);
    // A page inside a free buddy block too
    let q = t.n.alloc_pages(3, Gfp::KERNEL).unwrap();
    t.z().free_pages(q, 3);
    t.z().free_pages(q, 3);
    assert_eq!(t.z().nr_bad(), 2);
    assert_eq!(t.z().free_pages_all(), free);
    // Every page still comes out exactly once
    let mut got = Vec::new();
    while let Some(x) = t.n.alloc_pages(0, Gfp::KERNEL) {
        got.push(x);
    }
    let n = got.len();
    got.sort();
    got.dedup();
    assert_eq!((n, got.len()), (64, 64));
}

#[test]
fn holes_are_refused_and_never_merged() {
    // RAM 0..512 and 520..1024: pages 512..520 stay reserved
    let t = node(0, 1024);
    t.n.free_range(0, 512);
    t.n.free_range(520, 1024);
    t.z().setup_pcp();
    t.z().free_pages(515, 0);
    t.z().free_pages(512, 3);
    assert_eq!(t.z().nr_bad(), 2);
    assert_eq!(t.z().free_pages_all(), 1016);
    let mut got = Vec::new();
    while let Some(p) = t.n.alloc_pages(0, Gfp::KERNEL) {
        assert!(!(512..520).contains(&p));
        got.push(p);
    }
    for p in got {
        assert!(t.z().put(p));
    }
    // No block spans the hole
    assert_eq!(t.z().nr_blocks()[10], 0);
    assert!(t.n.alloc_pages(10, Gfp::KERNEL).is_none());
    // Outside the zone: ignored, nothing touched
    t.z().free_pages(5000, 0);
    t.z().free_pages(1023, 1);
    assert_eq!(t.z().free_pages_all(), 1016);
}

#[test]
fn min_free_kbytes_formula() {
    // Linux values: 512MB -> 2896 kB (sqrt(524288 * 16)), clamps
    assert_eq!(min_free_kbytes(131072), 2896);
    assert_eq!(min_free_kbytes(16), 128);
    assert_eq!(min_free_kbytes(1 << 40), 262_144);
}

#[test]
fn watermarks_order_user_kernel_atomic() {
    let t = node(0, 16384);
    t.n.free_range(0, 16384);
    t.n.set_min_free_kb(None);
    let (min, low, high) = (
        t.z().wmark(Wmark::Min),
        t.z().wmark(Wmark::Low),
        t.z().wmark(Wmark::High),
    );
    assert!(min > 0 && min < low && low < high);
    // Drain to just above low: user allocations stop at low,
    // kernel allocations proceed down to min
    let mut held = Vec::new();
    while t.z().nr_free() > low + 1 {
        held.push(t.n.alloc_pages(0, Gfp::KERNEL).unwrap());
    }
    let mut user = 0;
    while t.n.alloc_pages(0, Gfp::HIGHUSER_MOVABLE).is_some() {
        user += 1;
    }
    assert!(user < 64, "{user}");
    assert!(t.z().nr_free() >= low - 1);
    let mut kernel = 0;
    while t.n.alloc_pages(0, Gfp::KERNEL).is_some() {
        kernel += 1;
    }
    assert!(t.z().nr_free() <= min + 1 && kernel > 0);
    assert!(t.n.alloc_pages(0, Gfp::KERNEL | Gfp::HIGH).is_some());
    while t.n.alloc_pages(0, Gfp::KERNEL | Gfp::HIGH).is_some() {}
    assert!(t.n.alloc_pages(0, Gfp::ATOMIC).is_some());
    while t.n.alloc_pages(0, Gfp::ATOMIC).is_some() {}
    assert!(t.z().nr_free() > 0);
    assert!(t.z().nr_free() <= min);
}

#[test]
fn pcp_free_drains_cold_tail() {
    let t = node(0, 64);
    t.n.free_range(0, 64);
    t.z().size_pcp(4, 8);
    // Allocate 9 order-0 pages and free them in order: oldest (coldest) is
    // pages[0], newest (hottest) is pages[8]. Freeing the 9th crosses high=8
    // and drains batch=4 pages from the cold tail (pages[0..4]) back to buddy.
    let mut pages = Vec::new();
    for _ in 0..9 {
        pages.push(t.n.alloc_pages(0, Gfp::KERNEL).unwrap());
    }
    for &p in &pages {
        assert!(t.z().put(p));
    }
    // The 5 remaining PCP pages must pop in LIFO order: pages[8], 7, 6, 5, 4.
    for &want in pages[4..].iter().rev() {
        assert_eq!(t.n.alloc_pages(0, Gfp::KERNEL).unwrap(), want);
    }
}

#[test]
fn unaligned_span_never_merges_outside() {
    // Buddies of pfns 100..103 lie below the span
    let t = node(100, 28);
    t.n.free_range(100, 128);
    assert_eq!(t.z().nr_free(), 28);
    let mut n = 0;
    while let Some(p) = t.n.alloc_pages(0, Gfp::KERNEL) {
        assert!((100..128).contains(&p));
        n += 1;
    }
    assert_eq!(n, 28);
}

#[test]
fn zone_ops_reports_bad_pages_and_free_hooks() {
    struct MockZoneOps {
        bad: Vec<(u64, &'static str)>,
        freed: Vec<u64>,
        kswapd_resets: usize,
    }
    impl ZoneOps for MockZoneOps {
        fn on_bad_page(&mut self, pfn: u64, why: &str) {
            let tag = if why.contains("double") {
                "double"
            } else if why.contains("frozen") {
                "frozen"
            } else {
                "other"
            };
            self.bad.push((pfn, tag));
        }
        fn on_page_freed(&mut self, pfn: u64, _sections: bool) {
            self.freed.push(pfn);
        }
        fn on_kswapd_reset(&mut self) {
            self.kswapd_resets += 1;
        }
    }

    let t = node(0, 64);
    t.n.free_range(0, 64);
    t.z().setup_pcp();
    let p = t.n.alloc_pages(0, Gfp::KERNEL).unwrap();
    let mut ops = MockZoneOps {
        bad: Vec::new(),
        freed: Vec::new(),
        kswapd_resets: 0,
    };

    // Freeing a referenced page via free_frozen reports bad_page without releasing.
    t.z().free_frozen_with(p, &mut ops);
    assert_eq!(ops.bad, alloc::vec![(p, "frozen")]);
    assert!(ops.freed.is_empty());
    assert_eq!(ops.kswapd_resets, 0);

    // Normal free invokes on_page_freed and on_kswapd_reset; second free (while
    // on PCP, refcount == 0) is caught as a double free.
    t.z().free_pages_with(p, 0, &mut ops);
    assert_eq!(ops.freed, alloc::vec![p]);
    assert_eq!(ops.kswapd_resets, 1);
    t.z().free_pages_with(p, 0, &mut ops);
    assert_eq!(ops.bad, alloc::vec![(p, "frozen"), (p, "double")]);
}
