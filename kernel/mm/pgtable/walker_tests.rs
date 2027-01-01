//! Unit tests for the generic page-table walker (`kernel/mm/pgtable/walker.rs`).

use super::*;
use crate::arch::PageFlags;
use crate::mm::Prot;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use spin::Mutex;

/// Heap-backed 4KB-aligned mock page-table arena for host unit tests.
/// Each allocated table's "physical address" is its 4KB-aligned heap pointer
/// (bits `[47:12]` non-zero, low 12 bits zero).
#[repr(C, align(4096))]
struct MockTable([u64; ENTRIES_PER_TABLE]);

struct ArenaState {
    allocated: Vec<u64>,
    freed: Vec<u64>,
    deposits_freed: Vec<u64>,
    /// (table, next) of the tables on a `TableList`
    next: Vec<(u64, u64)>,
    barriers: usize,
}

impl ArenaState {
    const fn new() -> Self {
        Self {
            allocated: Vec::new(),
            freed: Vec::new(),
            deposits_freed: Vec::new(),
            next: Vec::new(),
            barriers: 0,
        }
    }
}

static TEST_LOCK: Mutex<()> = Mutex::new(());
static ARENA: Mutex<ArenaState> = Mutex::new(ArenaState::new());

fn reset_arena() {
    let mut a = ARENA.lock();
    a.allocated.clear();
    a.freed.clear();
    a.deposits_freed.clear();
    a.next.clear();
    a.barriers = 0;
}

fn arena_alloc() -> Option<u64> {
    let b = Box::new(MockTable([0u64; ENTRIES_PER_TABLE]));
    let ptr = Box::into_raw(b) as u64;
    assert_eq!(ptr & 0xfff, 0, "MockTable must be 4KB aligned");
    ARENA.lock().allocated.push(ptr);
    Some(ptr)
}

fn arena_free(phys: u64) {
    ARENA.lock().freed.push(phys);
    // SAFETY: `phys` was produced by `Box::into_raw(Box<MockTable>)` in `arena_alloc`.
    unsafe {
        drop(Box::from_raw(core::ptr::with_exposed_provenance_mut::<
            MockTable,
        >(phys as usize)))
    };
}

fn arena_set_next(phys: u64, next: u64) {
    ARENA.lock().next.push((phys, next));
}

fn arena_take_next(phys: u64) -> u64 {
    let mut a = ARENA.lock();
    let i = a.next.iter().position(|&(t, _)| t == phys);
    a.next.swap_remove(i.expect("table on no list")).1
}

fn arena_free_deposits(phys: u64) {
    ARENA.lock().deposits_freed.push(phys);
}

// Mock x86-64 UserPteOps encoding
struct MockX86;

const X86_PRESENT: u64 = 1 << 0;
const X86_WRITABLE: u64 = 1 << 1;
const X86_USER: u64 = 1 << 2;
const X86_ACCESSED: u64 = 1 << 5;
const X86_DIRTY: u64 = 1 << 6;
const X86_HUGE: u64 = 1 << 7;
const X86_COW: u64 = 1 << 9;
const X86_PROTNONE: u64 = 1 << 10;
const X86_NX: u64 = 1 << 63;
const X86_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

impl UserPteOps for MockX86 {
    const TASK_SIZE: u64 = 0x0000_7FFF_FFFF_F000;
    const PTE_ADDR_MASK: u64 = X86_ADDR_MASK;
    const USER_ROOT_SLOTS: usize = 256;

    fn table_virt(phys: u64) -> *mut u64 {
        core::ptr::with_exposed_provenance_mut(phys as usize)
    }
    fn alloc_table_frame() -> Option<u64> {
        arena_alloc()
    }
    unsafe fn free_table_frame(phys: u64) {
        arena_free(phys);
    }
    fn set_next_table(phys: u64, next: u64) {
        arena_set_next(phys, next);
    }
    fn take_next_table(phys: u64) -> u64 {
        arena_take_next(phys)
    }
    fn free_pmd_deposits(phys: u64) {
        arena_free_deposits(phys);
    }
    fn kernel_root() -> u64 {
        0
    }
    fn is_table(e: Pte) -> bool {
        e.0 & (X86_PRESENT | X86_HUGE) == X86_PRESENT
    }
    fn is_huge_pmd(e: Pte) -> bool {
        e.0 & (X86_PRESENT | X86_HUGE) == X86_PRESENT | X86_HUGE
    }
    fn is_hw_present(e: Pte) -> bool {
        e.0 & X86_PRESENT != 0
    }
    fn pte_present(e: Pte) -> bool {
        e.0 & X86_PRESENT != 0 || Self::pte_protnone(e)
    }
    fn pte_protnone(e: Pte) -> bool {
        e.0 & (X86_PRESENT | X86_PROTNONE | crate::mm::SwapEntry::SWAP_MARKER) == X86_PROTNONE
    }
    fn pte_write(e: Pte) -> bool {
        e.0 & X86_WRITABLE != 0
    }
    fn pte_exec(e: Pte) -> bool {
        e.0 & X86_NX == 0
    }
    fn pte_young(e: Pte) -> bool {
        e.0 & X86_ACCESSED != 0
    }
    fn pte_dirty(e: Pte) -> bool {
        e.0 & X86_DIRTY != 0
    }
    fn pte_cow(e: Pte) -> bool {
        e.0 & X86_COW != 0
    }
    #[cfg(feature = "mmcheck")]
    fn pte_kexec(_e: Pte) -> bool {
        false
    }
    #[cfg(feature = "mmcheck")]
    fn pte_global(_e: Pte) -> bool {
        false
    }
    fn mk_table(table_phys: u64) -> Pte {
        Pte::new(table_phys | X86_PRESENT | X86_WRITABLE | X86_USER)
    }
    fn mk_pte(phys: u64, prot: Prot) -> Pte {
        let mut pte = phys | X86_PRESENT | X86_USER | X86_ACCESSED;
        if prot.contains(Prot::WRITE) {
            pte |= X86_WRITABLE;
        }
        if !prot.contains(Prot::EXEC) {
            pte |= X86_NX;
        }
        if prot.is_empty() {
            return Self::pte_modify(Pte::new(pte), prot);
        }
        Pte::new(pte)
    }
    fn mk_huge_pmd(pa: u64, flags: PageFlags) -> Pte {
        let mut e = (pa & X86_ADDR_MASK) | X86_PRESENT | X86_HUGE;
        if flags.contains(PageFlags::WRITE) {
            e |= X86_WRITABLE;
        }
        if flags.contains(PageFlags::USER) {
            e |= X86_USER;
        }
        if !flags.contains(PageFlags::EXECUTE) {
            e |= X86_NX;
        }
        Pte::new(e)
    }
    fn split_huge_to_pte(pmd: Pte, pa: u64) -> Pte {
        let flags = (pmd.0 & !X86_ADDR_MASK & !X86_HUGE) | X86_PRESENT;
        Pte::new((pa & X86_ADDR_MASK) | flags)
    }
    fn pte_modify(e: Pte, prot: Prot) -> Pte {
        let keep = e.0 & !(X86_PRESENT | X86_WRITABLE | X86_NX | X86_PROTNONE);
        if prot.is_empty() {
            return Pte::new(keep | X86_PROTNONE | X86_NX);
        }
        let mut out = keep | X86_PRESENT;
        if prot.contains(Prot::WRITE) && e.0 & X86_COW == 0 {
            out |= X86_WRITABLE;
        }
        if !prot.contains(Prot::EXEC) {
            out |= X86_NX;
        }
        Pte::new(out)
    }
    fn pmd_mkprot(pmd: Pte, writable: bool, executable: bool) -> Pte {
        let mut out = pmd.0 & !(X86_WRITABLE | X86_NX);
        if writable {
            out |= X86_WRITABLE;
        }
        if !executable {
            out |= X86_NX;
        }
        Pte::new(out)
    }
    fn pte_mkold(e: Pte) -> Pte {
        Pte::new(e.0 & !X86_ACCESSED)
    }
    fn pte_mkclean(e: Pte) -> Pte {
        Pte::new(e.0 & !X86_DIRTY)
    }
    fn pte_mkyoung(e: Pte) -> Pte {
        Pte::new(e.0 | X86_ACCESSED)
    }
    fn pte_mkwrite(e: Pte) -> Pte {
        Pte::new((e.0 & !X86_COW) | X86_WRITABLE | X86_ACCESSED | X86_DIRTY)
    }
    fn pte_wrprotect(e: Pte) -> Pte {
        Pte::new(e.0 & !(X86_WRITABLE | X86_DIRTY))
    }
    fn pte_mkcow(e: Pte) -> Pte {
        Pte::new((e.0 & !X86_WRITABLE) | X86_COW)
    }
    unsafe fn pmd_populate(pmd: &AtomicU64, pt: u64) {
        pmd.store(Self::mk_table(pt).raw(), Ordering::Release);
    }
    fn pmd_set_huge(pmd: &AtomicU64, v: Pte) -> bool {
        pmd.compare_exchange(0, v.raw(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

// Mock AArch64 UserPteOps encoding
struct MockArm64;

const ARM_BLOCK: u64 = 0b01;
const ARM_TABLE: u64 = 0b11;
const ARM_PAGE: u64 = 0b11;
const ARM_AF: u64 = 1 << 10;
const ARM_NG: u64 = 1 << 11;
const ARM_AP_EL0_RW: u64 = 0b01 << 6;
const ARM_AP_EL0_RO: u64 = 0b11 << 6;
const ARM_AP_RDONLY: u64 = 1 << 7;
const ARM_PXN: u64 = 1 << 53;
const ARM_UXN: u64 = 1 << 54;
const ARM_COW: u64 = 1 << 55;
const ARM_PROTNONE: u64 = 1 << 58;
const ARM_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

impl UserPteOps for MockArm64 {
    const TASK_SIZE: u64 = 1 << 48;
    const PTE_ADDR_MASK: u64 = ARM_ADDR_MASK;
    const USER_ROOT_SLOTS: usize = 512;

    fn table_virt(phys: u64) -> *mut u64 {
        core::ptr::with_exposed_provenance_mut(phys as usize)
    }
    fn alloc_table_frame() -> Option<u64> {
        arena_alloc()
    }
    unsafe fn free_table_frame(phys: u64) {
        arena_free(phys);
    }
    fn set_next_table(phys: u64, next: u64) {
        arena_set_next(phys, next);
    }
    fn take_next_table(phys: u64) -> u64 {
        arena_take_next(phys)
    }
    fn free_pmd_deposits(phys: u64) {
        arena_free_deposits(phys);
    }
    fn kernel_root() -> u64 {
        0
    }
    fn is_table(e: Pte) -> bool {
        e.0 & 0b11 == ARM_TABLE
    }
    fn is_huge_pmd(e: Pte) -> bool {
        e.0 & 0b11 == ARM_BLOCK
    }
    fn is_hw_present(e: Pte) -> bool {
        e.0 & 0b11 == ARM_PAGE
    }
    fn pte_present(e: Pte) -> bool {
        e.0 & 1 != 0 || Self::pte_protnone(e)
    }
    fn pte_protnone(e: Pte) -> bool {
        e.0 & (1 | ARM_PROTNONE | crate::mm::SwapEntry::SWAP_MARKER) == ARM_PROTNONE
    }
    fn pte_write(e: Pte) -> bool {
        e.0 & ARM_AP_RDONLY == 0
    }
    fn pte_exec(e: Pte) -> bool {
        e.0 & ARM_UXN == 0
    }
    fn pte_young(e: Pte) -> bool {
        e.0 & ARM_AF != 0
    }
    fn pte_dirty(_e: Pte) -> bool {
        false
    }
    fn pte_cow(e: Pte) -> bool {
        e.0 & ARM_COW != 0
    }
    #[cfg(feature = "mmcheck")]
    fn pte_kexec(e: Pte) -> bool {
        e.0 & 1 != 0 && e.0 & ARM_PXN == 0
    }
    #[cfg(feature = "mmcheck")]
    fn pte_global(e: Pte) -> bool {
        e.0 & 1 != 0 && e.0 & ARM_NG == 0
    }
    fn mk_table(table_phys: u64) -> Pte {
        Pte::new((table_phys & ARM_ADDR_MASK) | ARM_TABLE)
    }
    fn mk_pte(phys: u64, prot: Prot) -> Pte {
        let mut pte = (phys & ARM_ADDR_MASK) | ARM_PAGE | ARM_AF | ARM_NG | ARM_PXN;
        pte |= if prot.contains(Prot::WRITE) {
            ARM_AP_EL0_RW
        } else {
            ARM_AP_EL0_RO
        };
        if !prot.contains(Prot::EXEC) {
            pte |= ARM_UXN;
        }
        if prot.is_empty() {
            return Self::pte_modify(Pte::new(pte), prot);
        }
        Pte::new(pte)
    }
    fn mk_huge_pmd(pa: u64, flags: PageFlags) -> Pte {
        let mut e = (pa & ARM_ADDR_MASK) | ARM_BLOCK | ARM_AF | ARM_NG | ARM_PXN;
        e |= if flags.contains(PageFlags::WRITE) {
            ARM_AP_EL0_RW
        } else {
            ARM_AP_EL0_RO
        };
        if !flags.contains(PageFlags::EXECUTE) {
            e |= ARM_UXN;
        }
        Pte::new(e)
    }
    fn split_huge_to_pte(pmd: Pte, pa: u64) -> Pte {
        let attrs = pmd.0 & !ARM_ADDR_MASK & !0b11;
        Pte::new((pa & ARM_ADDR_MASK) | attrs | ARM_PAGE)
    }
    fn pte_modify(e: Pte, prot: Prot) -> Pte {
        let keep = e.0 & !(1 | ARM_AP_RDONLY | ARM_PXN | ARM_UXN | ARM_PROTNONE);
        if prot.is_empty() {
            return Pte::new(keep | ARM_PROTNONE | ARM_AP_RDONLY | ARM_PXN | ARM_UXN);
        }
        let mut out = keep | 1 | ARM_PXN;
        if !prot.contains(Prot::WRITE) || e.0 & ARM_COW != 0 {
            out |= ARM_AP_RDONLY;
        }
        if !prot.contains(Prot::EXEC) {
            out |= ARM_UXN;
        }
        Pte::new(out)
    }
    fn pmd_mkprot(pmd: Pte, writable: bool, executable: bool) -> Pte {
        let mut out = pmd.0 & !(ARM_AP_RDONLY | ARM_UXN);
        if !writable {
            out |= ARM_AP_RDONLY;
        }
        if !executable {
            out |= ARM_UXN;
        }
        Pte::new(out)
    }
    fn pte_mkold(e: Pte) -> Pte {
        Pte::new(e.0 & !ARM_AF)
    }
    fn pte_mkclean(e: Pte) -> Pte {
        e
    }
    fn pte_mkyoung(e: Pte) -> Pte {
        Pte::new(e.0 | ARM_AF)
    }
    fn pte_mkwrite(e: Pte) -> Pte {
        Pte::new((e.0 & !(ARM_COW | ARM_AP_RDONLY)) | ARM_AP_EL0_RW | ARM_AF)
    }
    fn pte_wrprotect(e: Pte) -> Pte {
        Pte::new(e.0 | ARM_AP_EL0_RO)
    }
    fn pte_mkcow(e: Pte) -> Pte {
        Pte::new(e.0 | ARM_AP_EL0_RO | ARM_COW)
    }
    unsafe fn pmd_populate(pmd: &AtomicU64, pt: u64) {
        pmd.store(Self::mk_table(pt).raw(), Ordering::Release);
    }
    fn pmd_set_huge(pmd: &AtomicU64, v: Pte) -> bool {
        pmd.compare_exchange(0, v.raw(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    fn detach_user_barrier() {
        ARENA.lock().barriers += 1;
    }
}

fn run_walker_suite<A: UserPteOps>(expect_detach_barrier: bool) {
    let _guard = TEST_LOCK.lock();
    reset_arena();

    // 1. table_alloc returns zeroed 4KB-aligned frame
    let root = table_alloc::<A>().expect("alloc root");
    // SAFETY: freshly allocated MockTable
    assert!((0..512).all(|i| unsafe { slot::<A>(root, i).read() } == 0));

    // 2. table_install succeeds on empty slot and fails on already-occupied slot
    let t1 = table_alloc::<A>().expect("alloc t1");
    let t2 = table_alloc::<A>().expect("alloc t2");
    let test_slot = AtomicU64::new(0);
    // SAFETY: local slot and owned zeroed table frames
    assert!(unsafe { table_install::<A>(&test_slot, t1) });
    assert_eq!(
        A::table_of(Pte::new(test_slot.load(Ordering::Acquire))),
        Some(t1)
    );
    // SAFETY: racing install must fail and leave t1 intact
    assert!(!unsafe { table_install::<A>(&test_slot, t2) });
    assert_eq!(
        A::table_of(Pte::new(test_slot.load(Ordering::Acquire))),
        Some(t1)
    );
    // SAFETY: this test's frames; `test_slot` is not used again
    unsafe {
        A::free_table_frame(t1);
        A::free_table_frame(t2);
    }

    // Helper installer callback
    let mut install = |s: &AtomicU64| -> bool {
        let Some(new) = table_alloc::<A>() else {
            return false;
        };
        // SAFETY: slot in our live test tree, `new` freshly zeroed
        let ok = unsafe { table_install::<A>(s, new) };
        if !ok {
            // SAFETY: not installed: still this closure's own
            unsafe { A::free_table_frame(new) };
        }
        true
    };

    // 3. pte_alloc + translate for 4KB page, protnone, swap, and out-of-range VA
    let va_page: u64 = 0x0000_0040_0020_3000;
    let va_protnone: u64 = va_page + PAGE_SIZE;
    let va_swap: u64 = va_page + 2 * PAGE_SIZE;
    let va_huge: u64 = 0x0000_0040_0040_0000; // next 2MB region
    let pa_page: u64 = 0x0000_0000_1234_5000;
    let pa_protnone: u64 = 0x0000_0000_2345_6000;
    let pa_huge: u64 = 0x0000_0000_0080_0000; // 2MB aligned
    let swap_raw: u64 = crate::mm::SwapEntry::SWAP_MARKER | (42 << 12);

    // Before allocation, lookups return None.
    // SAFETY: `root` is a valid, exclusively-owned mock page-table root from `table_alloc`.
    unsafe {
        assert!(pmd_ptr::<A>(root, va_page).is_none());
        assert!(pte_ptr::<A>(root, va_page).is_none());
        assert!(translate::<A>(root, va_page).is_none());

        // Past TASK_SIZE is always rejected.
        let past = A::TASK_SIZE;
        assert_eq!(
            pmd_alloc::<A>(root, past, &mut install),
            Err(NoEntry::Range)
        );
        assert_eq!(
            pte_alloc::<A>(root, past, &mut install),
            Err(NoEntry::Range)
        );
        assert!(translate::<A>(root, A::TASK_SIZE).is_none());

        // Allocate and map 4KB page.
        let p_page = pte_alloc::<A>(root, va_page, &mut install).expect("pte_alloc");
        assert_eq!(pte_ptr::<A>(root, va_page), Some(p_page));
        let pte_val = A::mk_pte(pa_page, Prot::READ | Prot::WRITE);
        AtomicU64::from_ptr(p_page).store(pte_val.raw(), Ordering::Release);
        assert_eq!(translate::<A>(root, va_page + 0xabc), Some(pa_page + 0xabc));

        // Map PROT_NONE page (present to software, NOT hardware-present to translate).
        let p_pn = pte_alloc::<A>(root, va_protnone, &mut install).expect("protnone");
        let pn_val = A::mk_pte(pa_protnone, Prot::NONE);
        assert!(A::pte_present(pn_val));
        assert!(A::pte_protnone(pn_val));
        assert!(!A::is_hw_present(pn_val));
        AtomicU64::from_ptr(p_pn).store(pn_val.raw(), Ordering::Release);
        assert_eq!(translate::<A>(root, va_protnone), None);

        // Install a swap entry (non-present, non-zero).
        let p_swap = pte_alloc::<A>(root, va_swap, &mut install).expect("swap");
        assert!(!A::pte_present(Pte::new(swap_raw)));
        AtomicU64::from_ptr(p_swap).store(swap_raw, Ordering::Release);
        assert_eq!(translate::<A>(root, va_swap), None);

        // 4. Map a 2MB huge page, verify translate + pte_ptr/pte_alloc return None.
        let p_pmd = pmd_alloc::<A>(root, va_huge, &mut install).expect("pmd_alloc");
        let huge_val = A::mk_huge_pmd(
            pa_huge,
            PageFlags::READ | PageFlags::WRITE | PageFlags::USER,
        );
        assert!(A::is_huge_pmd(huge_val));
        assert!(A::pmd_set_huge(AtomicU64::from_ptr(p_pmd), huge_val));
        let tables = ARENA.lock().allocated.len();
        assert_eq!(
            translate::<A>(root, va_huge + 0x12_3456),
            Some(pa_huge + 0x12_3456)
        );
        assert!(pte_ptr::<A>(root, va_huge).is_none());
        // A huge page there is not a lack of memory, whether or not
        // a table could be had
        let huge = Err(NoEntry::Huge);
        assert_eq!(pte_alloc::<A>(root, va_huge, &mut install), huge);
        assert_eq!(pte_alloc::<A>(root, va_huge, &mut |_| false), huge);
        assert_eq!(ARENA.lock().allocated.len(), tables);

        // 5. Verify split_table expands 2MB huge PMD into 512 4KB leaf PTEs.
        let split_pt = table_alloc::<A>().expect("split pt");
        let base = split_table::<A>(split_pt, huge_val);
        assert_eq!(base, pa_huge);
        for i in [0u64, 1, 255, 511] {
            let e = Pte::new(slot::<A>(split_pt, i).read());
            assert!(A::is_hw_present(e));
            assert!(A::pte_present(e));
            assert!(A::pte_write(e));
            assert!(!A::pte_exec(e));
            assert_eq!(A::pte_addr(e), pa_huge + i * PAGE_SIZE);
        }
        // SAFETY: this test's frame, linked nowhere
        unsafe { A::free_table_frame(split_pt) };

        // If x86-64 (USER_ROOT_SLOTS < 512), plant a sentinel in kernel slot 256
        // and verify detach_user leaves kernel half untouched.
        if A::USER_ROOT_SLOTS < ENTRIES_PER_TABLE {
            slot::<A>(root, A::USER_ROOT_SLOTS as u64).write(0xdead_beef_0001);
        }

        // 6. detach_user + free_level visits every leaf and frees every table.
        let tables = detach_user::<A>(root);
        if expect_detach_barrier {
            assert_eq!(ARENA.lock().barriers, 1);
        } else {
            assert_eq!(ARENA.lock().barriers, 0);
        }
        // User slots cleared, kernel slot preserved.
        for i in 0..A::USER_ROOT_SLOTS as u64 {
            assert_eq!(slot::<A>(root, i).read(), 0);
        }
        if A::USER_ROOT_SLOTS < ENTRIES_PER_TABLE {
            assert_eq!(
                slot::<A>(root, A::USER_ROOT_SLOTS as u64).read(),
                0xdead_beef_0001
            );
        }

        let mut leaves = vec![];
        tables.free(&mut |leaf| leaves.push(leaf));
        assert_eq!(
            leaves,
            vec![
                Leaf::Page(pa_page),
                Leaf::Page(pa_protnone),
                Leaf::Swap(swap_raw),
                Leaf::Huge(pa_huge),
            ]
        );
    }
    // Root frame itself is left to the caller
    // SAFETY: this test's root, its tree detached and freed above
    unsafe { A::free_table_frame(root) };

    let a = ARENA.lock();
    assert_eq!(
        a.allocated.len(),
        a.freed.len(),
        "every allocated table frame must be freed"
    );
    assert_eq!(
        a.deposits_freed.len(),
        1,
        "free_level must invoke free_pmd_deposits on the PMD table"
    );
}

/// `pte_alloc` says why it has no entry: `NoMem` when a table cannot
/// be installed, at whichever level, `Huge` under a 2MB page whether
/// or not memory is to be had (it is no lack of memory)
fn run_no_entry<A: UserPteOps>() {
    let _guard = TEST_LOCK.lock();
    reset_arena();
    let root = table_alloc::<A>().expect("alloc root");
    let mut install = |s: &AtomicU64| -> bool {
        let new = table_alloc::<A>().expect("table");
        // SAFETY: a slot of this test's tree, `new` freshly zeroed
        if !unsafe { table_install::<A>(s, new) } {
            // SAFETY: not installed: still this closure's own
            unsafe { A::free_table_frame(new) };
        }
        true
    };
    let va: u64 = 0x0000_0040_0020_3000;
    // SAFETY: `root` is this test's own mock tree
    unsafe {
        // The tables put in stay: the walk fails one level further
        // down each time, for the three levels of tables
        for ok in [0u32, 1, 1] {
            let mut left = ok;
            let mut some = |s: &AtomicU64| {
                let go = left > 0;
                left -= u32::from(go);
                go && install(s)
            };
            assert_eq!(pte_alloc::<A>(root, va, &mut some), Err(NoEntry::NoMem));
            assert!(pte_ptr::<A>(root, va).is_none());
        }
        assert!(pte_alloc::<A>(root, va, &mut install).is_ok());

        let va_huge = va + (1 << 30);
        let pmd = pmd_alloc::<A>(root, va_huge, &mut install).expect("pmd");
        let flags = PageFlags::READ | PageFlags::USER;
        let entry = A::mk_huge_pmd(0x80_0000, flags);
        assert!(A::pmd_set_huge(AtomicU64::from_ptr(pmd), entry));
        let huge = Err(NoEntry::Huge);
        assert_eq!(pte_alloc::<A>(root, va_huge, &mut install), huge);
        assert_eq!(pte_alloc::<A>(root, va_huge, &mut |_| false), huge);
        // Gone again (split or unmapped): the next walk allocates
        AtomicU64::from_ptr(pmd).store(0, Ordering::Release);
        assert!(pte_alloc::<A>(root, va_huge, &mut install).is_ok());

        detach_user::<A>(root).free(&mut |_| {});
    }
    // SAFETY: this test's root, its tree detached and freed above
    unsafe { A::free_table_frame(root) };
    let a = ARENA.lock();
    assert_eq!(a.allocated.len(), a.freed.len());
}

/// Tables come back from a list once each, the last one added first
#[test]
fn table_list_links_through_the_tables() {
    let _guard = TEST_LOCK.lock();
    reset_arena();
    let t: Vec<u64> = (0..3).filter_map(|_| arena_alloc()).collect();
    let mut l = TableList::<MockX86>::new();
    for &p in &t {
        // SAFETY: a fresh table frame, in no table
        unsafe { l.push(p) };
    }
    let back: Vec<u64> = core::iter::from_fn(|| l.pop()).collect();
    assert_eq!(back, [t[2], t[1], t[0]]);
    assert!(l.pop().is_none() && ARENA.lock().next.is_empty());
    t.into_iter().for_each(arena_free);
}

#[test]
fn no_entry_says_why_x86_64() {
    run_no_entry::<MockX86>();
}

#[test]
fn no_entry_says_why_aarch64() {
    run_no_entry::<MockArm64>();
}

#[test]
fn shared_walker_x86_64_encoding() {
    run_walker_suite::<MockX86>(false);
}

#[test]
fn shared_walker_aarch64_encoding() {
    run_walker_suite::<MockArm64>(true);
}
