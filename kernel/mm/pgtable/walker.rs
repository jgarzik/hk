//! Shared 4-level user page-table walker (x86-64 PML4->PDPT->PD->PT and
//! aarch64 L0->L1->L2->L3).
//!
//! All architecture-specific descriptor bit encodings, memory barriers,
//! break-before-make sequences, and cache maintenance live behind
//! [`crate::arch::UserPteOps`]. Generic kernel code reaches these `unsafe fn`
//! walkers only through the lifetime-pinned handles in [`super`] (`PgTables`,
//! `Pte`, `Pmd`, `Dir`, `PgPrune`).

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{CurrentArch, Leaf, Pte, UserPteOps};
use crate::mm::{PAGE_MASK, PAGE_SHIFT, PAGE_SIZE};

/// Entries in one 4KB page-table level (512 x 8 bytes).
const ENTRIES_PER_TABLE: usize = 512;

/// 2MB huge-page offset mask.
const HUGE_PAGE_MASK: u64 = (2 << 20) - 1;

/// `va` lies in the user half (below `A::TASK_SIZE`): user page-table walkers
/// never reach the kernel half (x86 PML4 256-511) nor alias a user entry with
/// an address past the user range (arm64 TTBR0).
#[inline]
fn user_va<A: UserPteOps>(va: u64) -> bool {
    va < A::TASK_SIZE
}

/// Entry `idx` (mod 512) of the table frame `table`, reached through `A::table_virt`.
#[inline]
fn slot<A: UserPteOps>(table: u64, idx: u64) -> *mut u64 {
    A::table_virt(table).wrapping_add((idx & 511) as usize)
}

/// Atomically load the descriptor at `p`.
///
/// # Safety
/// `p` is an entry of a live table frame.
#[inline]
unsafe fn load(p: *mut u64) -> Pte {
    // SAFETY: a live entry (the caller's guarantee); page-table entries
    // are only accessed atomically.
    Pte::new(unsafe { AtomicU64::from_ptr(p) }.load(Ordering::Acquire))
}

/// Allocate a zeroed frame for a user page table, not yet linked into any
/// table (Linux `pte_alloc_one`, `pmd_alloc_one`). Taken with no page-table
/// lock held so it may reclaim. Returns `None` if out of memory.
#[inline]
pub fn table_alloc<A: UserPteOps>() -> Option<u64> {
    A::alloc_table_frame()
}

/// Install table frame `new` in upper-level entry `slot` if it is still empty
/// (Linux `pmd_install`, `pud_populate`). Returns `false` if another caller
/// installed an entry first (the caller still owns `new`).
///
/// # Safety
/// `slot` is an upper-level entry of a live user table with its address space's
/// `page_table_lock` held (no split under way); `new` is a zeroed table frame
/// owned by the caller, taken over on success.
#[inline]
pub(crate) unsafe fn table_install<A: UserPteOps>(slot: &AtomicU64, new: u64) -> bool {
    // SAFETY: caller upholds `UserPteOps::install_table_entry` invariants.
    unsafe { A::install_table_entry(slot, new) }
}

/// Pointer to the 2MB-level (PD/L2) entry for `va` in the tables rooted at
/// `root` (Linux `pmd_offset`); `None` if outside user space or if an upper
/// level is missing or maps a huge/block leaf.
///
/// # Safety
/// `root` is a live top-level table, and no table under it that maps `va` is
/// freed during the call.
pub(crate) unsafe fn pmd_ptr<A: UserPteOps>(root: u64, va: u64) -> Option<*mut u64> {
    if !user_va::<A>(va) {
        return None;
    }
    let mut table = root;
    for shift in [39, 30] {
        // SAFETY: an entry of `root` or of a table under it mapping `va`,
        // kept for the call (the caller's guarantee).
        table = A::table_of(unsafe { load(slot::<A>(table, va >> shift)) })?;
    }
    Some(slot::<A>(table, va >> 21))
}

/// Pointer to the 4KB leaf (PT/L3) entry for `va` in the tables rooted at
/// `root` (present or not, e.g. a swap or protnone entry); `None` if an upper
/// level is missing or maps a huge page.
///
/// # Safety
/// As [`pmd_ptr`].
pub(crate) unsafe fn pte_ptr<A: UserPteOps>(root: u64, va: u64) -> Option<*mut u64> {
    // SAFETY: the caller's guarantee.
    let pmd = unsafe { pmd_ptr::<A>(root, va) }?;
    // SAFETY: an entry of a table under `root` mapping `va`, kept.
    let pt = A::table_of(unsafe { load(pmd) })?;
    Some(slot::<A>(pt, va >> PAGE_SHIFT))
}

/// Why [`pmd_alloc`] or [`pte_alloc`] has no entry for an address. The
/// cause is the one met on the way down: a caller must not guess it from
/// a later look at the tables, which may have changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoEntry {
    /// A table could not be allocated (the only failure of Linux
    /// `pmd_alloc` and `pte_alloc`)
    NoMem,
    /// A huge/block entry maps the address at an upper level: there is
    /// no table under it (Linux callers see the huge pmd and retry)
    Huge,
    /// Not an address of the tables (outside user space, or the range
    /// the caller pinned)
    Range,
}

/// The child table under upper-level entry `p`, calling `install` to allocate
/// and install one while the entry is empty: `NoMem` if `install` fails,
/// `Huge` if the entry, read once settled, is a huge/block leaf.
///
/// # Safety
/// `p` is an upper-level entry of a live user table; `install` changes the
/// entry it is handed only through [`table_install`].
unsafe fn next_alloc<A: UserPteOps>(
    p: *mut u64,
    install: &mut dyn FnMut(&AtomicU64) -> bool,
) -> Result<u64, NoEntry> {
    // SAFETY: a live entry (the caller's guarantee), accessed atomically.
    let entry = unsafe { AtomicU64::from_ptr(p) };
    loop {
        let e = crate::mm::vma::huge_page::pmd_settled(entry);
        if e != 0 {
            return A::table_of(Pte::new(e)).ok_or(NoEntry::Huge);
        }
        if !install(entry) {
            return Err(NoEntry::NoMem);
        }
    }
}

/// Pointer to the 2MB-level (PD/L2) entry for `va`, installing missing upper
/// tables via `install` (Linux `pmd_alloc`); [`NoEntry`] outside user space,
/// out of memory, or if a 1GB huge page covers `va`.
///
/// # Safety
/// As [`pmd_ptr`]; `install` changes the entry it is handed only through
/// [`table_install`].
pub(crate) unsafe fn pmd_alloc<A: UserPteOps>(
    root: u64,
    va: u64,
    install: &mut dyn FnMut(&AtomicU64) -> bool,
) -> Result<*mut u64, NoEntry> {
    if !user_va::<A>(va) {
        return Err(NoEntry::Range);
    }
    let mut table = root;
    for shift in [39, 30] {
        // SAFETY: an entry of `root` or of a table under it mapping `va`,
        // kept for the call; `install` as required.
        table = unsafe { next_alloc::<A>(slot::<A>(table, va >> shift), install) }?;
    }
    Ok(slot::<A>(table, va >> 21))
}

/// Pointer to the 4KB leaf (PT/L3) entry for `va`, installing missing tables
/// via `install` (Linux `pte_alloc`); [`NoEntry`] outside user space, out of
/// memory, or if a 2MB huge page covers `va`.
///
/// # Safety
/// As [`pmd_alloc`].
pub(crate) unsafe fn pte_alloc<A: UserPteOps>(
    root: u64,
    va: u64,
    install: &mut dyn FnMut(&AtomicU64) -> bool,
) -> Result<*mut u64, NoEntry> {
    // SAFETY: the caller's guarantee.
    let pmd = unsafe { pmd_alloc::<A>(root, va, install) }?;
    // SAFETY: the 2MB-level entry of `va` under `root`, kept; `install` as required.
    let pt = unsafe { next_alloc::<A>(pmd, install) }?;
    Ok(slot::<A>(pt, va >> PAGE_SHIFT))
}

/// Physical address `va` maps to in the user tables rooted at `root` (a 4KB
/// page or 2MB huge page); `None` if not hardware-present or outside user
/// space.
///
/// # Safety
/// As [`pmd_ptr`].
pub(crate) unsafe fn translate<A: UserPteOps>(root: u64, va: u64) -> Option<u64> {
    // SAFETY: the caller's guarantee.
    let pmd = unsafe { pmd_ptr::<A>(root, va) }?;
    // SAFETY: the 2MB-level entry of `va` under `root`, kept.
    let e = unsafe { load(pmd) };
    if A::is_huge_pmd(e) {
        return Some((A::pte_addr(e) & !HUGE_PAGE_MASK) | (va & HUGE_PAGE_MASK));
    }
    let pt = A::table_of(e)?;
    // SAFETY: the 4KB entry of `va`, in a table kept like the others.
    let leaf = unsafe { load(slot::<A>(pt, va >> PAGE_SHIFT)) };
    A::is_hw_present(leaf).then(|| A::pte_addr(leaf) | (va & !PAGE_MASK))
}

/// Fill the PTE table `pt` with the 512 4KB entries equivalent to the 2MB
/// entry `pmd`: same frames, permissions, and accessed/dirty bits (Linux
/// `__split_huge_pmd_locked`). Returns the 2MB frame's physical base.
///
/// # Safety
/// `pt` is a table frame owned by the caller that no table holds yet.
pub(crate) unsafe fn split_table<A: UserPteOps>(pt: u64, pmd: Pte) -> u64 {
    let base = A::pte_addr(pmd) & !HUGE_PAGE_MASK;
    for i in 0..ENTRIES_PER_TABLE as u64 {
        let e = A::split_huge_to_pte(pmd, base + i * PAGE_SIZE);
        // SAFETY: entry `i` of the caller's unreachable table frame.
        unsafe { slot::<A>(pt, i).write(e.raw()) };
    }
    base
}

/// Detached page tables waiting to be freed, linked through their own struct
/// pages (Linux ptdesc `pt_list`): tearing down never allocates, whatever
/// memory is left.
///
/// # Invariants
/// Each frame came from `A::alloc_table_frame`, is in no table and on no
/// other list, and belongs to this one.
pub(super) struct TableList<A: UserPteOps = CurrentArch> {
    /// The last one added; 0 if none (never a table: frame 0 is reserved)
    head: u64,
    _arch: PhantomData<A>,
}

impl<A: UserPteOps> TableList<A> {
    pub(super) const fn new() -> Self {
        // INVARIANT: no frame
        Self {
            head: 0,
            _arch: PhantomData,
        }
    }

    /// Add the table frame `phys`.
    ///
    /// # Safety
    /// `phys` came from `A::alloc_table_frame` and was just taken out of its
    /// parent table; it is the list's from here.
    pub(super) unsafe fn push(&mut self, phys: u64) {
        A::set_next_table(phys, self.head);
        // INVARIANT: the caller's guarantee
        self.head = phys;
    }

    /// Take the table added last, the caller's from here.
    pub(super) fn pop(&mut self) -> Option<u64> {
        let phys = core::mem::take(&mut self.head);
        if phys == 0 {
            return None;
        }
        self.head = A::take_next_table(phys);
        Some(phys)
    }
}

/// The user page tables of an address space, detached from its top-level table
/// by [`detach_user`].
///
/// # Invariants
/// Each frame is a PUD/L1 table detached from its address space, which no CPU
/// walks once the caller flushes them, owned by this value along with every
/// table under it.
pub struct UserTables<A: UserPteOps = CurrentArch> {
    top: TableList<A>,
}

/// Detach the user half from top-level table `root` (Linux `exit_mmap`:
/// `unmap_vmas` + `free_pgtables`, first half): top-level user slots
/// (`0..A::USER_ROOT_SLOTS`) are cleared atomically while the tables below are
/// kept intact for [`UserTables::free`], which runs after the caller flushes
/// every CPU that may still walk them. The shared kernel half (if any) and the
/// root frame itself are left untouched.
///
/// # Safety
/// `root` is a live top-level table whose user tables no one else reaches (no
/// handle to them lives or is made later), and the caller frees them only after
/// flushing all CPUs.
pub(crate) unsafe fn detach_user<A: UserPteOps>(root: u64) -> UserTables<A> {
    let mut top = TableList::new();
    // From the last, so that they are freed from the first
    for i in (0..A::USER_ROOT_SLOTS).rev() {
        debug_assert!(A::is_user_root_slot(i));
        // SAFETY: an entry of the live root (the caller's guarantee),
        // only accessed atomically.
        let raw =
            unsafe { AtomicU64::from_ptr(slot::<A>(root, i as u64)) }.swap(0, Ordering::AcqRel);
        if let Some(child) = A::table_of(Pte::new(raw)) {
            // SAFETY: a table of the root, just taken out of it
            unsafe { top.push(child) };
        }
    }
    A::detach_user_barrier();
    // INVARIANT: the user tables, detached and owned by this value.
    UserTables { top }
}

impl<A: UserPteOps> UserTables<A> {
    /// Release each user leaf (to `put`) and free every detached table frame.
    pub fn free(mut self, put: &mut dyn FnMut(Leaf)) {
        while let Some(t) = self.top.pop() {
            free_level::<A>(t, 2, put);
        }
    }
}

/// Release the detached table at `phys` and everything below it:
/// `level` 2 is PUD/L1, 1 is PMD/L2, 0 is PTE/L3.
fn free_level<A: UserPteOps>(phys: u64, level: u32, put: &mut dyn FnMut(Leaf)) {
    for i in 0..ENTRIES_PER_TABLE as u64 {
        // SAFETY: a detached table frame that no CPU walks, owned by the
        // `UserTables` being freed (its type invariant).
        let e = Pte::new(unsafe { slot::<A>(phys, i).read() });
        match level {
            0 if A::pte_present(e) => put(Leaf::Page(A::pte_addr(e))),
            0 if !e.is_empty() => put(Leaf::Swap(e.raw())),
            // 1GB user pages are never created
            2 => {
                if let Some(child) = A::table_of(e) {
                    free_level::<A>(child, 1, put);
                }
            }
            1 if A::is_huge_pmd(e) => put(Leaf::Huge(A::pte_addr(e) & !HUGE_PAGE_MASK)),
            1 => {
                if let Some(child) = A::table_of(e) {
                    free_level::<A>(child, 0, put);
                }
            }
            _ => {}
        }
    }
    // A PMD table: free any page tables its 2MB pages deposited for splits
    if level == 1 {
        A::free_pmd_deposits(phys);
    }
    // SAFETY: a table of the detached tree (`UserTables`' invariant:
    // from `alloc_table_frame`, walked by no CPU), each reached once;
    // its children are freed above
    unsafe { A::free_table_frame(phys) };
}

/// Generic 4-level user-space root page table parameterized over [`UserPteOps`].
///
/// # Invariants
/// `root_phys` is a live top-level table owned by its holder (allocated via
/// [`Self::new_user`]). The shared kernel root is never wrapped in this type
/// (`Self::kernel_root` returns only its physical address), so safe code can
/// never mutate the kernel root through it.
pub struct UserPageTable<A: UserPteOps> {
    root_phys: u64,
    _arch: PhantomData<A>,
}

impl<A: UserPteOps> UserPageTable<A> {
    /// Create a new user-space root page table (zeroed 4KB frame).
    pub fn new_user() -> Option<Self> {
        let root_phys = crate::FRAME_ALLOCATOR.alloc_zeroed_frame()?.into_raw_u64();
        Some(Self {
            root_phys,
            _arch: PhantomData,
        })
    }

    /// Link the shared kernel half into this top-level table (x86-64: PML4
    /// entries 256..512 from swapper; aarch64: no-op because TTBR1 is separate).
    pub fn copy_kernel_mappings(&mut self) {
        A::copy_kernel_mappings(self.root_phys);
    }

    /// Physical address of this top-level table (CR3 / TTBR0).
    #[inline]
    pub fn root_table_phys(&self) -> u64 {
        self.root_phys
    }

    /// Top-level root physical address kernel threads run on.
    #[inline]
    pub fn kernel_root() -> u64 {
        A::kernel_root()
    }
}

#[cfg(test)]
#[path = "walker_tests.rs"]
mod tests;
