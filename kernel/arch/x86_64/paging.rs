//! x86-64 paging (4-level page tables)
//!
//! Architecture-specific PTE encoding, address-space layout constants, and
//! [`UserPteOps`] implementation for x86-64 4-level paging:
//! PML4 -> PDPT -> PD -> PT -> Physical Page.
//!
//! The 4-level user page-table walker itself lives in
//! `crate::mm::pgtable::walker`, parameterized over [`UserPteOps`].

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{PageFlags, Pte, UserPteOps};

use super::X86_64Arch;

/// The base page's size is 1 << this: 4 KiB (Linux PAGE_SHIFT)
pub const PAGE_SHIFT: u32 = 12;

/// Page table entry flags
pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
const PAGE_USER: u64 = 1 << 2;
pub const PAGE_WRITE_THROUGH: u64 = 1 << 3;
pub const PAGE_CACHE_DISABLE: u64 = 1 << 4;
const PAGE_ACCESSED: u64 = 1 << 5; // Hardware-set: page was accessed
const PAGE_DIRTY: u64 = 1 << 6; // Hardware-set: page was written
pub const PAGE_HUGE: u64 = 1 << 7;
/// Global page bit (CR4.PGE): a kernel mapping, kept across CR3 writes
pub const PAGE_GLOBAL: u64 = 1 << 8;
/// COW (Copy-on-Write) flag — available OS bit 9
pub const PAGE_COW: u64 = 1 << 9;
/// Software bit of a PROT_NONE entry (Linux `_PAGE_PROTNONE`): not present
/// to the MMU so every user access faults, while preserving its frame.
const PAGE_PROTNONE: u64 = 1 << 10;
pub const PAGE_NO_EXECUTE: u64 = 1 << 63;

/// Mask for physical address in page table entry
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical address bits of a page table entry
pub const PTE_ADDR_MASK: u64 = ADDR_MASK;

/// Intermediate entries of user tables
const USER_TABLE: u64 = PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;

/// Number of entries per page table (512)
const ENTRIES_PER_TABLE: usize = 512;

// Address space layout (see kmap.rs)

/// Direct map of all RAM: physical 0 is at PAGE_OFFSET (Linux x86-64)
pub const PAGE_OFFSET: u64 = 0xFFFF_8880_0000_0000;

/// Kernel image mapping base (Linux: __START_KERNEL_map, -2GB)
pub const KERNEL_MAP: u64 = 0xFFFF_FFFF_8000_0000;

/// Loadable kernel modules (Linux MODULES_VADDR, within ±2 GiB of KERNEL_MAP
/// so `-C code-model=kernel` PC32/PLT32/32S relocations reach kernel symbols)
pub const MODULES_VADDR: u64 = 0xFFFF_FFFF_C000_0000;
pub const MODULES_SIZE: u64 = 64 << 20;

/// vmalloc/ioremap window (Linux: VMALLOC_START)
pub const VMALLOC_START: u64 = 0xFFFF_C900_0000_0000;

/// Kernel stacks (`mm::alloc::vmstack`): the vmalloc area's second gigabyte
pub const VMSTACK_START: u64 = VMALLOC_START + (1 << 30);

/// vmalloc allocations (`mm::alloc::vmalloc`): 16 GiB, in the vmalloc window's
/// PML4 entry, so every address space shares its tables
pub const VMALLOC_AREA: u64 = VMALLOC_START + (4 << 30);
pub const VMALLOC_AREA_SIZE: u64 = 16 << 30;

/// Virtual memory map: the struct page array, indexed by pfn (Linux VMEMMAP_START)
pub const VMEMMAP_START: u64 = 0xFFFF_EA00_0000_0000;

/// End of user space (Linux: TASK_SIZE_MAX, one guard page below the
/// non-canonical hole)
pub const TASK_SIZE: u64 = 0x0000_7FFF_FFFF_F000;

/// Top of the initial user stack (Linux STACK_TOP, no randomization)
pub const STACK_TOP: u64 = 0x7FFF_FFFF_F000;

/// Load address of PIE executables (Linux ELF_ET_DYN_BASE, 2/3 of
/// TASK_SIZE, without randomization)
pub const ELF_ET_DYN_BASE: u64 = 0x5555_5555_4000;

/// First PML4 entry of the kernel half
const KERNEL_PML4_START: usize = 256;

/// Convert physical address to virtual address (direct map; Linux `__va`)
#[inline]
pub fn phys_to_virt(phys: u64) -> *mut u8 {
    core::ptr::with_exposed_provenance_mut((phys + PAGE_OFFSET) as usize)
}

/// Convert a direct-map or kernel-image address to physical (Linux `__pa`)
#[inline]
pub fn virt_to_phys(virt: u64) -> u64 {
    if virt >= KERNEL_MAP {
        debug_assert!(virt < MODULES_VADDR);
        virt - KERNEL_MAP
    } else {
        debug_assert!((PAGE_OFFSET..VMALLOC_START).contains(&virt));
        virt - PAGE_OFFSET
    }
}

/// Convert physical address to page table pointer
#[inline]
pub fn phys_to_virt_table(phys: u64) -> *mut RawPageTable {
    phys_to_virt(phys).cast::<RawPageTable>()
}

/// Convert physical address to const page table pointer
#[inline]
fn phys_to_virt_table_const(phys: u64) -> *const RawPageTable {
    phys_to_virt(phys) as *const RawPageTable
}

// UserPteOps trait implementation

impl UserPteOps for X86_64Arch {
    const TASK_SIZE: u64 = TASK_SIZE;
    const PTE_ADDR_MASK: u64 = ADDR_MASK;
    const INVERT: u64 = ADDR_MASK;
    const NO_FLUSH: u64 = PAGE_COW | PAGE_PROTNONE | PAGE_ACCESSED;
    const NO_FLUSH_SET: u64 = PAGE_DIRTY;
    const USER_ROOT_SLOTS: usize = KERNEL_PML4_START;

    #[inline]
    fn table_virt(phys: u64) -> *mut u64 {
        phys_to_virt(phys).cast::<u64>()
    }

    fn copy_kernel_mappings(root: u64) {
        // SAFETY: swapper and `root` are live top-level tables reached through
        // the direct map; only the immutable kernel half is read from swapper.
        unsafe {
            let kernel_pml4 = phys_to_virt_table_const(crate::mm::pgtable::swapper::swapper_phys());
            let pml4 = phys_to_virt_table(root);
            for i in KERNEL_PML4_START..ENTRIES_PER_TABLE {
                (*pml4).entries[i] = (*kernel_pml4).entries[i];
            }
        }
    }

    #[inline]
    fn kernel_root() -> u64 {
        crate::mm::pgtable::swapper::swapper_phys()
    }

    #[inline]
    fn is_table(e: Pte) -> bool {
        e.0 & (PAGE_PRESENT | PAGE_HUGE) == PAGE_PRESENT
    }

    #[inline]
    fn is_huge_pmd(e: Pte) -> bool {
        e.0 & (PAGE_PRESENT | PAGE_HUGE) == PAGE_PRESENT | PAGE_HUGE
    }

    #[inline]
    fn is_hw_present(e: Pte) -> bool {
        e.0 & PAGE_PRESENT != 0
    }

    #[inline]
    fn pte_present(e: Pte) -> bool {
        e.0 & PAGE_PRESENT != 0 || Self::pte_protnone(e)
    }

    #[inline]
    fn pte_protnone(e: Pte) -> bool {
        e.0 & (PAGE_PRESENT | PAGE_PROTNONE | crate::mm::SwapEntry::SWAP_MARKER) == PAGE_PROTNONE
    }

    #[inline]
    fn pte_write(e: Pte) -> bool {
        e.0 & PAGE_WRITABLE != 0
    }

    #[inline]
    fn pte_exec(e: Pte) -> bool {
        e.0 & PAGE_NO_EXECUTE == 0
    }

    #[inline]
    fn pte_young(e: Pte) -> bool {
        e.0 & PAGE_ACCESSED != 0
    }

    #[inline]
    fn pte_dirty(e: Pte) -> bool {
        e.0 & PAGE_DIRTY != 0
    }

    #[inline]
    fn pte_cow(e: Pte) -> bool {
        e.0 & PAGE_COW != 0
    }

    #[cfg(feature = "mmcheck")]
    #[inline]
    fn pte_kexec(_e: Pte) -> bool {
        // SMEP faults any supervisor instruction fetch from a user page
        false
    }

    #[cfg(feature = "mmcheck")]
    #[inline]
    fn pte_global(e: Pte) -> bool {
        // CR4.PGE is on (the kernel image and direct map use G): a user
        // entry with it would outlive a CR3 switch
        e.0 & PAGE_GLOBAL != 0
    }

    #[inline]
    fn mk_table(table_phys: u64) -> Pte {
        Pte::new((table_phys & ADDR_MASK) | USER_TABLE)
    }

    fn mk_pte(phys: u64, prot: crate::mm::Prot) -> Pte {
        use crate::mm::Prot;
        let mut pte = phys | PAGE_PRESENT | PAGE_USER | PAGE_ACCESSED;
        if prot.contains(Prot::WRITE) {
            pte |= PAGE_WRITABLE;
        }
        if !prot.contains(Prot::EXEC) {
            pte |= PAGE_NO_EXECUTE;
        }
        if prot.is_empty() {
            return Self::pte_modify(Pte::new(pte), prot);
        }
        Pte::new(pte)
    }

    fn mk_huge_pmd(pa: u64, flags: PageFlags) -> Pte {
        let mut e = (pa & ADDR_MASK) | PAGE_PRESENT | PAGE_HUGE;
        if flags.contains(PageFlags::WRITE) {
            e |= PAGE_WRITABLE;
        }
        if flags.contains(PageFlags::USER) {
            e |= PAGE_USER;
        }
        if !flags.contains(PageFlags::EXECUTE) {
            e |= PAGE_NO_EXECUTE;
        }
        Pte::new(e)
    }

    #[inline]
    fn split_huge_to_pte(pmd: Pte, pa: u64) -> Pte {
        let flags = (pmd.0 & !ADDR_MASK & !PAGE_HUGE) | PAGE_PRESENT;
        Pte::new((pa & ADDR_MASK) | flags)
    }

    fn pte_modify(e: Pte, prot: crate::mm::Prot) -> Pte {
        use crate::mm::Prot;
        const PROT: u64 = PAGE_PRESENT | PAGE_WRITABLE | PAGE_NO_EXECUTE | PAGE_PROTNONE;
        let (addr, keep) = (Self::pte_addr(e), e.0 & !(ADDR_MASK | PROT));
        if prot.is_empty() {
            return Pte::new(keep | (addr ^ Self::INVERT) | PAGE_PROTNONE | PAGE_NO_EXECUTE);
        }
        let mut out = keep | addr | PAGE_PRESENT;
        if prot.contains(Prot::WRITE) && e.0 & PAGE_COW == 0 {
            out |= PAGE_WRITABLE;
        }
        if !prot.contains(Prot::EXEC) {
            out |= PAGE_NO_EXECUTE;
        }
        Pte::new(out)
    }

    fn pmd_mkprot(pmd: Pte, writable: bool, executable: bool) -> Pte {
        let mut out = pmd.0 & !(PAGE_WRITABLE | PAGE_NO_EXECUTE);
        if writable {
            out |= PAGE_WRITABLE;
        }
        if !executable {
            out |= PAGE_NO_EXECUTE;
        }
        Pte::new(out)
    }

    #[inline]
    fn pte_mkold(e: Pte) -> Pte {
        Pte::new(e.0 & !PAGE_ACCESSED)
    }

    #[inline]
    fn pte_mkclean(e: Pte) -> Pte {
        Pte::new(e.0 & !PAGE_DIRTY)
    }

    #[inline]
    fn pte_mkyoung(e: Pte) -> Pte {
        Pte::new(e.0 | PAGE_ACCESSED)
    }

    #[inline]
    fn pte_mkwrite(e: Pte) -> Pte {
        Pte::new((e.0 & !PAGE_COW) | PAGE_WRITABLE | PAGE_ACCESSED | PAGE_DIRTY)
    }

    #[inline]
    fn pte_wrprotect(e: Pte) -> Pte {
        Pte::new(e.0 & !(PAGE_WRITABLE | PAGE_DIRTY))
    }

    #[inline]
    fn pte_mkcow(e: Pte) -> Pte {
        Pte::new((e.0 & !PAGE_WRITABLE) | PAGE_COW)
    }

    #[inline]
    unsafe fn pmd_populate(pmd: &AtomicU64, pt: u64) {
        pmd.store(Self::mk_table(pt).raw(), Ordering::Release);
    }

    #[inline]
    fn pmd_set_huge(pmd: &AtomicU64, v: Pte) -> bool {
        pmd.compare_exchange(0, v.raw(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

// Raw Page Table & Entry Types (used by kmap / swapper)

/// Page table entry
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PageTableEntry(u64);

impl PageTableEntry {
    /// Create an empty (not present) entry
    pub const fn empty() -> Self {
        Self(0)
    }
}

/// A page table (PML4, PDPT, PD, or PT)
#[repr(C, align(4096))]
pub struct RawPageTable {
    /// Page table entries (512 x 8 bytes = 4KB)
    pub entries: [PageTableEntry; ENTRIES_PER_TABLE],
}

impl RawPageTable {
    /// Create an empty page table
    pub const fn new() -> Self {
        Self {
            entries: [PageTableEntry::empty(); ENTRIES_PER_TABLE],
        }
    }

    /// Get entry at index
    pub fn entry(&self, index: usize) -> &PageTableEntry {
        &self.entries[index]
    }

    /// Get mutable entry at index
    pub fn entry_mut(&mut self, index: usize) -> &mut PageTableEntry {
        &mut self.entries[index]
    }
}

/// x86-64 user page table backed by the shared 4-level walker.
pub type X86_64PageTable = crate::mm::pgtable::UserPageTable<X86_64Arch>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::Prot;

    type A = X86_64Arch;
    const PA: u64 = 0x1_2345_6000;

    /// L1TF: a PROT_NONE entry's own address bits name no RAM, and the
    /// entry still tells its page
    #[test]
    fn protnone_names_no_ram() {
        for prot in [
            Prot::READ,
            Prot::READ | Prot::WRITE,
            Prot::READ | Prot::EXEC,
        ] {
            let e = A::mk_pte(PA, prot);
            let none = A::pte_modify(e, Prot::empty());
            assert_eq!(none, A::pte_modify(none, Prot::empty()));
            assert!(A::pte_protnone(none) && !A::is_hw_present(none));
            assert_eq!(none.raw() & ADDR_MASK, !PA & ADDR_MASK);
            assert_eq!(A::pte_addr(none), PA);
            assert_eq!(A::pte_modify(none, prot), e);
        }
        let none = A::mk_pte(PA, Prot::empty());
        assert_eq!(none.raw() & ADDR_MASK, !PA & ADDR_MASK);
        // A fork's copy of the page, and frame 0
        assert_eq!(A::pte_addr(A::pte_with_addr(none, 2 * PA)), 2 * PA);
        let zero = A::pte_with_addr(none, 0);
        assert_eq!((A::pte_addr(zero), zero.raw() & ADDR_MASK), (0, ADDR_MASK));
    }

    /// Linux pte_flags_need_flush
    #[test]
    fn needs_flush() {
        let ro = A::mk_pte(PA, Prot::READ);
        let rw = A::mk_pte(PA, Prot::READ | Prot::WRITE);
        let rx = A::mk_pte(PA, Prot::READ | Prot::EXEC);
        let none = A::pte_modify(rw, Prot::empty());
        for (old, new) in [(rw, ro), (ro, rw), (rx, ro), (ro, rx), (rw, none)] {
            assert!(A::pte_needs_flush(old, new), "{old:?} {new:?}");
        }
        assert!(A::pte_needs_flush(ro, A::pte_with_addr(ro, 2 * PA)));
        // Nothing changed, or the MMU had no use for the old one
        for (old, new) in [(ro, ro), (none, rw), (none, none), (Pte::new(0), rw)] {
            assert!(!A::pte_needs_flush(old, new), "{old:?} {new:?}");
        }
        let with = |bit: u64| Pte::new(ro.raw() | bit);
        let without = |bit: u64| Pte::new(ro.raw() & !bit);
        let (d, a) = (PAGE_DIRTY, PAGE_ACCESSED);
        assert!(A::pte_needs_flush(with(d), without(d)));
        assert!(!A::pte_needs_flush(without(d), with(d)));
        assert!(!A::pte_needs_flush(with(a), without(a)));
        assert!(!A::pte_needs_flush(with(PAGE_COW), without(PAGE_COW)));
    }

    /// A present entry has its address as the MMU reads it
    #[test]
    fn present_address_is_plain() {
        let e = A::mk_pte(PA, Prot::READ);
        assert_eq!(e.raw() & ADDR_MASK, PA);
        assert_eq!(A::pte_with_addr(e, 2 * PA), A::mk_pte(2 * PA, Prot::READ));
    }
}
