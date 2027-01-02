//! AArch64 paging (4-level page tables)
//!
//! Architecture-specific descriptor encoding, address-space layout constants,
//! break-before-make / visibility barriers, cache maintenance, and
//! [`UserPteOps`] implementation for AArch64 4-level translation tables:
//! L0 -> L1 -> L2 -> L3 -> Physical Page (4KB granule).
//!
//! TTBR0_EL1 maps user space only (lower half of the address space);
//! TTBR1_EL1 maps the kernel (upper half): see kmap.rs and doc/MEMORY.md.
//!
//! The 4-level user page-table walker itself lives in
//! `crate::mm::pgtable::walker`, parameterized over [`UserPteOps`].

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::{PageFlags, Pte, UserPteOps};

use super::Aarch64Arch;
use crate::mm::PAGE_SIZE;

/// The base page's size is 1 << this: 4 KiB (Linux PAGE_SHIFT, 4K
/// granule)
pub const PAGE_SHIFT: u32 = 12;

/// Number of entries per page table (512)
const ENTRIES_PER_TABLE: usize = 512;

/// Mask for physical address in page table entry (bits [47:12])
const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

// Address space layout (see kmap.rs)

/// Linear map of RAM: physical address p is at PAGE_OFFSET + p (start of
/// the TTBR1 half, Linux arm64 48-bit)
pub const PAGE_OFFSET: u64 = 0xFFFF_0000_0000_0000;

/// Kernel image: linked at KIMAGE_OFFSET + physical (kernel.ld)
pub const KIMAGE_OFFSET: u64 = 0xFFFF_8000_0000_0000;

/// Loadable kernel modules: 64 MiB right above the kernel image (within ±128 MiB
/// of `_text` for direct CALL26/JUMP26; PLT veneers handle anything further)
pub const MODULES_VADDR: u64 = 0xFFFF_8000_4400_0000;
pub const MODULES_SIZE: u64 = 64 << 20;

/// vmalloc/ioremap window (1GB)
pub const VMALLOC_START: u64 = 0xFFFF_8001_0000_0000;

/// Kernel stacks (`mm::alloc::vmstack`): the gigabyte above the ioremap window
pub const VMSTACK_START: u64 = VMALLOC_START + (1 << 30);

/// vmalloc allocations (`mm::alloc::vmalloc`): 16 GiB, in the kernel image's L0 entry (TTBR1 is global)
pub const VMALLOC_AREA: u64 = 0xFFFF_8004_0000_0000;
pub const VMALLOC_AREA_SIZE: u64 = 16 << 30;

/// Device window: physical 0-1GB (QEMU virt's GIC, UART, RTC, PCI MMIO)
/// mapped as Device memory at IO_BASE + physical (an early fixmap)
pub const IO_BASE: u64 = 0xFFFF_8002_0000_0000;

/// Size of the device window
pub const IO_SIZE: u64 = 1 << 30;

/// Virtual memory map: the struct page array, indexed by pfn (Linux
/// arm64 48-bit VMEMMAP_START)
pub const VMEMMAP_START: u64 = 0xFFFF_FC00_0000_0000;

/// End of user space: all of TTBR0 (48-bit)
pub const TASK_SIZE: u64 = 1 << 48;

/// Top of the initial user stack (Linux STACK_TOP, no randomization)
pub const STACK_TOP: u64 = TASK_SIZE;

/// Load address of PIE executables (Linux ELF_ET_DYN_BASE, 2/3 of
/// TASK_SIZE, without randomization)
pub const ELF_ET_DYN_BASE: u64 = 0xAAAA_AAAA_0000;

/// Device-window address of a low physical MMIO address
pub const fn io_va(phys: u64) -> u64 {
    IO_BASE + phys
}

/// Convert physical address to virtual address (linear map; Linux `__va`)
#[inline]
pub fn phys_to_virt(phys: u64) -> *mut u8 {
    core::ptr::with_exposed_provenance_mut((phys + PAGE_OFFSET) as usize)
}

/// Convert a linear-map or kernel-image address to physical (Linux `__pa`)
#[inline]
pub fn virt_to_phys(virt: u64) -> u64 {
    if virt >= KIMAGE_OFFSET {
        debug_assert!(virt < MODULES_VADDR);
        virt - KIMAGE_OFFSET
    } else {
        debug_assert!(virt >= PAGE_OFFSET);
        virt - PAGE_OFFSET
    }
}

/// Convert physical address to page table pointer
#[inline]
pub fn phys_to_virt_table(phys: u64) -> *mut RawPageTable {
    phys_to_virt(phys).cast::<RawPageTable>()
}

// Page Table Entry Descriptor Types

/// Invalid descriptor (bits [1:0] = 0b00)
const DESC_INVALID: u64 = 0b00;

/// Block descriptor (bits [1:0] = 0b01) - for L1 (1GB) or L2 (2MB) huge pages
const DESC_BLOCK: u64 = 0b01;

/// Table descriptor (bits [1:0] = 0b11) - points to next level table
const DESC_TABLE: u64 = 0b11;

/// Page descriptor (bits [1:0] = 0b11) - for L3 4KB pages
const DESC_PAGE: u64 = 0b11;

// Page Table Entry Attribute Bits

/// Access Flag (bit 10) - must be 1 for valid entries
pub const AF: u64 = 1 << 10;

/// Shareability field (bits [9:8]) — Inner Shareable for SMP coherency
pub const SH_INNER: u64 = 0b11 << 8;

/// Access Permission bits [7:6] (AP[2:1])
pub const AP_EL1_RW: u64 = 0b00 << 6;
const AP_EL0_RW: u64 = 0b01 << 6;
pub const AP_EL1_RO: u64 = 0b10 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;

/// AP[2]: read-only at every level
pub const AP_RDONLY: u64 = 1 << 7;

/// Memory attribute index (bits [4:2]) - indexes into MAIR_EL1
pub const ATTR_IDX_NORMAL: u64 = 0 << 2; // Normal memory (cacheable)
pub const ATTR_IDX_DEVICE: u64 = 1 << 2; // Device memory (nGnRnE)
pub const ATTR_IDX_NORMAL_NC: u64 = 2 << 2; // Normal Non-Cacheable (MT_NORMAL_NC, WC)

/// Privileged Execute Never (bit 53)
pub const PXN: u64 = 1 << 53;

/// User Execute Never (bit 54)
pub const UXN: u64 = 1 << 54;

/// Not global (bit 11): tagged with the ASID of the address space
const NG: u64 = 1 << 11;

/// COW (Copy-on-Write) flag — OS software bit 55
pub const PAGE_COW: u64 = 1 << 55;

/// Software bit of a PROT_NONE entry (Linux `PTE_PROT_NONE`): invalid to the
/// MMU so every access faults, while preserving its frame.
const PTE_PROTNONE: u64 = 1 << 58;

/// Leaf attributes for `flags` (Linux `PAGE_*`): a user page is never
/// executable at EL1 (`PXN`), a kernel page never at EL0 (`UXN`).
fn leaf_attrs(flags: PageFlags) -> u64 {
    let user = flags.contains(PageFlags::USER);
    let mut attrs = AF | SH_INNER | ATTR_IDX_NORMAL;
    attrs |= match (user, flags.contains(PageFlags::WRITE)) {
        (true, true) => AP_EL0_RW,
        (true, false) => AP_EL0_RO,
        (false, true) => AP_EL1_RW,
        (false, false) => AP_EL1_RO,
    };
    attrs |= if user { PXN | NG } else { UXN };
    if !flags.contains(PageFlags::EXECUTE) {
        attrs |= PXN | UXN;
    }
    attrs
}

// UserPteOps trait implementation

impl UserPteOps for Aarch64Arch {
    const TASK_SIZE: u64 = TASK_SIZE;
    const PTE_ADDR_MASK: u64 = ADDR_MASK;
    const NO_FLUSH: u64 = PAGE_COW | PTE_PROTNONE;
    const USER_ROOT_SLOTS: usize = ENTRIES_PER_TABLE;

    #[inline]
    fn table_virt(phys: u64) -> *mut u64 {
        phys_to_virt(phys).cast::<u64>()
    }

    #[inline]
    fn kernel_root() -> u64 {
        super::kmap::reserved_phys()
    }

    #[inline]
    fn is_table(e: Pte) -> bool {
        e.0 & 0b11 == DESC_TABLE
    }

    #[inline]
    fn is_huge_pmd(e: Pte) -> bool {
        e.0 & 0b11 == DESC_BLOCK
    }

    #[inline]
    fn is_hw_present(e: Pte) -> bool {
        // ARMv8 stage-1 valid bit is bit 0 (L3 page descriptor has bits [1:0] == 0b11;
        // PROT_NONE clears bit 0 leaving bit 1 set as 0b10, which is invalid to MMU).
        e.0 & 0b11 == DESC_PAGE
    }

    #[inline]
    fn pte_present(e: Pte) -> bool {
        e.0 & 1 != 0 || Self::pte_protnone(e)
    }

    #[inline]
    fn pte_protnone(e: Pte) -> bool {
        e.0 & (1 | PTE_PROTNONE | crate::mm::SwapEntry::SWAP_MARKER) == PTE_PROTNONE
    }

    #[inline]
    fn pte_write(e: Pte) -> bool {
        e.0 & AP_RDONLY == 0
    }

    #[inline]
    fn pte_exec(e: Pte) -> bool {
        e.0 & UXN == 0
    }

    #[inline]
    fn pte_young(e: Pte) -> bool {
        e.0 & AF != 0
    }

    #[inline]
    fn pte_dirty(_e: Pte) -> bool {
        // Hardware DBM is off; shared file dirtying uses write-protect faults
        false
    }

    #[inline]
    fn pte_cow(e: Pte) -> bool {
        e.0 & PAGE_COW != 0
    }

    #[cfg(feature = "mmcheck")]
    #[inline]
    fn pte_kexec(e: Pte) -> bool {
        e.0 & 1 != 0 && e.0 & PXN == 0
    }

    #[cfg(feature = "mmcheck")]
    #[inline]
    fn pte_global(e: Pte) -> bool {
        e.0 & 1 != 0 && e.0 & NG == 0
    }

    #[inline]
    fn mk_table(table_phys: u64) -> Pte {
        Pte::new((table_phys & ADDR_MASK) | DESC_TABLE)
    }

    fn mk_pte(phys: u64, prot: crate::mm::Prot) -> Pte {
        use crate::mm::Prot;
        let mut pte = phys | DESC_PAGE | AF | SH_INNER | ATTR_IDX_NORMAL | NG;
        pte |= if prot.contains(Prot::WRITE) {
            AP_EL0_RW
        } else {
            AP_EL0_RO
        };
        // Never executable at EL1 (Linux sets PXN on every user mapping)
        pte |= PXN;
        if !prot.contains(Prot::EXEC) {
            pte |= UXN;
        }
        if prot.is_empty() {
            return Self::pte_modify(Pte::new(pte), prot);
        }
        Pte::new(pte)
    }

    fn mk_huge_pmd(pa: u64, flags: PageFlags) -> Pte {
        Pte::new((pa & ADDR_MASK) | leaf_attrs(flags) | DESC_BLOCK)
    }

    #[inline]
    fn split_huge_to_pte(pmd: Pte, pa: u64) -> Pte {
        let attrs = pmd.0 & !ADDR_MASK & !0b11;
        Pte::new((pa & ADDR_MASK) | attrs | DESC_PAGE)
    }

    fn pte_modify(e: Pte, prot: crate::mm::Prot) -> Pte {
        use crate::mm::Prot;
        let keep = e.0 & !(1 | AP_RDONLY | PXN | UXN | PTE_PROTNONE);
        if prot.is_empty() {
            return Pte::new(keep | PTE_PROTNONE | AP_RDONLY | PXN | UXN);
        }
        let mut out = keep | 1 | PXN;
        if !prot.contains(Prot::WRITE) || e.0 & PAGE_COW != 0 {
            out |= AP_RDONLY;
        }
        if !prot.contains(Prot::EXEC) {
            out |= UXN;
        }
        Pte::new(out)
    }

    fn pmd_mkprot(pmd: Pte, writable: bool, executable: bool) -> Pte {
        let mut flags = PageFlags::READ;
        if pmd.0 & AP_EL0_RW != 0 {
            flags |= PageFlags::USER;
        }
        if writable {
            flags |= PageFlags::WRITE;
        }
        if executable {
            flags |= PageFlags::EXECUTE;
        }
        let perm = AP_EL0_RO | PXN | UXN;
        Pte::new((pmd.0 & !perm) | (leaf_attrs(flags) & perm))
    }

    #[inline]
    fn pte_mkold(e: Pte) -> Pte {
        Pte::new(e.0 & !AF)
    }

    #[inline]
    fn pte_mkclean(e: Pte) -> Pte {
        // No dirty bit in the entry (see `pte_dirty`)
        e
    }

    #[inline]
    fn pte_mkyoung(e: Pte) -> Pte {
        Pte::new(e.0 | AF)
    }

    #[inline]
    fn pte_mkwrite(e: Pte) -> Pte {
        Pte::new((e.0 & !(PAGE_COW | AP_RDONLY)) | AP_EL0_RW | AF)
    }

    #[inline]
    fn pte_wrprotect(e: Pte) -> Pte {
        Pte::new(e.0 | AP_EL0_RO)
    }

    #[inline]
    fn pte_mkcow(e: Pte) -> Pte {
        Pte::new(e.0 | AP_EL0_RO | PAGE_COW)
    }

    /// Order zeroing writes to `new_table` visible to hardware table walkers
    /// (`dsb ishst`) before publishing the table descriptor into `slot`
    /// (ARMv8 ARM D8.14.1), and the descriptor visible to this CPU's walks
    /// before the caller goes on (Linux `set_pmd`): the access that faulted
    /// would fault again otherwise.
    #[inline]
    unsafe fn install_table_entry(slot: &AtomicU64, new_table: u64) -> bool {
        // SAFETY: store barrier only, ordering table zeroing before publish.
        unsafe { asm!("dsb ishst", options(nostack)) };
        let ok = slot
            .compare_exchange(
                0,
                Self::mk_table(new_table).raw(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok();
        // SAFETY: barriers only
        unsafe { asm!("dsb ishst", "isb", options(nostack)) };
        ok
    }

    /// Install filled L3 table `pt` into the invalid (broken and flushed) L2
    /// entry `pmd` (Linux `pmd_populate`): ARM64 break-before-make "make"
    /// orders the table's entries visible before the table descriptor.
    unsafe fn pmd_populate(pmd: &AtomicU64, pt: u64) {
        // SAFETY: a store barrier only (orders the table's entries first)
        unsafe { asm!("dsb ishst", options(nostack)) };
        pmd.store(Self::mk_table(pt).raw(), Ordering::Release);
        // SAFETY: barriers only (the entry visible to table walks)
        unsafe { asm!("dsb ishst", "isb", options(nostack)) };
    }

    /// Install 2MB block `v` into empty L2 entry `pmd` with visibility barriers.
    fn pmd_set_huge(pmd: &AtomicU64, v: Pte) -> bool {
        let ok = pmd
            .compare_exchange(0, v.raw(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        // SAFETY: barriers only
        unsafe { asm!("dsb ishst", "isb", options(nostack)) };
        ok
    }

    /// Ensure cleared L0 descriptors are visible to table walks before TLB flush.
    fn detach_user_barrier() {
        // SAFETY: barrier only
        unsafe { asm!("dsb ishst", options(nostack)) };
    }

    /// Make a newly written page coherent with instruction caches when
    /// executable (Linux `__sync_icache_dcache`). Non-executable data pages
    /// in Inner Shareable Normal WBWA RAM are already data-cache coherent
    /// across CPUs and require no PoC clean on page fault.
    fn sync_page(phys: u64, exec: bool) {
        if exec {
            Self::sync_icache(phys, PAGE_SIZE as usize);
        }
    }

    /// Clean/invalidate `[phys, phys + len)` to PoU for instruction fetches
    /// (Linux `flush_icache_range` / `flush_ptrace_access`).
    fn sync_icache(phys: u64, len: usize) {
        super::cache::clean_inval_pou(phys_to_virt(phys), len);
    }
}

// Raw Page Table & Entry Types (used by kmap / ioremap / exceptions / swapper)

/// Page table entry
#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct PageTableEntry(pub u64);

impl PageTableEntry {
    /// Create an empty (invalid) entry
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Check if entry is valid (present)
    #[inline]
    pub fn is_valid(&self) -> bool {
        (self.0 & 0b11) != DESC_INVALID
    }

    /// Check if entry is a table descriptor (points to next level)
    #[inline]
    pub fn is_table(&self) -> bool {
        (self.0 & 0b11) == DESC_TABLE
    }

    /// Get physical address from entry
    #[inline]
    pub fn addr(&self) -> u64 {
        self.0 & ADDR_MASK
    }

    /// Set entry to a table descriptor
    #[inline]
    pub fn set_table(&mut self, next_table_phys: u64) {
        self.0 = (next_table_phys & ADDR_MASK) | DESC_TABLE;
    }

    /// Set entry to a page descriptor (L3 only, 4KB)
    #[inline]
    pub fn set_page(&mut self, phys_addr: u64, attrs: u64) {
        self.0 = (phys_addr & ADDR_MASK) | attrs | DESC_PAGE;
    }

    /// Set entry to a block descriptor (L1 for 1GB, L2 for 2MB)
    #[inline]
    pub fn set_block(&mut self, phys_addr: u64, attrs: u64) {
        self.0 = (phys_addr & ADDR_MASK) | attrs | DESC_BLOCK;
    }
}

/// A raw page table (L0, L1, L2, or L3)
#[repr(C, align(4096))]
pub struct RawPageTable {
    /// 512 entries × 8 bytes = 4KB
    pub entries: [PageTableEntry; ENTRIES_PER_TABLE],
}

impl RawPageTable {
    /// Create an empty page table
    pub const fn new() -> Self {
        Self {
            entries: [PageTableEntry::empty(); ENTRIES_PER_TABLE],
        }
    }

    /// Get mutable entry at index
    #[inline]
    pub fn entry_mut(&mut self, index: usize) -> &mut PageTableEntry {
        &mut self.entries[index]
    }
}

/// AArch64 user page table backed by the shared 4-level walker.
pub type Aarch64PageTable = crate::mm::pgtable::UserPageTable<Aarch64Arch>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::Prot;

    type A = Aarch64Arch;
    const PA: u64 = 0x1_2345_6000;

    /// Linux arm64 __pte_flags_need_flush
    #[test]
    fn needs_flush() {
        let ro = A::mk_pte(PA, Prot::READ);
        let rw = A::mk_pte(PA, Prot::READ | Prot::WRITE);
        let none = A::pte_modify(rw, Prot::empty());
        for (old, new) in [(rw, ro), (ro, rw), (rw, none)] {
            assert!(A::pte_needs_flush(old, new), "{old:?} {new:?}");
        }
        // Nothing changed, or the MMU had no use for the old one
        for (old, new) in [(ro, ro), (none, rw), (Pte::new(0), rw)] {
            assert!(!A::pte_needs_flush(old, new), "{old:?} {new:?}");
        }
        let cow = Pte::new(ro.raw() ^ PAGE_COW);
        assert!(!A::pte_needs_flush(ro, cow));

        // A 2MB block
        let block = |e: Pte| Pte::new(e.raw() & !0b11 | DESC_BLOCK);
        assert!(A::pte_needs_flush(block(rw), block(ro)));
        assert!(!A::pte_needs_flush(block(rw), block(rw)));
    }
}
