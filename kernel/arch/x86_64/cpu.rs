//! CPU initialization (GDT, TSS, CPUID, FPU/SSE)
//!
//! Sets up the Global Descriptor Table and Task State Segment
//! for x86-64 long mode operation. Also verifies CPU features
//! and initializes FPU/SSE.
//!
//! Every CPU has its own GDT and TSS (Linux per-CPU gdt_page and
//! cpu_tss_rw): the TSS holds this CPU's RSP0 (the kernel stack an
//! interrupt from user mode switches to) and its IST stacks, and a
//! TSS is marked busy by `ltr` in the GDT that names it.

use crate::mm::PAGE_SIZE;
use ::core::cell::UnsafeCell;
use ::core::mem::size_of;
use ::core::sync::atomic::Ordering;

/// IST indices (1-based as used in IDT): the exceptions that must not
/// run on the interrupted stack (it may be the one that overflowed, or
/// not yet the kernel's: Linux DOUBLE_FAULT_STACK, NMI_STACK, MCE_STACK,
/// DB_STACK)
pub const IST_DOUBLE_FAULT: u8 = 1;
pub const IST_NMI: u8 = 2;
pub const IST_MCE: u8 = 3;
pub const IST_DB: u8 = 4;

/// IST stacks per CPU (one per index above)
const IST_COUNT: usize = 4;

pub(crate) use super::msr::cpuid;
use super::msr::{rdmsr, wrmsr};

/// EFER MSR address
const MSR_EFER: u32 = 0xC0000080;
/// EFER.NXE bit (enables NX/XD bit in page tables)
const EFER_NXE: u64 = 1 << 11;
/// IA32_PAT MSR address (Page Attribute Table)
const MSR_IA32_PAT: u32 = 0x277;
/// Linux x86-64 PAT layout (arch/x86/mm/pat/memtype.c):
///   0: WB (0x06)   1: WC (0x01)   2: UC- (0x07)  3: UC (0x00)
///   4: WB (0x06)   5: WP (0x05)   6: UC- (0x07)  7: WT (0x04)
/// Keeps PWT=0,PCD=0 as WB, PWT=1,PCD=0 as WC, and PWT=1,PCD=1 as UC.
const PAT_LINUX_LAYOUT: u64 = 0x0407_0506_0007_0106;

/// CR0 of every CPU (Linux CR0_STATE), loaded whole by boot.S and
/// trampoline.S: protection, paging, write protection in ring 0 (WP),
/// native x87 (MP, NE, ET; no EM, no TS), alignment checks for a user
/// that sets RFLAGS.AC (AM), caches on (no CD, no NW)
const CR0_STATE: u64 = 0x8005_0033;

/// CR4.TSD: `rdtsc` faults in ring 3. Follows the running task
/// (`PR_SET_TSC`).
pub const CR4_TSD: u64 = 1 << 2;

/// Registers that decide how this CPU translates, caches and checks
/// memory (see `CpuOps::control_state`)
pub fn control_state() -> [u64; 4] {
    let (cr0, cr4): (u64, u64);
    // SAFETY: reads two control registers in ring 0, no side effects
    unsafe {
        core::arch::asm!(
            "mov {}, cr0",
            "mov {}, cr4",
            out(reg) cr0,
            out(reg) cr4,
            options(nomem, nostack, preserves_flags)
        );
    }
    let efer = rdmsr(MSR_EFER);
    [cr0 ^ CR0_STATE, cr4 & !CR4_TSD, efer, rdmsr(MSR_IA32_PAT)]
}

/// Check required CPU features, panic if missing
pub fn check_cpu_features() {
    // Check extended CPUID support
    let (max_ext, _, _, _) = cpuid(0x80000000, 0);
    if max_ext < 0x80000001 {
        panic!("CPU does not support extended CPUID");
    }

    // Check x86-64 (long mode) and NX support
    let (_, _, _, edx) = cpuid(0x80000001, 0);
    if edx & (1 << 29) == 0 {
        panic!("CPU does not support x86-64 long mode");
    }
    if edx & (1 << 20) == 0 {
        panic!("CPU does not support NX bit");
    }
    // RDTSCP: TSC_AUX holds the CPU index (user getcpu via RDTSCP/RDPID)
    if edx & (1 << 27) == 0 {
        panic!("CPU does not support RDTSCP");
    }

    // Check SSE2 support (leaf 1, edx bit 26)
    let (_, _, _, edx) = cpuid(0x1, 0);
    if edx & (1 << 26) == 0 {
        panic!("CPU does not support SSE2");
    }
}

/// Program `IA32_PAT` with Linux's cache-type layout on the current CPU
/// (BSP and every AP) so `PWT=1, PCD=0` maps to Write-Combining (`PROT_WC`).
pub fn init_pat() {
    let (_, _, _, edx) = cpuid(0x1, 0);
    if edx & (1 << 16) == 0 {
        return;
    }
    // SAFETY: CPUID.01h:EDX[16] confirms PAT support; PAT0 remains WB and
    // PAT3 remains UC, matching all existing page tables while assigning
    // PAT1 (PWT=1, PCD=0) to WC for ioremap_wc.
    unsafe { wrmsr(MSR_IA32_PAT, PAT_LINUX_LAYOUT) };
}

/// The revision of this (Intel) CPU's microcode (Linux
/// intel_get_microcode_revision)
pub fn microcode_rev() -> u32 {
    const MSR_IA32_UCODE_REV: u32 = 0x8b;
    // SAFETY: clears the register that the CPUID next fills (SDM 11.11.7.1)
    unsafe { wrmsr(MSR_IA32_UCODE_REV, 0) };
    cpuid(1, 0);
    (rdmsr(MSR_IA32_UCODE_REV) >> 32) as u32
}

/// This CPU's CR4
pub fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: reading CR4 in ring 0 has no side effects
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

/// Load this CPU's CR4
///
/// # Safety
///
/// The CPU has every feature `v` turns on, and the kernel runs as well
/// without each one it turns off.
pub unsafe fn write_cr4(v: u64) {
    // SAFETY: the caller's guarantee
    unsafe { core::arch::asm!("mov cr4, {}", in(reg) v, options(nostack, preserves_flags)) };
}

/// CR4.PGE (Page Global Enable): the kernel half's translations
/// (`PAGE_GLOBAL`) stay in the TLB when the address space changes
pub const CR4_PGE: u64 = 1 << 7;

/// Enable `CR4.PGE` on the current CPU if supported (`CPUID.01h:EDX[13]`).
pub fn enable_pge() {
    let (_, _, _, edx) = cpuid(0x1, 0);
    if edx & (1 << 13) == 0 {
        return;
    }
    // SAFETY: the CPU has it; only the kernel half, the same in every
    // address space, is mapped `PAGE_GLOBAL`
    unsafe { write_cr4(read_cr4() | CR4_PGE) };
}

/// Take machine checks as exceptions on this CPU (CR4.MCE; Linux
/// mcheck_cpu_init), once its IDT is loaded: without it an
/// uncorrectable error resets the machine with no message
pub fn enable_mce() {
    const CR4_MCE: u64 = 1 << 6;
    let (_, _, _, edx) = cpuid(0x1, 0);
    // MCE and MCA
    if edx & (1 << 7) == 0 || edx & (1 << 14) == 0 {
        return;
    }
    // SAFETY: vector 18 has its handler and stack (the caller's order)
    unsafe { write_cr4(read_cr4() | CR4_MCE) };
}

/// Enable the NX (No-Execute) bit in page tables
///
/// This sets EFER.NXE which allows the use of the NX bit in page table entries.
/// Must be called after verifying NX support via check_cpu_features().
pub fn enable_nx() {
    let efer = rdmsr(MSR_EFER);
    if efer & EFER_NXE == 0 {
        // SAFETY: NXE only lets page tables mark pages no-execute; the
        // kernel's tables set NX only after this runs
        unsafe { wrmsr(MSR_EFER, efer | EFER_NXE) };
    }
}

/// GDT segment selectors
pub const KERNEL_CODE_SELECTOR: u16 = 0x08; // Index 1, RPL 0
const KERNEL_DATA_SELECTOR: u16 = 0x10; // Index 2, RPL 0
pub const USER_DATA_SELECTOR: u16 = 0x1B; // Index 3, RPL 3
pub const USER_CODE_SELECTOR: u16 = 0x23; // Index 4, RPL 3
const TSS_SELECTOR: u16 = 0x28; // Index 5, RPL 0

/// GDT entry flags
const GDT_ACCESSED: u64 = 1 << 40;
const GDT_WRITABLE: u64 = 1 << 41; // For data segments
const GDT_EXECUTABLE: u64 = 1 << 43; // Code segment
const GDT_USER_SEGMENT: u64 = 1 << 44; // Not a system segment
const GDT_PRESENT: u64 = 1 << 47;
const GDT_LONG_MODE: u64 = 1 << 53; // 64-bit code segment
const GDT_DPL_RING3: u64 = 3 << 45; // Ring 3 privilege

/// Kernel code segment descriptor
const KERNEL_CODE: u64 =
    GDT_ACCESSED | GDT_WRITABLE | GDT_EXECUTABLE | GDT_USER_SEGMENT | GDT_PRESENT | GDT_LONG_MODE;

/// Kernel data segment descriptor
const KERNEL_DATA: u64 = GDT_ACCESSED | GDT_WRITABLE | GDT_USER_SEGMENT | GDT_PRESENT;

/// User data segment descriptor (Ring 3)
const USER_DATA: u64 = GDT_ACCESSED | GDT_WRITABLE | GDT_USER_SEGMENT | GDT_PRESENT | GDT_DPL_RING3;

/// User code segment descriptor (Ring 3)
const USER_CODE: u64 = GDT_ACCESSED
    | GDT_WRITABLE
    | GDT_EXECUTABLE
    | GDT_USER_SEGMENT
    | GDT_PRESENT
    | GDT_LONG_MODE
    | GDT_DPL_RING3;

/// Task State Segment
#[repr(C, packed)]
struct TaskStateSegment {
    reserved1: u32,
    /// Stack pointers for privilege level changes (RSP0-RSP2)
    privilege_stack_table: [u64; 3],
    reserved2: u64,
    /// Interrupt stack table (IST1-IST7)
    interrupt_stack_table: [u64; 7],
    reserved3: u64,
    reserved4: u16,
    /// I/O permission bitmap offset
    iomap_base: u16,
}

impl TaskStateSegment {
    const fn new() -> Self {
        Self {
            reserved1: 0,
            privilege_stack_table: [0; 3],
            reserved2: 0,
            interrupt_stack_table: [0; 7],
            reserved3: 0,
            reserved4: 0,
            iomap_base: size_of::<TaskStateSegment>() as u16,
        }
    }
}

/// GDT with null, kernel code/data, user code/data, and TSS
#[repr(C, packed)]
struct Gdt {
    null: u64,
    kernel_code: u64,
    kernel_data: u64,
    user_data: u64,
    user_code: u64,
    tss_low: u64,
    tss_high: u64,
}

impl Gdt {
    const fn new() -> Self {
        Self {
            null: 0,
            kernel_code: KERNEL_CODE,
            kernel_data: KERNEL_DATA,
            user_data: USER_DATA,
            user_code: USER_CODE,
            tss_low: 0,
            tss_high: 0,
        }
    }
}

/// One CPU's descriptor tables
struct CpuTables {
    gdt: Gdt,
    tss: TaskStateSegment,
}

/// The descriptor tables of one CPU, written only by that CPU (its own
/// RSP0) or by the boot CPU before that CPU starts (IST stacks)
struct TablesCell(UnsafeCell<CpuTables>);

// SAFETY: see TablesCell
unsafe impl Sync for TablesCell {}

crate::percpu! {
    static TABLES: TablesCell = TablesCell(UnsafeCell::new(CpuTables {
    gdt: Gdt::new(),
    tss: TaskStateSegment::new(),
}));
}

/// Size of each IST stack (16KB: the double-fault handler reports a
/// kernel stack overflow and panics on it)
const IST_STACK_SIZE: usize = 16384;

/// IST stack type
#[repr(C, align(16))]
struct IstStack([u8; IST_STACK_SIZE]);

/// The boot CPU's IST stacks (it sets up its tables before the frame
/// allocator exists; the APs get theirs from `alloc_ist`)
static BOOT_IST: crate::sync::RacyCell<[IstStack; IST_COUNT]> =
    crate::sync::RacyCell::new([const { IstStack([0; IST_STACK_SIZE]) }; IST_COUNT]);

/// Create a TSS descriptor (128 bits split into two 64-bit entries)
fn create_tss_descriptor(tss_addr: u64) -> (u64, u64) {
    let tss_size = (size_of::<TaskStateSegment>() - 1) as u64;

    let mut low: u64 = 0;
    // Limit bits 0-15
    low |= tss_size & 0xFFFF;
    // Base bits 0-23
    low |= (tss_addr & 0xFFFFFF) << 16;
    // Type (0x9 = 64-bit TSS available)
    low |= 0x9 << 40;
    // Present
    low |= 1 << 47;
    // Limit bits 16-19
    low |= ((tss_size >> 16) & 0xF) << 48;
    // Base bits 24-31
    low |= ((tss_addr >> 24) & 0xFF) << 56;

    // High 64 bits: base bits 32-63
    let high = tss_addr >> 32;

    (low, high)
}

/// CPU `cpu`'s tables
fn tables(cpu: u32) -> *mut CpuTables {
    TABLES.get(cpu).0.get()
}

/// Give CPU `cpu` its IST stacks (tops of `IST_COUNT` stacks)
fn set_ist(cpu: u32, tops: [u64; IST_COUNT]) {
    // SAFETY: `cpu` is not running yet (or is the caller, at boot)
    let tss = unsafe { &mut (*tables(cpu)).tss };
    let mut ist = tss.interrupt_stack_table;
    ist[..IST_COUNT].copy_from_slice(&tops);
    tss.interrupt_stack_table = ist;
}

/// Allocate the IST stacks of AP `cpu` before it starts (Linux
/// cpu_entry_area exception stacks); false if out of memory, with
/// nothing kept
pub fn alloc_ist(cpu: u32) -> bool {
    const IST_STACK_ORDER: u32 = (IST_STACK_SIZE / PAGE_SIZE as usize).trailing_zeros();
    const { assert!(IST_STACK_SIZE == (PAGE_SIZE as usize) << IST_STACK_ORDER) };
    let mut stacks: [Option<crate::mm::alloc::folio::OwnedFrame>; IST_COUNT] =
        [const { None }; IST_COUNT];
    for slot in &mut stacks {
        let Some(mut frame) = crate::FRAME_ALLOCATOR
            .alloc_order(IST_STACK_ORDER, crate::mm::alloc::page_alloc::Gfp::KERNEL)
        else {
            return false;
        };
        frame.clear();
        *slot = Some(frame);
    }
    let tops = stacks.map(|slot| {
        let phys = slot.expect("IST stack allocated").into_raw_u64();
        super::paging::phys_to_virt(phys) as u64 + IST_STACK_SIZE as u64
    });
    set_ist(cpu, tops);
    true
}

/// Load CPU `cpu`'s GDT and TSS on this CPU (Linux cpu_init:
/// load_direct_gdt, load_TR_desc): its TSS descriptor in its own GDT,
/// CS/SS/DS/ES reloaded (FS and GS keep their bases: GS is the
/// per-CPU base), then `ltr`
pub fn load_tables(cpu: u32) {
    let t = tables(cpu);
    // SAFETY: `t` is this CPU's dedicated GDT/TSS slot initialized before use;
    // loading its GDT and TSS selector activates valid ring-0 descriptors.
    unsafe {
        let tss_addr = &raw const (*t).tss as u64;
        let (tss_low, tss_high) = create_tss_descriptor(tss_addr);
        (*t).gdt.tss_low = tss_low;
        (*t).gdt.tss_high = tss_high;
        load_gdt_raw((size_of::<Gdt>() - 1) as u16, &raw const (*t).gdt as u64);
        ::core::arch::asm!(
            "ltr {0:x}",
            in(reg) TSS_SELECTOR,
            options(nostack, preserves_flags)
        );
    }
}

/// Initialize the boot CPU's GDT and TSS (early boot, before per-CPU
/// data: CPU 0's tables) and clear the data segment registers
pub fn init_gdt() {
    // SAFETY: the end address of stack `i` (in bounds; the CPU alone
    // uses the stacks, on IST entries)
    let tops = core::array::from_fn(|i| unsafe {
        (&raw const (*BOOT_IST.get())[i])
            .cast::<u8>()
            .add(IST_STACK_SIZE) as u64
    });
    set_ist(0, tops);
    load_tables(0);
    // Clear FS and GS selectors to null in 64-bit mode (their bases are set
    // by MSR later: GS is the per-CPU base, FS the user TLS; leaving DPL=0
    // KERNEL_DATA_SELECTOR in user-visible segment regs breaks user code
    // saving/restoring them).
    // SAFETY: loading the null selector (0) into FS and GS is always valid
    // in 64-bit mode.
    unsafe {
        ::core::arch::asm!(
            "mov fs, {zero:x}",
            "mov gs, {zero:x}",
            zero = in(reg) 0u32,
            options(nostack, preserves_flags)
        );
    }
}

/// Set the kernel stack an entry from user mode switches to on this
/// CPU: RSP0 in its TSS (interrupts, exceptions) and the per-CPU
/// top_of_stack (`syscall_entry`); called from switch_to.S at every
/// context switch. A kernel thread (`stack_top == 0`) never runs in
/// user mode and leaves both alone.
///
/// # Safety
/// `stack_top` is 0 or the top of the kernel stack of the task this
/// CPU runs (or switches to): the CPU and `syscall_entry` build the
/// next entry frame below it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_kernel_stack(stack_top: u64) {
    if stack_top == 0 {
        return;
    }
    // SAFETY: this CPU's own TSS, written only here (switch path,
    // IRQs off) and read by the CPU on a privilege change
    unsafe {
        (*tables(crate::cpu::this_id())).tss.privilege_stack_table[0] = stack_top;
    }
    let pc = super::percpu::current_cpu();
    pc.top_of_stack.store(stack_top, Ordering::Relaxed);
}

/// Load a GDT from raw pointer values
///
/// # Safety
/// The GDT must be valid and properly formatted.
unsafe fn load_gdt_raw(limit: u16, base: u64) {
    #[repr(C, packed)]
    struct GdtPtr {
        limit: u16,
        base: u64,
    }

    let ptr = GdtPtr { limit, base };
    // SAFETY: caller guarantees `base`/`limit` describe a valid GDT containing
    // `KERNEL_CODE_SELECTOR` and `KERNEL_DATA_SELECTOR`.
    unsafe {
        ::core::arch::asm!(
            "lgdt [{}]",
            in(reg) &raw const ptr,
            options(nostack)
        );

        // Reload segment registers: null selector in DS/ES (64-bit mode
        // ignores their base/limit, and Ring 3 must not inherit DPL=0
        // KERNEL_DATA_SELECTOR), KERNEL_DATA_SELECTOR in SS.
        ::core::arch::asm!(
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {zero:x}",
            "mov es, {zero:x}",
            "mov ss, {ds:x}",
            cs = in(reg) u64::from(KERNEL_CODE_SELECTOR),
            ds = in(reg) u32::from(KERNEL_DATA_SELECTOR),
            zero = in(reg) 0u32,
            // Written before `ds` is read: a register of its own
            tmp = out(reg) _,
            options(preserves_flags)
        );
    }
}

/// ELF auxv AT_HWCAP: CPUID.1:EDX (Linux ELF_HWCAP on x86-64)
pub fn elf_hwcap() -> u64 {
    u64::from(core::arch::x86_64::__cpuid(1).edx)
}

/// ELF auxv AT_PLATFORM string
pub const ELF_PLATFORM: &[u8] = b"x86_64";

/// ELF auxv AT_HWCAP2 (Linux elf_hwcap2): HWCAP2_RING3MWAIT and
/// HWCAP2_FSGSBASE report features the kernel turned on; hk enables
/// neither (CR4.FSGSBASE stays clear), so none
pub fn elf_hwcap2() -> u64 {
    0
}

/// ELF auxv AT_MINSIGSTKSZ (Linux signal_frame_size): the largest signal
/// frame, the FPU/XSAVE image included, with its 64-byte alignment
pub fn min_sigstksz() -> u64 {
    let size = super::signal::signal_frame_size() + super::fpu::sigframe_size() + 64;
    (size as u64 + 15) & !15
}

/// A hardware random seed (Linux arch_get_random_seed_longs): RDSEED,
/// else RDRAND, each retried a few times as they may underflow; None if
/// the CPU has neither
pub fn arch_random_seed() -> Option<u64> {
    let rdseed = cpuid(7, 0).1 & (1 << 18) != 0;
    let rdrand = cpuid(1, 0).2 & (1 << 30) != 0;
    for _ in 0..10 {
        let (v, ok): (u64, u8);
        if rdseed {
            // SAFETY: RDSEED is present (CPUID.7.0:EBX[18])
            unsafe {
                ::core::arch::asm!("rdseed {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack))
            };
        } else if rdrand {
            // SAFETY: RDRAND is present (CPUID.1:ECX[30])
            unsafe {
                ::core::arch::asm!("rdrand {}", "setc {}", out(reg) v, out(reg_byte) ok, options(nomem, nostack))
            };
        } else {
            return None;
        }
        if ok != 0 {
            return Some(v);
        }
    }
    None
}

/// A fast-changing counter to mix in as entropy (Linux
/// random_get_entropy: the TSC)
pub fn random_get_entropy() -> u64 {
    super::tsc::read_tsc()
}
