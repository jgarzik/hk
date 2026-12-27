//! x86_64 user memory access primitives
//!
//! Implements the UaccessArch trait for x86_64, including:
//! - SMAP (Supervisor Mode Access Prevention) support
//! - Canonical address validation
//!
//! # SMAP Overview
//!
//! SMAP is a hardware security feature (Intel Haswell+, AMD Zen+) that prevents
//! the kernel from accidentally accessing user-space memory. When SMAP is enabled:
//! - Any supervisor-mode access to user pages causes a page fault
//! - The AC (Alignment Check) flag in RFLAGS can temporarily disable this protection
//! - `stac` instruction sets AC flag (enables user access)
//! - `clac` instruction clears AC flag (disables user access)
//!
//! # Canonical Addresses
//!
//! On x86_64, valid user addresses are in the range [0, 0x0000_7FFF_FFFF_FFFF].
//! The "canonical hole" (0x0000_8000_0000_0000 to 0xFFFF_7FFF_FFFF_FFFF) is invalid.
//! Kernel addresses are in [0xFFFF_8000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF].

use crate::uaccess::UaccessArch;

/// CR4 bit for SMAP enable
const CR4_SMAP: u64 = 1 << 21;

/// CR4 bit for SMEP enable
const CR4_SMEP: u64 = 1 << 20;

/// CPUID feature bit for SMAP (leaf 7, ebx bit 20)
const CPUID_SMAP: u32 = 1 << 20;

/// CPUID feature bit for SMEP (leaf 7, ebx bit 7)
const CPUID_SMEP: u32 = 1 << 7;

/// x86_64 user memory access implementation
pub struct X86_64Uaccess;

impl UaccessArch for X86_64Uaccess {
    const TASK_SIZE: u64 = super::paging::TASK_SIZE;

    /// Enable user memory access by setting AC flag (SMAP bypass)
    ///
    /// Executes `stac` if SMAP is available, otherwise no-op.
    #[inline(always)]
    unsafe fn user_access_begin() {
        // Always execute stac if we have SMAP - it's a no-op on CPUs without SMAP
        // when the instruction is available, and the kernel checks for SMAP support
        // at boot time.
        if smap_enabled() {
            // SAFETY: SMAP is enabled in CR4; `stac` sets RFLAGS.AC until the
            // paired `user_access_end` executes `clac`.
            unsafe {
                ::core::arch::asm!("stac", options(nostack));
            }
        }
    }

    /// Fault-tolerant copy; returns the number of bytes NOT copied
    #[inline(always)]
    unsafe fn copy_user_raw(dst: *mut u8, src: *const u8, len: usize) -> usize {
        // SAFETY: caller upholds `UaccessArch::copy_user_raw` (user pointer
        // validated, kernel buffer valid for `len` bytes, SMAP opened).
        unsafe { hk_copy_user(dst, src, len) }
    }

    /// `lock cmpxchg` on the user word (Linux futex_atomic_cmpxchg_inatomic)
    #[inline(always)]
    unsafe fn cmpxchg_user_raw(uaddr: *mut u32, old: u32, new: u32, cur: *mut u32) -> i32 {
        // SAFETY: caller upholds `UaccessArch::cmpxchg_user_raw` (`uaddr`
        // validated and 4-byte aligned, `cur` valid writable `u32`, SMAP opened).
        unsafe { hk_cmpxchg_user(uaddr, old, new, cur) }
    }

    /// Disable user memory access by clearing AC flag
    ///
    /// Executes `clac` if SMAP is available, otherwise no-op.
    #[inline(always)]
    unsafe fn user_access_end() {
        if smap_enabled() {
            // SAFETY: SMAP is enabled in CR4; `clac` clears RFLAGS.AC to
            // re-arm SMAP protection.
            unsafe {
                ::core::arch::asm!("clac", options(nostack));
            }
        }
    }
}

// Fault-tolerant user copy (Linux: copy_user_generic + _ASM_EXTABLE_UA).
// A fault on `rep movsb` that the page-fault handler cannot resolve resumes
// at the fixup, which returns the remaining byte count left in RCX.
core::arch::global_asm!(
    ".pushsection .text.hk_copy_user, \"ax\"",
    ".global hk_copy_user",
    "hk_copy_user:",
    "    mov rcx, rdx",
    ".global hk_copy_user_insn",
    "hk_copy_user_insn:",
    "    rep movsb",
    ".global hk_copy_user_insn_end",
    "hk_copy_user_insn_end:",
    "    xor eax, eax",
    "    ret",
    ".global hk_copy_user_fixup",
    "hk_copy_user_fixup:",
    "    mov rax, rcx",
    "    ret",
    ".popsection",
);

// User compare-and-exchange (Linux futex_atomic_cmpxchg_inatomic +
// _ASM_EXTABLE_UA): rdi=uaddr, esi=old, edx=new, rcx=where the value
// found goes. A fault on the `lock cmpxchg` that the page-fault handler
// cannot resolve resumes at the fixup, which returns -EFAULT.
core::arch::global_asm!(
    ".pushsection .text.hk_cmpxchg_user, \"ax\"",
    ".global hk_cmpxchg_user",
    "hk_cmpxchg_user:",
    "    mov eax, esi",
    ".global hk_cmpxchg_user_insn",
    "hk_cmpxchg_user_insn:",
    "    lock cmpxchg dword ptr [rdi], edx",
    ".global hk_cmpxchg_user_insn_end",
    "hk_cmpxchg_user_insn_end:",
    "    mov dword ptr [rcx], eax",
    "    xor eax, eax",
    "    ret",
    ".global hk_cmpxchg_user_fixup",
    "hk_cmpxchg_user_fixup:",
    "    mov eax, -14",
    "    ret",
    ".popsection",
);

// FP state saved straight to a user signal frame (Linux
// xsave_to_user_sigframe / fxsave_to_user_sigframe: XSTATE_OP and
// fxsave with _ASM_EXTABLE_UA): rdi=the 64-byte aligned frame,
// esi:edx=the XSAVE feature mask. A fault the page-fault handler does
// not resolve resumes at the fixup, which returns -EFAULT.
core::arch::global_asm!(
    ".pushsection .text.hk_fpsave_user, \"ax\"",
    ".global hk_xsave_user",
    "hk_xsave_user:",
    "    mov eax, esi",
    ".global hk_xsave_user_insn",
    "hk_xsave_user_insn:",
    "    xsave64 [rdi]",
    ".global hk_xsave_user_insn_end",
    "hk_xsave_user_insn_end:",
    "    xor eax, eax",
    "    ret",
    ".global hk_fxsave_user",
    "hk_fxsave_user:",
    ".global hk_fxsave_user_insn",
    "hk_fxsave_user_insn:",
    "    fxsave64 [rdi]",
    ".global hk_fxsave_user_insn_end",
    "hk_fxsave_user_insn_end:",
    "    xor eax, eax",
    "    ret",
    ".global hk_fpsave_user_fixup",
    "hk_fpsave_user_fixup:",
    "    mov eax, -14",
    "    ret",
    ".popsection",
);

// FP state restored straight from a user signal frame (Linux
// xrstor_from_user_sigframe / fxrstor_from_user_sigframe: XSTATE_OP and
// fxrstor with EX_TYPE_FAULT_MCE_SAFE): rdi=the image, esi:edx=the
// XRSTOR feature mask. Any trap on the instruction (a page fault the
// handler did not resolve, a #GP for a malformed image) resumes at the
// fixup with its number in eax (`fprestore_fixup`), which is returned.
core::arch::global_asm!(
    ".pushsection .text.hk_fprestore_user, \"ax\"",
    ".global hk_xrstor_user",
    "hk_xrstor_user:",
    "    mov eax, esi",
    ".global hk_xrstor_user_insn",
    "hk_xrstor_user_insn:",
    "    xrstor64 [rdi]",
    ".global hk_xrstor_user_insn_end",
    "hk_xrstor_user_insn_end:",
    "    xor eax, eax",
    "    ret",
    ".global hk_fxrstor_user",
    "hk_fxrstor_user:",
    ".global hk_fxrstor_user_insn",
    "hk_fxrstor_user_insn:",
    "    fxrstor64 [rdi]",
    ".global hk_fxrstor_user_insn_end",
    "hk_fxrstor_user_insn_end:",
    "    xor eax, eax",
    "    ret",
    ".global hk_fprestore_user_fixup",
    "hk_fprestore_user_fixup:",
    "    ret",
    ".popsection",
);

unsafe extern "C" {
    fn hk_copy_user(dst: *mut u8, src: *const u8, len: usize) -> usize;
    static hk_copy_user_insn: u8;
    static hk_copy_user_insn_end: u8;
    static hk_copy_user_fixup: u8;
    fn hk_cmpxchg_user(uaddr: *mut u32, old: u32, new: u32, cur: *mut u32) -> i32;
    static hk_cmpxchg_user_insn: u8;
    static hk_cmpxchg_user_insn_end: u8;
    static hk_cmpxchg_user_fixup: u8;
    fn hk_xsave_user(buf: *mut u8, lmask: u32, hmask: u32) -> i32;
    static hk_xsave_user_insn: u8;
    static hk_xsave_user_insn_end: u8;
    fn hk_fxsave_user(buf: *mut u8) -> i32;
    static hk_fxsave_user_insn: u8;
    static hk_fxsave_user_insn_end: u8;
    static hk_fpsave_user_fixup: u8;
    fn hk_xrstor_user(buf: *const u8, lmask: u32, hmask: u32) -> u32;
    static hk_xrstor_user_insn: u8;
    static hk_xrstor_user_insn_end: u8;
    fn hk_fxrstor_user(buf: *const u8) -> u32;
    static hk_fxrstor_user_insn: u8;
    static hk_fxrstor_user_insn_end: u8;
    static hk_fprestore_user_fixup: u8;
}

/// A pointer to the user address `addr`, for an instruction that takes
/// a memory operand (doc/UNSAFE.md rule 7: where a user address
/// becomes a pointer); the callers open user access and handle the
/// fault
fn user_ptr(addr: u64) -> *mut u8 {
    core::ptr::with_exposed_provenance_mut(addr as usize)
}

/// XRSTOR (`mask` the features) or FXRSTOR of this CPU's FP registers
/// from the image at the user address `buf`: 0, or the number of the
/// trap that stopped it (14: a page fault the handler did not resolve;
/// 13: a malformed image) (Linux xrstor_from_user_sigframe,
/// fxrstor_from_user_sigframe)
///
/// # Safety
/// `buf` passed access_ok for the image's size; user access is open
/// (`user_access_begin`).
pub unsafe fn fprestore_user(buf: u64, xrstor: bool, mask: u64) -> u32 {
    let p = user_ptr(buf).cast_const();
    // Truncating on purpose: EDX:EAX halves of the mask
    let (lo, hi) = (mask as u32, (mask >> 32) as u32);
    // SAFETY: a user address that passed access_ok (caller): a trap
    // resumes at the fixup
    unsafe {
        if xrstor {
            hk_xrstor_user(p, lo, hi)
        } else {
            hk_fxrstor_user(p)
        }
    }
}

/// Exception-table lookup for the FP restores from user memory (Linux
/// EX_TYPE_FAULT_MCE_SAFE): if a kernel-mode trap at `rip` is on one,
/// the address to resume at, which returns the trap number the handler
/// puts in RAX
pub fn fprestore_fixup(rip: u64) -> Option<u64> {
    let table = [
        (
            &raw const hk_xrstor_user_insn,
            &raw const hk_xrstor_user_insn_end,
        ),
        (
            &raw const hk_fxrstor_user_insn,
            &raw const hk_fxrstor_user_insn_end,
        ),
    ];
    table
        .into_iter()
        .any(|(lo, hi)| (lo as u64..hi as u64).contains(&rip))
        .then_some(&raw const hk_fprestore_user_fixup as u64)
}

/// XSAVE (`mask` the features) or FXSAVE of this CPU's FP registers to
/// the user address `buf`; false at a fault the page-fault handler did
/// not resolve (Linux xsave_to_user_sigframe, fxsave_to_user_sigframe)
///
/// # Safety
/// `buf` is 64-byte aligned (16 for FXSAVE) and passed access_ok for
/// the image's size; user access is open (`user_access_begin`).
pub unsafe fn fpsave_user(buf: u64, xsave: bool, mask: u64) -> bool {
    let p = user_ptr(buf);
    // Truncating on purpose: EDX:EAX halves of the mask
    let (lo, hi) = (mask as u32, (mask >> 32) as u32);
    // SAFETY: a user address that passed access_ok, aligned (caller): a
    // fault resumes at the fixup
    let r = unsafe {
        if xsave {
            hk_xsave_user(p, lo, hi)
        } else {
            hk_fxsave_user(p)
        }
    };
    r == 0
}

/// Exception-table lookup (Linux fixup_exception over __ex_table): if a
/// kernel-mode fault at `rip` is on a user-access instruction, the
/// address to resume at
pub fn uaccess_fixup(rip: u64) -> Option<u64> {
    let table = [
        (
            &raw const hk_copy_user_insn,
            &raw const hk_copy_user_insn_end,
            &raw const hk_copy_user_fixup,
        ),
        (
            &raw const hk_cmpxchg_user_insn,
            &raw const hk_cmpxchg_user_insn_end,
            &raw const hk_cmpxchg_user_fixup,
        ),
        (
            &raw const hk_xsave_user_insn,
            &raw const hk_xsave_user_insn_end,
            &raw const hk_fpsave_user_fixup,
        ),
        (
            &raw const hk_fxsave_user_insn,
            &raw const hk_fxsave_user_insn_end,
            &raw const hk_fpsave_user_fixup,
        ),
    ];
    table
        .into_iter()
        .find(|&(lo, hi, _)| (lo as u64..hi as u64).contains(&rip))
        .map(|(_, _, fix)| fix as u64)
}

/// Check if SMAP is currently enabled
///
/// Returns true if SMAP is both supported by the CPU and enabled in CR4.
#[inline]
fn smap_enabled() -> bool {
    // Read CR4 and check SMAP bit
    let cr4: u64;
    // SAFETY: reading CR4 in ring 0 has no side effects.
    unsafe {
        ::core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    cr4 & CR4_SMAP != 0
}

/// Check if CPU supports SMAP
pub fn cpu_has_smap() -> bool {
    let (_, ebx, _, _) = cpuid(7, 0);
    ebx & CPUID_SMAP != 0
}

/// Check if CPU supports SMEP
pub fn cpu_has_smep() -> bool {
    let (_, ebx, _, _) = cpuid(7, 0);
    ebx & CPUID_SMEP != 0
}

/// SMAP is on: `clac` exists, and the IDT entries clear AC with it
/// (entry.rs). `BootFlag` is `#[repr(transparent)]` 1-byte `AtomicBool`.
pub static SMAP_ON: crate::sync::BootFlag = crate::sync::BootFlag::new();

/// Enable SMAP if supported (`bsp == true` probes CPUID and records
/// [`SMAP_ON`] once; APs follow the BSP's flag).
///
/// Once enabled, any kernel access to user pages without explicit
/// `user_access_begin()`/`user_access_end()` will cause a page fault.
pub fn enable_smap(bsp: bool) {
    if bsp && cpu_has_smap() {
        SMAP_ON.enable();
    }
    if SMAP_ON.is_enabled() {
        let mut cr4: u64;
        // SAFETY: CPUID confirmed SMAP support on the BSP; setting CR4.SMAP
        // enables supervisor-mode access prevention on this CPU.
        unsafe {
            ::core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            cr4 |= CR4_SMAP;
            ::core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        }
    }
}

/// Enable SMEP if supported
///
/// Should be called during early kernel initialization.
/// Once enabled, any kernel execution of user pages will cause a page fault.
pub fn enable_smep() {
    if cpu_has_smep() {
        let mut cr4: u64;
        // SAFETY: CPUID confirmed SMEP support; setting CR4.SMEP enables
        // supervisor-mode execution prevention on this CPU.
        unsafe {
            ::core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            cr4 |= CR4_SMEP;
            ::core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        }
    }
}

use super::msr::cpuid;
