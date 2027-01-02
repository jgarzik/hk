//! User FP/SIMD state (x87, SSE, AVX) for x86-64
//!
//! The kernel is built soft-float (`x86_64-unknown-none`): kernel code never
//! touches x87/XMM/YMM state, so while a task is in the kernel its user FP
//! state simply stays in the registers. It only has to be moved to memory
//! when another task is about to run:
//!
//! - `context_switch` saves the outgoing task's registers into an area on its
//!   own kernel stack and reloads them when that task is switched back in
//!   (eager save/restore, no lazy #NM trapping).
//! - fork/clone saves the parent's registers just below the child's
//!   pt_regs (`save_for_clone_child`); the child loads them in
//!   `ret_from_fork` before its first return to user mode.
//! - execve and the first entry to user mode load the initial state.
//! - signal delivery saves the registers straight into the user signal
//!   frame (Linux fpstate layout, `_fpx_sw_bytes` + FP_XSTATE_MAGIC2 when
//!   XSAVE is used) and gives the handler the initial state; rt_sigreturn
//!   loads them straight from the frame, a malformed image trapping to
//!   the restore's fixup (a bad frame).
//!
//! XSAVE/XRSTOR (standard format) are used when the CPU supports them, with
//! XCR0 = x87 | SSE (| AVX); otherwise FXSAVE/FXRSTOR (x87 + SSE only).

use crate::sync::BootOnce;

use super::cpu::{cpuid, read_cr4};

/// Bytes reserved for one save area (XSAVE x87|SSE|AVX needs 832)
const FPU_AREA_SIZE: usize = 1024;

/// XCR0 feature bits
const XFEATURE_X87: u64 = 1 << 0;
const XFEATURE_SSE: u64 = 1 << 1;
const XFEATURE_AVX: u64 = 1 << 2;

/// CR4 bits
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_OSXSAVE: u64 = 1 << 18;

/// Offsets in the legacy (FXSAVE) region
pub const FXSAVE_SIZE: usize = 512;
const FXSAVE_MXCSR: usize = 24;
const FXSAVE_MXCSR_MASK: usize = 28;
/// Software-reserved bytes 464..512 hold `struct _fpx_sw_bytes` in signal frames
pub const FXSAVE_SW_BYTES: usize = 464;
/// XSAVE header (XSTATE_BV, XCOMP_BV, reserved) follows the legacy region
pub const XSAVE_HDR: usize = 512;
pub const XSAVE_HDR_SIZE: usize = 64;

/// Linux signal-frame magic numbers (arch/x86/include/uapi/asm/sigcontext.h)
pub const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
pub const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
const FP_XSTATE_MAGIC2_SIZE: usize = 4;

/// Initial MXCSR (all exceptions masked, round to nearest)
const MXCSR_DEFAULT: u32 = 0x1f80;
/// Fallback MXCSR mask when CPU reports 0 (Intel SDM Vol. 1 §11.6.6)
const MXCSR_MASK_DEFAULT: u32 = 0x0000_ffbf;
/// Initial x87 control word
const FCW_DEFAULT: u16 = 0x037f;

/// Boot-once FP/SIMD save configuration probed on the BSP.
#[derive(Clone, Copy)]
struct FpuConfig {
    use_xsave: bool,
    /// XCR0 programmed on every CPU (0 without XSAVE)
    xcr0: u64,
    /// Bytes of the standard-format XSAVE image for XCR0 (512 for FXSAVE)
    xstate_size: u32,
    /// Supported MXCSR bits (Linux `mxcsr_feature_mask`), prevents #GP on XRSTOR/FXRSTOR
    mxcsr_mask: u32,
}

const DEFAULT_FPU_CFG: FpuConfig = FpuConfig {
    use_xsave: false,
    xcr0: 0,
    xstate_size: 512,
    mxcsr_mask: MXCSR_MASK_DEFAULT,
};

static FPU_CFG: BootOnce<FpuConfig> = BootOnce::new();

/// One FXSAVE/XSAVE image (64-byte aligned as XSAVE requires)
#[repr(C, align(64))]
#[derive(Clone)]
pub struct FpuArea(pub [u8; FPU_AREA_SIZE]);

impl FpuArea {
    /// The architectural initial state (FNINIT + MXCSR default, zero
    /// registers; XSTATE_BV = 0 makes XRSTOR initialize every component)
    pub const fn init() -> Self {
        let mut a = [0u8; FPU_AREA_SIZE];
        let fcw = FCW_DEFAULT.to_le_bytes();
        a[0] = fcw[0];
        a[1] = fcw[1];
        let m = MXCSR_DEFAULT.to_le_bytes();
        a[FXSAVE_MXCSR] = m[0];
        a[FXSAVE_MXCSR + 1] = m[1];
        Self(a)
    }
}

static INIT_AREA: FpuArea = FpuArea::init();

/// Turn on FP/SIMD in CR4, and XSAVE or not
fn enable_fp(xsave: bool) {
    let others = read_cr4() & !CR4_OSXSAVE;
    let xsave = if xsave { CR4_OSXSAVE } else { 0 };
    // SAFETY: only the FP/SIMD enable bits change. SSE2 is part of x86-64;
    // OSXSAVE on a CPU without it is a #GP.
    unsafe { super::cpu::write_cr4(others | CR4_OSFXSR | CR4_OSXMMEXCPT | xsave) };
}

fn xsetbv(xcr0: u64) {
    // SAFETY: CR4.OSXSAVE is enabled and `xcr0` contains only CPUID-supported
    // feature bits.
    unsafe {
        core::arch::asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") xcr0 as u32,
            in("edx") (xcr0 >> 32) as u32,
            options(nomem, nostack)
        );
    }
}

/// Enable FP/SIMD for this CPU (CR4.OSFXSR/OSXMMEXCPT[/OSXSAVE], XCR0;
/// CR0 is as boot code set it, `cpu::CR0_STATE`). The BSP (`bsp == true`)
/// also probes the features and save size used everywhere; APs must run
/// this after the BSP did.
pub fn init_cpu(bsp: bool) {
    if bsp {
        let mut cfg = DEFAULT_FPU_CFG;
        let (_, _, ecx, _) = cpuid(1, 0);
        let has_xsave = ecx & (1 << 26) != 0;
        let has_avx = ecx & (1 << 28) != 0;
        enable_fp(false);
        // Probe MXCSR_MASK from hardware FXSAVE (Linux fpu__init_cpu_xstate).
        let mut scratch = FpuArea([0u8; FPU_AREA_SIZE]);
        // SAFETY: OSFXSR is enabled above and `scratch` is 64-byte aligned.
        unsafe {
            core::arch::asm!("fxsave64 [{}]", in(reg) scratch.0.as_mut_ptr(), options(nostack))
        };
        let probed_mask = u32::from_le_bytes([
            scratch.0[FXSAVE_MXCSR_MASK],
            scratch.0[FXSAVE_MXCSR_MASK + 1],
            scratch.0[FXSAVE_MXCSR_MASK + 2],
            scratch.0[FXSAVE_MXCSR_MASK + 3],
        ]);
        if probed_mask != 0 {
            cfg.mxcsr_mask = probed_mask;
        }
        if has_xsave {
            let (supported_lo, _, _, supported_hi) = cpuid(0xd, 0);
            let supported = (u64::from(supported_hi) << 32) | u64::from(supported_lo);
            let mut xcr0 = XFEATURE_X87 | XFEATURE_SSE;
            if has_avx && supported & XFEATURE_AVX != 0 {
                xcr0 |= XFEATURE_AVX;
            }
            enable_fp(true);
            xsetbv(xcr0);
            // EBX: size of the standard-format image for the enabled XCR0
            let (_, size, _, _) = cpuid(0xd, 0);
            if (size as usize) <= FPU_AREA_SIZE - FP_XSTATE_MAGIC2_SIZE {
                cfg = FpuConfig {
                    use_xsave: true,
                    xcr0,
                    xstate_size: size,
                    mxcsr_mask: cfg.mxcsr_mask,
                };
            } else {
                xsetbv(XFEATURE_X87 | XFEATURE_SSE);
            }
        }
        FPU_CFG.set(cfg);
    }
    let cfg = FPU_CFG.get_or(DEFAULT_FPU_CFG);
    enable_fp(cfg.use_xsave);
    if cfg.use_xsave {
        xsetbv(cfg.xcr0);
    }
    // SAFETY: x87 FPU is enabled above; `fninit` resets x87 control/tag state.
    unsafe { core::arch::asm!("fninit", options(nomem, nostack)) };
    restore(&INIT_AREA);
}

/// Whether XSAVE is in use
pub fn use_xsave() -> bool {
    FPU_CFG.get_or(DEFAULT_FPU_CFG).use_xsave
}

/// Whether the AVX state is among `xfeatures`
pub fn has_avx(xfeatures: u64) -> bool {
    xfeatures & XFEATURE_AVX != 0
}

/// Enabled XSAVE features (XCR0; 0 without XSAVE)
pub fn xfeatures() -> u64 {
    FPU_CFG.get_or(DEFAULT_FPU_CFG).xcr0
}

/// Size of a saved image (XSAVE standard format, or 512 for FXSAVE)
pub fn xstate_size() -> usize {
    FPU_CFG.get_or(DEFAULT_FPU_CFG).xstate_size as usize
}

/// Load the FP/SIMD registers from `area` (a kernel-produced or validated image)
#[inline]
pub fn restore(area: &FpuArea) {
    // SAFETY: `FpuArea` is 64-byte aligned and contains a valid FP/SIMD image.
    unsafe { restore_raw(area) }
}

/// [`save`] into possibly uninitialized memory
///
/// # Safety
/// `area` must be valid for writes of an `FpuArea` and 64-byte aligned.
#[inline]
pub unsafe fn save_raw(area: *mut FpuArea) {
    let p = area.cast::<u8>();
    // SAFETY: caller guarantees `area` is writable for `size_of::<FpuArea>()`
    // bytes and 64-byte aligned; XSAVE/FXSAVE support was configured in
    // `init_cpu`. Always uses `xsave64` (never `xsaveopt64`) because
    // `context_switch` saves into a transient stack buffer whose linear
    // address can match `XRSTOR_INFO` after stack contents were overwritten.
    unsafe {
        if use_xsave() {
            // XSAVE writes only XSTATE_BV of the header: XCOMP_BV and the
            // reserved bytes must be zero or XRSTOR faults (#GP).
            core::ptr::write_bytes(p.add(XSAVE_HDR), 0, XSAVE_HDR_SIZE);
            core::arch::asm!(
                "xsave64 [{}]",
                in(reg) p,
                in("eax") u32::MAX,
                in("edx") u32::MAX,
                options(nostack)
            );
        } else {
            core::arch::asm!("fxsave64 [{}]", in(reg) p, options(nostack));
        }
    }
}

/// [`restore`] from a raw pointer
///
/// # Safety
/// `area` must point to an image produced by [`save`]/[`save_raw`],
/// 64-byte aligned.
#[inline]
pub unsafe fn restore_raw(area: *const FpuArea) {
    let p = area.cast::<u8>();
    // SAFETY: caller guarantees `area` points to a valid, 64-byte-aligned
    // FP/SIMD image compatible with the active XSAVE/FXSAVE mode.
    unsafe {
        if use_xsave() {
            core::arch::asm!(
                "xrstor64 [{}]",
                in(reg) p,
                in("eax") u32::MAX,
                in("edx") u32::MAX,
                options(nostack)
            );
        } else {
            core::arch::asm!("fxrstor64 [{}]", in(reg) p, options(nostack));
        }
    }
}

/// Supported MXCSR bits (`mxcsr_feature_mask`)
pub fn mxcsr_mask() -> u32 {
    FPU_CFG.get_or(DEFAULT_FPU_CFG).mxcsr_mask
}

/// Validate and write a user-supplied 512-byte legacy FXSAVE image
/// (`user_fpregs_struct` / `NT_PRFPREG`) into `area` (Linux `xfpregs_set`).
///
/// Rejects reserved `MXCSR` bits outside [`mxcsr_mask`] with `EINVAL` without
/// mutating `area`, and keeps the XSAVE header valid so subsequent
/// `FXRSTOR`/`XRSTOR` cannot `#GP`.
pub fn write_legacy_fp(
    area: &mut FpuArea,
    legacy: &[u8; FXSAVE_SIZE],
) -> crate::util::error::KernelResult<()> {
    let raw_mxcsr = u32::from_le_bytes([
        legacy[FXSAVE_MXCSR],
        legacy[FXSAVE_MXCSR + 1],
        legacy[FXSAVE_MXCSR + 2],
        legacy[FXSAVE_MXCSR + 3],
    ]);
    if (raw_mxcsr & !mxcsr_mask()) != 0 {
        return Err(crate::util::error::KernelError::InvalidArgument);
    }
    area.0[..FXSAVE_SIZE].copy_from_slice(legacy);
    if use_xsave() {
        let mut bv = u64::from_le_bytes([
            area.0[XSAVE_HDR],
            area.0[XSAVE_HDR + 1],
            area.0[XSAVE_HDR + 2],
            area.0[XSAVE_HDR + 3],
            area.0[XSAVE_HDR + 4],
            area.0[XSAVE_HDR + 5],
            area.0[XSAVE_HDR + 6],
            area.0[XSAVE_HDR + 7],
        ]);
        bv = (bv | u64::from(XFEATURE_MASK_FPSSE)) & xfeatures();
        area.0[XSAVE_HDR..XSAVE_HDR + 8].copy_from_slice(&bv.to_le_bytes());
        area.0[XSAVE_HDR + 8..XSAVE_HDR + XSAVE_HDR_SIZE].fill(0);
    }
    Ok(())
}

/// Load the initial FP/SIMD state (execve, signal handler entry)
pub fn load_init_state() {
    restore(&INIT_AREA);
}

/// Save the registers straight into the user signal frame's FP image at
/// `buf` (64-byte aligned, [`sigframe_size`] bytes that passed
/// access_ok), page faults disabled: false at a fault, which the caller
/// resolves and retries (Linux copy_fpregs_to_sigframe)
pub fn save_to_user(buf: u64) -> bool {
    assert!(
        buf.is_multiple_of(64),
        "FP signal image not 64-byte aligned"
    );
    if !crate::uaccess::access_ok(buf, sigframe_size()) {
        return false;
    }
    crate::uaccess::pagefault_disable();
    // SAFETY: aligned and in user space (checked above); user access
    // open around it only
    let ok = unsafe {
        <super::uaccess::X86_64Uaccess as crate::uaccess::UaccessArch>::user_access_begin();
        let ok = super::uaccess::fpsave_user(buf, use_xsave(), xfeatures());
        <super::uaccess::X86_64Uaccess as crate::uaccess::UaccessArch>::user_access_end();
        ok
    };
    crate::uaccess::pagefault_enable();
    ok
}

/// Load the registers straight from the user signal frame's image at
/// `buf` with page faults disabled (Linux __restore_fpregs_from_user):
/// XRSTOR of the features in `xrestore`, or FXRSTOR for an image with
/// only the legacy part (`fx_only`, or no XSAVE), the other enabled
/// features then set to their initial state. Err: the number of the
/// trap that stopped it (14: a page fault, which the caller resolves
/// and retries)
pub fn restore_from_user(buf: u64, xrestore: u64, fx_only: bool) -> Result<(), u32> {
    let need = if use_xsave() && !fx_only {
        sigframe_size()
    } else {
        512
    };
    if !crate::uaccess::access_ok(buf, need) {
        return Err(14);
    }
    crate::uaccess::pagefault_disable();
    // SAFETY: in user space (checked above); a misaligned or malformed
    // image traps to the fixup; user access open around it only
    let trap = unsafe {
        <super::uaccess::X86_64Uaccess as crate::uaccess::UaccessArch>::user_access_begin();
        let t = super::uaccess::fprestore_user(buf, use_xsave() && !fx_only, xrestore);
        <super::uaccess::X86_64Uaccess as crate::uaccess::UaccessArch>::user_access_end();
        t
    };
    crate::uaccess::pagefault_enable();
    if trap != 0 {
        return Err(trap);
    }
    let init = xfeatures() & !xrestore;
    if use_xsave() && init != 0 {
        // SAFETY: the initial image, XSTATE_BV 0: XRSTOR initializes
        // the features in `init`
        unsafe {
            core::arch::asm!(
                "xrstor64 [{}]",
                in(reg) INIT_AREA.0.as_ptr(),
                // Truncating on purpose: EDX:EAX halves of the mask
                in("eax") init as u32,
                in("edx") (init >> 32) as u32,
                options(nostack)
            );
        }
    }
    Ok(())
}

/// Linux `_fpx_sw_bytes` of a signal frame's image (at
/// `FXSAVE_SW_BYTES`): FP_XSTATE_MAGIC1, extended size, features and
/// image size with XSAVE (Linux save_sw_bytes); zero for an FXSAVE frame
pub fn sw_bytes() -> [u8; XSAVE_HDR - FXSAVE_SW_BYTES] {
    let mut sw = [0u8; XSAVE_HDR - FXSAVE_SW_BYTES];
    if use_xsave() {
        let size = xstate_size();
        // extended_size and xstate_size fit u32 (FPU_AREA_SIZE bound)
        sw[0..4].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
        sw[4..8].copy_from_slice(&((size + FP_XSTATE_MAGIC2_SIZE) as u32).to_le_bytes());
        sw[8..16].copy_from_slice(&xfeatures().to_le_bytes());
        sw[16..20].copy_from_slice(&(size as u32).to_le_bytes());
    }
    sw
}

/// x87 | SSE in XSTATE_BV, always set in a signal frame's image (Linux
/// save_xstate_epilog: XFEATURE_MASK_FPSSE)
pub const XFEATURE_MASK_FPSSE: u32 = (XFEATURE_X87 | XFEATURE_SSE) as u32;

/// Bytes the signal frame reserves for the FP image
pub fn sigframe_size() -> usize {
    if use_xsave() {
        xstate_size() + FP_XSTATE_MAGIC2_SIZE
    } else {
        512
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_legacy_fp_rejects_reserved_mxcsr_and_accepts_valid() {
        let mut area = FpuArea::init();
        let orig_xmm0 = [0xaa; 8];
        area.0[160..168].copy_from_slice(&orig_xmm0);

        let mut bad = [0u8; FXSAVE_SIZE];
        // Reserved upper MXCSR bits must be rejected with EINVAL without
        // modifying the saved area (Linux xfpregs_set).
        bad[FXSAVE_MXCSR..FXSAVE_MXCSR + 4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        bad[160..168].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(
            write_legacy_fp(&mut area, &bad),
            Err(crate::util::error::KernelError::InvalidArgument)
        );
        assert_eq!(&area.0[160..168], &orig_xmm0);

        let mut good = bad;
        good[FXSAVE_MXCSR..FXSAVE_MXCSR + 4].copy_from_slice(&MXCSR_MASK_DEFAULT.to_le_bytes());
        assert_eq!(write_legacy_fp(&mut area, &good), Ok(()));
        let got_mxcsr = u32::from_le_bytes([
            area.0[FXSAVE_MXCSR],
            area.0[FXSAVE_MXCSR + 1],
            area.0[FXSAVE_MXCSR + 2],
            area.0[FXSAVE_MXCSR + 3],
        ]);
        assert_eq!(got_mxcsr, MXCSR_MASK_DEFAULT);
        assert_eq!(&area.0[160..168], &0x1122_3344_5566_7788u64.to_le_bytes());
    }
}
