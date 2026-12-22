//! aarch64 signal frame structures and delivery
//!
//! This module provides the architecture-specific signal frame layout
//! for aarch64, matching the Linux ABI for signal delivery
//! (arch/arm64/include/uapi/asm/{ucontext,sigcontext}.h,
//! arch/arm64/kernel/signal.c):
//!
//! ```text
//! frame record {x29, x30}       <- handler's x29 (16-byte aligned)
//! rt_sigframe {
//!     siginfo info;             <- x1
//!     ucontext uc {             <- x2
//!         uc_flags, uc_link, uc_stack, uc_sigmask, __unused[120],
//!         sigcontext uc_mcontext (16-byte aligned) {
//!             fault_address, regs[31], sp, pc, pstate,
//!             __reserved[4096]: fpsimd_context, terminator record
//!         }
//!     }
//! }                             <- handler's sp
//! ```
//!
//! The FP/SIMD record comes from (and rt_sigreturn writes it back to) the
//! task's saved FP/SIMD state (`fpsimd`), saved from the registers first.

use crate::signal::siginfo::UserSigInfo;
use crate::signal::{
    AltStack, SigAction, SigHandler, SigInfo, SigSet, Signal, Trap, UserStack, sa_flags,
};
use crate::uaccess::{access_ok, copy_to_user};
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::{FromBytes, IntoBytes, Pod};

use super::fpsimd::UserFpsimdState;

// =============================================================================
// Signal Context (sigcontext)
// =============================================================================

/// aarch64 signal context without `__reserved` (Linux struct sigcontext;
/// the 4096-byte `__reserved` area follows at [`RESERVED_OFFSET`])
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default)]
pub struct SigContext {
    /// Fault address (if applicable)
    pub fault_address: u64,
    /// General purpose registers x0-x30
    pub regs: [u64; 31],
    /// Stack pointer (SP_EL0)
    pub sp: u64,
    /// Program counter (ELR_EL1)
    pub pc: u64,
    /// Processor state (PSTATE)
    pub pstate: u64,
    /// Explicit (zeroed) padding up to the 16-byte aligned `__reserved`;
    /// implicit padding would copy uninitialized kernel stack to user
    pub _pad: u64,
}
crate::pod!(SigContext {
    fault_address,
    regs,
    sp,
    pc,
    pstate,
    _pad
});

/// Size of `sigcontext.__reserved`
pub const RESERVED_SIZE: usize = 4096;

// =============================================================================
// User Context (ucontext_t)
// =============================================================================

/// aarch64 ucontext structure (matches Linux struct ucontext up to
/// `uc_mcontext.__reserved`)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UContext {
    /// Flags
    pub uc_flags: u64,
    /// Link to next context
    pub uc_link: u64,
    /// Alternate signal stack
    pub uc_stack: UserStack,
    /// Signal mask
    pub uc_sigmask: SigSet,
    /// Padding: Linux's 120-byte `__unused` (1024 bits of sigset_t space)
    /// plus the 8 alignment bytes before the 16-byte aligned
    /// `uc_mcontext`, explicit so they are zeroed, never stack garbage
    pub _pad: [u8; 128],
    /// Machine context (16-byte aligned, starts at offset 176)
    pub uc_mcontext: SigContext,
}
crate::pod!(UContext {
    uc_flags,
    uc_link,
    uc_stack,
    uc_sigmask,
    _pad,
    uc_mcontext
});

// =============================================================================
// RT Signal Frame
// =============================================================================

/// aarch64 RT signal frame up to `__reserved` (pushed on user stack)
///
/// On aarch64, the trampoline address is set in x30 (LR), not pushed
/// as a return address like on x86_64.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtSigFrame {
    /// Signal info
    pub info: UserSigInfo,
    /// User context
    pub uc: UContext,
}
crate::pod!(RtSigFrame { info, uc });

/// Offset of `uc.uc_mcontext.__reserved` in the frame
pub const RESERVED_OFFSET: usize = core::mem::size_of::<RtSigFrame>();

// Layouts match Linux (arch/arm64/include/uapi/asm/{sigcontext,ucontext}.h,
// asm-generic siginfo) and every byte is a named field: the frame is
// copied whole to user memory, so implicit padding would leak kernel stack
const _: () = assert!(core::mem::size_of::<SigContext>() == 8 + 31 * 8 + 3 * 8 + 8);
const _: () = assert!(core::mem::size_of::<SigSet>() == 8);
const _: () = assert!(core::mem::offset_of!(UContext, uc_stack) == 16);
const _: () = assert!(core::mem::offset_of!(UContext, uc_sigmask) == 40);
const _: () = assert!(core::mem::offset_of!(UContext, _pad) == 48);
const _: () = assert!(core::mem::size_of::<UContext>() == 176 + core::mem::size_of::<SigContext>());
const _: () = assert!(core::mem::offset_of!(RtSigFrame, uc) == 128);
const _: () = assert!(core::mem::size_of::<CtxHead>() == 8);
const _: () = assert!(core::mem::size_of::<EsrContext>() == 16);
const _: () = assert!(core::mem::offset_of!(UContext, uc_mcontext) == 176);
const _: () = assert!(RESERVED_OFFSET == 128 + 176 + 288);

/// Context record header in `__reserved` (struct _aarch64_ctx)
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CtxHead {
    magic: u32,
    size: u32,
}
crate::pod!(CtxHead { magic, size });

/// FP/SIMD record (struct fpsimd_context): `FpsimdHead`, then the vector
/// registers
#[repr(C)]
#[derive(Clone, Copy)]
struct FpsimdContext {
    head: FpsimdHead,
    vregs: [u128; 32],
}

/// The FP/SIMD record up to its vector registers
#[repr(C)]
#[derive(Clone, Copy)]
struct FpsimdHead {
    head: CtxHead,
    fpsr: u32,
    fpcr: u32,
}
crate::pod!(FpsimdHead { head, fpsr, fpcr });

/// Fault syndrome record (struct esr_context)
#[repr(C)]
#[derive(Clone, Copy)]
struct EsrContext {
    head: CtxHead,
    esr: u64,
}
crate::pod!(EsrContext { head, esr });

/// fpsimd_context magic
pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
/// esr_context magic
pub const ESR_MAGIC: u32 = 0x4553_5201;

const FPSIMD_SIZE: usize = core::mem::size_of::<FpsimdContext>();
const _: () = assert!(FPSIMD_SIZE == 528);

// =============================================================================
// Constants
// =============================================================================

/// Signal frame alignment (Linux: 16)
pub const SIGNAL_FRAME_ALIGN: u64 = 16;

/// Full signal frame size (header + __reserved)
pub const fn signal_frame_size() -> usize {
    RESERVED_OFFSET + RESERVED_SIZE
}

// =============================================================================
// Signal Frame Setup
// =============================================================================

/// The code of the page every process gets at exec with the signal
/// return trampoline (Linux: the vDSO's __kernel_rt_sigreturn,
/// `sigtramp`), where a handler without SA_RESTORER returns: `mov x8,
/// #__NR_rt_sigreturn; svc #0`. Its address is the mm's
/// (`Mm::sigpage`), placed in free space at exec.
pub const SIGPAGE: Option<[u32; 2]> = Some([0xd280_1168, 0xd400_0001]);

/// PSTATE bits user code may set through rt_sigreturn (Linux
/// valid_native_regs): NZCV, SS (single step), SSBS, BTYPE, DIT, TCO.
/// Mode (EL0t), DAIF and everything else are forced to 0.
const PSTATE_USER_MASK: u64 =
    0xF000_0000 | PSTATE_SS | (1 << 12) | PSTATE_BTYPE | (1 << 24) | (1 << 25);

/// PSTATE.SS: software step pending
const PSTATE_SS: u64 = 1 << 21;

/// PSTATE.BTYPE: the branch type of the last indirect branch (BTI)
const PSTATE_BTYPE: u64 = 3 << 10;

/// Set up signal frame on user stack (Linux setup_rt_frame)
///
/// This function:
/// 1. Saves the live FP/SIMD registers into the task (they are written
///    to the frame from there)
/// 2. Calculates frame location on the user stack or the alternate one
///    `alt` (Linux get_sigframe)
/// 3. Writes the ucontext (`setup_sigframe`) and siginfo to user memory
/// 4. Redirects the task's pt_regs (`uframe`) to the handler
///    (`setup_return`)
///
/// On aarch64:
/// - x0 = signal number
/// - x1 = &siginfo
/// - x2 = &ucontext
/// - x29 = frame record {x29, x30}
/// - x30 (LR) = restorer trampoline
/// - PC = handler
///
/// The handler starts with the interrupted code's FP/SIMD registers.
/// Returns Ok(()) on success, Err(errno) on failure.
pub fn setup_rt_frame(
    sig: Signal,
    action: &SigAction,
    blocked: SigSet,
    info: &SigInfo,
    trap: &Trap,
    alt: &AltStack,
    uframe: &crate::arch::UserFrame,
) -> KernelResult<()> {
    super::fpsimd::save_and_flush_current_state();

    // Get handler address
    let SigHandler::Handler(handler) = action.handler else {
        // not a handler
        return Err(KernelError::InvalidArgument);
    };

    // The trampoline that calls rt_sigreturn: the handler's own, else
    // the exec-time signal page's (Linux setup_return: the vDSO sigtramp)
    let restorer = if action.flags & sa_flags::SA_RESTORER != 0 {
        action.restorer
    } else {
        let page = crate::task::current::current()
            .mm()
            .map_or(0, |mm| mm.sigpage());
        if page == 0 {
            return Err(KernelError::InvalidArgument);
        }
        page
    };

    let (record_addr, frame_addr) = get_sigframe(uframe.sp(), action, alt)?;
    setup_sigframe(frame_addr, record_addr, blocked, trap, alt, uframe)?;
    let info_addr = frame_addr + core::mem::offset_of!(RtSigFrame, info) as u64;
    if copy_to_user(info_addr, info.to_user().as_bytes()).is_err() {
        return Err(KernelError::BadAddress);
    }
    setup_return(sig, handler, restorer, frame_addr, record_addr, uframe);
    Ok(())
}

/// The ucontext of the frame at `frame_addr` (Linux setup_sigframe and
/// setup_rt_frame's uc_flags, uc_link, altstack) from the interrupted
/// registers in `uframe` and the task's saved FP/SIMD state, then the
/// other `__reserved` records and the frame record at `record_addr`
fn setup_sigframe(
    frame_addr: u64,
    record_addr: u64,
    blocked: SigSet,
    trap: &Trap,
    alt: &AltStack,
    uframe: &crate::arch::UserFrame,
) -> KernelResult<()> {
    // SAFETY: loads from the frame, nothing called
    let (regs, sp, pc, pstate) = unsafe { uframe.with(|r| (r.x, r.sp, r.elr, r.spsr)) };
    // Frame record for unwinders: {x29, x30} of the interrupted code
    let record = [regs[29], regs[30]];
    if copy_to_user(record_addr, record.as_bytes()).is_err() {
        return Err(KernelError::BadAddress);
    }
    let uc = UContext {
        uc_stack: alt.save(),
        uc_sigmask: blocked,
        uc_mcontext: SigContext {
            // The last fault's FAR (Linux thread.fault_address)
            fault_address: trap.addr,
            regs,
            sp,
            pc,
            pstate,
            _pad: 0,
        },
        ..FromBytes::zeroed()
    };
    let uc_addr = frame_addr + core::mem::offset_of!(RtSigFrame, uc) as u64;
    if copy_to_user(uc_addr, uc.as_bytes()).is_err() {
        return Err(KernelError::BadAddress);
    }

    // __reserved: the FP/SIMD record of the interrupted code, an
    // esr_context for faults, then the terminating null record
    let reserved_addr = frame_addr + RESERVED_OFFSET as u64;
    preserve_fpsimd_context(reserved_addr)?;
    let mut end = reserved_addr + FPSIMD_SIZE as u64;
    if trap.error != 0 {
        let esr = EsrContext {
            head: CtxHead {
                magic: ESR_MAGIC,
                size: core::mem::size_of::<EsrContext>() as u32,
            },
            esr: trap.error,
        };
        if copy_to_user(end, esr.as_bytes()).is_err() {
            return Err(KernelError::BadAddress);
        }
        end += core::mem::size_of::<EsrContext>() as u64;
    }
    if copy_to_user(end, CtxHead::default().as_bytes()).is_err() {
        return Err(KernelError::BadAddress);
    }
    Ok(())
}

/// The fpsimd_context record at `addr` from the task's saved FP/SIMD
/// state (Linux preserve_fpsimd_context; `setup_rt_frame` saved it)
fn preserve_fpsimd_context(addr: u64) -> KernelResult<()> {
    let vregs = addr + core::mem::offset_of!(FpsimdContext, vregs) as u64;
    let write = |st: &UserFpsimdState| {
        let head = FpsimdHead {
            head: CtxHead {
                magic: FPSIMD_MAGIC,
                size: FPSIMD_SIZE as u32,
            },
            fpsr: st.fpsr,
            fpcr: st.fpcr,
        };
        copy_to_user(addr, head.as_bytes()).is_ok()
            && copy_to_user(vregs, st.vregs.as_bytes()).is_ok()
    };
    // SAFETY: `write` only reads the state
    if !unsafe { super::fpsimd::with_current_state(write) } {
        return Err(KernelError::BadAddress);
    }
    Ok(())
}

/// Redirect the return to user mode to `handler` (Linux setup_return),
/// its frame at `frame_addr`
fn setup_return(
    sig: Signal,
    handler: u64,
    restorer: u64,
    frame_addr: u64,
    record_addr: u64,
    uframe: &crate::arch::UserFrame,
) {
    let info_addr = frame_addr + core::mem::offset_of!(RtSigFrame, info) as u64;
    let uc_addr = frame_addr + core::mem::offset_of!(RtSigFrame, uc) as u64;
    // SAFETY: stores to the frame, nothing called
    unsafe {
        uframe.with(|regs| {
            regs.sp = frame_addr;
            regs.elr = handler;
            // The handler is not entered by an indirect branch (Linux
            // setup_return clears BTYPE)
            regs.spsr &= !PSTATE_BTYPE;
            regs.x[0] = u64::from(sig.nr()); // x0 = signal number
            regs.x[1] = info_addr; // x1 = &siginfo
            regs.x[2] = uc_addr; // x2 = &ucontext
            regs.x[29] = record_addr; // x29 = frame record
            regs.x[30] = restorer; // x30 (LR) = restorer
            // Clear other argument registers for security
            regs.x[3..8].fill(0);
        })
    };
}

/// Where a handler frame for `action` goes when `sp` is interrupted
/// (Linux get_sigframe): (frame record, `RtSigFrame`), both 16-byte
/// aligned, below `sp` or the top of `alt` for SA_ONSTACK (Linux sigsp).
/// `sp` is user-controlled: an underflow or an unwritable range is EFAULT
/// (the caller forces SIGSEGV), never a wrapped address.
fn get_sigframe(sp: u64, action: &SigAction, alt: &AltStack) -> KernelResult<(u64, u64)> {
    let (top, _) = alt.sigsp(sp, action.flags);
    let record = top
        .checked_sub(16)
        .map(|a| a & !(SIGNAL_FRAME_ALIGN - 1))
        .ok_or(KernelError::BadAddress)?;
    let frame = record
        .checked_sub(signal_frame_size() as u64)
        .map(|a| a & !(SIGNAL_FRAME_ALIGN - 1))
        .ok_or(KernelError::BadAddress)?;
    if !access_ok(frame, (top - frame) as usize) {
        return Err(KernelError::BadAddress);
    }
    Ok((record, frame))
}

/// Read a plain-data `T` from user memory
fn read_user<T: FromBytes>(addr: u64) -> Option<T> {
    crate::uaccess::copy_val_from_user::<T>(addr).ok()
}

/// Walk the `__reserved` records at `addr` (Linux parse_user_sigframe):
/// returns the FP/SIMD record's address, which must be present; ESR
/// records are skipped; anything else is a bad frame.
fn parse_reserved(addr: u64) -> Option<u64> {
    let mut off = 0usize;
    let mut fpsimd = None;
    while off + 8 <= RESERVED_SIZE {
        let at = addr.checked_add(off as u64)?;
        let head: CtxHead = read_user(at)?;
        let size = head.size as usize;
        match head.magic {
            0 if size == 0 => return fpsimd,
            FPSIMD_MAGIC if size == FPSIMD_SIZE && fpsimd.is_none() => {
                if off + size > RESERVED_SIZE {
                    return None;
                }
                fpsimd = Some(at);
            }
            ESR_MAGIC if size == 16 => {}
            _ => return None,
        }
        off += size;
    }
    None
}

/// The FP/SIMD state of the record at `addr` (Linux read_fpsimd_context)
fn read_fpsimd_context(addr: u64) -> Option<UserFpsimdState> {
    let head: FpsimdHead = read_user(addr)?;
    let mut st = UserFpsimdState::ZERO;
    st.fpsr = head.fpsr;
    st.fpcr = head.fpcr;
    let vregs = addr + core::mem::offset_of!(FpsimdContext, vregs) as u64;
    let n = core::mem::size_of_val(&st.vregs);
    crate::uaccess::copy_from_user(st.vregs.as_bytes_mut(), vregs, n).ok()?;
    Some(st)
}

/// Restore context from signal frame (sys_rt_sigreturn)
///
/// This function:
/// 1. Reads the UContext from user stack
/// 2. Restores blocked signal mask
/// 3. Restores all saved registers to the task's pt_regs and the FP/SIMD
///    record to its saved FP/SIMD state, the live registers discarded
///
/// Returns the value that should be in x0 (return value),
/// or error code if restore fails.
// Never inlined: its frame holds the FP/SIMD record and a copy of the
// pt_regs, which inlined into the syscall dispatch, and that into the
// exception entry, every syscall would carry
#[inline(never)]
pub fn sys_rt_sigreturn() -> crate::util::error::KernelResult<i64> {
    // The handler's live FP/SIMD registers are replaced (Linux
    // restore_sigframe: fpsimd_save_and_flush_current_state)
    super::fpsimd::save_and_flush_current_state();
    let frame = crate::task::current::current_pt_regs();
    // A copy, written back once the whole context is restored
    let mut r = frame.get();
    let tf = &mut r;

    // The current SP points to the signal frame
    let frame_addr = tf.sp;
    if !frame_addr.is_multiple_of(SIGNAL_FRAME_ALIGN) {
        return Err(crate::signal::sigreturn_badframe());
    }
    let Some(end) = frame_addr.checked_add(signal_frame_size() as u64) else {
        return Err(crate::signal::sigreturn_badframe());
    };
    if !access_ok(frame_addr, (end - frame_addr) as usize) {
        return Err(crate::signal::sigreturn_badframe());
    }

    let uc_addr = frame_addr + core::mem::offset_of!(RtSigFrame, uc) as u64;
    let Some(sigmask) =
        read_user::<SigSet>(uc_addr + core::mem::offset_of!(UContext, uc_sigmask) as u64)
    else {
        return Err(crate::signal::sigreturn_badframe());
    };
    let Some(sc) =
        read_user::<SigContext>(uc_addr + core::mem::offset_of!(UContext, uc_mcontext) as u64)
    else {
        return Err(crate::signal::sigreturn_badframe());
    };
    let Some(fpsimd) =
        parse_reserved(frame_addr + RESERVED_OFFSET as u64).and_then(read_fpsimd_context)
    else {
        return Err(crate::signal::sigreturn_badframe());
    };
    let Some(uss) =
        read_user::<UserStack>(uc_addr + core::mem::offset_of!(UContext, uc_stack) as u64)
    else {
        return Err(crate::signal::sigreturn_badframe());
    };

    // "Always make any pending restarted system calls return -EINTR"
    crate::signal::restart::clear();
    // Restore blocked signal mask
    crate::signal::with_task_signal_state(&crate::task::current::current(), |state| {
        // SIGKILL/SIGSTOP can never be blocked, even via a crafted frame
        state.blocked = sigmask.blockable();
    });

    // Everything goes back into the pt_regs the syscall returns through
    // (Linux restore_sigframe)
    super::fpsimd::update_current_state(&fpsimd);
    tf.elr = sc.pc;
    // Return to EL0t only, with interrupts unmasked
    tf.spsr = sc.pstate & PSTATE_USER_MASK;
    tf.sp = sc.sp;
    tf.x = sc.regs;
    // No syscall to restart from here on (Linux forget_syscall)
    tf.syscallno = super::NO_SYSCALL;
    frame.set(r);
    crate::signal::syscall::restore_altstack(&uss, sc.sp);

    // Return x0 from saved context
    Ok(sc.regs[0] as i64)
}
