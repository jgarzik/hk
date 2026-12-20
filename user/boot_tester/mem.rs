//! The memory functions the compiler calls, which a C library would have
//!
//! The copies and fills are assembly: the compiler may turn a loop in Rust
//! that does their work into a call to the function it is in.

use core::ffi::c_void;

/// # Safety
/// `n` bytes at `dest` are valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dest: *mut c_void, c: i32, n: usize) -> *mut c_void {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: writes the caller's `n` bytes; the ABI has DF clear
    unsafe {
        core::arch::asm!(
            "rep stosb",
            inout("rcx") n => _,
            inout("rdi") dest => _,
            in("al") c as u8,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: writes the caller's `n` bytes
    unsafe {
        core::arch::asm!(
            "subs {n}, {n}, #16",
            "b.lo 3f",
            "2:",
            "stp {v}, {v}, [{d}], #16",
            "subs {n}, {n}, #16",
            "b.hs 2b",
            "3:",
            "adds {n}, {n}, #16",
            "b.eq 5f",
            "4:",
            "strb {v:w}, [{d}], #1",
            "subs {n}, {n}, #1",
            "b.ne 4b",
            "5:",
            n = inout(reg) n => _,
            d = inout(reg) dest => _,
            v = in(reg) u64::from(c as u8) * 0x0101_0101_0101_0101,
            options(nostack),
        );
    }
    dest
}

/// # Safety
/// `n` bytes at `src` are valid for reads and at `dest` for writes, and they
/// do not overlap, or `dest` is below `src`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the caller's `n` bytes, lowest first; the ABI has DF clear
    unsafe {
        core::arch::asm!(
            "rep movsb",
            inout("rcx") n => _,
            inout("rdi") dest => _,
            inout("rsi") src => _,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the caller's `n` bytes, lowest first, each loaded before
    // anything is stored at or above it
    unsafe {
        core::arch::asm!(
            "subs {n}, {n}, #16",
            "b.lo 3f",
            "2:",
            "ldp {a}, {b}, [{s}], #16",
            "stp {a}, {b}, [{d}], #16",
            "subs {n}, {n}, #16",
            "b.hs 2b",
            "3:",
            "adds {n}, {n}, #16",
            "b.eq 5f",
            "4:",
            "ldrb {a:w}, [{s}], #1",
            "strb {a:w}, [{d}], #1",
            "subs {n}, {n}, #1",
            "b.ne 4b",
            "5:",
            n = inout(reg) n => _,
            d = inout(reg) dest => _,
            s = inout(reg) src => _,
            a = out(reg) _,
            b = out(reg) _,
            options(nostack),
        );
    }
    dest
}

/// # Safety
/// `n` bytes at `src` are valid for reads and at `dest` for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    if dest.addr().wrapping_sub(src.addr()) >= n {
        // SAFETY: the caller's, and `dest` does not start inside `src`
        return unsafe { memcpy(dest, src, n) };
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the caller's `n` bytes (not 0 here), highest first; DF is
    // clear again after it
    unsafe {
        core::arch::asm!(
            "std",
            "rep movsb",
            "cld",
            inout("rcx") n => _,
            inout("rdi") dest.byte_add(n - 1) => _,
            inout("rsi") src.byte_add(n - 1) => _,
            options(nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: the caller's `n` bytes (not 0 here), highest first, each
    // loaded before anything is stored at or below it
    unsafe {
        core::arch::asm!(
            "2:",
            "ldrb {a:w}, [{s}, #-1]!",
            "strb {a:w}, [{d}, #-1]!",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            n = inout(reg) n => _,
            d = inout(reg) dest.byte_add(n) => _,
            s = inout(reg) src.byte_add(n) => _,
            a = out(reg) _,
            options(nostack),
        );
    }
    dest
}

/// # Safety
/// `n` bytes at `a` and at `b` are valid for reads.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
    for i in 0..n {
        // Volatile, so that the loop does not become a call
        // SAFETY: the caller's
        let x = unsafe { a.cast::<u8>().add(i).read_volatile() };
        // SAFETY: the caller's
        let y = unsafe { b.cast::<u8>().add(i).read_volatile() };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

/// What newer LLVM calls for a memcmp whose order does not matter
///
/// # Safety
/// As for [`memcmp`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
    // SAFETY: the caller's
    unsafe { memcmp(a, b, n) }
}
