//! Seccomp filters (Linux kernel/seccomp.c seccomp_prepare_filter,
//! seccomp_check_filter, seccomp_attach_filter, seccomp_run_filters)
//!
//! A filter is a classic BPF program checked twice when installed:
//! `bpf::classic::check` (Linux bpf_check_classic), then
//! `check_filter`, which allows only what seccomp_data needs and
//! rewrites its loads as Linux does; it is then converted to eBPF and
//! verified (`bpf::convert`, Linux bpf_migrate_filter) and runs on the
//! eBPF interpreter with seccomp_data as its context. Filters stack: each holds the one
//! it was installed on, and a syscall runs all of them, the most
//! restrictive action winning. The eBPF instructions on one path are
//! capped (MAX_INSNS_PER_PATH, ENOMEM, as Linux counts them), which also bounds the chain's length;
//! a chain is walked and dropped iteratively, never by recursion.
//!
//! Each filter also has Linux's action cache (seccomp_cache_prepare): a
//! bitmap of the syscalls every filter in its chain allows whatever the
//! arguments, found by emulating the classic program with only `nr` and
//! `arch` known. Those syscalls skip the filters at entry.
//!
//! No locks on the filter itself: a filter is immutable and shared by
//! `Arc`. Each task stores its chain head in `Task.seccomp_filter`
//! ([`SeccompFilterSlot`]): writes are serialized by `sighand->siglock`,
//! while syscall entry borrows the current task's head lock-free.

use core::sync::atomic::{AtomicPtr, Ordering};

use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::bpf::BpfInsn;
use crate::bpf::classic::{self, Insn};
use crate::bpf::convert;
use crate::util::bitmap;
use crate::util::error::KernelError;

use super::{SECCOMP_RET_ACTION_FULL, SeccompData};

/// Most instructions on one path through stacked filters (Linux
/// MAX_INSNS_PER_PATH: 256 KiB of sock_filter)
const MAX_INSNS_PER_PATH: usize = (1 << 18) / 8;

/// Syscall numbers the action cache covers (both syscall tables fit;
/// higher numbers always run the filters)
const CACHE_NR: usize = 512;

/// A seccomp filter: a converted program and the filter it stacks on
#[derive(Debug)]
pub struct SeccompFilter {
    prog: Arc<Vec<BpfInsn>>,
    /// Syscalls allowed whatever their arguments, by this whole chain
    cache: [u64; CACHE_NR / 64],
    /// Log non-ALLOW verdicts produced by this filter (`SECCOMP_FILTER_FLAG_LOG`)
    log: bool,
    /// Number of filters in this chain (reported in `/proc/<pid>/status`)
    depth: u32,
    /// The filter this one was installed on (run after it)
    prev: Option<Arc<SeccompFilter>>,
}

/// Validated, converted classic BPF filter captured once from user memory
/// before acquiring `cred_guard` or entering the TSYNC retry loop.
pub struct PreparedFilter {
    insns: Vec<Insn>,
    prog: Arc<Vec<BpfInsn>>,
}

/// A seccomp filter reads seccomp_data alone, its converted program's
/// context: no packet, no ancillary values
impl classic::Env for SeccompData {}

/// What seccomp allows of a checked program, rewriting the seccomp_data
/// loads (Linux seccomp_check_filter)
fn check_filter(insns: &mut [Insn]) -> Result<(), KernelError> {
    use classic::*;
    for f in insns {
        match f.code {
            c if c == LD | W | ABS => {
                // 32-bit aligned and inside seccomp_data
                if f.k as usize >= SeccompData::SIZE || f.k & 3 != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                f.code = LDX_W_ABS;
            }
            c if c == LD | W | LEN => {
                f.code = LD | IMM;
                f.k = SeccompData::SIZE as u32;
            }
            c if c == LDX | W | LEN => {
                f.code = LDX | IMM;
                f.k = SeccompData::SIZE as u32;
            }
            c if c == RET | K || c == RET | A => {}
            c if c & 0x07 == ALU => {
                if !matches!(
                    c & 0xf0,
                    ADD | SUB | MUL | DIV | AND | OR | XOR | LSH | RSH | NEG
                ) {
                    return Err(KernelError::InvalidArgument);
                }
            }
            c if c == LD | IMM || c == LDX | IMM => {}
            c if c == MISC | TAX || c == MISC | TXA => {}
            c if c == LD | MEM || c == LDX | MEM || c == ST || c == STX => {}
            c if c & 0x07 == JMP => {}
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok(())
}

/// Whether checked program `insns` returns ALLOW for syscall `nr` on
/// the native arch whatever the arguments (Linux seccomp_is_const_allow:
/// only loads of nr and arch, AND, constant jumps and RET K)
fn const_allow(insns: &[Insn], nr: u32) -> bool {
    use classic::*;
    let mut a = 0u32;
    let mut pc = 0;
    while let Some(f) = insns.get(pc) {
        pc += 1;
        match f.code {
            LDX_W_ABS if f.k == 0 => a = nr,
            LDX_W_ABS if f.k == 4 => a = super::current_audit_arch(),
            c if c == RET | K => return f.k == super::SECCOMP_RET_ALLOW,
            c if c == JMP | JA => pc += f.k as usize,
            c if c & 0x0f == JMP | K && c != JMP | JA => {
                let taken = match c & 0xf0 {
                    JEQ => a == f.k,
                    JGE => a >= f.k,
                    JGT => a > f.k,
                    _ => a & f.k != 0,
                };
                pc += if taken { f.jt } else { f.jf } as usize;
            }
            c if c == ALU | AND | K => a &= f.k,
            _ => return false,
        }
    }
    false
}

/// The action cache of a filter on `prev` (Linux
/// seccomp_cache_prepare_bitmap): as restrictive as `prev`'s
fn cache_prepare(insns: &[Insn], prev: Option<&SeccompFilter>) -> [u64; CACHE_NR / 64] {
    let mut bits = prev.map_or([u64::MAX; CACHE_NR / 64], |p| p.cache);
    for nr in 0..CACHE_NR {
        if bitmap::test_bit(&bits, nr) && !const_allow(insns, nr as u32) {
            bitmap::clear_bit(&mut bits, nr);
        }
    }
    bits
}

/// The action of `ret` ordered by restrictiveness: lower is stricter,
/// KILL_PROCESS (0x80000000) lowest (Linux ACTION_ONLY)
fn action_rank(ret: u32) -> i32 {
    (ret & SECCOMP_RET_ACTION_FULL) as i32
}

impl SeccompFilter {
    /// `this` is `filter` or one of the filters it stacks on (Linux
    /// is_ancestor; no filter is everyone's ancestor)
    pub fn is_ancestor_of(this: Option<&Self>, filter: Option<&Self>) -> bool {
        let Some(this) = this else {
            return true;
        };
        let mut f = filter;
        while let Some(cur) = f {
            if core::ptr::eq(cur, this) {
                return true;
            }
            f = cur.prev.as_deref();
        }
        false
    }

    /// Validate and convert classic BPF instructions into a [`PreparedFilter`].
    pub fn prepare(mut insns: Vec<Insn>) -> Result<PreparedFilter, KernelError> {
        classic::check(&insns)?;
        check_filter(&mut insns)?;
        let prog = try_arc(convert::convert(&insns)?)?;
        Ok(PreparedFilter { insns, prog })
    }

    /// Attach a [`PreparedFilter`] on top of `prev` (Linux
    /// seccomp_attach_filter size check and action cache build).
    pub fn attach(
        prepared: &PreparedFilter,
        prev: Option<Arc<SeccompFilter>>,
        log: bool,
    ) -> Result<Arc<Self>, KernelError> {
        let mut total = prepared.prog.len();
        let mut f = prev.as_ref();
        while let Some(cur) = f {
            // Each stacked filter costs 4 more (Linux's call penalty)
            total += cur.prog.len() + 4;
            f = cur.prev.as_ref();
        }
        if total > MAX_INSNS_PER_PATH {
            return Err(KernelError::OutOfMemory);
        }
        let cache = cache_prepare(&prepared.insns, prev.as_deref());
        let depth = prev.as_deref().map_or(1, |p| p.depth.saturating_add(1));
        try_arc(Self {
            prog: Arc::clone(&prepared.prog),
            cache,
            log,
            depth,
            prev,
        })
    }

    /// A filter from user instructions, stacked on `prev` (Linux
    /// seccomp_prepare_filter + the seccomp_attach_filter size check)
    #[cfg_attr(not(test), expect(dead_code, reason = "used by unit tests"))]
    pub fn new(
        insns: Vec<Insn>,
        prev: Option<Arc<SeccompFilter>>,
    ) -> Result<Arc<Self>, KernelError> {
        let prepared = Self::prepare(insns)?;
        Self::attach(&prepared, prev, false)
    }

    /// Number of stacked filters in this chain (Linux `seccomp.filter_count`).
    #[inline]
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// Whether syscall `nr` is allowed without running the filters
    /// (Linux seccomp_cache_check_allow)
    pub fn cache_allows(&self, nr: u64) -> bool {
        if nr >= CACHE_NR as u64 {
            return false;
        }
        let nr = crate::util::array_index_nospec(nr as usize, CACHE_NR);
        bitmap::test_bit(&self.cache, nr)
    }

    /// Run this filter and every one it stacks on: returns `(result, log)`
    /// for the most restrictive action, with the newest filter winning ties
    /// (Linux `seccomp_run_filters` + `*match`).
    pub fn run(&self, data: &SeccompData) -> (u32, bool) {
        let ctx = crate::util::pod::IntoBytes::as_bytes(data);
        let mut ret = convert::run(&self.prog, ctx, data);
        let mut log = self.log;
        let mut f = self.prev.as_deref();
        while let Some(cur) = f {
            let r = convert::run(&cur.prog, ctx, data);
            if action_rank(r) < action_rank(ret) {
                ret = r;
                log = cur.log;
            }
            f = cur.prev.as_deref();
        }
        (ret, log)
    }
}

impl Drop for SeccompFilter {
    /// Free the chain below iteratively: a recursive drop of thousands
    /// of stacked filters would overflow the kernel stack
    fn drop(&mut self) {
        let mut next = self.prev.take();
        while let Some(f) = next {
            next = match Arc::into_inner(f) {
                Some(mut f) => f.prev.take(),
                None => None,
            };
        }
    }
}

/// Per-task seccomp filter chain head (Linux `task->seccomp.filter`).
///
/// Written only under the owning task's `sighand->siglock` (or via
/// `&mut self` before the task is published at fork), and read lock-free
/// by the task itself at syscall entry (`borrow_current`) without taking
/// `siglock` or touching an `Arc` refcount.
///
/// # Invariants
///
/// - The inner `AtomicPtr<SeccompFilter>` is either null or owns one strong
///   `Arc<SeccompFilter>` reference produced by `Arc::into_raw`.
/// - Every concurrent mutation is serialized by the owning task's
///   `sighand->siglock`; `set_mut` and `Drop` require `&mut self`.
/// - While the owning task is alive (before `exit_seccomp`), any non-null
///   replacement (`replace_locked`) installs a descendant that stacks on the
///   previous head (`prev` chain), keeping every previously published filter
///   strongly referenced until the task itself clears the slot in
///   `exit_seccomp` (after `PF_EXITING`, when it never calls
///   `borrow_current` again).
#[derive(Debug)]
pub struct SeccompFilterSlot(AtomicPtr<SeccompFilter>);

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SeccompFilter>();
    assert_send_sync::<SeccompFilterSlot>();
};

impl SeccompFilterSlot {
    /// An empty filter slot (no filter installed).
    #[inline]
    pub const fn none() -> Self {
        // INVARIANT: null represents `None`.
        Self(AtomicPtr::new(core::ptr::null_mut()))
    }

    /// True if no filter is installed.
    #[inline]
    pub fn is_none(&self) -> bool {
        self.0.load(Ordering::Acquire).is_null()
    }

    /// Raw pointer to the current filter head for identity comparisons only
    /// (null if none).
    #[inline]
    pub fn as_ptr(&self) -> *const SeccompFilter {
        self.0.load(Ordering::Acquire).cast_const()
    }

    /// Set the filter exclusively before the task is shared (fork).
    #[inline]
    pub fn set_mut(&mut self, filter: Option<Arc<SeccompFilter>>) {
        let new = filter.map_or(core::ptr::null_mut(), |f| Arc::into_raw(f).cast_mut());
        // INVARIANT: `new` is null or owns one `Arc::into_raw` reference;
        // `&mut self` guarantees exclusive access.
        let old = core::mem::replace(self.0.get_mut(), new);
        if !old.is_null() {
            // SAFETY: non-null slot owns one `Arc::into_raw` reference
            // (type invariant), and `&mut self` guarantees exclusive access.
            drop(unsafe { Arc::from_raw(old) });
        }
    }

    /// Borrow the installed filter while holding the owning task's `siglock`.
    ///
    /// # Safety
    ///
    /// - `_g` must be the `SigGuard` for the `SigHand` that currently owns
    ///   the task containing `self`.
    #[inline]
    pub unsafe fn borrow_locked<'a>(
        &'a self,
        _g: &'a crate::signal::SigGuard<'_>,
    ) -> Option<&'a SeccompFilter> {
        let ptr = self.0.load(Ordering::Acquire);
        if ptr.is_null() {
            None
        } else {
            // SAFETY: non-null slot owns a valid `Arc<SeccompFilter>` (type
            // invariant). Holding this task's `siglock` for `'a` prevents any
            // other thread from mutating the slot, `take_locked` requires
            // `&mut SigGuard` (statically excluded while `_g` is borrowed for
            // `'a`), and `replace_locked` unconditionally stacks on any
            // existing filter so its `prev` chain retains `*ptr`.
            Some(unsafe { &*ptr })
        }
    }

    /// Clone an `Arc` reference to the installed filter while holding the
    /// owning task's `siglock`.
    ///
    /// # Safety
    ///
    /// - `_g` must be the `SigGuard` for the `SigHand` that currently owns
    ///   the task containing `self`.
    #[inline]
    pub unsafe fn clone_locked(
        &self,
        _g: &crate::signal::SigGuard<'_>,
    ) -> Option<Arc<SeccompFilter>> {
        let ptr = self.0.load(Ordering::Acquire);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: non-null slot owns one `Arc::into_raw` reference (type
        // invariant), and holding this task's `siglock` prevents concurrent
        // release.
        unsafe { Arc::increment_strong_count(ptr) };
        // SAFETY: we just incremented the strong count of this valid `Arc`
        // raw pointer, transferring that reference into the returned `Arc`.
        Some(unsafe { Arc::from_raw(ptr) })
    }

    /// Install `filter` under the owning task's `siglock`, returning any
    /// previous filter head.
    ///
    /// # Safety
    ///
    /// - `_g` must be the `SigGuard` for the `SigHand` that currently owns
    ///   the task containing `self`.
    /// - Whenever the slot is non-null, `filter` must stack on the replaced
    ///   filter so its `prev` chain keeps the replaced filter strongly
    ///   referenced for any live `borrow_locked` or concurrent
    ///   `borrow_current` even after the returned `Arc` is dropped.
    #[inline]
    pub unsafe fn replace_locked(
        &self,
        filter: Arc<SeccompFilter>,
        _g: &crate::signal::SigGuard<'_>,
    ) -> Option<Arc<SeccompFilter>> {
        let new = Arc::into_raw(filter).cast_mut();
        // INVARIANT: `new` owns one `Arc::into_raw` reference; caller holds
        // this task's `siglock` and preserves ancestor retention.
        let old = self.0.swap(new, Ordering::AcqRel);
        if old.is_null() {
            None
        } else {
            // SAFETY: `old` was produced by `Arc::into_raw` (type invariant)
            // and this swap transfers that ownership out of the slot.
            Some(unsafe { Arc::from_raw(old) })
        }
    }

    /// Clear the slot and return any installed filter under the owning task's
    /// `siglock` (exit cleanup). Takes `&mut SigGuard` so no `borrow_locked`
    /// borrow on the same guard can remain live across the clear.
    ///
    /// # Safety
    ///
    /// - `_g` must be the `SigGuard` for the `SigHand` that currently owns
    ///   the task containing `self`.
    /// - The owning task must not be concurrently inside `borrow_current`
    ///   and must not call `borrow_current` after this returns.
    #[inline]
    pub unsafe fn take_locked(
        &self,
        _g: &mut crate::signal::SigGuard<'_>,
    ) -> Option<Arc<SeccompFilter>> {
        // INVARIANT: null is a valid empty slot; caller holds this task's
        // `siglock` and guarantees no concurrent or future `borrow_current`.
        let old = self.0.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if old.is_null() {
            None
        } else {
            // SAFETY: `old` was produced by `Arc::into_raw` (type invariant)
            // and this swap transfers that ownership out of the slot.
            Some(unsafe { Arc::from_raw(old) })
        }
    }

    /// Lock-free borrow of the current task's filter head at syscall entry
    /// (Linux `READ_ONCE(current->seccomp.filter)`).
    ///
    /// # Safety
    ///
    /// - Must be called only by the task that owns `self` (`current()`),
    ///   before `exit_seccomp`, and the returned reference must not remain
    ///   live across `take_locked` / `exit_seccomp`.
    #[inline]
    pub unsafe fn borrow_current(&self) -> Option<&SeccompFilter> {
        let ptr = self.0.load(Ordering::Acquire);
        if ptr.is_null() {
            None
        } else {
            // SAFETY: non-null slot owns an `Arc<SeccompFilter>` (type
            // invariant). Any concurrent sibling TSYNC (`replace_locked`)
            // only installs a descendant whose `prev` chain retains `*ptr`,
            // and the owning task itself will not call `take_locked` while
            // this borrow is live.
            Some(unsafe { &*ptr })
        }
    }
}

impl Drop for SeccompFilterSlot {
    fn drop(&mut self) {
        let ptr = *self.0.get_mut();
        if !ptr.is_null() {
            // SAFETY: non-null slot owns one `Arc::into_raw` reference
            // (type invariant), and `&mut self` in `Drop` is exclusive.
            drop(unsafe { Arc::from_raw(ptr) });
        }
    }
}

/// struct sock_fprog (Linux include/uapi/linux/filter.h): the count
/// of instructions, padding, then the user address of the first
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockFprog {
    len: u16,
    _pad: [u16; 3],
    filter: u64,
}
crate::pod!(SockFprog { len, _pad, filter });

/// Copy a struct sock_fprog from user memory (Linux
/// seccomp_prepare_user_filter: EFAULT) and check its length (Linux
/// seccomp_prepare_filter: EINVAL for none or more than BPF_MAXINSNS)
pub fn read_fprog(fprog_ptr: u64) -> Result<SockFprog, KernelError> {
    // Read whole (copy_from_user of the struct), so no field address is
    // computed from the pointer
    let fprog = crate::uaccess::copy_val_from_user::<SockFprog>(fprog_ptr)
        .map_err(|_| KernelError::BadAddress)?;
    let len = usize::from(fprog.len);
    if len == 0 || len > classic::BPF_MAXINSNS {
        return Err(KernelError::InvalidArgument);
    }
    Ok(fprog)
}

/// Copy the instructions `fprog` (from [`read_fprog`]) names from user
/// memory once, validate them, and convert to eBPF (Linux
/// `seccomp_prepare_filter` -> `bpf_prog_create_from_user`).
pub fn prepare_filter_from_user(fprog: &SockFprog) -> Result<PreparedFilter, KernelError> {
    use crate::uaccess::copy_from_user;

    let (len, ptr) = (usize::from(fprog.len), fprog.filter);
    let mut raw = crate::util::kmem::try_vec(len * 8, 0u8)?;
    copy_from_user(&mut raw, ptr, len * 8).map_err(|_| KernelError::BadAddress)?;
    let mut insns = crate::util::kmem::KVec::try_with_capacity(len)?;
    for chunk in raw.as_chunks::<8>().0 {
        insns.try_push(Insn::from_bytes(chunk))?;
    }
    SeccompFilter::prepare(insns.into_vec())
}

#[cfg(test)]
mod tests;
