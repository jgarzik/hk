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
//! No locks: a filter is immutable and shared by `Arc` (the task's
//! pointer to its chain is under TASKLIST).

use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::bpf::BpfInsn;
use crate::bpf::classic::{self, Insn};
use crate::bpf::convert;
use crate::util::error::KernelError;

use super::{SECCOMP_RET_ACTION_FULL, SeccompData};

/// Most instructions on one path through stacked filters (Linux
/// MAX_INSNS_PER_PATH: 256 KiB of sock_filter)
pub const MAX_INSNS_PER_PATH: usize = (1 << 18) / 8;

/// Syscall numbers the action cache covers (both syscall tables fit;
/// higher numbers always run the filters)
const CACHE_NR: usize = 512;

/// A seccomp filter: a converted program and the filter it stacks on
#[derive(Debug)]
pub struct SeccompFilter {
    prog: Vec<BpfInsn>,
    /// Syscalls allowed whatever their arguments, by this whole chain
    cache: [u64; CACHE_NR / 64],
    /// The filter this one was installed on (run after it)
    prev: Option<Arc<SeccompFilter>>,
    /// Whether to log non-ALLOW actions
    log: bool,
}

/// seccomp_data words (LDX_W_ABS; the classic interpreter's view)
impl classic::Env for SeccompData {
    fn word(&self, k: u32) -> Option<u32> {
        let b = crate::util::pod::IntoBytes::as_bytes(self);
        let k = k as usize;
        let w = b.get(k..k.checked_add(4)?)?;
        Some(u32::from_ne_bytes([w[0], w[1], w[2], w[3]]))
    }
}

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
        if bits[nr / 64] & (1 << (nr % 64)) != 0 && !const_allow(insns, nr as u32) {
            bits[nr / 64] &= !(1 << (nr % 64));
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
    /// `self` is `filter` or one of the filters it stacks on (Linux
    /// is_ancestor; no filter is everyone's ancestor)
    pub fn is_ancestor_of(this: Option<&Arc<Self>>, filter: Option<&Arc<Self>>) -> bool {
        let Some(this) = this else {
            return true;
        };
        let mut f = filter;
        while let Some(cur) = f {
            if Arc::ptr_eq(cur, this) {
                return true;
            }
            f = cur.prev.as_ref();
        }
        false
    }

    /// A filter from user instructions, stacked on `prev` (Linux
    /// seccomp_prepare_filter + the seccomp_attach_filter size check)
    pub fn new(
        mut insns: Vec<Insn>,
        prev: Option<Arc<SeccompFilter>>,
        log: bool,
    ) -> Result<Arc<Self>, KernelError> {
        classic::check(&insns)?;
        check_filter(&mut insns)?;
        let prog = convert::convert(&insns)?;
        let mut total = prog.len();
        let mut f = prev.as_ref();
        while let Some(cur) = f {
            // Each stacked filter costs 4 more (Linux's call penalty)
            total += cur.prog.len() + 4;
            f = cur.prev.as_ref();
        }
        if total > MAX_INSNS_PER_PATH {
            return Err(KernelError::OutOfMemory);
        }
        let cache = cache_prepare(&insns, prev.as_deref());
        try_arc(Self {
            prog,
            cache,
            prev,
            log,
        })
    }

    /// Whether syscall `nr` is allowed without running the filters
    /// (Linux seccomp_cache_check_allow)
    pub fn cache_allows(&self, nr: u64) -> bool {
        let nr = nr as usize;
        nr < CACHE_NR && self.cache[nr / 64] & (1 << (nr % 64)) != 0
    }

    /// Run this filter and every one it stacks on: the most restrictive
    /// result, the first one found on a tie (Linux seccomp_run_filters)
    pub fn run(&self, data: &SeccompData) -> u32 {
        let ctx = crate::util::pod::IntoBytes::as_bytes(data);
        let mut ret = convert::run(&self.prog, ctx, data);
        let mut f = self.prev.as_deref();
        while let Some(cur) = f {
            let r = convert::run(&cur.prog, ctx, data);
            if action_rank(r) < action_rank(ret) {
                ret = r;
            }
            f = cur.prev.as_deref();
        }
        ret
    }

    /// Get the previous filter in the chain
    pub fn prev(&self) -> Option<&Arc<SeccompFilter>> {
        self.prev.as_ref()
    }

    /// Check if logging is enabled for this filter
    pub fn should_log(&self) -> bool {
        self.log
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

/// Copy a struct sock_fprog from user memory and build a filter on
/// `prev` (Linux seccomp_prepare_user_filter)
pub fn create_filter_from_user(
    fprog_ptr: u64,
    prev: Option<Arc<SeccompFilter>>,
    log: bool,
) -> Result<Arc<SeccompFilter>, KernelError> {
    use crate::uaccess::{copy_from_user, copy_val_from_user};

    // Read whole (Linux seccomp_prepare_user_filter: copy_from_user of
    // the struct), so no field address is computed from the pointer
    let fprog = copy_val_from_user::<SockFprog>(fprog_ptr).map_err(|_| KernelError::BadAddress)?;
    let (len, ptr) = (usize::from(fprog.len), fprog.filter);
    if len == 0 || len > classic::BPF_MAXINSNS {
        return Err(KernelError::InvalidArgument);
    }
    let mut raw = crate::util::kmem::try_vec(len * 8, 0u8)?;
    copy_from_user(&mut raw, ptr, len * 8).map_err(|_| KernelError::BadAddress)?;
    let insns = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(Insn::from_bytes)
        .collect();
    SeccompFilter::new(insns, prev, log)
}

#[cfg(test)]
mod tests;
