//! eBPF verifier (Linux kernel/bpf/verifier.c check_cfg + do_check, a
//! strict subset)
//!
//! Two passes, both iterative: no program shape reaches the kernel
//! stack.
//!
//! 1. `check_cfg`, one sweep: every instruction is well formed (known
//!    opcode, registers, fields that must be zero, shifts below the
//!    width, no division by a zero constant, no write to R10), every
//!    jump goes forward and lands inside the program and not on the
//!    second half of a 64-bit immediate, every instruction is reachable
//!    (unless the kind allows dead code) and none falls off the end. Forward-only jumps make every program
//!    terminate within its length (Linux before bounded loops).
//! 2. `do_check` follows every path with an explicit worklist, tracking
//!    each register as uninitialized, a scalar (a known constant or
//!    not) or a pointer at a known offset into the context or the
//!    stack, and which stack bytes are written. A path is dropped where
//!    an already-checked state at that jump target covers it. Errors:
//!    malformed EINVAL; uninitialized reads, out-of-bounds or misaligned
//!    context access, stores to the context, pointer arithmetic other
//!    than a constant offset, and a pointer in R0 at EXIT are EACCES;
//!    more than `COMPLEXITY_LIMIT` instructions processed is E2BIG.
//!
//! The interpreter checks every access again at run time
//! (bpf/interp.rs), so a verifier bug cannot reach kernel memory.
//! No locks: all state is the caller's.

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::insn::*;
use super::interp::{self, BPF_CMPXCHG, BPF_FETCH, BPF_MEMSX, BPF_XCHG};
use crate::util::bitmap;
use crate::util::error::KernelError;

/// Most instructions processed over all paths (Linux
/// BPF_COMPLEXITY_LIMIT_INSNS)
const COMPLEXITY_LIMIT: usize = 1_000_000;

/// Most states kept for pruning (bounds the verifier's memory)
const MAX_STORED: usize = 4096;

/// Most states kept at one jump target (bounds each pruning check)
const MAX_PER_TARGET: usize = 16;

/// Most paths waiting to be followed (E2BIG past it)
const MAX_PENDING: usize = 4096;

/// Size of Linux `struct __sk_buff` (`include/uapi/linux/bpf.h`)
pub const SK_BUFF_SIZE: usize = 192;

/// Context access policy for a program type
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtxAccess {
    /// Flat read-only context of `size` bytes with natural alignment
    #[cfg(test)]
    Flat(usize),
    /// Linux `BPF_PROG_TYPE_SOCKET_FILTER` `struct __sk_buff`
    /// (`sk_filter_is_valid_access` + `bpf_skb_is_valid_access`)
    SkBuff,
}

/// Validate a read or write of `size` bytes at byte offset `off` into
/// `struct __sk_buff` for `BPF_PROG_TYPE_SOCKET_FILTER` (Linux
/// `net/core/filter.c` `sk_filter_is_valid_access` + `bpf_skb_is_valid_access`).
fn sk_filter_is_valid_access(off: i64, size: i64, write: bool) -> bool {
    if off < 0 || off >= SK_BUFF_SIZE as i64 || size <= 0 || off % size != 0 {
        return false;
    }
    let off = off as usize;
    let size = size as usize;
    // cb[0..5]: offsets 48..68 — readable and writable at 1/2/4/8-byte aligned
    // offsets that stay within cb[0..5].
    if (48..68).contains(&off) {
        return off + size <= 68;
    }
    if write {
        return false;
    }
    // Readable 32-bit fields for BPF_PROG_TYPE_SOCKET_FILTER (narrow 1/2/4-byte
    // aligned reads allowed; 8-byte wide reads rejected).
    let readable_u32 = matches!(
        off,
        0..48     // len, pkt_type, mark, queue_mapping, protocol, vlan_*, priority, ingress_ifindex, ifindex, tc_index
        | 68..72  // hash
        | 84..88  // napi_id
        | 164..168 // gso_segs
        | 176..180 // gso_size
    );
    readable_u32 && size <= 4
}

/// Expected argument class for a BPF helper (Linux `enum bpf_arg_type`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgType {
    /// Unused argument register
    DontCare,
    /// Any initialized scalar (`ARG_ANYTHING`)
    Scalar,
    /// Context pointer at offset 0 (`ARG_PTR_TO_CTX`)
    PtrToCtx,
    /// Constant map pointer (`ARG_CONST_MAP_PTR`)
    ConstMapPtr,
    /// Pointer to initialized memory of size `map.key_size` (`ARG_PTR_TO_MAP_KEY`)
    PtrToMapKey,
    /// Pointer to initialized memory of size `map.value_size` (`ARG_PTR_TO_MAP_VALUE`)
    PtrToMapValue,
    /// Pointer to writable memory (stack/map value, may be uninit); size in next arg
    PtrToUninitMem,
    /// Positive constant byte length for the preceding `PtrToUninitMem`
    MemSize,
}

/// Return value class for a BPF helper (Linux `enum bpf_return_type`)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetType {
    /// Unknown scalar integer (`RET_INTEGER`)
    Integer,
    /// Nullable pointer to value of the map passed in `ConstMapPtr`
    PtrToMapValueOrNull,
}

/// Verifier prototype for one callable helper (Linux `struct bpf_func_proto`)
#[derive(Clone, Copy, Debug)]
pub struct HelperProto {
    pub id: i32,
    pub args: [ArgType; 5],
    pub ret: RetType,
}

impl HelperProto {
    /// Helper taking `n` scalar arguments and returning an integer
    pub const fn scalar(id: i32, n: u8) -> Self {
        let mut args = [ArgType::DontCare; 5];
        let mut i = 0;
        while i < n as usize && i < 5 {
            args[i] = ArgType::Scalar;
            i += 1;
        }
        Self {
            id,
            args,
            ret: RetType::Integer,
        }
    }
}

/// Resolved metadata for a map referenced via `BPF_PSEUDO_MAP_FD` / `BPF_PSEUDO_MAP_VALUE`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapMeta {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

/// What a program type allows
#[derive(Clone, Copy, Debug)]
pub struct Kind {
    /// Context access rules for R1
    pub ctx: CtxAccess,
    /// Callable helper prototypes
    pub helpers: &'static [HelperProto],
    /// Unreachable instructions are allowed (converted classic
    /// programs: Linux accepts dead classic code)
    pub unreachable_ok: bool,
    /// Caller holds `CAP_BPF`/`CAP_SYS_ADMIN` (Linux `env->allow_ptr_leaks`)
    pub allow_ptr_leaks: bool,
}

/// What the verifier learned about a program it accepted
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verified {
    /// Deepest stack byte used
    pub stack_depth: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Region {
    Ctx,
    Stack,
    /// Non-null pointer into `maps[idx]`'s value (`PTR_TO_MAP_VALUE`)
    MapVal(u16),
}

/// Compact representation of a pointer spilled to an 8-byte aligned stack slot
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpillPtr {
    Ptr(Region, i32),
    MapPtr(u16),
    MapValOrNull { map: u16, id: u32 },
}

impl SpillPtr {
    const fn into_val(self) -> Val {
        match self {
            Self::Ptr(r, o) => Val::Ptr(r, o),
            Self::MapPtr(m) => Val::MapPtr(m),
            Self::MapValOrNull { map, id } => Val::MapValOrNull { map, id },
        }
    }
}

/// What a register holds
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Val {
    Uninit,
    /// A number, with its value if known
    Scalar(Option<u64>),
    /// A non-null pointer at a known offset into a region (stack: from its end)
    Ptr(Region, i32),
    /// Constant map pointer from `BPF_PSEUDO_MAP_FD` (`CONST_PTR_TO_MAP`)
    MapPtr(u16),
    /// Nullable map value pointer from `bpf_map_lookup_elem` (`PTR_TO_MAP_VALUE_OR_NULL`)
    MapValOrNull {
        map: u16,
        id: u32,
    },
}

impl Val {
    const fn as_spill(self) -> Option<SpillPtr> {
        match self {
            Self::Ptr(r, o) => Some(SpillPtr::Ptr(r, o)),
            Self::MapPtr(m) => Some(SpillPtr::MapPtr(m)),
            Self::MapValOrNull { map, id } => Some(SpillPtr::MapValOrNull { map, id }),
            Self::Uninit | Self::Scalar(_) => None,
        }
    }
}

const UNKNOWN: Val = Val::Scalar(None);
const SLOTS: usize = BPF_STACK_SIZE / 8;

/// The abstract machine at one instruction
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    regs: [Val; MAX_BPF_REG],
    /// One bit per written stack byte (bit i: offset i from the base)
    init: [u64; BPF_STACK_SIZE / 64],
    /// The pointer spilled to each 8-byte slot
    spill: [Option<SpillPtr>; SLOTS],
}

impl State {
    fn entry() -> Self {
        let mut regs = [Val::Uninit; MAX_BPF_REG];
        regs[BPF_REG_1 as usize] = Val::Ptr(Region::Ctx, 0);
        regs[BPF_REG_10 as usize] = Val::Ptr(Region::Stack, 0);
        Self {
            regs,
            init: [0; BPF_STACK_SIZE / 64],
            spill: [None; SLOTS],
        }
    }

    /// Whether every path safe from `self` is safe from `new` (Linux
    /// states_equal, without range tracking)
    fn covers(&self, new: &State) -> bool {
        let regs = self.regs.iter().zip(&new.regs).all(|(o, n)| {
            *o == Val::Uninit || o == n || (*o == UNKNOWN && matches!(n, Val::Scalar(_)))
        });
        let init = self.init.iter().zip(&new.init).all(|(o, n)| o & !n == 0);
        regs && init && self.spill == new.spill
    }

    fn written(&self, at: usize, size: usize) -> bool {
        let end = at + size;
        bitmap::find_next_zero_bit(&self.init, end, at) == end
    }

    fn mark(&mut self, at: usize, size: usize) {
        bitmap::set(&mut self.init, at, size);
    }

    fn has_spill(&self, at: usize, size: usize) -> bool {
        ((at / 8)..=((at + size - 1) / 8)).any(|slot| self.spill[slot].is_some())
    }

    /// Clear any spilled pointer slots overlapped by `[at, at + size)` and
    /// uninitialize their bytes so partial overwrites cannot leak pointer
    /// bytes as scalars.
    fn clobber_spill(&mut self, at: usize, size: usize) {
        for slot in (at / 8)..=((at + size - 1) / 8) {
            if self.spill[slot].take().is_some() {
                bitmap::clear(&mut self.init, slot * 8, 8);
            }
        }
    }

    /// Refine all registers and spilled stack slots carrying `MapValOrNull`
    /// with `id` after a 64-bit `JEQ`/`JNE` comparison against 0
    /// (Linux `mark_ptr_or_null_regs`).
    fn mark_ptr_or_null(&mut self, id: u32, is_null: bool) {
        for r in &mut self.regs {
            if let Val::MapValOrNull { map, id: rid } = *r
                && rid == id
            {
                *r = if is_null {
                    Val::Scalar(Some(0))
                } else {
                    Val::Ptr(Region::MapVal(map), 0)
                };
            }
        }
        for s in &mut self.spill {
            if let Some(SpillPtr::MapValOrNull { map, id: rid }) = *s
                && rid == id
            {
                *s = if is_null {
                    None
                } else {
                    Some(SpillPtr::Ptr(Region::MapVal(map), 0))
                };
            }
        }
    }
}

fn inval<T>() -> Result<T, KernelError> {
    Err(KernelError::InvalidArgument)
}

fn acces<T>() -> Result<T, KernelError> {
    Err(KernelError::PermissionDenied)
}

// Pass 1: shape

/// A well-formed ALU instruction
fn alu_ok(insn: &BpfInsn) -> bool {
    let code = insn.code;
    let w64 = bpf_class(code) == BPF_ALU64;
    let x = bpf_src(code) == BPF_X;
    let (src, off, imm) = (insn.src_reg(), insn.off, insn.imm);
    let fields = if x { imm == 0 } else { src == 0 };
    match bpf_op(code) {
        BPF_END => src == 0 && off == 0 && matches!(imm, 16 | 32 | 64) && !(w64 && x),
        BPF_NEG => !x && src == 0 && off == 0 && imm == 0,
        BPF_MOV => {
            fields
                && match off {
                    0 => true,
                    8 | 16 => x,
                    32 => x && w64,
                    _ => false,
                }
        }
        BPF_DIV | BPF_MOD => fields && matches!(off, 0 | 1) && (x || imm != 0),
        BPF_LSH | BPF_RSH | BPF_ARSH => {
            let width = if w64 { 64 } else { 32 };
            fields && off == 0 && (x || (0..width).contains(&imm))
        }
        BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => fields && off == 0,
        _ => false,
    }
}

/// A well-formed load, store or atomic instruction
fn mem_ok(insn: &BpfInsn) -> bool {
    let code = insn.code;
    let (src, imm) = (insn.src_reg(), insn.imm);
    match (bpf_class(code), bpf_mode(code)) {
        (BPF_LDX, BPF_MEM) => imm == 0,
        (BPF_LDX, BPF_MEMSX) => imm == 0 && bpf_size(code) != BPF_DW,
        (BPF_ST, BPF_MEM) => src == 0,
        (BPF_STX, BPF_MEM) => imm == 0,
        (BPF_STX, BPF_ATOMIC) => {
            let ops = [BPF_ADD, BPF_OR, BPF_AND, BPF_XOR].map(i32::from);
            matches!(bpf_size(code), BPF_W | BPF_DW)
                && (ops.contains(&(imm & !BPF_FETCH)) || imm == BPF_XCHG || imm == BPF_CMPXCHG)
        }
        _ => false,
    }
}

/// A well-formed jump; `kind` decides which helpers exist
fn jmp_ok(insn: &BpfInsn, kind: &Kind) -> bool {
    let code = insn.code;
    let w32 = bpf_class(code) == BPF_JMP32;
    let x = bpf_src(code) == BPF_X;
    let (dst, src, off, imm) = (insn.dst_reg(), insn.src_reg(), insn.off, insn.imm);
    match bpf_op(code) {
        BPF_JA if w32 => !x && dst == 0 && src == 0 && off == 0,
        BPF_JA => !x && dst == 0 && src == 0 && imm == 0,
        BPF_EXIT => !w32 && !x && dst == 0 && src == 0 && off == 0 && imm == 0,
        BPF_CALL => {
            !w32 && !x
                && dst == 0
                && src == 0
                && off == 0
                && kind.helpers.iter().any(|h| h.id == imm)
        }
        BPF_JEQ | BPF_JNE | BPF_JGT | BPF_JGE | BPF_JLT | BPF_JLE | BPF_JSET | BPF_JSGT
        | BPF_JSGE | BPF_JSLT | BPF_JSLE => {
            if x {
                imm == 0
            } else {
                src == 0
            }
        }
        _ => false,
    }
}

/// Where control goes after `pc`: (fall-through, jump target)
fn successors(insns: &[BpfInsn], pc: usize) -> (Option<usize>, Option<isize>) {
    let insn = &insns[pc];
    let class = bpf_class(insn.code);
    if class == BPF_LD {
        return (Some(pc + 2), None);
    }
    if class != BPF_JMP && class != BPF_JMP32 {
        return (Some(pc + 1), None);
    }
    let off = |o: i64| Some(pc as isize + 1 + o as isize);
    match bpf_op(insn.code) {
        BPF_EXIT => (None, None),
        BPF_CALL => (Some(pc + 1), None),
        BPF_JA if class == BPF_JMP32 => (None, off(i64::from(insn.imm))),
        BPF_JA => (None, off(i64::from(insn.off))),
        _ => (Some(pc + 1), off(i64::from(insn.off))),
    }
}

/// Pass 1: shape, forward jumps, reachability; the jump targets
fn check_cfg(insns: &[BpfInsn], kind: &Kind, maps: &[MapMeta]) -> Result<Vec<bool>, KernelError> {
    let len = insns.len();
    let mut reach = crate::util::kmem::try_vec(len, false)?;
    let mut target = crate::util::kmem::try_vec(len, false)?;
    let mut second = crate::util::kmem::try_vec(len, false)?;
    reach[0] = true;
    for pc in 0..len {
        if pc & 1023 == 1023 {
            if crate::task::current::current().sigpending() {
                return Err(KernelError::WouldBlock);
            }
            crate::task::sched::cond_resched();
        }
        let insn = &insns[pc];
        if insn.dst_reg() > BPF_REG_10 || insn.src_reg() > BPF_REG_10 {
            return inval();
        }
        let class = bpf_class(insn.code);
        let ok = match class {
            BPF_ALU | BPF_ALU64 => alu_ok(insn),
            BPF_LDX | BPF_ST | BPF_STX => mem_ok(insn),
            BPF_JMP | BPF_JMP32 => jmp_ok(insn, kind),
            _ if second[pc] => true,
            _ => {
                let hi = insns.get(pc + 1);
                let pair_ok = insn.code == BPF_LD | BPF_IMM | BPF_DW
                    && insn.off == 0
                    && hi.is_some_and(|h| h.code == 0 && h.regs == 0 && h.off == 0);
                pair_ok
                    && match insn.src_reg() {
                        0 => true,
                        BPF_PSEUDO_MAP_FD => {
                            insn.imm >= 0
                                && (insn.imm as usize) < maps.len()
                                && hi.is_some_and(|h| h.imm == 0)
                        }
                        BPF_PSEUDO_MAP_VALUE => {
                            let off = hi.map_or(u32::MAX, |h| h.imm as u32);
                            insn.imm >= 0
                                && maps.get(insn.imm as usize).is_some_and(|m| {
                                    m.map_type == super::map::BPF_MAP_TYPE_ARRAY
                                        && m.max_entries == 1
                                        && off < m.value_size
                                })
                        }
                        _ => false,
                    }
            }
        };
        if !ok {
            return inval();
        }
        // Only stores (base) and jumps (read-only operand) may name R10 as dst
        if insn.dst_reg() == BPF_REG_10 && !matches!(class, BPF_ST | BPF_STX | BPF_JMP | BPF_JMP32)
        {
            return inval();
        }
        if second[pc] {
            continue;
        }
        if class == BPF_LD {
            second[pc + 1] = true;
        }
        if !reach[pc] && !kind.unreachable_ok {
            return inval();
        }
        let (next, jump) = successors(insns, pc);
        if let Some(n) = next {
            // Falling off the end
            if n >= len {
                return inval();
            }
            reach[n] = true;
        }
        if let Some(t) = jump {
            // Forward only, inside the program
            if t <= pc as isize || t as usize >= len {
                return inval();
            }
            reach[t as usize] = true;
            target[t as usize] = true;
        }
    }
    // Nothing may jump into the second half of a 64-bit immediate
    for pc in 0..len {
        if pc & 1023 == 1023 {
            if crate::task::current::current().sigpending() {
                return Err(KernelError::WouldBlock);
            }
            crate::task::sched::cond_resched();
        }
        if second[pc] && reach[pc] {
            return inval();
        }
    }
    Ok(target)
}

// Pass 2: values

struct Checker<'a> {
    insns: &'a [BpfInsn],
    kind: &'a Kind,
    maps: &'a [MapMeta],
    /// Jump targets: where states are kept for pruning
    target: Vec<bool>,
    /// Checked states at each jump target (boxed so `prune` never copies 752 B
    /// `State` onto the 16 KiB kernel stack)
    #[expect(
        clippy::vec_box,
        reason = "a state is too large to move through the kernel stack"
    )]
    seen: BTreeMap<usize, Vec<Box<State>>>,
    stored: usize,
    depth: usize,
}

/// A register's value as an operand: uninitialized is EACCES
fn read(v: Val) -> Result<Val, KernelError> {
    if v == Val::Uninit { acces() } else { Ok(v) }
}

impl Checker<'_> {
    /// The ALU instruction's result
    fn alu(&self, insn: &BpfInsn, st: &State) -> Result<Val, KernelError> {
        let code = insn.code;
        let (d, s) = (insn.dst_reg() as usize, insn.src_reg() as usize);
        let w64 = bpf_class(code) == BPF_ALU64;
        let op = bpf_op(code);
        let src = if bpf_src(code) == BPF_X {
            read(st.regs[s])?
        } else if w64 {
            Val::Scalar(Some(i64::from(insn.imm) as u64))
        } else {
            Val::Scalar(Some(u64::from(insn.imm as u32)))
        };
        if op == BPF_MOV && insn.off == 0 && w64 {
            return Ok(src);
        }
        if op == BPF_END {
            return match read(st.regs[d])? {
                Val::Scalar(a) => {
                    let swap = interp::end_swaps(code);
                    Ok(Val::Scalar(
                        a.and_then(|a| interp::endian(a, insn.imm, swap)),
                    ))
                }
                _ => acces(),
            };
        }
        let dst = if op == BPF_MOV {
            Val::Scalar(Some(0))
        } else {
            read(st.regs[d])?
        };
        match (dst, src) {
            (Val::Scalar(a), Val::Scalar(b)) => {
                let v = match (a, b) {
                    (Some(a), Some(b)) if w64 => interp::alu64(op, insn.off, a, b),
                    (Some(a), Some(b)) => interp::alu32(op, insn.off, a, b),
                    _ => None,
                };
                Ok(Val::Scalar(v))
            }
            // A pointer moves only by a known constant, in 64 bits
            (Val::Ptr(r, o), Val::Scalar(Some(c))) if w64 && op == BPF_ADD => {
                offset(r, o, c as i64)
            }
            (Val::Ptr(r, o), Val::Scalar(Some(c))) if w64 && op == BPF_SUB => {
                let Some(neg) = (c as i64).checked_neg() else {
                    return acces();
                };
                offset(r, o, neg)
            }
            (Val::Scalar(Some(c)), Val::Ptr(r, o)) if w64 && op == BPF_ADD => {
                offset(r, o, c as i64)
            }
            (Val::Ptr(r1, _), Val::Ptr(r2, _))
                if self.kind.allow_ptr_leaks && w64 && op == BPF_SUB && r1 == r2 =>
            {
                Ok(UNKNOWN)
            }
            _ => acces(),
        }
    }

    /// Byte offset of `[ptr + off, + size)`, if in bounds for `write`
    fn place(
        &self,
        base: Val,
        off: i16,
        size: usize,
        write: bool,
    ) -> Result<(Region, usize), KernelError> {
        let Val::Ptr(r, o) = read(base)? else {
            return acces();
        };
        let at = i64::from(o) + i64::from(off);
        let size = size as i64;
        match r {
            Region::Ctx => match self.kind.ctx {
                #[cfg(test)]
                CtxAccess::Flat(ctx_size) => {
                    if !write && at >= 0 && at + size <= ctx_size as i64 && at % size == 0 {
                        Ok((r, at as usize))
                    } else {
                        acces()
                    }
                }
                CtxAccess::SkBuff => {
                    if sk_filter_is_valid_access(at, size, write) {
                        Ok((r, at as usize))
                    } else {
                        acces()
                    }
                }
            },
            Region::Stack if at >= -(BPF_STACK_SIZE as i64) && at + size <= 0 => {
                Ok((r, (at + BPF_STACK_SIZE as i64) as usize))
            }
            Region::MapVal(m) => {
                let vlen = i64::from(self.maps[m as usize].value_size);
                if at >= 0 && at + size <= vlen {
                    Ok((r, at as usize))
                } else {
                    acces()
                }
            }
            _ => acces(),
        }
    }

    fn load(&mut self, insn: &BpfInsn, st: &mut State) -> Result<(), KernelError> {
        let size = interp::size_bytes(insn.code);
        let (r, at) = self.place(st.regs[insn.src_reg() as usize], insn.off, size, false)?;
        let v = match r {
            Region::Ctx | Region::MapVal(_) => UNKNOWN,
            Region::Stack => {
                if !st.written(at, size) {
                    return acces();
                }
                if st.has_spill(at, size) {
                    if size == 8 && at.is_multiple_of(8) && bpf_mode(insn.code) == BPF_MEM {
                        st.spill[at / 8].expect("checked spill").into_val()
                    } else {
                        return acces();
                    }
                } else {
                    UNKNOWN
                }
            }
        };
        st.regs[insn.dst_reg() as usize] = v;
        Ok(())
    }

    fn store(&mut self, insn: &BpfInsn, st: &mut State, v: Val) -> Result<(), KernelError> {
        let size = interp::size_bytes(insn.code);
        let (r, at) = self.place(st.regs[insn.dst_reg() as usize], insn.off, size, true)?;
        let v = read(v)?;
        match r {
            Region::Stack => {
                if let Some(sp) = v.as_spill() {
                    // Only whole, aligned pointer spills
                    if size != 8 || !at.is_multiple_of(8) {
                        return acces();
                    }
                    st.clobber_spill(at, size);
                    st.spill[at / 8] = Some(sp);
                } else {
                    st.clobber_spill(at, size);
                }
                st.mark(at, size);
                self.depth = self.depth.max(BPF_STACK_SIZE - at);
                Ok(())
            }
            Region::MapVal(_) | Region::Ctx => {
                // Never leak pointers into map values or writable context fields
                if !matches!(v, Val::Scalar(_)) {
                    return acces();
                }
                Ok(())
            }
        }
    }

    fn atomic(&mut self, insn: &BpfInsn, st: &mut State) -> Result<(), KernelError> {
        let size = interp::size_bytes(insn.code);
        let (r, at) = self.place(st.regs[insn.dst_reg() as usize], insn.off, size, true)?;
        let s = insn.src_reg() as usize;
        match r {
            Region::Stack => {
                if !at.is_multiple_of(size)
                    || !st.written(at, size)
                    || st.spill[at / 8].is_some()
                    || st.spill[(at + size - 1) / 8].is_some()
                {
                    return acces();
                }
            }
            Region::MapVal(_) => {
                if !at.is_multiple_of(size) {
                    return acces();
                }
            }
            Region::Ctx => return acces(),
        }
        if !matches!(read(st.regs[s])?, Val::Scalar(_)) {
            return acces();
        }
        if insn.imm == BPF_CMPXCHG {
            if !matches!(read(st.regs[0])?, Val::Scalar(_)) {
                return acces();
            }
            st.regs[0] = UNKNOWN;
        } else if insn.imm & BPF_FETCH != 0 {
            st.regs[s] = UNKNOWN;
        }
        Ok(())
    }

    /// Validate a pointer argument referencing `size` bytes of stack or map value memory.
    fn check_helper_mem(
        &mut self,
        st: &mut State,
        reg: Val,
        size: usize,
        write: bool,
        uninit_ok: bool,
    ) -> Result<(), KernelError> {
        if size == 0 {
            return acces();
        }
        match read(reg)? {
            Val::Ptr(Region::Stack, o) => {
                // Linux check_stack_access_within_bounds: starting outside
                // [-BPF_STACK_SIZE, 0) is EACCES; crossing past fp (0) is EINVAL.
                let min_off = i64::from(o);
                if min_off < -(BPF_STACK_SIZE as i64) || min_off >= 0 {
                    return acces();
                }
                if min_off + (size as i64) > 0 {
                    return inval();
                }
                let at = (min_off + BPF_STACK_SIZE as i64) as usize;
                if !uninit_ok && (!st.written(at, size) || st.has_spill(at, size)) {
                    return acces();
                }
                if write {
                    st.clobber_spill(at, size);
                    st.mark(at, size);
                    self.depth = self.depth.max(BPF_STACK_SIZE - at);
                }
                Ok(())
            }
            Val::Ptr(Region::MapVal(m), o) => {
                let at = i64::from(o);
                let vlen = i64::from(self.maps[m as usize].value_size);
                if at < 0 || at + (size as i64) > vlen {
                    return acces();
                }
                Ok(())
            }
            _ => acces(),
        }
    }

    fn call(&mut self, pc: usize, insn: &BpfInsn, st: &mut State) -> Result<(), KernelError> {
        let proto = self
            .kind
            .helpers
            .iter()
            .find(|h| h.id == insn.imm)
            .ok_or(KernelError::InvalidArgument)?;
        let mut map_idx: Option<u16> = None;
        for i in 0..5 {
            let reg = st.regs[i + 1];
            match proto.args[i] {
                ArgType::DontCare | ArgType::MemSize => {}
                ArgType::Scalar => {
                    if !matches!(read(reg)?, Val::Scalar(_)) {
                        return acces();
                    }
                }
                ArgType::PtrToCtx => {
                    if read(reg)? != Val::Ptr(Region::Ctx, 0) {
                        return acces();
                    }
                }
                ArgType::ConstMapPtr => {
                    let Val::MapPtr(m) = read(reg)? else {
                        return acces();
                    };
                    map_idx = Some(m);
                }
                ArgType::PtrToMapKey => {
                    let m = map_idx.ok_or(KernelError::InvalidArgument)?;
                    let ksize = self.maps[m as usize].key_size as usize;
                    self.check_helper_mem(st, reg, ksize, false, false)?;
                }
                ArgType::PtrToMapValue => {
                    let m = map_idx.ok_or(KernelError::InvalidArgument)?;
                    let vsize = self.maps[m as usize].value_size as usize;
                    self.check_helper_mem(st, reg, vsize, false, false)?;
                }
                ArgType::PtrToUninitMem => {
                    if i + 1 >= 5 || proto.args[i + 1] != ArgType::MemSize {
                        return inval();
                    }
                    let Val::Scalar(Some(sz)) = read(st.regs[i + 2])? else {
                        return acces();
                    };
                    if sz == 0 || sz > i32::MAX as u64 {
                        return acces();
                    }
                    self.check_helper_mem(st, reg, sz as usize, true, true)?;
                }
            }
        }
        st.regs[0] = match proto.ret {
            RetType::Integer => UNKNOWN,
            RetType::PtrToMapValueOrNull => {
                let map = map_idx.ok_or(KernelError::InvalidArgument)?;
                // Forward-only CFG ensures `pc` runs at most once per path, so
                // `pc + 1` is unique per call site and identical across merged paths.
                Val::MapValOrNull {
                    map,
                    id: (pc as u32) + 1,
                }
            }
        };
        for r in &mut st.regs[1..=5] {
            *r = Val::Uninit;
        }
        Ok(())
    }

    /// Detect a 64-bit `JEQ`/`JNE` null check on a `MapValOrNull` register
    /// against 0 (`BPF_K` imm 0 or `BPF_X` known-zero scalar). Returns
    /// `Some((id, taken_is_null))` when refinement applies.
    fn null_check(&self, insn: &BpfInsn, st: &State) -> Result<Option<(u32, bool)>, KernelError> {
        let a = read(st.regs[insn.dst_reg() as usize])?;
        let b = if bpf_src(insn.code) == BPF_X {
            read(st.regs[insn.src_reg() as usize])?
        } else {
            Val::Scalar(Some(i64::from(insn.imm) as u64))
        };
        if bpf_class(insn.code) != BPF_JMP {
            return Ok(None);
        }
        let op = bpf_op(insn.code);
        if op != BPF_JEQ && op != BPF_JNE {
            return Ok(None);
        }
        let id = match (a, b) {
            (Val::MapValOrNull { id, .. }, Val::Scalar(Some(0))) => id,
            (Val::Scalar(Some(0)), Val::MapValOrNull { id, .. }) if bpf_src(insn.code) == BPF_X => {
                id
            }
            _ => return Ok(None),
        };
        Ok(Some((id, op == BPF_JEQ)))
    }

    /// Whether the jump is taken: Some if decided by constants
    fn branch(&self, insn: &BpfInsn, st: &State) -> Result<Option<bool>, KernelError> {
        let a = read(st.regs[insn.dst_reg() as usize])?;
        let b = if bpf_src(insn.code) == BPF_X {
            read(st.regs[insn.src_reg() as usize])?
        } else {
            Val::Scalar(Some(i64::from(insn.imm) as u64))
        };
        let w32 = bpf_class(insn.code) == BPF_JMP32;
        if !self.kind.allow_ptr_leaks
            && (!matches!(a, Val::Scalar(_)) || !matches!(b, Val::Scalar(_)))
        {
            return acces();
        }
        Ok(match (a, b) {
            (Val::Scalar(Some(a)), Val::Scalar(Some(b))) => {
                interp::cond(bpf_op(insn.code), w32, a, b)
            }
            _ => None,
        })
    }

    /// Whether a checked state at `pc` covers `st`; else keep `st`
    fn prune(&mut self, pc: usize, st: &State) -> Result<bool, KernelError> {
        if !self.target[pc] {
            return Ok(false);
        }
        if let Some(seen) = self.seen.get(&pc)
            && seen.iter().any(|o| o.covers(st))
        {
            return Ok(true);
        }
        // Stop allocating new BTreeMap nodes once the global state cap is hit.
        if self.stored >= MAX_STORED {
            return Ok(false);
        }
        let seen = self.seen.entry(pc).or_default();
        if seen.len() < MAX_PER_TARGET {
            seen.ktry_reserve(1)?;
            let copy = crate::util::kalloc::try_box_with(|| *st)?;
            seen.push(copy);
            self.stored += 1;
        }
        Ok(false)
    }

    /// Pass 2: follow every path from the entry
    fn run(&mut self) -> Result<(), KernelError> {
        let mut work: Vec<(usize, Box<State>)> = Vec::new();
        work.ktry_reserve(1)?;
        let entry = crate::util::kalloc::try_box_with(State::entry)?;
        work.push((0, entry));
        let mut steps = 0usize;
        while let Some((mut pc, mut st)) = work.pop() {
            loop {
                steps += 1;
                if steps > COMPLEXITY_LIMIT {
                    return Err(KernelError::ArgListTooLong);
                }
                // Linux do_check: a long check can be interrupted, and
                // lets other tasks run
                if steps.is_multiple_of(1024) {
                    if crate::task::current::current().sigpending() {
                        return Err(KernelError::WouldBlock);
                    }
                    crate::task::sched::cond_resched();
                }
                if self.prune(pc, &st)? {
                    break;
                }
                let insn = &self.insns[pc];
                let (d, s) = (insn.dst_reg() as usize, insn.src_reg() as usize);
                match bpf_class(insn.code) {
                    BPF_ALU | BPF_ALU64 => st.regs[d] = self.alu(insn, &st)?,
                    BPF_LDX => self.load(insn, &mut st)?,
                    BPF_ST => {
                        let v = Val::Scalar(Some(i64::from(insn.imm) as u64));
                        self.store(insn, &mut st, v)?;
                    }
                    BPF_STX if bpf_mode(insn.code) == BPF_ATOMIC => self.atomic(insn, &mut st)?,
                    BPF_STX => {
                        let v = st.regs[s];
                        self.store(insn, &mut st, v)?;
                    }
                    BPF_LD => {
                        st.regs[d] = match insn.src_reg() {
                            0 => {
                                let hi = u64::from(self.insns[pc + 1].imm as u32);
                                Val::Scalar(Some(hi << 32 | u64::from(insn.imm as u32)))
                            }
                            BPF_PSEUDO_MAP_FD => Val::MapPtr(insn.imm as u16),
                            BPF_PSEUDO_MAP_VALUE => {
                                Val::Ptr(Region::MapVal(insn.imm as u16), self.insns[pc + 1].imm)
                            }
                            _ => return inval(),
                        };
                    }
                    _ => match bpf_op(insn.code) {
                        BPF_EXIT => {
                            // R0 is the result: a number, never a pointer
                            if !matches!(st.regs[0], Val::Scalar(_)) {
                                return acces();
                            }
                            break;
                        }
                        BPF_CALL => self.call(pc, insn, &mut st)?,
                        BPF_JA => {}
                        _ => {
                            let (_, Some(t)) = successors(self.insns, pc) else {
                                return inval();
                            };
                            if let Some((id, taken_is_null)) = self.null_check(insn, &st)? {
                                if work.len() >= MAX_PENDING {
                                    return Err(KernelError::ArgListTooLong);
                                }
                                work.ktry_reserve(1)?;
                                let mut fork = crate::util::kalloc::try_box_with(|| *st)?;
                                fork.mark_ptr_or_null(id, taken_is_null);
                                st.mark_ptr_or_null(id, !taken_is_null);
                                work.push((t as usize, fork));
                            } else {
                                match self.branch(insn, &st)? {
                                    Some(true) => {
                                        pc = t as usize;
                                        continue;
                                    }
                                    Some(false) => {}
                                    None => {
                                        if work.len() >= MAX_PENDING {
                                            return Err(KernelError::ArgListTooLong);
                                        }
                                        work.ktry_reserve(1)?;
                                        let fork = crate::util::kalloc::try_box_with(|| *st)?;
                                        work.push((t as usize, fork));
                                    }
                                }
                            }
                        }
                    },
                }
                let (next, jump) = successors(self.insns, pc);
                pc = match (next, jump) {
                    (_, Some(t)) if bpf_op(insn.code) == BPF_JA => t as usize,
                    (Some(n), _) => n,
                    _ => return inval(),
                };
            }
        }
        Ok(())
    }
}

/// `r + o + c` if it stays a sane offset (wide enough for `BPF_MAX_VALUE_SIZE`
/// without risking `i32` overflow when adding `i16` instruction offsets)
fn offset(r: Region, o: i32, c: i64) -> Result<Val, KernelError> {
    const MAX_PTR_OFF: i64 = 1 << 20;
    let Some(v) = i64::from(o).checked_add(c) else {
        return acces();
    };
    if (-MAX_PTR_OFF..=MAX_PTR_OFF).contains(&v) {
        Ok(Val::Ptr(r, v as i32))
    } else {
        acces()
    }
}

/// Check `insns` for a program of `kind` referencing `maps` (Linux bpf_check)
pub fn verify_with_maps(
    insns: &[BpfInsn],
    kind: &Kind,
    maps: &[MapMeta],
    max: usize,
) -> Result<Verified, KernelError> {
    if insns.is_empty() || insns.len() > max || maps.len() > u16::MAX as usize {
        return inval();
    }
    let target = check_cfg(insns, kind, maps)?;
    let mut c = Checker {
        insns,
        kind,
        maps,
        target,
        seen: BTreeMap::new(),
        stored: 0,
        depth: 0,
    };
    c.run()?;
    Ok(Verified {
        stack_depth: c.depth,
    })
}
